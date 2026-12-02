//! Connect to a locally resolved public address even when a configured proxy carries the request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::{Uri, header::HeaderValue};
use hyper_util::client::{legacy::connect::proxy::Tunnel, proxy::matcher::Matcher};
use hyper_util::rt::TokioIo;
use mdm_engine::{Proxy, pac};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_socks::tcp::{Socks4Stream, Socks5Stream};
use tower::{Service, service_fn};
use url::Url;

pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub(super) type Socket = Box<dyn Stream>;

struct ProxyServer {
    url: Url,
    login: Option<(String, String)>,
    system_auth: Option<HeaderValue>,
}

impl ProxyServer {
    fn parse(value: &str, login: Option<(String, String)>) -> Result<Self> {
        let mut url = Url::parse(value)?;
        ensure!(
            matches!(
                url.scheme(),
                "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
            ) && url.host().is_some(),
            "unsupported proxy address"
        );
        let decode = |text: &str| {
            percent_encoding::percent_decode_str(text)
                .decode_utf8_lossy()
                .into_owned()
        };
        let login = login.or_else(|| {
            (!url.username().is_empty() || url.password().is_some()).then(|| {
                (
                    decode(url.username()),
                    decode(url.password().unwrap_or_default()),
                )
            })
        });
        let _ = url.set_username("");
        let _ = url.set_password(None);
        Ok(Self {
            url,
            login,
            system_auth: None,
        })
    }

    fn system(url: &Url) -> Result<Option<Self>> {
        Matcher::from_system()
            .intercept(&url.as_str().parse()?)
            .map(|p| {
                let mut server = Self::parse(
                    &p.uri().to_string(),
                    p.raw_auth()
                        .map(|(user, pass)| (user.to_owned(), pass.to_owned())),
                )?;
                server.system_auth = p.basic_auth().cloned();
                Ok(server)
            })
            .transpose()
    }

    fn for_url(proxy: &Proxy, url: &Url) -> Result<Option<Self>> {
        match proxy {
            Proxy::None => Ok(None),
            Proxy::System => Self::system(url),
            Proxy::Manual {
                url: address,
                login,
                http,
                https,
            } => {
                let applies = if url.scheme() == "https" {
                    *https
                } else {
                    *http
                };
                if applies {
                    Ok(Some(Self::parse(address, login.clone())?))
                } else {
                    Ok(None)
                }
            }
            Proxy::Pac { script } => {
                if let Ok(routes) = pac::routes(script, url) {
                    for route in routes {
                        match route {
                            pac::Route::Direct => return Ok(None),
                            pac::Route::Proxy(address) => {
                                if let Ok(server) = Self::parse(&address, None) {
                                    return Ok(Some(server));
                                }
                            }
                        }
                    }
                }
                Self::system(url)
            }
        }
    }

    fn auth(&self) -> Result<Option<HeaderValue>> {
        if let Some(auth) = &self.system_auth {
            return Ok(Some(auth.clone()));
        }
        self.login
            .as_ref()
            .map(|(user, pass)| {
                let mut value = HeaderValue::from_str(&format!(
                    "Basic {}",
                    STANDARD.encode(format!("{user}:{pass}"))
                ))?;
                value.set_sensitive(true);
                Ok(value)
            })
            .transpose()
    }

    async fn tcp(&self) -> Result<TcpStream> {
        let host = self
            .url
            .host_str()
            .context("missing proxy host")?
            .trim_matches(['[', ']']);
        let port = self.url.port_or_known_default().unwrap_or(1080);
        Ok(TcpStream::connect((host, port)).await?)
    }

    async fn http_socket(&self) -> Result<Socket> {
        let socket = Box::new(self.tcp().await?);
        if self.url.scheme() == "https" {
            return tls(socket, self.url.host_str().unwrap()).await;
        }
        Ok(socket)
    }

    async fn tunnel(&self, addr: SocketAddr) -> Result<Socket> {
        match self.url.scheme() {
            "http" | "https" => {
                let mut socket = Some(self.http_socket().await?);
                let service = service_fn(move |_: Uri| {
                    std::future::ready(
                        socket
                            .take()
                            .map(TokioIo::new)
                            .ok_or_else(|| std::io::Error::other("proxy connection already used")),
                    )
                });
                let mut tunnel = Tunnel::new(self.url.as_str().parse()?, service);
                if let Some(auth) = self.auth()? {
                    tunnel = tunnel.with_auth(auth);
                }
                Ok(tunnel
                    .call(format!("http://{addr}").parse()?)
                    .await?
                    .into_inner())
            }
            "socks4" | "socks4a" => {
                let tcp = self.tcp().await?;
                let socket = match &self.login {
                    Some((user, _)) => {
                        Socks4Stream::connect_with_userid_and_socket(tcp, addr, user).await?
                    }
                    None => Socks4Stream::connect_with_socket(tcp, addr).await?,
                };
                Ok(Box::new(socket.into_inner()))
            }
            "socks5" | "socks5h" => {
                let tcp = self.tcp().await?;
                let socket = match &self.login {
                    Some((user, pass)) => {
                        Socks5Stream::connect_with_password_and_socket(tcp, addr, user, pass)
                            .await?
                    }
                    None => Socks5Stream::connect_with_socket(tcp, addr).await?,
                };
                Ok(Box::new(socket.into_inner()))
            }
            _ => bail!("unsupported proxy scheme"),
        }
    }
}

async fn tls(socket: Socket, host: &str) -> Result<Socket> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(
        mdm_engine::tls::mozilla_roots(),
        provider.clone(),
    )?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.trim_matches(['[', ']']).to_owned())?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await?;
    Ok(Box::new(stream))
}

pub(super) struct Transport {
    pub socket: Socket,
    pub forward: Option<SocketAddr>,
    pub auth: Option<HeaderValue>,
}

pub(super) async fn connect(url: &Url, ips: &[SocketAddr], proxy: &Proxy) -> Result<Transport> {
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    let host = url.host_str().context("missing origin host")?;
    let proxy = ProxyServer::for_url(proxy, url)?;
    if let Some(proxy) = proxy {
        for &addr in ips {
            let attempt = async {
                let socket = proxy.tunnel(addr).await?;
                if url.scheme() == "https" {
                    tls(socket, host).await
                } else {
                    Ok(socket)
                }
            };
            if let Ok(Ok(socket)) = tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                return Ok(Transport {
                    socket,
                    forward: None,
                    auth: None,
                });
            }
        }
        if url.scheme() == "http" && matches!(proxy.url.scheme(), "http" | "https") {
            // Some HTTP proxies only allow CONNECT for HTTPS. Give them the validated
            // address in the absolute request-target and keep the origin's Host header.
            let addr = *ips.first().context("no origin address")?;
            let socket = tokio::time::timeout(CONNECT_TIMEOUT, proxy.http_socket()).await??;
            return Ok(Transport {
                socket,
                forward: Some(addr),
                auth: proxy.auth()?,
            });
        }
        bail!("the configured proxy could not reach the origin");
    }
    let attempt = async {
        let socket = Box::new(TcpStream::connect(ips).await?);
        if url.scheme() == "https" {
            tls(socket, host).await
        } else {
            Ok(socket as Socket)
        }
    };
    let socket = tokio::time::timeout(CONNECT_TIMEOUT, attempt).await??;
    Ok(Transport {
        socket,
        forward: None,
        auth: None,
    })
}
