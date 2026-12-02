use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode, body::Body, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use mdm_engine::Proxy;
use serde::{Deserialize, Serialize};
use url::{Position, Url};

pub use mdm_engine::download::HELPER_PIECE as PIECE;
use mdm_engine::limiter::Limiter;
pub(super) const INITIAL_PIECE: u64 = 2 << 20;
pub(super) type ByteUpdates = Option<tokio::sync::watch::Sender<u64>>;
pub const DEADLINE: Duration = Duration::from_secs(45);

#[derive(Serialize, Deserialize)]
pub(crate) struct Job {
    pub url: Url,
    pub start: u64,
    pub end: u64, // exclusive
    pub total: u64,
    pub etag: String,
    /// Both ends opt into the progress frames. Absent in requests from older coordinators.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub progress: bool,
}

pub fn shareable(url: &Url) -> bool {
    matches!(
        (url.scheme(), url.port_or_known_default()),
        ("https", Some(443)) | ("http", Some(80))
    ) && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && match url.host() {
            Some(url::Host::Domain(h)) => {
                h.contains('.')
                    && !h.ends_with('.')
                    && ![".local", ".lan", ".internal", ".home.arpa", ".localhost"]
                        .iter()
                        .any(|s| h.ends_with(s))
            }
            Some(url::Host::Ipv4(ip)) => public(ip),
            _ => false,
        }
}

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..128).contains(&b))
        && !(a == 198 && matches!(b, 18 | 19))
        && !(a == 192 && (b == 0 && c == 0 || b == 88 && c == 99))
}

impl Job {
    pub fn len(&self) -> Result<usize> {
        ensure!(shareable(&self.url) && self.start < self.end && self.end <= self.total);
        let n = self.end - self.start;
        let limit = if self.progress { PIECE } else { INITIAL_PIECE };
        ensure!(
            n <= limit
                && self.etag.len() >= 2
                && self.etag.len() <= 512
                && self.etag.starts_with('"')
                && self.etag.ends_with('"')
                && self.etag[1..self.etag.len() - 1]
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b))
        );
        Ok(n as usize)
    }
}

pub(super) async fn download(
    job: Job,
    proxy: Proxy,
    limit: std::sync::Arc<Limiter>,
    updates: ByteUpdates,
) -> Result<Vec<u8>> {
    job.len()?;
    let host = job.url.host_str().unwrap();
    let port = job.url.port_or_known_default().unwrap();
    let ips: Vec<_> = tokio::net::lookup_host((host, port))
        .await?
        .filter(|s| matches!(s.ip(), IpAddr::V4(ip) if public(ip)))
        .collect();
    ensure!(
        !ips.is_empty(),
        "origin resolved to no public IPv4 addresses"
    );
    request_range(&job, &ips, &proxy, &limit, updates).await
}

#[cfg(test)]
pub(super) async fn download_at(
    job: &Job,
    ips: &[SocketAddr],
    limit: &Limiter,
    updates: ByteUpdates,
) -> Result<Vec<u8>> {
    request_range(job, ips, &Proxy::None, limit, updates).await
}

pub(super) async fn request_range(
    job: &Job,
    ips: &[SocketAddr],
    proxy: &Proxy,
    limit: &Limiter,
    updates: ByteUpdates,
) -> Result<Vec<u8>> {
    let len = job.len()?;
    let transport = super::transport::connect(&job.url, ips, proxy).await?;
    let path = &job.url[Position::BeforePath..Position::AfterQuery];
    let uri = match transport.forward {
        Some(addr) => format!("http://{addr}{path}"),
        None => path.to_owned(),
    };
    let mut request = Request::get(uri)
        .header(header::HOST, job.url.host_str().unwrap())
        .header(
            header::RANGE,
            format!("bytes={}-{}", job.start, job.end - 1),
        )
        .header(header::IF_RANGE, &job.etag)
        .header(header::ACCEPT_ENCODING, "identity");
    if let Some(auth) = transport.auth {
        request = request.header(header::PROXY_AUTHORIZATION, auth);
    }
    let (mut sender, connection) = http1::handshake(TokioIo::new(transport.socket)).await?;
    let mut driver = tokio::task::JoinSet::new();
    driver.spawn(connection);
    let mut resp = sender
        .send_request(request.body(Empty::<Bytes>::new())?)
        .await?;
    ensure!(resp.status() == StatusCode::PARTIAL_CONTENT);
    let h = resp.headers();
    ensure!(
        h.get(header::ETAG)
            .is_some_and(|v| v.as_bytes() == job.etag.as_bytes())
    );
    let range = format!("bytes {}-{}/{}", job.start, job.end - 1, job.total);
    ensure!(
        h.get(header::CONTENT_RANGE)
            .is_some_and(|v| v.as_bytes() == range.as_bytes())
    );
    ensure!(
        h.get(header::CONTENT_ENCODING)
            .is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(b"identity"))
    );
    ensure!(
        resp.body()
            .size_hint()
            .exact()
            .is_none_or(|n| n == len as u64)
    );
    let mut last_report = None::<tokio::time::Instant>;
    let mut data = Vec::with_capacity(len);
    while let Some(frame) = resp.body_mut().frame().await {
        let Ok(chunk) = frame?.into_data() else {
            continue;
        };
        ensure!(chunk.len() <= len - data.len());
        limit.acquire(chunk.len() as u64).await;
        data.extend_from_slice(&chunk);
        if let Some(tx) = &updates
            && !chunk.is_empty()
            && (last_report.is_none_or(|at| at.elapsed() >= Duration::from_millis(250))
                || data.len() == len)
        {
            tx.send_replace(data.len() as u64);
            last_report = Some(tokio::time::Instant::now());
        }
    }
    ensure!(len == data.len());
    Ok(data)
}
