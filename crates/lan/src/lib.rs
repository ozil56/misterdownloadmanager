//! LAN helpers lend one download slot. The app owns policy and the engine owns the file.

mod discovery;
mod identity;
mod protocol;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use identity::{Identity, fingerprint};
use protocol::Job;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use url::Url;

use mdm_engine::download::RangeSource;
pub use protocol::{PIECE, shareable};

impl RangeSource for Lan {
    fn range<'a>(
        &'a self,
        url: &'a Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &'a str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
        Box::pin(self.fetch(url, start, end, total, etag))
    }
}
const PORT: u16 = 48632;
const FRESH: Duration = Duration::from_secs(13);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    /// Certificate fingerprint to the user's decision. An unseen identity needs approval.
    pub peers: BTreeMap<String, bool>,
}

pub struct Row {
    pub id: String,
    pub name: String,
    pub network: Ipv4Addr,
    pub prefix: u32,
    pub address: Ipv4Addr,
    pub busy: bool,
}

#[derive(Default)]
pub struct Snapshot {
    pub fingerprint: String,
    pub error: String,
    pub rows: Vec<Row>,
    pub local_busy: bool,
    pub helping: Option<String>,
}

#[derive(Clone)]
struct Endpoint {
    local: Ipv4Addr,
    socket: SocketAddrV4,
    network: Ipv4Addr,
    prefix: u32,
    seen: Instant,
    busy: bool,
}

struct Peer {
    name: String,
    cert: Vec<u8>,
    routes: Vec<Endpoint>,
    slot: Arc<Semaphore>,
    cancel: CancellationToken,
    retry: Option<Instant>,
}

#[derive(Default)]
struct Book {
    peers: BTreeMap<String, Peer>,
    decisions: BTreeMap<String, bool>,
    identity: Option<Arc<Identity>>,
    error: String,
    local_busy: bool,
    incoming: Option<CancellationToken>,
    notice: Option<String>,
    last_notice: Option<(String, Instant)>,
}

struct Session {
    direct: fn(&Url) -> bool,
    rate: Arc<mdm_engine::limiter::Limiter>,
    book: Mutex<Book>,
    cancel: CancellationToken,
    // Bounds inbound TLS handshakes independently of the single origin download.
    connections: Arc<Semaphore>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[derive(Clone)]
pub struct Lan {
    direct: fn(&Url) -> bool,
    rate: Arc<mdm_engine::limiter::Limiter>,
    runtime: tokio::runtime::Handle,
    dir: PathBuf,
    current: Arc<Mutex<Option<Arc<Session>>>>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Lan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lan")
    }
}

impl Lan {
    pub fn new(
        runtime: tokio::runtime::Handle,
        dir: PathBuf,
        direct: fn(&Url) -> bool,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            rate: Arc::new(mdm_engine::limiter::Limiter::new(None)),
            runtime,
            direct,
            dir,
            current: Default::default(),
            wake: Arc::new(wake),
        }
    }

    pub fn configure(&self, config: &Config, local_busy: bool) {
        let mut current = self.current.lock().unwrap();
        if !config.enabled {
            if let Some(old) = current.take() {
                old.cancel.cancel();
            }
            return;
        }
        let session = current.get_or_insert_with(|| {
            let s = Arc::new(Session {
                direct: self.direct,
                rate: self.rate.clone(),
                book: Default::default(),
                cancel: CancellationToken::new(),
                connections: Arc::new(Semaphore::new(12)),
                wake: self.wake.clone(),
            });
            self.runtime
                .spawn(discovery::run(s.clone(), self.dir.clone()));
            s
        });
        let mut b = session.book.lock().unwrap();
        for (id, p) in &mut b.peers {
            if config.peers.get(id) != Some(&true) {
                p.cancel.cancel();
                p.cancel = session.cancel.child_token();
            }
        }
        b.decisions.clone_from(&config.peers);
        b.set_busy(local_busy);
    }

    pub fn limit(&self, rate: Option<u64>) {
        self.rate.set(rate);
    }

    pub fn set_busy(&self, busy: bool) {
        if let Some(s) = self.current.lock().unwrap().as_ref() {
            s.book.lock().unwrap().set_busy(busy);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let current = self.current.lock().unwrap();
        let Some(s) = current.as_ref() else {
            return Default::default();
        };
        let b = s.book.lock().unwrap();
        let mut rows = Vec::new();
        for (id, p) in &b.peers {
            for r in p.routes.iter().filter(|r| r.seen.elapsed() < FRESH) {
                rows.push(Row {
                    id: id.clone(),
                    name: p.name.clone(),
                    network: r.network,
                    prefix: r.prefix,
                    address: *r.socket.ip(),
                    busy: r.busy,
                });
            }
        }
        rows.sort_by_key(|r| (r.network, r.prefix, r.address));
        Snapshot {
            fingerprint: b
                .identity
                .as_ref()
                .map_or_else(String::new, |i| fingerprint(&i.cert)),
            error: b.error.clone(),
            rows,
            local_busy: b.local_busy,
            helping: b
                .incoming
                .as_ref()
                .and(b.last_notice.as_ref())
                .map(|(name, _)| name.clone()),
        }
    }

    pub fn take_notice(&self) -> Option<String> {
        self.current
            .lock()
            .unwrap()
            .as_ref()?
            .book
            .lock()
            .unwrap()
            .notice
            .take()
    }

    async fn fetch(
        &self,
        url: &Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &str,
    ) -> Option<Vec<u8>> {
        let job = Job {
            url: url.clone(),
            start,
            end,
            total,
            etag: etag.to_owned(),
        };
        job.len().ok()?;
        let s = self.current.lock().unwrap().clone()?;
        let (identity, lease) = s.reserve()?;
        let result = tokio::select! {
            _ = lease.cancel.cancelled() => return None,
            result = tokio::time::timeout(protocol::DEADLINE, fetch_peer(&identity, &lease, &job)) => result,
        };
        if let Ok(Ok(bytes)) = result {
            // A beacon sent during our lease may still say busy. The reply supersedes it.
            if let Some(p) = s.book.lock().unwrap().peers.get_mut(&lease.id) {
                for route in &mut p.routes {
                    route.busy = false;
                }
            }
            return Some(bytes);
        }
        if let Some(p) = s.book.lock().unwrap().peers.get_mut(&lease.id) {
            p.retry = Some(Instant::now() + Duration::from_secs(5));
            // Try another NIC first after a failure.
            if !p.routes.is_empty() {
                p.routes.rotate_left(1);
            }
        }
        None
    }
}

impl Book {
    fn set_busy(&mut self, busy: bool) {
        self.local_busy = busy;
        if busy && let Some(active) = &self.incoming {
            active.cancel();
        }
    }
}

struct Lease {
    id: String,
    cert: Vec<u8>,
    route: Endpoint,
    cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
}

impl Session {
    fn reserve(&self) -> Option<(Arc<Identity>, Lease)> {
        let b = self.book.lock().unwrap();
        let identity = b.identity.clone()?;
        for (id, p) in &b.peers {
            if b.decisions.get(id) != Some(&true) || p.retry.is_some_and(|t| t > Instant::now()) {
                continue;
            }
            let Some(route) = p
                .routes
                .iter()
                .find(|r| !r.busy && r.seen.elapsed() < FRESH)
            else {
                continue;
            };
            if let Ok(permit) = p.slot.clone().try_acquire_owned() {
                return Some((
                    identity,
                    Lease {
                        id: id.clone(),
                        cert: p.cert.clone(),
                        route: route.clone(),
                        cancel: p.cancel.clone(),
                        _permit: permit,
                    },
                ));
            }
        }
        None
    }

    fn approved_at(&self, addr: Ipv4Addr) -> HashMap<String, Vec<u8>> {
        let b = self.book.lock().unwrap();
        b.peers
            .iter()
            .filter(|(id, p)| {
                b.decisions.get(*id) == Some(&true)
                    && p.routes
                        .iter()
                        .any(|r| *r.socket.ip() == addr && r.seen.elapsed() < FRESH)
            })
            .map(|(id, p)| (id.clone(), p.cert.clone()))
            .collect()
    }

    fn admit(&self, id: &str, host: &str) -> Option<Incoming<'_>> {
        let mut b = self.book.lock().unwrap();
        if self.cancel.is_cancelled()
            || b.local_busy
            || b.incoming.is_some()
            || b.decisions.get(id) != Some(&true)
        {
            return None;
        }
        let peer = b.peers.get(id)?;
        let stop = peer.cancel.child_token();
        let message = format!("{} · {host}", peer.name);
        b.incoming = Some(stop.clone());
        if b.last_notice.as_ref().is_none_or(|(last, when)| {
            *last != message || when.elapsed() >= Duration::from_secs(60)
        }) {
            b.notice = Some(message.clone());
        }
        b.last_notice = Some((message, Instant::now()));
        drop(b);
        (self.wake)();
        Some(Incoming {
            session: self,
            stop,
        })
    }
}

// Drop also runs when a timeout, disconnect, settings change or shutdown cancels the future.
struct Incoming<'a> {
    session: &'a Session,
    stop: CancellationToken,
}
impl Drop for Incoming<'_> {
    fn drop(&mut self) {
        self.session.book.lock().unwrap().incoming = None;
    }
}

async fn fetch_peer(identity: &Identity, peer: &Lease, job: &Job) -> Result<Vec<u8>> {
    let addr = peer.route.socket.into();
    let sock = TcpSocket::new_v4()?;
    sock.bind((peer.route.local, 0).into())?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(identity.client(&peer.cert)?));
    let mut stream = tokio::time::timeout(Duration::from_secs(4), async {
        tls.connect(
            identity::NAME.try_into().expect("DNS name"),
            sock.connect(addr).await?,
        )
        .await
    })
    .await??;
    ensure!(
        stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .is_some_and(|c| c.as_ref() == peer.cert)
    );
    protocol::send_job(&mut stream, job).await?;
    ensure!(stream.read_u8().await? == 1);
    let mut data = vec![0; job.len()?];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

async fn serve<F: Future<Output = Result<Vec<u8>>> + Send>(
    s: &Session,
    identity: &Identity,
    stream: TcpStream,
    approved: HashMap<String, Vec<u8>>,
    get: impl FnOnce(Job, Arc<mdm_engine::limiter::Limiter>) -> F,
) -> Result<()> {
    let certs = approved.values().cloned().collect::<Vec<_>>();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(identity.server(&certs)?));
    let (mut stream, id, job) = tokio::time::timeout(Duration::from_secs(4), async {
        let mut stream = tls.accept(stream).await?;
        let cert = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| anyhow::anyhow!("missing peer certificate"))?;
        let id = fingerprint(cert.as_ref());
        ensure!(approved.contains_key(&id));
        let job = protocol::read_job(&mut stream).await?;
        Ok::<_, anyhow::Error>((stream, id, job))
    })
    .await??;
    ensure!((s.direct)(&job.url));
    let Some(active) = s.admit(&id, job.url.host_str().unwrap()) else {
        stream.write_u8(0).await?;
        stream.shutdown().await?;
        return Ok(());
    };
    let mut unexpected = [0u8; 1];
    let work = async {
        let bytes = tokio::select! {
            _ = stream.read(&mut unexpected) => return Ok(()),
            data = get(job, s.rate.clone()) => data?,
        };
        stream.write_u8(1).await?;
        stream.write_all(&bytes).await?;
        stream.shutdown().await?;
        Ok(())
    };
    tokio::select! {
        _ = active.stop.cancelled() => Ok(()),
        result = tokio::time::timeout(protocol::DEADLINE,work) => result?,
    }
}
