//! LAN helpers lend one download slot. The app owns policy and the engine owns the file.

mod discovery;
mod identity;
mod protocol;
#[cfg(test)]
mod tests;
mod transport;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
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

use mdm_engine::download::{LanPeer, RangeProgress, RangeSource};
pub use protocol::{PIECE, shareable};

impl RangeSource for Lan {
    fn range<'a>(
        &'a self,
        url: &'a Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &'a str,
        progress: &'a mut RangeProgress<'_>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
        Box::pin(self.fetch(url, start, end, total, etag, |peer| {
            progress.requesting(peer)
        }))
    }
}
const PORT: u16 = 48632;
const FRESH: Duration = Duration::from_secs(13);
/// Bridge the gap between back-to-back range requests for one download.
const ASSISTANCE_LINGER: Duration = Duration::from_millis(750);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enabled: bool,
    /// Only these explicitly selected local networks may participate.
    pub networks: BTreeSet<Subnet>,
    /// Decisions for device@network/prefix. Old whole-device blocks are inherited.
    pub peers: BTreeMap<String, bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Subnet {
    pub network: Ipv4Addr,
    pub prefix: u32,
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

fn route_key(id: &str, network: Ipv4Addr, prefix: u32) -> String {
    format!("{id}@{network}/{prefix}")
}

fn route_enabled(decisions: &BTreeMap<String, bool>, key: &str, legacy: Option<&str>) -> bool {
    decisions
        .get(key)
        .copied()
        .unwrap_or_else(|| legacy.and_then(|id| decisions.get(id)) != Some(&false))
}

pub struct Row {
    pub key: String,
    pub enabled: bool,
    pub name: String,
    pub network: Ipv4Addr,
    pub prefix: u32,
    pub address: Ipv4Addr,
    pub busy: bool,
}

#[derive(Default)]
pub struct Snapshot {
    pub error: String,
    pub rows: Vec<Row>,
    pub local_networks: BTreeMap<Subnet, Vec<Ipv4Addr>>,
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
    key: String,
    enabled: bool,
    cancel: CancellationToken,
    retry: Option<Instant>,
}

impl Endpoint {
    fn subnet(&self) -> Subnet {
        Subnet {
            network: self.network,
            prefix: self.prefix,
        }
    }

    fn accepts(&self, local: Ipv4Addr, remote: Ipv4Addr) -> bool {
        self.enabled
            && self.local == local
            && *self.socket.ip() == remote
            && self.seen.elapsed() < FRESH
    }
}

struct Peer {
    name: String,
    public: [u8; 32],
    legacy: Option<String>,
    routes: Vec<Endpoint>,
    slot: Arc<Semaphore>,
}

/// The assistance shown for one peer and download. A short delay after the last
/// range lets the next range arrive without closing the notification.
pub struct Assistance {
    pub id: u64,
    pub peer: String,
    pub hide_after: Option<Duration>,
}

struct AssistanceState {
    id: u64,
    key: (String, String),
    message: String,
    finished: Option<Instant>,
}

#[derive(Default)]
struct Book {
    peers: BTreeMap<String, Peer>,
    decisions: BTreeMap<String, bool>,
    open: BTreeSet<Subnet>,
    local_networks: BTreeMap<Subnet, Vec<Ipv4Addr>>,
    identity: Option<Arc<Identity>>,
    error: String,
    local_busy: bool,
    incoming: Option<CancellationToken>,
    assistance: Option<AssistanceState>,
}

struct Session {
    proxy: fn() -> mdm_engine::Proxy,
    rate: Arc<mdm_engine::limiter::Limiter>,
    book: Mutex<Book>,
    cancel: CancellationToken,
    changed: tokio::sync::Notify,
    // Bound inbound handshakes independently of the single origin download.
    connections: Arc<Semaphore>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[derive(Clone)]
pub struct Lan {
    proxy: fn() -> mdm_engine::Proxy,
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
        proxy: fn() -> mdm_engine::Proxy,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            rate: Arc::new(mdm_engine::limiter::Limiter::new(None)),
            runtime,
            proxy,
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
                proxy: self.proxy,
                rate: self.rate.clone(),
                book: Mutex::new(Book {
                    decisions: config.peers.clone(),
                    open: config.networks.clone(),
                    local_busy,
                    ..Default::default()
                }),
                changed: Default::default(),
                cancel: CancellationToken::new(),
                connections: Arc::new(Semaphore::new(12)),
                wake: self.wake.clone(),
            });
            self.runtime
                .spawn(discovery::run(s.clone(), self.dir.clone()));
            s
        });
        let mut b = session.book.lock().unwrap();
        if b.open != config.networks {
            b.open.clone_from(&config.networks);
            b.retain_routes(|r| config.networks.contains(&r.subnet()));
            session.changed.notify_one();
        }
        for p in b.peers.values_mut() {
            for route in &mut p.routes {
                let enabled = route_enabled(&config.peers, &route.key, p.legacy.as_deref());
                if route.enabled != enabled {
                    route.cancel.cancel();
                    route.cancel = session.cancel.child_token();
                    route.retry = None;
                    route.enabled = enabled;
                }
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
        for p in b.peers.values() {
            for r in p.routes.iter().filter(|r| r.seen.elapsed() < FRESH) {
                rows.push(Row {
                    key: r.key.clone(),
                    enabled: r.enabled,
                    name: p.name.clone(),
                    network: r.network,
                    prefix: r.prefix,
                    address: *r.socket.ip(),
                    busy: r.busy,
                });
            }
        }
        rows.sort_by(|a, b| {
            (a.network, a.prefix, &a.key, a.address).cmp(&(b.network, b.prefix, &b.key, b.address))
        });
        rows.dedup_by(|a, b| a.key == b.key);
        rows.sort_by_key(|r| (r.network, r.prefix, r.address));
        Snapshot {
            local_networks: b.local_networks.clone(),
            error: b.error.clone(),
            rows,
            local_busy: b.local_busy,
            helping: b
                .incoming
                .as_ref()
                .and(b.assistance.as_ref())
                .map(|a| a.message.clone()),
        }
    }

    pub fn assistance(&self) -> Option<Assistance> {
        self.current
            .lock()
            .unwrap()
            .as_ref()?
            .book
            .lock()
            .unwrap()
            .assistance_at(Instant::now())
    }

    async fn fetch(
        &self,
        url: &Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &str,
        mut report: impl FnMut(Option<LanPeer>) + Send,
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
        // Try an alternative route once before the engine takes the piece locally.
        let deadline = tokio::time::Instant::now() + protocol::DEADLINE;
        for _ in 0..2 {
            report(None);
            let (identity, lease) = s.reserve()?;
            let result = tokio::select! {
                _ = lease.cancel.cancelled() => continue,
                result = tokio::time::timeout_at(deadline, fetch_peer(&identity, &lease, &job, |peer| report(Some(peer)))) => result,
            };
            if let Ok(Ok(bytes)) = result {
                if let Some(p) = s.book.lock().unwrap().peers.get_mut(&lease.id) {
                    for r in &mut p.routes {
                        r.busy = false;
                    }
                }
                return Some(bytes);
            }
            if let Some(p) = s.book.lock().unwrap().peers.get_mut(&lease.id)
                && let Some(r) = p
                    .routes
                    .iter_mut()
                    .find(|r| r.local == lease.route.local && r.socket == lease.route.socket)
            {
                r.retry = Some(Instant::now() + Duration::from_secs(5));
            }
        }
        None
    }
}

impl Book {
    fn assistance_at(&self, now: Instant) -> Option<Assistance> {
        if self.local_busy {
            return None;
        }
        let state = self.assistance.as_ref()?;
        let hide_after = match state.finished {
            Some(at) => {
                let remaining = ASSISTANCE_LINGER.saturating_sub(now.saturating_duration_since(at));
                if remaining.is_zero() {
                    return None;
                }
                Some(remaining)
            }
            None => None,
        };
        Some(Assistance {
            id: state.id,
            peer: state.message.clone(),
            hide_after,
        })
    }

    fn retain_routes(&mut self, keep: impl Fn(&Endpoint) -> bool) {
        for p in self.peers.values_mut() {
            p.routes.retain(|r| {
                if keep(r) {
                    true
                } else {
                    r.cancel.cancel();
                    false
                }
            });
        }
    }

    fn set_busy(&mut self, busy: bool) {
        self.local_busy = busy;
        if busy && let Some(active) = &self.incoming {
            active.cancel();
        }
    }
}

struct Lease {
    id: String,
    name: String,
    public: [u8; 32],
    route: Endpoint,
    cancel: CancellationToken,
    _permit: OwnedSemaphorePermit,
}

impl Session {
    fn reserve(&self) -> Option<(Arc<Identity>, Lease)> {
        let b = self.book.lock().unwrap();
        let identity = b.identity.clone()?;
        for (id, p) in &b.peers {
            let Some(route) = p.routes.iter().find(|r| {
                r.enabled
                    && !r.busy
                    && r.seen.elapsed() < FRESH
                    && r.retry.is_none_or(|t| t <= Instant::now())
            }) else {
                continue;
            };
            if let Ok(permit) = p.slot.clone().try_acquire_owned() {
                return Some((
                    identity,
                    Lease {
                        id: id.clone(),
                        name: p.name.clone(),
                        public: p.public,
                        route: route.clone(),
                        cancel: route.cancel.clone(),
                        _permit: permit,
                    },
                ));
            }
        }
        None
    }

    fn accepts_at(&self, local: Ipv4Addr, remote: Ipv4Addr) -> HashSet<String> {
        self.book
            .lock()
            .unwrap()
            .peers
            .iter()
            .filter(|(_, p)| p.routes.iter().any(|r| r.accepts(local, remote)))
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn admit(
        &self,
        id: &str,
        local: Ipv4Addr,
        remote: Ipv4Addr,
        url: &Url,
    ) -> Option<Incoming<'_>> {
        let mut b = self.book.lock().unwrap();
        if self.cancel.is_cancelled() || b.local_busy || b.incoming.is_some() {
            return None;
        }
        let peer = b.peers.get(id)?;
        let route = peer.routes.iter().find(|r| r.accepts(local, remote))?;
        let stop = route.cancel.child_token();
        let message = format!("{} · {}", peer.name, url.host_str().unwrap_or_default());
        let key = (id.to_owned(), fingerprint(url.as_str().as_bytes()));
        static NEXT_ASSISTANCE: AtomicU64 = AtomicU64::new(1);
        let id = b
            .assistance
            .as_ref()
            .filter(|a| {
                a.key == key
                    && a.finished
                        .is_some_and(|at| at.elapsed() < ASSISTANCE_LINGER)
            })
            .map_or_else(|| NEXT_ASSISTANCE.fetch_add(1, Ordering::Relaxed), |a| a.id);
        b.incoming = Some(stop.clone());
        b.assistance = Some(AssistanceState {
            id,
            key,
            message,
            finished: None,
        });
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
        let mut book = self.session.book.lock().unwrap();
        book.incoming = None;
        if let Some(state) = &mut book.assistance {
            state.finished = Some(Instant::now());
        }
        drop(book);
        (self.session.wake)();
    }
}

async fn fetch_peer(
    identity: &Identity,
    peer: &Lease,
    job: &Job,
    sent: impl FnOnce(LanPeer),
) -> Result<Vec<u8>> {
    let addr = peer.route.socket.into();
    let sock = TcpSocket::new_v4()?;
    sock.bind((peer.route.local, 0).into())?;
    let mut channel = tokio::time::timeout(Duration::from_secs(4), async {
        identity::Channel::open(
            sock.connect(addr).await?,
            identity.handshake(Some(&peer.public))?,
            |key| key == peer.public,
        )
        .await
    })
    .await??;
    let json = serde_json::to_vec(job)?;
    ensure!(json.len() <= 8192);
    channel.send(&json).await?;
    sent(LanPeer {
        name: peer.name.clone(),
        address: *peer.route.socket.ip(),
    });
    ensure!(channel.receive(1).await? == [1]);
    let n = job.len()?;
    let mut data = Vec::with_capacity(n);
    while data.len() < n {
        let frame = channel
            .receive((n - data.len()).min(identity::CHUNK))
            .await?;
        ensure!(!frame.is_empty());
        data.extend_from_slice(&frame);
    }
    Ok(data)
}

async fn serve<F: Future<Output = Result<Vec<u8>>> + Send>(
    s: &Session,
    identity: &Identity,
    stream: TcpStream,
    allowed: HashSet<String>,
    get: impl FnOnce(Job, Arc<mdm_engine::limiter::Limiter>) -> F,
) -> Result<()> {
    let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
        (stream.local_addr()?, stream.peer_addr()?)
    else {
        anyhow::bail!("expected IPv4");
    };
    let (mut channel, job) = tokio::time::timeout(Duration::from_secs(4), async {
        let mut channel = identity::Channel::open(stream, identity.handshake(None)?, |key| {
            allowed.contains(&fingerprint(key))
        })
        .await?;
        let job: Job = serde_json::from_slice(&channel.receive(8192).await?)?;
        job.len()?;
        Ok::<_, anyhow::Error>((channel, job))
    })
    .await??;
    let Some(active) = s.admit(
        &fingerprint(channel.peer()),
        *local.ip(),
        *remote.ip(),
        &job.url,
    ) else {
        channel.send(&[0]).await?;
        return Ok(());
    };
    let mut unexpected = [0u8; 1];
    let work = async {
        let bytes = tokio::select! {
            _ = channel.socket.read(&mut unexpected) => return Ok(()),
            data = get(job, s.rate.clone()) => data?,
        };
        channel.send(&[1]).await?;
        for chunk in bytes.chunks(identity::CHUNK) {
            channel.send(chunk).await?;
        }
        channel.socket.shutdown().await?;
        Ok(())
    };
    tokio::select! {
        _ = active.stop.cancelled() => Ok(()),
        result = tokio::time::timeout(protocol::DEADLINE,work) => result?,
    }
}
