use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket as Sender};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;

use super::{Book, Endpoint, FRESH, Identity, PORT, Peer, Session, fingerprint};

// A beacon carries only this installation's public identity and availability. Use the
// datagram's source for its address, never an address or port supplied in its contents.
#[derive(Serialize, Deserialize)]
struct Beacon {
    mdm_lan: u8,
    name: String,
    public: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy: Option<String>,
    busy: bool,
    #[serde(default)]
    progress: bool,
}

#[derive(Clone, Copy)]
struct Interface {
    ip: Ipv4Addr,
    mask: u32,
}

impl Interface {
    fn subnet(self) -> super::Subnet {
        super::Subnet {
            network: self.network(),
            prefix: self.mask.count_ones(),
        }
    }
    fn network(self) -> Ipv4Addr {
        (u32::from(self.ip) & self.mask).into()
    }
    fn broadcast(self) -> Ipv4Addr {
        (u32::from(self.ip) | !self.mask).into()
    }
    fn contains(self, addr: Ipv4Addr) -> bool {
        addr.is_private()
            && (u32::from(addr) & self.mask) == u32::from(self.network())
            && addr != self.broadcast()
            && addr != self.network()
    }
}

fn interfaces() -> Vec<Interface> {
    let mut out = Vec::new();
    for nic in NetworkInterface::show().unwrap_or_default() {
        if nic.internal {
            continue;
        }
        for addr in nic.addr {
            if let Addr::V4(v) = addr
                && v.ip.is_private()
                && let Some(mask) = v.netmask
            {
                let mask = u32::from(mask);
                if mask.leading_ones() == mask.count_ones() && (1..=30).contains(&mask.count_ones())
                {
                    out.push(Interface { ip: v.ip, mask });
                }
            }
        }
    }
    out
}

fn observe(s: &Session, own: &[u8], from: Ipv4Addr, nics: &[Interface], packet: &[u8]) {
    let Some(nic) = nics
        .iter()
        .filter(|n| n.contains(from))
        .max_by_key(|n| n.mask)
    else {
        return;
    };
    if nics.iter().any(|n| n.ip == from) || !s.book.lock().unwrap().open.contains(&nic.subnet()) {
        return;
    }
    let Ok(beacon) = serde_json::from_slice::<Beacon>(packet) else {
        return;
    };
    if beacon.mdm_lan != 2 || beacon.name.len() > 64 || beacon.public.len() != 44 {
        return;
    }
    let Some(public): Option<[u8; 32]> = STANDARD
        .decode(beacon.public)
        .ok()
        .and_then(|k| k.try_into().ok())
    else {
        return;
    };
    if public == own {
        return;
    }
    let id = fingerprint(&public);
    let network = nic.network();
    let prefix = nic.mask.count_ones();
    let key = super::route_key(&id, network, prefix);
    let legacy = beacon
        .legacy
        .filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()));
    let mut b = s.book.lock().unwrap();
    if !b.open.contains(&nic.subnet()) {
        return;
    }
    if b.peers.len() >= 256 && !b.peers.contains_key(&id) {
        return;
    }
    let enabled = super::route_enabled(&b.decisions, &key, legacy.as_deref());
    let name: String = beacon
        .name
        .chars()
        .filter(|c| c.is_alphanumeric() || " ._-".contains(*c))
        .collect();
    let p = b.peers.entry(id).or_insert_with(|| Peer {
        name: String::new(),
        public,
        legacy,
        routes: Vec::new(),
        slot: Arc::new(Semaphore::new(1)),
    });
    p.name = name;
    if let Some(r) = p
        .routes
        .iter_mut()
        .find(|r| r.local == nic.ip && *r.socket.ip() == from && r.key == key)
    {
        r.seen = Instant::now();
        r.busy = beacon.busy;
        r.progress = beacon.progress;
    } else if p.routes.len() < 16 {
        p.routes.push(Endpoint {
            local: nic.ip,
            socket: std::net::SocketAddrV4::new(from, PORT),
            network,
            prefix,
            key,
            enabled,
            seen: Instant::now(),
            busy: beacon.busy,
            cancel: s.cancel.child_token(),
            retry: Default::default(),
            progress: beacon.progress,
        });
    }
}

fn expire(b: &mut Book) {
    b.peers.retain(|_, p| {
        if p.slot.available_permits() != 0 && b.incoming.is_none() {
            p.routes.retain(|r| r.seen.elapsed() < FRESH);
        }
        !p.routes.is_empty() || p.slot.available_permits() == 0
    });
}

pub(super) async fn run(s: Arc<Session>, dir: PathBuf) {
    let mut pause = tokio::time::interval(Duration::from_secs(4));
    let service = async {
        loop {
            pause.tick().await;
            let result = listen(&s, &dir).await;
            if let Err(e) = result {
                s.book.lock().unwrap().error = e.to_string();
                (s.wake)();
            }
        }
    };
    tokio::select! { _ = s.cancel.cancelled() => {}, _ = service => {} }
}

async fn listen(s: &Arc<Session>, dir: &std::path::Path) -> Result<()> {
    let dir = dir.to_owned();
    let identity = Arc::new(
        tokio::task::spawn_blocking(move || {
            // A quick off/on can overlap the two sessions' first load.
            static LOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _lock = LOAD.lock().unwrap();
            Identity::load(&dir)
        })
        .await??,
    );
    let mut bindings = Bindings::default();
    let mut nics = Vec::new();
    s.book.lock().unwrap().identity = Some(identity.clone());
    let name: String = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .unwrap_or_else(|_| "MDM".into())
        .trim()
        .chars()
        .take(16)
        .collect();
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Windows reports an oversized UDP datagram as a socket error if the buffer is too small.
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            _ = async { tokio::select! { _ = tick.tick() => {}, _ = s.changed.notified() => {} } } => {
                nics = tokio::task::spawn_blocking(interfaces).await?;
                bindings.refresh(s, &identity, &name, &nics, PORT).await?;
            }
            packet = async {
                match &bindings.udp {
                    Some(socket) => socket.recv_from(&mut buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let (n, SocketAddr::V4(from)) = packet? && n <= 2048 {
                    observe(s, &identity.public, *from.ip(), &nics, &buf[..n]);
                }
            }
        }
    }
}

#[derive(Default)]
struct Bindings {
    udp: Option<UdpSocket>,
    listeners: BTreeMap<Ipv4Addr, Listener>,
}

impl Bindings {
    async fn refresh(
        &mut self,
        s: &Arc<Session>,
        identity: &Arc<Identity>,
        name: &str,
        nics: &[Interface],
        port: u16,
    ) -> Result<()> {
        let (open, busy) = {
            let mut b = s.book.lock().unwrap();
            let mut local = BTreeMap::<_, Vec<_>>::new();
            for n in nics {
                local.entry(n.subnet()).or_default().push(n.ip);
            }
            for ips in local.values_mut() {
                ips.sort();
                ips.dedup();
            }
            b.retain_routes(|r| {
                local
                    .get(&r.subnet())
                    .is_some_and(|ips| ips.contains(&r.local))
            });
            b.local_networks = local;
            expire(&mut b);
            (b.open.clone(), b.local_busy || b.incoming.is_some())
        };
        let active: Vec<_> = nics
            .iter()
            .filter(|n| open.contains(&n.subnet()))
            .copied()
            .collect();
        self.listeners.retain(|ip, l| {
            active.iter().any(|n| n.ip == *ip && l.nic.mask == n.mask) && !l.task.is_finished()
        });
        if active.is_empty() {
            self.udp = None;
        } else if self.udp.is_none() {
            self.udp = Some(UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).await?);
        }
        let data = serde_json::to_vec(&Beacon {
            mdm_lan: 2,
            name: name.to_owned(),
            public: STANDARD.encode(identity.public),
            legacy: identity.legacy.clone(),
            busy,
            progress: true,
        })?;
        let mut errors = Vec::new();
        for nic in active {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.listeners.entry(nic.ip)
            {
                match TcpListener::bind((nic.ip, port)).await {
                    Ok(tcp) => {
                        entry.insert(Listener {
                            nic,
                            task: tokio::spawn(accept(s.clone(), identity.clone(), nic, tcp)),
                        });
                    }
                    Err(e) => {
                        errors.push(format!("{}: {e}", nic.ip));
                        continue;
                    }
                }
            }
            // A settings change can arrive while a listener is being bound.
            let book = s.book.lock().unwrap();
            if book.open.contains(&nic.subnet())
                && let Ok(sender) = Sender::bind((nic.ip, 0))
                && sender.set_broadcast(true).is_ok()
                && sender.set_ttl(1).is_ok()
            {
                let _ = sender.send_to(&data, (nic.broadcast(), port));
            }
        }
        s.book.lock().unwrap().error = errors.join(", ");
        Ok(())
    }
}

struct Listener {
    nic: Interface,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept(s: Arc<Session>, identity: Arc<Identity>, nic: Interface, tcp: TcpListener) {
    while let Ok((stream, remote)) = tcp.accept().await {
        let SocketAddr::V4(remote) = remote else {
            continue;
        };
        if !nic.contains(*remote.ip()) {
            continue;
        }
        let allowed = s.accepts_at(nic.ip, *remote.ip());
        if allowed.is_empty() {
            continue;
        }
        let Ok(permit) = s.connections.clone().try_acquire_owned() else {
            continue;
        };
        let (s, identity) = (s.clone(), identity.clone());
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = s.cancel.cancelled() => {},
                _ = super::serve(&s, &identity, stream, allowed, |job, limit, updates| {
                    super::protocol::download(job, (s.proxy)(), limit, updates)
                }) => {},
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Lan};

    #[tokio::test]
    async fn subnets_have_independent_decisions_and_share_one_machine_slot() {
        let dir = tempfile::tempdir().unwrap();
        let lan = Lan::new(
            tokio::runtime::Handle::current(),
            dir.path().into(),
            mdm_engine::Proxy::default,
            || {},
        );
        let me = Arc::new(Identity::load(&dir.path().join("a")).unwrap());
        let helper = Identity::load(&dir.path().join("b")).unwrap();
        let id = fingerprint(&helper.public);
        assert_eq!(
            id,
            fingerprint(&Identity::load(&dir.path().join("b")).unwrap().public)
        );
        let s = Arc::new(crate::tests::session(me.clone(), &[]));
        *lan.current.lock().unwrap() = Some(s.clone());
        let nics = [
            Interface {
                ip: "192.168.3.1".parse().unwrap(),
                mask: u32::MAX << 9,
            },
            Interface {
                ip: "10.1.1.1".parse().unwrap(),
                mask: u32::MAX << 8,
            },
        ];
        let mut config = Config {
            enabled: true,
            networks: nics.iter().map(|n| n.subnet()).collect(),
            ..Default::default()
        };
        lan.configure(&config, false);
        let packet = serde_json::to_vec(&Beacon {
            mdm_lan: 2,
            name: "helper".into(),
            public: STANDARD.encode(helper.public),
            legacy: None,
            busy: false,
            progress: true,
        })
        .unwrap();
        for ip in ["192.168.2.20", "10.1.1.20", "10.20.1.1"] {
            observe(&s, &me.public, ip.parse().unwrap(), &nics, &packet);
        }
        let rows = lan.snapshot().rows;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].network.to_string(), "10.1.1.0");
        assert_eq!(
            (rows[1].network.to_string(), rows[1].prefix),
            ("192.168.2.0".into(), 23)
        );
        assert!(rows.iter().all(|r| r.enabled));
        let slow = &rows[1];
        let fast = &rows[0];
        let (_, lease) = s.reserve(&Default::default()).unwrap();
        assert_eq!(lease.route.key, slow.key);
        assert!(s.reserve(&Default::default()).is_none());
        // A new beacon must preserve the running lease's cancellation token.
        observe(&s, &me.public, slow.address, &nics, &packet);
        config.peers.insert(slow.key.clone(), false);
        let restored = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        lan.configure(&restored, false);
        assert!(lease.cancel.is_cancelled());
        drop(lease);
        let (_, other) = s.reserve(&Default::default()).unwrap();
        assert_eq!(other.route.key, fast.key);
        assert!(s.accepts_at(nics[0].ip, slow.address).is_empty());
        assert!(s.accepts_at(nics[0].ip, fast.address).is_empty());
        assert!(!s.accepts_at(nics[1].ip, fast.address).is_empty());
        assert!(
            s.admit(
                &id,
                nics[0].ip,
                slow.address,
                &"https://example.org/file".parse().unwrap()
            )
            .is_none()
        );
        let incoming = s
            .admit(
                &id,
                nics[1].ip,
                fast.address,
                &"https://example.org/file".parse().unwrap(),
            )
            .unwrap();
        config.peers.insert(slow.key.clone(), true);
        lan.configure(&config, false);
        assert!(!other.cancel.is_cancelled() && !incoming.stop.is_cancelled());
        config.peers.insert(fast.key.clone(), false);
        lan.configure(&config, false);
        assert!(other.cancel.is_cancelled() && incoming.stop.is_cancelled());
        drop((other, incoming));
        s.book.lock().unwrap().peers.clear();
        observe(&s, &me.public, "10.1.1.77".parse().unwrap(), &nics, &packet);
        assert_eq!(lan.snapshot().rows[0].key, fast.key);
        assert!(!lan.snapshot().rows[0].enabled);
        assert!(s.reserve(&Default::default()).is_none());
        // A saved decision also survives a fresh process with empty discovery state.
        let fresh = Arc::new(crate::tests::session(me.clone(), &[]));
        *lan.current.lock().unwrap() = Some(fresh.clone());
        lan.configure(&config, false);
        observe(&fresh, &me.public, fast.address, &nics, &packet);
        assert!(fresh.reserve(&Default::default()).is_none());
        config.peers.insert(fast.key.clone(), true);
        lan.configure(&config, false);
        assert!(fresh.reserve(&Default::default()).is_some());
        lan.configure(&Config::default(), false);
        assert!(fresh.cancel.is_cancelled());
        assert!(lan.snapshot().rows.is_empty());
    }

    #[tokio::test]
    async fn local_network_selection_filters_discovery_and_revokes_both_directions() {
        let dir = tempfile::tempdir().unwrap();
        let me = Arc::new(Identity::load(&dir.path().join("a")).unwrap());
        let peer = Identity::load(&dir.path().join("b")).unwrap();
        let s = Arc::new(crate::tests::session(me.clone(), &[]));
        let lan = Lan::new(
            tokio::runtime::Handle::current(),
            dir.path().into(),
            mdm_engine::Proxy::default,
            || {},
        );
        *lan.current.lock().unwrap() = Some(s.clone());
        let nics = [
            Interface {
                ip: "10.6.1.10".parse().unwrap(),
                mask: u32::MAX << 16,
            },
            Interface {
                ip: "10.22.1.10".parse().unwrap(),
                mask: u32::MAX << 16,
            },
        ];
        let (slow, fast) = ("10.6.1.20".parse().unwrap(), "10.22.1.20".parse().unwrap());
        let packet = serde_json::to_vec(&Beacon {
            mdm_lan: 2,
            name: "peer".into(),
            public: STANDARD.encode(peer.public),
            legacy: None,
            busy: false,
            progress: true,
        })
        .unwrap();
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        let scan = || {
            for ip in [slow, fast] {
                observe(&s, &me.public, ip, &nics, &packet);
            }
        };
        lan.configure(&config, false);
        scan();
        assert!(lan.snapshot().rows.is_empty());
        config.networks.insert(nics[1].subnet());
        lan.configure(&config, false);
        scan();
        let rows = lan.snapshot().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].address, fast);
        assert!(s.accepts_at(nics[0].ip, slow).is_empty());
        let (_, outgoing) = s.reserve(&Default::default()).unwrap();
        let incoming = s
            .admit(
                &fingerprint(&peer.public),
                nics[1].ip,
                fast,
                &"https://origin.example/file".parse().unwrap(),
            )
            .unwrap();
        config.networks.clear();
        config.networks.insert(nics[0].subnet());
        lan.configure(&config, false);
        scan();
        assert!(outgoing.cancel.is_cancelled() && incoming.stop.is_cancelled());
        assert!(s.accepts_at(nics[1].ip, fast).is_empty());
        assert_eq!(lan.snapshot().rows.len(), 1);
        assert_eq!(lan.snapshot().rows[0].address, slow);
        assert!(s.reserve(&Default::default()).is_none());
        drop((incoming, outgoing));
        assert_eq!(
            s.reserve(&Default::default()).unwrap().1.route.local,
            nics[0].ip
        );
    }

    #[tokio::test]
    async fn listeners_follow_open_subnets_even_before_any_download() {
        let dir = tempfile::tempdir().unwrap();
        let me = Arc::new(Identity::load(dir.path()).unwrap());
        let s = Arc::new(crate::tests::session(me.clone(), &[]));
        let nics = [
            Interface {
                ip: Ipv4Addr::LOCALHOST,
                mask: u32::MAX << 2,
            },
            Interface {
                ip: "10.6.1.7".parse().unwrap(),
                mask: u32::MAX << 16,
            },
        ];
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut bindings = Bindings::default();
        bindings
            .refresh(&s, &me, "device", &nics, port)
            .await
            .unwrap();
        assert_eq!(s.book.lock().unwrap().local_networks.len(), 2);
        assert!(bindings.udp.is_none() && bindings.listeners.is_empty());
        s.book.lock().unwrap().open.insert(nics[0].subnet());
        bindings
            .refresh(&s, &me, "device", &nics, port)
            .await
            .unwrap();
        assert!(bindings.udp.is_some());
        assert_eq!(
            bindings.listeners.keys().copied().collect::<Vec<_>>(),
            [Ipv4Addr::LOCALHOST]
        );
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.book.lock().unwrap().open.clear();
        bindings
            .refresh(&s, &me, "device", &nics, port)
            .await
            .unwrap();
        assert!(bindings.udp.is_none() && bindings.listeners.is_empty());
        tokio::task::yield_now().await;
        assert!(
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err()
        );
    }

    #[test]
    fn previous_machine_block_can_be_overridden_on_only_one_subnet() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("identity.json"), br#"{"cert":[1,2,3]}"#).unwrap();
        let id = Identity::load(dir.path()).unwrap();
        let old = fingerprint(&[1, 2, 3]);
        assert_eq!(id.legacy.as_deref(), Some(old.as_str()));
        let mut config: Config = serde_json::from_value(
            serde_json::json!({"enabled":true,"peers":{(old.clone()):false}}),
        )
        .unwrap();
        assert!(config.networks.is_empty());
        let key =
            super::super::route_key(&fingerprint(&id.public), "10.22.0.0".parse().unwrap(), 16);
        assert!(!super::super::route_enabled(
            &config.peers,
            &key,
            id.legacy.as_deref()
        ));
        config.peers.insert(key.clone(), true);
        assert!(super::super::route_enabled(
            &config.peers,
            &key,
            id.legacy.as_deref()
        ));
        let slow =
            super::super::route_key(&fingerprint(&id.public), "10.6.0.0".parse().unwrap(), 16);
        assert!(!super::super::route_enabled(
            &config.peers,
            &slow,
            id.legacy.as_deref()
        ));
        assert_eq!(Identity::load(dir.path()).unwrap().public, id.public);
    }
}
