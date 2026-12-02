use std::collections::{BTreeMap, BTreeSet};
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

use super::{
    Book, Endpoint, FRESH, Identity, LocalNetworks, PORT, Peer, Session, Subnet, fingerprint,
};

const SCAN_TICK: Duration = Duration::from_millis(125);
const SCAN_BATCH: usize = 64;
const RESCAN: Duration = Duration::from_secs(180);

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
    // The wildcard UDP listener needs the target to select the local interface for a
    // routed datagram. Addresses of peers still come exclusively from the socket.
    #[serde(skip_serializing_if = "Option::is_none")]
    direct: Option<Direct>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Direct {
    Probe(Ipv4Addr),
    Reply(Ipv4Addr),
}

impl Beacon {
    fn new(identity: &Identity, name: &str) -> Self {
        Self {
            mdm_lan: 2,
            name: name.to_owned(),
            public: STANDARD.encode(identity.public),
            legacy: identity.legacy.clone(),
            busy: false,
            progress: true,
            direct: None,
        }
    }

    fn send_direct(&mut self, sender: &Sender, message: Direct, port: u16) {
        let addr = match message {
            Direct::Probe(addr) | Direct::Reply(addr) => addr,
        };
        self.direct = Some(message);
        if let Ok(data) = serde_json::to_vec(self) {
            let _ = sender.send_to(&data, (addr, port));
        }
        self.direct = None;
    }
}

#[derive(Clone, Copy)]
pub(super) struct Interface {
    ip: Ipv4Addr,
    mask: u32,
}

impl Interface {
    fn subnet(self) -> Subnet {
        Subnet::cooperation(self.ip, self.mask.count_ones())
    }

    fn on_link(self) -> Subnet {
        Subnet::containing(self.ip, self.mask.count_ones())
    }

    fn broadcast(self) -> Option<Ipv4Addr> {
        (self.mask.count_ones() <= 30).then(|| self.on_link().broadcast())
    }
}

struct Sweep {
    cursor: u32,
    again: Instant,
}

impl Sweep {
    fn new() -> Self {
        Self {
            cursor: 0,
            again: Instant::now(),
        }
    }

    fn next(&mut self, nic: Interface, now: Instant) -> Option<Ipv4Addr> {
        if now < self.again {
            return None;
        }
        let [a, b, c, d] = nic.ip.octets();
        let scan = Subnet::containing(nic.ip, 16);
        while let Ok(offset) = u16::try_from(self.cursor) {
            self.cursor += 1;
            // Interleave all /24s so the first probes are spread across the /16.
            let [host, net] = offset.to_be_bytes();
            let addr = Ipv4Addr::new(a, b, c.wrapping_add(net), d.wrapping_add(host));
            if addr != nic.ip && Some(addr) != nic.broadcast() && scan.contains_host(addr) {
                return Some(addr);
            }
        }
        self.cursor = 0;
        self.again = now + RESCAN;
        None
    }
}

pub(super) fn interfaces() -> Vec<Interface> {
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
                if mask != 0 && mask.leading_ones() == mask.count_ones() {
                    out.push(Interface { ip: v.ip, mask });
                }
            }
        }
    }
    out
}

pub(super) fn network_addresses(nics: &[Interface]) -> LocalNetworks {
    let mut local = LocalNetworks::new();
    for n in nics {
        local.entry(n.subnet()).or_default().push(n.ip);
    }
    for ips in local.values_mut() {
        ips.sort();
        ips.dedup();
    }
    local
}

fn observe(
    s: &Session,
    own: &[u8],
    from: Ipv4Addr,
    nics: &[Interface],
    packet: &[u8],
) -> Option<Interface> {
    if nics.iter().any(|n| n.ip == from) {
        return None;
    }
    let beacon = serde_json::from_slice::<Beacon>(packet).ok()?;
    if beacon.mdm_lan != 2 || beacon.name.len() > 64 || beacon.public.len() != 44 {
        return None;
    }
    let public: [u8; 32] = STANDARD.decode(beacon.public).ok()?.try_into().ok()?;
    if public == own {
        return None;
    }
    let mut b = s.book.lock().unwrap();
    let nic = nics
        .iter()
        .filter(|n| {
            let scope = n.subnet();
            b.open.contains(&scope)
                && scope.contains_host(from)
                && match beacon.direct {
                    Some(Direct::Probe(to) | Direct::Reply(to)) => to == n.ip,
                    None => n.on_link().contains_host(from),
                }
        })
        .max_by_key(|n| n.mask)
        .copied()?;
    let id = fingerprint(&public);
    let Subnet { network, prefix } = nic.subnet();
    let key = super::route_key(&id, network, prefix);
    let legacy = beacon
        .legacy
        .filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()));
    if b.peers.len() >= 256 && !b.peers.contains_key(&id) {
        return None;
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
        r.direct |= beacon.direct.is_some();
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
            direct: beacon.direct.is_some(),
        });
    }
    matches!(beacon.direct, Some(Direct::Probe(_))).then_some(nic)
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
                {
                    let mut b = s.book.lock().unwrap();
                    b.error = e.to_string();
                    b.scanning.clear();
                }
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
    let mut beacon = Beacon::new(&identity, &name);
    let mut tick = tokio::time::interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sweep = tokio::time::interval(SCAN_TICK);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Windows reports an oversized UDP datagram as a socket error if the buffer is too small.
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            _ = async { tokio::select! { _ = tick.tick() => {}, _ = s.changed.notified() => {} } } => {
                nics = tokio::task::spawn_blocking(interfaces).await?;
                bindings.refresh(s, &identity, &mut beacon, &nics, PORT).await?;
            }
            _ = sweep.tick(), if !bindings.listeners.is_empty() => {
                bindings.scan(s, &mut beacon, PORT);
            }
            packet = async {
                match &bindings.udp {
                    Some(socket) => socket.recv_from(&mut buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if let (n, SocketAddr::V4(from)) = packet? && n <= 2048 {
                    bindings.receive(s, &identity, &mut beacon, *from.ip(), &nics, &buf[..n], PORT);
                }
            }
        }
    }
}

#[derive(Default)]
struct Bindings {
    udp: Option<UdpSocket>,
    listeners: BTreeMap<Ipv4Addr, Listener>,
    scan_next: usize,
}

impl Bindings {
    async fn refresh(
        &mut self,
        s: &Arc<Session>,
        identity: &Arc<Identity>,
        beacon: &mut Beacon,
        nics: &[Interface],
        port: u16,
    ) -> Result<()> {
        let (open, known) = {
            let mut b = s.book.lock().unwrap();
            let local = network_addresses(nics);
            b.retain_routes(|r| {
                local
                    .get(&r.subnet())
                    .is_some_and(|ips| ips.contains(&r.local))
            });
            b.local_networks = local;
            expire(&mut b);
            let mut known = BTreeMap::<_, BTreeSet<_>>::new();
            for r in b.peers.values().flat_map(|p| &p.routes) {
                if r.direct && r.seen.elapsed() < FRESH {
                    known.entry(r.local).or_default().insert(*r.socket.ip());
                }
            }
            beacon.busy = b.local_busy || b.incoming.is_some();
            (b.open.clone(), known)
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
        let data = serde_json::to_vec(beacon)?;
        let mut errors = Vec::new();
        for nic in active {
            if let std::collections::btree_map::Entry::Vacant(entry) = self.listeners.entry(nic.ip)
            {
                let sockets = async {
                    let tcp = TcpListener::bind((nic.ip, port)).await?;
                    let sender = Sender::bind((nic.ip, 0))?;
                    sender.set_nonblocking(true)?;
                    Ok::<_, std::io::Error>((tcp, sender))
                }
                .await;
                match sockets {
                    Ok((tcp, sender)) => {
                        entry.insert(Listener {
                            nic,
                            sender,
                            sweep: Sweep::new(),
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
            if !book.open.contains(&nic.subnet()) || s.cancel.is_cancelled() {
                continue;
            }
            if let Some(broadcast) = nic.broadcast()
                && let Ok(sender) = Sender::bind((nic.ip, 0))
                && sender.set_broadcast(true).is_ok()
                && sender.set_ttl(1).is_ok()
            {
                let _ = sender.send_to(&data, (broadcast, port));
            }
            // Refresh both sides of known unicast routes at the normal beacon interval.
            if let Some(addresses) = known.get(&nic.ip) {
                let sender = &self.listeners[&nic.ip].sender;
                for &addr in addresses {
                    beacon.send_direct(sender, Direct::Probe(addr), port);
                }
            }
        }
        let mut book = s.book.lock().unwrap();
        book.error = errors.join(", ");
        // A newly chosen subnet may still be waiting for the next refresh to bind.
        book.scanning.retain(|n| !open.contains(n));
        self.update_scanning(&mut book, Instant::now());
        Ok(())
    }

    fn scan(&mut self, s: &Session, beacon: &mut Beacon, port: u16) {
        let mut book = s.book.lock().unwrap();
        if s.cancel.is_cancelled() {
            return;
        }
        let now = Instant::now();
        beacon.busy = book.local_busy || book.incoming.is_some();
        let mut active: Vec<_> = self
            .listeners
            .values_mut()
            .filter(|l| book.open.contains(&l.nic.subnet()) && now >= l.sweep.again)
            .collect();
        if active.is_empty() {
            return;
        }
        for _ in 0..SCAN_BATCH {
            let i = self.scan_next % active.len();
            self.scan_next = self.scan_next.wrapping_add(1);
            let listener = &mut active[i];
            if let Some(addr) = listener.sweep.next(listener.nic, now) {
                beacon.send_direct(&listener.sender, Direct::Probe(addr), port);
            }
        }
        self.update_scanning(&mut book, now);
    }

    fn update_scanning(&self, book: &mut Book, now: Instant) {
        for listener in self.listeners.values() {
            book.scanning.remove(&listener.nic.subnet());
        }
        for listener in self.listeners.values() {
            let subnet = listener.nic.subnet();
            if now >= listener.sweep.again && book.open.contains(&subnet) {
                book.scanning.insert(subnet);
            }
        }
    }

    fn receive(
        &self,
        s: &Session,
        identity: &Identity,
        beacon: &mut Beacon,
        from: Ipv4Addr,
        nics: &[Interface],
        packet: &[u8],
        port: u16,
    ) {
        if let Some(nic) = observe(s, &identity.public, from, nics, packet)
            && let Some(listener) = self.listeners.get(&nic.ip)
        {
            let book = s.book.lock().unwrap();
            if book.open.contains(&nic.subnet()) && !s.cancel.is_cancelled() {
                beacon.busy = book.local_busy || book.incoming.is_some();
                beacon.send_direct(&listener.sender, Direct::Reply(from), port);
            }
        }
    }
}

struct Listener {
    nic: Interface,
    sender: Sender,
    sweep: Sweep,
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
        if !nic.subnet().contains_host(*remote.ip()) {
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

    #[test]
    fn a_narrow_mask_scans_the_whole_sixteen_and_can_start_again() {
        let nic = Interface {
            ip: "10.60.22.4".parse().unwrap(),
            mask: Subnet::mask(24),
        };
        assert_eq!(nic.subnet().to_string(), "10.60.0.0/16");
        assert_eq!(nic.broadcast().unwrap().to_string(), "10.60.22.255");
        let mut scan = Sweep::new();
        let now = Instant::now();
        let mut addresses = BTreeSet::new();
        for _ in 0..255 {
            let addr = scan.next(nic, now).unwrap();
            assert_eq!(addr.octets()[..2], [10, 60]);
            assert_eq!(addr.octets()[3], 4);
            assert!(addresses.insert(addr));
        }
        while let Some(addr) = scan.next(nic, now) {
            assert!(addresses.insert(addr));
        }
        assert_eq!(addresses.len(), 65_532); // /16 usable addresses, except our IP and broadcast.
        assert!(addresses.contains(&"10.60.240.127".parse().unwrap()));
        assert!(addresses.contains(&"10.60.23.255".parse().unwrap()));
        assert!(scan.next(nic, now + RESCAN / 2).is_none());
        assert_eq!(scan.next(nic, now + RESCAN), "10.60.23.4".parse().ok());
    }

    #[test]
    fn saved_subnets_and_device_blocks_follow_the_expanded_scope() {
        let config: Config = serde_json::from_value(serde_json::json!({
            "enabled": true,
            "networks": [
                {"network": "10.60.22.0", "prefix": 24},
                {"network": "10.60.36.0", "prefix": 23},
                {"network": "10.22.0.0", "prefix": 16}
            ],
            "peers": {
                "device@10.60.22.0/24": false,
                "device@10.60.36.0/23": true,
                "device@10.22.0.0/16": true,
                "other@10.60.0.0/16": true,
                "other@10.60.22.0/24": false,
                "legacy": false
            }
        }))
        .unwrap();
        assert_eq!(
            config
                .networks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.22.0.0/16", "10.60.0.0/16"]
        );
        assert_eq!(
            config.peers,
            [
                ("device@10.60.0.0/16".into(), false),
                ("device@10.22.0.0/16".into(), true),
                ("other@10.60.0.0/16".into(), true),
                ("legacy".into(), false)
            ]
            .into()
        );
        let saved = serde_json::to_string(&config).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&saved).unwrap(), config);
    }

    // These hosts allow binding any address in 127/8 without adding loopback aliases.
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn a_unicast_sweep_discovers_both_sides_and_allows_cross_subnet_tcp() {
        use crate::identity::Channel;
        use tokio::net::TcpSocket;
        use tokio::time::timeout;
        // Distinct loopback addresses make this deterministic without touching the real LAN.
        let a = Interface {
            ip: "127.0.22.4".parse().unwrap(),
            mask: Subnet::mask(24),
        };
        let b = Interface {
            ip: "127.0.37.4".parse().unwrap(),
            mask: Subnet::mask(24),
        };
        assert!(!a.on_link().contains_host(b.ip) && !b.on_link().contains_host(a.ip));
        let dir = tempfile::tempdir().unwrap();
        let a_id = Arc::new(Identity::load(&dir.path().join("a")).unwrap());
        let b_id = Arc::new(Identity::load(&dir.path().join("b")).unwrap());
        let a_session = Arc::new(crate::tests::session(a_id.clone(), &[]));
        let b_session = Arc::new(crate::tests::session(b_id.clone(), &[]));
        a_session.book.lock().unwrap().open.insert(a.subnet());
        b_session.book.lock().unwrap().open.insert(b.subnet());
        let a_udp = UdpSocket::bind((a.ip, 0)).await.unwrap();
        let port = a_udp.local_addr().unwrap().port();
        let b_udp = UdpSocket::bind((b.ip, port)).await.unwrap();
        let mut a_bindings = Bindings {
            udp: Some(a_udp),
            ..Default::default()
        };
        let mut b_bindings = Bindings {
            udp: Some(b_udp),
            ..Default::default()
        };
        let mut a_beacon = Beacon::new(&a_id, "a");
        let mut b_beacon = Beacon::new(&b_id, "b");
        a_bindings
            .refresh(&a_session, &a_id, &mut a_beacon, &[a], port)
            .await
            .unwrap();
        b_bindings
            .refresh(&b_session, &b_id, &mut b_beacon, &[b], port)
            .await
            .unwrap();

        // A target in another /16 or one aimed at a different local IP cannot register.
        let mut probe = Beacon::new(&a_id, "a");
        let sender_outside = "127.1.37.4".parse().unwrap();
        probe.direct = Some(Direct::Probe(b.ip));
        let packet = serde_json::to_vec(&probe).unwrap();
        assert!(observe(&b_session, &b_id.public, sender_outside, &[b], &packet).is_none());
        probe.direct = Some(Direct::Probe(a.ip));
        let packet = serde_json::to_vec(&probe).unwrap();
        assert!(observe(&b_session, &b_id.public, a.ip, &[b], &packet).is_none());
        assert!(b_session.book.lock().unwrap().peers.is_empty());

        a_bindings.scan(&a_session, &mut a_beacon, port);
        let mut packet = [0; 2048];
        let (n, from) = timeout(
            Duration::from_secs(2),
            b_bindings.udp.as_ref().unwrap().recv_from(&mut packet),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(from.ip(), a.ip);
        b_bindings.receive(
            &b_session,
            &b_id,
            &mut b_beacon,
            a.ip,
            &[b],
            &packet[..n],
            port,
        );
        let (n, from) = timeout(
            Duration::from_secs(2),
            a_bindings.udp.as_ref().unwrap().recv_from(&mut packet),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(from.ip(), b.ip);
        a_bindings.receive(
            &a_session,
            &a_id,
            &mut a_beacon,
            b.ip,
            &[a],
            &packet[..n],
            port,
        );
        assert_eq!(
            a_session.accepts_at(a.ip, b.ip),
            [fingerprint(&b_id.public)].into()
        );
        assert_eq!(
            b_session.accepts_at(b.ip, a.ip),
            [fingerprint(&a_id.public)].into()
        );
        let (_, lease) = a_session.reserve(&Default::default()).unwrap();
        assert_eq!(lease.route.local, a.ip);
        assert_eq!(lease.route.subnet(), a.subnet());
        assert_eq!(*lease.route.socket.ip(), b.ip);

        // Use the production TCP listener to authenticate exactly the route discovered above.
        let client = TcpSocket::new_v4().unwrap();
        client.bind((a.ip, 0).into()).unwrap();
        let stream = timeout(Duration::from_secs(2), client.connect((b.ip, port).into()))
            .await
            .unwrap()
            .unwrap();
        let channel = timeout(
            Duration::from_secs(2),
            Channel::open(stream, a_id.handshake(Some(&b_id.public)).unwrap(), |key| {
                key == b_id.public
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(channel.peer(), &b_id.public);
    }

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
        let packet = serde_json::to_vec(&Beacon::new(&helper, "helper")).unwrap();
        for ip in ["192.168.2.20", "10.1.1.20", "10.20.1.1"] {
            assert!(observe(&s, &me.public, ip.parse().unwrap(), &nics, &packet).is_none());
        }
        let rows = lan.snapshot().rows;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].network.to_string(), "10.1.0.0");
        assert_eq!(
            (rows[1].network.to_string(), rows[1].prefix),
            ("192.168.0.0".into(), 16)
        );
        assert!(rows.iter().all(|r| r.enabled));
        let slow = &rows[1];
        let fast = &rows[0];
        let (_, lease) = s.reserve(&Default::default()).unwrap();
        assert_eq!(lease.route.key, slow.key);
        assert!(s.reserve(&Default::default()).is_none());
        // A new beacon must preserve the running lease's cancellation token.
        let _ = observe(&s, &me.public, slow.address, &nics, &packet);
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
        let _ = observe(&s, &me.public, "10.1.1.77".parse().unwrap(), &nics, &packet);
        assert_eq!(lan.snapshot().rows[0].key, fast.key);
        assert!(!lan.snapshot().rows[0].enabled);
        assert!(s.reserve(&Default::default()).is_none());
        // A saved decision also survives a fresh process with empty discovery state.
        let fresh = Arc::new(crate::tests::session(me.clone(), &[]));
        *lan.current.lock().unwrap() = Some(fresh.clone());
        lan.configure(&config, false);
        let _ = observe(&fresh, &me.public, fast.address, &nics, &packet);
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
        let packet = serde_json::to_vec(&Beacon::new(&peer, "peer")).unwrap();
        let mut config = Config {
            enabled: true,
            ..Default::default()
        };
        let scan = || {
            for ip in [slow, fast] {
                let _ = observe(&s, &me.public, ip, &nics, &packet);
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
        let mut beacon = Beacon::new(&me, "device");
        bindings
            .refresh(&s, &me, &mut beacon, &nics, port)
            .await
            .unwrap();
        assert_eq!(s.book.lock().unwrap().local_networks.len(), 2);
        assert!(bindings.udp.is_none() && bindings.listeners.is_empty());
        s.book.lock().unwrap().open.insert(nics[0].subnet());
        bindings
            .refresh(&s, &me, &mut beacon, &nics, port)
            .await
            .unwrap();
        assert!(bindings.udp.is_some());
        assert_eq!(
            bindings.listeners.keys().copied().collect::<Vec<_>>(),
            [Ipv4Addr::LOCALHOST]
        );
        assert_eq!(s.book.lock().unwrap().scanning, [nics[0].subnet()].into());
        // Finish the whole sweep with no peers. Waiting to rescan is not an active scan.
        bindings
            .listeners
            .get_mut(&nics[0].ip)
            .unwrap()
            .sweep
            .cursor = 1 << 16;
        bindings.scan(&s, &mut beacon, port);
        assert!(s.book.lock().unwrap().scanning.is_empty());
        tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.book.lock().unwrap().open.clear();
        bindings
            .refresh(&s, &me, &mut beacon, &nics, port)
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
