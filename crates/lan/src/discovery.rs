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
    cert: String,
    busy: bool,
}

#[derive(Clone, Copy)]
struct Interface {
    ip: Ipv4Addr,
    mask: u32,
}

impl Interface {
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
    if nics.iter().any(|n| n.ip == from) {
        return;
    }
    let Ok(beacon) = serde_json::from_slice::<Beacon>(packet) else {
        return;
    };
    if beacon.mdm_lan != 1 || beacon.name.len() > 64 || beacon.cert.len() > 1600 {
        return;
    }
    let Ok(cert) = STANDARD.decode(beacon.cert) else {
        return;
    };
    if cert.is_empty() || cert == own {
        return;
    }
    let id = fingerprint(&cert);
    let mut b = s.book.lock().unwrap();
    if b.peers.len() >= 256 && !b.peers.contains_key(&id) && !b.decisions.contains_key(&id) {
        return;
    }
    let name: String = beacon
        .name
        .chars()
        .filter(|c| c.is_alphanumeric() || " ._-".contains(*c))
        .collect();
    let p = b.peers.entry(id).or_insert_with(|| Peer {
        name: String::new(),
        cert,
        routes: Vec::new(),
        slot: Arc::new(Semaphore::new(1)),
        cancel: s.cancel.child_token(),
        retry: None,
    });
    p.name = name;
    let route = Endpoint {
        local: nic.ip,
        socket: std::net::SocketAddrV4::new(from, PORT),
        network: nic.network(),
        prefix: nic.mask.count_ones(),
        seen: Instant::now(),
        busy: beacon.busy,
    };
    if let Some(old) = p.routes.iter_mut().find(|r| *r.socket.ip() == from) {
        *old = route;
    } else if p.routes.len() < 16 {
        p.routes.push(route);
    }
}

fn expire(b: &mut Book) {
    b.peers.retain(|_, p| {
        p.routes.retain(|r| r.seen.elapsed() < FRESH);
        !p.routes.is_empty() || p.slot.available_permits() == 0 || b.incoming.is_some()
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
    let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, PORT)).await?;
    let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)).await?;
    let mut nics = Vec::new();
    {
        let mut b = s.book.lock().unwrap();
        b.identity = Some(identity.clone());
        b.error.clear();
    }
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
            _ = tick.tick() => {
                nics = tokio::task::spawn_blocking(interfaces).await?;
                let busy = {
                    let mut b = s.book.lock().unwrap();
                    expire(&mut b);
                    b.local_busy || b.incoming.is_some()
                };
                let data = serde_json::to_vec(&Beacon {
                    mdm_lan: 1,
                    name: name.clone(),
                    cert: STANDARD.encode(&identity.cert),
                    busy,
                })?;
                for nic in &nics {
                    if let Ok(sender) = Sender::bind((nic.ip, 0))
                        && sender.set_broadcast(true).is_ok()
                        && sender.set_ttl(1).is_ok()
                    {
                        let _ = sender.send_to(&data, (nic.broadcast(), PORT));
                    }
                }
            }
            packet = udp.recv_from(&mut buf) => {
                if let (n, SocketAddr::V4(from)) = packet? && n <= 2048 {
                    observe(s, &identity.cert, *from.ip(), &nics, &buf[..n]);
                }
            }
            conn = tcp.accept() => {
                let (stream, remote) = conn?;
                let SocketAddr::V4(remote) = remote else { continue; };
                let local = stream.local_addr()?.ip();
                if !nics.iter().any(|n| local == n.ip && n.contains(*remote.ip())) {
                    continue;
                }
                let approved = s.approved_at(*remote.ip());
                if approved.is_empty() { continue; }
                let Ok(permit) = s.connections.clone().try_acquire_owned() else { continue; };
                let (s, identity) = (s.clone(), identity.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    tokio::select! {
                        _ = s.cancel.cancelled() => {},
                        _ = super::serve(&s, &identity, stream, approved, super::protocol::download) => {},
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Lan};

    #[tokio::test]
    async fn rediscovery_keeps_one_slot_and_one_decision_across_subnets() {
        let dir = tempfile::tempdir().unwrap();
        let lan = Lan::new(
            tokio::runtime::Handle::current(),
            dir.path().into(),
            |_| true,
            || {},
        );
        let me = Arc::new(Identity::load(&dir.path().join("a")).unwrap());
        let helper = Identity::load(&dir.path().join("b")).unwrap();
        let id = fingerprint(&helper.cert);
        assert_eq!(
            id,
            fingerprint(&Identity::load(&dir.path().join("b")).unwrap().cert)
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
        let packet = serde_json::to_vec(&Beacon {
            mdm_lan: 1,
            name: "helper".into(),
            cert: STANDARD.encode(&helper.cert),
            busy: false,
        })
        .unwrap();
        for ip in ["192.168.2.20", "10.1.1.20", "10.20.1.1"] {
            observe(&s, &me.cert, ip.parse().unwrap(), &nics, &packet);
        }
        let rows = lan.snapshot().rows;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].network.to_string(), "10.1.1.0");
        assert_eq!(
            (rows[1].network.to_string(), rows[1].prefix),
            ("192.168.2.0".into(), 23)
        );
        assert!(s.reserve().is_none());
        let mut config = Config {
            enabled: true,
            ..Config::default()
        };
        config.peers.insert(id.clone(), true);
        lan.configure(&config, false);
        let (_, lease) = s.reserve().unwrap();
        assert!(s.reserve().is_none());
        config.peers.insert(id.clone(), false);
        let restored: Config =
            serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
        lan.configure(&restored, false);
        assert!(lease.cancel.is_cancelled());
        drop(lease);
        s.book.lock().unwrap().peers.clear();
        observe(&s, &me.cert, "10.1.1.77".parse().unwrap(), &nics, &packet);
        assert_eq!(lan.snapshot().rows[0].id, id);
        assert!(s.reserve().is_none());
        config.peers.insert(id, true);
        lan.configure(&config, false);
        assert!(s.reserve().is_some());
        lan.configure(&Config::default(), false);
        assert!(s.cancel.is_cancelled());
        assert!(lan.snapshot().rows.is_empty());
    }
}
