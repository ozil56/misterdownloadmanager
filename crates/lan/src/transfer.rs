//! Encrypted messages for one range. Legacy peers understand BUSY and READY. A progress-aware
//! helper accepts the job immediately, reports increasing origin byte counts, then sends READY
//! only after all the usual origin checks pass. Payload frames have the same format on both.

use super::identity::{self, Channel, Identity, fingerprint};
use super::protocol::{ByteUpdates, DEADLINE, Job};
use super::{Lease, Session};
use anyhow::{Result, ensure};
use mdm_engine::download::{LanPeer, RangeProgress};
use mdm_engine::limiter::Limiter;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout, timeout_at};

const BUSY: u8 = 0;
const READY: u8 = 1;
const ACCEPTED: u8 = 2;
const PROGRESS: u8 = 3;
const ORIGIN_FAILED: u8 = 4;
const CONNECT: Duration = Duration::from_secs(4);
const FIRST_BYTE: Duration = Duration::from_secs(12);
const IDLE: Duration = Duration::from_secs(8);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Busy,
    Route,
    Origin,
    LocalTail,
}

impl From<anyhow::Error> for Failure {
    fn from(_: anyhow::Error) -> Self {
        Self::Route
    }
}

#[derive(Debug)]
pub(super) struct Reply {
    pub bytes: Vec<u8>,
    pub rate: u64,
}

pub(super) async fn fetch_peer(
    identity: &Identity,
    peer: &Lease,
    job: &Job,
    progress: &mut dyn RangeProgress,
) -> Result<Reply, Failure> {
    let n = job.len()?;
    let json = serde_json::to_vec(job).map_err(|_| Failure::Route)?;
    if json.len() > 8192 {
        return Err(Failure::Route);
    }
    let connect_by = Instant::now() + CONNECT;
    let mut channel = timeout_at(connect_by, async {
        let sock = TcpSocket::new_v4()?;
        sock.bind((peer.route.local, 0).into())?;
        let mut channel = Channel::open(
            sock.connect(peer.route.socket.into()).await?,
            identity.handshake(Some(&peer.public))?,
            |key| key == peer.public,
        )
        .await?;
        channel.send(&json).await?;
        Ok::<_, anyhow::Error>(channel)
    })
    .await
    .map_err(|_| Failure::Route)??;
    progress.requesting(Some(LanPeer {
        name: peer.name.clone(),
        address: *peer.route.socket.ip(),
    }));
    if job.progress {
        match timeout_at(connect_by, channel.receive(1))
            .await
            .map_err(|_| Failure::Route)??
            .as_slice()
        {
            [ACCEPTED] => {}
            [BUSY] => return Err(Failure::Busy),
            _ => return Err(Failure::Route),
        }
    }

    let started = Instant::now();
    let mut last = started;
    let mut first = None;
    let mut received = 0;
    loop {
        let gap = if !job.progress {
            DEADLINE
        } else if received == 0 {
            FIRST_BYTE
        } else {
            IDLE
        };
        // Keep the same frame read alive when checking the tail: read_exact can be partway
        // through an encrypted frame. Only actual origin bytes renew the idle deadline.
        let read = timeout_at(last + gap, channel.receive(9));
        tokio::pin!(read);
        let frame = loop {
            tokio::select! {
                biased;
                result = &mut read => break result.map_err(|_| if job.progress { Failure::Origin } else { Failure::Route })??,
                _ = sleep(Duration::from_millis(500)), if job.progress => {
                    let rate = if received > 0 { bytes_per_second(received, started.elapsed()) } else { peer.rate.unwrap_or(0) };
                    if progress.prefer_local(received, last.elapsed(), rate) { return Err(Failure::LocalTail); }
                }
            }
        };
        match frame.as_slice() {
            [READY] => break,
            [BUSY] => return Err(Failure::Busy),
            [ORIGIN_FAILED] if job.progress => return Err(Failure::Origin),
            [PROGRESS, count @ ..] if job.progress && count.len() == 8 => {
                let count = u64::from_be_bytes(count.try_into().unwrap());
                if count <= received || count > n as u64 {
                    return Err(Failure::Route);
                }
                received = count;
                last = Instant::now();
                first.get_or_insert((count, last));
            }
            _ => return Err(Failure::Route),
        }
    }
    let mut bytes = Vec::with_capacity(n);
    while bytes.len() < n {
        let frame = timeout(
            IDLE,
            channel.receive((n - bytes.len()).min(identity::CHUNK)),
        )
        .await
        .map_err(|_| Failure::Route)??;
        if frame.is_empty() {
            return Err(Failure::Route);
        }
        bytes.extend_from_slice(&frame);
    }
    // Exclude connection/first-byte time if enough of the response followed the first sample.
    let (count, elapsed) = first
        .filter(|(count, at)| {
            n as u64 - count >= (n as u64 / 2).max(1) && at.elapsed() >= Duration::from_millis(100)
        })
        .map_or((n as u64, started.elapsed()), |(count, at)| {
            (n as u64 - count, at.elapsed())
        });
    Ok(Reply {
        bytes,
        rate: bytes_per_second(count, elapsed),
    })
}

fn bytes_per_second(count: u64, elapsed: Duration) -> u64 {
    (count as f64 / elapsed.as_secs_f64().max(0.001)) as u64
}

pub(super) async fn serve<F: Future<Output = Result<Vec<u8>>> + Send>(
    s: &Session,
    identity: &Identity,
    stream: TcpStream,
    allowed: HashSet<String>,
    get: impl FnOnce(Job, Arc<Limiter>, ByteUpdates) -> F,
) -> Result<()> {
    let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
        (stream.local_addr()?, stream.peer_addr()?)
    else {
        anyhow::bail!("expected IPv4");
    };
    let (mut channel, job) = timeout(CONNECT, async {
        let mut channel = Channel::open(stream, identity.handshake(None)?, |key| {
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
        channel.send(&[BUSY]).await?;
        return Ok(());
    };
    let modern = job.progress;
    let expected = job.len()?;
    timeout(DEADLINE, async {
        if modern {
            channel.send(&[ACCEPTED]).await?;
        }
        let (tx, mut rx) = watch::channel(0u64);
        let source = get(job, s.rate.clone(), modern.then_some(tx));
        tokio::pin!(source);
        let mut unexpected = [0u8; 1];
        let bytes = loop {
            tokio::select! {
                biased;
                _ = active.stop.cancelled() => {
                    channel.send(&[BUSY]).await?;
                    return Ok(());
                }
                _ = channel.socket.read(&mut unexpected) => return Ok(()),
                result = &mut source => match result {
                    Ok(data) if data.len() == expected => break data,
                    _ => {
                        if modern { channel.send(&[ORIGIN_FAILED]).await?; }
                        return Ok(());
                    }
                },
                Ok(()) = rx.changed(), if modern => {
                    let count = *rx.borrow_and_update();
                    ensure!(count <= expected as u64);
                    let mut msg = [PROGRESS; 9];
                    msg[1..].copy_from_slice(&count.to_be_bytes());
                    channel.send(&msg).await?;
                }
            }
        };
        let send = async {
            channel.send(&[READY]).await?;
            for chunk in bytes.chunks(identity::CHUNK) {
                channel.send(chunk).await?;
            }
            channel.socket.shutdown().await?;
            Ok(())
        };
        tokio::select! {
            _ = active.stop.cancelled() => Ok(()),
            result = send => result,
        }
    })
    .await?
}
