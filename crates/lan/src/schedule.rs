//! Per-download peer selection and retry policy. Device slots and broken LAN routes are
//! shared across downloads. A site's failure and the measured piece sizes belong to this run.

use super::protocol::{DEADLINE, INITIAL_PIECE, Job, PIECE};
use super::transfer::{Failure, fetch_peer};
use super::{Endpoint, FRESH, Identity, Lan, Lease, Peer, Session, shareable};
use mdm_engine::download::{RangeProgress, RangeSource};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Clone, Debug, Default)]
pub(super) struct Backoff {
    failures: u8,
    until: Option<Instant>,
}

impl Backoff {
    fn ready(&self, now: Instant) -> bool {
        self.until.is_none_or(|end| now >= end)
    }

    fn failed(&mut self, now: Instant) {
        let seconds = (5u64 << self.failures).min(60);
        self.until = Some(now + Duration::from_secs(seconds));
        self.failures = (self.failures + 1).min(4);
    }
}

#[derive(Debug, Default)]
pub(super) struct TaskStats {
    // One measurement per device/subnet, and one origin failure budget per device.
    rates: BTreeMap<String, u64>,
    origins: BTreeMap<String, Backoff>,
}

fn piece_size(rate: Option<u64>) -> u64 {
    let Some(rate) = rate else {
        return INITIAL_PIECE;
    };
    let target = rate.saturating_mul(3);
    [256 << 10, 512 << 10, 1 << 20, INITIAL_PIECE, 4 << 20, PIECE]
        .into_iter()
        .min_by_key(|size| size.abs_diff(target))
        .unwrap()
}

impl Session {
    pub(super) fn reserve(&self, stats: &TaskStats) -> Option<(Arc<Identity>, Lease)> {
        let b = self.book.lock().unwrap();
        let identity = b.identity.clone()?;
        let now = Instant::now();
        let available = |r: &Endpoint| {
            r.enabled
                && !r.cancel.is_cancelled()
                && now.duration_since(r.seen) < FRESH
                && r.retry.ready(now)
        };
        let eligible = |id: &str, peer: &Peer| {
            stats.origins.get(id).is_none_or(|retry| retry.ready(now))
                && peer.routes.iter().any(available)
        };
        let machines = 1 + b
            .peers
            .iter()
            .filter(|(id, p)| {
                eligible(id, p)
                    && (p.slot.available_permits() == 0
                        || p.routes.iter().any(|r| available(r) && !r.busy))
            })
            .count();
        for (id, peer) in &b.peers {
            if !eligible(id, peer) {
                continue;
            }
            let Some(route) = peer.routes.iter().find(|r| available(r) && !r.busy) else {
                continue;
            };
            if let Ok(permit) = peer.slot.clone().try_acquire_owned() {
                return Some((
                    identity,
                    Lease {
                        id: id.clone(),
                        name: peer.name.clone(),
                        public: peer.public,
                        rate: stats.rates.get(&route.key).copied(),
                        machines,
                        route: route.clone(),
                        cancel: route.cancel.clone(),
                        _permit: permit,
                    },
                ));
            }
        }
        None
    }
}

#[derive(Debug)]
pub(super) struct DownloadHelpers {
    lan: Lan,
    stats: Mutex<TaskStats>,
}

impl DownloadHelpers {
    pub(super) fn new(lan: Lan) -> Self {
        Self {
            lan,
            stats: Mutex::default(),
        }
    }

    pub(super) async fn fetch(
        &self,
        mut job: Job,
        progress: &mut dyn RangeProgress,
        deadline: tokio::time::Instant,
    ) -> Option<Vec<u8>> {
        if !shareable(&job.url) {
            return None;
        }
        let s = self.lan.current.lock().unwrap().clone()?;
        for attempt in 0..2 {
            progress.requesting(None);
            if tokio::time::Instant::now() >= deadline || (attempt > 0 && progress.local_tail()) {
                break;
            }
            let (identity, lease) = s.reserve(&self.stats.lock().unwrap())?;
            let size = if lease.route.progress {
                piece_size(lease.rate)
            } else {
                INITIAL_PIECE
            };
            // A smaller replacement can take a prefix. The engine still owns the suffix.
            job.end =
                progress.limit_to(job.end.min(job.start.saturating_add(size)), lease.machines)?;
            job.progress = lease.route.progress;
            job.len().ok()?;
            let result = tokio::select! {
                biased;
                _ = lease.cancel.cancelled() => continue,
                result = tokio::time::timeout_at(deadline, fetch_peer(&identity, &lease, &job, progress)) =>
                    match result {
                        Ok(reply) => reply,
                        // The second peer inherited what was left of the first peer's budget.
                        Err(_) if attempt > 0 => return None,
                        Err(_) => Err(Failure::Route),
                    },
            };
            let now = Instant::now();
            let mut stats = self.stats.lock().unwrap();
            let mut book = s.book.lock().unwrap();
            if lease.cancel.is_cancelled() {
                continue;
            }
            let Some(peer) = book.peers.get_mut(&lease.id) else {
                continue;
            };
            let route = peer
                .routes
                .iter_mut()
                .find(|r| r.local == lease.route.local && r.socket == lease.route.socket);
            match result {
                Ok(reply) => {
                    if let Some(r) = route {
                        r.retry = Backoff::default();
                    }
                    for r in &mut peer.routes {
                        r.busy = false;
                    }
                    stats.origins.remove(&lease.id);
                    let rate = stats
                        .rates
                        .entry(lease.route.key.clone())
                        .or_insert(reply.rate);
                    *rate = rate.saturating_add(reply.rate) / 2;
                    return Some(reply.bytes);
                }
                Err(Failure::Busy) => {
                    // The next discovery update announces availability. A busy device is healthy.
                    for r in &mut peer.routes {
                        r.busy = true;
                    }
                }
                Err(Failure::Origin) => {
                    stats
                        .origins
                        .entry(lease.id.clone())
                        .or_default()
                        .failed(now);
                    // Probe with a smaller piece when the device becomes eligible again.
                    stats
                        .rates
                        .insert(lease.route.key.clone(), (job.end - job.start) / 6);
                }
                Err(Failure::Route) => {
                    if let Some(r) = route {
                        r.retry.failed(now);
                    }
                    stats
                        .rates
                        .insert(lease.route.key.clone(), (job.end - job.start) / 6);
                }
                Err(Failure::LocalTail) => return None,
            }
        }
        None
    }
}

impl RangeSource for DownloadHelpers {
    fn range<'a>(
        &'a self,
        url: &'a Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &'a str,
        progress: &'a mut dyn RangeProgress,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
        let job = Job {
            url: url.clone(),
            start,
            end,
            total,
            etag: etag.to_owned(),
            progress: false,
        };
        Box::pin(self.fetch(job, progress, tokio::time::Instant::now() + DEADLINE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_follow_three_seconds_of_work_and_failures_back_off_to_one_minute() {
        assert_eq!(piece_size(None), 2 << 20);
        for (rate, expected) in [
            (20_000, 256 << 10),
            (2_000_000, 4 << 20),
            (3_000_000, 8 << 20),
            (100_000_000, 8 << 20),
        ] {
            assert_eq!(piece_size(Some(rate)), expected);
        }
        let mut now = Instant::now();
        let mut retry = Backoff::default();
        for delay in [5, 10, 20, 40, 60, 60] {
            assert!(retry.ready(now));
            retry.failed(now);
            now += Duration::from_secs(delay);
            assert!(!retry.ready(now - Duration::from_millis(1)));
            assert!(retry.ready(now));
        }
    }
}
