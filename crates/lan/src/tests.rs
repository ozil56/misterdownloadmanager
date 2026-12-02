use super::protocol::Job;
use super::transfer::fetch_peer;
use super::*;
use mdm_engine::download::{LanPeer, RangeProgress};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

// Standalone wire tests have no engine planner or competing local worker.
struct Direct;
impl RangeProgress for Direct {
    fn requesting(&mut self, _: Option<LanPeer>) {}
    fn limit_to(&mut self, end: u64, _: usize) -> Option<u64> {
        Some(end)
    }
    fn local_tail(&self) -> bool {
        false
    }
    fn prefer_local(&self, _: u64, _: Duration, _: u64) -> bool {
        false
    }
}

fn identity() -> Arc<Identity> {
    Arc::new(Identity::load(tempfile::tempdir().unwrap().path()).unwrap())
}

pub(super) fn session(identity: Arc<Identity>, peers: &[Arc<Identity>]) -> Session {
    let mut book = Book {
        identity: Some(identity),
        ..Default::default()
    };
    for peer in peers {
        let id = fingerprint(&peer.public);
        let key = route_key(&id, Ipv4Addr::LOCALHOST, 8);
        book.peers.insert(
            id,
            Peer {
                name: "helper".into(),
                public: peer.public,
                legacy: None,
                routes: vec![Endpoint {
                    local: Ipv4Addr::LOCALHOST,
                    socket: SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT),
                    network: Ipv4Addr::LOCALHOST,
                    prefix: 8,
                    seen: Instant::now(),
                    busy: false,
                    enabled: true,
                    key,
                    cancel: CancellationToken::new(),
                    retry: Default::default(),
                    progress: true,
                    direct: false,
                }],
                slot: Arc::new(Semaphore::new(1)),
            },
        );
    }
    Session {
        proxy: mdm_engine::Proxy::default,
        rate: Arc::new(mdm_engine::limiter::Limiter::new(None)),
        book: Mutex::new(book),
        cancel: CancellationToken::new(),
        changed: Default::default(),
        connections: Arc::new(Semaphore::new(4)),
        wake: Arc::new(|| {}),
    }
}

fn job(start: u64, end: u64) -> Job {
    Job {
        url: Url::parse("http://files.example.org/archive").unwrap(),
        start,
        end,
        total: 8,
        progress: true,
        etag: "\"v1\"".into(),
    }
}

async fn origin(reply: Vec<u8>, expected: &str) -> std::net::SocketAddr {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected = expected.to_owned();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line.to_ascii_lowercase());
        }
        assert!(headers.contains(&format!("range: bytes={expected}\r\n")));
        assert!(headers.contains("if-range: \"v1\"\r\n"));
        stream.write_all(&reply).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    addr
}

async fn transfer(
    helper: &Session,
    id: &Identity,
    lease: &mut Lease,
    coordinator: &Identity,
    job: &Job,
    data: &[u8],
) -> Vec<u8> {
    let range = format!("{}-{}", job.start, job.end - 1);
    let mut reply = format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {range}/8\r\nETag: \"v1\"\r\nContent-Length: {}\r\n\r\n",data.len()).into_bytes();
    reply.extend_from_slice(data);
    let origin = origin(reply, &range).await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    lease
        .route
        .socket
        .set_port(listener.local_addr().unwrap().port());
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            helper,
            id,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |job, limit, updates| async move {
                protocol::download_at(&job, &[origin], &limit, updates).await
            },
        )
        .await
    };
    let mut progress = Direct;
    let (result, data) = tokio::join!(server, fetch_peer(coordinator, lease, job, &mut progress));
    result.unwrap();
    data.unwrap().bytes
}

#[tokio::test]
async fn two_helpers_fetch_disjoint_http_ranges_and_can_reverse_roles() {
    let (a, b, c) = (identity(), identity(), identity());
    let sa = session(a.clone(), &[b.clone(), c.clone()]);
    let sb = session(b.clone(), std::slice::from_ref(&a));
    let sc = session(c.clone(), std::slice::from_ref(&a));
    let (_, first) = sa.reserve(&Default::default()).unwrap();
    let (_, second) = sa.reserve(&Default::default()).unwrap();
    assert!(sa.reserve(&Default::default()).is_none());
    let (mut lb, mut lc) = if first.id == fingerprint(&b.public) {
        (first, second)
    } else {
        (second, first)
    };
    let (left, right) = (job(0, 4), job(4, 8));
    let (one, two) = tokio::join!(
        transfer(&sb, &b, &mut lb, &a, &left, b"abcd"),
        transfer(&sc, &c, &mut lc, &a, &right, b"efgh")
    );
    assert_eq!([one, two].concat(), b"abcdefgh");
    assert!(sb.book.lock().unwrap().assistance.is_some());
    assert!(sc.book.lock().unwrap().assistance.is_some());
    drop((lb, lc));
    let (_, mut reverse) = sb.reserve(&Default::default()).unwrap();
    assert_eq!(
        transfer(&sa, &a, &mut reverse, &b, &left, b"abcd").await,
        b"abcd"
    );
}

#[test]
fn racing_coordinators_local_work_and_revocation() {
    let (a, b, c) = (identity(), identity(), identity());
    let helper = session(b, &[a.clone(), c.clone()]);
    let (a, c) = (fingerprint(&a.public), fingerprint(&c.public));
    let origin: Url = "https://origin.example/file".parse().unwrap();
    let barrier = std::sync::Barrier::new(2);
    let compete = |id: &str| {
        barrier.wait();
        let slot = helper.admit(id, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin);
        barrier.wait();
        usize::from(slot.is_some())
    };
    std::thread::scope(|scope| {
        let second = scope.spawn(|| compete(&c));
        assert_eq!(compete(&a) + second.join().unwrap(), 1);
    });
    let active = helper
        .admit(&a, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin)
        .unwrap();
    assert!(
        helper
            .admit(&c, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin,)
            .is_none()
    );
    helper.book.lock().unwrap().set_busy(true);
    assert!(active.stop.is_cancelled());
    drop(active);
    assert!(
        helper
            .admit(&c, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin,)
            .is_none()
    );
    helper.book.lock().unwrap().set_busy(false);
    assert!(
        helper
            .admit(&c, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin,)
            .is_some()
    );
    helper
        .book
        .lock()
        .unwrap()
        .peers
        .get_mut(&a)
        .unwrap()
        .routes[0]
        .enabled = false;
    assert!(
        helper
            .admit(&a, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, &origin,)
            .is_none()
    );
}

#[tokio::test]
async fn aborting_a_live_request_releases_the_helper() {
    let (a, b) = (identity(), identity());
    let helper = session(b.clone(), std::slice::from_ref(&a));
    let coordinator = session(a.clone(), std::slice::from_ref(&b));
    let (_, mut lease) = coordinator.reserve(&Default::default()).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    lease
        .route
        .socket
        .set_port(listener.local_addr().unwrap().port());
    let (admitted, ready) = tokio::sync::oneshot::channel();
    let notified = Mutex::new(Some(admitted));
    let client = tokio::spawn(async move { fetch_peer(&a, &lease, &job(0, 4), &mut Direct).await });
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            &helper,
            &b,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _, _| async {
                notified.lock().unwrap().take().unwrap().send(()).unwrap();
                std::future::pending().await
            },
        )
        .await
    };
    let cancel = async {
        ready.await.unwrap();
        client.abort();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, cancel)
    })
    .await
    .unwrap();
    result.unwrap();
    assert!(helper.book.lock().unwrap().incoming.is_none());
}

#[tokio::test]
async fn a_different_device_key_at_a_discovered_address_is_rejected() {
    let (a, b, other) = (identity(), identity(), identity());
    let helper = session(other.clone(), std::slice::from_ref(&a));
    let coordinator = session(a.clone(), std::slice::from_ref(&b));
    let (_, mut lease) = coordinator.reserve(&Default::default()).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    lease
        .route
        .socket
        .set_port(listener.local_addr().unwrap().port());
    let (rejected, reply) = tokio::join!(
        async {
            let (stream, _) = listener.accept().await.unwrap();
            serve(
                &helper,
                &other,
                stream,
                helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                |_, _, _| async { panic!("untrusted peer") },
            )
            .await
        },
        async { fetch_peer(&a, &lease, &job(0, 4), &mut Direct).await }
    );
    assert!(rejected.is_err() && reply.is_err());
    assert!(helper.book.lock().unwrap().assistance.is_none());
}

#[tokio::test]
async fn a_helper_refuses_changed_misplaced_or_truncated_bytes() {
    for (status, etag, range, data) in [
        ("200 OK", "v1", "0-3/8", "abcd"),
        ("206 Partial Content", "v2", "0-3/8", "abcd"),
        ("206 Partial Content", "v1", "4-7/8", "abcd"),
        ("206 Partial Content", "v1", "0-3/9", "abcd"),
        ("206 Partial Content", "v1", "0-3/8", "abc"),
        ("206 Partial Content", "v1", "0-3/8", "abcde"),
    ] {
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Range: bytes {range}\r\nETag: \"{etag}\"\r\nConnection: close\r\n\r\n{data}"
        );
        let addr = origin(reply.into_bytes(), "0-3").await;
        assert!(
            protocol::download_at(
                &job(0, 4),
                &[addr],
                &mdm_engine::limiter::Limiter::new(None),
                None
            )
            .await
            .is_err()
        );
    }
}

#[test]
fn private_links_and_unbounded_jobs_stay_local() {
    for url in [
        "http://127.0.0.1/f",
        "http://192.168.1.2/f",
        "http://[::1]/f",
        "http://169.254.169.254/f",
        "https://user:pass@host.example/f",
        "http://host.example:8080/f",
    ] {
        assert!(!shareable(&Url::parse(url).unwrap()));
    }
    let mut signed = job(0, 4);
    signed
        .url
        .set_query(Some("utm_source=download&signature=test%2Bvalue"));
    assert!(signed.len().is_ok());
    assert!(job(2, 1).len().is_err());
    let mut j = job(0, 8);
    j.total = PIECE + 1;
    j.end = j.total;
    assert!(j.len().is_err());
    j.end = 4;
    j.etag = "W/\"weak\"".into();
    assert!(j.len().is_err());
}

#[derive(Debug)]
struct FixtureOrigin(DownloadHelpers, std::sync::atomic::AtomicUsize);
impl RangeSource for FixtureOrigin {
    fn range<'a>(
        &'a self,
        url: &'a Url,
        start: u64,
        end: u64,
        total: u64,
        etag: &'a str,
        progress: &'a mut dyn RangeProgress,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let mut public = Url::parse("http://files.example.org/").unwrap();
            public.set_path(url.path());
            let data = self
                .0
                .range(&public, start, end, total, etag, progress)
                .await?;
            self.1
                .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
            Some(data)
        })
    }
}

// Run a desktop download through the real coordinator and two encrypted helper connections.
// Only discovery and the public origin's address are supplied by the loopback fixture.
#[tokio::test]
async fn engine_assembles_adaptive_ranges_from_two_rate_limited_helpers() {
    use mdm_engine::{Destination, Download, Options, Request};
    use mdm_labserver::{Config as LabConfig, Faults, LabServer, content};

    let origin = LabServer::start(LabConfig {
        faults: Faults::parse("rate=2500000&latency_ms=150").unwrap(),
        ..LabConfig::default()
    })
    .await
    .unwrap();
    let (a, b, c) = (identity(), identity(), identity());
    let coordinator = Arc::new(session(a.clone(), &[b.clone(), c.clone()]));
    let dir = tempfile::tempdir().unwrap();
    let lan = Lan::new(
        tokio::runtime::Handle::current(),
        dir.path().into(),
        mdm_engine::Proxy::default,
        || {},
    );
    *lan.current.lock().unwrap() = Some(coordinator.clone());
    let offered = Arc::new(Mutex::new(BTreeMap::<String, Vec<(u64, u64)>>::new()));
    let mut helpers = Vec::new();
    let mut listeners = tokio::task::JoinSet::new();
    for (identity, name) in [(b, "MDM-B"), (c, "MDM-C")] {
        let helper = Arc::new(session(identity.clone(), std::slice::from_ref(&a)));
        helpers.push(helper.clone());
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        {
            let mut book = coordinator.book.lock().unwrap();
            let peer = book.peers.get_mut(&fingerprint(&identity.public)).unwrap();
            peer.name = name.into();
            peer.routes[0]
                .socket
                .set_port(tcp.local_addr().unwrap().port());
        }
        let source = origin.addr();
        let ranges = offered.clone();
        listeners.spawn(async move {
            loop {
                let (stream, _) = tcp.accept().await.unwrap();
                let _ = serve(
                    &helper,
                    &identity,
                    stream,
                    helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                    |job, limit, updates| {
                        ranges
                            .lock()
                            .unwrap()
                            .entry(name.to_owned())
                            .or_default()
                            .push((job.start, job.end));
                        async move { protocol::download_at(&job, &[source], &limit, updates).await }
                    },
                )
                .await;
            }
        });
    }
    let request = Request {
        url: origin.url("/gen/64M/file.bin").parse().unwrap(),
        headers: Default::default(),
        dest: Destination::Dir(dir.path().to_owned()),
    };
    let source = Arc::new(FixtureOrigin(DownloadHelpers::new(lan), Default::default()));
    let opts = Options {
        lan: Some(source.clone()),
        max_connections: 3,
        ..Options::default()
    };
    let download = Download::start(request, opts);
    let mut requested = std::collections::BTreeSet::new();
    let stats = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            for p in coordinator.book.lock().unwrap().peers.values_mut() {
                p.routes[0].seen = Instant::now();
            }
            let snap = download.snapshot();
            let lan = snap.lan.unwrap();
            requested.extend(lan.pending.values().map(|peer| peer.name.clone()));
            match snap.state {
                mdm_engine::download::State::Done => break lan,
                mdm_engine::download::State::Failed | mdm_engine::download::State::Cancelled => {
                    panic!("download failed: {:?}", snap.error);
                }
                _ => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .unwrap();
    let expected_helpers =
        std::collections::BTreeSet::from(["MDM-B".to_owned(), "MDM-C".to_owned()]);
    assert_eq!(requested, expected_helpers);
    assert!(stats.pending.is_empty());
    assert_eq!(
        stats
            .contributors
            .into_iter()
            .map(|p| p.name)
            .collect::<std::collections::BTreeSet<_>>(),
        expected_helpers
    );
    assert_eq!(
        stats.returned,
        source.1.load(std::sync::atomic::Ordering::Relaxed) as u64
    );
    let outcome = download.wait().await.unwrap();
    let mut expected = vec![0; 64 << 20];
    content::fill(0, 0, &mut expected);
    assert!(std::fs::read(outcome.path).unwrap() == expected);
    let sent = offered.lock().unwrap();
    for requests in sent.values() {
        assert_eq!(requests[0].1 - requests[0].0, protocol::INITIAL_PIECE);
        assert!(
            requests
                .iter()
                .any(|(from, to)| to - from > protocol::INITIAL_PIECE)
        );
        assert!(requests.iter().all(|(from, to)| to - from <= PIECE));
    }
    let mut ranges: Vec<_> = sent.values().flatten().copied().collect();
    ranges.sort_unstable();
    assert!(
        ranges.windows(2).all(|two| two[0].1 <= two[1].0),
        "{ranges:?}"
    );
    eprintln!(
        "accepted helper range lengths: {:?}",
        sent.values()
            .map(|ranges| ranges.iter().map(|(a, b)| b - a).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    assert!(
        helpers
            .iter()
            .all(|s| s.book.lock().unwrap().assistance.is_some())
    );
}

#[tokio::test]
async fn retries_the_same_piece_on_another_connection_to_the_same_device() {
    let (a, b) = (identity(), identity());
    let coordinator = Arc::new(session(a.clone(), std::slice::from_ref(&b)));
    let helper = session(b.clone(), std::slice::from_ref(&a));
    let dir = tempfile::tempdir().unwrap();
    let lan = Lan::new(
        tokio::runtime::Handle::current(),
        dir.path().into(),
        mdm_engine::Proxy::default,
        || {},
    );
    *lan.current.lock().unwrap() = Some(coordinator.clone());
    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    {
        let mut book = coordinator.book.lock().unwrap();
        let p = book.peers.get_mut(&fingerprint(&b.public)).unwrap();
        let mut route = p.routes[0].clone();
        p.routes[0]
            .socket
            .set_port(first.local_addr().unwrap().port());
        route.socket.set_port(second.local_addr().unwrap().port());
        p.routes.push(route);
    }
    let reject = async {
        drop(first.accept().await.unwrap());
    };
    let serve_second = async {
        let (stream, _) = second.accept().await.unwrap();
        serve(
            &helper,
            &b,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _, _| async { Ok(b"abcd".to_vec()) },
        )
        .await
        .unwrap();
    };
    let j = job(0, 4);
    let helpers = DownloadHelpers::new(lan);
    let mut progress = Direct;
    let (_, _, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            reject,
            serve_second,
            helpers.range(&j.url, j.start, j.end, j.total, &j.etag, &mut progress)
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), b"abcd");
}

#[tokio::test]
async fn proxy_tunnel_keeps_queries_and_uses_the_helpers_own_credentials() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy = mdm_engine::Proxy::Manual {
        url: format!("http://{}", listener.local_addr().unwrap()),
        login: Some(("helper".into(), "fixture".into())),
        http: true,
        https: true,
    };
    let targets = ["93.184.216.34:80".parse().unwrap()];
    let job = Job {
        url: "http://files.example.org/archive?utm_source=download&signature=Test%2BValue"
            .parse()
            .unwrap(),
        ..job(0, 4)
    };
    let server = async {
        let (socket, _) = listener.accept().await.unwrap();
        let mut wire = BufReader::new(socket);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(wire.read_line(&mut request).await.unwrap(), 0);
        }
        assert!(request.starts_with("CONNECT 93.184.216.34:80 HTTP/1.1\r\n"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("proxy-authorization: basic ")
        );
        wire.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        request.clear();
        while !request.ends_with("\r\n\r\n") {
            assert_ne!(wire.read_line(&mut request).await.unwrap(), 0);
        }
        assert!(
            request.starts_with(
                "GET /archive?utm_source=download&signature=Test%2BValue HTTP/1.1\r\n"
            )
        );
        let headers = request.to_ascii_lowercase();
        assert!(headers.contains("host: files.example.org\r\n"));
        assert!(headers.contains("range: bytes=0-3\r\n"));
        assert!(headers.contains("if-range: \"v1\"\r\n"));
        assert!(!headers.contains("proxy-authorization"));
        wire.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/8\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\nabcd").await.unwrap();
    };
    let limit = mdm_engine::limiter::Limiter::new(None);
    let (bytes, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            protocol::request_range(&job, &targets, &proxy, &limit, None),
            server
        )
    })
    .await
    .unwrap();
    assert_eq!(bytes.unwrap(), b"abcd");
}

#[tokio::test]
async fn http_proxy_can_forward_when_connect_to_port_80_is_refused() {
    use tokio::io::{AsyncBufReadExt, BufReader};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy = mdm_engine::Proxy::Manual {
        url: format!("http://{}", listener.local_addr().unwrap()),
        login: None,
        http: true,
        https: true,
    };
    let targets = ["93.184.216.34:80".parse().unwrap()];
    let mut job = job(0, 4);
    job.url.set_query(Some("part=old%2Bnew"));
    let server = async {
        for (first_line, response) in [
            (
                "CONNECT 93.184.216.34:80 HTTP/1.1\r\n",
                "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "GET http://93.184.216.34:80/archive?part=old%2Bnew HTTP/1.1\r\n",
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/8\r\nETag: \"v1\"\r\nContent-Length: 4\r\n\r\nabcd",
            ),
        ] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(socket);
            let mut request = String::new();
            while !request.ends_with("\r\n\r\n") {
                assert_ne!(wire.read_line(&mut request).await.unwrap(), 0);
            }
            assert!(request.starts_with(first_line), "{request}");
            wire.write_all(response.as_bytes()).await.unwrap();
        }
    };
    let limit = mdm_engine::limiter::Limiter::new(None);
    let (bytes, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            protocol::request_range(&job, &targets, &proxy, &limit, None),
            server
        )
    })
    .await
    .unwrap();
    assert_eq!(bytes.unwrap(), b"abcd");
}

#[test]
fn assistance_expires_after_a_lease_and_joins_contiguous_ranges() {
    let (a, b) = (identity(), identity());
    let helper = session(b, std::slice::from_ref(&a));
    let peer = fingerprint(&a.public);
    let url = &job(0, 4).url;
    let admit = |url: &Url| {
        helper
            .admit(&peer, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, url)
            .unwrap()
    };
    let visible = |at| helper.book.lock().unwrap().assistance_at(at);

    let first = admit(url);
    let notice = visible(Instant::now()).unwrap();
    assert!(notice.hide_after.is_none());
    assert!(notice.peer.contains("files.example.org"));

    drop(first);
    let ended = helper
        .book
        .lock()
        .unwrap()
        .assistance
        .as_ref()
        .unwrap()
        .finished
        .unwrap();
    assert!(visible(ended).unwrap().hide_after.is_some());
    assert!(visible(ended + ASSISTANCE_LINGER).is_none());

    // A subsequent piece arriving before the popup was withdrawn keeps the same ID.
    let second = admit(url);
    assert_eq!(visible(Instant::now()).unwrap().id, notice.id);
    drop(second);

    let next_url = Url::parse("http://files.example.org/different").unwrap();
    let different = admit(&next_url);
    assert_ne!(visible(Instant::now()).unwrap().id, notice.id);
    helper.book.lock().unwrap().set_busy(true);
    assert!(visible(Instant::now()).is_none());
    drop(different);
}

async fn attach_test_peer(
    coordinator: &Session,
    a: &Arc<Identity>,
    b: &Arc<Identity>,
) -> (Session, TcpListener) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut book = coordinator.book.lock().unwrap();
    let route = &mut book.peers.get_mut(&fingerprint(&b.public)).unwrap().routes[0];
    route.socket.set_port(listener.local_addr().unwrap().port());
    (session(b.clone(), std::slice::from_ref(a)), listener)
}

fn test_scheduler(coordinator: Arc<Session>) -> DownloadHelpers {
    let lan = Lan::new(
        tokio::runtime::Handle::current(),
        PathBuf::new(),
        mdm_engine::Proxy::default,
        || {},
    );
    *lan.current.lock().unwrap() = Some(coordinator);
    DownloadHelpers::new(lan)
}

#[tokio::test]
async fn origin_failure_skips_the_devices_other_route_and_retries_on_a_healthy_peer() {
    let a = identity();
    let mut peers = [identity(), identity()];
    peers.sort_by_key(|peer| fingerprint(&peer.public));
    let [b, c] = peers;
    let coordinator = Arc::new(session(a.clone(), &[b.clone(), c.clone()]));
    let (bad, first) = attach_test_peer(&coordinator, &a, &b).await;
    let (good, second) = attach_test_peer(&coordinator, &a, &c).await;
    let unused = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    {
        let mut book = coordinator.book.lock().unwrap();
        let peer = book.peers.get_mut(&fingerprint(&b.public)).unwrap();
        let mut route = peer.routes[0].clone();
        route.socket.set_port(unused.local_addr().unwrap().port());
        peer.routes.push(route);
    }
    let helpers = test_scheduler(coordinator.clone());
    let allowed = |helper: &Session| helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
    let one = async {
        let (stream, _) = first.accept().await.unwrap();
        serve(&bad, &b, stream, allowed(&bad), |_, _, _| async {
            anyhow::bail!("origin unreachable")
        })
        .await
        .unwrap();
    };
    let two = async {
        let (stream, _) = second.accept().await.unwrap();
        serve(&good, &c, stream, allowed(&good), |job, _, _| async move {
            assert_eq!((job.start, job.end), (0, 4));
            Ok(b"abcd".to_vec())
        })
        .await
        .unwrap();
    };
    let mut progress = Direct;
    let (data, (), ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            helpers.fetch(
                job(0, 4),
                &mut progress,
                tokio::time::Instant::now() + protocol::DEADLINE
            ),
            one,
            two
        )
    })
    .await
    .unwrap();
    assert_eq!(data.unwrap(), b"abcd");
    // This task pauses B on both subnets. A different task can try B immediately.
    assert_eq!(
        coordinator.reserve(&Default::default()).unwrap().1.id,
        fingerprint(&b.public)
    );
    assert!(bad.book.lock().unwrap().incoming.is_none());
}

#[tokio::test]
async fn first_byte_and_stalled_byte_deadlines_close_the_socket_and_free_the_slot() {
    async fn stalled(sent: u64) {
        let (a, b) = (identity(), identity());
        let coordinator = session(a.clone(), std::slice::from_ref(&b));
        let (helper, listener) = attach_test_peer(&coordinator, &a, &b).await;
        let (_, lease) = coordinator.reserve(&Default::default()).unwrap();
        let server = async {
            let (stream, _) = listener.accept().await.unwrap();
            serve(
                &helper,
                &b,
                stream,
                helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                |_, _, tx| async move {
                    if sent != 0 {
                        tx.unwrap().send_replace(sent);
                    }
                    std::future::pending().await
                },
            )
            .await
            .unwrap();
        };
        let started = Instant::now();
        let mut progress = Direct;
        let j = job(0, 4);
        let (reply, ()) = tokio::time::timeout(Duration::from_secs(16), async {
            tokio::join!(fetch_peer(&a, &lease, &j, &mut progress), server)
        })
        .await
        .unwrap();
        assert_eq!(reply.unwrap_err(), transfer::Failure::Origin);
        let seconds = if sent == 0 { 12 } else { 8 };
        assert!(started.elapsed() >= Duration::from_secs(seconds));
        assert!(started.elapsed() < Duration::from_secs(seconds + 3));
        assert!(helper.book.lock().unwrap().incoming.is_none());
    }
    tokio::join!(stalled(0), stalled(1));
}

#[tokio::test]
async fn a_retry_shares_the_first_attempts_deadline() {
    let a = identity();
    let mut peers = [identity(), identity()];
    peers.sort_by_key(|peer| fingerprint(&peer.public));
    let [b, c] = peers;
    let coordinator = Arc::new(session(a.clone(), &[b.clone(), c.clone()]));
    let (one, first) = attach_test_peer(&coordinator, &a, &b).await;
    let (two, second) = attach_test_peer(&coordinator, &a, &c).await;
    let helpers = test_scheduler(coordinator);
    let worker = |helper: Session, id: Arc<Identity>, listener: TcpListener, fail: bool| async move {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            &helper,
            &id,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _, _| async move {
                tokio::time::sleep(Duration::from_millis(600)).await;
                if fail {
                    anyhow::bail!("origin failed");
                }
                Ok(b"abcd".to_vec())
            },
        )
        .await
        .unwrap();
        assert!(helper.book.lock().unwrap().incoming.is_none());
    };
    let mut progress = Direct;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
    let (reply, (), ()) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            helpers.fetch(job(0, 4), &mut progress, deadline),
            worker(one, b, first, true),
            worker(two, c, second, false)
        )
    })
    .await
    .unwrap();
    assert!(reply.is_none());
}

#[tokio::test]
async fn idle_local_connection_finishes_a_stalled_tail_before_the_first_byte_timeout() {
    use mdm_engine::{Destination, Download, Options, Request};
    use mdm_labserver::{Config as LabConfig, Faults, LabServer, content};
    let origin = LabServer::start(LabConfig {
        faults: Faults::parse("rate=2500000").unwrap(),
        ..LabConfig::default()
    })
    .await
    .unwrap();
    let (a, b) = (identity(), identity());
    let coordinator = Arc::new(session(a.clone(), std::slice::from_ref(&b)));
    let (helper, listener) = attach_test_peer(&coordinator, &a, &b).await;
    let source = Arc::new(FixtureOrigin(
        test_scheduler(coordinator),
        Default::default(),
    ));
    let dir = tempfile::tempdir().unwrap();
    let request = Request {
        url: origin.url("/gen/8M/tail.bin").parse().unwrap(),
        headers: Default::default(),
        dest: Destination::Dir(dir.path().into()),
    };
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            &helper,
            &b,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _, _| async { std::future::pending().await },
        )
        .await
        .unwrap();
    };
    let download = Download::start(
        request,
        Options {
            lan: Some(source.clone()),
            max_connections: 2,
            ..Options::default()
        },
    );
    let (outcome, ()) = tokio::time::timeout(Duration::from_secs(9), async {
        tokio::join!(download.wait(), server)
    })
    .await
    .unwrap();
    let out = outcome.unwrap();
    let mut expected = vec![0; 8 << 20];
    content::fill(0, 0, &mut expected);
    assert!(std::fs::read(out.path).unwrap() == expected);
    assert_eq!(source.1.load(Ordering::Relaxed), 0);
    assert!(helper.book.lock().unwrap().incoming.is_none());
}

#[tokio::test]
async fn legacy_discovery_keeps_the_old_piece_cap_and_reply_format() {
    let (a, b) = (identity(), identity());
    let coordinator = Arc::new(session(a.clone(), std::slice::from_ref(&b)));
    let (helper, listener) = attach_test_peer(&coordinator, &a, &b).await;
    coordinator
        .book
        .lock()
        .unwrap()
        .peers
        .get_mut(&fingerprint(&b.public))
        .unwrap()
        .routes[0]
        .progress = false;
    let helpers = test_scheduler(coordinator);
    let server = async {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            serve(
                &helper,
                &b,
                stream,
                helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                |j, _, updates| async move {
                    assert!(updates.is_none());
                    assert!(serde_json::to_value(&j).unwrap().get("progress").is_none());
                    assert_eq!(j.len().unwrap() as u64, protocol::INITIAL_PIECE);
                    Ok(vec![7; j.len().unwrap()])
                },
            )
            .await
            .unwrap();
        }
    };
    let client = async {
        for start in [0, 2 << 20] {
            let mut j = job(start, start + PIECE);
            j.total = 16 << 20;
            let bytes = helpers
                .fetch(
                    j,
                    &mut Direct,
                    tokio::time::Instant::now() + protocol::DEADLINE,
                )
                .await
                .unwrap();
            assert_eq!(bytes.len() as u64, protocol::INITIAL_PIECE);
            assert!(bytes.iter().all(|&n| n == 7));
        }
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn increasing_origin_bytes_renew_the_idle_deadline() {
    let (a, b) = (identity(), identity());
    let coordinator = session(a.clone(), std::slice::from_ref(&b));
    let (helper, listener) = attach_test_peer(&coordinator, &a, &b).await;
    let (_, lease) = coordinator.reserve(&Default::default()).unwrap();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            &helper,
            &b,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _, updates| async move {
                let tx = updates.unwrap();
                for count in [1, 2] {
                    tx.send_replace(count);
                    tokio::time::sleep(Duration::from_millis(4500)).await;
                }
                Ok(b"abcd".to_vec())
            },
        )
        .await
        .unwrap();
    };
    let j = job(0, 4);
    let mut progress = Direct;
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(14), async {
        tokio::join!(fetch_peer(&a, &lease, &j, &mut progress), server)
    })
    .await
    .unwrap();
    assert_eq!(reply.unwrap().bytes, b"abcd");
}

#[tokio::test]
async fn at_most_two_helpers_are_tried_and_a_busy_reply_is_not_a_failure() {
    let a = identity();
    let mut peers = [identity(), identity(), identity()];
    peers.sort_by_key(|p| fingerprint(&p.public));
    let coordinator = Arc::new(session(a.clone(), &peers));
    let helpers = test_scheduler(coordinator.clone());
    let mut servers = tokio::task::JoinSet::new();
    let calls = Arc::new(AtomicU64::new(0));
    for (index, peer) in peers.iter().enumerate() {
        let (helper, listener) = attach_test_peer(&coordinator, &a, peer).await;
        let peer = peer.clone();
        let calls = calls.clone();
        if index == 0 {
            helper.book.lock().unwrap().set_busy(true);
        }
        servers.spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            calls.fetch_add(1, Ordering::Relaxed);
            serve(
                &helper,
                &peer,
                stream,
                helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                |_, _, _| async { anyhow::bail!("source unavailable") },
            )
            .await
            .unwrap();
        });
    }
    let mut progress = Direct;
    assert!(
        helpers
            .fetch(
                job(0, 4),
                &mut progress,
                tokio::time::Instant::now() + protocol::DEADLINE
            )
            .await
            .is_none()
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    // Next availability beacon from the busy device. Its route can take a job immediately.
    coordinator
        .book
        .lock()
        .unwrap()
        .peers
        .get_mut(&fingerprint(&peers[0].public))
        .unwrap()
        .routes[0]
        .busy = false;
    let lease = coordinator.reserve(&Default::default()).unwrap().1;
    assert_eq!(lease.id, fingerprint(&peers[0].public));
}
