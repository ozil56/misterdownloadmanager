use super::*;
use tokio::net::TcpListener;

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
                    retry: None,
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
            |job, limit| async move { protocol::download_at(&job, &[origin], &limit).await },
        )
        .await
    };
    let (result, data) = tokio::join!(server, fetch_peer(coordinator, lease, job, |_| {}));
    result.unwrap();
    data.unwrap()
}

#[tokio::test]
async fn two_helpers_fetch_disjoint_http_ranges_and_can_reverse_roles() {
    let (a, b, c) = (identity(), identity(), identity());
    let sa = session(a.clone(), &[b.clone(), c.clone()]);
    let sb = session(b.clone(), std::slice::from_ref(&a));
    let sc = session(c.clone(), std::slice::from_ref(&a));
    let (_, first) = sa.reserve().unwrap();
    let (_, second) = sa.reserve().unwrap();
    assert!(sa.reserve().is_none());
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
    let (_, mut reverse) = sb.reserve().unwrap();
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
    let (_, mut lease) = coordinator.reserve().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    lease
        .route
        .socket
        .set_port(listener.local_addr().unwrap().port());
    let (admitted, ready) = tokio::sync::oneshot::channel();
    let notified = Mutex::new(Some(admitted));
    let client = tokio::spawn(async move { fetch_peer(&a, &lease, &job(0, 4), |_| {}).await });
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(
            &helper,
            &b,
            stream,
            helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            |_, _| async {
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
    let (_, mut lease) = coordinator.reserve().unwrap();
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
                |_, _| async { panic!("untrusted peer") },
            )
            .await
        },
        async { fetch_peer(&a, &lease, &job(0, 4), |_| {}).await }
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
                &mdm_engine::limiter::Limiter::new(None)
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

// Run a desktop download through the real coordinator and two encrypted helper connections.
// Only discovery and the public origin's address are supplied by the loopback fixture.
#[tokio::test]
async fn engine_assembles_a_file_from_two_helpers() {
    use mdm_engine::{Destination, Download, Options, Request};
    use mdm_labserver::{Config as LabConfig, Faults, LabServer, content};

    #[derive(Debug)]
    struct FixtureOrigin(Lan, std::sync::atomic::AtomicUsize);
    impl RangeSource for FixtureOrigin {
        fn range<'a>(
            &'a self,
            url: &'a Url,
            start: u64,
            end: u64,
            total: u64,
            etag: &'a str,
            progress: &'a mut RangeProgress<'_>,
        ) -> std::pin::Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send + 'a>> {
            Box::pin(async move {
                let mut public = Url::parse("http://files.example.org/").unwrap();
                public.set_path(url.path());
                let data = self
                    .0
                    .fetch(&public, start, end, total, etag, |peer| {
                        progress.requesting(peer)
                    })
                    .await?;
                self.1
                    .fetch_add(data.len(), std::sync::atomic::Ordering::Relaxed);
                Some(data)
            })
        }
    }

    let origin = LabServer::start(LabConfig {
        faults: Faults::parse("rate=4M").unwrap(),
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
        listeners.spawn(async move {
            loop {
                let (stream,_) = tcp.accept().await.unwrap();
                let _ = serve(&helper,&identity,stream,helper.accepts_at(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
                    |job,limit| async move { protocol::download_at(&job, &[source], &limit).await }).await;
            }
        });
    }
    let request = Request {
        url: origin.url("/gen/16M/file.bin").parse().unwrap(),
        headers: Default::default(),
        dest: Destination::Dir(dir.path().to_owned()),
    };
    let source = Arc::new(FixtureOrigin(lan, Default::default()));
    let opts = Options {
        lan: Some(source.clone()),
        ..Options::default()
    };
    let download = Download::start(request, opts);
    let mut requested = std::collections::BTreeSet::new();
    let stats = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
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
    let mut expected = vec![0; 16 << 20];
    content::fill(0, 0, &mut expected);
    assert!(std::fs::read(outcome.path).unwrap() == expected);
    assert!(source.1.load(std::sync::atomic::Ordering::Relaxed) >= PIECE as usize);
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
            |_, _| async { Ok(b"abcd".to_vec()) },
        )
        .await
        .unwrap();
    };
    let j = job(0, 4);
    let (_, _, result) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            reject,
            serve_second,
            lan.fetch(&j.url, j.start, j.end, j.total, &j.etag, |_| {})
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
            protocol::request_range(&job, &targets, &proxy, &limit),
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
            protocol::request_range(&job, &targets, &proxy, &limit),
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
