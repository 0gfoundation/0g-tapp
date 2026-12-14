//! app-tls end to end on 127.0.0.1: a client on one bound connection, app-tls, a stand-in
//! tapp-server and a stand-in app.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use app_tls::proxy::{EvidenceLimits, Proxy};
use app_tls::serve::{self, Limits, ALPN};
use app_tls::tapp::{Installed, Tapp, TlsIdentity};
use app_tls::upstream::{ForwardLimits, Upstream};
use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tapp_common::bound_tls::http::BoundHttp;
use tapp_common::bound_tls::{evidence_exporter, Connection, Exporter, Peer, EVIDENCE_PATH};
use tapp_common::verify::{AttestedConnection, ConnectionBinding};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const APP: &str = "my-app";

/// tapp-server as app-tls sees it: evidence that names whatever exporter it is asked to, or
/// — `binds: false` — a server too old to know the field.
struct FakeTapp {
    binds: bool,
    /// How long producing evidence takes.
    delay: Duration,
    /// The TLS key the evidence attests, `0x…`. Empty: the key app-tls is started with.
    tls_key: String,
}

impl Default for FakeTapp {
    fn default() -> Self {
        Self {
            binds: true,
            delay: Duration::ZERO,
            tls_key: String::new(),
        }
    }
}

fn evidence(app_id: &str, nonce: &[u8], exporter: Option<&Exporter>, tls_key: &str) -> Vec<u8> {
    let mut rd = serde_json::Map::new();
    rd.insert("app_id".into(), app_id.into());
    rd.insert("nonce".into(), format!("0x{}", hex::encode(nonce)).into());
    rd.insert("signer".into(), format!("0x{}", "11".repeat(20)).into());
    if let Some(e) = exporter {
        rd.insert("tls_exporter".into(), e.to_hex().into());
    }
    if !tls_key.is_empty() {
        rd.insert("tls_public_key".into(), tls_key.into());
    }
    let rd = serde_json::to_vec(&rd).unwrap();
    serde_json::to_vec(&serde_json::json!({
        "quote": "",
        "runtime_data": base64::engine::general_purpose::STANDARD.encode(rd),
    }))
    .unwrap()
}

#[tonic::async_trait]
impl Tapp for FakeTapp {
    async fn tls_identity(&self, _: &str) -> Result<TlsIdentity, String> {
        Err("not used".into())
    }
    async fn evidence(&self, app_id: &str, nonce: &[u8], e: &Exporter) -> Result<Vec<u8>, String> {
        tokio::time::sleep(self.delay).await;
        Ok(evidence(
            app_id,
            nonce,
            self.binds.then_some(e),
            &self.tls_key,
        ))
    }
    async fn secret(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
        Err("not used".into())
    }
    async fn installed_cert(&self, _: &str) -> Result<Option<Installed>, String> {
        Ok(None)
    }
}

/// The key `cert_pem` carries, `0x…`.
fn key_of(cert_pem: &str) -> String {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
    format!("0x{}", tapp_common::pinned_tls::spki_sha256(&der).unwrap())
}

fn identity() -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![format!("{APP}.tapp.0g.ai")])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (cert.pem(), key.serialize_pem())
}

type AppBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// The app. `/slow` answers after 600 ms; `/trailers` answers with a gRPC-style trailer; every
/// other path answers with what it was sent. Counts requests.
async fn app() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(AtomicUsize::new(0));
    let counted = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let counted = counted.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    async move { Ok::<_, Infallible>(answer(req).await) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    });
    (url, seen)
}

async fn answer(req: Request<Incoming>) -> Response<AppBody> {
    let all = |n: &str| {
        let v: Vec<_> = req
            .headers()
            .get_all(n)
            .iter()
            .map(|v| v.to_str().unwrap_or("?").to_string())
            .collect();
        if v.is_empty() {
            "-".to_string()
        } else {
            v.join("|")
        }
    };
    let text = format!(
        "{} {} {:?} host={} xfp={} xfh={} xff={} te={} hop={} cookie={} real={}",
        req.method(),
        req.uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/"),
        req.version(),
        all("host"),
        all("x-forwarded-proto"),
        all("x-forwarded-host"),
        all("x-forwarded-for"),
        all("te"),
        all("x-hop"),
        all("cookie"),
        all("x-real-ip"),
    );
    let path = req.uri().path().to_string();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    match path.as_str() {
        "/big" => Response::new(Full::new(Bytes::from(vec![0u8; 32 << 20])).boxed()),
        "/drip" => {
            // Three pieces 400 ms apart: an app that is slow, not a client that is.
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            tokio::spawn(async move {
                for piece in ["a", "b", "c"] {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = tx
                        .send(Ok::<_, Infallible>(Frame::data(Bytes::from(piece))))
                        .await;
                }
            });
            Response::new(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)).boxed())
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_millis(600)).await;
            Response::new(Full::new(Bytes::from("slow")).boxed())
        }
        "/trailers" => {
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            let frames = vec![
                Ok::<_, Infallible>(Frame::data(Bytes::from("payload"))),
                Ok(Frame::trailers(trailers)),
            ];
            Response::new(StreamBody::new(futures_stream(frames)).boxed())
        }
        _ => Response::new(
            Full::new(Bytes::from(format!(
                "{text} body={}",
                String::from_utf8_lossy(&body)
            )))
            .boxed(),
        ),
    }
}

fn futures_stream<T: Send + 'static>(items: Vec<T>) -> impl tokio_stream::Stream<Item = T> + Send {
    tokio_stream::iter(items)
}

/// app-tls in front of `upstream`, offering `alpn`; resolves `shutdown`'s receiver to stop.
struct Running {
    url: String,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
}

struct Setup<'a> {
    tapp: FakeTapp,
    upstream: &'a str,
    upstream_http2: bool,
    alpn: &'a [&'a [u8]],
    limits: Limits,
    evidence: EvidenceLimits,
    forward: ForwardLimits,
    key: Option<(String, String)>,
}

impl<'a> Setup<'a> {
    fn new(upstream: &'a str) -> Self {
        Self {
            tapp: FakeTapp::default(),
            upstream,
            upstream_http2: false,
            alpn: ALPN,
            limits: Limits::default(),
            evidence: EvidenceLimits::default(),
            forward: ForwardLimits::default(),
            key: None,
        }
    }

    async fn start(mut self) -> Running {
        let (cert, key) = self.key.take().unwrap_or_else(identity);
        if self.tapp.tls_key.is_empty() {
            self.tapp.tls_key = key_of(&cert);
        }
        let tls = tapp_common::bound_tls::server::server_config(&cert, &key, self.alpn).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let proxy = Arc::new(
            Proxy::new(
                APP.into(),
                Arc::new(self.tapp),
                Upstream::new(self.upstream, self.upstream_http2)
                    .unwrap()
                    .with_limits(self.forward),
            )
            .with_evidence_limits(self.evidence),
        );
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let done = tokio::spawn(serve::serve(
            listener,
            Arc::new(tls),
            proxy,
            self.limits,
            async move {
                // Only an explicit send stops it; a dropped handle does not.
                if rx.await.is_err() {
                    std::future::pending::<()>().await;
                }
            },
        ));
        Running {
            url,
            shutdown: Some(tx),
            done,
        }
    }
}

async fn text(r: Response<Incoming>) -> (StatusCode, String) {
    let status = r.status();
    let b = r.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(b.to_vec()).unwrap())
}

fn get(path: &str) -> Request<Full<Bytes>> {
    Request::get(path).body(Full::default()).unwrap()
}

async fn client(url: &str) -> BoundHttp {
    BoundHttp::connect(url, Peer::Any).await.unwrap()
}

/// What a client checks, short of the quote: the evidence names its connection, for the app,
/// and attests the key the connection was made with.
fn binding(ev: &[u8], ours: &Connection) -> ConnectionBinding {
    let v: serde_json::Value = serde_json::from_slice(ev).unwrap();
    let rd = base64::engine::general_purpose::STANDARD
        .decode(v["runtime_data"].as_str().unwrap())
        .unwrap();
    let rd: serde_json::Value = serde_json::from_slice(&rd).unwrap();
    ConnectionBinding::of(
        AttestedConnection {
            exporter: rd["tls_exporter"].as_str().unwrap_or(""),
            app: rd["app_id"].as_str(),
            tls_public_key: rd["tls_public_key"].as_str().unwrap_or(""),
        },
        APP,
        Some(ours),
    )
}

async fn evidence_then_the_app_over_one_connection(alpn: &[&[u8]], h2: bool) {
    let (upstream, seen) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.alpn = alpn;
    let app_tls = setup.start().await;

    let mut c = client(&app_tls.url).await;
    assert_eq!(c.is_http2(), h2);
    let ev = c.evidence(b"challenge").await.unwrap();
    assert_eq!(binding(&ev, c.connection()), ConnectionBinding::Bound);
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "evidence must not reach the app"
    );

    // The same connection, now to the app.
    let mut req = get("/hello?x=1");
    if !h2 {
        req.headers_mut()
            .insert("connection", "x-hop".parse().unwrap());
    }
    req.headers_mut().insert("x-hop", "1".parse().unwrap());
    let (status, body) = text(c.send(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    let upstream_host = upstream.trim_start_matches("http://");
    let proxy_host = app_tls.url.trim_start_matches("https://");
    assert!(body.starts_with("GET /hello?x=1 HTTP/1.1 "), "{body}");
    assert!(body.contains(&format!("host={upstream_host} ")), "{body}");
    assert!(body.contains(" xfp=https "), "{body}");
    assert!(body.contains(&format!(" xfh={proxy_host} ")), "{body}");
    assert!(body.contains(" xff=127.0.0.1 "), "{body}");
    if !h2 {
        assert!(
            body.contains(" hop=- "),
            "a hop-by-hop field must not pass: {body}"
        );
    }
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn over_http2_evidence_names_the_connection_and_the_app_is_reached_over_it() {
    evidence_then_the_app_over_one_connection(ALPN, true).await;
}

#[tokio::test]
async fn over_http1_evidence_names_the_connection_and_the_app_is_reached_over_it() {
    evidence_then_the_app_over_one_connection(&[b"http/1.1"], false).await;
}

#[tokio::test]
async fn without_alpn_a_client_is_spoken_to_in_http1() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.alpn = &[];
    let app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;
    assert!(!c.is_http2());
    let (status, _) = text(c.send(get("/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn each_client_gets_evidence_for_its_own_connection() {
    let (upstream, _) = app().await;
    let app_tls = Setup::new(&upstream).start().await;
    let mut a = client(&app_tls.url).await;
    let mut b = client(&app_tls.url).await;
    let (ea, eb) = (
        a.evidence(b"").await.unwrap(),
        b.evidence(b"").await.unwrap(),
    );
    assert_ne!(a.exporter(), b.exporter());
    assert_eq!(binding(&ea, a.connection()), ConnectionBinding::Bound);
    assert_eq!(binding(&eb, b.connection()), ConnectionBinding::Bound);
    assert_eq!(
        binding(&ea, b.connection()),
        ConnectionBinding::Mismatch,
        "one client's evidence must not pass on another's connection"
    );
}

#[tokio::test]
async fn a_relay_holding_the_app_key_cannot_pass_the_evidence_on() {
    // The attack: someone with a copy of the app's TLS key terminates the client's
    // connection and fetches the genuine evidence over a connection of their own.
    let (upstream, _) = app().await;
    let (cert, key) = identity();
    let mut setup = Setup::new(&upstream);
    setup.key = Some((cert.clone(), key.clone()));
    let genuine = setup.start().await.url;

    let tls = tapp_common::bound_tls::server::server_config(&cert, &key, ALPN).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = format!("https://{}", listener.local_addr().unwrap());
    let mut incoming = tapp_common::bound_tls::server::incoming(listener, Arc::new(tls));
    tokio::spawn(async move {
        use tokio_stream::StreamExt;
        while let Some(Ok(stream)) = incoming.next().await {
            let genuine = genuine.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let genuine = genuine.clone();
                    async move {
                        let mut back = client(&genuine).await;
                        let q = req.uri().query().unwrap_or("").to_string();
                        let nonce = hex::decode(q.trim_start_matches("nonce=0x")).unwrap();
                        let ev = back.evidence(&nonce).await.unwrap();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(ev))))
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let mut victim = client(&relay).await;
    let ev = victim.evidence(b"fresh").await.unwrap();
    assert_eq!(
        binding(&ev, victim.connection()),
        ConnectionBinding::Mismatch,
        "genuine, fresh evidence relayed over another connection must not pass"
    );
}

#[tokio::test]
async fn evidence_attesting_another_key_than_app_tls_presents_does_not_pass() {
    // tapp-server restarted and the evidence now attests a new local key, while app-tls is
    // still presenting the old one: the connection does end in the TEE, but not with the key
    // the evidence vouches for — and a client pinned to that key would be wrong to go on.
    let (upstream, _) = app().await;
    let (other, _) = identity();
    let mut setup = Setup::new(&upstream);
    setup.tapp.tls_key = key_of(&other);
    let app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;
    let ev = c.evidence(b"").await.unwrap();
    assert_eq!(binding(&ev, c.connection()), ConnectionBinding::OtherKey);
}

#[tokio::test]
async fn the_evidence_path_belongs_to_app_tls_whatever_is_asked() {
    let (upstream, seen) = app().await;
    let app_tls = Setup::new(&upstream).start().await;
    let mut c = client(&app_tls.url).await;

    let post = Request::post(EVIDENCE_PATH).body(Full::default()).unwrap();
    let r = c.send(post).await.unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(r.headers()["allow"], "GET");
    let _ = text(r).await;
    for bad in ["nonce=xyz", "nonce=ab&nonce=cd"] {
        let (status, _) = text(
            c.send(get(&format!("{EVIDENCE_PATH}?{bad}")))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = c.send(get(EVIDENCE_PATH)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let _ = text(r).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        0,
        "none of it may reach the app"
    );
}

#[tokio::test]
async fn evidence_that_names_no_connection_is_not_passed_on() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.tapp = FakeTapp {
        binds: false,
        ..FakeTapp::default()
    };
    let app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;
    let e = c.evidence(b"").await.unwrap_err();
    assert!(e.contains("502") && e.contains("0.12.0"), "{e}");
}

#[tokio::test]
async fn an_app_that_does_not_answer_is_a_502() {
    // A port nothing listens on: bind, note it, close.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let app_tls = Setup::new(&dead).start().await;
    let mut c = client(&app_tls.url).await;
    let (status, _) = text(c.send(get("/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // And the connection is still there for evidence.
    assert!(c.evidence(b"").await.is_ok());
}

#[tokio::test]
async fn an_http2_app_gets_http2_with_te_trailers_and_its_trailers_reach_the_client() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.upstream_http2 = true;
    let app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;

    let mut req = get("/pkg.Service/Method");
    req.headers_mut().insert("te", "trailers".parse().unwrap());
    let (status, body) = text(c.send(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.starts_with("GET /pkg.Service/Method HTTP/2.0 "),
        "{body}"
    );
    assert!(body.contains(" te=trailers "), "{body}");

    let r = c.send(get("/trailers")).await.unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().and_then(|t| t.get("grpc-status")),
        Some(&"0".parse().unwrap()),
        "gRPC's status travels in a trailer"
    );
}

#[tokio::test]
async fn a_request_body_and_split_cookies_reach_an_http1_app_intact() {
    let (upstream, _) = app().await;
    let app_tls = Setup::new(&upstream).start().await;
    let mut c = client(&app_tls.url).await;
    assert!(c.is_http2(), "split cookies are an HTTP/2 thing");
    let mut req = Request::post("/submit")
        .body(Full::new(Bytes::from("hello body")))
        .unwrap();
    req.headers_mut().append("cookie", "a=1".parse().unwrap());
    req.headers_mut().append("cookie", "b=2".parse().unwrap());
    let (status, body) = text(c.send(req).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("POST /submit HTTP/1.1 "), "{body}");
    assert!(body.contains(" cookie=a=1; b=2 "), "{body}");
    assert!(body.ends_with(" body=hello body"), "{body}");
}

#[tokio::test]
async fn forwarding_headers_a_client_sends_are_replaced() {
    let (upstream, _) = app().await;
    let app_tls = Setup::new(&upstream).start().await;
    let mut c = client(&app_tls.url).await;
    let mut req = get("/");
    req.headers_mut()
        .insert("x-forwarded-for", "6.6.6.6".parse().unwrap());
    req.headers_mut()
        .insert("x-real-ip", "6.6.6.6".parse().unwrap());
    let (_, body) = text(c.send(req).await.unwrap()).await;
    assert!(body.contains(" xff=127.0.0.1 "), "{body}");
    assert!(body.contains(" real=- "), "{body}");
}

/// A raw TLS 1.3 connection to `url`, for what no well-behaved client would send.
async fn raw(url: &str) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let mut config = tapp_common::bound_tls::client::config(&Peer::Any, &[b"http/1.1"]).unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tapp_common::bound_tls::client::dial(&url.parse().unwrap(), Arc::new(config))
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn connect_is_refused_not_tunnelled() {
    let (upstream, seen) = app().await;
    let app_tls = Setup::new(&upstream).start().await;
    let mut s = raw(&app_tls.url).await;
    s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(head.starts_with("HTTP/1.1 405"), "{head}");
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

fn quick() -> Limits {
    Limits {
        idle: Duration::from_millis(300),
        first_request: Duration::from_millis(300),
        stalled: Duration::from_millis(300),
        unread: Duration::from_millis(300),
        drain: Duration::from_millis(500),
        ..Limits::default()
    }
}

/// Only `which` is short; every other way to close a connection is out of reach of a test.
fn only(which: fn(&mut Limits) -> &mut Duration, short: Duration) -> Limits {
    let long = Duration::from_secs(60);
    let mut l = Limits {
        idle: long,
        first_request: long,
        stalled: long,
        unread: long,
        drain: Duration::from_millis(500),
        ..Limits::default()
    };
    *which(&mut l) = short;
    l
}

#[tokio::test]
async fn a_client_that_stops_reading_does_not_keep_its_connection() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.limits = Limits {
        max_connections: 1,
        ..only(|l| &mut l.stalled, Duration::from_millis(300))
    };
    let app_tls = setup.start().await;
    // Asks for 32 MiB and reads none of it: the socket stops taking bytes once the buffers
    // fill. Only that can close it here; idle and unread are a minute.
    let mut stuck = raw(&app_tls.url).await;
    stuck
        .write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // Its slot is free again for someone who does read.
    let mut c = client(&app_tls.url).await;
    let (status, _) = tokio::time::timeout(Duration::from_secs(3), async {
        text(c.send(get("/")).await.unwrap()).await
    })
    .await
    .expect("the stalled connection must have been closed");
    assert_eq!(status, StatusCode::OK);
    drop(stuck);
}

#[tokio::test]
async fn on_http2_an_answer_left_unread_closes_the_connection_however_busy_the_rest() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.limits = only(|l| &mut l.unread, Duration::from_millis(300));
    let app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;
    assert!(c.is_http2());
    // Two answers the client makes no room for (2 MiB each fills a stream's window), held...
    let held = (
        c.send(get("/big")).await.unwrap(),
        c.send(get("/big")).await.unwrap(),
    );
    // ...while other requests keep the connection itself busy.
    let busy = async {
        loop {
            let Ok(r) = c.send(get("/")).await else {
                break;
            };
            if r.into_body().collect().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(3), busy)
        .await
        .expect("a stream held still must close the connection, whatever else moves");
    drop(held);
}

#[tokio::test]
async fn an_app_that_streams_slowly_is_not_taken_for_a_stalled_client() {
    let (upstream, _) = app().await;
    for alpn in [ALPN, &[&b"http/1.1"[..]][..]] {
        let mut setup = Setup::new(&upstream);
        setup.limits = quick(); // stalled and idle 300 ms; the app pauses 400 ms between pieces
        setup.alpn = alpn;
        let app_tls = setup.start().await;
        let mut c = client(&app_tls.url).await;
        let (status, body) = text(c.send(get("/drip")).await.unwrap()).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "abc"));
    }
}

#[tokio::test]
async fn a_burst_of_evidence_requests_waits_its_turn_rather_than_failing() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.tapp = FakeTapp {
        delay: Duration::from_millis(300),
        ..FakeTapp::default()
    };
    // Every connection here comes from one address; this is about the turns, not the share.
    setup.evidence = EvidenceLimits {
        per_client: 64,
        ..EvidenceLimits::default()
    };
    let app_tls = setup.start().await;
    // More clients than evidence may be produced at once, each asking once: no retry.
    let clients = (0..24).map(|_| {
        let url = app_tls.url.clone();
        tokio::spawn(async move {
            let mut c = client(&url).await;
            ask_evidence_once(&mut c).await.0
        })
    });
    for r in futures_join(clients).await {
        assert_eq!(r.unwrap(), StatusCode::OK);
    }
}

#[tokio::test]
async fn one_client_holds_at_most_its_share_of_evidence_turns() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.tapp = FakeTapp {
        delay: Duration::from_millis(500),
        ..FakeTapp::default()
    };
    setup.evidence = EvidenceLimits {
        per_client: 2,
        ..EvidenceLimits::default()
    };
    let app_tls = setup.start().await;
    // Three connections from one address, each asking once at the same time.
    let asks = (0..3).map(|_| {
        let url = app_tls.url.clone();
        tokio::spawn(async move {
            let mut c = client(&url).await;
            ask_evidence_once(&mut c).await.0
        })
    });
    let mut got: Vec<StatusCode> = futures_join(asks)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    got.sort();
    assert_eq!(
        got,
        [StatusCode::OK, StatusCode::OK, StatusCode::SERVICE_UNAVAILABLE]
    );
}

/// One evidence request, as sent: its status and Retry-After.
async fn ask_evidence_once(c: &mut BoundHttp) -> (StatusCode, Option<String>) {
    let r = c.send(get(EVIDENCE_PATH)).await.unwrap();
    let retry = r
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_string());
    let (status, _) = text(r).await;
    (status, retry)
}

#[tokio::test]
async fn evidence_that_waited_too_long_for_a_turn_is_a_503_with_retry_after() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.tapp.delay = Duration::from_secs(1);
    setup.evidence = EvidenceLimits {
        in_flight: 1,
        wait: Duration::from_millis(100),
        ..EvidenceLimits::default()
    };
    let app_tls = setup.start().await;
    let (mut a, mut b) = (client(&app_tls.url).await, client(&app_tls.url).await);
    let (ra, rb) = tokio::join!(ask_evidence_once(&mut a), ask_evidence_once(&mut b));
    let mut got = [ra, rb];
    got.sort();
    assert_eq!(
        got,
        [
            (StatusCode::OK, None),
            (StatusCode::SERVICE_UNAVAILABLE, Some("1".into()))
        ]
    );
}

#[tokio::test]
async fn one_connection_cannot_take_more_than_its_share_of_evidence() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.tapp.delay = Duration::from_millis(500);
    let app_tls = setup.start().await;
    // HTTP/2, so that one connection can ask several times at once.
    let mut config = tapp_common::bound_tls::client::config(&Peer::Any, &[b"h2"]).unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let uri: http::Uri = app_tls.url.parse().unwrap();
    let (tls, _) = tapp_common::bound_tls::client::dial(&uri, Arc::new(config))
        .await
        .unwrap();
    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(conn);
    let url = format!("{}{EVIDENCE_PATH}", app_tls.url);
    let asks = (0..EvidenceLimits::default().per_connection + 1).map(|_| {
        let (mut sender, url) = (sender.clone(), url.clone());
        tokio::spawn(async move {
            let r = sender
                .send_request(Request::get(url).body(Full::<Bytes>::default()).unwrap())
                .await
                .unwrap();
            r.status()
        })
    });
    let mut got: Vec<_> = futures_join(asks)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::SERVICE_UNAVAILABLE
        ]
    );
}

async fn futures_join<T>(
    handles: impl Iterator<Item = tokio::task::JoinHandle<T>>,
) -> Vec<Result<T, tokio::task::JoinError>> {
    let mut out = Vec::new();
    for h in handles.collect::<Vec<_>>() {
        out.push(h.await);
    }
    out
}

#[tokio::test]
async fn a_client_that_says_nothing_is_closed() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.limits = quick();
    let app_tls = setup.start().await;
    for alpn in [&b"h2"[..], &b"http/1.1"[..]] {
        let mut config = tapp_common::bound_tls::client::config(&Peer::Any, &[alpn]).unwrap();
        config.alpn_protocols = vec![alpn.to_vec()];
        let (mut s, _) =
            tapp_common::bound_tls::client::dial(&app_tls.url.parse().unwrap(), Arc::new(config))
                .await
                .unwrap();
        let mut buf = vec![0u8; 1024];
        // HTTP/2 servers speak first (SETTINGS); read until the connection closes.
        let closed = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "{:?}: a silent connection must be closed",
            alpn
        );
    }
}

#[tokio::test]
async fn an_idle_connection_is_closed_on_either_protocol() {
    let (upstream, _) = app().await;
    for alpn in [ALPN, &[&b"http/1.1"[..]][..]] {
        let mut setup = Setup::new(&upstream);
        setup.limits = quick();
        setup.alpn = alpn;
        let app_tls = setup.start().await;
        let mut c = client(&app_tls.url).await;
        let _ = text(c.send(get("/")).await.unwrap()).await;
        assert!(!c.is_closed());
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            c.is_closed(),
            "{alpn:?}: idle past the limit must be closed"
        );
    }
}

#[tokio::test]
async fn a_slow_answer_is_not_cut_off_as_idle() {
    let (upstream, _) = app().await;
    for alpn in [ALPN, &[&b"http/1.1"[..]][..]] {
        let mut setup = Setup::new(&upstream);
        setup.limits = quick(); // every limit 300 ms; /slow takes 600 ms
        setup.alpn = alpn;
        let app_tls = setup.start().await;
        let mut c = client(&app_tls.url).await;
        let (status, body) = text(c.send(get("/slow")).await.unwrap()).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, "slow"),
            "{alpn:?}"
        );
    }
}

#[tokio::test]
async fn connections_beyond_the_limit_are_closed() {
    connections_beyond(Limits {
        max_connections: 1,
        ..Limits::default()
    })
    .await;
}

#[tokio::test]
async fn connections_beyond_a_clients_share_are_closed() {
    connections_beyond(Limits {
        max_connections_per_client: 1,
        ..Limits::default()
    })
    .await;
}

async fn connections_beyond(limits: Limits) {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.limits = limits;
    let app_tls = setup.start().await;
    let mut first = client(&app_tls.url).await;
    let _ = text(first.send(get("/")).await.unwrap()).await;
    let second = async {
        let mut c: BoundHttp = BoundHttp::connect(&app_tls.url, Peer::Any).await?;
        c.send(get("/")).await
    };
    let r = tokio::time::timeout(Duration::from_secs(3), second)
        .await
        .expect("must fail fast");
    assert!(
        r.is_err(),
        "a connection beyond the limit must not be served"
    );
    // The first is unaffected.
    let (status, _) = text(first.send(get("/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn shutdown_lets_a_request_in_progress_finish() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.limits = Limits {
        drain: Duration::from_secs(3),
        ..Limits::default()
    };
    let mut app_tls = setup.start().await;
    let mut c = client(&app_tls.url).await;
    let pending = c.send(get("/slow"));
    let stop = app_tls.shutdown.take().unwrap();
    let (r, _) = tokio::join!(pending, async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = stop.send(());
    });
    let (status, body) = text(r.unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "slow"));
    tokio::time::timeout(Duration::from_secs(5), app_tls.done)
        .await
        .expect("serve must return once drained")
        .unwrap();
}

#[tokio::test]
async fn a_request_forwarded_holds_its_turn_until_its_answer_is_relayed() {
    let (upstream, seen) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.forward = ForwardLimits {
        in_flight: 1,
        wait: Duration::from_millis(100),
        ..ForwardLimits::default()
    };
    let app_tls = setup.start().await;
    let (mut a, mut b) = (client(&app_tls.url).await, client(&app_tls.url).await);
    // /drip has its head at once and its body over 1.2 s: the turn is held all that time.
    let dripping = a.send(get("/drip")).await.unwrap();
    let r = b.send(get("/")).await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.headers()["retry-after"], "1");
    let _ = text(r).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        1,
        "the second must not reach the app"
    );
    // Once the answer has been relayed, the turn is free.
    let (_, body) = text(dripping).await;
    assert_eq!(body, "abc");
    let (status, _) = text(b.send(get("/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_client_with_its_share_forwarded_is_told_at_once_not_kept_waiting() {
    let (upstream, _) = app().await;
    let mut setup = Setup::new(&upstream);
    setup.forward = ForwardLimits {
        in_flight: 10,
        per_client: 1,
        wait: Duration::from_secs(5),
    };
    let app_tls = setup.start().await;
    // Two connections, one client (127.0.0.1).
    let (mut a, mut b) = (client(&app_tls.url).await, client(&app_tls.url).await);
    let dripping = a.send(get("/drip")).await.unwrap();
    let asked = std::time::Instant::now();
    let r = b.send(get("/")).await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        asked.elapsed() < Duration::from_secs(1),
        "the global wait is for turns, not for a client's own share"
    );
    let _ = text(r).await;
    let _ = text(dripping).await;
    let (status, _) = text(b.send(get("/")).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn get_app_tls_cert_writes_the_files_a_tls_server_reads() {
    struct Ids;
    #[tonic::async_trait]
    impl Tapp for Ids {
        async fn tls_identity(&self, app_id: &str) -> Result<TlsIdentity, String> {
            assert_eq!(app_id, APP);
            Ok(TlsIdentity {
                key_pem: "KEY".into(),
                cert_pem: "CERT".into(),
                public_key_sha256: "ab".into(),
                key_source: "kms".into(),
                issuer: "self-signed".into(),
            })
        }
        async fn evidence(&self, _: &str, _: &[u8], _: &Exporter) -> Result<Vec<u8>, String> {
            unreachable!()
        }
        async fn secret(&self, _: &str, _: &str) -> Result<Vec<u8>, String> {
            unreachable!()
        }
        async fn installed_cert(&self, _: &str) -> Result<Option<Installed>, String> {
            unreachable!()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let (k, c) = (dir.path().join("tls.key"), dir.path().join("tls.crt"));
    let id = app_tls::cert::fetch_to_files(&Ids, APP, &k, &c)
        .await
        .unwrap();
    assert_eq!(id.key_source, "kms");
    assert_eq!(std::fs::read_to_string(&k).unwrap(), "KEY");
    assert_eq!(std::fs::read_to_string(&c).unwrap(), "CERT");
    assert!(
        !format!("{id:?}").contains("KEY"),
        "Debug must not print the key"
    );
}

#[test]
fn evidence_exporter_reads_what_the_fake_writes() {
    let e = Exporter([3; 32]);
    assert_eq!(
        evidence_exporter(&evidence(APP, b"", Some(&e), "")),
        Some(e.to_hex())
    );
}
