//! HTTP over exactly one bound connection — how a client talks to an app behind app-tls.
//!
//! hyper's connection-level client is used rather than a pooled one on purpose: it owns one
//! connection and has no way to open another, so "every request after the check goes over
//! the connection that was checked" holds by construction. Once the connection closes, every
//! request fails; the caller connects and verifies again.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tracing::debug;

use super::{client, Connection, Exporter, Peer, EVIDENCE_PATH, NONCE_PARAM};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// An HTTP/2 or HTTP/1.1 client over one TLS 1.3 connection, with what is known about that
/// connection. Which protocol is the server's choice, by ALPN.
pub struct BoundHttp<B = Full<Bytes>> {
    sender: Sender<B>,
    connection: Connection,
    authority: http::uri::Authority,
}

enum Sender<B> {
    H1(http1::SendRequest<B>),
    H2(http2::SendRequest<B>),
}

impl<B> BoundHttp<B>
where
    B: hyper::body::Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<BoxError>,
{
    /// Connect to `url` (`https://host[:port]`), accepting `peer` as for [`client::config`].
    pub async fn connect(url: &str, peer: Peer) -> Result<Self, String> {
        let uri: http::Uri = url.parse().map_err(|e| format!("bad url {url}: {e}"))?;
        if uri.scheme_str() != Some("https") {
            return Err(format!(
                "{url}: a bound connection is TLS — the url must be https://"
            ));
        }
        let authority = uri
            .authority()
            .cloned()
            .ok_or_else(|| format!("{url}: no host"))?;
        let config = Arc::new(client::config(&peer, &[b"h2", b"http/1.1"])?);
        let (tls, connection) = client::dial(&uri, config)
            .await
            .map_err(|e| crate::pinned_tls::describe_connect_error(url, &e))?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        let io = TokioIo::new(tls);
        let sender = if h2 {
            let (sender, conn) = http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|e| format!("{url}: http/2: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!(error = %e, "bound http/2 connection ended");
                }
            });
            Sender::H2(sender)
        } else {
            let (sender, conn) = http1::handshake(io)
                .await
                .map_err(|e| format!("{url}: http/1.1: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!(error = %e, "bound http/1.1 connection ended");
                }
            });
            Sender::H1(sender)
        };
        Ok(Self {
            sender,
            connection,
            authority,
        })
    }

    /// This connection's exporter.
    pub fn exporter(&self) -> Exporter {
        self.connection.exporter
    }

    /// This connection: its exporter and the key the peer presented.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn is_http2(&self) -> bool {
        matches!(self.sender, Sender::H2(_))
    }

    /// Whether the connection has closed. Once it has, nothing more can be sent.
    pub fn is_closed(&self) -> bool {
        match &self.sender {
            Sender::H1(s) => s.is_closed(),
            Sender::H2(s) => s.is_closed(),
        }
    }

    /// Send `req` over this connection. Only its path and query are used from its URI; the
    /// scheme and authority are this connection's, whatever the request says.
    ///
    /// Over HTTP/1.1 one request is in progress at a time: read each response's body to the
    /// end before sending the next. Dropping a response with its body unread closes the
    /// connection, which then has to be made and verified again.
    pub async fn send(&mut self, mut req: Request<B>) -> Result<Response<Incoming>, String> {
        let path = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        match &mut self.sender {
            Sender::H1(sender) => {
                *req.uri_mut() = path.parse().map_err(|e| format!("{path}: {e}"))?;
                *req.version_mut() = http::Version::HTTP_11;
                let host = http::HeaderValue::from_str(self.authority.as_str())
                    .map_err(|e| format!("host: {e}"))?;
                req.headers_mut().insert(http::header::HOST, host);
                sender.ready().await.map_err(closed)?;
                sender.send_request(req).await.map_err(closed)
            }
            Sender::H2(sender) => {
                *req.uri_mut() = http::Uri::builder()
                    .scheme("https")
                    .authority(self.authority.clone())
                    .path_and_query(path.as_str())
                    .build()
                    .map_err(|e| format!("{path}: {e}"))?;
                *req.version_mut() = http::Version::HTTP_2;
                sender.ready().await.map_err(closed)?;
                sender.send_request(req).await.map_err(closed)
            }
        }
    }
}

impl<B> BoundHttp<B>
where
    B: hyper::body::Body + Default + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<BoxError>,
{
    /// The evidence app-tls serves at [`EVIDENCE_PATH`] for this connection, with `nonce`
    /// as its challenge. Unverified: what makes it worth anything is `verify`.
    pub async fn evidence(&mut self, nonce: &[u8]) -> Result<Vec<u8>, String> {
        // A busy app-tls says 503 with Retry-After; evidence is worth a short wait, and asking
        // again over the same connection costs nothing the binding depends on.
        let mut attempts = 0;
        loop {
            attempts += 1;
            let req = Request::get(format!(
                "{EVIDENCE_PATH}?{NONCE_PARAM}=0x{}",
                hex::encode(nonce)
            ))
            .body(B::default())
            .map_err(|e| e.to_string())?;
            let resp = self.send(req).await?;
            let status = resp.status();
            let wait = retry_wait(resp.headers().get(http::header::RETRY_AFTER));
            let body = Limited::new(resp.into_body(), crate::verify::MAX_EVIDENCE_LEN)
                .collect()
                .await
                .map_err(|e| format!("{EVIDENCE_PATH}: {e}"))?
                .to_bytes();
            if status.is_success() {
                return Ok(body.to_vec());
            }
            if status == http::StatusCode::SERVICE_UNAVAILABLE && attempts < EVIDENCE_ATTEMPTS {
                tokio::time::sleep(wait).await;
                continue;
            }
            let text = String::from_utf8_lossy(&body[..body.len().min(512)]);
            return Err(format!("{EVIDENCE_PATH}: {status}: {}", text.trim()));
        }
    }
}

/// How many times [`BoundHttp::evidence`] asks when told 503, and the longest it waits between.
const EVIDENCE_ATTEMPTS: usize = 3;
const MAX_RETRY_AFTER_SECS: u64 = 5;

/// How long to wait before asking again: what `Retry-After` says in seconds, at most
/// [`MAX_RETRY_AFTER_SECS`]; 1 s when it says nothing usable (absent, or an HTTP date).
fn retry_wait(retry_after: Option<&http::HeaderValue>) -> std::time::Duration {
    let secs = retry_after
        .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
        .unwrap_or(1);
    std::time::Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS))
}

fn closed(e: hyper::Error) -> String {
    if e.is_closed() || e.is_canceled() {
        "the bound connection has closed; a new one would carry no attestation — connect and \
         verify again"
            .to_string()
    } else {
        e.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bound_tls::server;
    use std::convert::Infallible;
    use tokio_stream::StreamExt;

    /// An HTTPS server whose every response is `<exporter of this connection> <path>`, and a
    /// handle that drops every connection it holds.
    async fn echo(alpn: &[&[u8]]) -> (String, tokio::sync::watch::Sender<bool>) {
        let (cert, key) = server::tests::identity();
        let config = Arc::new(server::server_config(&cert, &key, alpn).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let (drop_all, dropped) = tokio::sync::watch::channel(false);
        let mut incoming = server::incoming(listener, config);
        tokio::spawn(async move {
            while let Some(Ok(stream)) = incoming.next().await {
                let exporter = stream.info().exporter;
                let mut dropped = dropped.clone();
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(move |req: Request<Incoming>| async move {
                            let text = format!("{exporter} {}", req.uri().path());
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                        });
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(TokioIo::new(stream), svc);
                    tokio::select! {
                        _ = conn => {}
                        _ = dropped.changed() => {}
                    }
                });
            }
        });
        (url, drop_all)
    }

    async fn text(r: Response<Incoming>) -> String {
        let b = r.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(b.to_vec()).unwrap()
    }

    async fn every_request_goes_over_the_one_connection(alpn: &[&[u8]], h2: bool) {
        let (url, _drop) = echo(alpn).await;
        let mut c: BoundHttp = BoundHttp::connect(&url, Peer::Any).await.unwrap();
        assert_eq!(c.is_http2(), h2);
        for path in ["/a", "/b?x=1"] {
            let r = c
                .send(Request::get(path).body(Full::default()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                text(r).await,
                format!("{} {}", c.exporter(), path.split('?').next().unwrap()),
                "the server must see the exporter this client derived"
            );
        }
    }

    #[tokio::test]
    async fn http2_requests_go_over_the_connection_the_client_derived_its_exporter_from() {
        every_request_goes_over_the_one_connection(&[b"h2", b"http/1.1"], true).await;
    }

    #[tokio::test]
    async fn http1_requests_go_over_the_connection_the_client_derived_its_exporter_from() {
        every_request_goes_over_the_one_connection(&[b"http/1.1"], false).await;
    }

    #[tokio::test]
    async fn a_closed_connection_is_not_replaced() {
        for alpn in [&[b"h2".as_slice()][..], &[b"http/1.1".as_slice()][..]] {
            let (url, drop_all) = echo(alpn).await;
            let mut c: BoundHttp = BoundHttp::connect(&url, Peer::Any).await.unwrap();
            drop_all.send(true).unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let r = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                c.send(Request::get("/").body(Full::default()).unwrap()),
            )
            .await
            .expect("must fail fast, not hang");
            assert!(
                r.is_err(),
                "a request after the connection closed must fail"
            );
            assert!(c.is_closed());
        }
    }

    /// An HTTPS server that answers its first `busy` requests with 503 and `Retry-After: 0`,
    /// and every later one with "evidence"; and how many requests it has had.
    async fn busy_then_ok(busy: usize) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (cert, key) = server::tests::identity();
        let config = Arc::new(server::server_config(&cert, &key, &[b"h2"]).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let mut incoming = server::incoming(listener, config);
        tokio::spawn(async move {
            while let Some(Ok(stream)) = incoming.next().await {
                let counted = counted.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |_: Request<Incoming>| {
                        let busy_now = counted.fetch_add(1, Ordering::SeqCst) < busy;
                        async move {
                            let body = if busy_now { "busy" } else { "evidence" };
                            let mut r = Response::new(Full::new(Bytes::from(body)));
                            if busy_now {
                                *r.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
                                r.headers_mut().insert(
                                    http::header::RETRY_AFTER,
                                    http::HeaderValue::from_static("0"),
                                );
                            }
                            Ok::<_, Infallible>(r)
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (url, asked)
    }

    #[test]
    fn the_wait_before_asking_again_is_what_the_server_says_within_reason() {
        let wait = |v: Option<&str>| {
            retry_wait(v.map(|v| http::HeaderValue::from_str(v).unwrap()).as_ref()).as_secs()
        };
        assert_eq!(wait(Some("0")), 0);
        assert_eq!(wait(Some("2")), 2);
        assert_eq!(wait(Some("3600")), MAX_RETRY_AFTER_SECS);
        assert_eq!(wait(None), 1);
        assert_eq!(wait(Some("Wed, 21 Oct 2026 07:28:00 GMT")), 1);
    }

    #[tokio::test]
    async fn evidence_asks_again_when_told_busy() {
        let (url, asked) = busy_then_ok(EVIDENCE_ATTEMPTS - 1).await;
        let mut c: BoundHttp = BoundHttp::connect(&url, Peer::Any).await.unwrap();
        assert_eq!(c.evidence(b"").await.unwrap(), b"evidence");
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            EVIDENCE_ATTEMPTS
        );
    }

    #[tokio::test]
    async fn evidence_gives_up_after_its_attempts() {
        let (url, asked) = busy_then_ok(usize::MAX).await;
        let mut c: BoundHttp = BoundHttp::connect(&url, Peer::Any).await.unwrap();
        let e = c.evidence(b"").await.unwrap_err();
        assert!(e.contains("503"), "{e}");
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            EVIDENCE_ATTEMPTS
        );
    }

    #[tokio::test]
    async fn only_https_is_accepted() {
        let r = BoundHttp::<Full<Bytes>>::connect("http://127.0.0.1:1", Peer::Any).await;
        assert!(r.is_err_and(|e| e.contains("https://")));
    }
}
