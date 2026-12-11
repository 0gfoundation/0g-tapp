//! Forwarding to the app: everything app-tls does not answer itself.
//!
//! A plain reverse proxy over the compose network: the request as received, minus what belongs
//! to the hop rather than the message, with the forwarding headers app-tls vouches for. The app
//! needs no change. Not supported (yet): protocol upgrades such as WebSocket — `Upgrade` is a
//! hop-by-hop header and is dropped, so the app sees an ordinary request.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;

use crate::clients::{self, PerClient, Share};
use crate::{full, Body, BoxError};

/// How long the app gets to accept a connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the app gets to start answering — its response head, not its whole body, which
/// may stream for as long as it likes. Generous, for apps that think before they speak.
pub const RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(300);

/// Idle connections to the app kept for reuse; more are closed once their requests end.
const MAX_IDLE_TO_APP: usize = 256;

/// How much is forwarded to the app at once. Each request forwarded holds a connection to the
/// app (over HTTP/1.1, one each) until its answer has been relayed, so without a bound the
/// clients' HTTP/2 streams would set the number: thousands of connections times 100 streams.
#[derive(Clone, Debug)]
pub struct ForwardLimits {
    /// Requests forwarded at once, across all connections, from the request being sent until
    /// the answer has been relayed or dropped.
    pub in_flight: usize,
    /// Of those, how many one client may have ([`crate::clients`]). One more gets 503 at
    /// once: it would only be waiting on itself.
    pub per_client: usize,
    /// How long a request waits for a turn before 503 with Retry-After.
    pub wait: Duration,
}

impl Default for ForwardLimits {
    fn default() -> Self {
        Self {
            in_flight: 4096,
            per_client: 512,
            wait: Duration::from_secs(10),
        }
    }
}

/// The app app-tls forwards to.
pub struct Upstream {
    authority: http::uri::Authority,
    http2: bool,
    client: Client<HttpConnector, Incoming>,
    limits: ForwardLimits,
    turns: Arc<Semaphore>,
    shares: Arc<PerClient>,
}

impl Upstream {
    /// `url`: `http://host:port` on the compose network. `http2`: speak HTTP/2 without TLS
    /// (h2c) to it — for gRPC apps; otherwise HTTP/1.1, whatever the client spoke.
    pub fn new(url: &str, http2: bool) -> Result<Self, String> {
        let uri: Uri = url.parse().map_err(|e| format!("--upstream {url}: {e}"))?;
        // The hop to the app stays inside the TD's compose network; TLS on it would protect
        // nothing the TD does not already, and is not offered.
        if uri.scheme_str() != Some("http") {
            return Err(format!("--upstream {url}: must be http://host:port"));
        }
        if uri.path_and_query().is_some_and(|p| p.as_str() != "/") {
            return Err(format!(
                "--upstream {url}: a path is not supported; requests keep theirs"
            ));
        }
        let authority = uri
            .authority()
            .cloned()
            .ok_or_else(|| format!("--upstream {url}: no host"))?;
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(MAX_IDLE_TO_APP)
            .http2_only(http2)
            .build(connector);
        Ok(Self {
            authority,
            http2,
            client,
            limits: ForwardLimits::default(),
            turns: Arc::new(Semaphore::new(0)),
            shares: PerClient::new(0),
        }
        .with_limits(ForwardLimits::default()))
    }

    pub fn with_limits(self, limits: ForwardLimits) -> Self {
        Self {
            turns: Arc::new(Semaphore::new(limits.in_flight)),
            shares: PerClient::new(limits.per_client),
            limits,
            ..self
        }
    }

    /// Forward `req`, which arrived over a connection from `remote`, and relay the answer.
    /// An app that cannot be reached is a 502, and one that does not start answering within
    /// [`RESPONSE_HEAD_TIMEOUT`] a 504. A request from a client that already has
    /// [`ForwardLimits::per_client`] forwarded is a 503 at once; one that finds
    /// [`ForwardLimits::in_flight`] forwarded, and none ending within [`ForwardLimits::wait`],
    /// a 503 then.
    pub async fn forward(
        &self,
        req: Request<Incoming>,
        remote: Option<SocketAddr>,
    ) -> Response<Body> {
        let req = match self.rewrite(req, remote) {
            Ok(req) => req,
            Err(e) => return plain(StatusCode::BAD_REQUEST, e),
        };
        // This client's share first, so that it cannot hold others' turns while it waits.
        let Some(share) = self.shares.take(clients::Client::of(remote)) else {
            warn!(
                ?remote,
                max = self.limits.per_client,
                "this client has its share forwarded"
            );
            return busy();
        };
        let Ok(Ok(turn)) =
            tokio::time::timeout(self.limits.wait, self.turns.clone().acquire_owned()).await
        else {
            warn!(upstream = %self.authority, max = self.limits.in_flight, "too much forwarded at once");
            return busy();
        };
        match tokio::time::timeout(RESPONSE_HEAD_TIMEOUT, self.client.request(req)).await {
            Ok(Ok(resp)) => {
                let (mut parts, body) = resp.into_parts();
                strip_hop_by_hop(&mut parts.headers, false);
                let body = Holding {
                    inner: body.map_err(Into::into).boxed_unsync(),
                    _held: (turn, share),
                };
                Response::from_parts(parts, body.boxed_unsync())
            }
            Ok(Err(e)) => {
                warn!(error = %e, upstream = %self.authority, "app unreachable");
                plain(StatusCode::BAD_GATEWAY, "the app did not answer")
            }
            Err(_) => {
                warn!(upstream = %self.authority, "app did not start answering in time");
                plain(
                    StatusCode::GATEWAY_TIMEOUT,
                    "the app did not answer in time",
                )
            }
        }
    }

    fn rewrite(
        &self,
        req: Request<Incoming>,
        remote: Option<SocketAddr>,
    ) -> Result<Request<Incoming>, String> {
        let (mut parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
        // What the client asked for: HTTP/2 says it in the URI, HTTP/1.1 in Host.
        let original_host = parts
            .uri
            .authority()
            .map(|a| a.as_str().to_string())
            .or_else(|| {
                parts
                    .headers
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string)
            });
        parts.uri = Uri::builder()
            .scheme(http::uri::Scheme::HTTP)
            .authority(self.authority.clone())
            .path_and_query(path)
            .build()
            .map_err(|e| e.to_string())?;
        parts.version = if self.http2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        let h = &mut parts.headers;
        strip_hop_by_hop(h, true);
        if !self.http2 {
            join_cookies(h);
        }
        // The app's own name, as any reverse proxy sends by default; what the client used goes
        // in X-Forwarded-Host.
        h.remove(header::HOST);
        set_forwarded(h, original_host.as_deref(), remote);
        Ok(Request::from_parts(parts, body))
    }
}

/// Forwarding headers say what app-tls saw, and nothing a client claimed. app-tls is always the
/// first hop that reads HTTP — anything in front of it would have to terminate TLS, and with it
/// the binding — so every such header that arrives was written by the client.
fn set_forwarded(h: &mut HeaderMap, original_host: Option<&str>, remote: Option<SocketAddr>) {
    // Every X-Forwarded-*, not only the common ones: X-Forwarded-Client-Cert, -User, -Email,
    // -Ssl and the like are read as identity or scheme by apps used to a proxy that sets them.
    let claimed: Vec<HeaderName> = h
        .keys()
        .filter(|n| {
            let n = n.as_str();
            n == "forwarded" || n == "x-real-ip" || n.starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for n in claimed {
        h.remove(n);
    }
    if let Some(host) = original_host.and_then(|v| HeaderValue::from_str(v).ok()) {
        h.insert(HeaderName::from_static("x-forwarded-host"), host);
    }
    h.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Some(ip) = remote.and_then(|r| HeaderValue::from_str(&r.ip().to_string()).ok()) {
        h.insert(HeaderName::from_static("x-forwarded-for"), ip);
    }
}

/// HTTP/2 lets a client send its cookies as separate fields; HTTP/1.1 requires one, joined with
/// "; " (RFC 9113 §8.2.3). Neither hyper nor h2 joins them, and a server that joins them with ","
/// as for other fields misreads every cookie after the first.
fn join_cookies(h: &mut HeaderMap) {
    if h.get_all(header::COOKIE).iter().count() < 2 {
        return;
    }
    let joined = h
        .get_all(header::COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect::<Vec<_>>()
        .join(b"; ".as_slice());
    if let Ok(v) = HeaderValue::from_bytes(&joined) {
        h.insert(header::COOKIE, v);
    }
}

fn busy() -> Response<Body> {
    let mut r = plain(StatusCode::SERVICE_UNAVAILABLE, "busy; retry");
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    r
}

/// An answer from the app that holds its forwarding turn, and its client's share, until it has
/// been relayed or dropped.
struct Holding {
    inner: Body,
    _held: (OwnedSemaphorePermit, Share),
}

impl hyper::body::Body for Holding {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Remove what belongs to one hop rather than to the message (RFC 9110 §7.6.1): the fields
/// `Connection` names, and the standard hop-by-hop ones. `TE: trailers` survives when
/// `keep_te_trailers` (requests, where it says trailers are welcome — gRPC requires it); other
/// `TE` values go. `Trailer` is not hop-by-hop and stays: an HTTP/1.1 sender transmits only the
/// trailer fields it declares.
fn strip_hop_by_hop(h: &mut HeaderMap, keep_te_trailers: bool) {
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .collect();
    let te_trailers = keep_te_trailers
        && h.get_all(header::TE).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("trailers"))
            })
        });
    for n in named {
        h.remove(n);
    }
    for n in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        h.remove(n);
    }
    if te_trailers {
        h.insert(header::TE, HeaderValue::from_static("trailers"));
    }
}

/// A short plain-text response app-tls writes itself.
pub fn plain(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    let mut text = text.into();
    text.push('\n');
    let mut r = Response::new(full(text));
    *r.status_mut() = status;
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn hop_by_hop_fields_and_those_connection_names_do_not_pass() {
        let mut h = headers(&[
            ("connection", "keep-alive, x-secret-hop"),
            ("keep-alive", "timeout=5"),
            ("x-secret-hop", "1"),
            ("upgrade", "websocket"),
            ("proxy-authorization", "Basic xxx"),
            ("transfer-encoding", "chunked"),
            ("te", "gzip"),
            ("trailer", "grpc-status"),
            ("x-app", "kept"),
            ("authorization", "Bearer kept"),
        ]);
        strip_hop_by_hop(&mut h, true);
        let mut left: Vec<_> = h.keys().map(|k| k.as_str()).collect();
        left.sort();
        assert_eq!(left, vec!["authorization", "trailer", "x-app"]);
    }

    #[test]
    fn te_trailers_survives_in_a_request_and_nothing_else_of_te_does() {
        let mut h = headers(&[("te", "gzip, trailers")]);
        strip_hop_by_hop(&mut h, true);
        assert_eq!(h.get(header::TE).unwrap(), "trailers");
        let mut h = headers(&[("te", "gzip"), ("te", "trailers")]);
        strip_hop_by_hop(&mut h, true);
        assert_eq!(h.get(header::TE).unwrap(), "trailers");
        let mut h = headers(&[("te", "trailers")]);
        strip_hop_by_hop(&mut h, false);
        assert!(h.get(header::TE).is_none());
    }

    #[test]
    fn split_cookies_are_joined_for_http1() {
        let mut h = headers(&[("cookie", "a=1"), ("cookie", "b=2")]);
        join_cookies(&mut h);
        let all: Vec<_> = h.get_all(header::COOKIE).iter().collect();
        assert_eq!(all, vec!["a=1; b=2"]);
    }

    #[test]
    fn forwarding_headers_say_what_app_tls_saw_not_what_the_client_claimed() {
        let mut h = headers(&[
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-for", "7.7.7.7"),
            ("forwarded", "for=6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-proto", "http"),
            ("x-forwarded-host", "evil"),
            ("x-forwarded-port", "1"),
            ("x-forwarded-client-cert", "Hash=evil;Subject=\"CN=admin\""),
            ("x-forwarded-user", "admin"),
            ("x-forwarded-ssl", "on"),
        ]);
        set_forwarded(
            &mut h,
            Some("app.example:443"),
            Some("10.0.0.9:5555".parse().unwrap()),
        );
        let all = |n: &str| -> Vec<String> {
            h.get_all(n)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(all("x-forwarded-for"), vec!["10.0.0.9"]);
        assert_eq!(all("x-forwarded-proto"), vec!["https"]);
        assert_eq!(all("x-forwarded-host"), vec!["app.example:443"]);
        assert!(all("forwarded").is_empty());
        assert!(all("x-real-ip").is_empty());
        assert!(all("x-forwarded-port").is_empty());
        for claimed in [
            "x-forwarded-client-cert",
            "x-forwarded-user",
            "x-forwarded-ssl",
        ] {
            assert!(all(claimed).is_empty(), "{claimed} is the client's claim");
        }
    }

    #[test]
    fn an_upstream_is_plain_http_without_a_path() {
        assert!(Upstream::new("http://web:80", false).is_ok());
        assert!(Upstream::new("http://web:80/", false).is_ok());
        assert!(Upstream::new("https://web:443", false).is_err());
        assert!(Upstream::new("http://web:80/api", false).is_err());
        assert!(Upstream::new("web:80", false).is_err());
    }
}
