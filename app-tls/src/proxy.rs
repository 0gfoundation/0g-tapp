//! Answering one request: evidence bound to the connection it came over, or the app's answer.
//!
//! A request for [`EVIDENCE_PATH`] is answered here, with evidence tapp-server produced for this
//! app naming *that* connection's exporter; every other request goes to the app ([`Upstream`]).
//! A client that finds its own exporter in the evidence knows its connection ends in this TEE —
//! a copy of the app's TLS key elsewhere cannot produce that — and sends the rest of its
//! requests on it. How connections are accepted and kept is [`crate::serve`]'s.

use std::sync::Arc;
use std::time::Duration;

use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use tapp_common::bound_tls::server::BoundConnectInfo;
use tapp_common::bound_tls::{self, EVIDENCE_PATH, NONCE_PARAM};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::clients::{Client, PerClient};
use crate::tapp::Tapp;
use crate::upstream::{plain, Upstream};
use crate::{full, Body};

/// How much evidence is produced at once. Each request makes tapp-server produce a quote, and
/// the path is open to anyone who can reach the app. A request beyond these gets 503 with
/// Retry-After.
#[derive(Clone, Debug)]
pub struct EvidenceLimits {
    /// Evidence requests in progress at once, across all connections.
    pub in_flight: usize,
    /// How long a request waits for one of those turns before 503.
    pub wait: Duration,
    /// Evidence requests one connection may have in progress at once. One more gets 503 at
    /// once, without waiting: it would only be waiting on itself.
    pub per_connection: usize,
    /// Evidence requests one client (an IP address) may have in progress or waiting at once,
    /// across its connections, so that one client cannot take every turn by opening many
    /// connections. One more gets 503 at once (`BoundHttp` retries). Half of `in_flight`, so
    /// one client never holds every turn; behind a NAT, a load balancer that hides addresses or
    /// docker's proxy, many clients are one address and share it.
    pub per_client: usize,
}

impl Default for EvidenceLimits {
    fn default() -> Self {
        Self {
            in_flight: 16,
            wait: Duration::from_secs(5),
            per_connection: 2,
            per_client: 8,
        }
    }
}

/// One app's front door.
pub struct Proxy {
    app_id: String,
    tapp: Arc<dyn Tapp>,
    upstream: Upstream,
    evidence: EvidenceLimits,
    evidence_slots: Semaphore,
    evidence_shares: Arc<PerClient>,
}

/// What a request's handler knows about the connection it came over, and what requests on
/// that connection share. Made by [`Proxy::connection`].
pub struct Conn {
    pub info: BoundConnectInfo,
    evidence: Semaphore,
}

impl Proxy {
    pub fn new(app_id: String, tapp: Arc<dyn Tapp>, upstream: Upstream) -> Self {
        Self {
            app_id,
            tapp,
            upstream,
            evidence_slots: Semaphore::new(EvidenceLimits::default().in_flight),
            evidence_shares: PerClient::new(EvidenceLimits::default().per_client),
            evidence: EvidenceLimits::default(),
        }
    }

    pub fn with_evidence_limits(self, limits: EvidenceLimits) -> Self {
        Self {
            evidence_slots: Semaphore::new(limits.in_flight),
            evidence_shares: PerClient::new(limits.per_client),
            evidence: limits,
            ..self
        }
    }

    /// The state for a new connection, described by `info`.
    pub fn connection(&self, info: BoundConnectInfo) -> Conn {
        Conn {
            info,
            evidence: Semaphore::new(self.evidence.per_connection),
        }
    }

    /// Answer `req`, which arrived on the connection `conn` describes.
    pub async fn handle(&self, req: Request<Incoming>, conn: &Conn) -> Response<Body> {
        // A 2xx to CONNECT means "the tunnel is open" to the client's HTTP stack, and there is
        // no tunnel: app-tls forwards requests, not streams.
        if req.method() == Method::CONNECT {
            return plain(StatusCode::METHOD_NOT_ALLOWED, "CONNECT is not supported");
        }
        // Exactly this path. Variants of it (a trailing slash, `//`) go to the app like any
        // other path; no client looks for evidence there, and the app cannot answer one with
        // evidence naming the connection, since it never learns the exporter.
        if req.uri().path() == EVIDENCE_PATH {
            return self.evidence(&req, conn).await;
        }
        self.upstream.forward(req, conn.info.remote_addr).await
    }

    /// Evidence for this app that names `conn`'s connection.
    async fn evidence(&self, req: &Request<Incoming>, conn: &Conn) -> Response<Body> {
        let exporter = &conn.info.exporter;
        if req.method() != Method::GET {
            let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "GET only");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return r;
        }
        let nonce = match nonce_of(req.uri().query()) {
            Ok(n) => n,
            Err(e) => return plain(StatusCode::BAD_REQUEST, e),
        };
        // This connection's share first, so that it cannot hold others' turns while it waits.
        let Ok(_ours) = conn.evidence.try_acquire() else {
            return busy("this connection already has evidence requests in progress");
        };
        let Some(_share) = self.evidence_shares.take(Client::of(conn.info.remote_addr)) else {
            return busy("this client already has its share of evidence requests in progress");
        };
        let Ok(Ok(_turn)) =
            tokio::time::timeout(self.evidence.wait, self.evidence_slots.acquire()).await
        else {
            return busy("busy producing evidence");
        };
        let evidence = match self.tapp.evidence(&self.app_id, &nonce, exporter).await {
            Ok(e) => e,
            Err(e) => {
                warn!(app_id = %self.app_id, error = %e, "evidence refused");
                // tapp-server's reason is relayed: it says nothing GetEvidence on the node's own
                // public port would not, and "app not found" is what a wrong --app-id looks like.
                return plain(StatusCode::BAD_GATEWAY, format!("no evidence: {e}"));
            }
        };
        // Evidence that does not name this connection cannot pass a client's check, and a
        // client that got it would see only "mismatch". Say what is actually wrong instead:
        // the usual reason is a tapp-server that predates the field and ignored it.
        let named = bound_tls::evidence_exporter(&evidence);
        if !named.as_deref().is_some_and(|n| exporter.matches(n)) {
            warn!(app_id = %self.app_id, named = ?named, "evidence does not name this connection");
            return plain(
                StatusCode::BAD_GATEWAY,
                "tapp-server did not bind the evidence to this connection (it needs 0.12.0 or later)",
            );
        }
        let mut r = Response::new(full(evidence));
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        // Bound to one connection and one challenge: worthless to anyone else, and to a cache.
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }
}

fn busy(why: &str) -> Response<Body> {
    let mut r = plain(StatusCode::SERVICE_UNAVAILABLE, format!("{why}; retry"));
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    r
}

/// The challenge in `query`: the [`NONCE_PARAM`] parameter, hex with or without `0x`. Absent
/// is an empty challenge — the exporter is unique to the connection, so the evidence is fresh
/// to this caller even so.
fn nonce_of(query: Option<&str>) -> Result<Vec<u8>, String> {
    let mut found = None;
    for pair in query.unwrap_or("").split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k != NONCE_PARAM {
            continue;
        }
        if found.is_some() {
            return Err(format!("{NONCE_PARAM} given more than once"));
        }
        found = Some(v);
    }
    let Some(hex_nonce) = found else {
        return Ok(Vec::new());
    };
    let nonce = hex::decode(hex_nonce.strip_prefix("0x").unwrap_or(hex_nonce))
        .map_err(|e| format!("{NONCE_PARAM} must be hex: {e}"))?;
    if nonce.len() > tapp_common::report_data::MAX_NONCE_LEN {
        return Err(format!(
            "{NONCE_PARAM} must be at most {} bytes",
            tapp_common::report_data::MAX_NONCE_LEN
        ));
    }
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonce_is_hex_with_or_without_0x() {
        assert_eq!(nonce_of(Some("nonce=0xabcd")), Ok(vec![0xab, 0xcd]));
        assert_eq!(nonce_of(Some("x=1&nonce=abcd")), Ok(vec![0xab, 0xcd]));
        assert_eq!(nonce_of(None), Ok(vec![]));
        assert_eq!(nonce_of(Some("x=1")), Ok(vec![]));
    }

    #[test]
    fn a_nonce_that_is_ambiguous_malformed_or_too_long_is_refused() {
        assert!(nonce_of(Some("nonce=ab&nonce=cd")).is_err());
        assert!(nonce_of(Some("nonce=xyz")).is_err());
        assert!(nonce_of(Some("nonce=%61%62")).is_err());
        let long = "ab".repeat(tapp_common::report_data::MAX_NONCE_LEN + 1);
        assert!(nonce_of(Some(&format!("nonce={long}"))).is_err());
        let max = "ab".repeat(tapp_common::report_data::MAX_NONCE_LEN);
        assert!(nonce_of(Some(&format!("nonce={max}"))).is_ok());
    }
}
