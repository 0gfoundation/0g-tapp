//! Accepting and keeping connections: the protocol by ALPN, the limits that stop one client
//! from holding app-tls hostage, closing connections that are no longer worth keeping, and
//! draining on shutdown.
//!
//! Request handling is [`Proxy`]'s. When a connection is no longer worth keeping is decided by
//! [`crate::liveness`]. This module puts the two together and enforces the limits.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tapp_common::bound_tls::server::BoundTlsStream;
use tokio::net::TcpListener;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_stream::StreamExt;
use tracing::{debug, info, warn};

use crate::clients::{Client, PerClient, Share};
use crate::liveness::{Activity, Tracked, Watched};
use crate::proxy::Proxy;

/// How long connections may live, and how many there may be.
#[derive(Clone, Debug)]
pub struct Limits {
    /// A connection with no request in progress for this long is closed, on either protocol.
    /// Generous on purpose: a bound client that loses its connection has to attest again.
    pub idle: Duration,
    /// How long a new connection has to complete its first request's headers.
    pub first_request: Duration,
    /// A connection with bytes to send that the client has taken none of for this long is
    /// closed: it is not reading. Otherwise a client that asks and never reads would hold a
    /// connection, and an app request, forever. This is nginx's `send_timeout`. The kernel
    /// makes room a share of its send buffer at a time, so only a client reading slower than
    /// that share per `stalled` (a few KB/s) looks the same.
    pub stalled: Duration,
    /// A connection with an answer that the client has not made room for in this long is
    /// closed. This is for HTTP/2, where a client can hold one stream still while others
    /// move; on HTTP/1.1 `stalled` comes first. Room comes half a flow-control window at a
    /// time, so this is long: a client that reads one answer slower than half its window per
    /// `unread` looks the same.
    pub unread: Duration,
    /// Connections served at once. One more is closed as soon as its handshake completes.
    pub max_connections: usize,
    /// Of those, how many one client may hold ([`crate::clients`]).
    pub max_connections_per_client: usize,
    /// Requests one HTTP/2 connection may have in progress at once.
    pub max_streams: u32,
    /// On shutdown, how long requests in progress get to finish. Under docker's 10 s grace.
    pub drain: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(300),
            first_request: Duration::from_secs(30),
            stalled: Duration::from_secs(60),
            unread: Duration::from_secs(300),
            max_connections: 4096,
            max_connections_per_client: 512,
            max_streams: 100,
            drain: Duration::from_secs(8),
        }
    }
}

/// ALPN app-tls offers, in order of preference.
pub const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// [`ALPN`], and the one a CA validating a name by TLS-ALPN-01 asks for — offered only when
/// app-tls orders its certificate itself. First: a client that offers it at all is shown the
/// challenge certificate (`certs.rs`), so it must also be the protocol agreed, and the
/// connection closed after the handshake rather than served.
pub const ALPN_WITH_ACME: &[&[u8]] = &[crate::certs::ACME_TLS_ALPN, b"h2", b"http/1.1"];

/// Accept on `listener` with `tls` (TLS 1.3 only, `bound_tls::server::server_config`, ALPN
/// [`ALPN`]) until `shutdown` resolves; then stop accepting, let requests in progress finish
/// for up to [`Limits::drain`], and return once every connection has ended.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    proxy: Arc<Proxy>,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) {
    let mut incoming = tapp_common::bound_tls::server::incoming(listener, tls);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let shares = PerClient::new(limits.max_connections_per_client);
    let (stop, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            next = incoming.next() => match next {
                Some(Ok(stream)) => {
                    let remote = stream.info().remote_addr;
                    let Some(share) = shares.take(Client::of(remote)) else {
                        warn!(
                            ?remote,
                            max = limits.max_connections_per_client,
                            "this client has its share of connections; closing this one"
                        );
                        continue;
                    };
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        warn!(
                            ?remote,
                            max = limits.max_connections,
                            "too many connections; closing this one"
                        );
                        continue;
                    };
                    connections.spawn(connection(
                        stream,
                        proxy.clone(),
                        limits.clone(),
                        stopped.clone(),
                        (slot, share),
                    ));
                }
                Some(Err(e)) => debug!(error = %e, "connection not accepted"),
                None => break,
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            _ = &mut shutdown => break,
        }
    }
    // Dropping the stream stops the accept loop; then every connection is told to finish.
    drop(incoming);
    info!(connections = connections.len(), "draining");
    let _ = stop.send(true);
    // Each connection bounds its own drain; this is a backstop.
    let all = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(limits.drain + Duration::from_secs(1), all)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}

async fn connection(
    stream: BoundTlsStream,
    proxy: Arc<Proxy>,
    limits: Limits,
    stop: watch::Receiver<bool>,
    _held: (OwnedSemaphorePermit, Share),
) {
    let info = *stream.info();
    // A CA's TLS-ALPN-01 validation: the handshake, with the challenge certificate, was the
    // whole of it (RFC 8737 §3). Nothing is served on such a connection.
    if stream.alpn_protocol() == Some(crate::certs::ACME_TLS_ALPN) {
        debug!(remote = ?info.remote_addr, "ACME validation handshake");
        return;
    }
    // The protocol comes from ALPN, never from sniffing the first bytes: a sniffing read has
    // no deadline, so a client that sends nothing would hold the connection indefinitely.
    let h2 = stream.alpn_protocol() == Some(b"h2".as_slice());
    let activity = Activity::new();
    let tracked = activity.clone();
    let conn = Arc::new(proxy.connection(info));
    let svc = hyper::service::service_fn(move |req| {
        // Waiting on the app from here until the handler has a response head. That includes
        // the upload, which the app reads as it comes: a client that stops sending its body
        // looks the same, and is bounded by upstream's wait for a head.
        let (proxy, conn, request) = (proxy.clone(), conn.clone(), tracked.begin());
        async move {
            let resp = proxy.handle(req, &conn).await;
            request.waiting_on_app(false);
            // In progress until the body has been sent, not merely until the head has.
            Ok::<_, Infallible>(resp.map(|body| Tracked::new(body, request).boxed_unsync()))
        }
    });
    let io = TokioIo::new(Watched::new(stream, activity.clone()));
    let ended = if h2 {
        let mut b = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        // Pings find a peer that vanished without closing.
        b.timer(TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(60)))
            .keep_alive_timeout(Duration::from_secs(20))
            .max_concurrent_streams(limits.max_streams);
        drive!(b.serve_connection(io, svc), &activity, &limits, stop)
    } else {
        let mut b = hyper::server::conn::http1::Builder::new();
        // hyper's own header timeout re-arms between requests and so would close an idle
        // keep-alive connection after it — a different idle policy from HTTP/2's. drive()
        // applies one policy to both instead.
        b.header_read_timeout(None);
        drive!(b.serve_connection(io, svc), &activity, &limits, stop)
    };
    if let Err(e) = ended {
        debug!(remote = ?info.remote_addr, error = %e, "connection ended");
    }
}

/// Run `conn` until it ends, reaches its [`Activity::deadline`], or is told to stop. A closing
/// connection gets [`Limits::drain`] to finish what is in progress, then is dropped.
///
/// A macro rather than a function generic over hyper's two connection types: a generic async
/// function here trips rustc's higher-ranked `Send` check on hyper's `Into<BoxError>` bounds.
macro_rules! drive {
    ($conn:expr, $activity:expr, $limits:expr, $stop:expr) => {{
        let (activity, limits, mut stop): (&Activity, &Limits, watch::Receiver<bool>) =
            ($activity, $limits, $stop);
        let mut conn = std::pin::pin!($conn);
        let mut ended = None;
        while ended.is_none() {
            let deadline = activity.deadline(limits);
            tokio::select! {
                r = conn.as_mut() => ended = Some(r),
                _ = sleep_until(deadline), if deadline.is_some() => {
                    // Looked at again: what moved since may have put it later.
                    if activity.deadline(limits).is_some_and(|t| t <= Instant::now()) {
                        debug!("idle, stalled or unread; closing");
                        break;
                    }
                }
                // Something that may have put the deadline earlier.
                _ = activity.changed.notified() => {}
                _ = stop.changed() => break,
            }
        }
        match ended {
            Some(r) => r,
            None => {
                conn.as_mut().graceful_shutdown();
                // Dropped after the drain: whatever was still in progress is cut off.
                tokio::time::timeout(limits.drain, conn)
                    .await
                    .unwrap_or(Ok(()))
            }
        }
    }};
}
use drive;

async fn sleep_until(t: Option<Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}
