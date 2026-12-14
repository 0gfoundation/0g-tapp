//! Whether a connection is still worth keeping: what its requests are waiting for, and whether
//! the client is taking what is sent to it. [`crate::serve`] closes a connection at
//! [`Activity::deadline`].
//!
//! What holds a request up decides whose fault the wait is, so three things are told apart:
//! - **The app.** It may be slow to start answering, or to send the next piece of an answer.
//!   This is never a reason to close: [`crate::upstream`] bounds the wait for a response head,
//!   and an answer may stream as long as the app likes.
//! - **The client not taking bytes.** The connection has something to send and the socket will
//!   not take it ([`Watched`]). This works the same on either protocol, as nginx's
//!   `send_timeout` does. The kernel makes room in batches, a share of its send buffer at a
//!   time (about a third on Linux), so a client that reads very slowly can look like one that
//!   has stopped.
//! - **An answer the client has not made room for.** On HTTP/2 a client can hold one stream
//!   still (by not opening its flow-control window) while the rest of the connection moves.
//!   That is seen per request: hyper stops asking that answer's body for more. Room is granted
//!   half a window at a time, so the signal is coarse, and its limit
//!   ([`Limits::unread`](crate::serve::Limits::unread)) is long.
//!
//! Each request is tracked on its own. A request that is moving never vouches for one that is
//! stuck on the same connection.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Frame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::serve::Limits;
use crate::{Body, BoxError};

/// One connection's requests, and whether its client is taking what is sent.
pub(crate) struct Activity {
    state: Mutex<State>,
    /// Mirrors `State::blocked_since.is_some()`, so that the write path, which runs on every
    /// write, takes the lock only when that changes. Sound because there is one writer: the
    /// connection's [`Watched`], which writes through `Pin<&mut Self>`.
    blocked: AtomicBool,
    /// Woken whenever the deadline may have moved earlier. One that moved later needs no wake-up:
    /// whoever waits for it looks again before acting.
    pub(crate) changed: Notify,
}

struct State {
    requests: HashMap<u64, Answer>,
    next_id: u64,
    seen_request: bool,
    /// When the last request ended, or the connection began.
    quiet_since: Instant,
    /// Since when the connection has had bytes to send that the socket would not take.
    blocked_since: Option<Instant>,
}

/// One request, from its head arriving until its response body is sent or dropped.
#[derive(Clone, Copy)]
struct Answer {
    /// Waiting for the app: for its response head, or for the next piece of its body.
    on_app: bool,
    /// When it last moved: began, got its head, or handed hyper a piece of body.
    moved: Instant,
}

impl Activity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                requests: HashMap::new(),
                next_id: 0,
                seen_request: false,
                quiet_since: Instant::now(),
                blocked_since: None,
            }),
            blocked: AtomicBool::new(false),
            changed: Notify::new(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A request has arrived. It counts as waiting on the app (its handler) until
    /// [`Request::waiting_on_app`] says otherwise.
    pub(crate) fn begin(self: &Arc<Self>) -> Request {
        let mut s = self.state();
        let id = s.next_id;
        s.next_id += 1;
        s.seen_request = true;
        s.requests.insert(
            id,
            Answer {
                on_app: true,
                moved: Instant::now(),
            },
        );
        Request {
            activity: self.clone(),
            id,
        }
    }

    /// When the connection is to be closed if nothing changes. That is the earliest of:
    /// - [`Limits::stalled`] after the socket stopped taking bytes;
    /// - for each request not waiting on the app, [`Limits::unread`] after it last moved;
    /// - with no request in progress, [`Limits::idle`] after the last one ended
    ///   ([`Limits::first_request`] before the first).
    ///
    /// `None` while every request in progress is waiting on the app and the socket is taking
    /// what it is given.
    pub(crate) fn deadline(&self, limits: &Limits) -> Option<Instant> {
        let s = self.state();
        let mut at = s.blocked_since.map(|t| t + limits.stalled);
        if s.requests.is_empty() {
            let quiet = if s.seen_request {
                limits.idle
            } else {
                limits.first_request
            };
            at = earliest(at, s.quiet_since + quiet);
        }
        for a in s.requests.values().filter(|a| !a.on_app) {
            at = earliest(at, a.moved + limits.unread);
        }
        at
    }

    fn write_blocked(&self) {
        if !self.blocked.swap(true, Ordering::SeqCst) {
            self.state().blocked_since = Some(Instant::now());
            self.changed.notify_one();
        }
    }

    fn write_taken(&self) {
        if self.blocked.swap(false, Ordering::SeqCst) {
            self.state().blocked_since = None;
        }
    }
}

fn earliest(a: Option<Instant>, b: Instant) -> Option<Instant> {
    Some(a.map_or(b, |a| a.min(b)))
}

/// One request in progress. Dropping it ends the request.
pub(crate) struct Request {
    activity: Arc<Activity>,
    id: u64,
}

impl Request {
    /// The request is now waiting on the app, or no longer is. Either way, it has just moved.
    pub(crate) fn waiting_on_app(&self, on_app: bool) {
        let mut s = self.activity.state();
        let Some(a) = s.requests.get_mut(&self.id) else {
            return;
        };
        let was = std::mem::replace(&mut a.on_app, on_app);
        a.moved = Instant::now();
        drop(s);
        if was && !on_app {
            self.activity.changed.notify_one();
        }
    }

    fn moved(&self) {
        if let Some(a) = self.activity.state().requests.get_mut(&self.id) {
            a.moved = Instant::now();
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        let mut s = self.activity.state();
        s.requests.remove(&self.id);
        if s.requests.is_empty() {
            s.quiet_since = Instant::now();
        }
        drop(s);
        self.activity.changed.notify_one();
    }
}

/// A response body that keeps its [`Request`] in progress until the body is done or dropped.
/// It records whether the request is waiting on the app (its last poll was `Pending`) or has
/// just moved (a frame was handed to hyper). When hyper stops asking it for more, the client
/// has not made room.
pub(crate) struct Tracked {
    inner: Body,
    request: Request,
    waiting: bool,
}

impl Tracked {
    pub(crate) fn new(inner: Body, request: Request) -> Self {
        Self {
            inner,
            request,
            waiting: false,
        }
    }
}

impl hyper::body::Body for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match (&polled, self.waiting) {
            (Poll::Pending, false) => {
                self.waiting = true;
                self.request.waiting_on_app(true);
            }
            (Poll::Pending, true) => {}
            (Poll::Ready(_), true) => {
                self.waiting = false;
                self.request.waiting_on_app(false);
            }
            (Poll::Ready(_), false) => self.request.moved(),
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The connection's stream, watched for writes the client is not taking. A write or flush
/// that cannot complete marks the connection blocked, and one that takes bytes clears it.
/// This sits beneath the protocol, so it is the same on HTTP/1.1 and HTTP/2. It sees what
/// the kernel lets through, to within rustls's buffer.
pub(crate) struct Watched<T> {
    inner: T,
    activity: Arc<Activity>,
}

impl<T> Watched<T> {
    pub(crate) fn new(inner: T, activity: Arc<Activity>) -> Self {
        Self { inner, activity }
    }

    fn wrote(&self, r: &Poll<io::Result<usize>>) {
        match r {
            Poll::Pending => self.activity.write_blocked(),
            Poll::Ready(Ok(n)) if *n > 0 => self.activity.write_taken(),
            Poll::Ready(_) => {}
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(&r);
        r
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(&r);
        r
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        match &r {
            Poll::Pending => self.activity.write_blocked(),
            Poll::Ready(Ok(())) => self.activity.write_taken(),
            Poll::Ready(Err(_)) => {}
        }
        r
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limits() -> Limits {
        Limits {
            idle: Duration::from_secs(100),
            first_request: Duration::from_secs(10),
            stalled: Duration::from_secs(20),
            unread: Duration::from_secs(50),
            ..Limits::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_follows_what_the_connection_is_waiting_for() {
        let l = limits();
        let a = Activity::new();
        let start = Instant::now();
        assert_eq!(a.deadline(&l), Some(start + l.first_request));

        // Waiting on the app: no deadline at all.
        let r = a.begin();
        assert_eq!(a.deadline(&l), None);

        // Answered, and the client has not made room for it.
        tokio::time::advance(Duration::from_secs(1)).await;
        r.waiting_on_app(false);
        let answered = Instant::now();
        assert_eq!(a.deadline(&l), Some(answered + l.unread));

        // The socket stops taking bytes: the earlier of the two.
        a.write_blocked();
        assert_eq!(a.deadline(&l), Some(answered + l.stalled));
        a.write_taken();
        assert_eq!(a.deadline(&l), Some(answered + l.unread));

        // Done: idle from now.
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(r);
        assert_eq!(a.deadline(&l), Some(Instant::now() + l.idle));
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_that_moves_does_not_vouch_for_one_that_is_stuck() {
        let l = limits();
        let a = Activity::new();
        let stuck = a.begin();
        stuck.waiting_on_app(false);
        let stuck_at = Instant::now();
        // Others come and go, and one waits on the app; none of it moves the stuck one's limit.
        let on_app = a.begin();
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(1)).await;
            let other = a.begin();
            other.waiting_on_app(false);
            drop(other);
        }
        assert_eq!(a.deadline(&l), Some(stuck_at + l.unread));
        drop(on_app);
        assert_eq!(a.deadline(&l), Some(stuck_at + l.unread));
    }

    #[tokio::test]
    async fn a_client_that_takes_bytes_however_slowly_never_looks_blocked_for_long() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let a = Activity::new();
        // A pipe that, like a socket, takes more as soon as the other end reads any.
        let (server, mut client) = tokio::io::duplex(16 << 10);
        let mut w = Watched::new(server, a.clone());
        let writer = tokio::spawn(async move {
            let chunk = vec![0u8; 4 << 10];
            while w.write_all(&chunk).await.is_ok() {}
        });
        // 1 KB every 10 ms: far slower than the writer would go.
        let mut longest = Duration::ZERO;
        let mut buf = [0u8; 1024];
        for _ in 0..50 {
            client.read_exact(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            if let Some(t) = a.state().blocked_since {
                longest = longest.max(t.elapsed());
            }
        }
        assert!(
            longest < Duration::from_millis(250),
            "blocked for {longest:?}"
        );
        // It stops reading: blocked, and staying so.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let since = a.state().blocked_since.expect("blocked");
        assert!(since.elapsed() >= Duration::from_millis(250));
        writer.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocked_socket_counts_after_the_last_request_has_ended() {
        // hyper has taken the whole answer, and the end of it is still waiting to go out.
        let l = limits();
        let a = Activity::new();
        drop(a.begin());
        a.write_blocked();
        assert_eq!(a.deadline(&l), Some(Instant::now() + l.stalled));
    }

    #[tokio::test(start_paused = true)]
    async fn a_blocked_socket_counts_even_while_the_app_is_answering() {
        let l = limits();
        let a = Activity::new();
        let _r = a.begin();
        a.write_blocked();
        let blocked = Instant::now();
        tokio::time::advance(Duration::from_secs(5)).await;
        // Blocked again without having taken anything: still the first moment.
        a.write_blocked();
        assert_eq!(a.deadline(&l), Some(blocked + l.stalled));
    }
}
