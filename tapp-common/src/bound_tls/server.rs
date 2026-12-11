//! The accepting side: TLS 1.3 connections, each handed over with its exporter.
//!
//! Used by tapp-server's TLS listener (:50052) and by app-tls in front of an app. tonic's own
//! `ServerTlsConfig` can do neither thing this needs — it cannot be limited to TLS 1.3, and it
//! does not expose the session, so no exporter — so the handshake is done here with rustls.
//!
//! For tonic, [`BoundTlsStream`] is `Connected` with [`BoundConnectInfo`] as its connect-info,
//! which tonic puts into the extensions of every request on the connection. A server that
//! takes this stream therefore has `Request::remote_addr()` return `None`; the address is in
//! [`BoundConnectInfo::remote_addr`]. Nothing may infer "came over the Unix socket" from a
//! missing TCP address — that is decided by tonic's `UdsConnectInfo` alone.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use super::Exporter;

/// How long a client gets to complete the handshake. Handshakes run concurrently, each on
/// its own task, so a slow or silent client holds up only itself; this bounds how long.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshakes in progress at once. A connection beyond this is closed unanswered, so a flood
/// of clients that connect and never finish costs at most this many sockets and tasks.
pub const MAX_PENDING_HANDSHAKES: usize = 1024;

/// Handshakes one client (an IP address; IPv6 by its /64) may have in progress at once, so
/// that filling [`MAX_PENDING_HANDSHAKES`] with silent connections takes many clients rather
/// than one. A real handshake is over in a round trip or two, so this is generous.
pub const MAX_PENDING_HANDSHAKES_PER_CLIENT: usize = 64;

/// What is known about an accepted connection, and — for tonic — put into the extensions of
/// every request that arrives on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundConnectInfo {
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    /// This connection's exporter.
    pub exporter: Exporter,
}

/// One accepted TLS 1.3 connection.
pub struct BoundTlsStream {
    inner: TlsStream<TcpStream>,
    info: BoundConnectInfo,
}

impl BoundTlsStream {
    pub fn info(&self) -> &BoundConnectInfo {
        &self.info
    }

    /// The protocol agreed by ALPN, if any.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }
}

impl tonic::transport::server::Connected for BoundTlsStream {
    type ConnectInfo = BoundConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info
    }
}

impl AsyncRead for BoundTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// A rustls server config that accepts TLS 1.3 only, presenting `cert_pem` (a chain, leaf
/// first) with `key_pem`, and offering `alpn` in order of preference.
///
/// TLS 1.3 only because an exporter binds evidence to a connection only if it is unique to
/// that connection — see [`Exporter::of`].
pub fn server_config(
    cert_pem: &str,
    key_pem: &str,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, String> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("tls certificate: {e}"))?;
    if certs.is_empty() {
        return Err("tls certificate: no certificate in the PEM".into());
    }
    let key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("tls key: {e}"))?;
    let mut config = tls13()?
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls config: {e}"))?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// [`server_config`], with `certs` choosing the certificate for each handshake — by the
/// name the client asks for, say. Every certificate it hands out must carry the key the
/// evidence attests, or a bound client refuses the connection.
pub fn server_config_with(
    certs: Arc<dyn rustls::server::ResolvesServerCert>,
    alpn: &[&[u8]],
) -> Result<rustls::ServerConfig, String> {
    let mut config = tls13()?.with_cert_resolver(certs);
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

fn tls13(
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>, String> {
    Ok(rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| format!("tls versions: {e}"))?
    .with_no_client_auth())
}

/// Accept TLS connections on `listener`, each handshake on its own task, and yield the
/// completed ones. A failed or timed-out handshake is logged and dropped; it never reaches
/// the caller, and never stops the listener. The listener stops when the stream is dropped.
pub fn incoming(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
) -> tokio_stream::wrappers::ReceiverStream<Result<BoundTlsStream, io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let acceptor = TlsAcceptor::from(config);
    let pending = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_HANDSHAKES));
    let shares = super::clients::PerClient::new(MAX_PENDING_HANDSHAKES_PER_CLIENT);
    tokio::spawn(async move {
        loop {
            let (tcp, remote) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        // Typically too many open files. Back off rather than spin.
                        warn!(error = %e, "tls listener: accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
                _ = tx.closed() => break,
            };
            // This client's share first, so that it cannot hold others' slots.
            let Some(share) = shares.take(super::clients::Client::of(Some(remote))) else {
                debug!(%remote, "tls listener: this client has its share of handshakes in progress; closing");
                continue;
            };
            let Ok(slot) = pending.clone().try_acquire_owned() else {
                debug!(%remote, "tls listener: too many handshakes in progress; closing");
                continue;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, accept_one(&acceptor, tcp));
                let done = handshake.await;
                drop((slot, share));
                match done {
                    Ok(Ok(stream)) => {
                        let _ = tx.send(Ok(stream)).await;
                    }
                    Ok(Err(e)) => debug!(%remote, error = %e, "tls listener: handshake failed"),
                    Err(_) => debug!(%remote, "tls listener: handshake timed out"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

async fn accept_one(acceptor: &TlsAcceptor, tcp: TcpStream) -> io::Result<BoundTlsStream> {
    let (local_addr, remote_addr) = (tcp.local_addr().ok(), tcp.peer_addr().ok());
    let inner = acceptor.accept(tcp).await?;
    let exporter = Exporter::of(inner.get_ref().1).map_err(io::Error::other)?;
    Ok(BoundTlsStream {
        inner,
        info: BoundConnectInfo {
            local_addr,
            remote_addr,
            exporter,
        },
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bound_tls::client;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_stream::StreamExt;

    pub(crate) fn identity() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["node".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// The key `cert_pem` carries, `0x…`, as a client sees it in [`super::super::Connection`].
    pub(crate) fn key_of(cert_pem: &str) -> String {
        let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
        format!("0x{}", crate::pinned_tls::spki_sha256(&der).unwrap())
    }

    async fn listen(
        cert: &str,
        key: &str,
    ) -> (
        String,
        impl tokio_stream::Stream<Item = Result<BoundTlsStream, io::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let config = Arc::new(server_config(cert, key, &[b"h2"]).unwrap());
        (url, incoming(listener, config))
    }

    async fn dial(url: &str) -> io::Result<(tokio_rustls::client::TlsStream<TcpStream>, Exporter)> {
        connect(url).await.map(|(tls, c)| (tls, c.exporter))
    }

    async fn connect(
        url: &str,
    ) -> io::Result<(
        tokio_rustls::client::TlsStream<TcpStream>,
        crate::bound_tls::Connection,
    )> {
        client::dial(
            &url.parse().unwrap(),
            Arc::new(client::config(&crate::bound_tls::Peer::Any, &[]).unwrap()),
        )
        .await
    }

    /// The server side finishes its handshake once the client has sent its Finished, which
    /// the client does with its first write.
    async fn accepted(
        client: &mut tokio_rustls::client::TlsStream<TcpStream>,
        incoming: &mut (impl tokio_stream::Stream<Item = Result<BoundTlsStream, io::Error>> + Unpin),
    ) -> BoundTlsStream {
        client.write_all(b"x").await.unwrap();
        let mut server = incoming.next().await.unwrap().unwrap();
        let mut b = [0u8; 1];
        server.read_exact(&mut b).await.unwrap();
        server
    }

    #[tokio::test]
    async fn both_ends_of_a_connection_derive_the_same_exporter() {
        let (cert, key) = identity();
        let (url, incoming) = listen(&cert, &key).await;
        let mut incoming = Box::pin(incoming);
        let (mut client, ours) = dial(&url).await.unwrap();
        let server = accepted(&mut client, &mut incoming).await;

        assert_eq!(server.info().exporter, ours);
        assert_eq!(
            server.info().remote_addr,
            Some(client.get_ref().0.local_addr().unwrap())
        );
    }

    #[tokio::test]
    async fn a_relay_holding_the_key_gets_a_different_exporter_on_each_side() {
        // The attack this exists for. The relay has the node's key, so it can terminate the
        // caller's connection itself, and it opens its own connection to the genuine node.
        // The node's evidence names the node↔relay connection; the caller derived the
        // caller↔relay one. However the relay forwards bytes, they cannot be equal.
        let (cert, key) = identity();
        let (node_url, node_incoming) = listen(&cert, &key).await;
        let (relay_url, relay_incoming) = listen(&cert, &key).await; // same key, stolen
        let (mut node_incoming, mut relay_incoming) =
            (Box::pin(node_incoming), Box::pin(relay_incoming));

        let (mut caller, caller_derived) = dial(&relay_url).await.unwrap();
        let relay_front = accepted(&mut caller, &mut relay_incoming).await;
        let (mut relay_back, _) = dial(&node_url).await.unwrap();
        let node_side = accepted(&mut relay_back, &mut node_incoming).await;

        assert_eq!(relay_front.info().exporter, caller_derived);
        assert_ne!(
            node_side.info().exporter,
            caller_derived,
            "a relay must not be able to pass the node's binding on"
        );
    }

    #[tokio::test]
    async fn tls_1_2_is_refused() {
        let (cert, key) = identity();
        let (url, _incoming) = listen(&cert, &key).await;
        let config = crate::pinned_tls::accept_any_with(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12]),
        );
        let uri: http::Uri = url.parse().unwrap();
        let tcp = TcpStream::connect((uri.host().unwrap(), uri.port_u16().unwrap()))
            .await
            .unwrap();
        let r = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from("node").unwrap(),
                tcp,
            )
            .await;
        assert!(
            r.is_err(),
            "a TLS 1.2-only client must not get a connection"
        );
    }

    #[tokio::test]
    async fn a_silent_client_does_not_hold_up_the_next_one() {
        let (cert, key) = identity();
        let (url, incoming) = listen(&cert, &key).await;
        let mut incoming = Box::pin(incoming);
        let addr = url.trim_start_matches("https://").to_string();
        let _silent = TcpStream::connect(addr).await.unwrap(); // never handshakes
        let (mut client, _) = dial(&url).await.unwrap();
        client.write_all(b"x").await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), incoming.next()).await;
        assert!(
            matches!(next, Ok(Some(Ok(_)))),
            "the second client must be accepted while the first stalls"
        );
    }

    #[tokio::test]
    async fn one_client_cannot_hold_every_handshake_slot() {
        let (cert, key) = identity();
        let (url, incoming) = listen(&cert, &key).await;
        let mut incoming = Box::pin(incoming);
        let addr: SocketAddr = url.trim_start_matches("https://").parse().unwrap();
        let mut silent = Vec::new();
        for _ in 0..MAX_PENDING_HANDSHAKES_PER_CLIENT {
            silent.push(TcpStream::connect(addr).await.unwrap()); // never handshake
        }
        // The same client once more: closed unanswered.
        let refused = tokio::time::timeout(Duration::from_secs(5), dial(&url)).await;
        assert!(
            matches!(refused, Ok(Err(_))),
            "a client holding its share of handshakes gets no more"
        );
        // Another client is unaffected (Linux routes all of 127/8 to loopback; skipped where
        // another loopback address cannot be bound).
        let other = tokio::net::TcpSocket::new_v4().unwrap();
        if other.bind("127.0.0.2:0".parse().unwrap()).is_ok() {
            let tcp = other.connect(addr).await.unwrap();
            let config = Arc::new(client::config(&crate::bound_tls::Peer::Any, &[]).unwrap());
            let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(config)
                .connect(name, tcp)
                .await
                .expect("another client completes its handshake");
            tls.write_all(b"x").await.unwrap();
            let next = tokio::time::timeout(Duration::from_secs(5), incoming.next()).await;
            assert!(matches!(next, Ok(Some(Ok(_)))));
        }
        drop(silent);
    }

    #[test]
    fn a_pem_without_a_certificate_is_refused() {
        let (_, key) = identity();
        assert!(server_config("", &key, &[]).is_err());
    }

    #[test]
    fn a_key_that_is_not_the_certificates_is_refused() {
        let (cert, _) = identity();
        let (_, other) = identity();
        assert!(server_config(&cert, &other, &[]).is_err());
    }
}
