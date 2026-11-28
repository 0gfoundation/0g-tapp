//! The TLS listener (`tls_bind_address`, :50052), which attaches each connection's TLS
//! exporter to the requests that arrive on it.
//!
//! tonic's own `ServerTlsConfig` can do neither thing this needs: it cannot be limited to
//! TLS 1.3, and it does not expose the session, so no exporter. So the handshake is done
//! here with rustls, and each accepted stream carries its exporter as tonic connect-info,
//! which tonic puts into every request's extensions. `GetEvidence` reads it from there into
//! `runtime_data.tls_exporter` — see `tapp_common::report_data::RuntimeData::tls_exporter`
//! for what that buys a client.
//!
//! The connect-info is [`BoundConnectInfo`] rather than tonic's `TcpConnectInfo`, so on this
//! listener `Request::remote_addr()` is `None`; the address is in [`BoundConnectInfo::tcp`].
//! Nothing may infer "came over the Unix socket" from a missing TCP address — locality is
//! decided by the presence of `UdsConnectInfo` alone (see `auth_layer`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tapp_common::report_data::TLS_EXPORTER_LEN;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tonic::transport::server::{Connected, TcpConnectInfo};
use tracing::{debug, warn};

/// How long a client gets to complete the handshake. Handshakes run concurrently, each on
/// its own task, so a slow or silent client holds up only itself; this bounds how long.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The exporter of the connection a request arrived on, under
/// `tapp_common::report_data::TLS_EXPORTER_LABEL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsExporter(pub [u8; TLS_EXPORTER_LEN]);

/// What tonic records for each connection on this listener, and puts into the extensions of
/// every request that arrives on it.
#[derive(Clone, Debug)]
pub struct BoundConnectInfo {
    pub tcp: TcpConnectInfo,
    pub exporter: TlsExporter,
}

/// One accepted TLS 1.3 connection.
pub struct BoundTlsStream {
    inner: TlsStream<TcpStream>,
    info: BoundConnectInfo,
}

impl Connected for BoundTlsStream {
    type ConnectInfo = BoundConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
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

/// The listener's rustls config: TLS 1.3 only, HTTP/2, the node's certificate and key.
///
/// TLS 1.3 only because an exporter binds evidence to a connection only if it is unique to
/// that connection, which TLS 1.2 guarantees only with an extension a client may leave out
/// (see `tapp_common::pinned_tls::tls_exporter`). Every client this listener has —
/// tapp-cli, the scan, the KMS, grpcurl — speaks TLS 1.3.
pub fn server_config(cert_pem: &str, key_pem: &str) -> Result<rustls::ServerConfig, String> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("tls certificate: {e}"))?;
    let key =
        PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| format!("tls key: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| format!("tls versions: {e}"))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("tls config: {e}"))?;
    // gRPC is HTTP/2. tonic sets this itself when it owns the TLS; here we do.
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Accept TLS connections on `listener`, each handshake on its own task, and yield the
/// completed ones. A failed or timed-out handshake is logged and dropped; it never reaches
/// tonic, and never stops the listener.
pub fn incoming(
    listener: TcpListener,
    config: Arc<rustls::ServerConfig>,
) -> tokio_stream::wrappers::ReceiverStream<Result<BoundTlsStream, io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        loop {
            let (tcp, remote) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Typically too many open files. Back off rather than spin.
                    warn!(error = %e, "tls listener: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if tx.is_closed() {
                break;
            }
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, accept_one(&acceptor, tcp)).await {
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
    let tcp_info = TcpConnectInfo {
        local_addr: tcp.local_addr().ok(),
        remote_addr: tcp.peer_addr().ok(),
    };
    let inner = acceptor.accept(tcp).await?;
    let exporter =
        tapp_common::pinned_tls::tls_exporter(inner.get_ref().1).map_err(io::Error::other)?;
    Ok(BoundTlsStream {
        inner,
        info: BoundConnectInfo {
            tcp: tcp_info,
            exporter: TlsExporter(exporter),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_stream::StreamExt;

    fn identity() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["node".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    }

    async fn listen(
        cert: &str,
        key: &str,
    ) -> (
        std::net::SocketAddr,
        impl tokio_stream::Stream<Item = Result<BoundTlsStream, io::Error>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(server_config(cert, key).unwrap());
        (addr, incoming(listener, config))
    }

    /// Any certificate: what is under test is the exporter, not the trust decision.
    fn client_config(
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(versions)
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCert))
                .with_no_client_auth(),
        )
    }

    #[derive(Debug)]
    struct AnyCert;
    impl rustls::client::danger::ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    async fn dial(
        addr: std::net::SocketAddr,
        config: Arc<rustls::ClientConfig>,
    ) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(addr).await?;
        tokio_rustls::TlsConnector::from(config)
            .connect(
                rustls::pki_types::ServerName::try_from("node").unwrap(),
                tcp,
            )
            .await
    }

    #[tokio::test]
    async fn both_ends_of_a_connection_derive_the_same_exporter() {
        let (cert, key) = identity();
        let (addr, mut incoming) = listen(&cert, &key).await;
        let mut client = dial(addr, client_config(&[&rustls::version::TLS13]))
            .await
            .unwrap();
        // The server side finishes its handshake once the client has sent its Finished.
        client.write_all(b"x").await.unwrap();
        let mut server = incoming.next().await.unwrap().unwrap();
        let mut b = [0u8; 1];
        server.read_exact(&mut b).await.unwrap();

        let ours = tapp_common::pinned_tls::tls_exporter(client.get_ref().1).unwrap();
        assert_eq!(server.connect_info().exporter, TlsExporter(ours));
        assert_eq!(
            server.connect_info().tcp.remote_addr,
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
        let (node_addr, mut node_incoming) = listen(&cert, &key).await;
        let (relay_addr, mut relay_incoming) = listen(&cert, &key).await; // same key, stolen

        let mut caller = dial(relay_addr, client_config(&[&rustls::version::TLS13]))
            .await
            .unwrap();
        caller.write_all(b"x").await.unwrap();
        let relay_front = relay_incoming.next().await.unwrap().unwrap();

        let mut relay_back = dial(node_addr, client_config(&[&rustls::version::TLS13]))
            .await
            .unwrap();
        relay_back.write_all(b"x").await.unwrap();
        let node_side = node_incoming.next().await.unwrap().unwrap();

        let caller_derived = tapp_common::pinned_tls::tls_exporter(caller.get_ref().1).unwrap();
        let node_attests = node_side.connect_info().exporter.0;
        assert_eq!(relay_front.connect_info().exporter.0, caller_derived);
        assert_ne!(
            node_attests, caller_derived,
            "a relay must not be able to pass the node's binding on"
        );
    }

    #[tokio::test]
    async fn tls_1_2_is_refused() {
        let (cert, key) = identity();
        let (addr, _incoming) = listen(&cert, &key).await;
        let r = dial(addr, client_config(&[&rustls::version::TLS12])).await;
        assert!(
            r.is_err(),
            "a TLS 1.2-only client must not get a connection"
        );
    }

    #[tokio::test]
    async fn a_silent_client_does_not_hold_up_the_next_one() {
        let (cert, key) = identity();
        let (addr, mut incoming) = listen(&cert, &key).await;
        let _silent = TcpStream::connect(addr).await.unwrap(); // never handshakes
        let mut client = dial(addr, client_config(&[&rustls::version::TLS13]))
            .await
            .unwrap();
        client.write_all(b"x").await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), incoming.next()).await;
        assert!(
            matches!(next, Ok(Some(Ok(_)))),
            "the second client must be accepted while the first stalls"
        );
    }
}
