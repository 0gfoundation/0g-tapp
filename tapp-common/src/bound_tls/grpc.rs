//! gRPC over exactly one bound connection.

use std::sync::{Arc, Mutex};

use super::{client, Connection, Peer};

/// A gRPC channel over exactly one TLS 1.3 connection, with what is known about it.
///
/// This is what lets a caller verify evidence and then act on the same connection: fetch
/// evidence over `channel`, find the connection's exporter and key in its `runtime_data`, and
/// every later request on `channel` provably goes to the TEE that produced it (see
/// `verify::attest_connection`).
///
/// "Exactly one" is enforced, not assumed. tonic re-dials a channel whose connection broke,
/// and a new connection has a new exporter that nothing has attested — so the second dial is
/// refused and the request fails, instead of quietly continuing over a connection nobody
/// checked. A caller that wants to carry on makes a new `BoundChannel` and verifies again.
pub struct BoundChannel {
    pub channel: tonic::transport::Channel,
    pub connection: Connection,
}

/// Said in the error tonic reports for a request after the bound connection broke.
pub const REDIAL_REFUSED: &str =
    "the TLS connection this channel was verified on has closed; a new one would carry no \
     attestation, so it is not made — connect and verify again";

/// See [`BoundChannel`]. `peer` as for [`client::config`].
pub async fn bound_grpc_channel(url: &str, peer: Peer) -> Result<BoundChannel, String> {
    let uri: http::Uri = url
        .parse()
        .map_err(|e| format!("bad endpoint {url}: {e}"))?;
    // gRPC is HTTP/2, and a server that is not told so during the handshake may negotiate
    // HTTP/1.1 or refuse outright.
    let config = Arc::new(client::config(&peer, &[b"h2"])?);
    let slot: Arc<Mutex<Option<Connection>>> = Arc::new(Mutex::new(None));
    let held = slot.clone();

    let channel = crate::pinned_tls::plain_endpoint(url)?
        .connect_with_connector(tower::service_fn(move |_| {
            let (uri, config, slot) = (uri.clone(), config.clone(), slot.clone());
            async move {
                // Checked before dialling too, so a re-dial does not even reach the peer.
                if slot.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                    return Err(redial_refused());
                }
                let (tls, connection) = client::dial(&uri, config).await?;
                let mut held = slot.lock().unwrap_or_else(|e| e.into_inner());
                if held.is_some() {
                    return Err(redial_refused());
                }
                *held = Some(connection);
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
            }
        }))
        .await
        .map_err(|e| crate::pinned_tls::describe_connect_error(url, &e))?;
    let connection = held
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| format!("connect {url}: no TLS connection was made"))?;
    Ok(BoundChannel {
        channel,
        connection,
    })
}

fn redial_refused() -> std::io::Error {
    std::io::Error::other(REDIAL_REFUSED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bound_tls::Exporter;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// A TLS 1.3 listener on 127.0.0.1 that reports each accepted connection's exporter,
    /// holds the connection until told to drop it, and counts every TCP connection made.
    struct Listener {
        url: String,
        /// The key it presents, `0x…`.
        key: String,
        exporters: tokio::sync::mpsc::UnboundedReceiver<Exporter>,
        drop_all: tokio::sync::watch::Sender<bool>,
        connections: Arc<AtomicUsize>,
    }

    async fn peer() -> Listener {
        let (cert, key) = crate::bound_tls::server::tests::identity();
        let spki = crate::bound_tls::server::tests::key_of(&cert);
        let config = crate::bound_tls::server::server_config(&cert, &key, &[b"h2"]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let (tx, exporters) = tokio::sync::mpsc::unbounded_channel();
        let (drop_all, dropped) = tokio::sync::watch::channel(false);
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = connections.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let (acceptor, tx, mut dropped) = (acceptor.clone(), tx.clone(), dropped.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let _ = tx.send(Exporter::of(tls.get_ref().1).unwrap());
                    let mut buf = [0u8; 4096];
                    loop {
                        tokio::select! {
                            r = tokio::io::AsyncReadExt::read(&mut tls, &mut buf) => {
                                if matches!(r, Ok(0) | Err(_)) { return }
                            }
                            _ = dropped.changed() => return,
                        }
                    }
                });
            }
        });
        Listener {
            url,
            key: spki,
            exporters,
            drop_all,
            connections,
        }
    }

    #[tokio::test]
    async fn a_bound_channel_holds_the_exporter_its_peer_derived() {
        let mut p = peer().await;
        let bound = bound_grpc_channel(&p.url, Peer::Any).await.unwrap();
        let theirs = tokio::time::timeout(Duration::from_secs(5), p.exporters.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bound.connection.exporter, theirs);
        assert_eq!(bound.connection.peer_key, p.key, "the key the peer presented");
    }

    #[tokio::test]
    async fn a_bound_channel_does_not_redial_once_its_connection_is_gone() {
        let mut p = peer().await;
        let bound = bound_grpc_channel(&p.url, Peer::Any).await.unwrap();
        let _ = p.exporters.recv().await;
        assert_eq!(p.connections.load(Ordering::SeqCst), 1);

        p.drop_all.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut client = crate::proto::tapp_service_client::TappServiceClient::new(bound.channel);
        for _ in 0..3 {
            let r = tokio::time::timeout(
                Duration::from_secs(5),
                client.get_tapp_info(crate::proto::GetTappInfoRequest {}),
            )
            .await
            .expect("a refused re-dial must fail fast, not hang");
            assert!(
                r.is_err(),
                "a request after the bound connection closed must fail"
            );
        }
        assert_eq!(
            p.connections.load(Ordering::SeqCst),
            1,
            "no second connection may be made: it would carry no attestation"
        );
    }

    #[tokio::test]
    async fn two_connections_to_the_same_peer_have_different_exporters() {
        let mut p = peer().await;
        let a = bound_grpc_channel(&p.url, Peer::Any).await.unwrap();
        let b = bound_grpc_channel(&p.url, Peer::Any).await.unwrap();
        let _ = (p.exporters.recv().await, p.exporters.recv().await);
        assert_ne!(a.connection.exporter, b.connection.exporter);
    }

    #[tokio::test]
    async fn a_pinned_bound_channel_refuses_another_key() {
        let p = peer().await;
        let r = bound_grpc_channel(&p.url, Peer::Pinned(vec!["00".repeat(32)])).await;
        let Err(e) = r else {
            panic!("a peer holding another key must be refused")
        };
        assert!(e.contains("is not among the"), "got {e}");
    }

    #[tokio::test]
    async fn a_pinned_bound_channel_reaches_the_key_it_names() {
        let p = peer().await;
        let bound = bound_grpc_channel(&p.url, Peer::Pinned(vec![p.key.clone()]))
            .await
            .unwrap();
        assert_eq!(bound.connection.peer_key, p.key);
    }

    #[tokio::test]
    async fn an_empty_pin_list_is_refused_not_read_as_any() {
        let p = peer().await;
        let r = bound_grpc_channel(&p.url, Peer::Pinned(Vec::new())).await;
        assert!(r.is_err_and(|e| e.contains("no TLS key to pin")));
        assert_eq!(p.connections.load(Ordering::SeqCst), 0, "not even dialled");
    }
}
