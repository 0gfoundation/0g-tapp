//! The dialling side: one TLS 1.3 connection, its exporter and the key its peer holds.
//!
//! [`super::grpc`] and [`super::http`] build on [`dial`]; anything else that wants a bound
//! connection (another protocol, another client library) starts here too.

use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::{Connection, Exporter, Peer};

/// A client config for a bound connection: TLS 1.3 only, accepting `peer`, offering `alpn`.
///
/// [`Peer::Any`] accepts any certificate — reasonable here, and only here, because the
/// evidence fetched over the connection is what authenticates it: a caller that skips that
/// check has an unauthenticated connection and must not treat it otherwise.
pub fn config(peer: &Peer, alpn: &[&[u8]]) -> Result<rustls::ClientConfig, String> {
    peer.check()?;
    let b = crate::pinned_tls::builder(true);
    let mut config = match peer {
        Peer::Pinned(pins) => crate::pinned_tls::pinned_config(b, pins.clone()),
        Peer::Any => crate::pinned_tls::accept_any_with(b),
    };
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Dial `url`'s host and port (443 by default) and complete a TLS 1.3 handshake.
///
/// The server name is sent for SNI only; whether the peer is acceptable is `config`'s
/// verifier's decision, and the bound-connection verifiers do not look at names.
pub async fn dial(
    url: &http::Uri,
    config: Arc<rustls::ClientConfig>,
) -> io::Result<(TlsStream<TcpStream>, Connection)> {
    let host = url
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "url has no host"))?;
    // An IPv6 literal comes back bracketed; neither connect nor ServerName wants that.
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = url.port_u16().unwrap_or(443);
    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let name = rustls::pki_types::ServerName::try_from(host)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await?;
    let session = tls.get_ref().1;
    let exporter = Exporter::of(session).map_err(io::Error::other)?;
    // The leaf the peer signed the handshake with: whatever the verifier accepted, this is
    // the key the peer proved it holds.
    let leaf = session
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| io::Error::other("the peer presented no certificate"))?;
    let peer_key = crate::pinned_tls::spki_sha256(leaf).map_err(io::Error::other)?;
    Ok((
        tls,
        Connection {
            exporter,
            peer_key: format!("0x{peer_key}"),
        },
    ))
}
