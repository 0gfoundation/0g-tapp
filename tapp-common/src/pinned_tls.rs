//! TLS that trusts an attested public key instead of a certificate authority.
//!
//! The peers here — KMS nodes, the verifier — are TEEs serving self-signed certificates.
//! No CA vouches for them and none should: what a caller checks is that the certificate's
//! public key is the one the peer's attestation committed to, which is a stronger statement
//! than any issuer can make. So this **replaces** certificate-authority validation rather
//! than adding to it.
//!
//! The distinction matters because the obvious alternatives are both wrong. Leaving the
//! default verifier in place fails outright, since nothing will ever chain a self-signed
//! certificate to a root. Reaching for `danger_accept_invalid_certs` makes it connect and
//! checks nothing, which is the hole this exists to close.
//!
//! What is deliberately *not* checked: the certificate's name, dates and chain. A name means
//! whatever its issuer decided it means, and there is no issuer. The identity being
//! established is the key, and the key is checked exactly.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Accepts a peer only when its certificate carries one of the expected public keys.
#[derive(Debug)]
pub struct PinnedKeys {
    /// sha256 of each acceptable SubjectPublicKeyInfo, lowercase hex without `0x`.
    ///
    /// A set rather than one value, because an app's nodes legitimately hold different
    /// keys: a `local` key is derived from each node's own signer, so a cluster has one
    /// per node. Any of them answering is equally correct, and the caller has no reason
    /// to care which did.
    expected: Vec<String>,
    /// Rustls still has to verify the handshake signature — that the peer holds the
    /// private key for the certificate it presented. Delegated to the stock
    /// implementation, since only the trust decision is ours to change.
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedKeys {
    /// `expected` are sha256 hashes of SubjectPublicKeyInfo, with or without `0x`.
    pub fn new(expected: impl IntoIterator<Item = String>) -> Self {
        Self {
            expected: expected
                .into_iter()
                .map(|k| k.trim_start_matches("0x").to_lowercase())
                .collect(),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.expected.is_empty()
    }
}

/// sha256 of a certificate's SubjectPublicKeyInfo, lowercase hex.
///
/// The SPKI is the DER structure that carries the algorithm and the key together, which is
/// what `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256`
/// hashes and what `curl --pinnedpubkey` compares — so a value produced here can be checked
/// by hand with tools nobody has to trust us about.
pub fn spki_sha256(cert: &CertificateDer<'_>) -> Result<String, TlsError> {
    use x509_parser::prelude::*;
    let (_, parsed) = X509Certificate::from_der(cert.as_ref())
        .map_err(|e| TlsError::General(format!("cannot parse peer certificate: {e}")))?;
    let spki = parsed.tbs_certificate.subject_pki.raw;
    Ok(hex::encode(Sha256::digest(spki)))
}

impl ServerCertVerifier for PinnedKeys {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // An empty pin set would accept everything, which is worse than not connecting:
        // the caller would believe a check happened. Refuse instead.
        if self.expected.is_empty() {
            return Err(TlsError::General(
                "no attested key to pin against — refusing rather than accepting any peer".into(),
            ));
        }
        let got = spki_sha256(end_entity)?;
        if self.expected.iter().any(|e| *e == got) {
            Ok(ServerCertVerified::assertion())
        } else {
            // Name the key that was offered. Diagnosing a pin failure means comparing it
            // against what the verifier published, and a message that omits it forces the
            // reader to reproduce the handshake by hand to learn the first half.
            Err(TlsError::General(format!(
                "peer's TLS key 0x{got} is not among the {} attested for this app — \
                 refusing: something is answering that this app's attestation does not vouch for",
                self.expected.len()
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The start of every client config here: the default protocol versions, or TLS 1.3 alone
/// (what `bound_tls` needs — see there).
pub(crate) fn builder(
    tls13_only: bool,
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier> {
    // ring, named rather than taken from the process default: a binary that also links
    // another provider has no default, and rustls would panic choosing one.
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ));
    if tls13_only {
        b.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        b.with_safe_default_protocol_versions()
    }
    .expect("ring supports TLS 1.2 and 1.3")
}

/// A rustls config that accepts only peers holding one of `expected`.
///
/// Shared by the HTTP client below and by gRPC, so both hops decide trust the same way
/// and cannot drift into two conventions.
pub fn client_config(expected: impl IntoIterator<Item = String>) -> rustls::ClientConfig {
    pinned_config(builder(false), expected)
}

pub(crate) fn pinned_config(
    b: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
    expected: impl IntoIterator<Item = String>,
) -> rustls::ClientConfig {
    b.dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedKeys::new(expected)))
        .with_no_client_auth()
}

/// Encryption without authentication: any certificate is accepted.
///
/// Provided for the one case where refusing is worse than proceeding — a diagnostic tool
/// asked to reach a TLS endpoint whose attested key the operator has not supplied. It is
/// **not** a fallback for anything that fetches key material, where an attacker able to
/// suppress the expected value would otherwise be able to switch the check off. Every caller
/// must say so in its output; a silent use of this is a bug.
pub fn accept_any_config() -> rustls::ClientConfig {
    accept_any_with(builder(false))
}

pub(crate) fn accept_any_with(
    b: rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>,
) -> rustls::ClientConfig {
    #[derive(Debug)]
    struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    b.dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))))
        .with_no_client_auth()
}

/// A gRPC channel to `url` whose peer must present one of `expected`; an empty `expected`
/// means encryption without authentication.
///
/// Built through `connect_with_connector` because tonic 0.12's `ClientTlsConfig` has no way
/// to accept a rustls config — the ability to inject one arrived in 0.13. Doing the TLS here
/// is not a workaround for its own sake: it is what lets gRPC and HTTP reach the same trust
/// decision through the same verifier instead of two that can drift apart.
pub async fn grpc_channel(
    url: &str,
    expected: Vec<String>,
) -> Result<tonic::transport::Channel, String> {
    use tokio_rustls::TlsConnector;

    let uri: http::Uri = url.parse().map_err(|e| format!("bad endpoint {url}: {e}"))?;
    let host = uri.host().ok_or("endpoint has no host")?.to_string();
    let port = uri.port_u16().unwrap_or(443);
    let mut config = if expected.is_empty() {
        accept_any_config()
    } else {
        client_config(expected)
    };
    // gRPC is HTTP/2, and a server that is not told so during the handshake may negotiate
    // HTTP/1.1 or refuse outright. tonic sets this itself when it owns the TLS setup; doing
    // it here is the price of owning the setup instead.
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);

    plain_endpoint(url)?
        .connect_with_connector(tower::service_fn(move |_| {
            let (host, config) = (host.clone(), config.clone());
            async move {
                let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                // The name is required by the API and ignored by the verifier: what
                // identifies the peer here is its key, and these certificates carry a name
                // their issuer — themselves — chose.
                let name = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                let tls = TlsConnector::from(config).connect(name, tcp).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
            }
        }))
        .await
        .map_err(|e| describe_connect_error(url, &e))
}

/// A tonic endpoint for `url` that leaves TLS to the connector.
///
/// The TLS is done in the connector, so tonic must not try to do its own on top — an https
/// scheme makes it want to, and the two layers collide. The scheme here only selects tonic's
/// behaviour; what actually goes over the wire is the connector's.
pub(crate) fn plain_endpoint(url: &str) -> Result<tonic::transport::Endpoint, String> {
    let plain = url.replacen("https://", "http://", 1);
    tonic::transport::Endpoint::from_shared(plain).map_err(|e| format!("endpoint: {e}"))
}

/// tonic flattens the connector's error into "transport error", which reads as a network
/// fault. A pin failure is the opposite of that — the peer answered, and what it presented
/// is not what the attestation vouches for. Sending an operator to check connectivity
/// instead would waste the whole diagnosis.
pub(crate) fn describe_connect_error(url: &str, e: &(dyn std::error::Error + 'static)) -> String {
    let mut src: &dyn std::error::Error = e;
    let mut deepest = e.to_string();
    while let Some(next) = src.source() {
        deepest = next.to_string();
        src = next;
    }
    if deepest.contains("is not among the") {
        format!("{url}: {deepest}")
    } else {
        format!("connect {url}: {e}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_normalised_so_a_0x_prefix_or_capitals_do_not_miss() {
        let p = PinnedKeys::new(vec!["0xAABB".to_string(), "ccdd".to_string()]);
        assert_eq!(p.expected, vec!["aabb", "ccdd"]);
    }

    #[test]
    fn an_empty_pin_set_is_recognisable_rather_than_silently_permissive() {
        assert!(PinnedKeys::new(Vec::new()).is_empty());
    }
}
