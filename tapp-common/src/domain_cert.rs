//! A certificate for an app's own domain names, issued by a CA for the key the app's
//! attestation commits to: what app-tls presents to browsers beside its self-signed one.
//!
//! The rule is "change the name, keep the key". Whatever the CA, the certificate must carry
//! the app's attested TLS key, or a client that compares the key with the evidence fails.
//! Shared by tapp-server (taking one from the owner), app-tls (presenting one) and tapp-cli
//! (showing one).

use std::sync::Arc;

use base64::Engine;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};

/// Largest chain accepted, PEM. A real chain is a few kilobytes.
pub const MAX_PEM_LEN: usize = 64 * 1024;

/// A parsed certificate chain, leaf first, and what its leaf says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainCert {
    chain: Vec<CertificateDer<'static>>,
    /// The leaf's DNS names, lowercase.
    pub names: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    /// sha256 of the leaf's SubjectPublicKeyInfo, lowercase hex: the key, in the form the
    /// evidence and `pinned_tls` use.
    pub key_sha256: String,
    /// sha256 of the leaf, lowercase hex: which certificate this is.
    pub sha256: String,
    pub issuer: String,
}

impl DomainCert {
    /// `pem`: the chain, leaf first.
    pub fn parse(pem: &str) -> Result<Self, String> {
        if pem.len() > MAX_PEM_LEN {
            return Err(format!("certificate chain longer than {MAX_PEM_LEN} bytes"));
        }
        let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("certificate chain: {e}"))?;
        Self::from_chain(chain)
    }

    pub fn from_chain(chain: Vec<CertificateDer<'static>>) -> Result<Self, String> {
        use x509_parser::prelude::*;
        let leaf = chain
            .first()
            .ok_or("certificate chain: no certificate in it")?;
        let (_, x) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|e| format!("certificate: {e}"))?;
        let mut names = Vec::new();
        if let Ok(Some(san)) = x.subject_alternative_name() {
            for n in &san.value.general_names {
                if let GeneralName::DNSName(d) = n {
                    names.push(d.to_ascii_lowercase());
                }
            }
        }
        let validity = x.validity();
        Ok(Self {
            names,
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
            key_sha256: hex::encode(Sha256::digest(x.tbs_certificate.subject_pki.raw)),
            sha256: hex::encode(Sha256::digest(leaf.as_ref())),
            issuer: x.issuer().to_string(),
            chain,
        })
    }

    /// The chain, leaf first.
    pub fn chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// The chain as PEM, leaf first.
    pub fn to_pem(&self) -> String {
        let mut out = String::new();
        for der in &self.chain {
            let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
            out.push_str("-----BEGIN CERTIFICATE-----\n");
            for line in b64.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(line).unwrap_or_default());
                out.push('\n');
            }
            out.push_str("-----END CERTIFICATE-----\n");
        }
        out
    }

    /// Whether the leaf carries the key whose SubjectPublicKeyInfo hashes to `key_sha256`
    /// (hex, with or without `0x`).
    pub fn is_for_key(&self, key_sha256: &str) -> bool {
        self.key_sha256
            .eq_ignore_ascii_case(key_sha256.trim_start_matches("0x"))
    }

    /// When to replace it: once a third of its lifetime is left, which is what CAs ask of
    /// their clients (Let's Encrypt: 30 days of 90).
    pub fn renew_at(&self) -> i64 {
        self.not_after - (self.not_after - self.not_before) / 3
    }

    /// Whether a client trusting `roots` accepts it for every one of `names` at `now`: the
    /// chain, the dates and the names, as a browser checks them.
    pub fn verify(
        &self,
        names: &[String],
        roots: Arc<RootCertStore>,
        now: UnixTime,
    ) -> Result<(), String> {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots,
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|e| format!("certificate verifier: {e}"))?;
        let (leaf, intermediates) = self
            .chain
            .split_first()
            .ok_or("certificate chain: empty")?;
        if names.is_empty() {
            return Err("no name to check it for".into());
        }
        for name in names {
            let server_name = ServerName::try_from(name.clone())
                .map_err(|e| format!("{name}: not a DNS name: {e}"))?;
            verifier
                .verify_server_cert(leaf, intermediates, &server_name, &[], now)
                .map_err(|e| format!("not valid for {name}: {e}"))?;
        }
        Ok(())
    }

    /// [`DomainCert::verify`] at the current time.
    pub fn verify_now(&self, names: &[String], roots: Arc<RootCertStore>) -> Result<(), String> {
        self.verify(names, roots, UnixTime::now())
    }
}

/// The chain `url` (`https://host[:port]`) presents to a client asking for `name`, as a
/// browser would receive it. Nothing is checked: this reads what is there, for showing or
/// for installing on another node (where it is checked).
pub async fn presented(url: &str, name: &str) -> Result<DomainCert, String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    let host = uri.host().ok_or_else(|| format!("{url}: no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = uri.port_u16().unwrap_or(443);
    let server_name = ServerName::try_from(name.to_string())
        .map_err(|e| format!("{name}: not a DNS name: {e}"))?;
    let handshake = async {
        let tcp = tokio::net::TcpStream::connect((host, port)).await?;
        tokio_rustls::TlsConnector::from(Arc::new(crate::pinned_tls::accept_any_config()))
            .connect(server_name, tcp)
            .await
    };
    let tls = tokio::time::timeout(std::time::Duration::from_secs(10), handshake)
        .await
        .map_err(|_| format!("{url}: no TLS handshake within 10s"))?
        .map_err(|e| format!("{url}: {e}"))?;
    let chain = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or_else(|| format!("{url}: no certificate presented"))?
        .iter()
        .map(|c| c.clone().into_owned())
        .collect();
    DomainCert::from_chain(chain)
}

/// The roots a browser trusts (Mozilla's, as webpki-roots ships them), plus `extra` (PEM):
/// for a private CA, or a CA's staging environment while testing.
pub fn roots(extra: &str) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in CertificateDer::pem_slice_iter(extra.as_bytes()) {
        let der = der.map_err(|e| format!("extra root: {e}"))?;
        store
            .add(der)
            .map_err(|e| format!("extra root: {e}"))?;
    }
    Ok(store)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A CA, and certificates it issues.
    pub(crate) struct TestCa {
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl TestCa {
        pub(crate) fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            p.distinguished_name
                .push(rcgen::DnType::CommonName, "test root");
            let cert = p.self_signed(&key).unwrap();
            Self { key, cert }
        }

        pub(crate) fn root_pem(&self) -> String {
            self.cert.pem()
        }

        /// A chain (leaf, root) for `names`, carrying `key`, valid `from`..`to` (unix).
        pub(crate) fn issue(
            &self,
            names: &[&str],
            key: &rcgen::KeyPair,
            from: i64,
            to: i64,
        ) -> String {
            let mut p = rcgen::CertificateParams::new(
                names.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            )
            .unwrap();
            p.not_before = time::OffsetDateTime::from_unix_timestamp(from).unwrap();
            p.not_after = time::OffsetDateTime::from_unix_timestamp(to).unwrap();
            let leaf = p.signed_by(key, &self.cert, &self.key).unwrap();
            format!("{}{}", leaf.pem(), self.cert.pem())
        }
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn at(t: i64) -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(t as u64))
    }

    #[test]
    fn a_chain_reads_back_as_it_was_issued() {
        let ca = TestCa::new();
        let key = rcgen::KeyPair::generate().unwrap();
        let t = now();
        let pem = ca.issue(&["App.Example.com", "b.example.com"], &key, t - 10, t + 900);
        let c = DomainCert::parse(&pem).unwrap();
        assert_eq!(c.names, ["app.example.com", "b.example.com"]);
        assert_eq!((c.not_before, c.not_after), (t - 10, t + 900));
        assert_eq!(c.chain().len(), 2);
        assert_eq!(c.renew_at(), t + 900 - 910 / 3);
        assert_eq!(DomainCert::parse(&c.to_pem()).unwrap(), c, "PEM round trip");
        let spki = crate::pinned_tls::spki_sha256(&c.chain()[0]).unwrap();
        assert!(c.is_for_key(&spki) && c.is_for_key(&format!("0x{spki}")));
        assert!(!c.is_for_key(&"00".repeat(32)));
    }

    #[test]
    fn what_is_not_a_chain_is_refused() {
        assert!(DomainCert::parse("").is_err());
        assert!(DomainCert::parse("not pem").is_err());
        assert!(DomainCert::parse(&"x".repeat(MAX_PEM_LEN + 1)).is_err());
    }

    #[test]
    fn a_chain_verifies_for_its_names_from_its_root_while_valid() {
        let ca = TestCa::new();
        let key = rcgen::KeyPair::generate().unwrap();
        let t = now();
        let c = DomainCert::parse(&ca.issue(&["app.example.com"], &key, t - 10, t + 900)).unwrap();
        let ours = Arc::new(roots(&ca.root_pem()).unwrap());
        let names = vec!["app.example.com".to_string()];
        assert_eq!(c.verify(&names, ours.clone(), at(t)), Ok(()));
        assert!(
            c.verify(&["other.example.com".into()], ours.clone(), at(t))
                .is_err(),
            "another name"
        );
        assert!(c.verify(&names, ours.clone(), at(t + 1000)).is_err(), "expired");
        assert!(c.verify(&[], ours, at(t)).is_err(), "no name: nothing checked, so no");
        let public = Arc::new(roots("").unwrap());
        assert!(c.verify(&names, public, at(t)).is_err(), "a root nobody trusts");
    }
}
