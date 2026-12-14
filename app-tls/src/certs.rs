//! Which certificate a handshake gets, and replacing one while app-tls serves.
//!
//! The app's certificates all carry one key, the app's attested TLS key, so a client that
//! checks the key against the evidence passes whichever it is shown:
//!
//! - **the self-signed one** tapp-server issues (`<app-id>.tapp.0g.ai`), to a client that
//!   does not ask for one of the app's own domain names;
//! - **a CA's**, for the app's domain names, once there is one (from ACME, or installed by
//!   the owner). It replaces the one before it from the next handshake on; connections
//!   already made keep theirs, so replacing it costs no downtime.
//!
//! And, while a name is being validated, **an ACME TLS-ALPN-01 challenge certificate**
//! (RFC 8737), to the CA's validation connection only — recognised by its ALPN,
//! `acme-tls/1`, which no other client offers. It carries a throwaway key: it proves control
//! of the name to the CA and nothing else, and the connection is closed straight after.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use sha2::{Digest, Sha256};
use tapp_common::domain_cert::DomainCert;

use crate::tapp::TlsIdentity;

/// The ALPN a CA offers when it validates a name by TLS-ALPN-01.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// The certificates app-tls presents.
pub struct Certs {
    /// The app's own domain names, lowercase.
    names: Vec<String>,
    /// The app's TLS key, shared by every certificate but the challenge ones.
    key: Arc<dyn SigningKey>,
    /// sha256 of its SubjectPublicKeyInfo, hex.
    key_sha256: String,
    own: Arc<CertifiedKey>,
    ca: RwLock<Option<(Arc<CertifiedKey>, DomainCert)>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Certs {
    // Never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certs")
            .field("names", &self.names)
            .field("key_sha256", &self.key_sha256)
            .finish_non_exhaustive()
    }
}

fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

impl Certs {
    /// The app's `identity`, and its domain `names` (lowercase DNS names) — none when it
    /// serves its self-signed certificate only.
    pub fn new(identity: &TlsIdentity, names: Vec<String>) -> Result<Arc<Self>, String> {
        let der = PrivateKeyDer::from_pem_slice(identity.key_pem.as_bytes())
            .map_err(|e| format!("tls key: {e}"))?;
        let key = provider()
            .key_provider
            .load_private_key(der)
            .map_err(|e| format!("tls key: {e}"))?;
        let chain = CertificateDer::pem_slice_iter(identity.cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("tls certificate: {e}"))?;
        let own = certified(chain, key.clone())?;
        Ok(Arc::new(Self {
            names,
            key,
            key_sha256: identity
                .public_key_sha256
                .trim_start_matches("0x")
                .to_lowercase(),
            own: Arc::new(own),
            ca: RwLock::new(None),
            challenges: RwLock::new(HashMap::new()),
        }))
    }

    /// The app's own domain names.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// sha256 of the app's TLS key, hex: what every certificate presented must carry.
    pub fn key_sha256(&self) -> &str {
        &self.key_sha256
    }

    /// The CA certificate presented for the domain names, if there is one.
    pub fn ca(&self) -> Option<DomainCert> {
        let ca = self.ca.read().unwrap_or_else(|e| e.into_inner());
        ca.as_ref().map(|(_, c)| c.clone())
    }

    /// Present `cert` for the domain names from the next handshake on. The caller has
    /// checked it is one to present ([`crate::domain`]); this refuses only one whose key is
    /// not the app's, since that one could not be presented at all.
    pub fn set_ca(&self, cert: DomainCert) -> Result<(), String> {
        if !cert.is_for_key(&self.key_sha256) {
            return Err(format!(
                "the certificate carries key 0x{}, not the app's 0x{}",
                cert.key_sha256, self.key_sha256
            ));
        }
        let certified = certified(cert.chain().to_vec(), self.key.clone())?;
        *self.ca.write().unwrap_or_else(|e| e.into_inner()) = Some((Arc::new(certified), cert));
        Ok(())
    }

    /// Answer the CA's TLS-ALPN-01 validation of `name` with `key_authorization`, until
    /// [`Certs::end_challenge`].
    pub fn start_challenge(&self, name: &str, key_authorization: &str) -> Result<(), String> {
        let cert = challenge_cert(name, key_authorization)?;
        self.challenges
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_ascii_lowercase(), Arc::new(cert));
        Ok(())
    }

    pub fn end_challenge(&self, name: &str) {
        self.challenges
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&name.to_ascii_lowercase());
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name().map(str::to_ascii_lowercase);
        if hello
            .alpn()
            .is_some_and(|mut offered| offered.any(|p| p == ACME_TLS_ALPN))
        {
            // Only a CA validating a name asks for this, and it is answered only while that
            // validation is under way. Anything else asking gets no certificate at all.
            let challenges = self.challenges.read().unwrap_or_else(|e| e.into_inner());
            return name.and_then(|n| challenges.get(&n).cloned());
        }
        if name.is_some_and(|n| self.names.contains(&n)) {
            let ca = self.ca.read().unwrap_or_else(|e| e.into_inner());
            if let Some((certified, _)) = ca.as_ref() {
                return Some(certified.clone());
            }
        }
        Some(self.own.clone())
    }
}

/// `chain` presented with `key`, which must be its leaf's.
fn certified(
    chain: Vec<CertificateDer<'static>>,
    key: Arc<dyn SigningKey>,
) -> Result<CertifiedKey, String> {
    if chain.is_empty() {
        return Err("tls certificate: no certificate".into());
    }
    let certified = CertifiedKey::new(chain, key);
    match certified.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Ok(certified)
        }
        Err(e) => Err(format!("the certificate is not for the app's key: {e}")),
    }
}

/// The certificate a TLS-ALPN-01 validation of `name` expects: self-signed, for `name`,
/// with the critical acmeIdentifier extension holding sha256 of `key_authorization`.
fn challenge_cert(name: &str, key_authorization: &str) -> Result<CertifiedKey, String> {
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|e| e.to_string())?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(
        &Sha256::digest(key_authorization.as_bytes()),
    )];
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let signing_key = provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .map_err(|e| e.to_string())?;
    // Not `from_der`: it parses the certificate with webpki to compare the keys, and webpki
    // rightly refuses the critical acmeIdentifier extension it does not know. The pair was
    // made together, just above.
    Ok(CertifiedKey::new(vec![cert.der().clone()], signing_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use tapp_common::bound_tls::server;

    /// Takes any certificate without parsing it — webpki refuses the challenge certificate's
    /// critical extension, as it should; a CA reads it with its own code.
    #[derive(Debug)]
    pub(crate) struct Blind;

    impl ServerCertVerifier for Blind {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    pub(crate) fn identity() -> (TlsIdentity, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["app.tapp.0g.ai".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let id = TlsIdentity {
            key_pem: key.serialize_pem(),
            cert_pem: cert.pem(),
            public_key_sha256: tapp_common::pinned_tls::spki_sha256(cert.der()).unwrap(),
            key_source: "local".into(),
            issuer: "self-signed".into(),
        };
        (id, key)
    }

    /// A chain for `names` with `key`, from a CA of its own.
    fn ca_chain(names: &[&str], key: &rcgen::KeyPair) -> DomainCert {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = p.self_signed(&ca_key).unwrap();
        let leaf =
            rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap()
                .signed_by(key, &ca, &ca_key)
                .unwrap();
        DomainCert::from_chain(vec![leaf.der().clone(), ca.der().clone()]).unwrap()
    }

    /// What a client asking for `name`, offering `alpn`, is shown: the leaf, or the
    /// handshake's error.
    async fn shown(
        certs: Arc<Certs>,
        name: &str,
        alpn: &[&[u8]],
    ) -> Result<CertificateDer<'static>, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url: http::Uri = format!("https://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let config = server::server_config_with(certs, &[b"h2", ACME_TLS_ALPN]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = acceptor.accept(tcp).await;
            }
        });
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Blind))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let tcp = tokio::net::TcpStream::connect((url.host().unwrap(), url.port_u16().unwrap()))
            .await
            .unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(
                rustls::pki_types::ServerName::try_from(name.to_string()).unwrap(),
                tcp,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(tls.get_ref().1.peer_certificates().unwrap()[0]
            .clone()
            .into_owned())
    }

    fn leaf_of(pem: &str) -> CertificateDer<'static> {
        CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn the_domain_names_get_the_ca_certificate_once_there_is_one_and_others_the_own() {
        let (id, key) = identity();
        let certs = Certs::new(&id, vec!["app.example.com".into()]).unwrap();
        let own = leaf_of(&id.cert_pem);
        assert_eq!(
            shown(certs.clone(), "app.example.com", &[b"h2"])
                .await
                .unwrap(),
            own
        );

        let ca = ca_chain(&["app.example.com"], &key);
        certs.set_ca(ca.clone()).unwrap();
        assert_eq!(certs.ca(), Some(ca.clone()));
        assert_eq!(
            shown(certs.clone(), "app.example.com", &[b"h2"])
                .await
                .unwrap(),
            ca.chain()[0]
        );
        assert_eq!(
            shown(certs.clone(), "other.example.com", &[b"h2"])
                .await
                .unwrap(),
            own,
            "a name that is not the app's gets the self-signed certificate"
        );
    }

    #[test]
    fn a_ca_certificate_for_another_key_is_refused() {
        let (id, _) = identity();
        let certs = Certs::new(&id, vec!["app.example.com".into()]).unwrap();
        let other = rcgen::KeyPair::generate().unwrap();
        assert!(certs
            .set_ca(ca_chain(&["app.example.com"], &other))
            .is_err());
        assert_eq!(certs.ca(), None);
    }

    #[tokio::test]
    async fn the_acme_alpn_gets_the_challenge_while_it_lasts_and_nothing_otherwise() {
        let (id, _) = identity();
        let certs = Certs::new(&id, vec!["app.example.com".into()]).unwrap();
        assert!(
            shown(certs.clone(), "app.example.com", &[ACME_TLS_ALPN])
                .await
                .is_err(),
            "no validation under way: no certificate"
        );

        certs
            .start_challenge("App.Example.com", "token.thumbprint")
            .unwrap();
        let leaf = shown(certs.clone(), "app.example.com", &[ACME_TLS_ALPN])
            .await
            .unwrap();
        let (_, x) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
        let ext = x
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier");
        assert!(ext.critical);
        let mut want = vec![0x04, 0x20];
        want.extend_from_slice(&Sha256::digest(b"token.thumbprint"));
        assert_eq!(ext.value, want.as_slice(), "DER OCTET STRING of sha256");
        assert_ne!(leaf, leaf_of(&id.cert_pem), "never the app's own key");
        assert!(
            shown(certs.clone(), "other.example.com", &[ACME_TLS_ALPN])
                .await
                .is_err(),
            "only for the name being validated"
        );

        certs.end_challenge("app.example.com");
        assert!(shown(certs, "app.example.com", &[ACME_TLS_ALPN])
            .await
            .is_err());
    }
}
