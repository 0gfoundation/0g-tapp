//! What app-tls needs from tapp-server, and the Unix-socket client that provides it.

use std::time::Duration;

use tapp_common::bound_tls::Exporter;
use tapp_common::proto::{
    GetAppCertRequest, GetAppTlsCertRequest, GetEvidenceRequest, GetSecretResourceRequest,
};
use tapp_common::TappServiceClient;

/// The app's TLS identity, as tapp-server hands it out.
#[derive(Clone)]
pub struct TlsIdentity {
    pub key_pem: String,
    /// The chain, leaf first.
    pub cert_pem: String,
    /// sha256 of the SubjectPublicKeyInfo, hex: what the evidence commits to.
    pub public_key_sha256: String,
    /// `local` (this node, this boot) or `kms` (stable, shared by the app's nodes).
    pub key_source: String,
    /// `self-signed` or `ca`.
    pub issuer: String,
}

impl std::fmt::Debug for TlsIdentity {
    // Never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("public_key_sha256", &self.public_key_sha256)
            .field("key_source", &self.key_source)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// What app-tls asks of tapp-server.
#[tonic::async_trait]
pub trait Tapp: Send + Sync + 'static {
    /// The TLS identity of `app_id`.
    async fn tls_identity(&self, app_id: &str) -> Result<TlsIdentity, String>;

    /// Evidence for `app_id` that names the connection `exporter` belongs to, with `nonce`
    /// as its challenge — the bytes `GetEvidence` returns, unchanged.
    async fn evidence(
        &self,
        app_id: &str,
        nonce: &[u8],
        exporter: &Exporter,
    ) -> Result<Vec<u8>, String>;

    /// The KMS secret `app_id` derives for `material` (hex), as `GetSecretResource` hands
    /// it out. Taking one is measured, and the app's evidence lists it.
    async fn secret(&self, app_id: &str, material: &str) -> Result<Vec<u8>, String>;

    /// The certificate the owner installed for `app_id`'s domain names, if any.
    async fn installed_cert(&self, app_id: &str) -> Result<Option<Installed>, String>;
}

/// A certificate the owner installed for an app's domain names (`tapp-cli set-app-cert`).
#[derive(Clone, Debug)]
pub struct Installed {
    /// The chain, leaf first, PEM.
    pub pem: String,
    /// When it was installed, unix seconds by tapp-server's clock: which installation this
    /// is. Installing the same certificate again is another.
    pub at: i64,
}

/// How long one call to tapp-server may take. Producing evidence is a quote and an event-log
/// read; a tapp-server that takes longer than this is stuck, and a request waiting on it holds
/// a client.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// tapp-server over its Unix socket — the only place it takes a caller's exporter.
pub struct SocketTapp {
    channel: tonic::transport::Channel,
}

impl SocketTapp {
    /// A client of the socket at `path`. Connects on first use, and again whenever the
    /// connection was lost — tapp-server restarting is not a reason for app-tls to.
    pub fn new(path: &str) -> Result<Self, String> {
        let path = path.to_string();
        // The URI is required by the API and unused: the connector decides where to go.
        let channel = tonic::transport::Endpoint::from_static("http://tapp.sock")
            .timeout(CALL_TIMEOUT)
            .connect_with_connector_lazy(tower::service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    let stream = tokio::net::UnixStream::connect(&path).await?;
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
                }
            }));
        Ok(Self { channel })
    }

    fn client(&self) -> TappServiceClient<tonic::transport::Channel> {
        TappServiceClient::new(self.channel.clone())
            .max_decoding_message_size(tapp_common::verify::MAX_EVIDENCE_LEN)
    }
}

#[tonic::async_trait]
impl Tapp for SocketTapp {
    async fn tls_identity(&self, app_id: &str) -> Result<TlsIdentity, String> {
        let r = self
            .client()
            .get_app_tls_cert(GetAppTlsCertRequest {
                app_id: app_id.to_string(),
            })
            .await
            .map_err(status)?
            .into_inner();
        if !r.success {
            return Err(r.message);
        }
        Ok(TlsIdentity {
            key_pem: r.key_pem,
            cert_pem: r.cert_pem,
            public_key_sha256: r.public_key_sha256,
            key_source: r.key_source,
            issuer: r.issuer,
        })
    }

    async fn evidence(
        &self,
        app_id: &str,
        nonce: &[u8],
        exporter: &Exporter,
    ) -> Result<Vec<u8>, String> {
        let r = self
            .client()
            .get_evidence(GetEvidenceRequest {
                app_id: app_id.to_string(),
                nonce: nonce.to_vec(),
                tls_exporter: exporter.as_bytes().to_vec(),
            })
            .await
            .map_err(status)?
            .into_inner();
        if !r.success {
            return Err(r.message);
        }
        Ok(r.evidence)
    }

    async fn secret(&self, app_id: &str, material: &str) -> Result<Vec<u8>, String> {
        let r = self
            .client()
            .get_secret_resource(GetSecretResourceRequest {
                app_id: app_id.to_string(),
                material: material.to_string(),
                key_version: 0, // version 1, as always
            })
            .await
            .map_err(status)?
            .into_inner();
        if !r.success {
            return Err(r.message);
        }
        Ok(r.secret)
    }

    async fn installed_cert(&self, app_id: &str) -> Result<Option<Installed>, String> {
        let r = self
            .client()
            .get_app_cert(GetAppCertRequest {
                app_id: app_id.to_string(),
            })
            .await
            .map_err(status)?
            .into_inner();
        if !r.success {
            return Err(r.message);
        }
        Ok(r.cert.map(|c| Installed {
            pem: c.cert_pem,
            at: c.installed_at,
        }))
    }
}

fn status(s: tonic::Status) -> String {
    format!("tapp-server: {:?}: {}", s.code(), s.message())
}
