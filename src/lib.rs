// Shared modules re-exported from tapp-common (no TEE/Docker deps)
pub use tapp_common::app_key;
pub use tapp_common::as_proto;
pub use tapp_common::error;
pub use tapp_common::identity;
pub use tapp_common::onchain;
pub use tapp_common::proto;
pub use tapp_common::report_data;
pub use tapp_common::verify;

// Server-only modules
pub mod auth_layer;
pub mod balance_withdrawal;
pub mod boot;
pub mod config;
mod identity_refresh;
mod identity_snapshot;
pub mod kms_client;
pub mod measurement_service;
pub mod nonce_manager;
pub use tapp_common::pinned_tls;
pub mod permission;
pub mod service_monitor;
pub mod signature_auth;
mod signer_cache;
mod start_identity;
pub mod task_manager;
pub mod tls_cert;
pub mod utils;

pub use boot::BootService;
pub use config::TappConfig;
use std::collections::HashMap;
use std::sync::Arc;
use tapp_common::bound_tls::server::BoundConnectInfo;
use tapp_common::bound_tls::{exporter_for_evidence, ExporterRefused, Transport};
pub use tapp_common::error::{TappError, TappResult};
pub use task_manager::TaskStatus;
use tokio::sync::Mutex;
use tonic::transport::server::UdsConnectInfo;
use tonic::{Request, Response, Status};
use tracing::{debug, error, info};

// // Re-export common types
pub use proto::{
    tapp_service_client::TappServiceClient,
    tapp_service_server::{TappService, TappServiceServer},
    *,
};

fn require_local<T>(request: &Request<T>, method: &str) -> Result<(), Status> {
    if request
        .extensions()
        .get::<tonic::transport::server::UdsConnectInfo>()
        .is_none()
    {
        return Err(Status::permission_denied(format!(
            "{method} is served only on the tapp Unix socket"
        )));
    }
    Ok(())
}

/// Version information
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// Runtime configuration set via ClaimConfig (owner/kbs/TLS/scan).
/// Separate from the static TappConfig so get-tapp-info can show live values.
///
/// Persisted beside the claimed owner (see [`ClaimedRuntimeConfig::save`]): the owner
/// alone surviving a process restart left the node owned but with its trust anchor, KMS
/// cluster and TLS key source back at config.toml's values — while this boot's event log
/// still recorded the claimed ones.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ClaimedRuntimeConfig {
    pub kbs_node_urls: Vec<String>,
    /// Empty means "not claimed" — fall back to config.toml, which is the pre-baked mode.
    pub tls_key_source: String,
    /// The verifier this tapp believes about KMS node identity, and the sha256 of that
    /// verifier's TLS public key. Claim-time or `UpdateTrustAnchors`; deliberately not in
    /// config.toml, for the same reason as the owner — a field there lives in the CVM image,
    /// so one image per verifier deployment and one set of reference values each.
    ///
    /// Empty means KMS node identity cannot be checked. That is a real state, not a
    /// degraded-but-fine one: it is the difference between "checked and passed" and "not
    /// checked", and callers must not conflate them.
    pub scan_url: String,
    pub scan_public_key: String,
}

impl ClaimedRuntimeConfig {
    /// Where the claimed config of this boot lives: next to the claimed owner, so on the
    /// same tmpfs with the same lifetime — a VM reboot clears both, together with the RTMRs
    /// that recorded them.
    pub fn state_path(config: &TappConfig) -> Option<std::path::PathBuf> {
        let permission = config.server.permission.as_ref()?;
        Some(
            permission
                .owner_state_path
                .with_file_name("claimed_config.json"),
        )
    }

    /// Written whole and renamed into place (see `utils::write_state_file`).
    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        utils::write_state_file(
            path,
            &serde_json::to_vec(self).map_err(std::io::Error::other)?,
        )
    }

    /// `Ok(None)` when nothing was claimed this boot (or by a tapp-server that did not
    /// persist it).
    pub fn load(path: &std::path::Path) -> std::io::Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(std::io::Error::other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Reject anything that is not a usable (url, pin) pair, or accept "both empty" as
/// "leave alone".
///
/// Validated here, at the boundary where a human typed it, rather than at connect time
/// deep inside the KMS client: a malformed pin discovered on the first key fetch of a
/// production app is a much worse place to find out.
fn validate_scan_anchor(url: &str, pin: &str) -> Result<Option<(String, String)>, String> {
    if url.is_empty() && pin.is_empty() {
        return Ok(None);
    }
    if url.is_empty() || pin.is_empty() {
        return Err(
            "scan_url and scan_public_key must be given together: a URL without a pin is an \
             unauthenticated channel carrying a verdict, and a pin without a URL names nothing"
                .to_string(),
        );
    }
    // A pinned key delivered over plaintext proves nothing — anyone on the path replaces
    // the whole response, pin check included, because there is no channel to bind it to.
    if !url.starts_with("https://") {
        return Err(format!(
            "scan_url must be https (got {:?}): pinning a key on a plaintext channel proves \
             nothing",
            url
        ));
    }
    let hex_part = pin.strip_prefix("0x").unwrap_or(pin);
    if hex_part.len() != 64 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "scan_public_key must be a 32-byte sha256 in hex, got {} hex chars",
            hex_part.len()
        ));
    }
    Ok(Some((
        url.to_string(),
        format!("0x{}", hex_part.to_lowercase()),
    )))
}

/// Retry settings for every KMS client this process builds — at startup, on a claim, on a
/// trust-anchor update, on resume — so the same cluster behaves the same whichever path
/// built the client.
fn kbs_retry(config: &TappConfig) -> config::RetryConfig {
    config
        .kbs
        .as_ref()
        .map(|k| k.retry.clone())
        .unwrap_or_default()
}

/// The KMS app id whose attested keys are the ones to accept.
///
/// Fixed rather than configurable: it names the cluster this tapp fetches key material
/// from, and a node that could be pointed at a different app's keys would be pointed at
/// a different cluster's, which is the substitution being prevented.
const KMS_APP_ID: &str = "0g-kms";

/// Build a KMS client that verifies node identity when a verifier is configured.
///
/// Unconfigured, it behaves exactly as before — unverified. That is the weaker mode and
/// is logged as such: a tapp that has never been told which verifier to believe cannot
/// invent one, and refusing to start would strand every existing node.
fn kms_client_with_anchor(
    node_urls: Vec<String>,
    config: &TappConfig,
    scan_url: &str,
    scan_pubkey: &str,
) -> kms_client::KmsClient {
    let require_hybrid = config.kbs.as_ref().is_some_and(|k| k.require_hybrid);
    let c = kms_client::KmsClient::new(node_urls, &kbs_retry(config)).requiring_hybrid(require_hybrid);
    if scan_url.is_empty() || scan_pubkey.is_empty() {
        tracing::warn!(
            event = "KMS_UNVERIFIED",
            "No verifier configured — KMS node identity will NOT be checked. Set one with \
             claim-config --scan-url/--scan-pubkey or update-trust-anchors."
        );
        return c;
    }
    info!(scan = %scan_url, "KMS nodes will be verified against attested keys");
    c.with_verifier(
        scan_url.to_string(),
        scan_pubkey.to_string(),
        KMS_APP_ID.to_string(),
    )
}

pub struct TappServiceImpl {
    pub config: TappConfig,
    pub boot_service: Arc<BootService>,
    pub app_key_service: Arc<app_key::AppKeyService>,
    /// KMS client, wrapped in RwLock so ClaimConfig can initialize it at runtime
    /// if kbs_node_urls were not baked into config.toml (dynamic mode).
    pub kms_client: Arc<tokio::sync::RwLock<Option<Arc<kms_client::KmsClient>>>>,
    pub nonce_manager: nonce_manager::NonceManager,
    pub logs_service: service_monitor::logs::LogsService,
    pub permission_manager: Option<Arc<permission::PermissionManager>>,
    pub measurement_service: Arc<measurement_service::MeasurementService>,
    /// Runtime config set by ClaimConfig or establish_owner_at_startup.
    pub claimed_runtime_config: Arc<tokio::sync::RwLock<ClaimedRuntimeConfig>>,
    /// Per-app TLS identity, derived on first use. Same lifetime as the app key cache:
    /// the key itself is deterministic, so a restart re-derives the identical one.
    pub tls_identities: Arc<Mutex<HashMap<String, Arc<tls_cert::TlsIdentity>>>>,
    /// Certificates the owner installed for apps' own domain names (`SetAppCert`), which
    /// app-tls takes up. In process memory only: app-tls keeps its own copy beside the app,
    /// so a restarted tapp-server forgetting these takes nothing away that is in use.
    pub app_certs: Arc<Mutex<HashMap<String, AppCert>>>,
    /// The KMS keys each app has taken through `GetSecretResource` this boot, which
    /// `GetEvidence` lists (`report_data::RuntimeData::kms_keys`). Read back from the event
    /// log at startup (`kms_keys_of_this_boot`), then filled only by GetSecretResource, by
    /// whatever holds the socket and names the app. GetEvidence is unauthenticated, and
    /// reading this is all it does, so it never reaches the KMS.
    pub kms_keys: Arc<Mutex<report_data::KmsKeyLog>>,
    pub key_metadata: Arc<Mutex<identity::MetadataLog>>,
    // Only the dedicated stable app signer is cached, not arbitrary app secrets.
    app_signers: signer_cache::SignerCache,
    identity_refresh: identity_refresh::IdentityRefresh,
}

/// The KMS keys this boot's earlier tapp-server processes handed out, read back from the
/// `get_secret_resource` events they measured.
///
/// So the evidence lists every key taken this boot, not just this process's, and a key
/// taken again after a restart is not measured again (`MetadataLog::already_measured`).
/// Best effort: a node that cannot read its own
/// event log lists only what it hands out from now on, and says so. Verifiers read the log
/// themselves and still see the rest.
async fn kms_keys_of_this_boot(
    measurement_service: &measurement_service::MeasurementService,
) -> (report_data::KmsKeyLog, identity::MetadataLog) {
    let mut log = report_data::KmsKeyLog::default();
    let mut metadata = identity::MetadataLog::default();
    // The event log comes with evidence; the report_data asked for is beside the point.
    // Bounded: this runs before anything listens, and a stalled quote service must not hold
    // the node down. Missing the earlier keys costs less than not starting.
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        measurement_service.get_evidence(&[0u8; 64]),
    )
    .await;
    let evidence = match read {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "cannot read this boot's event log; KMS keys taken before this process are not listed");
            return (log, metadata);
        }
        Err(_) => {
            tracing::warn!("reading this boot's event log took over 30s; KMS keys taken before this process are not listed");
            return (log, metadata);
        }
    };
    let cc_eventlog = serde_json::from_slice::<serde_json::Value>(&evidence)
        .ok()
        .and_then(|j| j["cc_eventlog"].as_str().map(String::from));
    let Some(cc_eventlog) = cc_eventlog else {
        tracing::warn!(
            "the evidence carries no event log; KMS keys taken before this process are not listed"
        );
        return (log, metadata);
    };
    match identity::MetadataLog::restore(&cc_eventlog) {
        Ok(restored) => metadata = restored,
        Err(e) => tracing::warn!(error = %e, "cannot restore this boot's typed key metadata"),
    }
    match verify::eventlog_kms_keys(&cc_eventlog) {
        Ok(keys) => {
            let count = keys.len();
            for logged in keys {
                log.record(&logged.app_id, logged.key);
            }
            info!(
                count,
                "KMS keys taken earlier this boot read back from the event log"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot parse this boot's event log; KMS keys taken before this process are not listed")
        }
    }
    (log, metadata)
}

/// Fetch a KMS-derived secret for `app_id` under the `material` namespace, in `key_version`:
/// 1, from the KMS's BLS master alone, or 2, from the BLS master and its symmetric master K
/// together (a different key of the same material).
///
/// Shared by `GetSecretResource`, TLS key derivation and volume-key derivation, so
/// all authenticate to KMS the same way — with the app's own signer — and none can
/// drift into a second convention. A free function (not a method) because the
/// volume path runs it inside the spawned start task, which holds clones of these
/// two handles rather than `&self`.
async fn kms_derive_with(
    kms_client: &tokio::sync::RwLock<Option<Arc<kms_client::KmsClient>>>,
    app_key_service: &app_key::AppKeyService,
    app_id: &str,
    material: &str,
    key_version: u32,
) -> Result<(Vec<u8>, kms_client::KmsAnswer), Status> {
    // The client is taken out of the lock, not used under it: a fetch can now wait minutes
    // for the KMS to see a registration, and a held read guard would block every claim and
    // trust-anchor update behind it (tokio's RwLock is write-preferring), and with them every
    // other KMS call on the node.
    let kms = kms_client.read().await.clone();
    let kms = kms.as_deref().ok_or_else(|| {
        Status::failed_precondition(
            "KMS not configured — set [kbs] node_urls in config.toml or call claim-config \
             with --kbs-urls",
        )
    })?;

    // Create-if-missing first. `get_private_key` below only reads the cache, so without
    // this a KMS request fails outright when it is the app's very first call — which is
    // exactly what happens when an app asks for its TLS certificate before anything
    // else has touched its key.
    app_key_service
        .get_app_key(app_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to create app key: {}", e)))?;

    // Get in-memory key pair: private key for signing + decryption, pubkey for KMS encryption target
    let private_key = app_key_service
        .get_private_key(app_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to get app key: {}", e)))?;

    let (_, secp256k1_pubkey_64) = app_key_service
        .get_public_key(app_id)
        .await
        .map_err(|e| Status::internal(format!("Failed to get app public key: {}", e)))?;

    // ecies expects uncompressed secp256k1 pubkey: 0x04 || 64 bytes
    let pubkey_uncompressed = [&[0x04u8], secp256k1_pubkey_64.as_slice()].concat();

    // Offer an ML-KEM key, fresh for this request, so a KMS that speaks hybrid answers in
    // secp256k1 + ML-KEM-768: recorded today, the answer stays shut even once a quantum
    // computer recovers the app signer from its public key.
    let kem = tapp_common::hybrid_kem::KemKeyPair::generate();

    // Signed by the client for every attempt, over the whole request (EIP-191; the KMS
    // recovers the signer and checks it against the app's on-chain signers), and over the
    // timestamp alone for a KMS that predates that. `material` is opaque derivation material
    // forwarded verbatim (empty = omitted, derives purely from the app_id namespace as before)
    // — see issue #33.
    let sign = |message: &[u8]| -> anyhow::Result<Vec<u8>> {
        app_key::sign_message_eip191(&private_key, message)
            .map_err(|e| anyhow::anyhow!("Failed to sign KMS request: {}", e))
    };
    let request = kms_client::KeyRequest {
        app_id,
        pubkey: &pubkey_uncompressed,
        material,
        kem_public_key: Some(kem.public_key()),
        key_version,
    };
    let (encrypted, answer) = kms
        .get_encrypted_secret(&request, &sign)
        .await
        .map_err(|e| Status::unavailable(format!("KMS request failed: {}", e)))?;

    let secret = open_kms_answer(
        &private_key,
        &kem,
        &encrypted,
        kms.require_hybrid(),
        key_version,
    )?;
    Ok((secret, answer))
}

/// Decrypt what the KMS sent: hybrid from a KMS that speaks it, ECIES from one that predates
/// it — unless `[kbs] require_hybrid`, so a downgrade cannot pass without notice. A version-2
/// key comes only hybrid, sealed under its own context: that is what proves its version, which
/// is in the clear in the response (see `kms_client::CONTEXT_KMS_APP_KEY_V2`).
fn open_kms_answer(
    private_key: &[u8],
    kem: &tapp_common::hybrid_kem::KemKeyPair,
    encrypted: &[u8],
    require_hybrid: bool,
    key_version: u32,
) -> Result<Vec<u8>, Status> {
    let context = if key_version == 2 {
        kms_client::CONTEXT_KMS_APP_KEY_V2
    } else {
        tapp_common::hybrid_kem::CONTEXT_KMS_APP_KEY
    };
    if tapp_common::hybrid_kem::is_hybrid(encrypted) {
        return tapp_common::hybrid_kem::open(private_key, kem, context, encrypted).map_err(|e| {
            Status::internal(format!(
                "Failed to decrypt the version-{key_version} KMS secret: {e}"
            ))
        });
    }
    if key_version == 2 {
        return Err(Status::internal(
            "the KMS answered a version-2 key in ECIES alone, which the KMS never does: refused",
        ));
    }
    if require_hybrid {
        return Err(Status::failed_precondition(
            "the KMS answered in ECIES alone, and [kbs] require_hybrid refuses that: upgrade \
             the KMS cluster, or turn the setting off",
        ));
    }
    tracing::warn!(
        event = "KMS_ANSWER_ECIES",
        "the KMS answered in ECIES alone, not hybrid: a quantum adversary who recorded the \
         answer could open it. Upgrade the KMS cluster, then set [kbs] require_hybrid."
    );
    ecies::decrypt(private_key, encrypted)
        .map_err(|e| Status::internal(format!("Failed to decrypt KMS secret: {}", e)))
}

/// Append a SHA-384 measured KMS acquisition, then publish only its public metadata.
/// A failed append publishes nothing; callers must not release or use the secret.
/// A key the log already names, with nothing new to say, counts as recorded and appends
/// nothing.
#[derive(Default)]
struct SecretMeasurement {
    recorded: bool,
    identity_changed: bool,
}

/// A `get_secret_resource` event: only what is about the key. The app's compose, volumes,
/// images and owner are in the start_app / start_service / stop_app events before it in the
/// same ordered log. Copying them into every event, as tapp-server ≤ 0.11.1 did, made each
/// about 2 KB, mostly the two hash maps (0g-tapp#183).
fn secret_event(
    app_id: &str,
    material: &str,
    success: bool,
    timestamp: i64,
    key_commitment: Option<&identity::KeyCommitment>,
    key_identity: Option<&identity::KeyIdentity>,
    answer: Option<&kms_client::KmsAnswer>,
) -> serde_json::Value {
    let mut payload = serde_json::Map::new();
    payload.insert("app_id".into(), app_id.into());
    payload.insert(
        "operation".into(),
        measurement_service::OPERATION_NAME_GET_SECRET_RESOURCE.into(),
    );
    if success {
        payload.insert("result".into(), "success".into());
    } else {
        payload.insert("result".into(), "failed".into());
        payload.insert("error".into(), "KMS request or decryption failed".into());
    }
    payload.insert("timestamp".into(), timestamp.into());
    payload.insert("material".into(), material.into());
    payload.extend(report_data::kms_event_fields(
        None,
        answer.map(|a| (a.url.as_str(), a.attested)),
    ));
    if let Some(c) = key_commitment {
        payload.insert("key_commitment".into(), serde_json::json!(c));
    }
    if let Some(id) = key_identity {
        payload.insert("identity".into(), serde_json::json!(id));
    }
    serde_json::Value::Object(payload)
}

async fn measure_secret_resource_with(
    measurement_service: &measurement_service::MeasurementService,
    key_metadata: &Mutex<identity::MetadataLog>,
    app_id: &str,
    material: &str,
    success: bool,
    key_commitment: Option<&identity::KeyCommitment>,
    key_identity: Option<&identity::KeyIdentity>,
    answer: Option<&kms_client::KmsAnswer>,
) -> SecretMeasurement {
    let attested = answer.is_some_and(|a| a.attested);
    // A key this boot's events already name, with nothing new to say about it, is not
    // measured again: the event log only grows within a boot, every verification carries
    // all of it, and an AS on default settings refuses evidence past 4 MiB (0g-tapp#183).
    // Two concurrent first fetches of one key may both be measured; that is harmless.
    if success {
        if let Some(c) = key_commitment {
            if key_metadata
                .lock()
                .await
                .already_measured(app_id, c, key_identity, attested)
            {
                return SecretMeasurement {
                    recorded: true,
                    identity_changed: false,
                };
            }
        }
    }

    let payload = secret_event(
        app_id,
        material,
        success,
        utils::current_timestamp(),
        key_commitment,
        key_identity,
        answer,
    );
    match measurement_service
        .extend_measurement(
            measurement_service::OPERATION_NAME_GET_SECRET_RESOURCE,
            &payload.to_string(),
        )
        .await
    {
        Ok(()) => {
            let mut identity_changed = false;
            if let Some(c) = key_commitment.filter(|_| success) {
                let mut metadata = key_metadata.lock().await;
                identity_changed =
                    identity_snapshot::publish_measured(&mut metadata, app_id, c, key_identity);
                if attested {
                    metadata.record_attested(app_id, c);
                }
            }
            SecretMeasurement {
                recorded: true,
                identity_changed,
            }
        }
        Err(e) => {
            tracing::error!(
                "Failed to extend measurement for get_secret_resource: {}",
                e
            );
            SecretMeasurement::default()
        }
    }
}

impl TappServiceImpl {
    /// A publication hint, never a prerequisite for releasing an already measured key.
    /// GetEvidence only reads metadata, so Scan can call it while this request returns.
    async fn notify_identity_change(&self, app_id: &str) {
        if app_id.is_empty() {
            return; // The management TLS key is not an application's public identity.
        }
        match self.app_key_service.get_app_key(app_id).await {
            Ok(node) => {
                self.identity_refresh.enqueue(
                    app_id.to_string(),
                    format!("0x{}", hex::encode(node.eth_address)),
                );
            }
            Err(_) => {
                tracing::warn!("Cannot enqueue Scan identity refresh without the local node signer")
            }
        }
    }

    /// Best effort, like the owner's: failing it costs the next process restart its
    /// claimed config, which get-tapp-info then shows, not the claim itself.
    async fn persist_claimed_config(&self) {
        let Some(path) = ClaimedRuntimeConfig::state_path(&self.config) else {
            return;
        };
        if let Err(e) = self.claimed_runtime_config.read().await.save(&path) {
            tracing::warn!(error = %e, path = %path.display(), "Failed to persist claimed config");
        }
    }

    /// See [`kms_derive_with`].
    async fn kms_derive(
        &self,
        app_id: &str,
        material: &str,
        key_version: u32,
    ) -> Result<(Vec<u8>, kms_client::KmsAnswer), Status> {
        kms_derive_with(
            &self.kms_client,
            &self.app_key_service,
            app_id,
            material,
            key_version,
        )
        .await
    }

    /// The app's TLS identity, derived on first use and kept for the process lifetime.
    ///
    /// Cached because the certificate is asked for on every app start and every renewal
    /// check while the key behind it does not change within a boot — and because
    /// `GetEvidence` needs the public key without being allowed to trigger a KMS round trip
    /// of its own (it is unauthenticated; an outside caller must not be able to drive KMS
    /// traffic).
    ///
    /// Where the key comes from is a real choice, not a fallback — see
    /// [`config::TlsKeySource`].
    async fn tls_identity(&self, app_id: &str) -> Result<Arc<tls_cert::TlsIdentity>, Status> {
        if let Some(id) = self.tls_identities.lock().await.get(app_id) {
            return Ok(id.clone());
        }
        let (source, secret) = self.tls_key_material(app_id).await?;

        let ca_url = self.config.server.ca_url.clone();
        let id = Arc::new(
            tls_cert::build(app_id, &secret, source.as_str(), ca_url.as_deref())
                .await
                .map_err(|e| Status::internal(format!("{}", e)))?,
        );
        self.tls_identities
            .lock()
            .await
            .insert(app_id.to_string(), id.clone());
        Ok(id)
    }

    /// The app's TLS key material and where it came from.
    ///
    /// Split out so a signing request is built from the same bytes as the certificate. Two
    /// derivations reached by two routes would be a place for the certified key and the
    /// attested key to drift apart, which is the one thing this must not do.
    async fn tls_key_material(
        &self,
        app_id: &str,
    ) -> Result<(config::TlsKeySource, Vec<u8>), Status> {
        // Claimed value wins over the pre-baked one, same as the KBS config.
        let source = match self
            .claimed_runtime_config
            .read()
            .await
            .tls_key_source
            .as_str()
        {
            "kms" => config::TlsKeySource::Kms,
            "local" => config::TlsKeySource::Local,
            _ => self.config.server.tls_key_source,
        };
        let secret = match source {
            config::TlsKeySource::Local => {
                // From the key tree, beside the app's signer rather than from it: the TLS
                // key and the chain identity are two keys doing two jobs, and holding one
                // says nothing about the other.
                let secret = self.app_key_service.tls_secret(app_id).to_vec();
                let metadata =
                    identity::KeyIdentity::tls(&secret, None).map_err(Status::internal)?;
                let changed = {
                    let mut log = self.key_metadata.lock().await;
                    identity_snapshot::publish_local(&mut log, app_id, metadata)
                };
                if changed {
                    self.notify_identity_change(app_id).await;
                }
                secret
            }
            config::TlsKeySource::Kms => {
                let (secret, answer) = self
                    .kms_derive(app_id, tls_cert::KMS_MATERIAL, 1)
                    .await
                    .map_err(|e| {
                        Status::failed_precondition(format!(
                            "cannot derive the TLS key for {}: {}",
                            app_id, e
                        ))
                    })?;
                // Taking a derived secret is a measured event wherever it happens, so a key
                // pulled for TLS shows up in the runtime log exactly like one pulled by the
                // app itself. The local path has nothing to measure — no secret moved.
                let c = tapp_common::kms::commitment(app_id, tls_cert::KMS_MATERIAL, &secret)
                    .map_err(|e| Status::internal(e.to_string()))?;
                let id = identity::KeyIdentity::tls(&secret, Some(c.clone()))
                    .map_err(Status::internal)?;
                if !self
                    .measure_secret_resource(
                        app_id,
                        tls_cert::KMS_MATERIAL,
                        true,
                        Some(&c),
                        Some(&id),
                        Some(&answer),
                    )
                    .await
                {
                    return Err(Status::unavailable("cannot measure the KMS TLS identity"));
                }
                secret
            }
        };
        Ok((source, secret))
    }

    /// The node's own TLS identity: key derived from the node's key tree (always
    /// local — it must exist before any claim, chain, or KMS is reachable),
    /// cached under the empty app_id so `GetEvidence` with no app_id reports its
    /// public key hash in report_data. That binding is what lets a client pin
    /// the :50052 management channel against attested evidence.
    pub async fn ensure_node_tls_identity(&self) -> Result<Arc<tls_cert::TlsIdentity>, Status> {
        if let Some(id) = self.tls_identities.lock().await.get("") {
            return Ok(id.clone());
        }
        let secret = self.app_key_service.tls_secret("").to_vec();
        self.key_metadata.lock().await.record_identity(
            "",
            identity::KeyIdentity::tls(&secret, None).map_err(Status::internal)?,
        );
        let id = Arc::new(
            tls_cert::build("", &secret, "local", None)
                .await
                .map_err(|e| Status::internal(format!("{}", e)))?,
        );
        self.tls_identities
            .lock()
            .await
            .insert(String::new(), id.clone());
        Ok(id)
    }

    /// The KMS keys `app_id` has taken this boot (read back from the event log at startup),
    /// in material and then address order, for `report_data`.
    async fn kms_keys_for_evidence(&self, app_id: &str) -> Vec<report_data::KmsKey> {
        self.kms_keys.lock().await.of(app_id)
    }

    /// Measure algorithm-neutral commitment metadata before any secret is released.
    /// Optional typed identity metadata is computed from the dedicated purpose's key.
    /// Returns false on measurement failure, and publishes no metadata in that case.
    async fn measure_secret_resource(
        &self,
        app_id: &str,
        material: &str,
        success: bool,
        key_commitment: Option<&identity::KeyCommitment>,
        key_identity: Option<&identity::KeyIdentity>,
        answer: Option<&kms_client::KmsAnswer>,
    ) -> bool {
        let outcome = measure_secret_resource_with(
            self.measurement_service.as_ref(),
            self.key_metadata.as_ref(),
            app_id,
            material,
            success,
            key_commitment,
            key_identity,
            answer,
        )
        .await;
        if outcome.identity_changed {
            self.notify_identity_change(app_id).await;
        }
        outcome.recorded
    }

    pub async fn new(
        config: TappConfig,
        permission_manager: Option<Arc<permission::PermissionManager>>,
        measurement_service: Arc<measurement_service::MeasurementService>,
    ) -> TappResult<Self> {
        info!("Initializing TAPP service components");

        // Initialize TaskManager
        let task_manager = Arc::new(task_manager::TaskManager::new());

        // Initialize BootService with measurement_service and task_manager
        let boot_service = Arc::new(
            BootService::new(
                measurement_service.clone(),
                task_manager,
                BootService::state_path(&config),
            )
            .await?,
        );

        // Initialize AppKeyService (always in-memory, independent of KBS).
        // Arc because volume-key derivation runs inside the spawned start task,
        // which needs its own handle (see start_app).
        let app_key_service = Arc::new(app_key::AppKeyService::new());

        // Initialize NonceManager for replay attack prevention
        let nonce_manager = nonce_manager::NonceManager::new();

        // Initialize LogsService
        let logs_service =
            service_monitor::logs::LogsService::new(config.logging.file_path.clone());

        // Initialize KMS client from KBS config (used for GetSecretResource).
        // Wrapped in Arc<RwLock> so ClaimConfig can (re-)initialize it at runtime
        // when kbs_node_urls are provided dynamically instead of baked in config.
        let kms_client = Arc::new(tokio::sync::RwLock::new(config.kbs.as_ref().map(|kbs| {
            info!(
                nodes = kbs.node_urls.len(),
                "Initializing KMS client from KBS config"
            );
            Arc::new(
                kms_client::KmsClient::new(kbs.node_urls.clone(), &kbs.retry)
                    .requiring_hybrid(kbs.require_hybrid),
            )
        })));

        // Initialize runtime config from static config (pre-baked values visible immediately)
        let mut runtime = ClaimedRuntimeConfig {
            kbs_node_urls: config
                .kbs
                .as_ref()
                .map(|k| k.node_urls.clone())
                .unwrap_or_default(),
            tls_key_source: config.server.tls_key_source.as_str().to_string(),
            // No static counterpart on purpose: these are claimed, never baked into the
            // image. See ClaimedRuntimeConfig.
            scan_url: String::new(),
            scan_public_key: String::new(),
        };

        // A process restart within this boot resumes the claimed config, and the KMS
        // client built from it, exactly as the claim left them — and measures what it took
        // over (claim_resumed, below).
        // What `claim_resumed` records about the config: true when it was taken over,
        // "absent" when there was none to take over (a tapp-server that persisted only the
        // owner ran before this one), "unreadable" when the file is there but damaged — the
        // case a verifier should not mistake for the benign one.
        let mut config_resumed = serde_json::json!("absent");
        match ClaimedRuntimeConfig::state_path(&config).map(|p| ClaimedRuntimeConfig::load(&p)) {
            Some(Ok(Some(claimed))) => {
                config_resumed = serde_json::json!(true);
                info!(
                    kbs_nodes = claimed.kbs_node_urls.len(),
                    tls_key_source = %claimed.tls_key_source,
                    scan_url = %claimed.scan_url,
                    "Resumed the config claimed earlier this boot"
                );
                if !claimed.kbs_node_urls.is_empty() {
                    *kms_client.write().await = Some(Arc::new(kms_client_with_anchor(
                        claimed.kbs_node_urls.clone(),
                        &config,
                        &claimed.scan_url,
                        &claimed.scan_public_key,
                    )));
                }
                runtime = claimed;
            }
            Some(Ok(None)) | None => {}
            // Starting on config.toml's values is not a silent downgrade: without the
            // claimed anchor the KMS client refuses unverified nodes, and get-tapp-info
            // shows what is in force. Refusing to start would leave the node unmanageable
            // until a reboot.
            Some(Err(e)) => {
                config_resumed = serde_json::json!("unreadable");
                error!(
                    error = %e,
                    "Could not read the config claimed earlier this boot; running with config.toml \
                     values. Re-apply the trust anchors with update-trust-anchors."
                )
            }
        }
        // Measure what was taken over: the owner and config read back from tmpfs are
        // otherwise only as trustworthy as that directory. One event, after both are known.
        if let Some(pm) = permission_manager.as_ref().filter(|pm| pm.was_resumed()) {
            let data = serde_json::json!({
                "operation": measurement_service::OPERATION_NAME_CLAIM_RESUMED,
                "owner": pm.owner_address().await,
                "kbs_node_urls": runtime.kbs_node_urls,
                "tls_key_source": runtime.tls_key_source,
                "scan_url": runtime.scan_url,
                "scan_public_key": runtime.scan_public_key,
                // Not true: these are config.toml's values, not carried over — which is
                // not "changed". See config_resumed above for the two ways that happens.
                "config_resumed": config_resumed,
                "timestamp": utils::current_timestamp()
            })
            .to_string();
            // Fail closed: running on state read back from tmpfs without measuring it is
            // the gap this event exists to close. Exiting lets the supervisor retry.
            if let Err(e) = measurement_service
                .extend_measurement(measurement_service::OPERATION_NAME_CLAIM_RESUMED, &data)
                .await
            {
                error!(error = %e, "Failed to measure the resumed claim; refusing to run on it unmeasured");
                return Err(std::io::Error::other(format!(
                    "could not measure the resumed claim: {}",
                    e
                ))
                .into());
            }
        }
        let claimed_runtime_config = Arc::new(tokio::sync::RwLock::new(runtime));

        let (kms_keys, key_metadata) = kms_keys_of_this_boot(&measurement_service).await;
        let identity_refresh = {
            let live = claimed_runtime_config.clone();
            identity_refresh::IdentityRefresh::start(Arc::new(move |target| {
                let live = live.clone();
                Box::pin(async move {
                    // Read the pair together on every attempt, outside all key/cache locks.
                    let (url, pin) = {
                        let current = live.read().await;
                        (current.scan_url.clone(), current.scan_public_key.clone())
                    };
                    if url.is_empty() || pin.is_empty() {
                        return Err("Scan anchors are not configured".into());
                    }
                    tapp_common::scan::refresh_node(&url, &pin, &target.app_id, &target.node_signer)
                        .await
                        .map_err(|e| e.to_string())
                })
            }))
        };

        info!("All TAPP service components initialized successfully");

        Ok(Self {
            tls_identities: Arc::new(Mutex::new(HashMap::new())),
            app_certs: Arc::new(Mutex::new(HashMap::new())),
            kms_keys: Arc::new(Mutex::new(kms_keys)),
            key_metadata: Arc::new(Mutex::new(key_metadata)),
            app_signers: signer_cache::SignerCache::default(),
            identity_refresh,
            boot_service,
            app_key_service,
            kms_client,
            nonce_manager,
            logs_service,
            permission_manager,
            measurement_service,
            claimed_runtime_config,
            config,
        })
    }
}

/// Establish the tapp owner at startup and return it (None = boots unclaimed,
/// awaiting the ClaimConfig RPC). Sources, in order of resolution:
///
/// - config `owner_address` (legacy baked-in mode) — measured as a
///   `claim_config` event the first time it takes effect in a boot (kbs
///   values from the same config are included in the measurement data);
/// - the owner persisted by a previous tapp-server process of the SAME boot
///   (restored silently: its claim_config event is already in this boot's
///   runtime event log);
/// - neither → unclaimed.
///
/// A config/persisted mismatch is a hard error.
pub async fn establish_owner_at_startup(
    pm: &Arc<permission::PermissionManager>,
    measurement_service: &Arc<measurement_service::MeasurementService>,
    config_owner: Option<&str>,
    kbs_node_urls: &[String],
    claimed_config: Option<(&std::path::Path, &ClaimedRuntimeConfig)>,
) -> Result<Option<String>, String> {
    let config_owner = config_owner.map(permission::PermissionManager::normalize_address);
    let persisted = pm.load_persisted_owner();

    let (owner, needs_measurement) = match (config_owner, persisted) {
        (Some(c), Some(p)) => {
            if c != p {
                return Err(format!(
                    "Owner mismatch: config says {} but this boot already claimed {}",
                    c, p
                ));
            }
            pm.mark_resumed();
            (Some(c), false) // measured earlier this boot
        }
        (Some(c), None) => (Some(c), true),
        (None, Some(p)) => {
            pm.mark_resumed();
            (Some(p), false)
        }
        (None, None) => (None, false),
    };

    if let Some(owner) = &owner {
        // Measured before it takes effect, as ClaimConfig does: a claim the event log does not
        // show must not hold, nor be persisted for a later process to resume.
        if needs_measurement {
            // The same fields as ClaimConfig's event, so that a restart resuming this claim
            // (claim_resumed, which states them all) repeats it rather than differing.
            let (tls_key_source, scan_url, scan_public_key) = claimed_config
                .map(|(_, c)| {
                    (
                        c.tls_key_source.as_str(),
                        c.scan_url.as_str(),
                        c.scan_public_key.as_str(),
                    )
                })
                .unwrap_or_default();
            let measurement_data = serde_json::json!({
                "operation": measurement_service::OPERATION_NAME_CLAIM_CONFIG,
                "owner": owner,
                "kbs_node_urls": kbs_node_urls,
                "tls_key_source": tls_key_source,
                "scan_url": scan_url,
                "scan_public_key": scan_public_key,
                "timestamp": utils::current_timestamp()
            })
            .to_string();

            // Retried in this process before giving up: a failed extend leaves the attestation
            // agent's write-ahead record behind, and the next measurement in this process
            // replaces it, while a new process would recover it into the log under the wrong
            // register index and RTMR3 would not replay again until a reboot.
            let mut attempt = 0u32;
            loop {
                match measurement_service
                    .extend_measurement(
                        measurement_service::OPERATION_NAME_CLAIM_CONFIG,
                        &measurement_data,
                    )
                    .await
                {
                    Ok(()) => break,
                    Err(e) if attempt < 5 => {
                        attempt += 1;
                        error!(error = %e, attempt, "Failed to measure the configured claim; retrying");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    }
                    Err(e) => {
                        return Err(format!(
                            "cannot measure the configured claim of {owner}: {e}"
                        ))
                    }
                }
            }
        }

        pm.set_owner(owner).await;

        if needs_measurement {
            // The config before the owner: a process restarted between the two finds an
            // owner to resume only once its config is there to resume with it.
            if let Some((path, claimed)) = claimed_config {
                if let Err(e) = claimed.save(path) {
                    tracing::warn!(error = %e, path = %path.display(), "Failed to persist the configured claim's config");
                }
            }
            if let Err(e) = pm.persist_owner().await {
                tracing::warn!(error = %e, "Failed to persist owner at startup");
            }
        }
    }

    Ok(owner)
}

#[tonic::async_trait]
impl TappService for TappServiceImpl {
    /// Get attestation evidence from TEE platform
    async fn get_evidence(
        &self,
        request: Request<GetEvidenceRequest>,
    ) -> Result<Response<GetEvidenceResponse>, Status> {
        info!("Calling GetEvidence");
        debug!("Request: {:?}", request);
        // The connection the evidence names (RuntimeData::tls_exporter), decided by how the
        // request arrived: the TLS listener's own, or one a TLS terminator in front of an app
        // names over the socket. Decided first, so a refused request does no other work.
        let transport = if request.extensions().get::<UdsConnectInfo>().is_some() {
            Transport::Socket
        } else if let Some(info) = request.extensions().get::<BoundConnectInfo>() {
            Transport::Tls(info.exporter)
        } else {
            Transport::Plain
        };
        let req = request.into_inner();
        let tls_exporter = exporter_for_evidence(transport, &req.app_id, &req.tls_exporter)
            .map_err(|refused| match refused {
                ExporterRefused::NotOverSocket => Status::permission_denied(refused.to_string()),
                ExporterRefused::NodeEvidence | ExporterRefused::Length(_) => {
                    Status::invalid_argument(refused.to_string())
                }
            })?;
        // Use this app's node signer (TEE-derived address) in runtime data so the
        // attestation binds to the on-chain registered signer.
        let key_pair = self.app_key_service.get_app_key(&req.app_id).await?;
        // Likewise only the KMS keys the app has already taken: listed, never fetched here.
        let kms_keys = self.kms_keys_for_evidence(&req.app_id).await;
        // The legacy TLS pin and typed TLS identity must come from one metadata snapshot.
        // Otherwise a concurrent first TLS acquisition can mix an absent old pin with a
        // newly published identity. This read never derives a key or calls the KMS.
        let (mut identities, commitments) = self.key_metadata.lock().await.of(&req.app_id);
        let tls_public_key = identity_snapshot::tls_hash(&identities);
        identities.push(
            identity::KeyIdentity::node(&key_pair.public_key, &req.app_id)
                .map_err(Status::internal)?,
        );
        identities.sort_by(|a, b| {
            (&a.role, &a.algorithm, &a.public_key).cmp(&(&b.role, &b.algorithm, &b.public_key))
        });
        let evidence = self
            .boot_service
            .get_evidence(
                req,
                &key_pair.eth_address,
                tls_public_key,
                tls_exporter,
                kms_keys,
                identities,
                commitments,
            )
            .await?;
        Ok(Response::new(evidence))
    }

    async fn start_app(
        &self,
        request: Request<StartAppRequest>,
    ) -> Result<Response<StartAppResponse>, Status> {
        // Signature validation is handled by AuthLayer
        // Get signer address before consuming request
        info!("Calling StartApp");
        debug!("Request: {:?}", request);
        let signer = auth_layer::get_signer_address(&request);
        let req_inner = request.into_inner();
        let app_id = req_inner.app_id.clone();
        let measure_only = req_inner.measure_only;

        // Get deployer address (signer EVM address)
        // If no signer (auth disabled), use a default placeholder
        let deployer = signer
            .clone()
            .unwrap_or_else(|| "0x0000000000000000000000000000000000000000".to_string());

        // Resolve the app's declared data mode (compose x-tapp.data, default
        // encrypted) into a plan. Key futures are built here (the RPC layer owns
        // the KMS client) but awaited inside the start task, so a slow KMS round
        // trip delays the task, never this RPC. A bad declaration is refused now,
        // before a task exists.
        let mode = boot::volume::data_mode(&req_inner.compose_content)
            .map_err(Status::invalid_argument)?;
        if let Some(state_file) = self
            .config
            .server
            .permission
            .as_ref()
            .map(|p| &p.owner_state_path)
        {
            let state_dir = state_file.parent().unwrap_or(state_file);
            let socket = self
                .config
                .server
                .unix_socket_path
                .as_deref()
                .map(std::path::Path::new);
            let exposures = boot::compose_lint::state_dir_exposures(
                &req_inner.compose_content,
                state_dir,
                socket,
            );
            if !exposures.is_empty() {
                return Err(Status::invalid_argument(exposures.join("; ")));
            }
        }
        let disk_exposures = boot::compose_lint::data_disk_exposures(
            &req_inner.compose_content,
            std::path::Path::new(boot::volume::DATA_DISK),
        );
        if !disk_exposures.is_empty() {
            return Err(Status::invalid_argument(disk_exposures.join("; ")));
        }
        let data_plan = if req_inner.measure_only {
            // Measure-only returns before any data directory is provisioned.
            boot::DataPlan::Ram
        } else {
            match mode {
                boot::volume::DataMode::Encrypted => {
                    if self.kms_client.read().await.is_some() {
                        let kms = self.kms_client.clone();
                        let keys = self.app_key_service.clone();
                        let id = app_id.clone();
                        let measurements = self.measurement_service.clone();
                        let metadata = self.key_metadata.clone();
                        // Asked for per version: the volume on disk decides which it needs, and
                        // a move to version 2 takes both. Each key is measured like any other.
                        boot::DataPlan::Encrypted(Box::new(move |version: u32| {
                            let (kms, keys, id) = (kms.clone(), keys.clone(), id.clone());
                            let (measurements, metadata) = (measurements.clone(), metadata.clone());
                            Box::pin(async move {
                                let (secret, answer) = kms_derive_with(
                                    &kms,
                                    &keys,
                                    &id,
                                    boot::volume::FDE_MATERIAL,
                                    version,
                                )
                                .await
                                .map_err(|e| e.message().to_string())?;
                                let c = tapp_common::kms::commitment_for(
                                    version,
                                    &id,
                                    boot::volume::FDE_MATERIAL,
                                    &secret,
                                )
                                .map_err(|e| e.to_string())?;
                                if !measure_secret_resource_with(
                                    measurements.as_ref(),
                                    metadata.as_ref(),
                                    &id,
                                    &c.material,
                                    true,
                                    Some(&c),
                                    None,
                                    Some(&answer),
                                )
                                .await
                                .recorded
                                {
                                    return Err(
                                        "cannot measure the KMS encrypted-volume key".into()
                                    );
                                }
                                Ok(secret)
                            }) as boot::VolumeKeyFut
                        }))
                    } else {
                        boot::DataPlan::RamDowngraded
                    }
                }
                boot::volume::DataMode::Plain => boot::DataPlan::Plain,
                boot::volume::DataMode::Ram => boot::DataPlan::Ram,
                boot::volume::DataMode::Scratch => {
                    // Local (the node's key tree), so scratch needs no KMS and dies with
                    // the tree's root — per boot.
                    let key = self.app_key_service.scratch_secret(&app_id).to_vec();
                    boot::DataPlan::Scratch(Box::pin(async move { Ok(key) }))
                }
            }
        };

        // Start the app with deployer address
        let response = self
            .boot_service
            .clone()
            .start_app(req_inner, deployer.clone(), data_plan)
            .await?;

        // Derive TLS only for a real start. A measurement preflight must return its
        // task ID before registration: KMS admission cannot succeed before the CLI
        // uses those measurements to register the app on chain.
        //
        // Keep the existing eager, best-effort TLS derivation for a real start. It
        // publishes the public identity for evidence before the certificate is requested.
        // This stays behind the owner's signature; GetEvidence never drives KMS traffic.
        // A standalone start can still precede registration, so failure is logged and
        // the certificate request retries lazily rather than failing an existing task.
        if let Some(Err(e)) =
            start_identity::app_tls_after_start(measure_only, || self.tls_identity(&app_id)).await
        {
            info!(
                app_id = %app_id,
                error = %e,
                "TLS identity not derived at start; it will be derived when first requested"
            );
        }

        // Record ownership if permission management is enabled
        // if let Some(pm) = &self.permission_manager {
        //     if let Some(signer_addr) = signer {
        //         pm.record_app_start(app_id.clone(), signer_addr.clone())
        //             .await;

        //         info!(
        //             app_id = %app_id,
        //             owner = %signer_addr,
        //             deployer = %deployer,
        //             event = "APP_OWNERSHIP_RECORDED",
        //             "App ownership recorded"
        //         );
        //     }
        // }

        Ok(Response::new(response))
    }

    async fn stop_app(
        &self,
        request: Request<StopAppRequest>,
    ) -> Result<Response<StopAppResponse>, Status> {
        // Get signer address before consuming request
        info!("Calling StopApp");
        debug!("Request: {:?}", request);
        let signer = auth_layer::get_signer_address(&request);
        let req_inner = request.into_inner();
        let app_id = req_inner.app_id.clone();

        // Check ownership if permission management is enabled
        if let Some(pm) = &self.permission_manager {
            if let Some(signer_addr) = signer {
                // Check if user can manage this app
                if !pm.can_manage_app(&app_id, &signer_addr).await {
                    error!(
                        app_id = %app_id,
                        requester = %signer_addr,
                        event = "APP_STOP_AUTHORIZED",
                        "You don't have permission to stop app {}. Only the app owner or tapp owner can stop it.",
                        app_id
                    );
                    return Err(Status::permission_denied(format!(
                        "You don't have permission to stop app {}. Only the app owner or tapp owner can stop it.",
                        app_id
                    )));
                }

                info!(
                    app_id = %app_id,
                    requester = %signer_addr,
                    event = "APP_STOP_AUTHORIZED",
                    "User authorized to stop app"
                );
            }
        }

        // Stop the app
        self.boot_service.stop_app(&app_id).await?;

        // Mark app as stopped in ownership tracking
        if let Some(pm) = &self.permission_manager {
            pm.mark_app_stopped(&app_id).await;

            info!(
                app_id = %app_id,
                event = "APP_OWNERSHIP_UPDATED",
                "App marked as stopped"
            );
        }

        Ok(Response::new(StopAppResponse {
            success: true,
            message: format!("Application {} stopped successfully", app_id),
            timestamp: utils::current_timestamp(),
        }))
    }

    async fn get_task_status(
        &self,
        request: Request<GetTaskStatusRequest>,
    ) -> Result<Response<GetTaskStatusResponse>, Status> {
        info!("Calling GetTaskStatus");
        debug!("Request: {:?}", request);
        let req = request.into_inner();

        match self.boot_service.get_task_status(&req.task_id).await {
            Some(task) => {
                let is_success = matches!(task.status, TaskStatus::Completed(_));

                Ok(Response::new(GetTaskStatusResponse {
                    success: is_success,
                    message: match &task.status {
                        TaskStatus::Pending => "Task is pending".to_string(),
                        TaskStatus::Running => "Task is running".to_string(),
                        TaskStatus::Completed(_) => "Task completed successfully".to_string(),
                        TaskStatus::Failed(err) => format!("Task failed: {}", err),
                    },
                    task_id: task.id.clone(),
                    status: task.to_proto_status() as i32,
                    result: task.to_proto_result(),
                    created_at: task.created_at,
                    updated_at: task.updated_at,
                }))
            }
            None => Ok(Response::new(GetTaskStatusResponse {
                success: false,
                message: format!("Task not found: {}", req.task_id),
                task_id: req.task_id,
                status: 0,
                result: None,
                created_at: 0,
                updated_at: 0,
            })),
        }
    }

    // DEPRECATED: Removed since we no longer store measurement history in memory
    // Only current running app info is stored in memory (app_info)
    // Complete measurement history is in TEE measurements
    async fn list_app_measurements(
        &self,
        _request: Request<ListAppMeasurementsRequest>,
    ) -> Result<Response<ListAppMeasurementsResponse>, Status> {
        Err(Status::unimplemented(
            "list_app_measurements is deprecated - use get_app_info for current running apps",
        ))
    }

    async fn get_app_key(
        &self,
        request: Request<GetAppKeyRequest>,
    ) -> Result<Response<GetAppKeyResponse>, Status> {
        info!("Calling GetAppKey");
        debug!("Request: {:?}", request);
        let req = request.into_inner();

        // Create-if-missing (same as GetEvidence): allows fetching the signer
        // address BEFORE the app starts, e.g. for on-chain pre-registration.
        // The key lives in this process's memory, so the app gets the same key
        // when it actually starts.
        let key_pair = self.app_key_service.get_app_key(&req.app_id).await?;
        Ok(Response::new(GetAppKeyResponse {
            success: true,
            message: format!("Public key for app {}", req.app_id),
            eth_address: key_pair.eth_address,
            public_key: key_pair.public_key,
            key_source: "in-memory".to_string(),
        }))
    }

    async fn get_app_signer(
        &self,
        request: Request<GetAppSignerRequest>,
    ) -> Result<Response<GetAppSignerResponse>, Status> {
        require_local(&request, "GetAppSigner")?;
        let req = request.into_inner();
        if req.app_id.is_empty() {
            return Err(Status::invalid_argument("app_id must not be empty"));
        }
        let secret = self
            .app_signers
            .get_or_try_init(&req.app_id, || async {
                let (secret, answer) = self
                    .kms_derive(&req.app_id, identity::APP_SIGNER_MATERIAL, 1)
                    .await?;
                let c = tapp_common::kms::commitment(
                    &req.app_id,
                    identity::APP_SIGNER_MATERIAL,
                    &secret,
                )
                .map_err(|e| Status::internal(e.to_string()))?;
                let id = identity::KeyIdentity::app_signer(&secret, c.clone())
                    .map_err(Status::internal)?;
                // Measured once per boot: measure_secret_resource skips a key the log
                // already names, unless this answer was checked and no earlier one was.
                if !self
                    .measure_secret_resource(
                        &req.app_id,
                        identity::APP_SIGNER_MATERIAL,
                        true,
                        Some(&c),
                        Some(&id),
                        Some(&answer),
                    )
                    .await
                {
                    return Err(Status::unavailable(
                        "cannot measure the KMS app signing identity",
                    ));
                }
                Ok::<_, Status>(secret)
            })
            .await?;
        let c = tapp_common::kms::commitment(&req.app_id, identity::APP_SIGNER_MATERIAL, &secret)
            .map_err(|e| Status::internal(e.to_string()))?;
        let id = identity::KeyIdentity::app_signer(&secret, c.clone()).map_err(Status::internal)?;
        Ok(Response::new(GetAppSignerResponse {
            success: true,
            message: "KMS app signing identity retrieved".into(),
            secret,
            public_key: hex::decode(&id.public_key[2..])
                .map_err(|_| Status::internal("invalid app signing identity"))?,
            eth_address: hex::decode(
                id.ethereum_address()
                    .ok_or_else(|| Status::internal("invalid app signing address"))?
                    .trim_start_matches("0x"),
            )
            .map_err(|_| Status::internal("invalid app signing address"))?,
            key_source: "kms".into(),
            derivation: identity::RAW_SCALAR.into(),
            commitment_scheme: c.scheme,
            commitment: hex::decode(&c.commitment[2..])
                .map_err(|_| Status::internal("invalid commitment encoding"))?,
            measured_in_evidence: true,
        }))
    }

    async fn get_app_tls_cert(
        &self,
        request: Request<GetAppTlsCertRequest>,
    ) -> Result<Response<GetAppTlsCertResponse>, Status> {
        require_local(&request, "GetAppTlsCert")?;
        info!("Calling GetAppTlsCert");

        // Reachability is the control and AuthLayer enforces it: this method is served
        // only on the Unix socket. See MethodPermission::LocalOnly.

        let req = request.into_inner();
        if req.app_id.is_empty() {
            return Err(Status::invalid_argument("app_id cannot be empty"));
        }

        let id = self.tls_identity(&req.app_id).await?;

        tracing::warn!(
            app_id = %req.app_id,
            issuer = id.issuer,
            public_key_sha256 = %id.public_key_sha256,
            event = "TLS_CERT_RETRIEVED",
            "TLS key and certificate handed to a local caller"
        );

        Ok(Response::new(GetAppTlsCertResponse {
            success: true,
            message: format!(
                "TLS identity for {} ({} key, {} certificate)",
                tls_cert::dns_name(&req.app_id),
                id.key_source,
                id.issuer
            ),
            key_pem: id.key_pem.clone(),
            cert_pem: id.cert_pem.clone(),
            issuer: id.issuer.to_string(),
            csr_pem: id.csr_pem.clone(),
            public_key_sha256: id.public_key_sha256.clone(),
            key_source: id.key_source.to_string(),
        }))
    }

    async fn get_app_secret_key(
        &self,
        request: Request<GetAppSecretKeyRequest>,
    ) -> Result<Response<GetAppSecretKeyResponse>, Status> {
        require_local(&request, "GetAppSecretKey")?;
        info!("Calling GetAppSecretKey");
        debug!("Request: {:?}", request);
        // Reachability is the control and AuthLayer enforces it: this method is served
        // only on the Unix socket. See MethodPermission::LocalOnly.
        let remote_addr = request.remote_addr();
        let source_type = "unix-socket";

        // Get signer address from signature (handled by AuthLayer)
        // let signer = auth_layer::get_signer_address(&request);
        let req = request.into_inner();
        // // SECURITY: Check app ownership
        // if let Some(pm) = &self.permission_manager {
        //     if let Some(signer_addr) = &signer {
        //         if !pm.can_manage_app(&req.app_id, signer_addr).await {
        //             tracing::error!(
        //                 app_id = %req.app_id,
        //                 signer = %signer_addr,
        //                 remote_addr = ?remote_addr,
        //                 event = "SECRET_KEY_ACCESS_DENIED",
        //                 reason = "not app owner or tapp owner",
        //                 "Permission denied: only app owner or tapp owner can access secret key"
        //             );

        //             return Err(Status::permission_denied(
        //                 "Only the app owner or tapp owner can access the app's secret key",
        //             ));
        //         }
        //     }
        // }

        // Get the app info to get compose_hash, volumes_hash, deployer
        let app_info = self
            .boot_service
            .get_app_info(&req.app_id)
            .await?
            .ok_or_else(|| {
                tracing::warn!(
                    app_id = %req.app_id,
                    event = "SECRET_KEY_ACCESS_DENIED",
                    reason = "app not found",
                    "App not found"
                );
                Status::not_found(format!("App {} not found", req.app_id))
            })?;

        // SECURITY: Log all private key access attempts
        tracing::warn!(
            app_id = %req.app_id,
            remote_addr = ?remote_addr,
            source_type = source_type,
            event = "SECRET_KEY_ACCESS",
            timestamp = %chrono::Utc::now(),
            "Private key access attempt from allowed source"
        );

        // Create base measurement for this operation
        let base_measurement = boot::AppMeasurement {
            app_id: req.app_id.clone(),
            operation: measurement_service::OPERATION_NAME_GET_APP_SECRET_KEY.to_string(),
            result: String::new(),
            error: None,
            compose_hash: app_info.compose_content.hash.clone(),
            volumes_hash: app_info.mount_files.hash.clone(),
            image_hash: app_info.compose_content.image_hash.clone(),
            deployer: app_info.owner.clone(),
            timestamp: utils::current_timestamp(),
        };

        // Try to get the key
        let result = async {
            // Get public key and address for response
            let key_response = self.app_key_service.get_app_key(&req.app_id).await?;

            // Get private key
            // let private_key = self.app_key_service.get_private_key(&req.app_id).await?;

            Ok::<_, crate::error::TappError>(key_response)
        }
        .await;

        // Mark measurement as success or failure
        let final_measurement = match &result {
            Ok(_) => base_measurement.with_success(),
            Err(e) => base_measurement.with_failure(format!("{}", e)),
        };

        // Extend measurement (both success and failure)
        let measurement_json = serde_json::to_string(&final_measurement)
            .unwrap_or_else(|e| format!("{{\"error\": \"Failed to serialize: {}\"}}", e));

        if let Err(e) = self
            .measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_GET_APP_SECRET_KEY,
                &measurement_json,
            )
            .await
        {
            tracing::error!("Failed to extend measurement for get_app_secret_key: {}", e);
        }

        // Handle result
        match result {
            Ok(key_response) => {
                // SECURITY: Log successful retrieval
                tracing::warn!(
                    app_id = %req.app_id,
                    // signer = ?signer,
                    remote_addr = ?remote_addr,
                    source_type = source_type,
                    // accessor = signer.as_deref().unwrap_or("unknown"),
                    event = "SECRET_KEY_RETRIEVED",
                    timestamp = %chrono::Utc::now(),
                    "Private key successfully retrieved"
                );

                Ok(Response::new(GetAppSecretKeyResponse {
                    success: true,
                    message: format!("Private key for app {}", req.app_id),
                    private_key: key_response.private_key,
                    public_key: key_response.public_key,
                    eth_address: key_response.eth_address,
                    root_secret: self
                        .app_key_service
                        .root_secret(&req.app_id)
                        .map(|s| s.to_vec())
                        .unwrap_or_default(),
                }))
            }
            Err(e) => {
                tracing::error!(
                    app_id = %req.app_id,
                    // signer = ?signer,
                    remote_addr = ?remote_addr,
                    event = "SECRET_KEY_RETRIEVAL_FAILED",
                    error = %e,
                    "Failed to retrieve private key"
                );
                Err(e.into())
            }
        }
    }

    async fn get_app_csr(
        &self,
        request: Request<GetAppCsrRequest>,
    ) -> Result<Response<GetAppCsrResponse>, Status> {
        let req = request.into_inner();
        info!(app_id = %req.app_id, domain = %req.domain, "Calling GetAppCsr");

        // Reuses the cached identity, so the request is signed by exactly the key the app
        // serves and the quote commits to — deriving separately here would open a gap
        // between what gets certified and what gets attested.
        let identity = self.tls_identity(&req.app_id).await?;
        let (_, secret) = self.tls_key_material(&req.app_id).await?;
        let csr = tls_cert::signing_request(&secret, &req.domain)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        Ok(Response::new(GetAppCsrResponse {
            success: true,
            message: format!("signing request for {}", req.domain),
            csr_pem: csr,
            public_key_sha256: format!("0x{}", identity.public_key_sha256),
            key_source: identity.key_source.to_string(),
        }))
    }

    async fn set_app_cert(
        &self,
        request: Request<SetAppCertRequest>,
    ) -> Result<Response<SetAppCertResponse>, Status> {
        let req = request.into_inner();
        info!(app_id = %req.app_id, "Calling SetAppCert");
        if req.app_id.is_empty() {
            return Err(Status::invalid_argument("app_id cannot be empty"));
        }
        let cert = tapp_common::domain_cert::DomainCert::parse(&req.cert_pem)
            .map_err(Status::invalid_argument)?;
        let now = utils::current_timestamp();
        if cert.not_after <= now {
            return Err(Status::invalid_argument(format!(
                "the certificate expired at {} (unix)",
                cert.not_after
            )));
        }
        if self.boot_service.get_app_info(&req.app_id).await?.is_none() {
            return Err(Status::not_found(format!("App {} not found", req.app_id)));
        }
        // The one thing checked here, because only here is it known: the certificate must
        // carry the key the app's evidence attests. Names, chain and dates are app-tls's to
        // check, against the names it serves and the roots it trusts.
        let identity = self.tls_identity(&req.app_id).await?;
        if !cert.is_for_key(&identity.public_key_sha256) {
            return Err(Status::invalid_argument(format!(
                "the certificate carries key 0x{}, not this app's TLS key 0x{}: have it issued \
                 from `get-app-csr`",
                cert.key_sha256, identity.public_key_sha256
            )));
        }
        let installed = AppCert {
            cert_pem: cert.to_pem(),
            names: cert.names.clone(),
            not_before: cert.not_before,
            not_after: cert.not_after,
            sha256: cert.sha256.clone(),
            public_key_sha256: identity.public_key_sha256.clone(),
            issuer: cert.issuer.clone(),
            installed_at: now,
        };
        let measurement_data = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_SET_APP_CERT,
            "app_id": req.app_id,
            "sha256": cert.sha256,
            "names": cert.names,
            "not_after": cert.not_after,
            "issuer": cert.issuer,
            "timestamp": now,
        })
        .to_string();
        // Measured first, installed second: no certificate reaches app-tls from here without
        // the event log saying so. Under the lock across both, so that two installs at once
        // cannot leave the last event naming another certificate than the one installed.
        let mut app_certs = self.app_certs.lock().await;
        self.measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_SET_APP_CERT,
                &measurement_data,
            )
            .await
            .map_err(|e| {
                Status::internal(format!(
                    "Failed to extend measurement for the certificate, nothing installed: {}",
                    e
                ))
            })?;
        app_certs.insert(req.app_id.clone(), installed.clone());
        drop(app_certs);
        info!(
            app_id = %req.app_id,
            sha256 = %cert.sha256,
            names = ?cert.names,
            not_after = cert.not_after,
            event = "APP_CERT_INSTALLED",
            "Certificate installed for the app's domain names"
        );
        Ok(Response::new(SetAppCertResponse {
            success: true,
            message: format!(
                "certificate for {} installed for {}; app-tls presents it within a minute if it \
                 is valid for the names it serves and chains to a root it trusts (its log says \
                 if not)",
                cert.names.join(", "),
                req.app_id
            ),
            cert: Some(installed),
        }))
    }

    async fn get_app_cert(
        &self,
        request: Request<GetAppCertRequest>,
    ) -> Result<Response<GetAppCertResponse>, Status> {
        let req = request.into_inner();
        // debug: app-tls asks every minute.
        debug!(app_id = %req.app_id, "Calling GetAppCert");
        let cert = self.app_certs.lock().await.get(&req.app_id).cloned();
        Ok(Response::new(GetAppCertResponse {
            success: true,
            message: match &cert {
                Some(_) => format!("certificate installed for {}", req.app_id),
                None => format!("no certificate installed for {}", req.app_id),
            },
            cert,
        }))
    }

    async fn get_app_info(
        &self,
        request: Request<GetAppInfoRequest>,
    ) -> Result<Response<GetAppInfoResponse>, Status> {
        info!("Calling GetAppInfo");
        debug!("Request: {:?}", request);
        let req = request.into_inner();
        let app_id = req.app_id;

        let app_info = self.boot_service.get_app_info(&app_id).await?;

        let app_info = app_info.ok_or(TappError::InvalidParameter {
            field: "app_id".to_string(),
            reason: format!("App {} not found", app_id),
        })?;

        Ok(Response::new(GetAppInfoResponse {
            success: true,
            message: format!("App info for {}", app_id),
            app_id,
            owner: app_info.owner,
            compose_hash: app_info.compose_content.hash,
            volumes_hash: app_info.mount_files.hash.into_iter().collect(),
            image_hash: app_info.compose_content.image_hash.into_iter().collect(),
            compose_content: app_info.compose_content.content,
            // volumes_content: app_info.mount_files.content,
        }))
    }

    async fn list_apps(
        &self,
        _request: Request<ListAppsRequest>,
    ) -> Result<Response<ListAppsResponse>, Status> {
        info!("Calling ListApps");
        let apps = self
            .boot_service
            .list_apps()
            .await
            .into_iter()
            .map(|(app_id, owner, compose_hash, image_count)| AppSummary {
                app_id,
                owner,
                compose_hash,
                image_count: image_count as u32,
            })
            .collect();

        Ok(Response::new(ListAppsResponse {
            success: true,
            apps,
        }))
    }

    async fn get_tapp_info(
        &self,
        _request: Request<GetTappInfoRequest>,
    ) -> Result<Response<GetTappInfoResponse>, Status> {
        info!("Calling GetTappInfo");

        // Build logging config
        let logging_config = LoggingConfigInfo {
            level: self.config.logging.level.clone(),
            format: self.config.logging.format.clone(),
            file_path: self
                .config
                .logging
                .file_path
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
        };

        // Live owner state (empty = unclaimed) rather than the static config —
        // with runtime claiming the config may not carry an owner at all.
        let owner_address = match &self.permission_manager {
            Some(pm) => pm.owner_address().await.unwrap_or_default(),
            None => String::new(),
        };

        // Build server config
        let server_config = ServerConfigInfo {
            bind_address: self.config.server.bind_address.clone(),
            max_connections: self.config.server.max_connections as i32,
            request_timeout_seconds: self.config.server.request_timeout_seconds as i32,
            tls_enabled: self.config.server.tls_enabled,
            tls_cert_configured: self.config.server.tls_cert_path.is_some(),
            permission_enabled: self
                .config
                .server
                .permission
                .as_ref()
                .map(|p| p.enabled)
                .unwrap_or(false),
            owner_address,
        };

        // Build boot config
        let boot_config = BootConfigInfo {
            aa_config_path: self
                .config
                .boot
                .aa_config_path
                .as_ref()
                .cloned()
                .unwrap_or_default(),
        };

        // Runtime config (set by ClaimConfig or pre-baked) takes precedence over static config.
        let runtime = self.claimed_runtime_config.read().await;

        // KBS: prefer runtime node_urls (from claim), fall back to static config
        let live_kbs_urls = if !runtime.kbs_node_urls.is_empty() {
            runtime.kbs_node_urls.clone()
        } else {
            self.config
                .kbs
                .as_ref()
                .map(|k| k.node_urls.clone())
                .unwrap_or_default()
        };
        let kbs_enabled = !live_kbs_urls.is_empty();
        let kbs_config = if kbs_enabled {
            let (timeout, cert, retry) = self
                .config
                .kbs
                .as_ref()
                .map(|kbs| {
                    let r = RetryConfigInfo {
                        max_retries: kbs.retry.max_retries as i32,
                        initial_delay_ms: kbs.retry.initial_delay_ms as i32,
                        max_delay_ms: kbs.retry.max_delay_ms as i32,
                    };
                    (kbs.timeout_seconds as i32, kbs.cert_path.is_some(), Some(r))
                })
                .unwrap_or((30, false, None));
            Some(KbsConfigInfo {
                node_urls: live_kbs_urls,
                timeout_seconds: timeout,
                cert_configured: cert,
                retry,
            })
        } else {
            None
        };

        // Trust anchors have no config.toml fallback by design — see ClaimedRuntimeConfig.
        let scan_url = runtime.scan_url.clone();
        let scan_public_key = runtime.scan_public_key.clone();
        drop(runtime);

        // Build complete config info
        let config_info = TappConfigInfo {
            logging: Some(logging_config),
            server: Some(server_config),
            boot: Some(boot_config),
            kbs: kbs_config,
            kbs_enabled,
            scan_url: scan_url.clone(),
            scan_public_key: scan_public_key.clone(),
        };

        Ok(Response::new(GetTappInfoResponse {
            success: true,
            message: "TAPP configuration retrieved successfully".to_string(),
            config: Some(config_info),
            version: VERSION.to_string(),
        }))
    }

    async fn resolve_app_identity(
        &self,
        request: Request<ResolveAppIdentityRequest>,
    ) -> Result<Response<ResolveAppIdentityResponse>, Status> {
        // Also enforce the transport here: disabling owner/signature auth must
        // not expose an application-facing network lookup on the public listener.
        if request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()
            .is_none()
        {
            return Err(Status::permission_denied(
                "ResolveAppIdentity is served only on the tapp Unix socket",
            ));
        }
        let req = request.into_inner();
        if req.chain_id == 0 || req.app_id.trim().is_empty() {
            return Err(Status::invalid_argument(
                "chain_id and app_id must be specified",
            ));
        }
        if !req
            .registry_address
            .parse::<ethers::types::Address>()
            .is_ok_and(|registry| registry != ethers::types::Address::zero())
        {
            return Err(Status::invalid_argument(
                "registry_address must be a nonzero Ethereum address",
            ));
        }

        // Take URL and pin under one lock, then release it before network I/O.
        // This does not use kms_client: Scan lookups work without a KMS cluster.
        let (scan_url, scan_public_key) = {
            let live = self.claimed_runtime_config.read().await;
            (live.scan_url.clone(), live.scan_public_key.clone())
        };
        if scan_url.is_empty() || scan_public_key.is_empty() {
            return Err(Status::failed_precondition(
                "Scan trust anchors are not configured; set scan_url and scan_public_key at claim or with UpdateTrustAnchors",
            ));
        }
        let identity = tapp_common::scan::resolve_app_identity(
            &scan_url,
            &scan_public_key,
            req.chain_id,
            &req.registry_address,
            &req.app_id,
        )
        .await
        .map_err(|e| {
            use tapp_common::scan::ResolveError;
            let message = format!("Scan identity lookup failed: {e}");
            match e {
                ResolveError::ScopeChanged => Status::aborted(message),
                ResolveError::ScopeMismatch
                | ResolveError::Stale(_)
                | ResolveError::InvalidConfig(_) => Status::failed_precondition(message),
                ResolveError::NoVerifiedNodes => Status::not_found(message),
                ResolveError::IdentityPending(_) => Status::unavailable(message),
                ResolveError::Timeout => Status::deadline_exceeded(message),
                ResolveError::InvalidResponse(_) | ResolveError::ResponseTooLarge => {
                    Status::data_loss(message)
                }
                _ => Status::unavailable(message),
            }
        })?;

        // Do not deliver a lookup through an anchor that was replaced while it
        // was in flight. The caller can retry against the new live configuration.
        {
            let live = self.claimed_runtime_config.read().await;
            if live.scan_url != scan_url || live.scan_public_key != scan_public_key {
                return Err(Status::aborted(
                    "Scan trust anchors changed during lookup; retry",
                ));
            }
        }

        Ok(Response::new(ResolveAppIdentityResponse {
            success: true,
            message: "App identities verified by the configured Scan".into(),
            chain_id: identity.chain_id,
            registry_address: identity.registry,
            app_id: identity.app_id,
            nodes: identity
                .nodes
                .into_iter()
                .map(|node| ResolvedAppNodeIdentity {
                    node_signer: node.node_signer,
                    tee_url: node.tee_url,
                    tls_spki_sha256: format!("0x{}", node.tls_spki_sha256),
                    checked_at: node.checked_at,
                    expires_at: node.expires_at,
                    tcb_status: node.tcb_status,
                    advisories: node.advisories,
                    image_env: node.image_env,
                    app_signer: node.app_signer,
                    kms_unchecked: node.kms_unchecked,
                    key_commitments: node
                        .key_commitments
                        .into_iter()
                        .map(|reference| ResolvedKeyCommitment {
                            commitment: reference.commitment,
                            material: reference.material,
                            scheme: reference.scheme,
                        })
                        .collect(),
                    identities: node
                        .identities
                        .into_iter()
                        .map(|key| ResolvedKeyIdentity {
                            algorithm: key.algorithm,
                            derivation: key.derivation,
                            key_ref: key.key_ref.map(|reference| ResolvedKeyCommitment {
                                commitment: reference.commitment,
                                material: reference.material,
                                scheme: reference.scheme,
                            }),
                            key_source: key.key_source,
                            public_key: key.public_key,
                            public_key_encoding: key.public_key_encoding,
                            role: key.role,
                        })
                        .collect(),
                })
                .collect(),
            scan_url,
            scan_public_key,
            scanned_to_block: identity.scanned_to_block,
            resolved_at: identity.resolved_at,
            registered_at: identity.registered_at,
        }))
    }

    async fn get_service_status(
        &self,
        request: Request<GetServiceStatusRequest>,
    ) -> Result<Response<GetServiceStatusResponse>, Status> {
        info!("Calling GetServiceStatus");
        debug!("Request: {:?}", request);
        use tokio::process::Command;

        let req = request.into_inner();
        let log_lines = if req.log_lines > 0 { req.log_lines } else { 50 };

        info!(log_lines = log_lines, "Processing GetServiceStatus request");

        // Determine the systemd unit name
        // Try to detect from environment or use default
        let unit_name =
            std::env::var("SYSTEMD_UNIT").unwrap_or_else(|_| "tapp-server.service".to_string());

        // Get service status using systemctl show
        let status_output = Command::new("systemctl")
            .args(&["show", &unit_name, "--no-pager"])
            .output()
            .await;

        let (active_state, sub_state, active_since_timestamp, pid) = match status_output {
            Ok(output) if output.status.success() => {
                let status_text = String::from_utf8_lossy(&output.stdout);
                let mut active_state = String::from("unknown");
                let mut sub_state = String::from("unknown");
                let mut active_since = 0i64;
                let mut main_pid = 0i32;

                for line in status_text.lines() {
                    if let Some((key, value)) = line.split_once('=') {
                        match key {
                            "ActiveState" => active_state = value.to_string(),
                            "SubState" => sub_state = value.to_string(),
                            "ActiveEnterTimestamp" => {
                                // Parse timestamp (e.g., "Mon 2024-01-06 10:30:15 UTC")
                                // For now, we'll try to get the unix timestamp
                                if let Ok(ts) = value.parse::<i64>() {
                                    active_since = ts;
                                }
                            }
                            "ActiveEnterTimestampMonotonic" => {
                                if active_since == 0 {
                                    if let Ok(ts) = value.parse::<i64>() {
                                        // Convert monotonic to unix timestamp (approximate)
                                        active_since = ts / 1_000_000; // microseconds to seconds
                                    }
                                }
                            }
                            "MainPID" => {
                                if let Ok(p) = value.parse::<i32>() {
                                    main_pid = p;
                                }
                            }
                            _ => {}
                        }
                    }
                }

                (active_state, sub_state, active_since, main_pid)
            }
            Ok(output) => {
                let error_text = String::from_utf8_lossy(&output.stderr);
                info!(
                    unit_name = %unit_name,
                    error = %error_text,
                    "systemctl show command failed"
                );
                ("unknown".to_string(), "error".to_string(), 0, 0)
            }
            Err(e) => {
                info!(
                    unit_name = %unit_name,
                    error = %e,
                    "Failed to execute systemctl command"
                );
                ("unknown".to_string(), "not-available".to_string(), 0, 0)
            }
        };

        // Get recent logs using journalctl
        let logs_output = Command::new("journalctl")
            .args(&[
                "-u",
                &unit_name,
                "-n",
                &log_lines.to_string(),
                "--no-pager",
                "--output=short-iso",
            ])
            .output()
            .await;

        let (recent_logs, log_lines_returned) = match logs_output {
            Ok(output) if output.status.success() => {
                let logs_text = String::from_utf8_lossy(&output.stdout);
                let logs: Vec<String> = logs_text.lines().map(|s| s.to_string()).collect();
                let count = logs.len() as i32;
                (logs, count)
            }
            Ok(output) => {
                let error_text = String::from_utf8_lossy(&output.stderr);
                info!(
                    unit_name = %unit_name,
                    error = %error_text,
                    "journalctl command failed"
                );
                (
                    vec![format!("Failed to retrieve logs: {}", error_text.trim())],
                    0,
                )
            }
            Err(e) => {
                info!(
                    unit_name = %unit_name,
                    error = %e,
                    "Failed to execute journalctl command"
                );
                (vec![format!("journalctl command not available: {}", e)], 0)
            }
        };

        Ok(Response::new(GetServiceStatusResponse {
            success: true,
            message: format!("Service status for {}", unit_name),
            unit_name,
            active_state,
            sub_state,
            active_since_timestamp,
            pid,
            recent_logs,
            log_lines_returned,
            timestamp: crate::utils::current_timestamp(),
            version: VERSION.to_string(),
        }))
    }

    async fn get_service_logs(
        &self,
        request: Request<GetServiceLogsRequest>,
    ) -> Result<Response<GetServiceLogsResponse>, Status> {
        info!("Calling GetServiceLogs");
        debug!("Request: {:?}", request);
        let req = request.into_inner();
        let response = self.logs_service.get_logs(req).await?;
        Ok(Response::new(response))
    }

    async fn get_app_logs(
        &self,
        request: Request<GetAppLogsRequest>,
    ) -> Result<Response<GetAppLogsResponse>, Status> {
        info!("Calling GetAppLogs");
        debug!("Request: {:?}", request);
        let req = request.into_inner();

        let service_name = if req.service_name.is_empty() {
            None
        } else {
            Some(req.service_name.as_str())
        };

        let content = self
            .boot_service
            .get_app_logs(&req.app_id, req.lines, service_name)
            .await?;

        let total_lines = content.lines().count() as i32;

        Ok(Response::new(GetAppLogsResponse {
            success: true,
            message: format!("Retrieved {} lines from app {}", total_lines, req.app_id),
            content,
            total_lines,
        }))
    }

    // ============================================================================
    // Permission Management Methods
    // ============================================================================

    async fn claim_config(
        &self,
        request: Request<ClaimConfigRequest>,
    ) -> Result<Response<ClaimConfigResponse>, Status> {
        info!("Calling ClaimConfig");

        // The claimer is whoever signed the request (validated by AuthLayer)
        let signer = auth_layer::get_signer_address(&request)
            .ok_or_else(|| Status::unauthenticated("Signer address not found"))?;
        let req = request.into_inner();

        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        // First-come-first-served, exactly once
        let owner = pm.claim_owner(&signer).await.map_err(|current| {
            Status::already_exists(format!("Tapp already owned by {}", current))
        })?;

        // Reject an unknown value rather than falling back: this decides whether the
        // attested TLS key survives a restart, and a typo silently becoming "local" is
        // exactly the kind of thing nobody notices until a pin breaks.
        let tls_key_source = match req.tls_key_source.as_str() {
            "" => self.config.server.tls_key_source,
            "local" => config::TlsKeySource::Local,
            "kms" => config::TlsKeySource::Kms,
            other => {
                pm.rollback_claim().await;
                return Err(Status::invalid_argument(format!(
                    "tls_key_source must be \"local\" or \"kms\", got {:?}",
                    other
                )));
            }
        };

        // Same reasoning as tls_key_source: reject rather than fall back, because a
        // half-configured trust anchor is not a lesser configuration, it is a wrong one.
        let scan = match validate_scan_anchor(&req.scan_url, &req.scan_public_key) {
            Ok(v) => v,
            Err(e) => {
                pm.rollback_claim().await;
                return Err(Status::invalid_argument(e));
            }
        };
        let (scan_url, scan_public_key) = scan.unwrap_or_default();

        // Extend runtime measurement — includes the full config so verifiers
        // see owner + kbs + TLS + scan anchor in one event. On failure the claim is rolled
        // back so the tapp stays claimable.
        // The cluster the node will actually use, not just what this request named: the KMS
        // client is only replaced when the request supplies urls, so a claim that supplies
        // none leaves the node serving from config.toml. Recording the request verbatim
        // measured `kbs_node_urls: []` on a node using four of them — an event log stating
        // something false about the node it describes. Same fix as UpdateTrustAnchors.
        let effective_kbs = if req.kbs_node_urls.is_empty() {
            self.config
                .kbs
                .as_ref()
                .map(|k| k.node_urls.clone())
                .unwrap_or_default()
        } else {
            req.kbs_node_urls.clone()
        };

        let timestamp = utils::current_timestamp();
        let measurement_data = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_CLAIM_CONFIG,
            "owner": owner,
            "kbs_node_urls": effective_kbs,
            "tls_key_source": tls_key_source.as_str(),
            "scan_url": scan_url,
            "scan_public_key": scan_public_key,
            "timestamp": timestamp
        })
        .to_string();

        if let Err(e) = self
            .measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_CLAIM_CONFIG,
                &measurement_data,
            )
            .await
        {
            pm.rollback_claim().await;
            return Err(Status::internal(format!(
                "Failed to extend measurement for claim: {}",
                e
            )));
        }

        // Store runtime config so get-tapp-info can show live values.
        *self.claimed_runtime_config.write().await = ClaimedRuntimeConfig {
            kbs_node_urls: effective_kbs.clone(),
            tls_key_source: tls_key_source.as_str().to_string(),
            scan_url: scan_url.clone(),
            scan_public_key: scan_public_key.clone(),
        };

        // Initialize or replace KMS client whenever the claim changed anything it
        // is built from: the node set OR the trust anchor. The anchor case is the
        // one that used to be dropped — with [kbs] baked into config.toml and only
        // --scan-url/--scan-pubkey claimed, the running client kept connecting
        // UNVERIFIED while the measured claim (and get-tapp-info) said otherwise.
        if !effective_kbs.is_empty() && (!req.kbs_node_urls.is_empty() || !scan_url.is_empty()) {
            info!(
                nodes = effective_kbs.len(),
                anchored = !scan_url.is_empty(),
                "Initializing KMS client from ClaimConfig"
            );
            *self.kms_client.write().await = Some(Arc::new(kms_client_with_anchor(
                effective_kbs.clone(),
                &self.config,
                &scan_url,
                &scan_public_key,
            )));
            self.app_signers.clear().await;
        }

        // Persist so a process restart within this boot cannot reopen the claim — the config
        // first, so that one restarted between the two writes finds it with the owner.
        self.persist_claimed_config().await;
        if let Err(e) = pm.persist_owner().await {
            tracing::warn!(error = %e, "Failed to persist claimed owner");
        }

        info!(
            owner = %owner,
            kbs_nodes = req.kbs_node_urls.len(),
            event = "CONFIG_CLAIMED",
            "Tapp config claimed and measurement extended"
        );

        Ok(Response::new(ClaimConfigResponse {
            success: true,
            message: format!("Tapp config claimed by {}", owner),
            owner_address: owner,
            timestamp,
        }))
    }

    async fn update_trust_anchors(
        &self,
        request: Request<UpdateTrustAnchorsRequest>,
    ) -> Result<Response<UpdateTrustAnchorsResponse>, Status> {
        info!("Calling UpdateTrustAnchors");
        let req = request.into_inner();

        let scan = validate_scan_anchor(&req.scan_url, &req.scan_public_key)
            .map_err(Status::invalid_argument)?;

        // Refuse a call that would do nothing rather than emitting a measurement event
        // saying nothing changed. An empty request is a mistake — most likely a caller
        // that meant to clear something and cannot, since empty means "leave alone".
        if scan.is_none() && req.kbs_node_urls.is_empty() {
            return Err(Status::invalid_argument(
                "nothing to update: give --kbs-urls, or --scan-url with --scan-pubkey",
            ));
        }

        // Compute the resulting state before touching anything, so the event and the
        // applied config cannot disagree, and so a measurement failure leaves the tapp
        // exactly as it was.
        let resulting = {
            let current = self.claimed_runtime_config.read().await;
            let (scan_url, scan_public_key) = match &scan {
                Some((u, p)) => (u.clone(), p.clone()),
                None => (current.scan_url.clone(), current.scan_public_key.clone()),
            };
            // Fall back to config.toml exactly as GetTappInfo does. Reading only the claimed
            // value would measure `kbs_node_urls: []` on a node that is really using four
            // nodes from config.toml — an event log stating something false about the node
            // it describes, which is worse than not recording it. Found on a live node:
            // the claim had supplied no --kbs-urls, so the runtime value was empty while
            // the server was serving requests from the baked-in cluster the whole time.
            let kbs_node_urls = if !req.kbs_node_urls.is_empty() {
                req.kbs_node_urls.clone()
            } else if !current.kbs_node_urls.is_empty() {
                current.kbs_node_urls.clone()
            } else {
                self.config
                    .kbs
                    .as_ref()
                    .map(|k| k.node_urls.clone())
                    .unwrap_or_default()
            };
            ClaimedRuntimeConfig {
                tls_key_source: current.tls_key_source.clone(),
                kbs_node_urls,
                scan_url,
                scan_public_key,
            }
        };

        // The event carries the resulting anchors in full, not the delta. That is what lets
        // a verifier read the newest event of this kind and stop, instead of replaying every
        // update since boot to work out the current state.
        let timestamp = utils::current_timestamp();
        let measurement_data = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_UPDATE_TRUST_ANCHORS,
            "kbs_node_urls": resulting.kbs_node_urls,
            "scan_url": resulting.scan_url,
            "scan_public_key": resulting.scan_public_key,
            "timestamp": timestamp
        })
        .to_string();

        // Measure first, apply second. An unmeasured change to a trust anchor is the one
        // outcome that must not happen: it is the property that makes these mutable at all.
        self.measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_UPDATE_TRUST_ANCHORS,
                &measurement_data,
            )
            .await
            .map_err(|e| {
                Status::internal(format!(
                    "Failed to extend measurement for trust anchor update, nothing applied: {}",
                    e
                ))
            })?;

        let kbs_changed = !req.kbs_node_urls.is_empty();
        *self.claimed_runtime_config.write().await = resulting.clone();
        self.persist_claimed_config().await;

        // Replace the KMS client so the new cluster takes effect on the next request
        // rather than at the next restart.
        // Rebuilt when EITHER anchor moved. Rebuilding only for the cluster would leave
        // a node that changed verifier still checking against the old one until it
        // restarted — a trust anchor that has visibly been replaced but is not yet in use.
        if kbs_changed || scan.is_some() {
            info!(
                nodes = resulting.kbs_node_urls.len(),
                scan = %resulting.scan_url,
                "Replacing KMS client from UpdateTrustAnchors"
            );
            *self.kms_client.write().await = Some(Arc::new(kms_client_with_anchor(
                resulting.kbs_node_urls.clone(),
                &self.config,
                &resulting.scan_url,
                &resulting.scan_public_key,
            )));
            self.app_signers.clear().await;
        }

        info!(
            kbs_nodes = resulting.kbs_node_urls.len(),
            scan_url = %resulting.scan_url,
            event = "TRUST_ANCHORS_UPDATED",
            "Trust anchors updated and measurement extended"
        );

        Ok(Response::new(UpdateTrustAnchorsResponse {
            success: true,
            message: "Trust anchors updated".to_string(),
            kbs_node_urls: resulting.kbs_node_urls,
            scan_url: resulting.scan_url,
            scan_public_key: resulting.scan_public_key,
            timestamp,
        }))
    }

    async fn add_to_whitelist(
        &self,
        request: Request<AddToWhitelistRequest>,
    ) -> Result<Response<AddToWhitelistResponse>, Status> {
        info!("Calling AddToWhitelist");
        debug!("Request: {:?}", request);
        let req = request.into_inner();

        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        // Add address to whitelist
        pm.add_to_whitelist(req.evm_address.clone())
            .await
            .map_err(|e| Status::internal(format!("Failed to add to whitelist: {}", e)))?;

        // Extend runtime measurement for this security-critical operation
        let measurement_data = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_ADD_TO_WHITELIST,
            "address": req.evm_address,
            "timestamp": utils::current_timestamp()
        })
        .to_string();

        self.measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_ADD_TO_WHITELIST,
                &measurement_data,
            )
            .await
            .map_err(|e| Status::internal(format!("Failed to extend measurement: {}", e)))?;

        info!(
            address = %req.evm_address,
            event = "WHITELIST_ADDED",
            "Address added to whitelist and measurement extended"
        );

        Ok(Response::new(AddToWhitelistResponse {
            success: true,
            message: format!("Address {} added to whitelist", req.evm_address),
        }))
    }

    async fn remove_from_whitelist(
        &self,
        request: Request<RemoveFromWhitelistRequest>,
    ) -> Result<Response<RemoveFromWhitelistResponse>, Status> {
        info!("Calling RemoveFromWhitelist");
        debug!("Request: {:?}", request);
        let req = request.into_inner();

        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        // Remove address from whitelist
        pm.remove_from_whitelist(&req.evm_address)
            .await
            .map_err(|e| Status::internal(format!("Failed to remove from whitelist: {}", e)))?;

        // Extend runtime measurement for this security-critical operation
        let measurement_data = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_REMOVE_FROM_WHITELIST,
            "address": req.evm_address,
            "timestamp": utils::current_timestamp()
        })
        .to_string();

        self.measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_REMOVE_FROM_WHITELIST,
                &measurement_data,
            )
            .await
            .map_err(|e| Status::internal(format!("Failed to extend measurement: {}", e)))?;

        info!(
            address = %req.evm_address,
            event = "WHITELIST_REMOVED",
            "Address removed from whitelist and measurement extended"
        );

        Ok(Response::new(RemoveFromWhitelistResponse {
            success: true,
            message: format!("Address {} removed from whitelist", req.evm_address),
        }))
    }

    async fn list_whitelist(
        &self,
        _request: Request<ListWhitelistRequest>,
    ) -> Result<Response<ListWhitelistResponse>, Status> {
        info!("Calling ListWhitelist");
        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        let addresses = pm.list_whitelist().await;

        Ok(Response::new(ListWhitelistResponse {
            success: true,
            message: format!("Found {} whitelisted address(es)", addresses.len()),
            addresses,
        }))
    }

    async fn get_app_ownership(
        &self,
        request: Request<GetAppOwnershipRequest>,
    ) -> Result<Response<GetAppOwnershipResponse>, Status> {
        info!("Calling GetAppOwnership");
        debug!("Request: {:?}", request);
        // Get signer address before consuming request
        let signer = auth_layer::get_signer_address(&request)
            .ok_or_else(|| Status::unauthenticated("Signer address not found"))?;

        let req = request.into_inner();

        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        // Check if user can view this app's ownership
        // Owner can view all, others can only view if they can manage the app
        if !pm.can_manage_app(&req.app_id, &signer).await && !pm.is_owner(&signer).await {
            return Err(Status::permission_denied(
                "You don't have permission to view this app's ownership",
            ));
        }

        let ownership = pm.get_app_ownership(&req.app_id).await;

        match ownership {
            Some(own) => Ok(Response::new(GetAppOwnershipResponse {
                success: true,
                message: format!("Ownership info for app {}", req.app_id),
                ownership: Some(AppOwnershipInfo {
                    app_id: own.app_id,
                    owner_address: own.owner_address,
                    started_at: own.started_at,
                    status: match own.status {
                        permission::AppStatus::Active => proto::AppStatus::Active.into(),
                        permission::AppStatus::Stopped => proto::AppStatus::Stopped.into(),
                    },
                    stopped_at: own.stopped_at.unwrap_or(0),
                }),
            })),
            None => Err(Status::not_found(format!("App {} not found", req.app_id))),
        }
    }

    async fn list_all_ownerships(
        &self,
        _request: Request<ListAllOwnershipsRequest>,
    ) -> Result<Response<ListAllOwnershipsResponse>, Status> {
        info!("Calling ListAllOwnerships");
        let pm = self
            .permission_manager
            .as_ref()
            .ok_or_else(|| Status::unavailable("Permission management not enabled"))?;

        let ownerships_list = pm.list_all_ownerships().await;

        let ownerships: Vec<AppOwnershipInfo> = ownerships_list
            .into_iter()
            .map(|own| AppOwnershipInfo {
                app_id: own.app_id,
                owner_address: own.owner_address,
                started_at: own.started_at,
                status: match own.status {
                    permission::AppStatus::Active => proto::AppStatus::Active.into(),
                    permission::AppStatus::Stopped => proto::AppStatus::Stopped.into(),
                },
                stopped_at: own.stopped_at.unwrap_or(0),
            })
            .collect();

        Ok(Response::new(ListAllOwnershipsResponse {
            success: true,
            message: format!("Found {} app ownership(s)", ownerships.len()),
            ownerships,
        }))
    }

    async fn withdraw_balance(
        &self,
        request: Request<WithdrawBalanceRequest>,
    ) -> Result<Response<WithdrawBalanceResponse>, Status> {
        info!("Calling WithdrawBalance");
        debug!("Request: {:?}", request);
        let signer = auth_layer::get_signer_address(&request);

        let req = request.into_inner();
        let app_id = &req.app_id;

        // Get app private key
        let private_key = self
            .app_key_service
            .get_private_key(app_id)
            .await
            .map_err(|e| Status::not_found(format!("App key not found: {}", e)))?;

        // Determine recipient
        let recipient = if req.recipient.is_empty() {
            match self.permission_manager.as_ref() {
                Some(pm) => pm
                    .owner_address()
                    .await
                    .ok_or_else(|| Status::failed_precondition("TAPP owner not claimed"))?,
                None => return Err(Status::internal("TAPP owner not configured")),
            }
        } else {
            req.recipient.clone()
        };

        // Execute withdrawal
        let result = balance_withdrawal::withdraw_balance(
            &private_key,
            &req.rpc_url,
            req.chain_id,
            &recipient,
        )
        .await
        .map_err(|e| Status::internal(format!("Withdrawal failed: {}", e)))?;

        // Record measurement
        let measurement = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_WITHDRAW_BALANCE,
            "app_id": app_id,
            "from_address": result.from_address,
            "to_address": result.to_address,
            "amount": result.amount,
            "transaction_hash": result.transaction_hash,
            "chain_id": req.chain_id,
            "signer": signer,
            "timestamp": chrono::Utc::now().timestamp(),
        });

        if let Err(e) = self
            .measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_WITHDRAW_BALANCE,
                &measurement.to_string(),
            )
            .await
        {
            tracing::warn!(error = ?e, "Failed to record withdrawal measurement");
        }

        tracing::info!(
            app_id = %app_id,
            tx_hash = %result.transaction_hash,
            amount = %result.amount,
            event = "WITHDRAW_BALANCE_SUCCESS",
            "Balance withdrawal successful"
        );

        Ok(Response::new(WithdrawBalanceResponse {
            success: true,
            message: "Withdrawal successful".to_string(),
            transaction_hash: result.transaction_hash,
            from_address: result.from_address,
            to_address: result.to_address,
            amount: result.amount,
            gas_used: result.gas_used,
            gas_price: result.gas_price.parse().unwrap_or(0),
            timestamp: chrono::Utc::now().timestamp(),
        }))
    }

    async fn docker_login(
        &self,
        request: Request<DockerLoginRequest>,
    ) -> Result<Response<DockerLoginResponse>, Status> {
        info!("Calling DockerLogin");
        let signer = auth_layer::get_signer_address(&request);

        let req = request.into_inner();
        let registry = req.registry.clone();
        let username = req.username.clone();

        // Execute docker login
        self.boot_service
            .docker_login(&registry, &username, &req.password)
            .await?;

        // Determine actual registry for response
        let actual_registry = if registry.is_empty() {
            "docker.io".to_string()
        } else {
            registry
        };

        // Record measurement
        let measurement = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_DOCKER_LOGIN,
            "registry": actual_registry.clone(),
            "username": username.clone(),
            "signer": signer.clone(),
            "timestamp": chrono::Utc::now().timestamp(),
        });

        if let Err(e) = self
            .measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_DOCKER_LOGIN,
                &measurement.to_string(),
            )
            .await
        {
            tracing::warn!(error = ?e, "Failed to record docker login measurement");
        }

        tracing::info!(
            registry = %actual_registry,
            username = %username,
            signer = %signer.unwrap_or_default(),
            event = "DOCKER_LOGIN_SUCCESS",
            "Docker login successful"
        );

        Ok(Response::new(DockerLoginResponse {
            success: true,
            message: format!("Successfully logged into {}", actual_registry),
            registry: actual_registry,
            username,
            timestamp: chrono::Utc::now().timestamp(),
        }))
    }

    async fn docker_logout(
        &self,
        request: Request<DockerLogoutRequest>,
    ) -> Result<Response<DockerLogoutResponse>, Status> {
        info!("Calling DockerLogout");
        let signer = auth_layer::get_signer_address(&request);

        let req = request.into_inner();
        // No registry named: the one the node is logged in to, not Docker Hub regardless
        // (0g-tapp#183), and refused rather than guessed when there are several.
        let actual_registry = boot::logout_registry(
            &req.registry,
            &boot::logged_in_registries(&boot::docker_config_file()),
        )
        .map_err(Status::invalid_argument)?;

        // Execute docker logout
        self.boot_service.docker_logout(&actual_registry).await?;

        // Record measurement
        let measurement = serde_json::json!({
            "operation": measurement_service::OPERATION_NAME_DOCKER_LOGOUT,
            "registry": actual_registry.clone(),
            "signer": signer.clone(),
            "timestamp": chrono::Utc::now().timestamp(),
        });

        if let Err(e) = self
            .measurement_service
            .extend_measurement(
                measurement_service::OPERATION_NAME_DOCKER_LOGOUT,
                &measurement.to_string(),
            )
            .await
        {
            tracing::warn!(error = ?e, "Failed to record docker logout measurement");
        }

        tracing::info!(
            registry = %actual_registry,
            signer = %signer.unwrap_or_default(),
            event = "DOCKER_LOGOUT_SUCCESS",
            "Docker logout successful"
        );

        Ok(Response::new(DockerLogoutResponse {
            success: true,
            message: format!("Successfully logged out from {}", actual_registry),
            registry: actual_registry,
            timestamp: chrono::Utc::now().timestamp(),
        }))
    }

    async fn stop_service(
        &self,
        request: Request<StopServiceRequest>,
    ) -> Result<Response<StopServiceResponse>, Status> {
        // Get signer address before consuming request
        info!("Calling StopService");
        debug!("Request: {:?}", request);
        let req_inner = request.into_inner();
        let app_id = req_inner.app_id.clone();
        let service_name = req_inner.service_name.clone();

        // Stop the service
        self.boot_service
            .stop_service(&app_id, &service_name)
            .await?;

        Ok(Response::new(StopServiceResponse {
            success: true,
            message: format!("Service {}.{} stopped successfully", app_id, service_name),
            app_id,
            service_name,
            timestamp: utils::current_timestamp(),
        }))
    }

    async fn start_service(
        &self,
        request: Request<StartServiceRequest>,
    ) -> Result<Response<StartServiceResponse>, Status> {
        // Signature validation is handled by AuthLayer
        // Get signer address before consuming request
        info!("Calling StartService");
        debug!("Request: {:?}", request);
        let req_inner = request.into_inner();
        let app_id = req_inner.app_id.clone();
        let service_name = req_inner.service_name.clone();
        let pull_image = req_inner.pull_image;

        // Start the service (returns task_id for async operation)
        let task_id = self
            .boot_service
            .clone()
            .start_service(app_id.clone(), service_name.clone(), pull_image)
            .await?;

        Ok(Response::new(StartServiceResponse {
            success: true,
            message: format!(
                "Task created successfully for starting service {}.{} Use task_id to check status.",
                app_id, service_name
            ),
            task_id,
            timestamp: utils::current_timestamp(),
        }))
    }

    async fn prune_images(
        &self,
        request: Request<PruneImagesRequest>,
    ) -> Result<Response<PruneImagesResponse>, Status> {
        info!("Calling PruneImages");
        let signer = auth_layer::get_signer_address(&request);

        let req = request.into_inner();
        let all = req.all;
        // Execute docker image prune
        let result = self.boot_service.prune_images(all).await?;

        tracing::info!(
            images_deleted = result.images_deleted,
            space_reclaimed = result.space_reclaimed,
            signer = %signer.unwrap_or_default(),
            event = "DOCKER_PRUNE_IMAGES_SUCCESS",
            "Docker image prune successful"
        );

        Ok(Response::new(PruneImagesResponse {
            success: true,
            message: format!(
                "Pruned {} images, reclaimed {} bytes",
                result.images_deleted, result.space_reclaimed
            ),
            images_deleted: result.images_deleted,
            space_reclaimed: result.space_reclaimed,
            deleted_images: result.deleted_images,
            timestamp: chrono::Utc::now().timestamp(),
        }))
    }

    async fn get_app_container_status(
        &self,
        request: Request<GetAppContainerStatusRequest>,
    ) -> Result<Response<GetAppContainerStatusResponse>, Status> {
        info!("Calling GetAppContainerStatus");
        let signer = auth_layer::get_signer_address(&request);

        let req = request.into_inner();
        let app_id = req.app_id.clone();

        let _ = self
            .boot_service
            .get_app_info(&app_id)
            .await?
            .ok_or_else(|| {
                tracing::warn!(
                    app_id = %app_id,
                    event = "SECRET_KEY_ACCESS_DENIED",
                    reason = "app not found",
                    "App not found"
                );
                Status::not_found(format!("App {} not found", app_id))
            })?;

        // Get container status (app may not exist, but we still return status)
        let app_status = self.boot_service.get_app_container_status(&app_id).await?;

        // Convert to proto response
        let containers: Vec<proto::ContainerStatus> = app_status
            .containers
            .into_iter()
            .map(|c| proto::ContainerStatus {
                name: c.name,
                state: c.state,
                health: c.health.unwrap_or_default(),
                ports: c.ports,
            })
            .collect();

        let container_count = app_status.container_count as i32;
        let running = app_status.running;
        let started_at = app_status.started_at.unwrap_or(0);

        tracing::info!(
            app_id = %app_id,
            container_count = container_count,
            running = running,
            containers_len = containers.len(),
            started_at = started_at,
            signer = %signer.unwrap_or_default(),
            event = "GET_APP_CONTAINER_STATUS_SUCCESS",
            "Get app container status successful"
        );

        let response = GetAppContainerStatusResponse {
            success: true,
            message: format!(
                "App {} has {} containers, running: {}",
                app_id, container_count, running
            ),
            app_id: app_id.clone(),
            running,
            container_count,
            containers,
            started_at,
            timestamp: chrono::Utc::now().timestamp(),
        };

        // Debug: log response fields
        tracing::debug!(
            app_id = %response.app_id,
            running = response.running,
            container_count = response.container_count,
            containers_count = response.containers.len(),
            started_at = response.started_at,
            "Response fields set"
        );

        Ok(Response::new(response))
    }

    async fn get_secret_resource(
        &self,
        request: Request<GetSecretResourceRequest>,
    ) -> Result<Response<GetSecretResourceResponse>, Status> {
        require_local(&request, "GetSecretResource")?;
        info!("Calling GetSecretResource");

        // Reachability is the control and AuthLayer enforces it: this method is served
        // only on the Unix socket. See MethodPermission::LocalOnly.

        let req = request.into_inner();
        let app_id = &req.app_id;

        // The empty app_id aliases the COMMON signer everywhere in AppKeyService.
        // Refuse it here: this handler is reachable by any container holding the
        // socket, and letting one derive under the node's own identity would make
        // every future node-scoped secret readable by every app — and the call
        // itself a signing oracle for the node identity.
        if app_id.is_empty() {
            return Err(Status::invalid_argument(
                "app_id must not be empty — the node's own namespace is not servable here",
            ));
        }

        // Refused here rather than by the KMS: the material goes into this app's evidence and
        // into an event, so its form and size are ours to bound, not the KMS parser's.
        report_data::check_material(&req.material).map_err(Status::invalid_argument)?;
        // 0 is what an app that predates the field sends: version 1, as before.
        let key_version = match req.key_version {
            0 | 1 => 1,
            2 => 2,
            other => {
                return Err(Status::invalid_argument(format!(
                    "key_version {other}: there are versions 1 and 2"
                )))
            }
        };

        let (secret, answer) = self.kms_derive(app_id, &req.material, key_version).await?;

        let c = tapp_common::kms::commitment_for(key_version, app_id, &req.material, &secret)
            .map_err(|e| Status::internal(e.to_string()))?;
        let measured = self
            .measure_secret_resource(app_id, &c.material, true, Some(&c), None, Some(&answer))
            .await;
        if !measured {
            return Err(Status::unavailable(
                "cannot measure the KMS secret acquisition",
            ));
        }
        Ok(Response::new(GetSecretResourceResponse {
            success: true,
            message: "KMS secret retrieved".into(),
            secret,
            commitment_scheme: c.scheme,
            commitment: hex::decode(&c.commitment[2..])
                .map_err(|_| Status::internal("invalid commitment encoding"))?,
            measured_in_evidence: measured,
            key_version,
        }))
    }
}

/// Initialize tracing based on configuration
/// Delete the oldest `{prefix}.*` daily log files so at most `max_files - 1`
/// remain (the appender then creates/opens today's file, bringing the total
/// back to `max_files`). Filenames embed the date (`prefix.yyyy-MM-dd`), so
/// lexicographic order == chronological order. Best-effort: IO errors are
/// ignored — logging setup must not fail because a stale file can't be removed.
fn prune_old_log_files(directory: &std::path::Path, prefix: &str, max_files: usize) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let wanted = format!("{}.", prefix);
    let mut files: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with(&wanted))
        .collect();
    if files.len() < max_files {
        return;
    }
    files.sort();
    for name in &files[..files.len() - (max_files - 1)] {
        let _ = std::fs::remove_file(directory.join(name));
    }
}

pub fn init_tracing(config: &config::LoggingConfig) -> TappResult<()> {
    use tracing_subscriber::{
        fmt::{self, format::FmtSpan},
        layer::SubscriberExt,
        util::SubscriberInitExt,
        EnvFilter, Layer,
    };

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&config.level))
        .map_err(|e| error::ConfigError::InvalidValue {
            field: "logging.level".to_string(),
            reason: format!("Invalid log level: {}", e),
        })?;

    let stdout_layer = match config.format.as_str() {
        "json" => fmt::layer()
            .json()
            .with_writer(std::io::stdout)
            .with_span_events(FmtSpan::CLOSE)
            .boxed(),
        "pretty" => fmt::layer()
            .pretty()
            .with_writer(std::io::stdout)
            .with_ansi(true)
            .with_span_events(FmtSpan::CLOSE)
            .boxed(),
        _ => {
            return Err(error::ConfigError::InvalidValue {
                field: "logging.format".to_string(),
                reason: format!("Unsupported log format: {}", config.format),
            }
            .into());
        }
    };

    if let Some(file_path) = &config.file_path {
        use tracing_appender::rolling::{RollingFileAppender, Rotation};

        let path = std::path::Path::new(file_path);

        let (directory, file_name_prefix) = if file_path.to_string_lossy().ends_with('/') {
            (path, "app")
        } else if path.extension().is_some() {
            let directory = path.parent().unwrap_or(std::path::Path::new("."));
            let file_name_prefix = path.file_stem().and_then(|n| n.to_str()).unwrap_or("app");
            (directory, file_name_prefix)
        } else {
            let directory = path.parent().unwrap_or(std::path::Path::new("."));
            let file_name_prefix = path.file_name().and_then(|n| n.to_str()).unwrap_or("app");
            (directory, file_name_prefix)
        };

        std::fs::create_dir_all(directory).map_err(|e| error::ConfigError::InvalidValue {
            field: "logging.file_path".to_string(),
            reason: format!("Cannot create log directory: {}", e),
        })?;

        // Keep at most `max_log_files` daily files — without a retention cap the
        // rotated files accumulate forever, which on RAM-rootfs CVM images means
        // unbounded RAM growth (issue #23).
        //
        // tracing-appender only prunes inside refresh_writer, i.e. when the date
        // rolls over WHILE the process is running — files left by previous runs
        // survive until the first in-process midnight, and a process that never
        // lives past midnight never prunes at all. Prune at startup ourselves.
        prune_old_log_files(directory, file_name_prefix, config.max_log_files.max(1));

        let file_appender = RollingFileAppender::builder()
            .rotation(Rotation::DAILY)
            .filename_prefix(file_name_prefix)
            .max_log_files(config.max_log_files.max(1))
            .build(directory)
            .map_err(|e| error::ConfigError::InvalidValue {
                field: "logging.file_path".to_string(),
                reason: format!("Cannot create log appender: {}", e),
            })?;

        let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);
        std::mem::forget(_guard);

        let file_layer = match config.format.as_str() {
            "json" => fmt::layer()
                .json()
                .with_writer(non_blocking)
                .with_ansi(false)
                .with_span_events(FmtSpan::CLOSE)
                .boxed(),
            "pretty" => fmt::layer()
                .with_writer(non_blocking)
                .with_ansi(false)
                .with_span_events(FmtSpan::CLOSE)
                .boxed(),
            _ => unreachable!(),
        };

        tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .with(file_layer)
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .init();
    }

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_1_key_passed_off_as_version_2_does_not_open() {
        use tapp_common::hybrid_kem::{seal, KemKeyPair, Recipient, CONTEXT_KMS_APP_KEY};
        let ec = k256::SecretKey::from_slice(&[7; 32]).unwrap();
        let ec_public = {
            use k256::elliptic_curve::sec1::ToEncodedPoint;
            ec.public_key().to_encoded_point(false).as_bytes().to_vec()
        };
        let kem = KemKeyPair::generate();
        let to = Recipient {
            ec_public_key: &ec_public,
            kem_public_key: kem.public_key(),
        };
        let private = ec.to_bytes().to_vec();

        let v1 = seal(to, CONTEXT_KMS_APP_KEY, &[1; 32]).unwrap();
        let v2 = seal(to, kms_client::CONTEXT_KMS_APP_KEY_V2, &[2; 32]).unwrap();
        assert_eq!(
            open_kms_answer(&private, &kem, &v1, false, 1).unwrap(),
            vec![1; 32]
        );
        assert_eq!(
            open_kms_answer(&private, &kem, &v2, false, 2).unwrap(),
            vec![2; 32]
        );
        // Someone on the path strips `version: 2` from the request and writes it back into the
        // response: the version-1 key under the version-1 context does not open as version 2.
        assert!(open_kms_answer(&private, &kem, &v1, false, 2).is_err());
        assert!(open_kms_answer(&private, &kem, &v2, false, 1).is_err());
        // And a version-2 key never comes in ECIES, require_hybrid or not.
        let ecies = ecies::encrypt(&ec_public, &[2; 32]).unwrap();
        assert!(open_kms_answer(&private, &kem, &ecies, false, 2).is_err());
        assert_eq!(
            open_kms_answer(&private, &kem, &ecies, false, 1).unwrap(),
            vec![2; 32]
        );
    }

    const PIN: &str = "0x8745d897b66f77d711afa62f282b6b540236e72c3d5d1a2b1e18875f1fc33298";

    /// An event log holding `events` as get_secret_resource events, in the TCG form the
    /// readers parse.
    fn secret_event_log(events: &[serde_json::Value]) -> String {
        let texts: Vec<String> = events
            .iter()
            .map(|e| format!("tapp.0g.com get_secret_resource {e}"))
            .collect();
        tapp_common::verify::aa_event_log_for_tests(&texts).0
    }

    #[test]
    fn a_secret_event_says_only_what_is_about_the_key_and_still_reads_back() {
        // An AgenticID seal: chainId(8) ‖ contract(20) ‖ sealId(32).
        let material = "ab".repeat(60);
        let c = tapp_common::kms::commitment("agents", &material, &[7; 32]).unwrap();
        let answer = kms_client::KmsAnswer {
            url: "https://kms.example:9443".into(),
            attested: true,
        };
        let event = secret_event(
            "agents",
            &c.material,
            true,
            1_764_000_000,
            Some(&c),
            None,
            Some(&answer),
        );
        let mut fields: Vec<&str> = event
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "app_id",
                "key_commitment",
                "kms_attested",
                "kms_url",
                "material",
                "operation",
                "result",
                "timestamp"
            ]
        );
        // It was about 2 KB with the app's hashes copied in.
        let size = event.to_string().len();
        assert!(size < 600, "{size} bytes");

        // An identity-bearing one, as GetAppSigner writes.
        let signer =
            tapp_common::kms::commitment("agents", identity::APP_SIGNER_MATERIAL, &[8; 32])
                .unwrap();
        let id = identity::KeyIdentity::app_signer(&[8; 32], signer.clone()).unwrap();
        let unchecked = kms_client::KmsAnswer {
            url: "http://kms.example:8080".into(),
            attested: false,
        };
        let with_identity = secret_event(
            "agents",
            identity::APP_SIGNER_MATERIAL,
            true,
            1_764_000_001,
            Some(&signer),
            Some(&id),
            Some(&unchecked),
        );

        // What a restarted tapp-server and the verifiers read back from it is unchanged.
        let log =
            identity::MetadataLog::restore(&secret_event_log(&[event, with_identity])).unwrap();
        assert!(log.already_measured("agents", &c, None, true));
        assert!(log.already_measured("agents", &signer, Some(&id), false));
        assert!(!log.already_measured("agents", &signer, Some(&id), true));
        assert_eq!(log.of("agents").0, [id]);
    }

    #[test]
    fn both_anchor_fields_empty_means_leave_alone() {
        assert_eq!(validate_scan_anchor("", ""), Ok(None));
    }

    #[test]
    fn a_url_without_a_pin_is_refused_rather_than_accepted_unauthenticated() {
        // The failure this prevents: an operator sets only the URL, the channel is then
        // unauthenticated, and the verdict it carries is rewritable by anyone on the path
        // — while the config reads as though a verifier is configured.
        assert!(validate_scan_anchor("https://scan.example", "").is_err());
        assert!(validate_scan_anchor("", PIN).is_err());
    }

    #[test]
    fn plaintext_is_refused_because_a_pin_needs_a_channel_to_bind_to() {
        assert!(validate_scan_anchor("http://scan.example", PIN).is_err());
    }

    #[test]
    fn a_pin_that_is_not_a_sha256_is_refused_rather_than_truncated() {
        for bad in ["0xdeadbeef", "not-hex-at-all", &"0x".to_string()] {
            assert!(
                validate_scan_anchor("https://scan.example", bad).is_err(),
                "accepted {:?}",
                bad
            );
        }
        // 64 hex chars but one non-hex character — length alone is not enough.
        let almost = format!("0x{}z", &PIN[2..65]);
        assert!(validate_scan_anchor("https://scan.example", &almost).is_err());
    }

    #[test]
    fn an_accepted_pin_is_normalised_so_comparisons_cannot_miss_on_case_or_prefix() {
        let upper = format!("0X{}", PIN[2..].to_uppercase());
        let bare = &PIN[2..];
        let expected = Some(("https://scan.example".to_string(), PIN.to_string()));
        assert_eq!(
            validate_scan_anchor("https://scan.example", bare),
            Ok(expected.clone())
        );
        // A "0X" prefix is not stripped by strip_prefix("0x"), so it lands in the hex part
        // and is rejected on length — documented here so the behaviour is deliberate.
        assert!(validate_scan_anchor("https://scan.example", &upper).is_err());
        assert_eq!(
            validate_scan_anchor(
                "https://scan.example",
                &PIN.to_uppercase().replace("0X", "0x")
            ),
            Ok(expected)
        );
    }

    #[test]
    fn test_prune_old_log_files() {
        let dir = std::env::temp_dir().join(format!("tapp-prune-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // 10 accumulated daily files + an unrelated file that must survive
        for d in 1..=10 {
            std::fs::write(dir.join(format!("app.2026-07-{:02}", d)), "old").unwrap();
        }
        std::fs::write(dir.join("other.txt"), "keep").unwrap();

        prune_old_log_files(&dir, "app", 7);

        let mut files: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        files.sort();
        // newest 6 kept (appender's new file for today makes 7), oldest 4 gone
        assert_eq!(
            files,
            vec![
                "app.2026-07-05",
                "app.2026-07-06",
                "app.2026-07-07",
                "app.2026-07-08",
                "app.2026-07-09",
                "app.2026-07-10",
                "other.txt"
            ]
        );

        // fewer files than the cap -> untouched
        prune_old_log_files(&dir, "app", 7);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 7);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_validate_app_id() {
        assert!(utils::validate_app_id("my-app"));
        assert!(utils::validate_app_id("app_123"));
        assert!(utils::validate_app_id("test-application-1"));

        assert!(!utils::validate_app_id("ab")); // too short
        assert!(!utils::validate_app_id("a".repeat(65).as_str())); // too long
        assert!(!utils::validate_app_id("app@123")); // invalid character
        assert!(!utils::validate_app_id("app space")); // contains space
    }

    #[test]
    fn test_sha256_hex() {
        let data = b"hello world";
        let hash = utils::sha256_hex(data);
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(utils::format_bytes(0), "0 B");
        assert_eq!(utils::format_bytes(1024), "1.00 KB");
        assert_eq!(utils::format_bytes(1536), "1.50 KB");
        assert_eq!(utils::format_bytes(1048576), "1.00 MB");
    }

    #[test]
    fn test_pad_to_length() {
        let data = b"hello";
        let padded = utils::pad_to_length(data, 10);
        assert_eq!(padded.len(), 10);
        assert_eq!(&padded[0..5], b"hello");
        assert_eq!(&padded[5..], &[0u8; 5]);
    }
}

#[cfg(test)]
mod claimed_config_persistence {
    use super::*;

    fn claimed() -> ClaimedRuntimeConfig {
        ClaimedRuntimeConfig {
            kbs_node_urls: vec!["https://kms-1:9443".into(), "https://kms-2:9443".into()],
            tls_key_source: "kms".into(),
            scan_url: "https://scan.example".into(),
            scan_public_key: format!("0x{}", "ab".repeat(32)),
            ..Default::default()
        }
    }

    #[test]
    fn a_restart_reads_back_exactly_what_was_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claimed_config.json");
        claimed().save(&path).unwrap();

        let back = ClaimedRuntimeConfig::load(&path).unwrap().unwrap();
        assert_eq!(back.kbs_node_urls, claimed().kbs_node_urls);
        assert_eq!(back.tls_key_source, "kms");
        assert_eq!(back.scan_url, claimed().scan_url);
        assert_eq!(back.scan_public_key, claimed().scan_public_key);
        // Nothing but the file itself is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn overlapping_saves_never_leave_a_torn_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claimed_config.json");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let mut c = claimed();
                    c.scan_url = format!("https://scan-{i}.example");
                    for _ in 0..50 {
                        c.save(&path).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let back = ClaimedRuntimeConfig::load(&path).unwrap().unwrap();
        assert!(back.scan_url.starts_with("https://scan-"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn nothing_claimed_this_boot_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            ClaimedRuntimeConfig::load(&dir.path().join("claimed_config.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_file_from_another_version_still_loads() {
        // A binary upgrade within the boot is a process restart too: fields it does not
        // know are ignored, fields it misses take their defaults.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claimed_config.json");
        std::fs::write(
            &path,
            r#"{"retired_field":"x","scan_url":"https://scan.example","tls_key_source":"kms"}"#,
        )
        .unwrap();
        let back = ClaimedRuntimeConfig::load(&path).unwrap().unwrap();
        assert_eq!(back.scan_url, "https://scan.example");
        assert_eq!(back.tls_key_source, "kms");
        assert!(back.kbs_node_urls.is_empty());
    }

    #[test]
    fn a_damaged_file_is_reported_not_taken_as_nothing_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("claimed_config.json");
        std::fs::write(&path, b"{\"scan_url\":").unwrap();
        assert!(ClaimedRuntimeConfig::load(&path).is_err());
    }

    #[test]
    fn it_lives_beside_the_claimed_owner() {
        // Same directory as the owner, so the same tmpfs and the same lifetime: a reboot
        // must clear the config together with the owner and the RTMRs that recorded both.
        let config: TappConfig = toml::from_str(
            "[server.permission]\nenabled = true\nowner_state_path = \"/run/tapp/claimed_owner\"\n",
        )
        .unwrap();
        assert_eq!(
            ClaimedRuntimeConfig::state_path(&config).unwrap(),
            std::path::PathBuf::from("/run/tapp/claimed_config.json")
        );
        assert!(ClaimedRuntimeConfig::state_path(&TappConfig::default()).is_none());
    }
}
