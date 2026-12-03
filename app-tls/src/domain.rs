//! The app's own domain names: a CA's certificate for them, kept current while app-tls
//! serves, without a restart.
//!
//! Two sources, either or both:
//!
//! - **ACME** (`--acme`): app-tls orders the certificate itself, each name validated by
//!   TLS-ALPN-01 on its own TLS port, and orders the next once a third of its lifetime is
//!   left. For a name that points at this node: the CA validates whichever node the name
//!   resolves to.
//! - **Installed** (`tapp-cli set-app-cert`): one obtained elsewhere — on another node of
//!   the app behind the same name, by hand, from another CA. app-tls asks tapp-server for it
//!   every minute.
//!
//! Whichever it comes from, a certificate is presented only if it carries the app's key, is
//! valid now for every one of the names and chains to a trusted root. An installed one
//! replaces the one presented as soon as it passes — installing is the owner deciding — and an
//! ordered one when it is due. Each installation is taken up once: one replaced since does not
//! come back, and installing the same certificate again is another installation. A copy is kept
//! beside the app (`--cert-cache`), with when the installation last taken up was installed, so
//! after a restart it is presented again at once rather than ordered again.
//!
//! The ACME account follows the TLS key source. With `kms` it is derived by the KMS for the
//! app, the same on every node and after every restart, so a CAA record can name it
//! (`accounturi`) and only this app's TEEs — and, as for every key the KMS gives the app,
//! whatever else on those nodes holds the tapp socket — can have a certificate issued for the
//! names. With
//! `local` there is nothing stable to name: it is the operator's (`--acme-account-key`, refused
//! for a `kms` app), or a new one for each process. The KMS and scan run `local` — they cannot take keys from the
//! KMS without depending on themselves.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use rustls::pki_types::UnixTime;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use tapp_common::domain_cert::{DomainCert, MAX_PEM_LEN};
use tracing::{debug, info, warn};

use crate::acme::Account;
use crate::certs::Certs;
use crate::tapp::{Tapp, TlsIdentity};

/// What app-tls does for the app's domain names.
pub struct Config {
    /// Lowercase DNS names, no wildcards.
    pub names: Vec<String>,
    /// `None`: only an installed certificate is presented.
    pub acme: Option<AcmeConfig>,
    /// What a certificate must chain to — and the ACME CA's own HTTPS.
    pub roots: Arc<RootCertStore>,
    /// Where the certificate presented is kept, so that a restart presents it again.
    pub cache: Option<PathBuf>,
}

pub struct AcmeConfig {
    /// The CA's ACME directory URL.
    pub directory: String,
    /// An email address for the CA's notices.
    pub contact: Option<String>,
    /// The operator's account key (PKCS#8 PEM, P-256), instead of one derived or made here.
    pub account_key: Option<String>,
}

/// KMS material the ACME account key is derived from: hex of `acme-account`.
pub const ACCOUNT_MATERIAL: &str = "61636d652d6163636f756e74";

/// How often app-tls looks: for an installed certificate, and whether one is due.
pub const TICK: Duration = Duration::from_secs(60);

/// After a failed order, the first wait before the next. It doubles with each failure, to
/// [`MAX_BACKOFF`]: a CA limits failed validations (Let's Encrypt: 5 per name and account
/// an hour), and a name that does not point here yet will not by retrying faster.
const FIRST_BACKOFF: Duration = Duration::from_secs(5 * 60);
const MAX_BACKOFF: Duration = Duration::from_secs(6 * 3600);

/// How far ahead of this clock an issued certificate's start may be and be waited for. A
/// clock further behind than that is a fault to fix, not to wait out.
const MAX_EARLY: i64 = 10 * 60;

/// Why a `kms` app does not take the operator's account key.
const KMS_APP_OWN_ACCOUNT: &str = "APP_TLS_ACME_ACCOUNT_KEY is for an app whose TLS key is \
     local: a kms app's ACME account is derived by the KMS, so that a CAA record naming it \
     names only this app's TEEs — unset it";

/// The app's domain names, and the certificate presented for them.
pub struct Domains {
    tapp: Arc<dyn Tapp>,
    app_id: String,
    identity: TlsIdentity,
    certs: Arc<Certs>,
    config: Config,
    account: Option<Account>,
    /// The installation last judged — when it was installed — and whether it passed: a
    /// refusal is warned about once per installation, not at every look.
    installed_judged: Option<(i64, bool)>,
    /// When the installation last taken up was installed (0: none). One taken up is not
    /// taken up again — something since may have replaced it — not even after a restart,
    /// since it is kept beside the cache. Installing the same certificate again is another
    /// installation, and taken up. One refused is judged again at every look, since a
    /// refusal can be a matter of time (not valid yet).
    installed_taken: i64,
    failures: u32,
    /// Unix seconds before which no order is placed.
    next_order: i64,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn unix(t: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(t.max(0) as u64))
}

impl Domains {
    pub fn new(
        tapp: Arc<dyn Tapp>,
        app_id: String,
        identity: TlsIdentity,
        certs: Arc<Certs>,
        config: Config,
    ) -> Self {
        Self {
            tapp,
            app_id,
            identity,
            certs,
            config,
            account: None,
            installed_judged: None,
            installed_taken: 0,
            failures: 0,
            next_order: 0,
        }
    }

    /// Whether `cert` may be presented for the names at `t`: the app's key, every name,
    /// a trusted root, the dates.
    fn acceptable(&self, cert: &DomainCert, t: i64) -> Result<(), String> {
        if !cert.is_for_key(self.certs.key_sha256()) {
            return Err(format!(
                "it carries key 0x{}, not the app's 0x{}",
                cert.key_sha256,
                self.certs.key_sha256()
            ));
        }
        cert.verify(&self.config.names, self.config.roots.clone(), unix(t))
    }

    /// Present `cert` from the next connection on, if it may be; `from` says where it came
    /// from, for the log.
    pub fn take(&mut self, cert: DomainCert, from: &str) -> Result<(), String> {
        self.acceptable(&cert, now())?;
        if self.certs.ca().is_some_and(|c| c.sha256 == cert.sha256) {
            return Ok(());
        }
        self.certs.set_ca(cert.clone())?;
        info!(
            app_id = %self.app_id,
            from,
            names = ?cert.names,
            not_after = cert.not_after,
            sha256 = %cert.sha256,
            "presenting a CA certificate for the app's domain names from the next connection on"
        );
        self.save(&cert);
        Ok(())
    }

    /// The certificate kept by an earlier process, if it can still be presented. Called
    /// before serving.
    pub fn load_cache(&mut self) {
        let Some(path) = self.config.cache.clone() else {
            return;
        };
        if let Some(at) = self
            .installed_taken_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| s.trim().parse().ok())
        {
            self.installed_taken = at;
        }
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_PEM_LEN as u64) {
            return warn!(path = %path.display(), "certificate cache too large; ignored");
        }
        let pem = match std::fs::read_to_string(&path) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                return warn!(path = %path.display(), error = %e, "certificate cache unreadable")
            }
        };
        match DomainCert::parse(&pem).and_then(|c| self.take(c, "cache")) {
            Ok(_) => {}
            // A local key is new after a reboot, and the certificate kept from before is not
            // for it: expected, and ordered again.
            Err(e) => {
                info!(path = %path.display(), reason = %e, "the cached certificate is not presented")
            }
        }
    }

    /// Beside the cache: when the installation last taken up was installed.
    fn installed_taken_path(&self) -> Option<std::path::PathBuf> {
        let mut path = self.config.cache.clone()?.into_os_string();
        path.push(".installed");
        Some(path.into())
    }

    fn save_installed_taken(&self) {
        if let Some(path) = self.installed_taken_path() {
            let at = self.installed_taken.to_string();
            if let Err(e) = crate::cert::replace(&path, at.as_bytes(), 0o644) {
                warn!(path = %path.display(), error = %e, "installation taken not recorded");
            }
        }
    }

    fn save(&self, cert: &DomainCert) {
        if let Some(path) = &self.config.cache {
            if let Err(e) = crate::cert::replace(path, cert.to_pem().as_bytes(), 0o644) {
                warn!(path = %path.display(), error = %e, "certificate not cached");
            }
        }
    }

    /// Look once: an installed certificate, then an order if one is due. A stable account
    /// (one a CAA record can name) is registered at the first look even with nothing to
    /// order, so that its URL is in the log from the start; a throwaway one only when an
    /// order needs it — a CA limits new accounts (Let's Encrypt: 10 per address in 3 hours),
    /// and an app-tls restarting in a loop would otherwise run into that.
    pub async fn check(&mut self) {
        self.take_installed().await;
        let Some(acme) = &self.config.acme else {
            return;
        };
        let stable = acme.account_key.is_some() || self.identity.key_source == "kms";
        let due = self.order_due(now());
        if now() < self.next_order || !(due || stable) {
            return;
        }
        let result = match self.ensure_account().await {
            Err(e) => Err(OrderError::Failed(e)),
            Ok(()) if due => self.order().await,
            Ok(()) => {
                self.failures = 0;
                return;
            }
        };
        match result {
            Ok(()) => self.failures = 0,
            Err(e) => {
                self.failures += 1;
                let wait = match &e {
                    // Ordering again would only throw away another certificate, against the
                    // CA's limit on certificates per set of names (Let's Encrypt: 5 a week).
                    OrderError::Unusable(_) => MAX_BACKOFF,
                    OrderError::Failed(_) => backoff(self.failures),
                };
                self.next_order = now() + wait.as_secs() as i64;
                let e = e.to_string();
                if e.contains("accountDoesNotExist") {
                    self.account = None;
                }
                warn!(
                    app_id = %self.app_id,
                    error = %e,
                    failures = self.failures,
                    retry_in = ?wait,
                    "no certificate from the CA"
                );
            }
        }
    }

    /// [`Domains::check`] every [`TICK`], for as long as the task runs.
    pub async fn run(mut self) {
        loop {
            self.check().await;
            tokio::time::sleep(TICK).await;
        }
    }

    /// No certificate yet, or a third of its lifetime left.
    fn order_due(&self, t: i64) -> bool {
        self.certs.ca().is_none_or(|c| t >= c.renew_at())
    }

    async fn take_installed(&mut self) {
        let installed = match self.tapp.installed_cert(&self.app_id).await {
            Ok(Some(i)) => i,
            Ok(None) => return,
            Err(e) => return debug!(error = %e, "could not ask for an installed certificate"),
        };
        if installed.at <= self.installed_taken {
            return;
        }
        let verdict = DomainCert::parse(&installed.pem).and_then(|c| self.take(c, "installed"));
        let news = self.installed_judged != Some((installed.at, verdict.is_ok()));
        self.installed_judged = Some((installed.at, verdict.is_ok()));
        match verdict {
            Ok(()) => {
                self.installed_taken = installed.at;
                self.save_installed_taken();
            }
            Err(e) if news => warn!(
                app_id = %self.app_id,
                installed_at = installed.at,
                reason = %e,
                "the installed certificate is not presented"
            ),
            Err(_) => {}
        }
    }

    async fn order(&mut self) -> Result<(), OrderError> {
        let csr = signing_request(&self.identity.key_pem, &self.config.names)
            .map_err(OrderError::Failed)?;
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| OrderError::Failed("no ACME account".into()))?;
        info!(app_id = %self.app_id, names = ?self.config.names, "ordering a certificate");
        let pem = account
            .issue(&self.config.names, &csr, self.certs.as_ref())
            .await
            .map_err(OrderError::Failed)?;
        let unusable = |e| {
            OrderError::Unusable(format!(
                "the CA issued a certificate that cannot be presented: {e}"
            ))
        };
        let cert = DomainCert::parse(&pem).map_err(unusable)?;
        // A CA that does not backdate what it issues, and a clock here a little behind its:
        // not valid yet, for a moment. Waited out rather than thrown away, which would cost
        // another order and the long wait after an unusable one.
        let early = cert.not_before - now();
        if (1..=MAX_EARLY).contains(&early) {
            info!(app_id = %self.app_id, seconds = early, "the certificate is not valid yet here; waiting");
            tokio::time::sleep(Duration::from_secs(early as u64 + 1)).await;
        }
        self.take(cert, "ACME").map_err(unusable)
    }

    /// Register the ACME account, on first use.
    async fn ensure_account(&mut self) -> Result<(), String> {
        if self.account.is_none() {
            let acme = self.config.acme.as_ref().ok_or("ACME is off")?;
            let (key, kind) = match (&acme.account_key, self.identity.key_source.as_str()) {
                (Some(_), "kms") => return Err(KMS_APP_OWN_ACCOUNT.into()),
                (Some(pem), _) => (
                    p256::SecretKey::from_pkcs8_pem(pem)
                        .map(SigningKey::from)
                        .map_err(|e| format!("--acme-account-key: {e}"))?,
                    "the operator's",
                ),
                (None, "kms") => {
                    let secret = self.tapp.secret(&self.app_id, ACCOUNT_MATERIAL).await?;
                    (account_key_from(&secret)?, "derived by the KMS for the app")
                }
                (None, _) => (throwaway_key()?, "made for this process"),
            };
            let account = Account::register(
                &acme.directory,
                key,
                acme.contact.as_deref(),
                self.config.roots.clone(),
            )
            .await?;
            // A throwaway account is gone with this process: a CAA record naming it would
            // stop the next one.
            if acme.account_key.is_none() && self.identity.key_source != "kms" {
                info!(app_id = %self.app_id, account = %account.url(), kind, "ACME account");
            } else {
                info!(
                    app_id = %self.app_id,
                    account = %account.url(),
                    kind,
                    "ACME account; a CAA record can limit issuance for the names to it: \
                     issue \"<ca>; accounturi={}\"",
                    account.url()
                );
            }
            self.account = Some(account);
        }
        Ok(())
    }
}

/// Why an order gave no certificate.
enum OrderError {
    /// No certificate was issued.
    Failed(String),
    /// One was, and cannot be presented: a CA whose root is not trusted here, say.
    Unusable(String),
}

impl std::fmt::Display for OrderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(e) | Self::Unusable(e) => f.write_str(e),
        }
    }
}

fn backoff(failures: u32) -> Duration {
    FIRST_BACKOFF
        .saturating_mul(1 << failures.saturating_sub(1).min(16))
        .min(MAX_BACKOFF)
}

/// The ACME account key from the KMS secret for [`ACCOUNT_MATERIAL`]: the same for the app
/// everywhere, and unlike its TLS key, which a CA refuses as an account key.
fn account_key_from(secret: &[u8]) -> Result<SigningKey, String> {
    let mut h = Sha256::new();
    h.update(b"app-tls-acme-account-v1");
    h.update(secret);
    SigningKey::from_slice(&h.finalize())
        .map_err(|e| format!("the KMS secret does not make a P-256 key: {e}"))
}

fn throwaway_key() -> Result<SigningKey, String> {
    let k = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    p256::SecretKey::from_pkcs8_der(&k.serialize_der())
        .map(SigningKey::from)
        .map_err(|e| e.to_string())
}

/// A signing request for `names`, made with the app's TLS key (`key_pem`), DER: the names
/// as subjectAltNames and nothing else.
fn signing_request(key_pem: &str, names: &[String]) -> Result<Vec<u8>, String> {
    let key = rcgen::KeyPair::from_pem(key_pem).map_err(|e| format!("tls key: {e}"))?;
    let mut params = rcgen::CertificateParams::new(names.to_vec()).map_err(|e| e.to_string())?;
    // rcgen's default subject is "CN=rcgen self signed cert", and a CA takes a CN as one more
    // name to certify — one the order does not contain, so it refuses the request. No CN
    // (RFC 8555 §7.4 needs none; a 253-character name would not fit one anyway).
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params
        .serialize_request(&key)
        .map_err(|e| format!("signing request: {e}"))?;
    Ok(csr.der().to_vec())
}

/// `raw` as the app's domain names: lowercase DNS names, no wildcards, no trailing dot —
/// each a name a client asks for (SNI carries none), and one a CA can validate on this port.
pub fn names(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for n in raw
        .iter()
        .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|n| !n.is_empty())
    {
        if n.contains('*') {
            return Err(format!(
                "{n}: a wildcard cannot be validated on this port; name each host"
            ));
        }
        match rustls::pki_types::ServerName::try_from(n.clone()) {
            Ok(rustls::pki_types::ServerName::DnsName(_)) => {}
            _ => return Err(format!("{n}: not a DNS name")),
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_lowercase_dns_names_and_nothing_else() {
        let raw = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            names(&raw(&[
                " App.Example.com",
                "b.example.com.",
                "app.example.com",
                ""
            ]))
            .unwrap(),
            ["app.example.com", "b.example.com"]
        );
        assert!(names(&raw(&["*.example.com"])).is_err());
        assert!(names(&raw(&["10.0.0.1"])).is_err());
        assert!(names(&raw(&["bad name"])).is_err());
    }

    #[test]
    fn the_wait_after_failures_doubles_to_a_ceiling() {
        assert_eq!(backoff(1), FIRST_BACKOFF);
        assert_eq!(backoff(2), FIRST_BACKOFF * 2);
        assert_eq!(backoff(3), FIRST_BACKOFF * 4);
        assert_eq!(backoff(40), MAX_BACKOFF);
    }

    #[test]
    fn the_kms_account_key_is_the_same_from_the_same_secret_and_not_the_secret() {
        let a = account_key_from(&[9; 32]).unwrap();
        assert_eq!(a.to_bytes(), account_key_from(&[9; 32]).unwrap().to_bytes());
        assert_ne!(a.to_bytes(), account_key_from(&[8; 32]).unwrap().to_bytes());
        assert_ne!(a.to_bytes().as_slice(), &[9u8; 32]);
    }

    #[test]
    fn the_account_material_is_acme_account_in_hex() {
        assert_eq!(hex::decode(ACCOUNT_MATERIAL).unwrap(), b"acme-account");
    }
}
