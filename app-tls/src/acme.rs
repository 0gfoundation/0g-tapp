//! Just enough ACME (RFC 8555) to get a certificate by TLS-ALPN-01 (RFC 8737): an account,
//! an order for the app's names, each name validated by app-tls itself on its TLS port, and
//! the certificate for a signing request made with the app's own key.
//!
//! Nothing here decides what is presented. Whatever the CA hands back is checked like any
//! other certificate — the app's key, the names, the chain, the dates — before it is
//! (`domain.rs`), so a mistake here can fail an order but cannot put a wrong certificate in
//! front of the app's clients.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

/// Let's Encrypt.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

/// How long one order may take, validation included.
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);

/// What the CA asks a name to be validated by: app-tls answers this one itself.
const TLS_ALPN_01: &str = "tls-alpn-01";

/// Largest answer read from the CA. A chain is a few kilobytes.
const MAX_ANSWER: usize = 1 << 20;

fn b64u(bytes: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Where the validation response for a name is put up and taken down: app-tls's
/// certificates ([`crate::certs::Certs`]).
pub trait Challenges: Send + Sync {
    fn start(&self, name: &str, key_authorization: &str) -> Result<(), String>;
    fn end(&self, name: &str);
}

/// A validation response put up, taken down when this is dropped — also when the order is
/// abandoned half-way (it timed out), so none is left behind.
struct Posted<'a> {
    challenges: &'a dyn Challenges,
    name: String,
}

impl Drop for Posted<'_> {
    fn drop(&mut self) {
        self.challenges.end(&self.name);
    }
}

impl Challenges for crate::certs::Certs {
    fn start(&self, name: &str, key_authorization: &str) -> Result<(), String> {
        self.start_challenge(name, key_authorization)
    }
    fn end(&self, name: &str) {
        self.end_challenge(name)
    }
}

#[derive(Deserialize)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

#[derive(Deserialize)]
struct Order {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    certificate: Option<String>,
    error: Option<Value>,
}

#[derive(Deserialize)]
struct Authorization {
    status: String,
    identifier: Identifier,
    #[serde(default)]
    challenges: Vec<Challenge>,
}

#[derive(Deserialize)]
struct Identifier {
    value: String,
}

#[derive(Deserialize)]
struct Challenge {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    token: Option<String>,
    error: Option<Value>,
}

/// An account at one CA, and the orders made with it.
pub struct Account {
    http: reqwest::Client,
    directory: Directory,
    key: SigningKey,
    /// The account's URL: what a CAA record's `accounturi` names.
    url: String,
    nonce: Mutex<Option<String>>,
}

impl std::fmt::Debug for Account {
    // Never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// The account key as a JWK (RFC 7517), members in the order RFC 7638 hashes them.
fn jwk(key: &SigningKey) -> Value {
    let point = key.verifying_key().to_encoded_point(false);
    json!({
        "crv": "P-256",
        "kty": "EC",
        "x": b64u(point.x().map(|x| x.as_slice()).unwrap_or_default()),
        "y": b64u(point.y().map(|y| y.as_slice()).unwrap_or_default()),
    })
}

/// The JWK thumbprint (RFC 7638): sha256 of the required members, lexicographic, no
/// whitespace.
fn thumbprint(key: &SigningKey) -> String {
    let jwk = jwk(key);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap_or_default(),
        jwk["y"].as_str().unwrap_or_default()
    );
    b64u(Sha256::digest(canonical.as_bytes()))
}

/// A JWS (RFC 7515, flattened) over `payload` (`None`: POST-as-GET, an empty payload),
/// signed ES256 with `key`; `kid` names the account, or the key itself goes in as a JWK.
fn jws(
    key: &SigningKey,
    kid: Option<&str>,
    nonce: &str,
    url: &str,
    payload: Option<&Value>,
) -> Value {
    let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
    match kid {
        Some(kid) => protected["kid"] = json!(kid),
        None => protected["jwk"] = jwk(key),
    }
    let protected = b64u(protected.to_string());
    let payload = payload.map(|p| b64u(p.to_string())).unwrap_or_default();
    let signature: Signature = key.sign(format!("{protected}.{payload}").as_bytes());
    json!({ "protected": protected, "payload": payload, "signature": b64u(signature.to_bytes()) })
}

/// A CA's answer, read whole.
struct Answer {
    location: Option<String>,
    retry_after: Option<Duration>,
    body: bytes::Bytes,
}

impl Answer {
    fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_slice(&self.body)
            .map_err(|e| format!("unexpected answer from the CA: {e}"))
    }
}

/// The body of `resp`, refusing one longer than [`MAX_ANSWER`].
async fn read_capped(mut resp: reqwest::Response) -> Result<bytes::Bytes, String> {
    let mut body = bytes::BytesMut::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Err(format!("an answer longer than {MAX_ANSWER} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

/// An ACME problem document (RFC 7807), as text.
fn problem(body: &[u8]) -> String {
    match serde_json::from_slice::<Value>(body) {
        Ok(p) => format!(
            "{}: {}",
            p["type"].as_str().unwrap_or("error"),
            p["detail"].as_str().unwrap_or("")
        ),
        Err(_) => String::from_utf8_lossy(&body[..body.len().min(300)]).into_owned(),
    }
}

impl Account {
    /// The account for `key` at the CA whose directory is at `directory_url` — registered
    /// now, or found again if it already was (a CA answers a known key with its existing
    /// account) — agreeing to the CA's terms of service. `contact`: an email address.
    /// `roots`: what the CA's own HTTPS must chain to — the roots its certificates are
    /// checked against, so a private CA, whose API is served under its own root, is reached.
    pub async fn register(
        directory_url: &str,
        key: SigningKey,
        contact: Option<&str>,
        roots: Arc<rustls::RootCertStore>,
    ) -> Result<Self, String> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("app-tls/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        let directory: Directory = http
            .get(directory_url)
            .send()
            .await
            .map_err(|e| format!("ACME directory {directory_url}: {e}"))?
            .error_for_status()
            .map_err(|e| format!("ACME directory {directory_url}: {e}"))?
            .json()
            .await
            .map_err(|e| format!("ACME directory {directory_url}: {e}"))?;
        let mut account = Self {
            http,
            directory,
            key,
            url: String::new(),
            nonce: Mutex::new(None),
        };
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some(c) = contact {
            payload["contact"] = json!([format!("mailto:{c}")]);
        }
        let new_account = account.directory.new_account.clone();
        let a = account.post(&new_account, Some(&payload)).await?;
        account.url = a
            .location
            .ok_or("the CA named no account in its answer to newAccount")?;
        Ok(account)
    }

    /// The account's URL, for a CAA record's `accounturi`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// What a validation of `token` must present (RFC 8555 §8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", thumbprint(&self.key))
    }

    /// One certificate for `names`, finalized with `csr_der` (a signing request made with
    /// the app's key for those names), each name validated by TLS-ALPN-01 through
    /// `challenges`. The chain as the CA sends it, PEM, leaf first.
    pub async fn issue(
        &self,
        names: &[String],
        csr_der: &[u8],
        challenges: &dyn Challenges,
    ) -> Result<String, String> {
        tokio::time::timeout(ORDER_TIMEOUT, self.order(names, csr_der, challenges))
            .await
            .map_err(|_| format!("the order took longer than {}s", ORDER_TIMEOUT.as_secs()))?
    }

    async fn order(
        &self,
        names: &[String],
        csr_der: &[u8],
        challenges: &dyn Challenges,
    ) -> Result<String, String> {
        let identifiers: Vec<Value> = names
            .iter()
            .map(|n| json!({ "type": "dns", "value": n }))
            .collect();
        let a = self
            .post(
                &self.directory.new_order.clone(),
                Some(&json!({ "identifiers": identifiers })),
            )
            .await?;
        let order_url = a.location.clone().ok_or("the CA named no order")?;
        let order: Order = a.json()?;
        for authz in &order.authorizations {
            self.authorize(authz, challenges).await?;
        }
        // Every name validated: the order turns `ready` — at once at some CAs, after a while
        // at others, which answer a finalize before that with orderNotReady.
        let mut current = order;
        while current.status == "pending" {
            tokio::time::sleep(Duration::from_secs(1)).await;
            current = self.post(&order_url, None).await?.json()?;
        }
        if !matches!(current.status.as_str(), "ready" | "processing" | "valid") {
            return Err(format!(
                "the order is {}: {}",
                current.status,
                current.error.map(|e| e.to_string()).unwrap_or_default()
            ));
        }

        let a = self
            .post(&current.finalize, Some(&json!({ "csr": b64u(csr_der) })))
            .await?;
        let mut order: Order = a.json()?;
        let mut wait = a.retry_after;
        while matches!(order.status.as_str(), "pending" | "ready" | "processing") {
            tokio::time::sleep(wait.unwrap_or(Duration::from_secs(2))).await;
            let a = self.post(&order_url, None).await?;
            order = a.json()?;
            wait = a.retry_after;
        }
        if order.status != "valid" {
            return Err(format!(
                "the order is {}: {}",
                order.status,
                order.error.map(|e| e.to_string()).unwrap_or_default()
            ));
        }
        let cert_url = order
            .certificate
            .ok_or("a valid order with no certificate")?;
        let a = self.post(&cert_url, None).await?;
        String::from_utf8(a.body.to_vec()).map_err(|e| format!("certificate: {e}"))
    }

    /// Have the CA validate the name `authz_url` is for, by TLS-ALPN-01.
    async fn authorize(&self, authz_url: &str, challenges: &dyn Challenges) -> Result<(), String> {
        let authz: Authorization = self.post(authz_url, None).await?.json()?;
        if authz.status == "valid" {
            return Ok(()); // validated recently: the CA reuses it
        }
        let name = authz.identifier.value;
        let challenge = authz
            .challenges
            .iter()
            .find(|c| c.kind == TLS_ALPN_01)
            .ok_or_else(|| format!("the CA offers no {TLS_ALPN_01} validation for {name}"))?;
        let token = challenge
            .token
            .as_deref()
            .ok_or_else(|| format!("{name}: a challenge with no token"))?;
        challenges.start(&name, &self.key_authorization(token))?;
        let _posted = Posted {
            challenges,
            name: name.clone(),
        };
        self.validate(&name, authz_url, &challenge.url).await
    }

    async fn validate(
        &self,
        name: &str,
        authz_url: &str,
        challenge_url: &str,
    ) -> Result<(), String> {
        // An empty object (not an empty payload) says "validate now" (RFC 8555 §7.5.1).
        self.post(challenge_url, Some(&json!({}))).await?;
        loop {
            let a = self.post(authz_url, None).await?;
            let authz: Authorization = a.json()?;
            match authz.status.as_str() {
                "valid" => return Ok(()),
                "pending" => {
                    tokio::time::sleep(a.retry_after.unwrap_or(Duration::from_secs(2))).await
                }
                other => {
                    let why = authz
                        .challenges
                        .iter()
                        .find(|c| c.kind == TLS_ALPN_01)
                        .and_then(|c| c.error.as_ref())
                        .map(|e| problem(e.to_string().as_bytes()))
                        .unwrap_or_default();
                    return Err(format!("the CA could not validate {name} ({other}): {why}"));
                }
            }
        }
    }

    /// POST a JWS to `url` (`payload: None` is POST-as-GET), with a fresh nonce, once more if
    /// the CA says the nonce was stale (RFC 8555 §6.5).
    async fn post(&self, url: &str, payload: Option<&Value>) -> Result<Answer, String> {
        let kid = (!self.url.is_empty()).then_some(self.url.as_str());
        let mut last = String::new();
        for _ in 0..2 {
            let nonce = self.nonce().await?;
            let body = jws(&self.key, kid, &nonce, url, payload);
            let resp = self
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/jose+json")
                .body(body.to_string())
                .send()
                .await
                .map_err(|e| format!("{url}: {e}"))?;
            let headers = resp.headers().clone();
            if let Some(n) = headers.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                *self.nonce.lock().await = Some(n.to_string());
            }
            let status = resp.status();
            let body = read_capped(resp).await.map_err(|e| format!("{url}: {e}"))?;
            if status.is_success() {
                let header = |n: reqwest::header::HeaderName| {
                    headers
                        .get(n)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                };
                return Ok(Answer {
                    location: header(reqwest::header::LOCATION),
                    retry_after: header(reqwest::header::RETRY_AFTER)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .map(|s| Duration::from_secs(s.min(60))),
                    body,
                });
            }
            last = format!("{url}: {status}: {}", problem(&body));
            if !last.contains("badNonce") {
                break;
            }
        }
        Err(last)
    }

    /// A nonce: the one the last answer carried, or a new one.
    async fn nonce(&self) -> Result<String, String> {
        if let Some(n) = self.nonce.lock().await.take() {
            return Ok(n);
        }
        let resp = self
            .http
            .head(&self.directory.new_nonce)
            .send()
            .await
            .map_err(|e| format!("newNonce: {e}"))?;
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .ok_or_else(|| "newNonce: no Replay-Nonce".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;

    fn key() -> SigningKey {
        SigningKey::from_slice(&[7u8; 32]).unwrap()
    }

    fn unb64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap()
    }

    #[test]
    fn a_jws_verifies_with_the_key_it_names_and_carries_what_was_signed() {
        let k = key();
        let payload = json!({ "termsOfServiceAgreed": true });
        let j = jws(&k, None, "n0nce", "https://ca/new-acct", Some(&payload));
        let protected: Value =
            serde_json::from_slice(&unb64(j["protected"].as_str().unwrap())).unwrap();
        assert_eq!(protected["alg"], "ES256");
        assert_eq!(protected["nonce"], "n0nce");
        assert_eq!(protected["url"], "https://ca/new-acct");
        assert_eq!(protected["jwk"], jwk(&k));
        assert!(protected.get("kid").is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&unb64(j["payload"].as_str().unwrap())).unwrap(),
            payload
        );
        // Whoever reads the JWK can check the signature: rebuild the key from x and y.
        let x = unb64(protected["jwk"]["x"].as_str().unwrap());
        let y = unb64(protected["jwk"]["y"].as_str().unwrap());
        let mut sec1 = vec![4u8];
        sec1.extend(x);
        sec1.extend(y);
        let vk = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        let sig = Signature::from_slice(&unb64(j["signature"].as_str().unwrap())).unwrap();
        let signed = format!(
            "{}.{}",
            j["protected"].as_str().unwrap(),
            j["payload"].as_str().unwrap()
        );
        vk.verify(signed.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn post_as_get_has_an_empty_payload_and_an_account_is_named_by_kid() {
        let j = jws(
            &key(),
            Some("https://ca/acct/1"),
            "n",
            "https://ca/order/1",
            None,
        );
        assert_eq!(j["payload"], "");
        let protected: Value =
            serde_json::from_slice(&unb64(j["protected"].as_str().unwrap())).unwrap();
        assert_eq!(protected["kid"], "https://ca/acct/1");
        assert!(protected.get("jwk").is_none());
    }

    #[test]
    fn the_thumbprint_is_sha256_of_the_canonical_jwk() {
        let k = key();
        let j = jwk(&k);
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            j["x"].as_str().unwrap(),
            j["y"].as_str().unwrap()
        );
        assert_eq!(thumbprint(&k), b64u(Sha256::digest(canonical)));
        assert_eq!(unb64(&thumbprint(&k)).len(), 32);
        assert_eq!(unb64(j["x"].as_str().unwrap()).len(), 32);
    }

    #[test]
    fn a_problem_reads_as_its_type_and_detail() {
        assert_eq!(
            problem(br#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"}"#),
            "urn:ietf:params:acme:error:badNonce: stale"
        );
        assert_eq!(problem(b"oops"), "oops");
    }
}
