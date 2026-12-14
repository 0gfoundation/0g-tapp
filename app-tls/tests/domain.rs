//! The app's own domain names end to end on 127.0.0.1: app-tls serving, a stand-in ACME CA
//! that checks every JWS and validates each name by connecting to app-tls with TLS-ALPN-01,
//! and a stand-in tapp-server holding the KMS secret and the owner's installed certificate.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use app_tls::certs::{Certs, ACME_TLS_ALPN};
use app_tls::domain::{self, AcmeConfig, Domains};
use app_tls::proxy::Proxy;
use app_tls::serve::{self, Limits};
use app_tls::tapp::{Installed, Tapp, TlsIdentity};
use app_tls::upstream::Upstream;
use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use p256::ecdsa::signature::Verifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tapp_common::bound_tls::Exporter;
use tapp_common::domain_cert::DomainCert;

const APP: &str = "my-app";
const NAME: &str = "app.example.test";

fn b64u(b: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
fn unb64u(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// ---- the app's identity, and a stand-in tapp-server ----

fn identity(key_source: &str) -> (TlsIdentity, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![format!("{APP}.tapp.0g.ai")])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let id = TlsIdentity {
        key_pem: key.serialize_pem(),
        cert_pem: cert.pem(),
        public_key_sha256: tapp_common::pinned_tls::spki_sha256(cert.der()).unwrap(),
        key_source: key_source.into(),
        issuer: "self-signed".into(),
    };
    (id, key)
}

#[derive(Default)]
struct FakeTapp {
    /// Materials asked for.
    secrets: Mutex<Vec<String>>,
    installed: Mutex<Option<Installed>>,
}

impl FakeTapp {
    /// `set-app-cert`: a new installation of `pem`, later than any before it.
    fn install(&self, pem: String) {
        let mut installed = self.installed.lock().unwrap();
        let at = installed.as_ref().map_or(now(), |i| (i.at + 1).max(now()));
        *installed = Some(Installed { pem, at });
    }
}

#[tonic::async_trait]
impl Tapp for FakeTapp {
    async fn tls_identity(&self, _: &str) -> Result<TlsIdentity, String> {
        Err("not used".into())
    }
    async fn evidence(&self, _: &str, _: &[u8], _: &Exporter) -> Result<Vec<u8>, String> {
        Err("not used".into())
    }
    async fn secret(&self, app_id: &str, material: &str) -> Result<Vec<u8>, String> {
        assert_eq!(app_id, APP);
        self.secrets.lock().unwrap().push(material.to_string());
        Ok(vec![42; 32])
    }
    async fn installed_cert(&self, _: &str) -> Result<Option<Installed>, String> {
        Ok(self.installed.lock().unwrap().clone())
    }
}

// ---- a stand-in ACME CA ----

struct Ca {
    key: rcgen::KeyPair,
    cert: rcgen::Certificate,
}

impl Ca {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "stand-in CA");
        let cert = p.self_signed(&key).unwrap();
        Self { key, cert }
    }

    /// A chain for `names` carrying `key`, valid `from`..`to`.
    fn issue(&self, names: &[&str], key: &impl rcgen::PublicKeyData, from: i64, to: i64) -> String {
        let mut p =
            rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        p.not_before = time::OffsetDateTime::from_unix_timestamp(from).unwrap();
        p.not_after = time::OffsetDateTime::from_unix_timestamp(to).unwrap();
        let leaf = p.signed_by(key, &self.cert, &self.key).unwrap();
        format!("{}{}", leaf.pem(), self.cert.pem())
    }
}

/// An order: its names, authz indexes, status, and certificate once issued.
type Order = (Vec<String>, Vec<usize>, String, Option<String>);

#[derive(Default)]
struct AcmeState {
    nonces: HashSet<String>,
    next: usize,
    /// account URL → JWK
    accounts: HashMap<String, Value>,
    /// authz index → (name, token, status, account URL)
    authz: Vec<(String, String, String, String)>,
    order: Option<Order>,
    orders_placed: usize,
    /// Where what it issues starts, from now: a minute ago unless set.
    not_before_in: Option<i64>,
}

struct AcmeCa {
    url: String,
    ca: Ca,
    state: Mutex<AcmeState>,
    /// Where names are validated: app-tls.
    validate_at: Mutex<SocketAddr>,
}

fn thumbprint(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    b64u(Sha256::digest(canonical))
}

/// Takes any certificate unparsed: a CA reads the challenge certificate with its own code.
#[derive(Debug)]
struct Blind;
impl ServerCertVerifier for Blind {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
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
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What a TLS-ALPN-01 validation of `name` at `addr` finds: the acmeIdentifier value.
async fn tls_alpn_01(addr: SocketAddr, name: &str) -> Option<Vec<u8>> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Blind))
    .with_no_client_auth();
    config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name.to_string()).unwrap(), tcp)
        .await
        .ok()?;
    let conn = tls.get_ref().1;
    if conn.alpn_protocol() != Some(ACME_TLS_ALPN) {
        return None;
    }
    let leaf = conn.peer_certificates()?[0].clone();
    let (_, x) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
    let ext = x
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31" && e.critical)?;
    Some(ext.value.to_vec())
}

impl AcmeCa {
    async fn start(validate_at: SocketAddr) -> Arc<Self> {
        Self::start_on(validate_at, false).await
    }

    /// Its ACME API over HTTPS, under a certificate for `localhost` from its own root, as a
    /// private CA serves it.
    async fn start_https(validate_at: SocketAddr) -> Arc<Self> {
        Self::start_on(validate_at, true).await
    }

    async fn start_on(validate_at: SocketAddr, https: bool) -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ca = Ca::new();
        let tls = https.then(|| {
            let key = rcgen::KeyPair::generate().unwrap();
            let leaf = rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .unwrap()
                .signed_by(&key, &ca.cert, &ca.key)
                .unwrap();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), ca.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(config))
        });
        let ca = Arc::new(Self {
            url: match https {
                true => format!("https://localhost:{port}"),
                false => format!("http://127.0.0.1:{port}"),
            },
            ca,
            state: Mutex::default(),
            validate_at: Mutex::new(validate_at),
        });
        let served = ca.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let ca = served.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(tcp).await {
                                ca.serve(stream).await;
                            }
                        }
                        None => ca.serve(tcp).await,
                    }
                });
            }
        });
        ca
    }

    async fn serve<S>(self: Arc<Self>, io: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let svc = hyper::service::service_fn(move |req| {
            let ca = self.clone();
            async move { Ok::<_, Infallible>(ca.answer(req).await) }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), svc)
            .await;
    }

    fn directory(&self) -> String {
        format!("{}/directory", self.url)
    }

    fn nonce(&self) -> String {
        let mut s = self.state.lock().unwrap();
        s.next += 1;
        let n = format!("nonce-{}", s.next);
        s.nonces.insert(n.clone());
        n
    }

    fn reply(
        &self,
        status: StatusCode,
        body: Value,
        location: Option<String>,
    ) -> Response<Full<Bytes>> {
        let mut r = Response::new(Full::new(Bytes::from(body.to_string())));
        *r.status_mut() = status;
        r.headers_mut()
            .insert("replay-nonce", self.nonce().parse().unwrap());
        if let Some(l) = location {
            r.headers_mut().insert("location", l.parse().unwrap());
        }
        r
    }

    fn problem(&self, kind: &str, detail: &str) -> Response<Full<Bytes>> {
        self.reply(
            StatusCode::BAD_REQUEST,
            json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail }),
            None,
        )
    }

    /// Check a JWS as a CA must: a nonce it issued, once; the URL it was sent to; a
    /// signature by the account's key (or the JWK, for newAccount). The payload and the
    /// account's URL (empty for newAccount), or a problem.
    #[allow(clippy::result_large_err)]
    fn verify(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<(Option<Value>, String, Value), Response<Full<Bytes>>> {
        let jws: Value =
            serde_json::from_slice(body).map_err(|_| self.problem("malformed", "not JSON"))?;
        let protected_b64 = jws["protected"].as_str().unwrap_or_default();
        let payload_b64 = jws["payload"].as_str().unwrap_or_default();
        let protected: Value = serde_json::from_slice(&unb64u(protected_b64)).unwrap();
        if protected["alg"] != "ES256" {
            return Err(self.problem("badSignatureAlgorithm", "ES256 only"));
        }
        let nonce = protected["nonce"].as_str().unwrap_or_default();
        if !self.state.lock().unwrap().nonces.remove(nonce) {
            return Err(self.problem("badNonce", "unknown or used nonce"));
        }
        if protected["url"].as_str() != Some(&format!("{}{path}", self.url)) {
            return Err(self.problem("unauthorized", "url mismatch"));
        }
        let (kid, jwk) = match (protected.get("kid"), protected.get("jwk")) {
            (Some(kid), None) => {
                let kid = kid.as_str().unwrap().to_string();
                let jwk = self.state.lock().unwrap().accounts.get(&kid).cloned();
                (
                    kid,
                    jwk.ok_or_else(|| self.problem("accountDoesNotExist", "no such account"))?,
                )
            }
            (None, Some(jwk)) => (String::new(), jwk.clone()),
            _ => return Err(self.problem("malformed", "kid or jwk, exactly one")),
        };
        let mut sec1 = vec![4u8];
        sec1.extend(unb64u(jwk["x"].as_str().unwrap()));
        sec1.extend(unb64u(jwk["y"].as_str().unwrap()));
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&unb64u(jws["signature"].as_str().unwrap()))
            .map_err(|_| self.problem("malformed", "signature"))?;
        vk.verify(format!("{protected_b64}.{payload_b64}").as_bytes(), &sig)
            .map_err(|_| self.problem("unauthorized", "bad signature"))?;
        let payload = (!payload_b64.is_empty())
            .then(|| serde_json::from_slice(&unb64u(payload_b64)).unwrap());
        Ok((payload, kid, jwk))
    }

    fn authz_json(&self, i: usize) -> Value {
        let s = self.state.lock().unwrap();
        let (name, token, status, _) = &s.authz[i];
        json!({
            "status": status,
            "identifier": { "type": "dns", "value": name },
            "challenges": [
                { "type": "http-01", "url": format!("{}/nope", self.url), "token": "x", "status": "pending" },
                { "type": "tls-alpn-01", "url": format!("{}/chall/{i}", self.url), "token": token, "status": status },
            ],
        })
    }

    fn order_json(&self) -> Value {
        let s = self.state.lock().unwrap();
        let (_, authz, status, cert) = s.order.as_ref().unwrap();
        // RFC 8555 §7.1.6: pending until every authorization is valid, then ready.
        let status = if status == "pending" && authz.iter().all(|i| s.authz[*i].2 == "valid") {
            "ready"
        } else {
            status.as_str()
        };
        let mut o = json!({
            "status": status,
            "authorizations": authz.iter().map(|i| format!("{}/authz/{i}", self.url)).collect::<Vec<_>>(),
            "finalize": format!("{}/finalize", self.url),
        });
        if cert.is_some() {
            o["certificate"] = json!(format!("{}/cert", self.url));
        }
        o
    }

    async fn answer(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = req.uri().path().to_string();
        let method = req.method().clone();
        if path == "/directory" {
            return Response::new(Full::new(Bytes::from(
                json!({
                    "newNonce": format!("{}/nonce", self.url),
                    "newAccount": format!("{}/account", self.url),
                    "newOrder": format!("{}/order", self.url),
                })
                .to_string(),
            )));
        }
        if path == "/nonce" {
            return self.reply(StatusCode::OK, json!(null), None);
        }
        assert_eq!(method, http::Method::POST, "{path}");
        assert_eq!(req.headers()["content-type"], "application/jose+json");
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let (payload, kid, jwk) = match self.verify(&path, &body) {
            Ok(v) => v,
            Err(r) => return r,
        };
        match path.as_str() {
            "/account" => {
                assert_eq!(payload.unwrap()["termsOfServiceAgreed"], true);
                // A known key gets its existing account back.
                let url = format!("{}/acct/{}", self.url, thumbprint(&jwk));
                self.state.lock().unwrap().accounts.insert(url.clone(), jwk);
                self.reply(StatusCode::CREATED, json!({ "status": "valid" }), Some(url))
            }
            "/order" => {
                let names: Vec<String> = payload.unwrap()["identifiers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["value"].as_str().unwrap().to_string())
                    .collect();
                {
                    let mut s = self.state.lock().unwrap();
                    s.orders_placed += 1;
                    let start = s.authz.len();
                    for (k, n) in names.iter().enumerate() {
                        s.authz.push((
                            n.clone(),
                            format!("token{}x{k}", start),
                            "pending".into(),
                            kid.clone(),
                        ));
                    }
                    let idx = (start..start + names.len()).collect();
                    s.order = Some((names, idx, "pending".into(), None));
                }
                self.reply(
                    StatusCode::CREATED,
                    self.order_json(),
                    Some(format!("{}/order/1", self.url)),
                )
            }
            p if p.starts_with("/authz/") => {
                let i: usize = p["/authz/".len()..].parse().unwrap();
                self.reply(StatusCode::OK, self.authz_json(i), None)
            }
            p if p.starts_with("/chall/") => {
                assert_eq!(payload, Some(json!({})), "an empty object says: validate");
                let i: usize = p["/chall/".len()..].parse().unwrap();
                let (name, token, _, account) = self.state.lock().unwrap().authz[i].clone();
                let jwk = self.state.lock().unwrap().accounts[&account].clone();
                let want = {
                    let mut v = vec![0x04, 0x20];
                    v.extend_from_slice(&Sha256::digest(format!("{token}.{}", thumbprint(&jwk))));
                    v
                };
                let at = *self.validate_at.lock().unwrap();
                // A CA gives up on a name that does not answer, as this one does.
                let found =
                    tokio::time::timeout(std::time::Duration::from_secs(2), tls_alpn_01(at, &name))
                        .await
                        .ok()
                        .flatten();
                let status = if found.as_deref() == Some(want.as_slice()) {
                    "valid"
                } else {
                    "invalid"
                };
                self.state.lock().unwrap().authz[i].2 = status.into();
                if let Some(o) = self.state.lock().unwrap().order.as_mut() {
                    if status == "invalid" {
                        o.2 = "invalid".into();
                    }
                }
                self.reply(
                    StatusCode::OK,
                    json!({ "type": "tls-alpn-01", "status": "processing" }),
                    None,
                )
            }
            "/finalize" => {
                let csr_der = unb64u(payload.unwrap()["csr"].as_str().unwrap());
                let csr = rcgen::CertificateSigningRequestParams::from_der(
                    &rustls::pki_types::CertificateSigningRequestDer::from(csr_der),
                )
                .unwrap();
                let (names, idx, _, _) = self.state.lock().unwrap().order.clone().unwrap();
                // As Let's Encrypt does: every name in the request — the subjectAltNames, and a
                // CN if there is one — must be one the order names.
                let mut requested: Vec<String> = csr
                    .params
                    .subject_alt_names
                    .iter()
                    .map(|n| match n {
                        rcgen::SanType::DnsName(d) => d.as_str().to_string(),
                        other => panic!("{other:?}"),
                    })
                    .collect();
                for (kind, value) in csr.params.distinguished_name.iter() {
                    if *kind == rcgen::DnType::CommonName {
                        requested.push(match value {
                            rcgen::DnValue::Utf8String(v) => v.clone(),
                            rcgen::DnValue::PrintableString(v) => v.as_str().to_string(),
                            other => format!("{other:?}"),
                        });
                    }
                }
                if requested.iter().any(|n| !names.contains(n)) {
                    return self.problem(
                        "badCSR",
                        &format!("names {requested:?} not all in the order"),
                    );
                }
                let all_valid = idx
                    .iter()
                    .all(|i| self.state.lock().unwrap().authz[*i].2 == "valid");
                if !all_valid {
                    return self.problem("orderNotReady", "not every name is validated");
                }
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                let from = now() + self.state.lock().unwrap().not_before_in.unwrap_or(-60);
                let chain = self
                    .ca
                    .issue(&refs, &csr.public_key, from, now() + 90 * 86400);
                if let Some(o) = self.state.lock().unwrap().order.as_mut() {
                    o.2 = "valid".into();
                    o.3 = Some(chain);
                }
                self.reply(StatusCode::OK, self.order_json(), None)
            }
            "/order/1" => self.reply(StatusCode::OK, self.order_json(), None),
            "/cert" => {
                let chain = self
                    .state
                    .lock()
                    .unwrap()
                    .order
                    .as_ref()
                    .unwrap()
                    .3
                    .clone()
                    .unwrap();
                let mut r = Response::new(Full::new(Bytes::from(chain)));
                r.headers_mut()
                    .insert("replay-nonce", self.nonce().parse().unwrap());
                r
            }
            other => panic!("unexpected {other}"),
        }
    }
}

// ---- app-tls ----

struct Running {
    addr: SocketAddr,
    certs: Arc<Certs>,
}

/// app-tls serving `id` for NAME, with ACME on.
async fn app_tls(id: &TlsIdentity, tapp: Arc<FakeTapp>) -> Running {
    let certs = Certs::new(id, vec![NAME.into()]).unwrap();
    let tls =
        tapp_common::bound_tls::server::server_config_with(certs.clone(), serve::ALPN_WITH_ACME)
            .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = Arc::new(Proxy::new(
        APP.into(),
        tapp,
        Upstream::new("http://127.0.0.1:1", false).unwrap(),
    ));
    tokio::spawn(serve::serve(
        listener,
        Arc::new(tls),
        proxy,
        Limits::default(),
        std::future::pending(),
    ));
    Running { addr, certs }
}

fn config(ca: &AcmeCa, acme: bool, cache: Option<std::path::PathBuf>) -> domain::Config {
    domain::Config {
        names: vec![NAME.into()],
        acme: acme.then(|| AcmeConfig {
            directory: ca.directory(),
            contact: None,
            account_key: None,
        }),
        roots: Arc::new(tapp_common::domain_cert::roots(&ca.ca.cert.pem()).unwrap()),
        cache,
    }
}

/// The leaf a browser asking for `name` is shown.
async fn shown(addr: SocketAddr, name: &str) -> CertificateDer<'static> {
    let config = tapp_common::pinned_tls::accept_any_config();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name.to_string()).unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

#[tokio::test]
async fn app_tls_orders_a_certificate_for_its_names_and_presents_it_without_a_restart() {
    let (id, _) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fullchain.pem");

    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id.clone(),
        running.certs.clone(),
        config(&ca, true, Some(cache.clone())),
    );
    d.check().await;

    let presented = running.certs.ca().expect("a certificate from the CA");
    assert!(
        presented.is_for_key(&id.public_key_sha256),
        "the app's own key"
    );
    assert_eq!(presented.names, [NAME]);
    assert_eq!(shown(running.addr, NAME).await, presented.chain()[0]);
    assert_ne!(
        shown(running.addr, "other.example.test").await,
        presented.chain()[0],
        "other names keep the self-signed certificate"
    );
    assert_eq!(
        DomainCert::parse(&std::fs::read_to_string(&cache).unwrap()).unwrap(),
        presented,
        "kept beside the app"
    );
    assert!(
        tapp.secrets.lock().unwrap().is_empty(),
        "a local app's account is not the KMS's"
    );

    // Not due again for two thirds of its lifetime: no second order.
    d.check().await;
    assert_eq!(ca.state.lock().unwrap().orders_placed, 1);
}

#[tokio::test]
async fn a_private_ca_s_acme_api_is_reached_through_the_extra_roots_and_only_through_them() {
    let (id, _) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start_https(running.addr).await;

    // The public roots alone: the CA's API is not trusted, so nothing is registered.
    let mut public_only = config(&ca, true, None);
    public_only.roots = Arc::new(tapp_common::domain_cert::roots("").unwrap());
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id.clone(),
        running.certs.clone(),
        public_only,
    );
    d.check().await;
    assert!(running.certs.ca().is_none());
    assert!(
        ca.state.lock().unwrap().accounts.is_empty(),
        "nothing reached the CA"
    );

    // Its root among the extra roots: reached, and the certificate it issues presented.
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id.clone(),
        running.certs.clone(),
        config(&ca, true, None),
    );
    d.check().await;
    let presented = running
        .certs
        .ca()
        .expect("a certificate from the private CA");
    assert_eq!(shown(running.addr, NAME).await, presented.chain()[0]);
}

#[tokio::test]
async fn a_kms_app_s_account_is_derived_by_the_kms_and_is_the_same_each_time() {
    let (id, _) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    for _ in 0..2 {
        let certs = Certs::new(&id, vec![NAME.into()]).unwrap();
        let mut d = Domains::new(
            tapp.clone(),
            APP.into(),
            id.clone(),
            certs,
            config(&ca, true, None),
        );
        // Validation goes to `running`, whose certs this Domains does not own: the order
        // fails, but the account is registered first, which is what is looked at here.
        d.check().await;
    }
    assert_eq!(*tapp.secrets.lock().unwrap(), [domain::ACCOUNT_MATERIAL; 2]);
    assert_eq!(
        ca.state.lock().unwrap().accounts.len(),
        1,
        "one account, found again"
    );
}

#[tokio::test]
async fn a_name_that_does_not_validate_is_not_ordered_again_at_once() {
    let (id, _) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    // Validation reaches something that is not app-tls: the name points elsewhere.
    let elsewhere = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca = AcmeCa::start(elsewhere.local_addr().unwrap()).await;
    let mut d = Domains::new(
        tapp,
        APP.into(),
        id,
        running.certs.clone(),
        config(&ca, true, None),
    );
    d.check().await;
    assert!(running.certs.ca().is_none());
    d.check().await;
    assert_eq!(ca.state.lock().unwrap().orders_placed, 1, "backing off");
}

#[tokio::test]
async fn an_installed_certificate_is_presented_if_it_is_for_the_app_and_newer() {
    let (id, key) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id.clone(),
        running.certs.clone(),
        config(&ca, false, None),
    );
    let t = now();

    // Another key: not this app's certificate.
    let other = rcgen::KeyPair::generate().unwrap();
    tapp.install(ca.ca.issue(&[NAME], &other, t - 60, t + 86400));
    d.check().await;
    assert!(running.certs.ca().is_none());

    // Another name: not for the app's names.
    tapp.install(ca.ca.issue(&["else.example.test"], &key, t - 60, t + 86400));
    d.check().await;
    assert!(running.certs.ca().is_none());

    let good = ca.ca.issue(&[NAME], &key, t - 60, t + 86400);
    tapp.install(good.clone());
    d.check().await;
    let presented = running.certs.ca().expect("presented");
    assert_eq!(presented, DomainCert::parse(&good).unwrap());
    assert_eq!(shown(running.addr, NAME).await, presented.chain()[0]);

    // Installing is the owner's decision: one expiring sooner replaces it all the same (the
    // one presented may have been revoked).
    let sooner = ca.ca.issue(&[NAME], &key, t - 60, t + 3600);
    tapp.install(sooner.clone());
    d.check().await;
    assert_eq!(
        running.certs.ca(),
        Some(DomainCert::parse(&sooner).unwrap())
    );
    assert_ne!(running.certs.ca(), Some(presented));
    assert_eq!(ca.state.lock().unwrap().orders_placed, 0, "ACME is off");
}

#[tokio::test]
async fn an_installed_certificate_not_valid_yet_is_presented_once_it_is() {
    let (id, key) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id,
        running.certs.clone(),
        config(&ca, false, None),
    );
    let t = now();
    tapp.install(ca.ca.issue(&[NAME], &key, t + 2, t + 86400));
    d.check().await;
    assert!(running.certs.ca().is_none(), "not valid yet");
    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
    d.check().await;
    assert!(running.certs.ca().is_some(), "judged again, and valid now");
}

#[tokio::test]
async fn a_certificate_the_ca_issues_that_cannot_be_presented_is_not_ordered_again_soon() {
    let (id, _) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    // A CA whose root is not trusted here: what it issues fails the chain check.
    let mut untrusted = config(&ca, true, None);
    untrusted.roots = Arc::new(tapp_common::domain_cert::roots("").unwrap());
    let mut d = Domains::new(tapp, APP.into(), id, running.certs.clone(), untrusted);
    d.check().await;
    assert!(running.certs.ca().is_none());
    d.check().await;
    assert_eq!(
        ca.state.lock().unwrap().orders_placed,
        1,
        "another order would only throw another away"
    );
}

#[tokio::test]
async fn a_restart_presents_the_cached_certificate_at_once_unless_the_key_changed() {
    let (id, key) = identity("kms");
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fullchain.pem");
    let t = now();
    std::fs::write(&cache, ca.issue(&[NAME], &key, t - 60, t + 86400)).unwrap();
    let acme = AcmeCa {
        url: String::new(),
        ca,
        state: Mutex::default(),
        validate_at: Mutex::new("127.0.0.1:1".parse().unwrap()),
    };

    let tapp = Arc::new(FakeTapp::default());
    let certs = Certs::new(&id, vec![NAME.into()]).unwrap();
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id,
        certs.clone(),
        config(&acme, false, Some(cache.clone())),
    );
    d.load_cache();
    assert!(certs.ca().is_some(), "presented before the first handshake");

    // A local key is new after a reboot: the cached certificate is not for it.
    let (new_id, _) = identity("local");
    let certs = Certs::new(&new_id, vec![NAME.into()]).unwrap();
    let mut d = Domains::new(
        tapp,
        APP.into(),
        new_id,
        certs.clone(),
        config(&acme, false, Some(cache)),
    );
    d.load_cache();
    assert!(certs.ca().is_none());
}

#[tokio::test]
async fn a_throwaway_account_is_not_registered_until_an_order_needs_it() {
    let (id, key) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fullchain.pem");
    let t = now();
    std::fs::write(&cache, ca.ca.issue(&[NAME], &key, t - 60, t + 86400)).unwrap();
    let mut d = Domains::new(
        tapp,
        APP.into(),
        id,
        running.certs.clone(),
        config(&ca, true, Some(cache)),
    );
    d.load_cache();
    d.check().await;
    assert!(running.certs.ca().is_some());
    assert!(
        ca.state.lock().unwrap().accounts.is_empty(),
        "nothing to order, no account"
    );
}

#[test]
fn the_acme_alpn_comes_first_so_a_client_offering_it_never_gets_the_app() {
    assert_eq!(serve::ALPN_WITH_ACME[0], ACME_TLS_ALPN);
    assert_eq!(serve::ALPN_WITH_ACME[1..], *serve::ALPN);
}

/// An installation due for renewal already, taken up and then replaced by an order: what a
/// restart must not bring back. Returns the task, the installation and the order.
async fn installed_then_renewed(
    tapp: &Arc<FakeTapp>,
    running: &Running,
    ca: &AcmeCa,
    id: &TlsIdentity,
    key: &rcgen::KeyPair,
    cache: Option<std::path::PathBuf>,
) -> (Domains, String, DomainCert) {
    let t = now();
    let installed = ca.ca.issue(&[NAME], key, t - 3000, t + 600);
    tapp.install(installed.clone());
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id.clone(),
        running.certs.clone(),
        config(ca, true, cache),
    );
    d.check().await;
    let ordered = running.certs.ca().expect("ordered");
    assert_ne!(ordered, DomainCert::parse(&installed).unwrap());
    assert_eq!(ca.state.lock().unwrap().orders_placed, 1);
    (d, installed, ordered)
}

#[tokio::test]
async fn an_installation_replaced_since_does_not_come_back_after_a_restart() {
    let (id, key) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("fullchain.pem");
    let (_, _, ordered) =
        installed_then_renewed(&tapp, &running, &ca, &id, &key, Some(cache.clone())).await;

    // app-tls restarts; tapp-server, still up, still holds the installation.
    let restarted = app_tls(&id, tapp.clone()).await;
    let mut d = Domains::new(
        tapp.clone(),
        APP.into(),
        id,
        restarted.certs.clone(),
        config(&ca, true, Some(cache)),
    );
    d.load_cache();
    d.check().await;
    assert_eq!(
        restarted.certs.ca(),
        Some(ordered),
        "the installation replaced since stays replaced"
    );
    assert_eq!(
        ca.state.lock().unwrap().orders_placed,
        1,
        "and nothing is ordered again"
    );
}

#[tokio::test]
async fn installing_the_same_certificate_again_is_taken_up_again() {
    let (id, key) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let (mut d, installed, _) = installed_then_renewed(&tapp, &running, &ca, &id, &key, None).await;

    // The owner goes back to it, say after the ordered one was revoked. (It is due for
    // renewal, and the order that follows fails here, so it stays presented.)
    *ca.validate_at.lock().unwrap() = "127.0.0.1:1".parse().unwrap();
    tapp.install(installed.clone());
    d.check().await;
    assert_eq!(
        running.certs.ca(),
        Some(DomainCert::parse(&installed).unwrap())
    );
}

#[tokio::test]
async fn a_certificate_issued_not_valid_yet_here_is_waited_for_not_thrown_away() {
    // A CA that does not backdate, and a clock here a moment behind its.
    let (id, _) = identity("local");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    ca.state.lock().unwrap().not_before_in = Some(2);
    let mut d = Domains::new(
        tapp,
        APP.into(),
        id,
        running.certs.clone(),
        config(&ca, true, None),
    );
    d.check().await;
    assert!(running.certs.ca().is_some(), "presented once valid");
    assert_eq!(ca.state.lock().unwrap().orders_placed, 1);
}

#[tokio::test]
async fn a_kms_app_refuses_an_account_key_of_the_operator_s() {
    // CAA naming the account would no longer mean only this app's TEEs.
    let (id, _) = identity("kms");
    let tapp = Arc::new(FakeTapp::default());
    let running = app_tls(&id, tapp.clone()).await;
    let ca = AcmeCa::start(running.addr).await;
    let mut operator_s = config(&ca, true, None);
    operator_s.acme.as_mut().unwrap().account_key =
        Some(rcgen::KeyPair::generate().unwrap().serialize_pem());
    let mut d = Domains::new(tapp, APP.into(), id, running.certs.clone(), operator_s);
    d.check().await;
    assert!(ca.state.lock().unwrap().accounts.is_empty());
    assert!(running.certs.ca().is_none());
}
