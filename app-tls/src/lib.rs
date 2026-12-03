//! app-tls: TLS for an app on tapp.
//!
//! Two modes, one image (the successor of the `tls-init` sidecar):
//!
//! - **`get-app-tls-cert`** ([`cert`]) fetches the app's attested key and certificate into
//!   files and exits, for an unmodified TLS server (nginx, envoy) to read. The evidence then
//!   commits to the key, so a client can tell the key is held in this TEE — but not that the
//!   TEE is the other end of its connection: whoever has a copy of the key can relay.
//! - **`serve`** terminates TLS 1.3 itself, in front of the app ([`serve`]: connections and
//!   their limits), and serves evidence bound to the very connection it is asked on
//!   ([`proxy`], at [`EVIDENCE_PATH`]). A client that finds its own exporter in that evidence
//!   knows its connection ends in this TEE, and keeps using it for the app. Everything else
//!   is forwarded to the app ([`upstream`]).
//!
//! In `serve`, app-tls also presents a CA's certificate for the app's own domain names
//! ([`domain`]): one it orders itself by ACME ([`acme`]), or one the owner installs; either
//! is replaced without a restart ([`certs`]).
//!
//! What app-tls needs from tapp-server is behind [`tapp::Tapp`]: the Unix socket in a
//! deployment, anything else in a test.
//!
//! [`EVIDENCE_PATH`]: tapp_common::bound_tls::EVIDENCE_PATH

pub mod acme;
pub mod cert;
pub mod certs;
pub mod clients;
pub mod domain;
mod liveness;
pub mod proxy;
pub mod serve;
pub mod tapp;
pub mod upstream;

/// The error type of bodies passed through: the app's, or one app-tls wrote itself.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Every response app-tls sends, whether it wrote it or relayed the app's.
pub type Body = http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, BoxError>;

/// A body app-tls writes itself.
pub fn full(b: impl Into<bytes::Bytes>) -> Body {
    use http_body_util::BodyExt;
    http_body_util::Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}
