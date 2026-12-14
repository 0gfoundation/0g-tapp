//! Connection-bound evidence: evidence that names the TLS connection it was fetched over.
//!
//! A TLS public key in evidence says the TEE holds that key. It does not say the TEE is the
//! other end of a given connection: whoever has a copy of the key completes the handshake as
//! well, and can relay a caller's challenge to the genuine TEE and hand back its fresh
//! evidence (CVE-2026-112377 is this, for attested TLS that binds a key and a nonce only).
//! The TLS 1.3 exporter (RFC 8446 §7.5) is what tells the two apart. Both ends of one
//! connection derive the same value from its handshake, nobody else can — the private key only
//! signs the handshake — and a relay holds two connections, so two different values.
//!
//! So: the server puts the exporter of the connection a request arrived on into the evidence
//! it returns; the client compares it with its own and, on a match, keeps using that same
//! connection. The pieces, by side of the wire:
//!
//! - [`server`] accepts TLS 1.3 connections and hands each one over with its exporter
//!   (tapp-server's :50052 listener; app-tls in front of an app).
//! - [`client`] dials exactly one TLS 1.3 connection and knows its exporter. [`grpc`] and
//!   [`http`] put a protocol on that one connection and never dial another, because a new
//!   connection has a new exporter that nothing has attested.
//! - [`exporter_for_evidence`] decides which exporter, if any, a `GetEvidence` request may
//!   put into evidence, from how the request reached tapp-server.
//!
//! The exporter says the connection ends in the TEE that produced the evidence; it does not
//! say which TEE that is. The key does: a client pins the TEE it means ([`Peer::Pinned`]), and
//! the evidence has to attest the very key the connection was made with ([`Connection`]).
//! Checking a binding — exporter, app and key — is `verify::ConnectionBinding`.

pub mod client;
pub mod clients;
pub mod grpc;
pub mod http;
pub mod server;

use rustls::Error as TlsError;

/// The label both ends of a connection derive the exporter under (RFC 8446 §7.5, RFC 5705).
/// Private-use labels begin with "EXPERIMENTAL" (RFC 5705 §4); a label of our own keeps this
/// value apart from any other exporter the same connection feeds into something else.
pub const EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL-0g-tapp-evidence";

/// Length of the exporter in bytes. No context value is used.
pub const EXPORTER_LEN: usize = 32;

/// Where app-tls serves evidence bound to the connection the request came over. Requests for
/// it are answered by app-tls and never reach the app.
pub const EVIDENCE_PATH: &str = "/.well-known/tapp-evidence";

/// The query parameter that carries the caller's challenge to [`EVIDENCE_PATH`], hex.
pub const NONCE_PARAM: &str = "nonce";

/// The exporter of one TLS 1.3 connection under [`EXPORTER_LABEL`] — what
/// `RuntimeData::tls_exporter` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Exporter(pub [u8; EXPORTER_LEN]);

impl Exporter {
    /// The exporter of `conn`. Either end of the connection gets the same value.
    ///
    /// Refuses anything but TLS 1.3. In TLS 1.2 an exporter is only as unique as the master
    /// secret, which without the extended-master-secret extension (RFC 7627) a man in the
    /// middle can make two connections share — the triple-handshake attack. TLS 1.3 hashes
    /// the whole handshake into every secret it derives, so there it is unique to the
    /// connection by construction.
    pub fn of<D>(conn: &rustls::ConnectionCommon<D>) -> Result<Self, TlsError> {
        if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(TlsError::General(format!(
                "a connection-bound exporter needs TLS 1.3, this connection is {:?}",
                conn.protocol_version()
            )));
        }
        conn.export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, None)
            .map(Self)
    }

    /// `bytes` as an exporter, if they are [`EXPORTER_LEN`] long.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; EXPORTER_LEN] {
        &self.0
    }

    /// `0x…`, the form `runtime_data` carries.
    pub fn to_hex(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    /// Whether `attested` — as `runtime_data` carries it, with or without `0x` — is this.
    pub fn matches(&self, attested: &str) -> bool {
        crate::report_data::strip_hex(attested).eq_ignore_ascii_case(&hex::encode(self.0))
    }
}

impl std::fmt::Display for Exporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Which peer a client accepts when it dials a bound connection. There is no default: a
/// caller says which it means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Only one holding one of these keys: sha256 of the SubjectPublicKeyInfo, hex, with or
    /// without `0x` (as `pinned_tls`). This is what names the TEE the caller means. An empty
    /// list is refused, never read as "any".
    Pinned(Vec<String>),
    /// Any peer. Only for a caller that learns which TEE it reached from the evidence itself
    /// — `verify-app --endpoint` takes the signer to expect from the chain — never for one
    /// that would act on the connection with nothing but the evidence to go on, since anyone
    /// can run a genuine TEE.
    Any,
}

impl Peer {
    /// `Err` for a pin list that is empty, which would otherwise refuse every peer with a
    /// less useful message at handshake time.
    pub(crate) fn check(&self) -> Result<(), String> {
        match self {
            Self::Pinned(pins) if pins.is_empty() => {
                Err("no TLS key to pin: give the key of the TEE meant, or none at all".into())
            }
            _ => Ok(()),
        }
    }
}

/// What a client knows about one bound connection it made itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connection {
    pub exporter: Exporter,
    /// sha256 of the peer's SubjectPublicKeyInfo, `0x…` — the key the peer proved it holds
    /// in this handshake, in the form `runtime_data.tls_public_key` carries.
    pub peer_key: String,
}

impl Connection {
    /// Whether `attested` — a `runtime_data.tls_public_key`, with or without `0x` — is the
    /// key this connection was made with. An empty one is not.
    pub fn key_is(&self, attested: &str) -> bool {
        let attested = crate::report_data::strip_hex(attested);
        !attested.is_empty()
            && attested.eq_ignore_ascii_case(crate::report_data::strip_hex(&self.peer_key))
    }
}

/// How a `GetEvidence` request reached tapp-server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The Unix socket: a process on the node, such as app-tls in front of an app.
    Socket,
    /// The TLS listener, with the exporter of the connection the request arrived on.
    Tls(Exporter),
    /// Anything else: plaintext TCP.
    Plain,
}

/// Why a `GetEvidence` request's `tls_exporter` was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExporterRefused {
    /// Supplied over the network. Over the TLS listener the evidence names the connection
    /// the request came over; over plaintext it names none. Taking a value from the caller
    /// there would let anyone have the node vouch for a connection of their choosing.
    #[error(
        "tls_exporter is accepted only over the tapp Unix socket — over the TLS listener the \
         evidence names the connection it was requested on"
    )]
    NotOverSocket,
    /// Supplied for the node's own evidence. That evidence authorises management of the node
    /// (`tapp-cli --attest-connection`), so it names only connections the node terminated
    /// itself, never one a local process says it did.
    #[error(
        "a supplied tls_exporter needs an app_id: the node's own evidence names only \
         connections to the node's TLS listener"
    )]
    NodeEvidence,
    #[error("tls_exporter must be {EXPORTER_LEN} bytes, got {0}")]
    Length(usize),
}

/// The exporter a `GetEvidence` request's evidence names, if any.
///
/// - Over the TLS listener: the exporter of that connection, and the request may not offer
///   its own.
/// - Over the Unix socket: the one the request supplies, for an app's evidence only. That is
///   how a TLS terminator in front of an app (app-tls) binds the app's evidence to a
///   connection tapp-server never sees. Whoever can reach the socket can name any connection
///   for any app; the socket is already trusted that far, since it hands out every app's TLS
///   key (`GetAppTlsCert`).
/// - Over plaintext: none.
pub fn exporter_for_evidence(
    transport: Transport,
    app_id: &str,
    supplied: &[u8],
) -> Result<Option<Exporter>, ExporterRefused> {
    match transport {
        Transport::Tls(own) if supplied.is_empty() => Ok(Some(own)),
        Transport::Plain if supplied.is_empty() => Ok(None),
        Transport::Tls(_) | Transport::Plain => Err(ExporterRefused::NotOverSocket),
        Transport::Socket if supplied.is_empty() => Ok(None),
        Transport::Socket if app_id.is_empty() => Err(ExporterRefused::NodeEvidence),
        Transport::Socket => Exporter::from_slice(supplied)
            .map(Some)
            .ok_or(ExporterRefused::Length(supplied.len())),
    }
}

/// The `runtime_data.tls_exporter` of `evidence` (a `GetEvidence` evidence blob), unverified.
///
/// For diagnosis by whoever relays evidence (app-tls checks tapp-server honoured the exporter
/// it asked for, rather than hand on evidence that cannot pass). It reads; it checks nothing —
/// not the quote, not that `runtime_data` hashes to its report_data. A verifier uses
/// `verify`, never this.
pub fn evidence_exporter(evidence: &[u8]) -> Option<String> {
    use base64::Engine;
    let v: serde_json::Value = serde_json::from_slice(evidence).ok()?;
    let rd = v.get(crate::report_data::EVIDENCE_FIELD)?.as_str()?;
    let rd = base64::engine::general_purpose::STANDARD.decode(rd).ok()?;
    let rd: serde_json::Value = serde_json::from_slice(&rd).ok()?;
    Some(rd.get("tls_exporter")?.as_str()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: Exporter = Exporter([7; EXPORTER_LEN]);
    const OFFERED: [u8; EXPORTER_LEN] = [9; EXPORTER_LEN];

    #[test]
    fn the_tls_listener_names_its_own_connection_and_takes_none_from_the_caller() {
        assert_eq!(
            exporter_for_evidence(Transport::Tls(OWN), "", &[]),
            Ok(Some(OWN))
        );
        assert_eq!(
            exporter_for_evidence(Transport::Tls(OWN), "app", &[]),
            Ok(Some(OWN))
        );
        assert_eq!(
            exporter_for_evidence(Transport::Tls(OWN), "app", &OFFERED),
            Err(ExporterRefused::NotOverSocket),
            "a remote caller must not choose the connection the node vouches for"
        );
    }

    #[test]
    fn plaintext_names_no_connection_and_takes_none_from_the_caller() {
        assert_eq!(
            exporter_for_evidence(Transport::Plain, "app", &[]),
            Ok(None)
        );
        assert_eq!(
            exporter_for_evidence(Transport::Plain, "app", &OFFERED),
            Err(ExporterRefused::NotOverSocket)
        );
    }

    #[test]
    fn the_socket_may_name_a_connection_for_an_app_but_never_for_the_node() {
        assert_eq!(
            exporter_for_evidence(Transport::Socket, "app", &[]),
            Ok(None)
        );
        assert_eq!(
            exporter_for_evidence(Transport::Socket, "app", &OFFERED),
            Ok(Some(Exporter(OFFERED)))
        );
        assert_eq!(
            exporter_for_evidence(Transport::Socket, "", &OFFERED),
            Err(ExporterRefused::NodeEvidence),
            "a local process must not be able to pass itself off as the node's TLS listener"
        );
        assert_eq!(
            exporter_for_evidence(Transport::Socket, "app", &OFFERED[..31]),
            Err(ExporterRefused::Length(31))
        );
    }

    #[test]
    fn an_exporter_matches_its_hex_however_it_is_written() {
        let e = Exporter([0xab; EXPORTER_LEN]);
        assert!(e.matches(&e.to_hex()));
        assert!(e.matches(&"AB".repeat(EXPORTER_LEN)));
        assert!(!e.matches(&"ac".repeat(EXPORTER_LEN)));
        assert!(!e.matches(""));
    }

    #[test]
    fn evidence_exporter_reads_runtime_data_and_nothing_else() {
        use base64::Engine;
        let rd = format!(
            r#"{{"app_id":"a","signer":"0x00","tls_exporter":"{}"}}"#,
            OWN
        );
        let mut ev = serde_json::Map::new();
        ev.insert("quote".into(), "".into());
        ev.insert(
            crate::report_data::EVIDENCE_FIELD.into(),
            base64::engine::general_purpose::STANDARD.encode(rd).into(),
        );
        let ev = serde_json::to_vec(&ev).unwrap();
        assert_eq!(evidence_exporter(&ev), Some(OWN.to_hex()));
        assert_eq!(evidence_exporter(b"{}"), None);
        assert_eq!(evidence_exporter(b"not json"), None);
    }
}
