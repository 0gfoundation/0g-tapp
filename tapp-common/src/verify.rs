//! End-to-end app verification: on-chain registry → fetch evidence per node →
//! CoCo-AS quote verification → reconcile evidence against on-chain values.
//!
//! This is the Rust core of the verification flow (port of docs/verify_app.py);
//! `tapp-cli verify-app` is a thin wrapper. Intended to be extracted into the SDK.

use anyhow::{anyhow, Result};
use base64::Engine;
use std::collections::{HashMap, HashSet};

use crate::bound_tls::grpc::{bound_grpc_channel, BoundChannel};
use crate::bound_tls::http::BoundHttp;
use crate::bound_tls::{Connection, Peer};
use crate::onchain;
use crate::proto::{tapp_service_client::TappServiceClient, GetEvidenceRequest};

use crate::as_proto::attestation_service_client::AttestationServiceClient;
use crate::as_proto::{AttestationRequest, IndividualAttestationRequest};

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const B64URL: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Per-node verification result.
pub struct NodeVerdict {
    pub signer: String, // on-chain signer (0x…)
    pub tee_url: String,
    pub reachable: bool,
    pub ear_status: String, // affirming | warning | contraindicated | -
    pub tcb_status: String,
    pub advisories: usize,
    pub signer_ok: bool,  // report_data binds the on-chain signer
    /// The AS verified the quote: its signature chain leads to Intel. Until then nothing
    /// in the evidence is anything more than a claim.
    pub quote_ok: bool,
    /// sha256 of the TLS public key the quote vouches for, `0x…`. Empty when the app has
    /// no TLS key. A client that compares this against the certificate it was served
    /// during a handshake learns the peer holds a key attested inside this TEE — which is
    /// the whole of layer-1 verification, and needs no CA.
    pub tls_public_key: String,
    pub identity: crate::identity_verify::IdentityVerification,
    /// The KMS keys the app took on this node, as runtime_data lists them. Believe them
    /// only when [`NodeVerdict::kms_keys_attested`] holds; see
    /// [`AppVerdict::kms_key_conflicts`] for the check across nodes.
    pub kms_keys: Vec<crate::report_data::KmsKey>,
    /// Keys the event log says the app took this boot that runtime_data does not list: a
    /// tapp-server that could not read the log back when it started. Compared like the
    /// listed ones. Empty unless the event log replays.
    pub kms_keys_logged_only: Vec<crate::report_data::KmsKey>,
    /// How many of the keys (listed or logged only) have no `get_secret_resource` event
    /// saying the KMS answered over a connection checked against attestation: taken with
    /// no verifier, or from a node reached over plain http. Their address could have been
    /// substituted.
    pub kms_keys_unchecked: usize,
    /// Listed keys that no event of this app names: another app's keys, which fails the
    /// node. See `KeysInLog::unrecorded`.
    pub kms_keys_unrecorded: usize,
    pub compose_ok: bool, // start_app compose == node effective compose
    pub volumes_ok: bool,
    pub image_ok: bool,
    pub boot_executables: Option<i64>, // AR4SI executables claim (3 = boot chain matched policy)
    /// Boot-chain component digests from the eventlog (printed when no policy selected).
    pub boot_measurements: Vec<(String, String)>,
    /// claim_config owner from event log:
    ///   Some(Ok(addr))  = found and matches on-chain app owner
    ///   Some(Err(addr)) = found but mismatches (addr is what the event says)
    ///   None            = no claim_config event found in event log
    pub owner_claim: Option<Result<String, String>>,
    /// Trust anchors in force per the event log. Reported rather than judged: which verifier
    /// a node believes is the operator's decision, but it is measured, so it is auditable —
    /// and a node with none configured cannot check KMS node identity at all.
    pub trust_anchors: Option<TrustAnchors>,
    /// Whether the quote echoed the challenge sent for it: `Some(false)` means it was
    /// produced for some other request, `None` that the server predates the field.
    pub fresh: Option<bool>,
    /// The relay the evidence came through, when the node did not answer directly.
    pub relayed_by: Option<String>,
    /// The AS replayed the event log and every entry hashes to what was extended — the
    /// condition for believing anything read from it (start_app, claim_config).
    pub replay_ok: bool,
    /// The boot chain against the published reference values.
    pub boot_chain: crate::refvalues::BootChain,
    /// The TD's DEBUG attribute, from the AS token.
    pub td_debug: Option<bool>,
    /// A restarted tapp-server took over state for this app (`apps_resumed`) that is neither
    /// the latest state this boot measured for it nor the one before: its state file was
    /// written by something else. See `eventlog_app_resumed_differently`.
    pub app_resumed_differently: bool,
    /// Whether the evidence names the connection it was fetched over. Checked only by
    /// [`verify_app_endpoint`]; `NotChecked` for evidence fetched any other way.
    pub connection: ConnectionBinding,
    /// How far the AS that judged the quote is trusted ([`AsCheck::trust`]).
    pub as_trust: AsTrust,
    pub note: String,
}

impl NodeVerdict {
    /// A node known only by its signer: nothing fetched, nothing checked.
    fn unreached(signer: String) -> Self {
        Self {
            signer,
            tee_url: String::new(),
            reachable: false,
            ear_status: "-".to_string(),
            tcb_status: "-".to_string(),
            advisories: 0,
            signer_ok: false,
            quote_ok: false,
            tls_public_key: String::new(),
            identity: Default::default(),
            kms_keys: Vec::new(),
            kms_keys_logged_only: Vec::new(),
            kms_keys_unchecked: 0,
            kms_keys_unrecorded: 0,
            compose_ok: false,
            volumes_ok: false,
            image_ok: false,
            boot_executables: None,
            boot_measurements: Vec::new(),
            owner_claim: None,
            trust_anchors: None,
            fresh: None,
            relayed_by: None,
            replay_ok: false,
            boot_chain: crate::refvalues::BootChain::NotChecked,
            td_debug: None,
            app_resumed_differently: false,
            connection: ConnectionBinding::NotChecked,
            as_trust: AsTrust::Unauthenticated,
            note: String::new(),
        }
    }

    pub fn platform(&self) -> Platform {
        platform(&self.tcb_status, self.td_debug)
    }

    /// Why the connection the evidence came over cannot be taken to end in a registered node
    /// of the app, running what the registry records for it on a published image — or `None`
    /// when it can, and then anything sent on that same connection reaches that node and
    /// nothing else.
    ///
    /// Everything that fails the node in `verify-app` fails this too, so a caller that gates
    /// on it accepts no less than the CLI does.
    pub fn connection_unattested(&self) -> Option<&'static str> {
        if let Some(problem) = self.connection.problem() {
            return Some(problem);
        }
        if !self.as_trust.vouches() {
            return Some(AS_UNAUTHENTICATED);
        }
        if !self.quote_ok {
            return Some("the AS did not verify the quote");
        }
        if !self.reconciled() {
            return Some("what answers does not reconcile with the app's on-chain registration");
        }
        if matches!(self.owner_claim, Some(Err(_))) {
            return Some("the node was claimed by someone other than the app's on-chain owner");
        }
        if let Some(fails) = evidence_fails(
            &self.identity,
            self.kms_keys_unrecorded,
            !self.kms_key_conflicts().is_empty(),
            self.trust_anchors.as_ref(),
        ) {
            return Some(fails);
        }
        if matches!(self.boot_chain, crate::refvalues::BootChain::NotChecked) {
            return Some("boot reference values were not checked");
        }
        unattested_by(self.replay_ok, &self.platform(), &self.boot_chain)
    }

    pub fn connection_attested(&self) -> bool {
        self.connection_unattested().is_none()
    }

    /// A quote that echoes some other challenge is never accepted. Through a relay,
    /// freshness must also be PROVEN: replaying an old, genuine quote is the one thing
    /// a relay can do, and the echoed challenge is the only thing that rules it out.
    pub fn reconciled(&self) -> bool {
        self.signer_ok
            && self.compose_ok
            && self.volumes_ok
            && self.image_ok
            && self.replay_ok
            && self.fresh != Some(false)
            && (self.relayed_by.is_none() || self.fresh == Some(true))
            && !self.app_resumed_differently
    }

    /// Why this node's KMS keys cannot be believed, or `None` when they can: the AS
    /// verified the quote, the quote names the registered signer and was made for this
    /// request with a matching challenge, the event log replays, the platform passes,
    /// and the image is a published production one (or could not be checked). Everything
    /// but a dev image fails the node on its own; what such a node lists is neither shown
    /// as attested nor compared with the other nodes'.
    ///
    /// Believable is not the same as trustworthy: the keys are what the KMS cluster this
    /// node trusted gave it, and that is the owner's setting (`kms_keys_unchecked`).
    pub fn kms_keys_unattested(&self) -> Option<&'static str> {
        if !self.quote_ok {
            return Some("the AS did not verify the quote");
        }
        if !self.signer_ok {
            return Some("the quote does not name this node's signer");
        }
        if self.fresh != Some(true) {
            return Some("the quote is not proven to be made for this request");
        }
        unattested_by(self.replay_ok, &self.platform(), &self.boot_chain)
    }

    pub fn kms_keys_attested(&self) -> bool {
        self.kms_keys_unattested().is_none()
    }

    pub fn identity_unattested(&self) -> Option<&'static str> {
        if !self.identity.present { return Some("no typed identity metadata"); }
        if self.identity.error.is_some() { return Some("typed identity metadata is invalid"); }
        if self.fresh != Some(true) { return Some("typed identities require a matching quote challenge"); }
        if let Some(reason) = self.kms_keys_unattested() { return Some(reason); }
        if matches!(self.boot_chain, crate::refvalues::BootChain::NotChecked) {
            return Some("boot reference values were not checked");
        }
        if !self.reconciled() { return Some("app workload measurements do not reconcile with the registry"); }
        None
    }

    pub fn identity_attested(&self) -> bool { self.identity_unattested().is_none() }

    /// One node can disagree with itself: two keys for one material.
    pub fn kms_key_conflicts(&self) -> Vec<KmsKeyConflict> {
        if !self.kms_keys_attested() {
            return Vec::new();
        }
        kms_key_conflicts([(
            self.signer.as_str(),
            self.kms_keys
                .iter()
                .chain(&self.kms_keys_logged_only)
                .collect(),
        )])
    }
}

/// Why a verdict from an unpinned AS attests nothing.
const AS_UNAUTHENTICATED: &str =
    "the AS is neither pinned nor on this machine: its verdict could come from anyone on the \
     path to it, which is enough to look at but not to send anything on";

/// The checks [`NodeVerdict::kms_keys_unattested`] and the direct-mode one share.
fn unattested_by(
    replay_ok: bool,
    platform: &Platform,
    boot_chain: &crate::refvalues::BootChain,
) -> Option<&'static str> {
    if !replay_ok {
        return Some("the event log does not replay");
    }
    if matches!(platform, Platform::Fail(_)) {
        return Some("the platform fails (DEBUG on, or a revoked TCB)");
    }
    match boot_chain {
        crate::refvalues::BootChain::Unknown { .. } => Some("the image is not a published one"),
        // Its operator has a shell in the TD, so the quote vouches for anything.
        crate::refvalues::BootChain::Matched(label) if crate::refvalues::is_dev_image(label) => {
            Some("a dev image, whose operator has a shell in the TD")
        }
        _ => None,
    }
}

/// The materials for which more than one key is attested among `holders`: each node's
/// signer and the keys it can be believed about.
///
/// The KMS derives one key per (app_id, material), so every node that took a material
/// must name the same address for it, and a node names at most one. Two addresses mean a
/// node got a key from somewhere else: another KMS cluster, or an answer substituted on
/// the way. Which one is the odd one out the evidence cannot say.
pub fn kms_key_conflicts<'a>(
    holders: impl IntoIterator<Item = (&'a str, Vec<&'a crate::report_data::KmsKey>)>,
) -> Vec<KmsKeyConflict> {
    let mut by_material: std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, Vec<String>>> =
        Default::default();
    for (signer, keys) in holders {
        // Entries are in the one form tapp-server writes (read_kms_keys and
        // eventlog_kms_keys drop the rest), so plain string comparison is exact.
        for k in keys {
            let signers = by_material
                .entry(k.material.as_str())
                .or_default()
                .entry(k.address.as_str())
                .or_default();
            if !signers.iter().any(|s| s == signer) {
                signers.push(signer.to_string());
            }
        }
    }
    by_material
        .into_iter()
        .filter(|(_, addresses)| addresses.len() > 1)
        .map(|(material, addresses)| KmsKeyConflict {
            material: material.to_string(),
            addresses: addresses
                .into_iter()
                .map(|(address, signers)| (address.to_string(), signers))
                .collect(),
        })
        .collect()
}

/// What a node's event log says about the keys its runtime_data lists, for `app_id`.
struct KeysInLog {
    /// Keys only the log names.
    logged_only: Vec<crate::report_data::KmsKey>,
    /// Of all the keys, those whose events never say the KMS was checked against
    /// attestation.
    unchecked: usize,
    /// Listed keys that no event of this app names. tapp-server lists a key only once its
    /// event is written, so in evidence whose log replays this cannot happen honestly:
    /// runtime_data carries no app_id, and such a key is another app's.
    unrecorded: usize,
}

/// `None` when the log cannot be read.
fn kms_keys_from_log(
    cc_eventlog_b64: &str,
    app_id: &str,
    listed: &[crate::report_data::KmsKey],
) -> Option<KeysInLog> {
    let logged: HashMap<(String, String), LoggedKmsKey> = eventlog_kms_keys(cc_eventlog_b64)
        .ok()?
        .into_iter()
        .filter(|l| l.app_id == app_id)
        .map(|l| ((l.key.material.clone(), l.key.address.clone()), l))
        .collect();
    let checked = |k: &crate::report_data::KmsKey| {
        logged
            .get(&(k.material.clone(), k.address.clone()))
            .is_some_and(|l| l.checked)
    };
    let listed_set: HashSet<(&str, &str)> =
        listed.iter().map(|k| (k.material.as_str(), k.address.as_str())).collect();
    let mut logged_only: Vec<_> = logged
        .values()
        .filter(|l| !listed_set.contains(&(l.key.material.as_str(), l.key.address.as_str())))
        .map(|l| l.key.clone())
        .collect();
    logged_only.sort_by(|a, b| (&a.material, &a.address).cmp(&(&b.material, &b.address)));
    let in_log = |k: &crate::report_data::KmsKey| {
        logged.contains_key(&(k.material.clone(), k.address.clone()))
    };
    let unrecorded = listed.iter().filter(|k| !in_log(k)).count();
    let unchecked = listed
        .iter()
        .chain(logged_only.iter())
        .filter(|k| in_log(k) && !checked(k))
        .count();
    Some(KeysInLog {
        logged_only,
        unchecked,
        unrecorded,
    })
}

pub struct AppVerdict {
    pub app_id: String,
    pub nodes: Vec<NodeVerdict>,
}

/// A material for which the nodes of an app attest more than one key.
#[derive(Debug, PartialEq, Eq)]
pub struct KmsKeyConflict {
    pub material: String,
    /// Each address attested for the material, with the signers of the nodes attesting it.
    pub addresses: Vec<(String, Vec<String>)>,
}

impl AppVerdict {
    /// The materials for which more than one key is attested across this app's nodes (see
    /// [`kms_key_conflicts`]): a finding about the app rather than about a node.
    ///
    /// Only nodes whose keys are attested count ([`NodeVerdict::kms_keys_attested`]), with
    /// what runtime_data lists and what only the event log names. The others fail on their
    /// own (or run a dev image), and nothing they say about their keys can be believed.
    pub fn kms_key_conflicts(&self) -> Vec<KmsKeyConflict> {
        kms_key_conflicts(self.nodes.iter().filter(|n| n.kms_keys_attested()).map(|n| {
            (
                n.signer.as_str(),
                n.kms_keys.iter().chain(&n.kms_keys_logged_only).collect(),
            )
        }))
    }
}

struct StartAppMeasure {
    compose_hash: String,                  // hex
    volumes_hash: HashMap<String, String>, // file -> hex (empty for legacy string format)
    image_hash: HashMap<String, String>,   // service -> "sha256:…"
}

/// What a quote's `report_data` commits to, read in whichever era applies.
struct Attested {
    /// The signer the quote names, `0x…`. Empty if it could not be read.
    signer: String,
    /// sha256 of the app's TLS public key, `0x…`, empty when the app has no TLS key yet.
    /// A client compares this against the key it was handed during a handshake.
    tls_public_key: String,
    /// The connection exporter the evidence names, `0x…`; empty when it names none.
    tls_exporter: String,
    /// The app the evidence is for, as `runtime_data` names it (`""`: the node's own).
    /// `None` when there is no `runtime_data` to read it from.
    app_id: Option<String>,
    identity: crate::identity_verify::IdentityVerification,
    /// The KMS keys listed, those in the form tapp-server writes (`read_kms_keys`).
    kms_keys: Vec<crate::report_data::KmsKey>,
    /// `None` when no challenge was sent or the server predates the field, so a caller
    /// that does not care about freshness is never reported as failing.
    fresh: Option<bool>,
    /// False means the old signer-only `report_data`, which carries no challenge at all.
    structured: bool,
    note: String,
}

// Keep new metadata errors independent from the legacy signer parser.
#[derive(serde::Deserialize)]
struct LegacyRuntimeIdentity {
    signer: String,
    #[serde(default)]
    tls_public_key: String,
    #[serde(default)]
    tls_exporter: String,
    #[serde(default)]
    nonce: String,
}

impl Attested {
    /// True when `signer` is the address the caller expected.
    fn is(&self, expected: &[u8]) -> bool {
        crate::report_data::strip_hex(&self.signer).eq_ignore_ascii_case(&hex::encode(expected))
    }
}

/// Read the signer, and the challenge if there is one, out of a quote.
///
/// Which era applies is decided by whether the evidence carries a `runtime_data` field —
/// never guessed from the bytes:
///
/// - **With it**, `report_data` is `sha512(runtime_data)`. Recompute from the bytes as
///   received (never re-serialise) and read the fields out of the structure. Confirming
///   the challenge came back is the only way to tell a fresh quote from a replayed one.
/// - **Without it**, `report_data` is the bare 20-byte address. Take the leading 20
///   bytes — that is where every server that produced this format put it.
fn read_report_data(evidence: &serde_json::Value, quote_b64: &str, nonce: &[u8], app_id: &str) -> Attested {
    let mut a = Attested {
        signer: String::new(),
        tls_public_key: String::new(),
        tls_exporter: String::new(),
        app_id: None,
        identity: Default::default(),
        kms_keys: Vec::new(),
        fresh: None,
        structured: false,
        note: String::new(),
    };

    let rd = match quote_report_data(quote_b64) {
        Ok(rd) => rd,
        Err(e) => {
            a.note = format!("quote parse failed: {}; ", e);
            return a;
        }
    };

    // A quote whose report_data binds runtime_data the evidence does not carry, or carries
    // in a form that does not hash to it, is not an older server's: something removed or
    // changed it on the way. Nothing in it is read, and it is not taken as made for this
    // request — an older server's quote is, at most, unproven.
    let unbound = |mut a: Attested, why: String| {
        a.note = why;
        if !nonce.is_empty() {
            a.fresh = Some(false);
        }
        a
    };
    let Some(runtime_data) = evidence.get(crate::report_data::EVIDENCE_FIELD) else {
        // Before runtime_data, report_data was the signer, zero-padded.
        if rd[20..].iter().any(|b| *b != 0) {
            return unbound(
                a,
                "the quote's report_data binds runtime_data the evidence does not carry; ".into(),
            );
        }
        a.signer = format!("0x{}", hex::encode(&rd[..20]));
        if !nonce.is_empty() {
            a.note = "server predates the challenge field, freshness unproven; ".to_string();
        }
        return a;
    };
    a.structured = true;
    let Some(rdata_b64) = runtime_data.as_str() else {
        return unbound(
            a,
            "runtime_data is present but is not a base64 string; ".into(),
        );
    };

    let bytes = match B64.decode(rdata_b64) {
        Ok(b) => b,
        Err(e) => return unbound(a, format!("runtime_data b64: {}; ", e)),
    };
    if crate::report_data::report_data_of(&bytes) != rd {
        return unbound(
            a,
            "runtime_data does not hash to the quote's report_data; ".to_string(),
        );
    }
    let parsed: LegacyRuntimeIdentity = match serde_json::from_slice(&bytes) {
        Ok(p) => p,
        Err(e) => return unbound(a, format!("runtime_data parse: {}; ", e)),
    };

    a.signer = parsed.signer;
    a.tls_public_key = parsed.tls_public_key;
    a.tls_exporter = parsed.tls_exporter;
    // Read on its own, like the typed metadata: a malformed app_id must not cost the signer.
    a.app_id = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("app_id")?.as_str().map(str::to_string));
    a.identity = crate::identity_verify::IdentityVerification::read(&bytes, app_id, &a.signer, &a.tls_public_key);
    if !nonce.is_empty() {
        let echoed = crate::report_data::strip_hex(&parsed.nonce)
            .eq_ignore_ascii_case(&hex::encode(nonce));
        a.fresh = Some(echoed);
        if !echoed {
            a.note =
                "challenge not echoed — this evidence was not produced for this request; "
                    .to_string();
        }
    }
    let read = crate::report_data::read_kms_keys(&bytes);
    a.kms_keys = read.keys;
    if read.dropped > 0 {
        a.note.push_str(&format!(
            "{} kms_keys entr{} ignored ({}); ",
            read.dropped,
            if read.dropped == 1 { "y" } else { "ies" },
            read.reasons.join("; ")
        ));
    }
    a
}

/// report_data (64 bytes) from a TDX quote, header offset resolved by version (v4=48, v5=54).
fn quote_report_data(quote_b64: &str) -> Result<Vec<u8>> {
    let q = B64.decode(quote_b64).map_err(|e| anyhow!("quote b64: {}", e))?;
    if q.len() < 2 {
        return Err(anyhow!("quote too short"));
    }
    let ver = u16::from_le_bytes([q[0], q[1]]);
    let hdr = match ver {
        4 => 48,
        5 => 54,
        v => return Err(anyhow!("unsupported quote version {}", v)),
    };
    let body = q
        .get(hdr..hdr + 584)
        .ok_or_else(|| anyhow!("quote body out of range"))?;
    Ok(body[520..584].to_vec())
}

fn alg_size(alg: u16) -> usize {
    match alg {
        4 => 20,
        0xb => 32,
        0xc => 48,
        0xd => 64,
        _ => 48,
    }
}

/// RTMR3 (48 bytes) from a TDX quote: the same bytes the AS verified.
fn quote_rtmr3(quote_b64: &str) -> Result<Vec<u8>> {
    let q = B64
        .decode(quote_b64)
        .map_err(|e| anyhow!("quote b64: {}", e))?;
    if q.len() < 2 {
        return Err(anyhow!("quote too short"));
    }
    let hdr = match u16::from_le_bytes([q[0], q[1]]) {
        4 => 48,
        5 => 54,
        v => return Err(anyhow!("unsupported quote version {}", v)),
    };
    // rtmr0..3 are body[328..520], report_data body[520..584].
    q.get(hdr + 472..hdr + 520)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow!("quote body out of range"))
}

const EV_NO_ACTION: u32 = 0x3;
const EV_EVENT_TAG: u32 = 0x6;
/// The tagged-event id the attestation agent writes its events under: ASCII "AAEL".
const AAEL_TAGGED_EVENT_ID: u32 = 0x4141454c;
/// The event-log register index of RTMR3, where runtime events are extended (the attestation
/// agent's PCR 17).
const RTMR3_MR_INDEX: u32 = 4;

impl<'a> TcgEvent<'a> {
    /// Whether this event was extended into RTMR3, as the AS replays it: logged under RTMR3's
    /// index (EV_NO_ACTION is never extended).
    fn in_rtmr3(&self) -> bool {
        self.mr == RTMR3_MR_INDEX && self.event_type != EV_NO_ACTION
    }

    /// The text of an event exactly as the attestation agent writes one — `EV_EVENT_TAG`,
    /// tagged AAEL, its size field the text's length, and a SHA-384 digest of its own bytes —
    /// or `None`.
    fn agent_text(&self) -> Option<&'a str> {
        use sha2::{Digest, Sha384};
        if self.event_type != EV_EVENT_TAG || self.data.len() < 8 {
            return None;
        }
        let tag = u32::from_le_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]);
        let size = u32::from_le_bytes([self.data[4], self.data[5], self.data[6], self.data[7]]);
        if tag != AAEL_TAGGED_EVENT_ID || size as usize != self.data.len() - 8 {
            return None;
        }
        if self.sha384 != Some(&Sha384::digest(self.data)[..]) {
            return None;
        }
        std::str::from_utf8(&self.data[8..]).ok()
    }
}
const TPM_ALG_SHA384: u16 = 0xc;

/// One event of a TCG2 (crypto-agile) event log.
struct TcgEvent<'a> {
    mr: u32,
    event_type: u32,
    sha384: Option<&'a [u8]>,
    data: &'a [u8],
}

/// The events of a TCG2 event log after its spec-ID header. The walk ends where the AS's parser
/// ends — at a header whose register index and type are all ones (the attestation agent's end
/// marker) or all zeros — or at the first event that does not fit. What follows is not read.
fn tcg_events(log: &[u8]) -> Vec<TcgEvent<'_>> {
    let u32le = |o: usize| {
        log.get(o..o.checked_add(4)?)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut out = Vec::new();
    // spec-ID event: pcr(4) + type(4) + sha1(20) + size(4) + data
    let Some(ds) = u32le(28) else { return out };
    let mut o = 32usize.saturating_add(ds as usize);
    'events: loop {
        let (Some(mr), Some(et), Some(cnt)) = (u32le(o), u32le(o + 4), u32le(o + 8)) else {
            break;
        };
        if (mr == u32::MAX && et == u32::MAX) || (mr == 0 && et == 0) {
            break;
        }
        let mut p = o + 12;
        let mut sha384 = None;
        for _ in 0..cnt {
            let Some(alg) = log.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) else {
                break 'events;
            };
            let Some(digest) = log.get(p + 2..p + 2 + alg_size(alg)) else {
                break 'events;
            };
            if alg == TPM_ALG_SHA384 {
                sha384 = Some(digest);
            }
            p += 2 + digest.len();
        }
        let Some(dl) = u32le(p) else { break };
        let Some(data) = log.get(p + 4..(p + 4).saturating_add(dl as usize)) else {
            break;
        };
        out.push(TcgEvent {
            mr,
            event_type: et,
            sha384,
            data,
        });
        o = p + 4 + data.len();
    }
    out
}

/// The text of every `tapp.0g.com …` event in RTMR3. [`rtmr3_replays`] holds every RTMR3
/// event to the agent's form (see [`TcgEvent::agent_text`]), so when it passes, none is left
/// out here: an event changed to be skipped — another tag, a digest of something else — fails
/// the replay instead of disappearing from what is read.
fn tapp_texts(log: &[u8]) -> Vec<&str> {
    tcg_events(log)
        .into_iter()
        .filter(TcgEvent::in_rtmr3)
        .filter_map(|e| e.agent_text())
        .filter(|text| text.starts_with("tapp.0g.com "))
        .collect()
}

/// Whether the log's RTMR3 events, replayed, give the RTMR3 the quote states, each of them in
/// the agent's form. Every tapp event this module reads is one of them, so when they do, each
/// was measured and none was left out — whatever any other parser, the AS's included, made of
/// the log's bytes. Without it, bytes the AS did not read (after its end marker, say) could be
/// read here as events, or an event changed to be skipped could vanish.
pub(crate) fn rtmr3_replays(cc_eventlog_b64: &str, quote_b64: &str) -> Result<()> {
    use sha2::{Digest, Sha384};
    let log = B64
        .decode(cc_eventlog_b64)
        .map_err(|e| anyhow!("eventlog b64: {}", e))?;
    let mut rtmr = [0u8; 48];
    for (n, e) in tcg_events(&log)
        .into_iter()
        .filter(TcgEvent::in_rtmr3)
        .enumerate()
    {
        // Every one must be what the agent writes, so that none counted here can be skipped by
        // the readers: changed to be skipped, it fails the replay instead.
        if e.agent_text().is_none() {
            return Err(anyhow!(
                "RTMR3 event {n} in the log is not one the attestation agent wrote, or its data \
                 does not hash to its digest"
            ));
        }
        let digest = e
            .sha384
            .ok_or_else(|| anyhow!("an RTMR3 event in the log has no SHA-384 digest"))?;
        let mut h = Sha384::new();
        h.update(rtmr);
        h.update(digest);
        rtmr.copy_from_slice(&h.finalize());
    }
    let quoted = quote_rtmr3(quote_b64)?;
    if rtmr[..] == quoted[..] {
        Ok(())
    } else {
        Err(anyhow!(
            "the event log does not replay to the quoted RTMR3 ({}… from the log, {}… quoted)",
            hex::encode(&rtmr[..8]),
            hex::encode(&quoted[..8.min(quoted.len())])
        ))
    }
}

/// What `app_id` runs now, as the event log measured it: the state of its last successful
/// `start_app` or `start_service` — each states the app's compose, volumes and every service's
/// image, so a service restarted on another image shows here — or `None` once a successful
/// `stop_app` follows.
fn latest_successful_start(cc_eventlog_b64: &str, app_id: &str) -> Result<Option<StartAppMeasure>> {
    let log = B64
        .decode(cc_eventlog_b64)
        .map_err(|e| anyhow!("eventlog b64: {}", e))?;
    let mut last: Option<StartAppMeasure> = None;
    for text in tapp_texts(&log) {
        let Some((op, payload)) = ["start_app", "start_service", "stop_app"]
            .into_iter()
            .find_map(|op| {
                text.strip_prefix(&format!("tapp.0g.com {op} "))
                    .map(|p| (op, p))
            })
        else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        if v["app_id"].as_str() != Some(app_id) || v["result"].as_str() != Some("success") {
            continue;
        }
        last = (op != "stop_app").then(|| StartAppMeasure {
            compose_hash: v["compose_hash"].as_str().unwrap_or("").to_string(),
            volumes_hash: json_str_map(&v["volumes_hash"]),
            image_hash: json_str_map(&v["image_hash"]),
        });
    }
    Ok(last)
}

/// Parse the cc_eventlog and extract the claimed owner from `claim_config` events.
/// Returns:
///   Ok(Some(owner)) — all claim_config events agree, returns the (normalized) owner
///   Ok(None)        — no claim_config events found
///   Err(msg)        — events found but inconsistent owners
fn eventlog_claim_config_owner(cc_eventlog_b64: &str) -> Result<Option<String>> {
    let log = B64.decode(cc_eventlog_b64).map_err(|e| anyhow!("eventlog b64: {}", e))?;
    let mut owners: Vec<String> = Vec::new();
    let mut claimed = false;
    for text in tapp_texts(&log) {
        // A resumed claim states the owner a restarted process took over: it must be the one
        // claimed, or the state file was changed in between. And there must have been a claim:
        // the state lives on tmpfs, so one this boot's log never made came from somewhere else.
        let resumed = text.strip_prefix("tapp.0g.com claim_resumed ");
        if resumed.is_some() && !claimed {
            return Err(anyhow!(
                "a claim was resumed that this boot's event log never made (claim_resumed before any claim_config)"
            ));
        }
        let config = text.strip_prefix("tapp.0g.com claim_config ");
        claimed |= config.is_some();
        let payload = config.or(resumed);
        if let Some(payload) = payload {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
                if let Some(owner) = v["owner"].as_str() {
                    owners.push(owner.to_lowercase());
                }
            }
        }
    }

    if owners.is_empty() { return Ok(None); }
    let first = owners[0].clone();
    if owners.iter().all(|o| o == &first) {
        Ok(Some(first))
    } else {
        Err(anyhow!("inconsistent claim_config owners: {:?}", owners))
    }
}

/// Every `tapp.0g.com <operation> <json>` event with the given operation, in log order.
///
/// A runtime event log as the attestation agent writes one — the spec-ID header, then each
/// text as an AAEL-tagged event in RTMR3 under its SHA-384 digest — in base64, and the RTMR3
/// it replays to. For the tests, here and in tapp-server, of what reads such logs.
#[doc(hidden)]
pub fn aa_event_log_for_tests(texts: &[String]) -> (String, [u8; 48]) {
    use sha2::{Digest, Sha384};
    let mut log = vec![0u8; 28];
    log.extend_from_slice(&0u32.to_le_bytes());
    let mut rtmr = [0u8; 48];
    for text in texts {
        let mut data = AAEL_TAGGED_EVENT_ID.to_le_bytes().to_vec();
        data.extend_from_slice(&(text.len() as u32).to_le_bytes());
        data.extend_from_slice(text.as_bytes());
        let digest = Sha384::digest(&data);
        log.extend_from_slice(&RTMR3_MR_INDEX.to_le_bytes());
        log.extend_from_slice(&EV_EVENT_TAG.to_le_bytes());
        log.extend_from_slice(&1u32.to_le_bytes());
        log.extend_from_slice(&TPM_ALG_SHA384.to_le_bytes());
        log.extend_from_slice(&digest);
        log.extend_from_slice(&(data.len() as u32).to_le_bytes());
        log.extend_from_slice(&data);
        let mut h = Sha384::new();
        h.update(rtmr);
        h.update(digest);
        rtmr.copy_from_slice(&h.finalize());
    }
    (B64.encode(log), rtmr)
}

/// Read through [`tapp_texts`], like every reader of the log here.
pub(crate) fn eventlog_tapp_events(cc_eventlog_b64: &str, operation: &str) -> Result<Vec<serde_json::Value>> {
    Ok(eventlog_tapp_events_of(cc_eventlog_b64, &[operation])?
        .into_iter()
        .map(|(_, v)| v)
        .collect())
}

/// Events of any of `operations`, in log order, with the operation each one is.
fn eventlog_tapp_events_of(
    cc_eventlog_b64: &str,
    operations: &[&str],
) -> Result<Vec<(String, serde_json::Value)>> {
    let log = B64.decode(cc_eventlog_b64).map_err(|e| anyhow!("eventlog b64: {}", e))?;
    let mut out = Vec::new();
    for text in tapp_texts(&log) {
        for op in operations {
            let prefix = format!("tapp.0g.com {} ", op);
            if let Some(payload) = text.strip_prefix(prefix.as_str()) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
                    out.push((op.to_string(), v));
                }
            }
        }
    }
    Ok(out)
}

/// Which KMS cluster the node fetches key material from, and which verifier it believes
/// about that cluster's identity — as the event log currently stands.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    pub kbs_node_urls: Vec<String>,
    pub scan_url: String,
    pub scan_public_key: String,
    /// How many times the anchors were revised after the claim. Not a fault on its own —
    /// a verifier restart legitimately forces one — but it is history a reader is entitled
    /// to see, and the reason these events carry the resulting state rather than a delta.
    pub revisions: usize,
    /// A restarted process took over anchors that differ from what the claim or the last
    /// update before it set: the state file was changed between the two processes. Cleared
    /// by a later update, which measures the anchors in force again.
    pub resumed_differently: bool,
    /// The above happened at some point this boot, even if an update has re-set the
    /// anchors since — history a reader should still see.
    pub ever_resumed_differently: bool,
    /// A restart had no claimed config to take over (the tapp-server before it persisted
    /// only the owner), so it ran on config.toml's values: not carried over, not changed.
    /// Cleared by a later update, as above.
    pub not_carried_over: bool,
    /// A restart found the claimed config but could not read it — damaged, or written by
    /// something other than tapp-server — and ran on config.toml's values. Those are what
    /// this reports, so nothing is hidden, but the file was not what tapp-server left.
    /// Cleared by a later update, as above.
    pub config_unreadable: bool,
}

/// Whether a restarted tapp-server took over state for `app_id` that differs from what
/// this boot's events left for it.
///
/// tapp-server keeps its apps on tmpfs so that a process restart within a boot still knows
/// them, and measures what it read back (`apps_resumed`) because that file sits outside the
/// measurement. Replaying start_app / start_service / stop_app gives what the file may hold:
/// the state after the latest of them, or the one before it — tapp-server records a change
/// only after measuring it, so a process stopped in between leaves the previous state. An
/// `apps_resumed` entry that is anything else — another owner, a compose or image never
/// started, an app this boot never started, or an older state rolled back to — means the
/// file was written by something other than tapp-server.
fn eventlog_app_resumed_differently(cc_eventlog_b64: &str, app_id: &str) -> Result<bool> {
    let fields = |v: &serde_json::Value| {
        ["deployer", "compose_hash", "volumes_hash", "image_hash"].map(|k| v[k].clone())
    };
    let mut states = Vec::new();
    let mut differs = false;
    let events = eventlog_tapp_events_of(
        cc_eventlog_b64,
        &["start_app", "start_service", "stop_app", "apps_resumed"],
    )?;
    for (op, v) in &events {
        if op == "apps_resumed" {
            let resumed = v["apps"].as_array().into_iter().flatten();
            let possible = &states[states.len().saturating_sub(2)..];
            for a in resumed.filter(|a| a["app_id"].as_str() == Some(app_id)) {
                differs |= !possible.contains(&fields(a));
            }
        } else if v["app_id"].as_str() == Some(app_id) && v["result"].as_str() == Some("success") {
            states.push(match op.as_str() {
                // A stop keeps the owner and clears the rest (BootService::stop_app).
                "stop_app" => [
                    v["deployer"].clone(),
                    serde_json::json!(""),
                    serde_json::json!({}),
                    serde_json::json!({}),
                ],
                _ => fields(v),
            });
        }
    }
    Ok(differs)
}

/// A KMS key the event log says was taken this boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedKmsKey {
    pub app_id: String,
    pub key: crate::report_data::KmsKey,
    /// At least one of its `get_secret_resource` events says the KMS answered over a
    /// connection checked against attestation (`kms_attested`): TLS to a node holding a key
    /// the verifier attests. Recorded by the client that made the request, so a change of
    /// settings while it was under way cannot make an unchecked answer look checked.
    pub checked: bool,
}

/// Every KMS key the `get_secret_resource` events of this boot name, once per app and key,
/// in app, material and address order. Older events without a key declaration
/// are skipped, as is anything not in the legacy format tapp-server wrote.
///
/// tapp-server reads this back when it starts, so that `runtime_data.kms_keys` covers the
/// whole boot. A verifier reads it to tell, for each key, whether the KMS that gave it was
/// checked against attestation.
pub fn eventlog_kms_keys(cc_eventlog_b64: &str) -> Result<Vec<LoggedKmsKey>> {
    let events = eventlog_tapp_events(cc_eventlog_b64, "get_secret_resource")?;
    let mut out: std::collections::BTreeMap<(String, String, String), LoggedKmsKey> =
        Default::default();
    for v in &events {
        let (Some(app_id), Some(address), Some(material), Some(public_key)) = (
            v["app_id"].as_str(),
            v["address"].as_str(),
            v["material"].as_str(),
            v["public_key"].as_str(),
        ) else {
            continue;
        };
        let key = crate::report_data::KmsKey {
            address: address.to_string(),
            material: crate::report_data::normalize_material(material),
            public_key: public_key.to_string(),
        };
        if key.problem().is_some() {
            continue;
        }
        out.entry((app_id.to_string(), key.material.clone(), key.address.clone()))
            .or_insert_with(|| LoggedKmsKey {
                app_id: app_id.to_string(),
                key,
                checked: false,
            })
            .checked |= v["kms_attested"].as_bool() == Some(true);
    }
    Ok(out.into_values().collect())
}

/// The anchors in force, read from the newest event that sets them.
///
/// `update_trust_anchors` events carry the resulting state in full, so the newest one is
/// the answer outright with no replay. Falling back to `claim_config` covers a node whose
/// anchors were never revised. Both are taken newest-first because these are deliberately
/// mutable: earlier events are history, not conflicts — unlike the owner, which cannot
/// change and where disagreement is a finding.
fn eventlog_trust_anchors(cc_eventlog_b64: &str) -> Result<Option<TrustAnchors>> {
    // All three state the anchors in full. In log order, the newest is in force; a resumed
    // claim that does not repeat the state before it is a finding, not a revision.
    let events = eventlog_tapp_events_of(
        cc_eventlog_b64,
        &["claim_config", "update_trust_anchors", "claim_resumed"],
    )?;
    // An absent field states the empty value: a configured claim at startup recorded only
    // the KMS nodes before 0.12.0, and its resume states every field.
    let anchors_of = |v: &serde_json::Value| {
        let urls: Vec<String> = v["kbs_node_urls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|u| u.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default();
        let text = |k: &str| v[k].as_str().unwrap_or("").to_string();
        (urls, text("scan_url"), text("scan_public_key"))
    };
    let mut revisions = 0;
    let mut resumed_differently = false;
    let mut ever_resumed_differently = false;
    let mut not_carried_over = false;
    let mut config_unreadable = false;
    let mut source: Option<&serde_json::Value> = None;
    for (op, v) in &events {
        match op.as_str() {
            "update_trust_anchors" => {
                revisions += 1;
                resumed_differently = false;
                not_carried_over = false;
                config_unreadable = false;
            }
            "claim_resumed" => {
                // Absent in events from before the field existed: those always carried it.
                // `false` is what the first version of the field wrote for "absent".
                let resumed = &v["config_resumed"];
                if resumed == "unreadable" {
                    config_unreadable = true;
                } else if resumed == "absent" || resumed.as_bool() == Some(false) {
                    not_carried_over = true;
                } else if source.is_some_and(|prev| anchors_of(prev) != anchors_of(v)) {
                    resumed_differently = true;
                    ever_resumed_differently = true;
                }
            }
            _ => {}
        }
        source = Some(v);
    }
    let Some(source) = source else { return Ok(None) };
    Ok(Some(TrustAnchors {
        resumed_differently,
        ever_resumed_differently,
        not_carried_over,
        config_unreadable,
        kbs_node_urls: source["kbs_node_urls"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|u| u.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        scan_url: source["scan_url"].as_str().unwrap_or("").to_string(),
        scan_public_key: source["scan_public_key"].as_str().unwrap_or("").to_string(),
        revisions,
    }))
}

fn json_str_map(v: &serde_json::Value) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if let Some(s) = val.as_str() {
                m.insert(k.clone(), s.to_string());
            }
        }
    }
    m
}

/// CoCo-AS AR4SI `executables` trust-claim value meaning the boot chain matched the
/// policy's reference values ("only a recognized set of approved executables was loaded").
pub const EXECUTABLES_MATCHED: i64 = 3;

/// Result of submitting evidence to the AS.
pub struct AsVerdict {
    pub ear_status: String,
    pub tcb_status: String,
    pub advisories: usize,
    /// AR4SI executables trust claim (== EXECUTABLES_MATCHED when the boot chain matched
    /// the policy reference values); None if the policy set no executables / no policy applied.
    pub executables: Option<i64>,
    /// Boot-chain digests from the token's parsed event log — signed by the AS, unlike the
    /// raw event log in the evidence.
    pub measured: crate::refvalues::Measured,
    /// Event-log entries the AS found not to hash to their extended digest.
    pub replay_mismatches: usize,
    /// The TD's DEBUG attribute; `None` when the token does not carry it.
    pub td_debug: Option<bool>,
}

/// What the platform itself allows, from the AS token: a policy used to check this, and
/// the local verdict must not lose it.
#[derive(Debug, Clone, PartialEq)]
pub enum Platform {
    /// Debug off, TCB up to date.
    Ok,
    /// Usable, but with an Intel advisory outstanding (a TCB other than UpToDate):
    /// common on clouds, whose firmware trails Intel's releases.
    Warn(String),
    /// The TD's memory is open to its host (DEBUG), the platform key is revoked, or the
    /// debug attribute could not be read at all.
    Fail(String),
}

/// DEBUG lets the host read and write the TD's memory: whoever launches the TD — the
/// operator on bare metal — can, so nothing attested inside it means anything. A TCB
/// that trails Intel's latest is a warning, not a failure: clouds lag, and failing every
/// node over it would teach people to ignore the check. Revoked is a failure.
pub fn platform(tcb_status: &str, td_debug: Option<bool>) -> Platform {
    match td_debug {
        Some(true) => return Platform::Fail("TD runs with DEBUG: its host can read and write its memory".into()),
        None => return Platform::Fail("TD attributes not in the AS token: DEBUG cannot be ruled out".into()),
        Some(false) => {}
    }
    match tcb_status {
        "UpToDate" => Platform::Ok,
        "Revoked" => Platform::Fail("platform TCB is revoked".into()),
        other => Platform::Warn(format!("TCB {}", other)),
    }
}

/// The DEBUG bit, parsed by the AS or read from the raw TDATTRIBUTES (bit 0 of the first,
/// little-endian byte) when only that is present.
fn td_debug_of(tdx: &serde_json::Value) -> Option<bool> {
    if let Some(d) = tdx["td_attributes"]["debug"].as_bool() {
        return Some(d);
    }
    let hex_attrs = tdx["quote"]["body"]["td_attributes"].as_str()?;
    let first = u8::from_str_radix(hex_attrs.get(0..2)?, 16).ok()?;
    Some(first & 1 == 1)
}

/// A bare `host:port` means plaintext, which is what the shared AS speaks today. An endpoint
/// that names its own scheme is passed through, so `https://as.example:50004` works the day
/// the AS terminates TLS without anything here changing.
///
/// Plaintext is a real exposure and not one this side can close: the verdict is an assertion
/// with no internal proof — unlike the evidence it is about, which authenticates itself — so
/// anyone on the path can rewrite it and report any node as affirming. See 0g-tapp#99.
fn as_grpc_url(as_endpoint: &str) -> String {
    if as_endpoint.contains("://") {
        as_endpoint.to_string()
    } else {
        format!("http://{}", as_endpoint)
    }
}

/// Connect to the AS, using TLS when the endpoint asks for it.
///
/// A TLS AS is a TEE serving a self-signed certificate, so certificate-authority validation
/// is replaced by pinning its attested key — the same decision, and the same code, as for a
/// KMS node. Passing `as_pubkey` is what makes the verdict worth anything: without it the
/// connection is encrypted but unauthenticated, and whoever is on the path can return any
/// verdict they like. Callers that supply nothing are told so rather than being refused,
/// since a tool that reports "unverified" is more useful than one that will not run.
async fn connect_as(
    as_endpoint: &str,
    as_pubkey: Option<&str>,
) -> Result<AttestationServiceClient<tonic::transport::Channel>> {
    let url = as_grpc_url(as_endpoint);
    if !url.starts_with("https://") {
        return AttestationServiceClient::connect(url)
            .await
            .map_err(|e| anyhow!("connect AS {}: {}", as_endpoint, e));
    }

    // Empty means encrypted-but-unauthenticated, which the caller is told about rather
    // than refused for — a diagnostic tool that reports "unverified" beats one that will
    // not run. Nothing that fetches key material may take this branch.
    let expected: Vec<String> = as_pubkey
        .filter(|k| !k.is_empty())
        .map(|k| vec![k.to_string()])
        .unwrap_or_default();
    let channel = crate::pinned_tls::grpc_channel(&url, expected)
        .await
        .map_err(|e| anyhow!("{}", e))?;
    Ok(AttestationServiceClient::new(channel))
}

/// Submit evidence to CoCo-AS (gRPC). `policy_ids` selects the policy to enforce; pass an
/// empty slice to use the AS default policy (which does NOT check our boot chain).
async fn verify_with_as(
    as_endpoint: &str,
    as_pubkey: Option<&str>,
    raw_evidence: &[u8],
    policy_ids: &[String],
) -> Result<AsVerdict> {
    // The request carries the whole evidence and the token the whole parsed event log, so
    // both directions get the evidence limit (the scan sets the same). The AS's own server
    // limit is its own: on default settings it refuses a request past 4 MiB.
    let mut client = connect_as(as_endpoint, as_pubkey)
        .await?
        .max_decoding_message_size(MAX_EVIDENCE_LEN)
        .max_encoding_message_size(MAX_EVIDENCE_LEN);
    let req = AttestationRequest {
        verification_requests: vec![IndividualAttestationRequest {
            tee: "tdx".to_string(),
            evidence: B64URL.encode(raw_evidence),
            // Left unset deliberately: read_report_data checks the binding itself, which
            // loses nothing. Handing the AS our runtime_data as structured runtime data with
            // "sha512" named would have it check too (its default is sha384, and raw runtime
            // data it compares unhashed); the bytes are the canonical JSON it hashes.
            runtime_data: None,
            init_data: None,
            runtime_data_hash_algorithm: String::new(),
        }],
        policy_ids: policy_ids.to_vec(),
    };
    let token = client
        .attestation_evaluate(req)
        .await
        .map_err(|e| anyhow!("AttestationEvaluate: {}", e))?
        .into_inner()
        .attestation_token;

    // EAR token is a JWT; decode the payload (middle segment) — the AS already verified.
    let seg = token
        .split('.')
        .nth(1)
        .ok_or_else(|| anyhow!("malformed attestation token"))?;
    let payload = B64URL
        .decode(seg)
        .map_err(|e| anyhow!("token payload b64: {}", e))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload)?;
    Ok(as_verdict(&claims))
}

/// What an AS token's claims say about the TDX quote. The CoCo AS has spelt its `cpu0`
/// submod two ways: dotted (`ear.status`, `ear.trustworthiness-vector`, the quote's claims
/// under `ear.veraison.annotated-evidence.tdx`) until its builds of late 2026, underscored
/// (`ear_status`, `ear_trustworthiness_vector`, `ear_attester_claims.claims`) since. Both
/// are read, so a verifier keeps working across an AS upgrade it does not control.
fn as_verdict(claims: &serde_json::Value) -> AsVerdict {
    let cpu0 = &claims["submods"]["cpu0"];
    let either = |dotted: &str, underscored: &str| {
        cpu0.pointer(dotted)
            .or_else(|| cpu0.pointer(underscored))
            .unwrap_or(&serde_json::Value::Null)
    };
    let ear_status = either("/ear.status", "/ear_status");
    let vector = either("/ear.trustworthiness-vector", "/ear_trustworthiness_vector");
    let tdx = match cpu0.pointer("/ear.veraison.annotated-evidence/tdx") {
        Some(tdx) => tdx,
        None => match cpu0.pointer("/ear_attester_claims") {
            Some(a) if a["tee"].as_str().is_none_or(|t| t == "tdx") => &a["claims"],
            _ => &serde_json::Value::Null,
        },
    };
    let logs = tdx["uefi_event_logs"].as_array().cloned().unwrap_or_default();
    AsVerdict {
        ear_status: ear_status.as_str().unwrap_or("unknown").to_string(),
        tcb_status: tdx["tcb_status"].as_str().unwrap_or("unknown").to_string(),
        advisories: tdx["advisory_ids"].as_array().map(|a| a.len()).unwrap_or(0),
        executables: vector["executables"].as_i64(),
        measured: crate::refvalues::boot_digests(&logs),
        replay_mismatches: crate::refvalues::replay_mismatches(&logs),
        td_debug: td_debug_of(tdx),
    }
}

/// A fresh challenge. Random per call, never a counter or a timestamp: the point is that
/// the node cannot have produced this quote before we asked.
fn fresh_nonce() -> Vec<u8> {
    use rand::RngCore;
    let mut n = vec![0u8; 16];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// How long a node gets to accept a connection before it counts as unreachable. A port
/// closed by a firewall usually drops rather than refuses, which would otherwise hang
/// for minutes.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// How long an endpoint gets to produce evidence once connected: a quote and an event-log
/// read on the node, then the transfer.
const EVIDENCE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Largest evidence accepted from a node, the scan's own limit. Shared with `get-evidence`.
pub const MAX_EVIDENCE_LEN: usize = 64 * 1024 * 1024;

/// Where a fetch failed: before the node answered (worth trying the relay) or after
/// (the node itself said no, and a relay would only repeat it).
enum FetchError {
    Unreachable(anyhow::Error),
    Failed(anyhow::Error),
}

impl From<FetchError> for anyhow::Error {
    fn from(e: FetchError) -> Self {
        match e {
            FetchError::Unreachable(e) | FetchError::Failed(e) => e,
        }
    }
}

async fn fetch_evidence(tee_url: &str, app_id: &str, nonce: &[u8]) -> Result<Vec<u8>, FetchError> {
    // An https teeUrl (the node's :50052 TLS listener serves a per-boot
    // self-signed cert) gets encryption without authentication: evidence is
    // Intel-signed and carries our nonce, so the channel needs no identity of
    // its own — the same reasoning as the pinless AS connection above.
    let connect = async {
        if tee_url.starts_with("https://") {
            crate::pinned_tls::grpc_channel(tee_url, Vec::new())
                .await
                .map(TappServiceClient::new)
                .map_err(|e| anyhow!("connect {}: {}", tee_url, e))
        } else {
            TappServiceClient::connect(tee_url.to_string())
                .await
                .map_err(|e| anyhow!("connect {}: {}", tee_url, e))
        }
    };
    let client = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        // Evidence grows with the event log and with every KMS key an app takes; tonic's
        // default 4 MiB would refuse a busy node's. The scan allows the same 64 MiB.
        Ok(Ok(c)) => c.max_decoding_message_size(MAX_EVIDENCE_LEN),
        Ok(Err(e)) => return Err(FetchError::Unreachable(e)),
        Err(_) => {
            return Err(FetchError::Unreachable(anyhow!(
                "connect {}: no answer within {}s",
                tee_url,
                CONNECT_TIMEOUT.as_secs()
            )))
        }
    };
    fetch_evidence_on(client, app_id, nonce).await
}

async fn fetch_evidence_on(
    mut client: TappServiceClient<tonic::transport::Channel>,
    app_id: &str,
    nonce: &[u8],
) -> Result<Vec<u8>, FetchError> {
    let mut request = tonic::Request::new(GetEvidenceRequest {
        app_id: app_id.to_owned(),
        nonce: nonce.to_vec(),
        tls_exporter: Vec::new(),
    });
    request.set_timeout(EVIDENCE_TIMEOUT);
    let resp = tokio::time::timeout(EVIDENCE_TIMEOUT, client.get_evidence(request))
        .await
        .map_err(|_| {
            FetchError::Failed(anyhow!(
                "no evidence within {}s",
                EVIDENCE_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|e| FetchError::Failed(anyhow!("{}", e)))?
        .into_inner();
    Ok(resp.evidence)
}

/// A [`BoundChannel`] to `url`, accepting `peer`, within [`CONNECT_TIMEOUT`].
pub async fn bound_channel(url: &str, peer: Peer) -> Result<BoundChannel> {
    within_connect_timeout(url, bound_grpc_channel(url, peer)).await
}

async fn within_connect_timeout<T>(
    url: &str,
    connect: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T> {
    match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(r) => r.map_err(|e| anyhow!(e)),
        Err(_) => Err(anyhow!(
            "connect {}: no answer within {}s",
            url,
            CONNECT_TIMEOUT.as_secs()
        )),
    }
}

/// The scan that relays evidence for nodes of a known registry. A node whose port is
/// closed to the caller is reached through it — transport only: what comes back is
/// checked here exactly as if fetched directly, challenge included. One scan per network,
/// each serving only its own registry (docs/TAPPSCAN.md).
pub fn known_relay(contract: &str) -> Option<&'static str> {
    match contract.to_ascii_lowercase().as_str() {
        "0x2ce80374318b1d7fb3345724457a182e0ad165c9" => {
            Some("https://tappscan-testnet.34-122-75-6.sslip.io")
        }
        "0x54874f536301c993922dd95097e3902e7fbfe612" => Some("https://tappscan.0g.ai"),
        _ => None,
    }
}

/// Path segments are escaped, so an app id cannot reach any other endpoint of the scan.
fn relay_url(scan: &str, app_id: &str, signer: &str, nonce: &[u8]) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(scan).map_err(|e| anyhow!("scan url {}: {}", scan, e))?;
    url.path_segments_mut()
        .map_err(|_| anyhow!("scan url {} cannot take a path", scan))?
        .pop_if_empty()
        .extend(["api", "apps", app_id, "nodes", signer, "evidence"]);
    url.query_pairs_mut()
        .append_pair("nonce", &format!("0x{}", hex::encode(nonce)));
    Ok(url)
}

/// Fetch a node's evidence through a scan's relay
/// (`GET {scan}/api/apps/{app}/nodes/{signer}/evidence?nonce=…`), for nodes whose port
/// is open only to the scan and their operators. Nothing in the answer is trusted but
/// the evidence bytes, and those are checked exactly as if fetched directly — the
/// challenge included, which is what keeps the relay from passing off an old quote.
async fn fetch_evidence_via_scan(
    scan: &str,
    app_id: &str,
    signer: &str,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    let url = relay_url(scan, app_id, signer, nonce)?;
    // The relay is not trusted: bounded in time and in size, like a node answering directly.
    let client = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(EVIDENCE_TIMEOUT)
        .build()
        .map_err(|e| anyhow!("http client: {e}"))?;
    let mut resp = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| anyhow!("scan {}: {}", url, e))?;
    let status = resp.status();
    // Base64 of evidence up to MAX_EVIDENCE_LEN, and a little JSON around it.
    let limit = MAX_EVIDENCE_LEN / 3 * 4 + 64 * 1024;
    let mut raw = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow!("scan response: {}", e))?
    {
        if raw.len() + chunk.len() > limit {
            return Err(anyhow!("scan response larger than {} bytes", limit));
        }
        raw.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let body = String::from_utf8_lossy(&raw[..raw.len().min(4096)]).into_owned();
        return Err(anyhow!("scan answered {}: {}", status, body.trim()));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| anyhow!("scan response: {}", e))?;
    let evidence = body["evidence"]
        .as_str()
        .ok_or_else(|| anyhow!("scan response has no evidence"))?;
    B64.decode(evidence)
        .map_err(|e| anyhow!("scan evidence b64: {}", e))
}

/// Whether evidence is bound to the connection it was fetched over: whether its
/// `runtime_data.tls_exporter` is this caller's exporter of that connection, for the app
/// the caller asked about, and its `runtime_data.tls_public_key` the key the connection was
/// made with.
///
/// A TLS public key in the evidence says the TEE holds that key. It does not say the TEE is
/// the other end of a given connection: whoever has a copy of the key completes the
/// handshake as well, and can forward the caller's challenge to the genuine node and hand
/// back its fresh evidence. The exporter is what tells the two apart — it is derived from
/// one connection's handshake, so the node's answer to a relayer names the relayer's
/// connection, not the caller's. See [`crate::bound_tls`].
///
/// The key ties the pin to the evidence: the TEE the caller pinned is the one whose evidence
/// this is, not merely some TEE at the end of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionBinding {
    /// Not looked at: plaintext, a relay, or a connection this caller did not make itself.
    NotChecked,
    /// The evidence names this connection, for the app asked about, and attests the key the
    /// connection was made with.
    Bound,
    /// The evidence names no connection: tapp-server before 0.12.0, or whatever served it
    /// did not ask for one.
    Absent,
    /// The evidence names another connection — or none, where the TEE at the other end names
    /// this one in its own ([`ConnectionBinding::through_node`]). Something between this
    /// caller and the TEE fetched it on its own connection and passed it on.
    Mismatch,
    /// The evidence names this connection but is for another app (or for the node, when an
    /// app was asked about): whatever is at the other end is not what the caller asked for.
    OtherApp,
    /// The evidence names this connection, for the app asked about, but attests another TLS
    /// key than the one the connection was made with, or none. The TEE is not presenting the
    /// key its evidence vouches for — after tapp-server restarts on its own, an app's `local`
    /// key is a new one, and the app's TLS server holds the old one until the app restarts.
    OtherKey,
    /// An app's evidence from tapp-server's own listener, which attests the app's TLS key,
    /// not the one the listener presents: which TEE is at the other end is learnt from the
    /// node's own evidence on the same connection, and that did not vouch for it
    /// ([`DirectVerdict::vouches_for_its_apps`]).
    NodeUnattested,
    /// As [`Self::NodeUnattested`], but the node's own evidence names this connection and
    /// passes everything except that its boot chain was not checked against reference values
    /// (they could not be fetched): whether it runs a published image is unknown, not wrong.
    NodeUnchecked,
}

/// What evidence's `runtime_data` says about the connection it names (`app: None`: there is
/// no `runtime_data`).
#[derive(Clone, Copy, Debug, Default)]
pub struct AttestedConnection<'a> {
    pub exporter: &'a str,
    pub app: Option<&'a str>,
    pub tls_public_key: &'a str,
}

impl ConnectionBinding {
    /// `attested` as the evidence carries it, `app_id` the app asked about (`""`: the node),
    /// `ours` the connection it came over (`None`: not a bound connection of this caller's).
    pub fn of(attested: AttestedConnection<'_>, app_id: &str, ours: Option<&Connection>) -> Self {
        let Some(ours) = ours else {
            return Self::NotChecked;
        };
        if attested.exporter.is_empty() {
            return Self::Absent;
        }
        if !ours.exporter.matches(attested.exporter) {
            return Self::Mismatch;
        }
        if attested.app != Some(app_id) {
            return Self::OtherApp;
        }
        if !ours.key_is(attested.tls_public_key) {
            return Self::OtherKey;
        }
        Self::Bound
    }

    /// [`ConnectionBinding::of`] for an app's evidence from tapp-server's own listener. It
    /// attests the app's TLS key, not the key the connection was made with, so that key is
    /// checked against `node_key`: the node's, from the node's own evidence on the same
    /// connection when that vouched for it (`None` when it did not).
    ///
    /// That evidence named this connection, so the node's tapp-server binds what it answers:
    /// an app's evidence naming none did not come from it, and is a [`Self::Mismatch`].
    pub fn through_node(
        attested: AttestedConnection<'_>,
        app_id: &str,
        ours: Option<&Connection>,
        node_key: Option<&str>,
    ) -> Self {
        match (ours, node_key) {
            (None, _) => Self::NotChecked,
            // Whatever the node's own evidence says, an app's evidence naming a connection
            // that is not this one was relayed.
            (Some(c), None)
                if !attested.exporter.is_empty() && !c.exporter.matches(attested.exporter) =>
            {
                Self::Mismatch
            }
            (Some(_), None) => Self::NodeUnattested,
            (Some(_), Some(node_key)) => match Self::of(
                AttestedConnection {
                    tls_public_key: node_key,
                    ..attested
                },
                app_id,
                ours,
            ) {
                Self::Absent => Self::Mismatch,
                binding => binding,
            },
        }
    }

    fn judge(attested: &Attested, app_id: &str, ours: Option<&Connection>, key: KeyOf<'_>) -> Self {
        let a = AttestedConnection {
            exporter: &attested.tls_exporter,
            app: attested.app_id.as_deref(),
            tls_public_key: &attested.tls_public_key,
        };
        match key {
            KeyOf::Evidence => Self::of(a, app_id, ours),
            KeyOf::Node(node_key) => Self::through_node(a, app_id, ours, node_key),
        }
    }

    /// Why the evidence is not bound to this connection, or `None` when it is.
    pub fn problem(self) -> Option<&'static str> {
        match self {
            Self::Bound => None,
            Self::NotChecked => {
                Some("the evidence did not come over a TLS 1.3 connection of this caller")
            }
            Self::Absent => Some(
                "the evidence names no connection (tapp-server < 0.12.0, or whatever served it \
                 did not ask for one)",
            ),
            Self::Mismatch => Some(
                "the evidence names another connection, or none from a TEE that names this one: \
                 something between here and the TEE relayed it",
            ),
            Self::OtherApp => Some("the evidence is for another app than the one asked about"),
            Self::OtherKey => Some(
                "the evidence does not attest the TLS key this connection was made with (after \
                 tapp-server restarts, an app with a local key needs restarting too)",
            ),
            Self::NodeUnattested => Some(
                "tapp-server's own evidence on this connection does not show a published, non-dev \
                 image at the other end, so nothing says the app's evidence is its own",
            ),
            Self::NodeUnchecked => Some(
                "tapp-server's own evidence names this connection, but its boot chain was not \
                 checked against reference values, so whether the app's evidence is its own is \
                 not known",
            ),
        }
    }
}

/// How quotes are judged: the AS that verifies them, and what their boot chain is compared
/// against.
#[derive(Clone, Copy)]
pub struct AsCheck<'a> {
    /// CoCo-AS gRPC endpoint (`https://host:port`; a bare `host:port` is plaintext).
    pub endpoint: &'a str,
    /// sha256 of the AS's TLS public key. `None` leaves the AS unauthenticated.
    pub pubkey: Option<&'a str>,
    /// AS policies to enforce; empty for the AS default.
    pub policy_ids: &'a [String],
    /// The published reference values. `None` leaves the boot chain unchecked.
    pub refs: Option<&'a [crate::refvalues::RefSet]>,
}

impl AsCheck<'_> {
    /// See [`AsTrust::of`].
    pub fn trust(&self) -> AsTrust {
        AsTrust::of(self.endpoint, self.pubkey)
    }
}

/// The AS asked unless the caller names another: the mainnet scan's, which verifies quotes
/// from either network.
pub const DEFAULT_AS_ENDPOINT: &str = "https://tappscan.0g.ai:50004";

/// Whose word an AS's verdict is. The token it returns is not signature-checked here, so
/// unless the channel to the AS is authenticated, whoever is on the path to it could return
/// any verdict — and with it pass any quote, binding included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsTrust {
    /// TLS to it with its key pinned, or an AS on this machine, with nothing on the path to
    /// it: the verdict is the AS's own.
    Authenticated,
    /// Unpinned, but an AS the caller named in place of the default — their own perhaps, the
    /// trustee of 0g-tapp-verifier's `tdx-boot-chain/` on a machine of theirs, which they
    /// hold no pin for. Naming it is their decision to trust it and the path to it, so its
    /// verdict is shown, with a reminder of what that trusts. Nothing is sent on it: a
    /// reminder is no defence for secrets, and an AS of one's own elsewhere can be reached
    /// through a tunnel, which makes it [`AsTrust::Authenticated`].
    Chosen,
    /// The default AS, unpinned. Nobody chose to trust the path to it, so its verdict could
    /// be anyone's.
    Unauthenticated,
}

impl AsTrust {
    /// The trust in the AS at `endpoint`, pinned to `pubkey` if given.
    pub fn of(endpoint: &str, pubkey: Option<&str>) -> Self {
        let pinned = endpoint.starts_with("https://") && pubkey.is_some_and(|k| !k.is_empty());
        if pinned || is_loopback(endpoint) {
            Self::Authenticated
        } else if names_the_default_as(endpoint) {
            Self::Unauthenticated
        } else {
            Self::Chosen
        }
    }

    /// Whether a verdict from this AS is shown for what it says, rather than capped at ⚠️.
    pub fn shown(self) -> bool {
        self != Self::Unauthenticated
    }

    /// Whether a verdict from this AS can vouch for a connection that anything is sent on.
    pub fn vouches(self) -> bool {
        self == Self::Authenticated
    }
}

/// The host `endpoint` (`host:port`, or a URL) names, as written: nothing is resolved.
fn host_of(endpoint: &str) -> &str {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    }
}

/// Whether `endpoint` names this machine: `localhost` or a loopback address, written as
/// such. Nothing is resolved, so a name that merely points here is not.
fn is_loopback(endpoint: &str) -> bool {
    let host = host_of(endpoint);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `endpoint` is the default AS however it is written — any scheme, port or case — or
/// names no host at all. Neither is a choice of another AS, and erring this way only asks for
/// a pin.
fn names_the_default_as(endpoint: &str) -> bool {
    let host = host_of(endpoint).trim_end_matches('.');
    host.is_empty() || host.eq_ignore_ascii_case(host_of(DEFAULT_AS_ENDPOINT))
}

/// What both verdicts refuse a connection for beyond the binding and the quote: whatever in
/// the evidence fails the node outright.
fn evidence_fails(
    identity: &crate::identity_verify::IdentityVerification,
    kms_keys_unrecorded: usize,
    kms_conflicts: bool,
    anchors: Option<&TrustAnchors>,
) -> Option<&'static str> {
    if identity.error.is_some() {
        return Some("the typed identity metadata is invalid");
    }
    if kms_keys_unrecorded > 0 {
        return Some("the node lists KMS keys no event of this app records");
    }
    if kms_conflicts {
        return Some("the node names two keys for one KMS material");
    }
    if anchors.is_some_and(|a| a.resumed_differently) {
        return Some("the node's trust anchors were changed between two of its processes");
    }
    None
}

/// Direct (no-chain) verification of a single server: fetch evidence, verify the quote
/// via CoCo-AS, and report what the node attests. No on-chain reconciliation — used when
/// the app is not (yet) registered on-chain, or to check one node directly.
pub struct DirectVerdict {
    pub server: String,
    pub signer: String, // from quote report_data (0x…), as attested (not reconciled)
    /// sha256 of the attested TLS public key, `0x…`. Empty when the app has no TLS key.
    pub tls_public_key: String,
    pub identity: crate::identity_verify::IdentityVerification,
    /// The KMS keys the app took on this node, as runtime_data lists them. Believe them
    /// only when [`DirectVerdict::kms_keys_attested`] holds.
    pub kms_keys: Vec<crate::report_data::KmsKey>,
    /// See NodeVerdict.
    pub kms_keys_logged_only: Vec<crate::report_data::KmsKey>,
    /// See NodeVerdict.
    pub kms_keys_unchecked: usize,
    /// See NodeVerdict.
    pub kms_keys_unrecorded: usize,
    /// The AS verified the quote. See NodeVerdict.
    pub quote_ok: bool,
    /// Whether the quote echoed the challenge sent for it. See NodeVerdict.
    pub fresh: Option<bool>,
    pub ear_status: String,
    pub tcb_status: String,
    pub advisories: usize,
    pub boot_executables: Option<i64>, // AR4SI executables claim (3 = boot chain matched policy)
    /// Boot-chain measurements from AS (printed when no policy selected).
    pub boot_measurements: Vec<(String, String)>,
    pub compose_hash: String, // from latest successful start_app, if any
    pub images: Vec<String>,
    /// Owner address from claim_config event (if present). No chain comparison in direct mode.
    pub claimed_owner: Option<String>,
    /// The claim events contradict each other: they name different owners, or a claim was
    /// resumed that this boot never made. Why, when they do.
    pub owner_conflict: Option<String>,
    /// A restarted tapp-server took over state for the app that this boot did not measure
    /// (see `eventlog_app_resumed_differently`).
    pub app_resumed_differently: bool,
    /// Trust anchors in force per the event log — see NodeVerdict.
    pub trust_anchors: Option<TrustAnchors>,
    pub replay_ok: bool,
    pub boot_chain: crate::refvalues::BootChain,
    pub td_debug: Option<bool>,
    /// Whether the evidence names the connection it was fetched over. Meaningful only
    /// together with the quote: see [`DirectVerdict::connection_unattested`].
    pub connection: ConnectionBinding,
    /// How far the AS that judged the quote is trusted ([`AsCheck::trust`]).
    pub as_trust: AsTrust,
    pub note: String,
}

impl DirectVerdict {
    pub fn platform(&self) -> Platform {
        platform(&self.tcb_status, self.td_debug)
    }

    /// Why the connection the evidence came over cannot be taken to end in a TEE running a
    /// published image, or `None` when it can — and then anything sent on that same
    /// connection reaches that TEE and nothing else.
    ///
    /// Not *which* TEE: direct mode has no registration to compare the signer with, so any
    /// genuine tapp node on a published image passes. Pin its TLS key, or use
    /// [`verify_app_endpoint`], to say which.
    pub fn connection_unattested(&self) -> Option<&'static str> {
        if let Some(problem) = self.connection.problem() {
            return Some(problem);
        }
        if !self.as_trust.vouches() {
            return Some(AS_UNAUTHENTICATED);
        }
        if !self.quote_ok {
            return Some("the AS did not verify the quote");
        }
        if self.owner_conflict.is_some() {
            return Some(
                "the node's claim events contradict each other (different owners, or a claim \
                 resumed that was never made)",
            );
        }
        if self.app_resumed_differently {
            return Some(
                "a restarted tapp-server took over state for this app that this boot did not \
                 measure",
            );
        }
        if let Some(fails) = evidence_fails(
            &self.identity,
            self.kms_keys_unrecorded,
            !self.kms_key_conflicts().is_empty(),
            self.trust_anchors.as_ref(),
        ) {
            return Some(fails);
        }
        if matches!(self.boot_chain, crate::refvalues::BootChain::NotChecked) {
            return Some("boot reference values were not checked");
        }
        unattested_by(self.replay_ok, &self.platform(), &self.boot_chain)
    }

    pub fn connection_attested(&self) -> bool {
        self.connection_unattested().is_none()
    }

    /// Whether this evidence says, by a quote the AS verified, which TEE is at the other end
    /// of the connection it came over: it names the connection and the key the connection
    /// was made with. Not whether that TEE is one to trust — its image, platform and the AS
    /// itself are [`DirectVerdict::connection_unattested`]'s to judge.
    pub fn names_its_peer(&self) -> bool {
        self.connection == ConnectionBinding::Bound && self.quote_ok
    }

    /// Whether this, a node's own evidence, makes what the node answers for its apps on the
    /// same connection its own: it names its peer ([`DirectVerdict::names_its_peer`]), and that
    /// peer runs a published tapp image that is not a dev one, on a platform that passes, with
    /// an event log that replays.
    ///
    /// Naming its peer is not enough. tapp-server's socket has evidence made for any app,
    /// naming any connection, for whatever holds it — app-tls needs that — so a TEE running
    /// anything else, a dev image's included, can have another node make an app's evidence
    /// for this very connection and pass it on, with that node's image in it. A published
    /// tapp-server answers itself.
    pub fn vouches_for_its_apps(&self) -> bool {
        self.names_its_peer()
            && !matches!(self.boot_chain, crate::refvalues::BootChain::NotChecked)
            && unattested_by(self.replay_ok, &self.platform(), &self.boot_chain).is_none()
    }

    /// [`NodeVerdict::kms_keys_unattested`] without the signer, which direct mode has no
    /// registration to compare against, and without a relay.
    pub fn kms_keys_unattested(&self) -> Option<&'static str> {
        if !self.quote_ok {
            return Some("the AS did not verify the quote");
        }
        if self.fresh != Some(true) {
            return Some("the quote is not proven to be made for this request");
        }
        unattested_by(self.replay_ok, &self.platform(), &self.boot_chain)
    }

    pub fn kms_keys_attested(&self) -> bool {
        self.kms_keys_unattested().is_none()
    }

    pub fn identity_unattested(&self) -> Option<&'static str> {
        if !self.identity.present { return Some("no typed identity metadata"); }
        if self.identity.error.is_some() { return Some("typed identity metadata is invalid"); }
        if self.fresh != Some(true) { return Some("typed identities require a matching quote challenge"); }
        if let Some(reason) = self.kms_keys_unattested() { return Some(reason); }
        if matches!(self.boot_chain, crate::refvalues::BootChain::NotChecked) {
            return Some("boot reference values were not checked");
        }
        None
    }

    pub fn identity_attested(&self) -> bool { self.identity_unattested().is_none() }

    /// One node can disagree with itself too: two keys for one material.
    pub fn kms_key_conflicts(&self) -> Vec<KmsKeyConflict> {
        if !self.kms_keys_attested() {
            return Vec::new();
        }
        kms_key_conflicts([(
            self.signer.as_str(),
            self.kms_keys.iter().chain(&self.kms_keys_logged_only).collect(),
        )])
    }
}

/// Verify one node directly. An `https://` server is reached over a [`BoundChannel`] accepting
/// `peer`, so the verdict also says whether its evidence names that connection
/// ([`DirectVerdict::connection`]).
pub async fn verify_node_direct(
    server: &str,
    peer: Peer,
    app_id: &str,
    as_endpoint: &str,
    as_pubkey: Option<&str>,
    policy_ids: &[String],
    refs: Option<&[crate::refvalues::RefSet]>,
) -> Result<DirectVerdict> {
    let check = AsCheck {
        endpoint: as_endpoint,
        pubkey: as_pubkey,
        policy_ids,
        refs,
    };
    if server.starts_with("https://") {
        let bound = bound_channel(server, peer).await?;
        if app_id.is_empty() {
            return attest_connection(&bound, server, "", check).await;
        }
        // An app's evidence attests the app's TLS key, not the one tapp-server's listener
        // presents, so it cannot say which TEE is at the other end. The node's own evidence
        // on the same connection can, and when that TEE runs a published tapp-server, what it
        // answers for its apps is its own: the app's is bound only then.
        let node = attest_connection(&bound, server, "", check).await?;
        let node_key = node
            .vouches_for_its_apps()
            .then_some(node.tls_public_key.as_str());
        let nonce = fresh_nonce();
        let client = TappServiceClient::new(bound.channel.clone())
            .max_decoding_message_size(MAX_EVIDENCE_LEN);
        let raw = fetch_evidence_on(client, app_id, &nonce).await?;
        let ours = Some(&bound.connection);
        let mut v = evaluate_direct(
            server,
            app_id,
            &raw,
            &nonce,
            ours,
            KeyOf::Node(node_key),
            check,
        )
        .await?;
        if v.connection == ConnectionBinding::NodeUnattested {
            v.connection = why_node_unattested(&node);
        }
        return Ok(v);
    }
    let nonce = fresh_nonce();
    let raw = fetch_evidence(server, app_id, &nonce).await?;
    evaluate_direct(server, app_id, &raw, &nonce, None, KeyOf::Evidence, check).await
}

/// What an app's evidence over tapp-server's listener is, when the node's own evidence on the
/// same connection does not vouch for it: a node that names no connection at all predates the
/// binding ([`ConnectionBinding::Absent`]); one that names another connection was relayed
/// ([`ConnectionBinding::Mismatch`]); one that names this one and lacks only a boot-chain check
/// is [`ConnectionBinding::NodeUnchecked`]; anything else — a dev or unpublished image, a
/// failing platform, a log that does not replay — stays [`ConnectionBinding::NodeUnattested`].
fn why_node_unattested(node: &DirectVerdict) -> ConnectionBinding {
    match node.connection {
        ConnectionBinding::Absent => ConnectionBinding::Absent,
        ConnectionBinding::Bound
            if node.names_its_peer()
                && matches!(node.boot_chain, crate::refvalues::BootChain::NotChecked)
                && unattested_by(node.replay_ok, &node.platform(), &node.boot_chain).is_none() =>
        {
            ConnectionBinding::NodeUnchecked
        }
        ConnectionBinding::Bound => ConnectionBinding::NodeUnattested,
        _ => ConnectionBinding::Mismatch,
    }
}

/// Whose TLS key a bound connection must have been made with, for evidence to be bound to it.
#[derive(Clone, Copy)]
enum KeyOf<'a> {
    /// The key the evidence attests: tapp-server's for the node's own evidence, the app's for
    /// an app's evidence from its app-tls.
    Evidence,
    /// The node's, for an app's evidence from tapp-server's listener: from the node's own
    /// evidence on the connection, when that attested it.
    Node(Option<&'a str>),
}

/// Verify the TEE at the other end of `bound`, over `bound` itself, so that the verdict is
/// about that connection: when [`DirectVerdict::connection_attested`] holds, every later
/// request on `bound.channel` reaches this TEE. `server` is only for display.
///
/// The channel refuses to re-dial (see [`BoundChannel`]), so a verdict cannot silently
/// outlive the connection it is about.
pub async fn attest_connection(
    bound: &BoundChannel,
    server: &str,
    app_id: &str,
    check: AsCheck<'_>,
) -> Result<DirectVerdict> {
    let nonce = fresh_nonce();
    let client =
        TappServiceClient::new(bound.channel.clone()).max_decoding_message_size(MAX_EVIDENCE_LEN);
    let raw = fetch_evidence_on(client, app_id, &nonce).await?;
    let ours = Some(&bound.connection);
    evaluate_direct(server, app_id, &raw, &nonce, ours, KeyOf::Evidence, check).await
}

async fn evaluate_direct(
    server: &str,
    app_id: &str,
    raw: &[u8],
    nonce: &[u8],
    ours: Option<&Connection>,
    key: KeyOf<'_>,
    check: AsCheck<'_>,
) -> Result<DirectVerdict> {
    let mut v = DirectVerdict {
        server: server.to_string(),
        signer: String::new(),
        tls_public_key: String::new(),
        identity: Default::default(),
        kms_keys: Vec::new(),
        kms_keys_logged_only: Vec::new(),
        kms_keys_unchecked: 0,
        kms_keys_unrecorded: 0,
        quote_ok: false,
        fresh: None,
        ear_status: "-".to_string(),
        tcb_status: "-".to_string(),
        advisories: 0,
        boot_executables: None,
        boot_measurements: Vec::new(),
        compose_hash: String::new(),
        images: Vec::new(),
        claimed_owner: None,
        owner_conflict: None,
        app_resumed_differently: false,
        trust_anchors: None,
        replay_ok: false,
        boot_chain: crate::refvalues::BootChain::NotChecked,
        td_debug: None,
        connection: ConnectionBinding::NotChecked,
        as_trust: check.trust(),
        note: String::new(),
    };

    let j: serde_json::Value = serde_json::from_slice(raw)?;
    let quote_b64 = j["quote"].as_str().unwrap_or("");
    let cc_b64 = j["cc_eventlog"].as_str().unwrap_or("");

    // There is no on-chain signer to compare against here — the whole point of this path
    // is that the app may not be registered — so report what the node attested.
    let attested = read_report_data(&j, quote_b64, nonce, app_id);
    v.signer = attested.signer.clone();
    v.tls_public_key = attested.tls_public_key.clone();
    v.kms_keys = attested.kms_keys.clone();
    v.identity = attested.identity.clone();
    v.fresh = attested.fresh;
    v.connection = ConnectionBinding::judge(&attested, app_id, ours, key);
    v.note = attested.note.clone();

    match verify_with_as(check.endpoint, check.pubkey, raw, check.policy_ids).await {
        Ok(av) => {
            v.quote_ok = true;
            v.ear_status = av.ear_status;
            v.tcb_status = av.tcb_status;
            v.advisories = av.advisories;
            v.boot_executables = av.executables;
            v.boot_measurements = av.measured.as_reference_pairs();
            v.boot_chain = crate::refvalues::identify(&av.measured, check.refs);
            let rtmr3 = rtmr3_replays(cc_b64, quote_b64);
            v.replay_ok = av.replay_mismatches == 0 && rtmr3.is_ok();
            v.td_debug = av.td_debug;
            if let Err(e) = rtmr3 {
                v.note = format!("{}{e}; ", v.note);
            }
        }
        Err(e) => v.note = format!("{}AS: {}", v.note, e),
    }

    // What the event log says about each key, once the log is known to replay. Until then
    // no key's provenance is known.
    v.kms_keys_unchecked = v.kms_keys.len();
    if v.replay_ok {
        v.identity.reconcile_log(cc_b64, app_id);
        if let Some(log) = kms_keys_from_log(cc_b64, app_id, &v.kms_keys) {
            v.kms_keys_logged_only = log.logged_only;
            v.kms_keys_unchecked = log.unchecked;
            v.kms_keys_unrecorded = log.unrecorded;
        }
    }

    if let Ok(Some(m)) = latest_successful_start(cc_b64, app_id) {
        v.compose_hash = m.compose_hash;
        v.images = m.image_hash.into_values().collect();
    }

    // claim_config owner — direct mode: print without chain comparison
    match eventlog_claim_config_owner(cc_b64) {
        Ok(owner) => v.claimed_owner = owner,
        Err(e) => v.owner_conflict = Some(e.to_string()),
    }
    if !app_id.is_empty() {
        if let Ok(differs) = eventlog_app_resumed_differently(cc_b64, app_id) {
            v.app_resumed_differently = differs;
        }
    }

    if let Ok(anchors) = eventlog_trust_anchors(cc_b64) {
        v.trust_anchors = anchors;
    }

    Ok(v)
}

/// Verify every node of `app_id`: read chain, fetch evidence from each node's teeUrl,
/// verify the quote via CoCo-AS, and reconcile evidence against on-chain values.
/// Chain-mode verification of every node of `app_id`. A node that does not answer on its
/// teeUrl is reached through `relay` (default: the scan for this registry, see
/// [`known_relay`]). `refs` are the published reference values; `None` leaves the boot
/// chain unchecked rather than failed.
pub async fn verify_app(
    rpc_url: &str,
    contract: &str,
    app_id: &str,
    as_endpoint: &str,
    as_pubkey: Option<&str>,
    policy_ids: &[String],
    relay: Option<&str>,
    refs: Option<&[crate::refvalues::RefSet]>,
) -> Result<AppVerdict> {
    let check = AsCheck {
        endpoint: as_endpoint,
        pubkey: as_pubkey,
        policy_ids,
        refs,
    };
    let relay = relay.or_else(|| known_relay(contract));
    let signers = onchain::get_node_list(rpc_url, contract, app_id).await?;
    if signers.is_empty() {
        return Err(anyhow!("app '{}' has no registered nodes on-chain", app_id));
    }
    let app = AppRecord::read(rpc_url, contract, app_id).await?;

    let mut nodes = Vec::new();
    for signer in signers {
        let mut v = NodeVerdict::unreached(format!("0x{}", hex::encode(signer.as_bytes())));

        // ① chain: node teeUrl + effective compose/volumes
        let node = match NodeRecord::read(rpc_url, contract, app_id, signer).await {
            Ok(x) => x,
            Err(e) => {
                v.note = format!("getNode failed: {}", e);
                nodes.push(v);
                continue;
            }
        };
        v.tee_url = node.tee_url.clone();

        // ② fetch evidence, with a challenge so a cached blob is distinguishable
        let nonce = fresh_nonce();
        let fetched = match fetch_evidence(&node.tee_url, app_id, &nonce).await {
            Ok(b) => Ok(b),
            Err(FetchError::Unreachable(e)) => match relay {
                // The node never saw this challenge, so it is still fresh to use.
                Some(r) => {
                    v.relayed_by = Some(r.to_string());
                    fetch_evidence_via_scan(r, app_id, &v.signer, &nonce)
                        .await
                        .map_err(|re| anyhow!("{}; relayed by {}: {}", e, r, re))
                }
                None => Err(e),
            },
            Err(FetchError::Failed(e)) => Err(e),
        };
        let raw = match fetched {
            Ok(b) => b,
            Err(e) => {
                v.note = format!("get-evidence failed: {}", e);
                nodes.push(v);
                continue;
            }
        };
        v.reachable = true;

        // ③ ④ the quote through the AS, and what it attests against the registry
        evaluate_node(&mut v, &raw, &nonce, &app, &node, None, check).await;
        nodes.push(v);
    }

    Ok(AppVerdict {
        app_id: app_id.to_string(),
        nodes,
    })
}

/// Verify an app through its own endpoint — app-tls in front of it — over one bound
/// connection, and reconcile whatever answers with the app's on-chain registration.
///
/// The verdict is about that connection. When [`NodeVerdict::connection_attested`] holds, the
/// returned [`BoundHttp`] reaches a registered node of `app_id`, running the compose, volumes
/// and images registered for it on a published image — and nothing else, since it never
/// opens another connection. `peer` as for [`crate::bound_tls::client::config`]: [`Peer::Any`]
/// is enough here, since the registry says which signers are the app's.
pub async fn verify_app_endpoint(
    endpoint: &str,
    peer: Peer,
    rpc_url: &str,
    contract: &str,
    app_id: &str,
    check: AsCheck<'_>,
) -> Result<(NodeVerdict, BoundHttp)> {
    let signers = onchain::get_node_list(rpc_url, contract, app_id).await?;
    let app = AppRecord::read(rpc_url, contract, app_id).await?;
    let mut bound = within_connect_timeout(endpoint, BoundHttp::connect(endpoint, peer)).await?;
    let nonce = fresh_nonce();
    let raw = tokio::time::timeout(EVIDENCE_TIMEOUT, bound.evidence(&nonce))
        .await
        .map_err(|_| {
            anyhow!(
                "{}: no evidence within {}s",
                endpoint,
                EVIDENCE_TIMEOUT.as_secs()
            )
        })?
        .map_err(|e| anyhow!("{}: {}", endpoint, e))?;

    // Which registered node answered: the one whose signer the evidence names. Unverified
    // until evaluate_node has the quote checked — it only picks the record to compare with.
    let named = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .map(|j| read_report_data(&j, j["quote"].as_str().unwrap_or(""), &nonce, app_id).signer)
        .unwrap_or_default();
    let registered = signers.iter().find(|s| {
        crate::report_data::strip_hex(&named).eq_ignore_ascii_case(&hex::encode(s.as_bytes()))
    });
    let mut v = NodeVerdict::unreached(named.clone());
    v.tee_url = endpoint.to_string();
    v.reachable = true;
    let node = match registered {
        Some(signer) => NodeRecord::read(rpc_url, contract, app_id, *signer).await?,
        // Judged anyway, so the report says what did answer; against an empty record,
        // nothing it attests can reconcile.
        None => NodeRecord::default(),
    };
    evaluate_node(
        &mut v,
        &raw,
        &nonce,
        &app,
        &node,
        Some(bound.connection()),
        check,
    )
    .await;
    if registered.is_none() {
        v.note =
            format!(
            "{}the TEE answering here names signer {}, which is not a registered node of '{}'; ",
            v.note,
            if named.is_empty() { "(none)" } else { named.as_str() },
            app_id
        );
    }
    Ok((v, bound))
}

/// What the registry records for an app, shared by all its nodes.
struct AppRecord {
    app_id: String,
    images: HashSet<Vec<u8>>,
    /// Who registered the app (`registerApp`), `0x…`; empty if it could not be read.
    owner: String,
}

impl AppRecord {
    async fn read(rpc_url: &str, contract: &str, app_id: &str) -> Result<Self> {
        let images = onchain::get_app_image_hashes(rpc_url, contract, app_id)
            .await?
            .into_iter()
            .collect();
        // An owner that cannot be read is an error, not an empty one: an empty owner would
        // match any claim.
        let owner = format!(
            "0x{:x}",
            onchain::get_app_owner(rpc_url, contract, app_id)
                .await
                .map_err(|e| anyhow!("cannot read the app's on-chain owner: {e}"))?
        );
        Ok(Self {
            app_id: app_id.to_string(),
            images,
            owner,
        })
    }
}

/// What the registry records for one node of an app.
#[derive(Default)]
struct NodeRecord {
    signer: ethers::types::Address,
    tee_url: String,
    /// The effective compose and volumes hashes.
    compose: Vec<u8>,
    volumes: Vec<u8>,
}

impl NodeRecord {
    async fn read(
        rpc_url: &str,
        contract: &str,
        app_id: &str,
        signer: ethers::types::Address,
    ) -> Result<Self> {
        let (tee_url, compose, volumes) =
            onchain::get_node(rpc_url, contract, app_id, signer).await?;
        Ok(Self {
            signer,
            tee_url,
            compose,
            volumes,
        })
    }
}

/// Judge one node's evidence: the quote through the AS, and what it attests against the
/// registry's records of the app and of the node. `ours`: the connection the evidence came
/// over, when that was a bound one.
async fn evaluate_node(
    v: &mut NodeVerdict,
    raw: &[u8],
    nonce: &[u8],
    app: &AppRecord,
    node: &NodeRecord,
    ours: Option<&Connection>,
    check: AsCheck<'_>,
) {
    let app_id = app.app_id.as_str();
    let j: serde_json::Value = match serde_json::from_slice(raw) {
        Ok(x) => x,
        Err(e) => {
            v.note = format!("evidence not JSON: {}", e);
            return;
        }
    };
    let quote_b64 = j["quote"].as_str().unwrap_or("");
    let cc_b64 = j["cc_eventlog"].as_str().unwrap_or("");

    // ④a signer binding: the quote names the signer the chain registered
    let attested = read_report_data(&j, quote_b64, nonce, app_id);
    // An empty record (an answerer no registration names) matches no signer: a legacy quote
    // over zero report_data reads as the zero address.
    v.signer_ok = !node.signer.is_zero() && attested.is(node.signer.as_bytes());
    // app-tls presents the app's key, the one the app's evidence attests.
    v.connection = ConnectionBinding::judge(&attested, app_id, ours, KeyOf::Evidence);
    v.as_trust = check.trust();
    v.tls_public_key = attested.tls_public_key.clone();
    v.kms_keys = attested.kms_keys.clone();
    v.identity = attested.identity.clone();
    v.fresh = attested.fresh;
    v.note = attested.note.clone();

    // ③ AS quote verification
    match verify_with_as(check.endpoint, check.pubkey, raw, check.policy_ids).await {
        Ok(av) => {
            v.quote_ok = true;
            v.ear_status = av.ear_status;
            v.tcb_status = av.tcb_status;
            v.advisories = av.advisories;
            v.boot_executables = av.executables;
            v.boot_measurements = av.measured.as_reference_pairs();
            v.boot_chain = crate::refvalues::identify(&av.measured, check.refs);
            let rtmr3 = rtmr3_replays(cc_b64, quote_b64);
            v.replay_ok = av.replay_mismatches == 0 && rtmr3.is_ok();
            v.td_debug = av.td_debug;
            if av.replay_mismatches > 0 {
                v.note = format!(
                    "{}{} measured tapp events do not hash to what was extended; ",
                    v.note, av.replay_mismatches
                );
            }
            if let Err(e) = rtmr3 {
                v.note = format!("{}{e}; ", v.note);
            }
        }
        Err(e) => v.note = format!("{}AS: {}", v.note, e),
    }

    // What the event log says about each key, once the log is known to replay. Until
    // then no key's provenance is known.
    v.kms_keys_unchecked = v.kms_keys.len();
    if v.replay_ok {
        v.identity.reconcile_log(cc_b64, app_id);
        if let Some(log) = kms_keys_from_log(cc_b64, app_id, &v.kms_keys) {
            v.kms_keys_logged_only = log.logged_only;
            v.kms_keys_unchecked = log.unchecked;
            v.kms_keys_unrecorded = log.unrecorded;
        }
    }

    // ④b reconcile compose/volumes/image vs chain
    match latest_successful_start(cc_b64, app_id) {
        Ok(Some(m)) => {
            if let Ok(c) = hex::decode(&m.compose_hash) {
                v.compose_ok = c == node.compose;
            }
            v.volumes_ok = onchain::combine_map_hashes(&m.volumes_hash) == node.volumes;
            let ev_imgs: HashSet<Vec<u8>> = m
                .image_hash
                .values()
                .map(|s| s.as_bytes().to_vec())
                .collect();
            v.image_ok = ev_imgs == app.images;
        }
        Ok(None) => v.note = format!("{}the app is not running per the eventlog (no successful start_app/start_service since its last stop)", v.note),
        Err(e) => v.note = format!("{}eventlog parse: {}", v.note, e),
    }

    // ④c reconcile claim_config owner vs on-chain app owner
    match eventlog_claim_config_owner(cc_b64) {
        Ok(Some(claimed)) => {
            if claimed == app.owner.to_lowercase() {
                v.owner_claim = Some(Ok(claimed));
            } else {
                v.owner_claim = Some(Err(claimed));
            }
        }
        Ok(None) => {} // no claim_config event — leave owner_claim as None
        // Claims naming different owners: a restarted process took over a state file that
        // was changed in between. That is a failed owner check, not a note.
        Err(e) => v.owner_claim = Some(Err(e.to_string())),
    }

    if let Ok(anchors) = eventlog_trust_anchors(cc_b64) {
        v.trust_anchors = anchors;
    }

    match eventlog_app_resumed_differently(cc_b64, app_id) {
        Ok(differs) => v.app_resumed_differently = differs,
        Err(e) => v.note = format!("{}apps_resumed: {}", v.note, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNER: [u8; 20] = [0x11; 20];

    /// The quote's claims as the AS returns them, the same in both spellings of the token.
    fn tdx_claims() -> serde_json::Value {
        serde_json::json!({
            "tcb_status": "UpToDate",
            "advisory_ids": ["INTEL-SA-00001"],
            "td_attributes": {"debug": false},
            "uefi_event_logs": [
                {"type_name": "EV_EFI_BOOT_SERVICES_APPLICATION",
                 "details": {"device_paths": ["File(\\EFI\\BOOT\\shimx64.efi)"]},
                 "digests": [{"alg": "SHA-384", "digest": "aa"}]},
                {"details": {"data": {"domain": "tapp.0g.com"}},
                 "digest_matches_event": false,
                 "digests": [{"alg": "SHA-384", "digest": "bb"}]}
            ]
        })
    }

    fn assert_read_in_full(v: &AsVerdict) {
        assert_eq!(v.ear_status, "affirming");
        assert_eq!(v.tcb_status, "UpToDate");
        assert_eq!(v.advisories, 1);
        assert_eq!(v.executables, Some(3));
        assert_eq!(v.td_debug, Some(false));
        assert_eq!(v.replay_mismatches, 1);
        assert!(
            !v.measured.as_reference_pairs().is_empty(),
            "the boot digests"
        );
    }

    #[test]
    fn the_as_token_is_read_in_its_dotted_spelling() {
        let claims = serde_json::json!({"submods": {"cpu0": {
            "ear.status": "affirming",
            "ear.trustworthiness-vector": {"executables": 3},
            "ear.veraison.annotated-evidence": {"tdx": tdx_claims()},
        }}});
        assert_read_in_full(&as_verdict(&claims));
    }

    /// attestation-service builds from late 2026 (coco-as-grpc staged images).
    #[test]
    fn the_as_token_is_read_in_its_underscored_spelling() {
        let claims = serde_json::json!({"submods": {"cpu0": {
            "ear_status": "affirming",
            "ear_trustworthiness_vector": {"executables": 3},
            "ear_attester_claims": {"tee": "tdx", "claims": tdx_claims()},
        }}});
        assert_read_in_full(&as_verdict(&claims));
    }

    #[test]
    fn a_token_without_the_quote_s_claims_says_nothing_about_them() {
        let other_tee = serde_json::json!({"submods": {"cpu0": {
            "ear_status": "affirming",
            "ear_attester_claims": {"tee": "snp", "claims": tdx_claims()},
        }}});
        for claims in [serde_json::json!({}), other_tee] {
            let v = as_verdict(&claims);
            assert_eq!(v.tcb_status, "unknown");
            assert_eq!(v.td_debug, None);
            assert_eq!(v.executables, None);
            assert!(v.measured.as_reference_pairs().is_empty());
        }
    }

    #[test]
    fn a_bare_host_port_as_endpoint_stays_plaintext() {
        assert_eq!(as_grpc_url("1.2.3.4:50004"), "http://1.2.3.4:50004");
    }

    #[test]
    fn an_as_endpoint_that_names_its_scheme_is_not_downgraded() {
        // The bug this guards: prefixing unconditionally produced
        // "http://https://as.example:50004", so an operator who supplied a TLS
        // endpoint silently got plaintext or a connect error rather than TLS.
        assert_eq!(
            as_grpc_url("https://as.example:50004"),
            "https://as.example:50004"
        );
        assert_eq!(
            as_grpc_url("http://as.example:50004"),
            "http://as.example:50004"
        );
    }

    /// A TCG2 event log carrying the given `tapp.0g.com <op> <json>` events, in order.
    fn tcg_log(events: &[(&str, &str)]) -> String {
        let texts: Vec<String> = events
            .iter()
            .map(|(op, json)| format!("tapp.0g.com {} {}", op, json))
            .collect();
        aa_event_log_for_tests(&texts).0
    }

    fn anchors_event(scan: &str, kbs: &[&str]) -> String {
        serde_json::json!({
            "kbs_node_urls": kbs,
            "scan_url": scan,
            "scan_public_key": format!("0x{}", "ab".repeat(32)),
        })
        .to_string()
    }

    #[test]
    fn a_node_with_no_config_events_reports_no_anchors() {
        assert_eq!(eventlog_trust_anchors(&tcg_log(&[])).unwrap(), None);
    }

    /// A legacy `get_secret_resource` event with a key declaration, built with the
    /// same field builder the server uses. `attested` is what the KMS client reported.
    fn taken(app_id: &str, material: &str, last: u8, attested: bool) -> String {
        let mut event = serde_json::json!({
            "app_id": app_id, "operation": "get_secret_resource", "result": "success",
            "material": material,
        });
        let fields = crate::report_data::kms_event_fields(
            Some(&key(material, last)),
            Some(("https://kms-1:9443", attested)),
        );
        event.as_object_mut().unwrap().extend(fields);
        event.to_string()
    }

    fn key(material: &str, last: u8) -> crate::report_data::KmsKey {
        let mut secret = [0u8; 32];
        secret[31] = last;
        crate::report_data::KmsKey::of_secret(material, &secret).unwrap()
    }

    #[test]
    fn each_logged_key_is_judged_by_what_its_own_events_say() {
        let log = tcg_log(&[
            // Settings events say nothing about a key: the event of the key itself does.
            ("update_trust_anchors", &anchors_event("https://scan.a", &["https://kms-1:9443"])),
            ("get_secret_resource", &taken("a", "01", 1, false)),
            ("get_secret_resource", &taken("a", "0x02", 2, true)),
            // Unchecked, then checked: the same key, now known to be the cluster's.
            ("get_secret_resource", &taken("a", "03", 3, false)),
            ("get_secret_resource", &taken("a", "03", 3, true)),
            // And the reverse.
            ("get_secret_resource", &taken("a", "04", 4, true)),
            ("get_secret_resource", &taken("a", "04", 4, false)),
            ("get_secret_resource", &taken("b", "05", 5, true)),
            // This legacy TLS fixture has no address/public-key declaration.
            ("get_secret_resource", r#"{"app_id":"a","material":"746c73","kms_attested":true}"#),
        ]);
        let logged = eventlog_kms_keys(&log).unwrap();
        let checked_of = |app: &str, m: &str| {
            logged.iter().find(|l| l.app_id == app && l.key.material == m).map(|l| l.checked)
        };
        assert_eq!(checked_of("a", "01"), Some(false));
        assert_eq!(checked_of("a", "02"), Some(true), "0x02 is read as the KMS reads it");
        assert_eq!(checked_of("a", "03"), Some(true));
        assert_eq!(checked_of("a", "04"), Some(true));
        assert_eq!(checked_of("b", "05"), Some(true));
        assert_eq!(logged.len(), 5);
    }

    #[test]
    fn the_log_adds_what_runtime_data_does_not_list_and_counts_the_rest() {
        let log = tcg_log(&[
            ("get_secret_resource", &taken("a", "01", 1, true)),
            ("get_secret_resource", &taken("a", "02", 2, false)),
            ("get_secret_resource", &taken("b", "03", 3, true)),
        ]);
        // 02 is not listed (a restart that could not read the log back); 03 is app b's key,
        // listed under a; 09 no event names at all.
        let listed = vec![key("01", 1), key("03", 3), key("09", 9)];
        let log = kms_keys_from_log(&log, "a", &listed).unwrap();
        assert_eq!(log.logged_only, vec![key("02", 2)]);
        assert_eq!(log.unchecked, 1, "02, taken from an unchecked KMS");
        assert_eq!(log.unrecorded, 2, "03 and 09, which no event of app a names");
    }

    #[test]
    fn a_dev_image_proves_no_keys() {
        let dev = crate::refvalues::BootChain::Matched("gcp/uki/v0.8.0/dev.json".into());
        let prod = crate::refvalues::BootChain::Matched("gcp/uki/v0.8.0/prod.json".into());
        assert!(unattested_by(true, &Platform::Ok, &dev).is_some());
        assert_eq!(unattested_by(true, &Platform::Ok, &prod), None);
        // Reference values unavailable: nothing to tell, so not held against the node.
        assert_eq!(unattested_by(true, &Platform::Ok, &crate::refvalues::BootChain::NotChecked), None);
        assert!(unattested_by(false, &Platform::Ok, &prod).is_some(), "a log that does not replay");
    }

    #[test]
    fn one_key_listed_and_logged_is_not_counted_twice() {
        let conflicts = kms_key_conflicts([("0x01", vec![&key("ab", 1), &key("ab", 1)])]);
        assert!(conflicts.is_empty());
        let conflicts = kms_key_conflicts([("0x01", vec![&key("ab", 1), &key("ab", 2)])]);
        assert_eq!(conflicts.len(), 1);
        assert!(conflicts[0].addresses.iter().all(|(_, s)| s == &vec!["0x01".to_string()]));
    }

    #[test]
    fn anchors_come_from_the_claim_when_never_revised() {
        let log = tcg_log(&[(
            "claim_config",
            &anchors_event("https://scan.a", &["http://kms-1:9090"]),
        )]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert_eq!(a.scan_url, "https://scan.a");
        assert_eq!(a.kbs_node_urls, vec!["http://kms-1:9090"]);
        assert_eq!(a.revisions, 0);
    }

    #[test]
    fn the_newest_revision_wins_and_the_older_ones_are_counted_not_lost() {
        // The property under test: these are deliberately mutable, so an earlier value is
        // history rather than a conflict — but the count must still surface, because "this
        // node was re-pointed three times" is exactly what an auditor needs to notice.
        let log = tcg_log(&[
            ("claim_config", &anchors_event("https://scan.a", &["http://kms-1:9090"])),
            ("update_trust_anchors", &anchors_event("https://scan.b", &["http://kms-2:9090"])),
            ("update_trust_anchors", &anchors_event("https://scan.c", &["http://kms-3:9090"])),
        ]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert_eq!(a.scan_url, "https://scan.c");
        assert_eq!(a.kbs_node_urls, vec!["http://kms-3:9090"]);
        assert_eq!(a.revisions, 2);
    }

    #[test]
    fn a_second_claim_config_does_not_look_like_a_revision() {
        // Pre-baked mode re-claims on a process restart, so two claim_config events are
        // normal. Counting those as revisions would cry wolf on every restart.
        let log = tcg_log(&[
            ("claim_config", &anchors_event("https://scan.a", &["http://kms-1:9090"])),
            ("claim_config", &anchors_event("https://scan.a", &["http://kms-1:9090"])),
        ]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert_eq!(a.revisions, 0);
        assert_eq!(a.scan_url, "https://scan.a");
    }

    #[test]
    fn other_tapp_events_are_not_mistaken_for_config() {
        let log = tcg_log(&[
            ("start_app", r#"{"app_id":"x","result":"success"}"#),
            ("get_app_secret_key", r#"{"app_id":"x"}"#),
        ]);
        assert_eq!(eventlog_trust_anchors(&log).unwrap(), None);
    }

    #[test]
    fn a_claim_that_configured_no_verifier_reports_empty_rather_than_absent() {
        // "No verifier configured" and "no config event at all" are different states and a
        // caller must not read one as the other: the first means identity cannot be checked.
        let log = tcg_log(&[("claim_config", r#"{"owner":"0xabc","kbs_node_urls":[]}"#)]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(a.scan_url.is_empty());
        assert!(a.kbs_node_urls.is_empty());
    }

    /// Smallest thing `quote_report_data` will parse: v4 header (48 bytes) followed by a
    /// 584-byte body whose last 64 bytes are report_data.
    fn quote_with(report_data: &[u8]) -> String {
        let mut q = vec![0u8; 48 + 584];
        q[0..2].copy_from_slice(&4u16.to_le_bytes());
        q[48 + 520..48 + 584].copy_from_slice(report_data);
        B64.encode(q)
    }

    fn legacy_report_data(signer: &[u8]) -> Vec<u8> {
        let mut rd = vec![0u8; 64];
        rd[..signer.len()].copy_from_slice(signer);
        rd
    }

    #[test]
    fn new_metadata_is_parsed_only_after_hash_binding_and_does_not_block_legacy_signer() {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "signer":format!("0x{}",hex::encode(SIGNER)),"app_id":42,
            "identities":"invalid","key_commitments":[]
        })).unwrap();
        let evidence = serde_json::json!({"runtime_data":B64.encode(&bytes)});
        let bound = quote_with(&crate::report_data::report_data_of(&bytes));
        let read = read_report_data(&evidence,&bound,&[],"sandbox");
        assert!(read.is(&SIGNER));
        assert!(read.identity.present && read.identity.error.is_some());
        assert_eq!(read.app_id, None, "a malformed app_id names no app");
        let other = quote_with(&crate::report_data::report_data_of(b"other"));
        let read = read_report_data(&evidence,&other,&[],"sandbox");
        assert!(!read.identity.present && read.identity.identities.is_empty());
        assert!(read.signer.is_empty());
    }

    #[test]
    fn a_malformed_runtime_field_does_not_downgrade_to_legacy_report_data() {
        for runtime in [serde_json::json!(null),serde_json::json!({}),serde_json::json!(42)] {
            let quote=quote_with(&legacy_report_data(&SIGNER));
            let read=read_report_data(&serde_json::json!({"runtime_data":runtime}),&quote,&[],"sandbox");
            assert!(read.signer.is_empty() && !read.identity.present);
            assert!(read.structured);
        }
    }

    #[test]
    fn a_server_that_predates_runtime_data_still_has_its_signer_read() {
        let quote = quote_with(&legacy_report_data(&SIGNER));
        let a = read_report_data(&serde_json::json!({}), &quote, &[], "");
        assert!(a.is(&SIGNER));
        assert!(!a.structured);
        assert_eq!(a.fresh, None);
        assert!(a.note.is_empty());
    }

    #[test]
    fn runtime_data_removed_on_the_way_is_not_an_older_server() {
        // report_data that is a hash of runtime_data, not a padded signer: the evidence had it.
        let rd = crate::report_data::report_data_of(br#"{"signer":"0x01"}"#);
        let quote = quote_with(&rd);
        let a = read_report_data(&serde_json::json!({}), &quote, b"chal", "");
        assert!(a.signer.is_empty(), "nothing read from it");
        assert_eq!(a.fresh, Some(false), "not taken as made for this request");
        // Present but not hashing to it: the same.
        let a = read_report_data(
            &serde_json::json!({"runtime_data": B64.encode(br#"{"signer":"0x02"}"#)}),
            &quote,
            b"chal",
            "",
        );
        assert_eq!(a.fresh, Some(false));
    }

    #[test]
    fn sending_a_challenge_to_an_old_server_says_so_instead_of_failing_the_signer() {
        let quote = quote_with(&legacy_report_data(&SIGNER));
        let a = read_report_data(&serde_json::json!({}), &quote, b"chal", "");
        assert!(a.is(&SIGNER), "the signer binding still holds");
        assert_eq!(a.fresh, None, "not a failure — the server cannot answer it");
        assert!(a.note.contains("predates"), "got {}", a.note);
    }

    #[test]
    fn an_echoed_challenge_proves_the_quote_was_made_for_this_request() {
        let rdata = crate::report_data::RuntimeData::new(&SIGNER, b"chal").unwrap();
        let (bytes, rd) = rdata.seal().unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&bytes) });
        let a = read_report_data(&ev, &quote_with(&rd), b"chal", "");
        assert!(a.is(&SIGNER));
        assert!(a.structured);
        assert_eq!(a.fresh, Some(true));
        assert!(a.note.is_empty());
    }

    #[test]
    fn a_replayed_quote_is_caught_by_the_challenge_not_by_the_signer() {
        // Evidence produced for someone else's challenge: signer still binds, freshness does not.
        let rdata = crate::report_data::RuntimeData::new(&SIGNER, b"theirs").unwrap();
        let (bytes, rd) = rdata.seal().unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&bytes) });
        let a = read_report_data(&ev, &quote_with(&rd), b"mine", "");
        assert!(a.is(&SIGNER));
        assert_eq!(a.fresh, Some(false));
        assert!(a.note.contains("not echoed"), "got {}", a.note);
    }

    #[test]
    fn runtime_data_that_does_not_hash_to_the_quote_names_nobody() {
        // A structure swapped for one naming a different signer: it no longer reproduces
        // report_data, so nothing in it may be believed — including the signer.
        let (_, rd) = crate::report_data::RuntimeData::new(&SIGNER, b"chal")
            .unwrap()
            .seal()
            .unwrap();
        let (other, _) = crate::report_data::RuntimeData::new(&[0x22; 20], b"chal")
            .unwrap()
            .seal()
            .unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&other) });
        let a = read_report_data(&ev, &quote_with(&rd), b"chal", "");
        assert!(!a.is(&SIGNER));
        assert!(!a.is(&[0x22; 20]), "the swapped signer must not be believed either");
        assert!(a.note.contains("does not hash"), "got {}", a.note);
    }

    fn kms_key(material: &str, last: u8) -> crate::report_data::KmsKey {
        let mut secret = [0u8; 32];
        secret[31] = last;
        crate::report_data::KmsKey::of_secret(material, &secret).unwrap()
    }

    #[test]
    fn the_kms_keys_a_quote_vouches_for_are_read_back() {
        let mut rdata = crate::report_data::RuntimeData::new(&SIGNER, b"chal").unwrap();
        rdata.kms_keys = vec![kms_key("", 1), kms_key("7369676e6572", 2)];
        let (bytes, rd) = rdata.seal().unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&bytes) });
        let a = read_report_data(&ev, &quote_with(&rd), b"chal", "");
        assert!(a.is(&SIGNER));
        assert_eq!(a.kms_keys, rdata.kms_keys);
        assert!(a.note.is_empty(), "got {}", a.note);
    }

    #[test]
    fn a_kms_key_whose_address_is_not_its_public_keys_is_dropped_and_said() {
        let mut bad = kms_key("ab", 1);
        bad.address = kms_key("ab", 2).address;
        let mut rdata = crate::report_data::RuntimeData::new(&SIGNER, b"theirs").unwrap();
        rdata.kms_keys = vec![kms_key("", 1), bad];
        let (bytes, rd) = rdata.seal().unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&bytes) });
        let a = read_report_data(&ev, &quote_with(&rd), b"mine", "");
        assert_eq!(a.kms_keys, vec![kms_key("", 1)]);
        // Said alongside the challenge finding, not instead of it.
        assert!(a.note.contains("not echoed"), "got {}", a.note);
        assert!(a.note.contains("\"ab\""), "got {}", a.note);
    }

    #[test]
    fn kms_keys_in_runtime_data_that_does_not_hash_are_not_believed() {
        let (_, rd) = crate::report_data::RuntimeData::new(&SIGNER, b"chal").unwrap().seal().unwrap();
        let mut forged = crate::report_data::RuntimeData::new(&SIGNER, b"chal").unwrap();
        forged.kms_keys = vec![kms_key("", 1)];
        let (bytes, _) = forged.seal().unwrap();
        let ev = serde_json::json!({ crate::report_data::EVIDENCE_FIELD: B64.encode(&bytes) });
        let a = read_report_data(&ev, &quote_with(&rd), b"chal", "");
        assert!(a.kms_keys.is_empty());
    }

    #[test]
    fn recovering_legacy_kms_keys_from_the_log_cannot_bypass_the_quote_challenge() {
        let material = "70726f7669646572";
        let mut runtime = crate::report_data::RuntimeData::new(&SIGNER, b"old").unwrap();
        runtime.kms_keys = vec![key(material, 1)];
        let (bytes, rd) = runtime.seal().unwrap();
        let quote = quote_with(&rd);
        let log = tcg_log(&[("get_secret_resource", &taken("a", material, 1, true))]);
        for (evidence, challenge, accepted) in [
            (serde_json::json!({}), b"new".as_slice(), false),
            (serde_json::json!({"runtime_data":B64.encode(b"swapped")}), b"new".as_slice(), false),
            (serde_json::json!({"runtime_data":B64.encode(&bytes)}), b"new".as_slice(), false),
            (serde_json::json!({"runtime_data":B64.encode(&bytes)}), b"old".as_slice(), true),
        ] {
            let parsed = read_report_data(&evidence, &quote, challenge, "a");
            let logged = kms_keys_from_log(&log, "a", &parsed.kms_keys).unwrap();
            assert_eq!(parsed.kms_keys.len() + logged.logged_only.len(), 1);
            // This isolates the freshness policy after successful AS/replay checks;
            // quote_with is a parsing fixture, not a hardware-signed quote.
            let verdict = DirectVerdict {
                server: "https://node.example".into(),
                signer: parsed.signer,
                tls_public_key: parsed.tls_public_key,
                identity: parsed.identity,
                kms_keys: parsed.kms_keys,
                kms_keys_logged_only: logged.logged_only,
                kms_keys_unchecked: logged.unchecked,
                kms_keys_unrecorded: logged.unrecorded,
                quote_ok: true,
                fresh: parsed.fresh,
                ear_status: "affirming".into(),
                tcb_status: "UpToDate".into(),
                advisories: 0,
                boot_executables: None,
                boot_measurements: vec![],
                compose_hash: String::new(),
                images: vec![],
                claimed_owner: None,
                owner_conflict: None,
                app_resumed_differently: false,
                trust_anchors: None,
                replay_ok: true,
                boot_chain: crate::refvalues::BootChain::Matched("gcp/prod.json".into()),
                td_debug: Some(false),
                connection: ConnectionBinding::NotChecked,
                as_trust: AsTrust::Authenticated,
                note: parsed.note,
            };
            assert_eq!(verdict.kms_keys_attested(), accepted);
        }
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    fn node(fresh: Option<bool>, relayed: bool) -> NodeVerdict {
        NodeVerdict {
            signer: "0x11".into(),
            tee_url: String::new(),
            reachable: true,
            ear_status: "affirming".into(),
            tcb_status: "UpToDate".into(),
            advisories: 0,
            signer_ok: true,
            quote_ok: true,
            tls_public_key: String::new(),
            identity: Default::default(),
            kms_keys: Vec::new(),
            kms_keys_logged_only: Vec::new(),
            kms_keys_unchecked: 0,
            kms_keys_unrecorded: 0,
            compose_ok: true,
            volumes_ok: true,
            image_ok: true,
            boot_executables: None,
            boot_measurements: Vec::new(),
            owner_claim: None,
            trust_anchors: None,
            fresh,
            relayed_by: relayed.then(|| "https://tappscan.0g.ai".to_string()),
            replay_ok: true,
            boot_chain: crate::refvalues::BootChain::NotChecked,
            td_debug: Some(false),
            app_resumed_differently: false,
            connection: ConnectionBinding::NotChecked,
            as_trust: AsTrust::Unauthenticated,
            note: String::new(),
        }
    }

    #[test]
    fn a_debug_td_fails_whatever_else_passes() {
        assert!(matches!(platform("UpToDate", Some(true)), Platform::Fail(_)));
        // Unknown is not "probably fine": the attribute must be read to be ruled out.
        assert!(matches!(platform("UpToDate", None), Platform::Fail(_)));
    }

    #[test]
    fn a_trailing_tcb_warns_and_a_revoked_one_fails() {
        assert_eq!(platform("UpToDate", Some(false)), Platform::Ok);
        for lagging in ["OutOfDate", "SWHardeningNeeded", "ConfigurationNeeded", "OutOfDateConfigurationNeeded"] {
            assert!(matches!(platform(lagging, Some(false)), Platform::Warn(_)), "{lagging}");
        }
        assert!(matches!(platform("Revoked", Some(false)), Platform::Fail(_)));
    }

    #[test]
    fn the_debug_bit_is_read_parsed_or_raw() {
        let parsed = serde_json::json!({"td_attributes": {"debug": true}});
        assert_eq!(td_debug_of(&parsed), Some(true));
        // TDATTRIBUTES as seen on test-tapp (SEPT_VE_DISABLE only), then with DEBUG set.
        let raw = |h: &str| serde_json::json!({"quote": {"body": {"td_attributes": h}}});
        assert_eq!(td_debug_of(&raw("0000001000000000")), Some(false));
        assert_eq!(td_debug_of(&raw("0100001000000000")), Some(true));
        assert_eq!(td_debug_of(&serde_json::json!({})), None);
    }

    #[test]
    fn a_quote_made_for_another_request_never_passes() {
        assert!(!node(Some(false), false).reconciled());
        assert!(!node(Some(false), true).reconciled());
    }

    #[test]
    fn legacy_node_diagnostics_do_not_authenticate_kms_keys_without_a_challenge() {
        let legacy = node(None, false);
        assert!(legacy.reconciled());
        assert!(!legacy.kms_keys_attested());
        assert!(node(Some(true), false).kms_keys_attested());
        assert!(!node(Some(false), false).kms_keys_attested());
    }

    #[test]
    fn typed_identity_authentication_requires_the_full_trust_gate() {
        let mut n=node(Some(true),false);
        n.identity.present=true;
        n.boot_chain=crate::refvalues::BootChain::Matched("prod/gcp/v1.json".into());
        assert!(n.identity_attested());
        n.quote_ok=false; assert!(!n.identity_attested()); n.quote_ok=true;
        n.signer_ok=false; assert!(!n.identity_attested()); n.signer_ok=true;
        n.fresh=None; assert!(!n.identity_attested()); n.fresh=Some(true);
        n.replay_ok=false; assert!(!n.identity_attested()); n.replay_ok=true;
        n.compose_ok=false; assert!(!n.identity_attested()); n.compose_ok=true;
        n.image_ok=false; assert!(!n.identity_attested()); n.image_ok=true;
        n.td_debug=Some(true); assert!(!n.identity_attested()); n.td_debug=Some(false);
        n.boot_chain=crate::refvalues::BootChain::NotChecked; assert!(!n.identity_attested());
        n.boot_chain=crate::refvalues::BootChain::Matched("gcp/dev.json".into()); assert!(!n.identity_attested());
        n.boot_chain=crate::refvalues::BootChain::Matched("gcp/prod.json".into());
        n.identity.unchecked=1; assert!(n.identity_attested()); // provenance is a visible warning
        n.identity.error=Some("bad commitment".into()); assert!(!n.identity_attested());
    }

    fn holding(signer: &str, keys: &[(&str, u8)]) -> NodeVerdict {
        let mut n = node(Some(true), false);
        n.signer = signer.into();
        n.kms_keys = keys
            .iter()
            .map(|(material, last)| {
                let mut secret = [0u8; 32];
                secret[31] = *last;
                crate::report_data::KmsKey::of_secret(material, &secret).unwrap()
            })
            .collect();
        n
    }

    #[test]
    fn nodes_that_took_the_same_keys_agree() {
        let app = AppVerdict {
            app_id: "a".into(),
            nodes: vec![
                holding("0x01", &[("", 1), ("ab", 2)]),
                // A node that has not taken a material yet is not a disagreement.
                holding("0x02", &[("", 1)]),
            ],
        };
        assert!(app.kms_key_conflicts().is_empty());
    }

    #[test]
    fn two_keys_for_one_material_are_a_conflict_naming_both() {
        let app = AppVerdict {
            app_id: "a".into(),
            nodes: vec![
                holding("0x01", &[("", 1), ("ab", 2)]),
                holding("0x02", &[("", 1), ("ab", 3)]),
                holding("0x03", &[("ab", 2)]),
            ],
        };
        let conflicts = app.kms_key_conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].material, "ab");
        let signers: Vec<_> = conflicts[0].addresses.iter().map(|(_, s)| s.clone()).collect();
        assert!(signers.contains(&vec!["0x01".to_string(), "0x03".to_string()]), "{signers:?}");
        assert!(signers.contains(&vec!["0x02".to_string()]), "{signers:?}");
    }

    #[test]
    fn a_node_whose_runtime_data_names_another_signer_does_not_count() {
        let mut stranger = holding("0x02", &[("ab", 3)]);
        stranger.signer_ok = false;
        let app = AppVerdict {
            app_id: "a".into(),
            nodes: vec![holding("0x01", &[("ab", 2)]), stranger],
        };
        assert!(app.kms_key_conflicts().is_empty());
    }

    #[test]
    fn keys_from_evidence_that_did_not_verify_are_not_compared() {
        // Each of these nodes fails on its own; none may make the healthy one look like
        // it disagrees. A fabricated quote can name the registered signer and any key, so
        // signer_ok alone is not enough.
        let unverified: [fn(&mut NodeVerdict); 5] = [
            |n| n.quote_ok = false,
            |n| n.fresh = Some(false),
            |n| {
                n.fresh = None;
                n.relayed_by = Some("https://tappscan.0g.ai".into());
            },
            |n| n.td_debug = Some(true),
            |n| n.boot_chain = crate::refvalues::BootChain::Unknown { closest: None },
        ];
        for break_it in unverified {
            let mut odd = holding("0x02", &[("ab", 3)]);
            break_it(&mut odd);
            assert!(!odd.kms_keys_attested());
            let app = AppVerdict {
                app_id: "a".into(),
                nodes: vec![holding("0x01", &[("ab", 2)]), odd],
            };
            assert!(app.kms_key_conflicts().is_empty());
        }
        assert!(holding("0x01", &[]).kms_keys_attested());
    }

    #[test]
    fn one_node_with_two_keys_for_a_material_is_a_conflict() {
        // What a node lists after its KMS cluster was changed while it ran.
        let app = AppVerdict {
            app_id: "a".into(),
            nodes: vec![holding("0x01", &[("ab", 2), ("ab", 3)])],
        };
        let conflicts = app.kms_key_conflicts();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].addresses.len(), 2);
    }

    #[test]
    fn through_a_relay_freshness_must_be_proven() {
        assert!(node(Some(true), true).reconciled());
        // An old server cannot echo a challenge, so a relay could be replaying its quote.
        assert!(!node(None, true).reconciled());
    }

    #[test]
    fn fetched_directly_an_old_server_still_passes() {
        assert!(node(None, false).reconciled());
        assert!(node(Some(true), false).reconciled());
    }

    #[test]
    fn an_event_log_that_does_not_replay_proves_nothing_read_from_it() {
        let mut n = node(Some(true), false);
        n.replay_ok = false;
        assert!(!n.reconciled());
    }

    #[test]
    fn a_resumed_app_state_the_boot_did_not_measure_fails_the_node() {
        let mut n = node(Some(true), false);
        assert!(n.reconciled());
        n.app_resumed_differently = true;
        assert!(!n.reconciled());
    }

    #[test]
    fn each_known_registry_has_its_own_relay() {
        assert_eq!(
            known_relay("0x2Ce80374318B1d7Fb3345724457a182E0ad165c9"),
            Some("https://tappscan-testnet.34-122-75-6.sslip.io")
        );
        assert_eq!(
            known_relay("0x54874F536301c993922Dd95097e3902e7FBfe612"),
            Some("https://tappscan.0g.ai")
        );
        // The relay only serves nodes of the registry it scans; a different one gets none.
        assert_eq!(known_relay("0x5f0d9c243048F5a55468472c6F090184E2E333c7"), None);
    }

    #[test]
    fn the_relay_url_names_the_node_and_carries_the_challenge() {
        let u = relay_url("https://tappscan.0g.ai", "0g-kms", "0xabc", &[0x01, 0xff]).unwrap();
        assert_eq!(
            u.as_str(),
            "https://tappscan.0g.ai/api/apps/0g-kms/nodes/0xabc/evidence?nonce=0x01ff"
        );
        // A base with a path (the mainnet instance) keeps it; a trailing slash adds nothing.
        let u = relay_url("https://tappscan.0g.ai/mainnet/", "a", "0x1", &[0x02]).unwrap();
        assert_eq!(
            u.as_str(),
            "https://tappscan.0g.ai/mainnet/api/apps/a/nodes/0x1/evidence?nonce=0x02"
        );
    }

    #[test]
    fn an_app_id_cannot_steer_the_request_elsewhere() {
        let u = relay_url("https://scan", "../../keys", "0x1", &[0x00]).unwrap();
        assert!(u.path().starts_with("/api/apps/"), "{}", u);
        assert!(!u.path().contains("/keys/") && u.path().contains("%2F"), "{}", u);
    }
}

#[cfg(test)]
mod resumed_apps_tests {
    use super::resumed_claim_tests::log_of;
    use super::*;

    fn op(op: &str, app: &str, deployer: &str, compose: &str, image: &str) -> String {
        format!(
            r#"tapp.0g.com {op} {{"app_id":"{app}","operation":"{op}","result":"success","compose_hash":"{compose}","volumes_hash":{{"a.conf":"01"}},"image_hash":{{"web":"{image}"}},"deployer":"{deployer}"}}"#
        )
    }

    fn resumed(apps: &[(&str, &str, &str, &str)]) -> String {
        let list: Vec<_> = apps
            .iter()
            .map(|(app, deployer, compose, image)| {
                let (volumes, images) = if compose.is_empty() {
                    (serde_json::json!({}), serde_json::json!({}))
                } else {
                    (serde_json::json!({"a.conf": "01"}), serde_json::json!({"web": image}))
                };
                serde_json::json!({"app_id": app, "deployer": deployer, "compose_hash": compose,
                                   "volumes_hash": volumes, "image_hash": images})
            })
            .collect();
        format!(
            "tapp.0g.com apps_resumed {}",
            serde_json::json!({"operation": "apps_resumed", "apps": list, "timestamp": 1})
        )
    }

    fn differs(events: &[String]) -> bool {
        eventlog_app_resumed_differently(&log_of(events), "app").unwrap()
    }

    #[test]
    fn a_resume_of_what_was_started_is_not_a_finding() {
        assert!(!differs(&[op("start_app", "app", "0xa", "c1", "sha256:1"), resumed(&[("app", "0xa", "c1", "sha256:1")])]));
        // A pulled image, then a stop: the resume follows both.
        assert!(!differs(&[
            op("start_app", "app", "0xa", "c1", "sha256:1"),
            op("start_service", "app", "0xa", "c1", "sha256:2"),
            resumed(&[("app", "0xa", "c1", "sha256:2")]),
        ]));
        assert!(!differs(&[
            op("start_app", "app", "0xa", "c1", "sha256:1"),
            op("stop_app", "app", "0xa", "c1", "sha256:1"),
            resumed(&[("app", "0xa", "", "")]),
        ]));
        // A process that stopped between measuring a stop and recording it: an earlier,
        // genuine state.
        assert!(!differs(&[
            op("start_app", "app", "0xa", "c1", "sha256:1"),
            op("stop_app", "app", "0xa", "c1", "sha256:1"),
            resumed(&[("app", "0xa", "c1", "sha256:1")]),
        ]));
        // Other apps in the list are theirs to answer for.
        assert!(!differs(&[op("start_app", "app", "0xa", "c1", "sha256:1"), resumed(&[("app", "0xa", "c1", "sha256:1"), ("other", "0xb", "c9", "sha256:9")])]));
        // No resume at all: nothing to judge.
        assert!(!differs(&[op("start_app", "app", "0xa", "c1", "sha256:1")]));
    }

    #[test]
    fn a_changed_state_file_shows() {
        // Another owner, another compose, an image never pulled, an app never started.
        assert!(differs(&[op("start_app", "app", "0xa", "c1", "sha256:1"), resumed(&[("app", "0xb", "c1", "sha256:1")])]));
        assert!(differs(&[op("start_app", "app", "0xa", "c1", "sha256:1"), resumed(&[("app", "0xa", "c2", "sha256:1")])]));
        assert!(differs(&[op("start_app", "app", "0xa", "c1", "sha256:1"), resumed(&[("app", "0xa", "c1", "sha256:2")])]));
        assert!(differs(&[resumed(&[("app", "0xa", "c1", "sha256:1")])]));
        // Rolled back two changes: a genuine state, but not one a crash can leave.
        assert!(differs(&[
            op("start_app", "app", "0xa", "c1", "sha256:1"),
            op("start_service", "app", "0xa", "c1", "sha256:2"),
            op("stop_app", "app", "0xa", "c1", "sha256:2"),
            resumed(&[("app", "0xa", "c1", "sha256:1")]),
        ]));
        // And it stays a finding: a later start does not erase what the file held.
        assert!(differs(&[
            op("start_app", "app", "0xa", "c1", "sha256:1"),
            resumed(&[("app", "0xb", "c1", "sha256:1")]),
            op("start_app", "app", "0xa", "c1", "sha256:1"),
        ]));
    }
}

#[cfg(test)]
mod resumed_claim_tests {
    use super::*;

    /// A minimal CCEL: the header the walkers skip, then one tapp event per entry.
    pub(super) fn log_of(events: &[String]) -> String {
        aa_event_log_for_tests(events).0
    }

    fn ev(op: &str, owner: &str, scan: &str) -> String {
        format!(
            r#"tapp.0g.com {op} {{"owner":"{owner}","kbs_node_urls":["https://kms:9443"],"scan_url":"{scan}","scan_public_key":"0x01"}}"#
        )
    }

    #[test]
    fn a_configured_claim_that_names_no_verifier_resumes_as_itself() {
        // A configured claim at startup before 0.12.0 recorded the KMS nodes only; its resume
        // states every field, empty where there is no verifier.
        let claim =
            r#"tapp.0g.com claim_config {"owner":"0xa","kbs_node_urls":["https://kms:9443"]}"#;
        let resumed = r#"tapp.0g.com claim_resumed {"owner":"0xa","kbs_node_urls":["https://kms:9443"],"scan_url":"","scan_public_key":"","config_resumed":true}"#;
        let a = eventlog_trust_anchors(&log_of(&[claim.into(), resumed.into()]))
            .unwrap()
            .unwrap();
        assert!(!a.resumed_differently && !a.ever_resumed_differently);
    }

    #[test]
    fn a_resumed_claim_with_no_claim_before_it_fails_the_owner_check() {
        let log = log_of(&[ev("claim_resumed", "0xa", "https://s1")]);
        assert!(eventlog_claim_config_owner(&log).is_err());
        let log = log_of(&[
            ev("claim_config", "0xa", "https://s1"),
            ev("claim_resumed", "0xa", "https://s1"),
        ]);
        assert_eq!(
            eventlog_claim_config_owner(&log).unwrap(),
            Some("0xa".into())
        );
    }

    #[test]
    fn a_resume_that_repeats_the_state_is_not_a_finding() {
        let log = log_of(&[ev("claim_config", "0xa", "https://s1"), ev("claim_resumed", "0xa", "https://s1")]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(!a.resumed_differently);
        assert_eq!(a.scan_url, "https://s1");
        assert_eq!(eventlog_claim_config_owner(&log).unwrap().as_deref(), Some("0xa"));
    }

    #[test]
    fn a_resume_after_an_update_compares_with_the_update() {
        let log = log_of(&[
            ev("claim_config", "0xa", "https://s1"),
            ev("update_trust_anchors", "0xa", "https://s2"),
            ev("claim_resumed", "0xa", "https://s2"),
        ]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(!a.resumed_differently);
        assert_eq!((a.scan_url.as_str(), a.revisions), ("https://s2", 1));
    }

    #[test]
    fn anchors_changed_between_processes_are_reported() {
        let log = log_of(&[ev("claim_config", "0xa", "https://s1"), ev("claim_resumed", "0xa", "https://evil")]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(a.resumed_differently);
        assert_eq!(a.scan_url, "https://evil");
    }

    #[test]
    fn a_config_that_was_not_carried_over_is_not_called_changed() {
        let mut resumed = ev("claim_resumed", "0xa", "");
        resumed = resumed.replace(r#""scan_public_key""#, r#""config_resumed":false,"scan_public_key""#);
        let log = log_of(&[ev("claim_config", "0xa", "https://s1"), resumed]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(a.not_carried_over);
        assert!(!a.resumed_differently);
    }

    #[test]
    fn an_unreadable_config_is_told_apart_from_an_absent_one() {
        let with = |state: &str| {
            ev("claim_resumed", "0xa", "").replace(
                r#""scan_public_key""#,
                &format!(r#""config_resumed":{state},"scan_public_key""#),
            )
        };
        let a = eventlog_trust_anchors(&log_of(&[ev("claim_config", "0xa", "https://s1"), with(r#""absent""#)]))
            .unwrap()
            .unwrap();
        assert!(a.not_carried_over && !a.config_unreadable && !a.resumed_differently);
        let a = eventlog_trust_anchors(&log_of(&[ev("claim_config", "0xa", "https://s1"), with(r#""unreadable""#)]))
            .unwrap()
            .unwrap();
        assert!(a.config_unreadable && !a.not_carried_over && !a.resumed_differently);
        // A later update measures the anchors in force again.
        let a = eventlog_trust_anchors(&log_of(&[
            ev("claim_config", "0xa", "https://s1"),
            with(r#""unreadable""#),
            ev("update_trust_anchors", "0xa", "https://s1"),
        ]))
        .unwrap()
        .unwrap();
        assert!(!a.config_unreadable);
    }

    #[test]
    fn a_later_update_clears_the_finding_but_not_its_history() {
        let log = log_of(&[
            ev("claim_config", "0xa", "https://s1"),
            ev("claim_resumed", "0xa", "https://evil"),
            ev("update_trust_anchors", "0xa", "https://s1"),
        ]);
        let a = eventlog_trust_anchors(&log).unwrap().unwrap();
        assert!(!a.resumed_differently);
        assert!(a.ever_resumed_differently);
        assert_eq!(a.scan_url, "https://s1");
    }

    #[test]
    fn an_owner_changed_between_processes_is_inconsistent() {
        let log = log_of(&[ev("claim_config", "0xa", "https://s1"), ev("claim_resumed", "0xb", "https://s1")]);
        assert!(eventlog_claim_config_owner(&log).is_err());
    }
}

#[cfg(test)]
mod connection_binding_tests {
    use super::{
        why_node_unattested, AsTrust, AttestedConnection, ConnectionBinding, DirectVerdict,
        NodeVerdict,
    };
    use crate::bound_tls::{Connection, Exporter};
    use crate::refvalues::BootChain;

    /// A verdict whose quote, replay and platform all pass, on a published prod image.
    fn verdict(connection: ConnectionBinding) -> DirectVerdict {
        DirectVerdict {
            server: "https://node.example:50052".into(),
            signer: "0x11".into(),
            tls_public_key: String::new(),
            identity: Default::default(),
            kms_keys: vec![],
            kms_keys_logged_only: vec![],
            kms_keys_unchecked: 0,
            kms_keys_unrecorded: 0,
            quote_ok: true,
            fresh: Some(true),
            ear_status: "affirming".into(),
            tcb_status: "UpToDate".into(),
            advisories: 0,
            boot_executables: None,
            boot_measurements: vec![],
            compose_hash: String::new(),
            images: vec![],
            claimed_owner: None,
            owner_conflict: None,
            app_resumed_differently: false,
            trust_anchors: None,
            replay_ok: true,
            boot_chain: BootChain::Matched("uki/v0.12.0/prod.json".into()),
            td_debug: Some(false),
            connection,
            as_trust: AsTrust::Authenticated,
            note: String::new(),
        }
    }

    /// A registered node of the app that reconciles and passes, reached over a connection
    /// whose binding is `connection`.
    fn node(connection: ConnectionBinding) -> NodeVerdict {
        let mut v = NodeVerdict::unreached("0x11".into());
        v.reachable = true;
        v.quote_ok = true;
        v.signer_ok = true;
        v.compose_ok = true;
        v.volumes_ok = true;
        v.image_ok = true;
        v.replay_ok = true;
        v.fresh = Some(true);
        v.tcb_status = "UpToDate".into();
        v.td_debug = Some(false);
        v.boot_chain = BootChain::Matched("uki/v0.12.0/prod.json".into());
        v.connection = connection;
        v.as_trust = AsTrust::Authenticated;
        v
    }

    const NOT_BOUND: [ConnectionBinding; 7] = [
        ConnectionBinding::NotChecked,
        ConnectionBinding::Absent,
        ConnectionBinding::Mismatch,
        ConnectionBinding::OtherApp,
        ConnectionBinding::OtherKey,
        ConnectionBinding::NodeUnattested,
        ConnectionBinding::NodeUnchecked,
    ];

    #[test]
    fn an_app_over_a_node_that_does_not_vouch_fails_unless_only_the_boot_chain_is_unknown() {
        // A node that names no connection predates the binding: an older server.
        assert_eq!(
            why_node_unattested(&verdict(ConnectionBinding::Absent)),
            ConnectionBinding::Absent
        );
        // One that names another connection, app or key was relayed.
        for c in [
            ConnectionBinding::Mismatch,
            ConnectionBinding::OtherApp,
            ConnectionBinding::OtherKey,
        ] {
            assert_eq!(
                why_node_unattested(&verdict(c)),
                ConnectionBinding::Mismatch,
                "{c:?}"
            );
        }
        // Bound, and only the boot chain unchecked: unknown, not wrong.
        let mut v = verdict(ConnectionBinding::Bound);
        v.boot_chain = BootChain::NotChecked;
        assert_eq!(why_node_unattested(&v), ConnectionBinding::NodeUnchecked);
        // Bound, but a dev image, or more than the boot chain missing: fails.
        let mut dev = verdict(ConnectionBinding::Bound);
        dev.boot_chain = BootChain::Matched("uki/v0.10.0/dev.json".into());
        assert_eq!(why_node_unattested(&dev), ConnectionBinding::NodeUnattested);
        let mut v = verdict(ConnectionBinding::Bound);
        v.boot_chain = BootChain::NotChecked;
        v.replay_ok = false;
        assert_eq!(why_node_unattested(&v), ConnectionBinding::NodeUnattested);
        assert!(ConnectionBinding::NodeUnchecked.problem().is_some());
    }

    #[test]
    fn evidence_names_its_peer_by_a_verified_quote_whatever_the_image() {
        assert!(verdict(ConnectionBinding::Bound).names_its_peer());
        let mut dev = verdict(ConnectionBinding::Bound);
        dev.boot_chain = BootChain::Matched("uki/v0.10.0/dev.json".into());
        assert!(
            dev.names_its_peer(),
            "who is at the other end, not whether to trust it"
        );
        assert!(!dev.connection_attested());
        let mut forged = verdict(ConnectionBinding::Bound);
        forged.quote_ok = false;
        assert!(!forged.names_its_peer(), "an unverified quote says nothing");
        for c in NOT_BOUND {
            assert!(!verdict(c).names_its_peer(), "{c:?}");
        }
    }

    #[test]
    fn a_node_vouches_for_its_apps_only_running_a_published_tapp_image() {
        // Anything else at the other end can have another node make an app's evidence for
        // this connection, through that node's socket, and pass it on.
        assert!(verdict(ConnectionBinding::Bound).vouches_for_its_apps());
        let mut dev = verdict(ConnectionBinding::Bound);
        dev.boot_chain = BootChain::Matched("uki/v0.10.0/dev.json".into());
        assert!(
            dev.names_its_peer() && !dev.vouches_for_its_apps(),
            "a dev image"
        );
        let mut v = verdict(ConnectionBinding::Bound);
        v.boot_chain = BootChain::Unknown { closest: None };
        assert!(!v.vouches_for_its_apps(), "an unpublished image");
        let mut v = verdict(ConnectionBinding::Bound);
        v.boot_chain = BootChain::NotChecked;
        assert!(!v.vouches_for_its_apps(), "an image not checked");
        let mut v = verdict(ConnectionBinding::Bound);
        v.replay_ok = false;
        assert!(
            !v.vouches_for_its_apps(),
            "an event log that does not replay"
        );
        let mut v = verdict(ConnectionBinding::Bound);
        v.td_debug = Some(true);
        assert!(!v.vouches_for_its_apps(), "a debug TD");
        let mut v = verdict(ConnectionBinding::Bound);
        v.quote_ok = false;
        assert!(!v.vouches_for_its_apps(), "an unverified quote");
        for c in NOT_BOUND {
            assert!(!verdict(c).vouches_for_its_apps(), "{c:?}");
        }
    }

    #[test]
    fn only_a_bound_connection_to_a_verified_published_image_is_attested() {
        assert!(verdict(ConnectionBinding::Bound).connection_attested());
        for c in NOT_BOUND {
            assert!(!verdict(c).connection_attested(), "{c:?} must not pass");
        }
        let mut v = verdict(ConnectionBinding::Bound);
        v.quote_ok = false;
        assert!(
            !v.connection_attested(),
            "the binding is only as good as the quote"
        );
        let mut v = verdict(ConnectionBinding::Bound);
        v.boot_chain = BootChain::NotChecked;
        assert!(
            !v.connection_attested(),
            "an unchecked image is not attested"
        );
        let mut v = verdict(ConnectionBinding::Bound);
        v.replay_ok = false;
        assert!(!v.connection_attested());
        let mut v = verdict(ConnectionBinding::Bound);
        v.td_debug = Some(true);
        assert!(!v.connection_attested(), "a debug TD vouches for nothing");
    }

    #[test]
    fn an_app_endpoint_is_attested_only_bound_and_reconciled_with_the_registry() {
        assert!(node(ConnectionBinding::Bound).connection_attested());
        for c in NOT_BOUND {
            assert!(!node(c).connection_attested(), "{c:?} must not pass");
        }
        // Each thing the registry records must hold: a bound connection to a TEE that is
        // not this app's registered node, or runs something else, is not this app.
        for unreconciled in [
            |v: &mut NodeVerdict| v.signer_ok = false,
            |v: &mut NodeVerdict| v.compose_ok = false,
            |v: &mut NodeVerdict| v.volumes_ok = false,
            |v: &mut NodeVerdict| v.image_ok = false,
            |v: &mut NodeVerdict| v.fresh = Some(false),
        ] {
            let mut v = node(ConnectionBinding::Bound);
            unreconciled(&mut v);
            assert!(!v.connection_attested());
        }
        let mut v = node(ConnectionBinding::Bound);
        v.boot_chain = BootChain::Matched("uki/v0.12.0/dev.json".into());
        assert!(
            !v.connection_attested(),
            "a dev image's operator has a shell in the TD"
        );
    }

    #[test]
    fn nothing_is_attested_through_an_as_neither_pinned_nor_on_this_machine() {
        // Its verdict could come from whoever is on the path to it, quote and all — even one
        // the caller named, which is shown to them but not sent on.
        for trust in [AsTrust::Unauthenticated, AsTrust::Chosen] {
            let mut d = verdict(ConnectionBinding::Bound);
            d.as_trust = trust;
            assert!(!d.connection_attested(), "{trust:?}");
            let mut n = node(ConnectionBinding::Bound);
            n.as_trust = trust;
            assert!(!n.connection_attested(), "{trust:?}");
        }
    }

    #[test]
    fn whatever_fails_the_node_in_verify_app_fails_the_connection_too() {
        let mut v = node(ConnectionBinding::Bound);
        v.owner_claim = Some(Err("0xother".into()));
        assert!(!v.connection_attested(), "claimed by someone else");
        let mut v = node(ConnectionBinding::Bound);
        v.kms_keys_unrecorded = 1;
        assert!(!v.connection_attested(), "another app's KMS keys");
        let mut v = node(ConnectionBinding::Bound);
        v.identity.present = true;
        v.identity.error = Some("bad".into());
        assert!(!v.connection_attested(), "invalid typed identities");
        let mut d = verdict(ConnectionBinding::Bound);
        d.kms_keys_unrecorded = 1;
        assert!(!d.connection_attested(), "direct mode refuses the same");
    }

    #[test]
    fn an_as_is_trusted_pinned_on_this_machine_or_named_by_the_caller() {
        use super::{AsCheck, AsTrust::*, DEFAULT_AS_ENDPOINT};
        let trust = |endpoint, pubkey| {
            AsCheck {
                endpoint,
                pubkey,
                policy_ids: &[],
                refs: None,
            }
            .trust()
        };
        assert_eq!(trust("https://as:50004", Some("0xab")), Authenticated);
        assert_eq!(trust(DEFAULT_AS_ENDPOINT, Some("0xab")), Authenticated);
        // One's own AS, on this machine: nothing on the path to it.
        for own in [
            "127.0.0.1:50004",
            "http://127.0.0.1:50004",
            "localhost:50004",
            "http://LOCALHOST:50004",
            "[::1]:50004",
            "http://[::1]:50004/",
            "127.8.9.10:50004",
            "http://as.example@127.0.0.1:50004",
        ] {
            assert_eq!(trust(own, None), Authenticated, "{own}");
        }
        // Unpinned elsewhere — a pin counts over https:// only — an AS named in place of the
        // default is the caller's choice, path and all.
        for (named, pin) in [
            ("https://as:50004", None),
            ("https://as:50004", Some("")),
            ("as:50004", Some("0xab")),
            ("http://as:50004", Some("0xab")),
            ("localhost.example:50004", None),
            ("http://127.0.0.1@as.example:50004", None),
            ("http://as.example:50004/127.0.0.1", None),
            ("10.0.0.1:50004", None),
            ("[::2]:50004", None),
        ] {
            assert_eq!(trust(named, pin), Chosen, "{named}");
        }
        // The default however written, or no AS named at all, is nobody's choice.
        for default in [
            DEFAULT_AS_ENDPOINT,
            "tappscan.0g.ai:50004",
            "http://TappScan.0G.ai:50004",
            "https://tappscan.0g.ai.:50004",
            "https://someone@tappscan.0g.ai:50004",
            "https://tappscan.0g.ai/",
            "",
        ] {
            assert_eq!(trust(default, None), Unauthenticated, "{default}");
        }
        assert_eq!(trust("tappscan.0g.ai:50004", Some("0xab")), Unauthenticated);
        // What each is good for: looked at, or sent on.
        assert!(Authenticated.shown() && Authenticated.vouches());
        assert!(Chosen.shown() && !Chosen.vouches());
        assert!(!Unauthenticated.shown() && !Unauthenticated.vouches());
    }

    const OURS: Exporter = Exporter([0xab; 32]);
    const KEY: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

    fn ours() -> Connection {
        Connection {
            exporter: OURS,
            peer_key: KEY.to_string(),
        }
    }

    fn attested<'a>(exporter: &'a str, app: Option<&'a str>) -> AttestedConnection<'a> {
        AttestedConnection {
            exporter,
            app,
            tls_public_key: KEY,
        }
    }

    fn of(exporter: &str, app: Option<&str>, ours: Option<&Connection>) -> ConnectionBinding {
        ConnectionBinding::of(attested(exporter, app), "app", ours)
    }

    #[test]
    fn evidence_naming_this_connection_and_its_key_for_the_app_asked_about_is_bound() {
        let attested = OURS.to_hex();
        assert_eq!(
            of(&attested, Some("app"), Some(&ours())),
            ConnectionBinding::Bound
        );
        assert_eq!(
            of(
                &attested.to_uppercase().replacen("0X", "0x", 1),
                Some("app"),
                Some(&ours())
            ),
            ConnectionBinding::Bound
        );
        let key = KEY.trim_start_matches("0x");
        let a = AttestedConnection {
            tls_public_key: key,
            ..self::attested(&attested, Some("app"))
        };
        assert_eq!(
            ConnectionBinding::of(a, "app", Some(&ours())),
            ConnectionBinding::Bound,
            "the key with or without 0x"
        );
    }

    #[test]
    fn evidence_naming_another_connection_is_a_mismatch() {
        let other = Exporter([0xcd; 32]).to_hex();
        assert_eq!(
            of(&other, Some("app"), Some(&ours())),
            ConnectionBinding::Mismatch
        );
    }

    #[test]
    fn evidence_for_another_app_or_for_the_node_is_not_this_app() {
        let attested = OURS.to_hex();
        assert_eq!(
            of(&attested, Some("other"), Some(&ours())),
            ConnectionBinding::OtherApp
        );
        assert_eq!(
            of(&attested, Some(""), Some(&ours())),
            ConnectionBinding::OtherApp,
            "the node's own evidence is not an app's"
        );
        assert_eq!(
            of(&attested, None, Some(&ours())),
            ConnectionBinding::OtherApp
        );
        assert_eq!(
            ConnectionBinding::of(self::attested(&attested, Some("app")), "", Some(&ours())),
            ConnectionBinding::OtherApp,
            "an app's evidence is not the node's"
        );
    }

    #[test]
    fn evidence_attesting_another_key_or_none_is_not_this_connections_peer() {
        let exporter = OURS.to_hex();
        for key in [
            "",
            "0x",
            "0x2222222222222222222222222222222222222222222222222222222222222222",
        ] {
            let a = AttestedConnection {
                tls_public_key: key,
                ..attested(&exporter, Some("app"))
            };
            assert_eq!(
                ConnectionBinding::of(a, "app", Some(&ours())),
                ConnectionBinding::OtherKey,
                "attested key {key:?}"
            );
        }
        assert!(ConnectionBinding::OtherKey.problem().is_some());
    }

    /// verify-app --server https://<tapp-server> --app-id <app>: the app's evidence attests
    /// the app's key, while the connection is made with tapp-server's.
    #[test]
    fn an_app_s_evidence_from_tapp_server_is_bound_through_the_node_s_own() {
        const APP_KEY: &str = "0x3333333333333333333333333333333333333333333333333333333333333333";
        let exporter = OURS.to_hex();
        let app = AttestedConnection {
            tls_public_key: APP_KEY,
            ..attested(&exporter, Some("app"))
        };
        let through =
            |a, node_key| ConnectionBinding::through_node(a, "app", Some(&ours()), node_key);
        assert_eq!(
            ConnectionBinding::of(app, "app", Some(&ours())),
            ConnectionBinding::OtherKey,
            "judged as its own holder's, it would fail every healthy node"
        );
        assert_eq!(
            through(app, Some(KEY)),
            ConnectionBinding::Bound,
            "the node's evidence on this connection attested the key it was made with"
        );
        assert_eq!(
            through(app, None),
            ConnectionBinding::NodeUnattested,
            "the node's own evidence did not attest the connection"
        );
        let elsewhere = Exporter([0xcd; 32]).to_hex();
        assert_eq!(
            through(attested(&elsewhere, Some("app")), Some(KEY)),
            ConnectionBinding::Mismatch,
            "the app's evidence must still name this connection"
        );
        assert_eq!(
            through(attested(&elsewhere, Some("app")), None),
            ConnectionBinding::Mismatch,
            "naming another connection is a relay, whatever the node's own evidence says"
        );
        assert_eq!(
            through(attested(&exporter, Some("other")), Some(KEY)),
            ConnectionBinding::OtherApp
        );
        assert_eq!(
            through(attested("", Some("app")), Some(KEY)),
            ConnectionBinding::Mismatch,
            "the node binds what it answers, so naming no connection is someone else's answer"
        );
        assert_eq!(
            ConnectionBinding::through_node(app, "app", None, Some(KEY)),
            ConnectionBinding::NotChecked
        );
        assert!(ConnectionBinding::NodeUnattested.problem().is_some());
    }

    #[test]
    fn a_node_that_names_no_connection_is_absent_not_bound() {
        assert_eq!(
            of("", Some("app"), Some(&ours())),
            ConnectionBinding::Absent
        );
    }

    #[test]
    fn without_a_connection_of_our_own_nothing_is_checked() {
        assert_eq!(
            of(&OURS.to_hex(), Some("app"), None),
            ConnectionBinding::NotChecked
        );
    }
}

#[cfg(test)]
mod event_log_tests {
    use super::*;

    fn start(compose: &str) -> String {
        format!(
            r#"tapp.0g.com start_app {{"app_id":"a","result":"success","compose_hash":"{compose}"}}"#
        )
    }

    /// A v4 quote stating `rtmr3`.
    fn quote(rtmr3: &[u8; 48]) -> String {
        let mut q = vec![0u8; 48 + 584];
        q[0] = 4;
        q[48 + 472..48 + 520].copy_from_slice(rtmr3);
        B64.encode(q)
    }

    fn with_bytes(log_b64: &str, extra: &[u8]) -> String {
        let mut log = B64.decode(log_b64).unwrap();
        log.extend_from_slice(extra);
        B64.encode(log)
    }

    /// One AAEL event in RTMR3, as raw bytes, with `digest` as its SHA-384.
    fn raw_event(text: &str, tag: u32, digest: Option<&[u8]>) -> Vec<u8> {
        use sha2::{Digest, Sha384};
        let mut data = tag.to_le_bytes().to_vec();
        data.extend_from_slice(&(text.len() as u32).to_le_bytes());
        data.extend_from_slice(text.as_bytes());
        let own = Sha384::digest(&data);
        let mut b = RTMR3_MR_INDEX.to_le_bytes().to_vec();
        b.extend_from_slice(&EV_EVENT_TAG.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&TPM_ALG_SHA384.to_le_bytes());
        b.extend_from_slice(digest.unwrap_or(&own));
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&data);
        b
    }

    #[test]
    fn a_log_as_the_agent_writes_it_replays_and_reads() {
        let (log, rtmr3) = aa_event_log_for_tests(&[start("c1"), start("c2")]);
        assert!(rtmr3_replays(&log, &quote(&rtmr3)).is_ok());
        assert_eq!(
            latest_successful_start(&log, "a")
                .unwrap()
                .unwrap()
                .compose_hash,
            "c2"
        );
        // The agent's end marker changes nothing.
        let ended = with_bytes(&log, &[0xff; 8]);
        assert!(rtmr3_replays(&ended, &quote(&rtmr3)).is_ok());
    }

    #[test]
    fn a_service_restarted_on_another_image_is_what_the_app_runs() {
        let started = r#"tapp.0g.com start_app {"app_id":"a","result":"success","compose_hash":"c","image_hash":{"web":"sha256:registered"}}"#;
        let swapped = r#"tapp.0g.com start_service {"app_id":"a","result":"success","compose_hash":"c","image_hash":{"web":"sha256:other"}}"#;
        let (log, _) = aa_event_log_for_tests(&[started.into(), swapped.into()]);
        let now = latest_successful_start(&log, "a").unwrap().unwrap();
        assert_eq!(now.image_hash["web"], "sha256:other");
        // Stopped: nothing runs.
        let stopped = r#"tapp.0g.com stop_app {"app_id":"a","result":"success"}"#;
        let (log, _) = aa_event_log_for_tests(&[started.into(), stopped.into()]);
        assert!(latest_successful_start(&log, "a").unwrap().is_none());
    }

    #[test]
    fn nothing_after_the_end_marker_is_read() {
        let (log, rtmr3) = aa_event_log_for_tests(&[start("real")]);
        let mut tail = vec![0xff; 8];
        tail.extend(raw_event(&start("forged"), AAEL_TAGGED_EVENT_ID, None));
        let forged = with_bytes(&log, &tail);
        assert_eq!(
            latest_successful_start(&forged, "a")
                .unwrap()
                .unwrap()
                .compose_hash,
            "real"
        );
        assert!(rtmr3_replays(&forged, &quote(&rtmr3)).is_ok());
    }

    #[test]
    fn an_event_in_rtmr3_not_in_the_agents_form_fails_the_replay() {
        let (log, rtmr3) = aa_event_log_for_tests(&[start("real")]);
        let quoted = quote(&rtmr3);
        // Under another tag, or with a digest of something else: not read, and not passed over
        // either — the replay fails.
        let other_tag = with_bytes(&log, &raw_event(&start("tag"), 0x0, None));
        assert!(rtmr3_replays(&other_tag, &quoted).is_err());
        let wrong = with_bytes(
            &log,
            &raw_event(&start("digest"), AAEL_TAGGED_EVENT_ID, Some(&[7; 48])),
        );
        assert!(rtmr3_replays(&wrong, &quoted).is_err());
        assert_eq!(
            latest_successful_start(&wrong, "a")
                .unwrap()
                .unwrap()
                .compose_hash,
            "real"
        );

        // The attack this closes: one byte of a measured event changed so that the readers
        // skip it, its digest left alone, so the digests still replay.
        let (log, rtmr3) = aa_event_log_for_tests(&[start("registered"), start("unregistered")]);
        let mut bytes = B64.decode(&log).unwrap();
        let at = bytes
            .windows(b"unregistered".len())
            .position(|w| w == b"unregistered")
            .unwrap();
        let tag_at = bytes[..at]
            .windows(4)
            .rposition(|w| w == AAEL_TAGGED_EVENT_ID.to_le_bytes())
            .unwrap();
        bytes[tag_at] ^= 1; // AAEL -> another tag
        let hidden = B64.encode(bytes);
        assert_eq!(
            latest_successful_start(&hidden, "a")
                .unwrap()
                .unwrap()
                .compose_hash,
            "registered",
            "the changed event is not read"
        );
        assert!(
            rtmr3_replays(&hidden, &quote(&rtmr3)).is_err(),
            "and so the log does not replay"
        );
    }

    #[test]
    fn an_agent_event_logged_under_another_index_is_neither_counted_nor_read() {
        // What the agent writes when recovering from a crash: logged under index 1. The AS
        // replays by logged index, and so does this.
        let (log, rtmr3) = aa_event_log_for_tests(&[start("first")]);
        let mut raw = raw_event(&start("recovered"), AAEL_TAGGED_EVENT_ID, None);
        raw[..4].copy_from_slice(&1u32.to_le_bytes());
        let log = with_bytes(&log, &raw);
        assert!(rtmr3_replays(&log, &quote(&rtmr3)).is_ok());
        assert_eq!(
            latest_successful_start(&log, "a")
                .unwrap()
                .unwrap()
                .compose_hash,
            "first"
        );
    }

    #[test]
    fn an_event_the_quote_was_not_extended_with_fails_the_replay() {
        let (log, rtmr3) = aa_event_log_for_tests(&[start("real")]);
        // Inserted before any end marker, well-formed, with its own digest: read, but not
        // what RTMR3 holds.
        let inserted = with_bytes(
            &log,
            &raw_event(&start("forged"), AAEL_TAGGED_EVENT_ID, None),
        );
        assert!(rtmr3_replays(&inserted, &quote(&rtmr3)).is_err());
        // And one hidden: a log missing an event RTMR3 was extended with.
        let (short, _) = aa_event_log_for_tests(&[]);
        assert!(rtmr3_replays(&short, &quote(&rtmr3)).is_err());
        // A v5 quote is read at its own offset.
        let mut q5 = vec![0u8; 54 + 584];
        q5[0] = 5;
        q5[54 + 472..54 + 520].copy_from_slice(&rtmr3);
        assert!(rtmr3_replays(&log, &B64.encode(q5)).is_ok());
    }
}
