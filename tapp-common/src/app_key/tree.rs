//! The node's key tree.
//!
//! One root per tapp-server process: 32 random bytes, held in memory, never used as a key
//! itself and never handed out. Every key the node holds is derived from it with
//! HKDF-SHA256, one label per [`Purpose`].
//!
//! An app's own keys hang one level lower, under the app's root ([`Purpose::AppRoot`]):
//!
//! ```text
//! node root ─┬─ node signer, node TLS
//!            ├─ app TLS, app scratch          (per app; the node's, not the app's)
//!            └─ app root ─┬─ app signer       (handed to the app)
//!                         └─ (the app's own)  (the app derives these from the root it is
//!                                              handed: the KMS its ML-KEM and sealing keys)
//! ```
//!
//! So everything an app holds comes from the one secret it is given. The app's TLS key and
//! scratch passphrase do not: the node uses those for the app, and the app's root must not
//! give them away.
//!
//! Hash-based derivation is one-way, so a key that falls gives up only itself — not the
//! root, not its siblings. That is the point. An elliptic-curve key falls to a quantum
//! computer that has read its public key, and a signer's public key is public by design.
//! Before this tree, the node signer *was* the root: every app's signer and TLS key was
//! derived from its private key, so that one public key stood between an attacker and every
//! key on the node, and every secret an app sealed with them.
//!
//! The root rotates with the process, as the signer always has, so nothing derived here
//! survives a tapp-server restart. A key that must survive one comes from the KMS.

use hkdf::Hkdf;
use k256::ecdsa::SigningKey;
use sha2::Sha256;
use zeroize::Zeroizing;

/// What a key is for. Each purpose has a label of its own, so no two purposes — and no two
/// apps — ever share a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose<'a> {
    /// The node's own secp256k1 signer: what `GetEvidence` attests without an app_id.
    NodeSigner,
    /// The secret the node's TLS key (the :50052 listener) is made from.
    NodeTls,
    /// An app's secp256k1 signer: the address the app's node registration names, and
    /// what the node signs the app's KMS requests with.
    AppSigner(&'a str),
    /// The secret an app's `local` TLS key is made from.
    AppTls(&'a str),
    /// The LUKS passphrase of an app's `scratch` data volume: per boot by construction,
    /// since the root is.
    AppScratch(&'a str),
    /// A secret handed to the app (`GetAppSecretKey.root_secret`) to derive keys of its own
    /// from — a sealing key, a KEM key — and the one its signer comes from. Symmetric, and
    /// everything below it is derived one-way, so nothing published leads back to it: not
    /// even the signer's private key, which a quantum computer recovers from its public one.
    AppRoot(&'a str),
}

impl Purpose<'_> {
    /// Fixed per variant. Each label is a distinct string with no label a prefix of
    /// another, and the app_id follows a fixed-length separator, so the HKDF `info` of two
    /// different (purpose, app_id) pairs never coincides.
    fn label(&self) -> &'static [u8] {
        match self {
            Purpose::NodeSigner => b"tapp/key-tree/v1/node-signer",
            Purpose::NodeTls => b"tapp/key-tree/v1/node-tls",
            Purpose::AppSigner(_) => b"tapp/key-tree/v1/app-signer",
            Purpose::AppTls(_) => b"tapp/key-tree/v1/app-tls",
            Purpose::AppScratch(_) => b"tapp/key-tree/v1/app-scratch",
            Purpose::AppRoot(_) => b"tapp/key-tree/v1/app-root",
        }
    }

    fn app_id(&self) -> &str {
        match self {
            Purpose::NodeSigner | Purpose::NodeTls => "",
            Purpose::AppSigner(app)
            | Purpose::AppTls(app)
            | Purpose::AppScratch(app)
            | Purpose::AppRoot(app) => app,
        }
    }
}

/// The root and everything derived from it. See the module documentation.
pub struct KeyTree {
    root: Zeroizing<[u8; 32]>,
}

impl KeyTree {
    /// A tree with a fresh random root.
    pub fn generate() -> Self {
        use k256::elliptic_curve::rand_core::{OsRng, RngCore};
        let mut root = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *root);
        Self { root }
    }

    /// A tree with a given root, so tests can pin derivations.
    #[cfg(test)]
    pub fn from_root(root: [u8; 32]) -> Self {
        Self {
            root: Zeroizing::new(root),
        }
    }

    /// The 32-byte secret for `purpose`.
    pub fn secret(&self, purpose: Purpose<'_>) -> Zeroizing<[u8; 32]> {
        self.expand(purpose, 0)
    }

    /// What `purpose` is derived from: the app's root for an app's signer, the node root
    /// for everything else (see the module documentation).
    fn parent(&self, purpose: Purpose<'_>) -> Zeroizing<[u8; 32]> {
        match purpose {
            Purpose::AppSigner(app) => derive(&self.root, Purpose::AppRoot(app), 0),
            _ => self.root.clone(),
        }
    }

    /// The secp256k1 key for `purpose`: the first of `secret`'s attempts that is a valid
    /// scalar. All but ~2^-128 of 32-byte strings are, so in practice that is attempt 0.
    pub fn signing_key(&self, purpose: Purpose<'_>) -> SigningKey {
        for attempt in 0..=u8::MAX {
            if let Ok(key) = SigningKey::from_slice(&*self.expand(purpose, attempt)) {
                return key;
            }
        }
        // 256 independent uniform draws all outside [1, n): probability ~2^-32768.
        unreachable!("no valid secp256k1 scalar in 256 HKDF outputs")
    }

    fn expand(&self, purpose: Purpose<'_>, attempt: u8) -> Zeroizing<[u8; 32]> {
        derive(&self.parent(purpose), purpose, attempt)
    }
}

/// HKDF-SHA256 from `parent`, no salt, info = label ‖ 0x00 ‖ attempt ‖ app_id.
fn derive(parent: &[u8; 32], purpose: Purpose<'_>, attempt: u8) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, parent);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(
        &[purpose.label(), &[0, attempt], purpose.app_id().as_bytes()],
        &mut *out,
    )
    .expect("32 bytes is within HKDF-SHA256's output limit");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> KeyTree {
        KeyTree::from_root([7; 32])
    }

    #[test]
    fn every_purpose_and_app_gets_its_own_key() {
        let t = tree();
        let all = [
            Purpose::NodeSigner,
            Purpose::NodeTls,
            Purpose::AppSigner("a"),
            Purpose::AppTls("a"),
            Purpose::AppScratch("a"),
            Purpose::AppRoot("a"),
            Purpose::AppSigner("b"),
            Purpose::AppTls("b"),
            Purpose::AppRoot("b"),
            // An app named like nothing at all must still not be the node.
            Purpose::AppSigner(""),
            Purpose::AppTls(""),
        ];
        let secrets: Vec<_> = all.iter().map(|p| *t.secret(*p)).collect();
        for i in 0..secrets.len() {
            for j in i + 1..secrets.len() {
                assert_ne!(secrets[i], secrets[j], "{:?} vs {:?}", all[i], all[j]);
            }
        }
    }

    #[test]
    fn nothing_derived_is_the_root() {
        let root = [7u8; 32];
        let t = KeyTree::from_root(root);
        assert_ne!(*t.secret(Purpose::NodeSigner), root);
        assert_ne!(
            t.signing_key(Purpose::NodeSigner).to_bytes().as_slice(),
            &root
        );
    }

    #[test]
    fn derivation_is_deterministic_per_root() {
        assert_eq!(
            *tree().secret(Purpose::AppRoot("app")),
            *tree().secret(Purpose::AppRoot("app"))
        );
        assert_eq!(
            tree().signing_key(Purpose::AppSigner("app")).to_bytes(),
            tree().signing_key(Purpose::AppSigner("app")).to_bytes()
        );
        assert_ne!(
            *tree().secret(Purpose::AppRoot("app")),
            *KeyTree::from_root([8; 32]).secret(Purpose::AppRoot("app"))
        );
    }

    #[test]
    fn an_apps_signer_comes_from_the_root_it_is_handed() {
        let t = tree();
        let app_root = t.secret(Purpose::AppRoot("app"));
        assert_eq!(
            t.signing_key(Purpose::AppSigner("app"))
                .to_bytes()
                .as_slice(),
            derive(&app_root, Purpose::AppSigner("app"), 0).as_slice()
        );
        // Not from the node root directly, and nothing else hangs under the app's root.
        assert_ne!(
            *t.secret(Purpose::AppSigner("app")),
            *derive(&[7; 32], Purpose::AppSigner("app"), 0)
        );
        assert_eq!(
            *t.secret(Purpose::AppTls("app")),
            *derive(&[7; 32], Purpose::AppTls("app"), 0)
        );
        assert_eq!(
            *t.secret(Purpose::AppScratch("app")),
            *derive(&[7; 32], Purpose::AppScratch("app"), 0)
        );
    }

    #[test]
    fn known_answer() {
        // Pins the derivation: a change to a label, to the info layout or to what hangs
        // under what changes these. All three were also computed independently (Python
        // hmac/hashlib HKDF).
        // That is not a compatibility break by itself — the root is per process — but it
        // must be a decision, not an accident.
        let t = tree();
        assert_eq!(
            hex::encode(*t.secret(Purpose::AppRoot("app"))),
            KAT_APP_ROOT,
        );
        assert_eq!(
            hex::encode(t.signing_key(Purpose::NodeSigner).to_bytes()),
            KAT_NODE_SIGNER,
        );
        assert_eq!(
            hex::encode(t.signing_key(Purpose::AppSigner("app")).to_bytes()),
            KAT_APP_SIGNER,
        );
    }

    const KAT_APP_ROOT: &str = "34a1970ac445781db0bf3acfd25675e614d32afbae17ebc64ab3481644bcdc23";
    const KAT_NODE_SIGNER: &str =
        "d934ab65811498a080b5bd3d10cd448f3cd850f65f3a0b332f30288e45c56890";
    const KAT_APP_SIGNER: &str = "86d2c9a849369bef743169757ce15ffd3e077567fd1aa019ec69d8e2a9fec516";
}
