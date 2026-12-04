use crate::error::{DockerError, TappResult};
pub use tree::{KeyTree, Purpose};
use k256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

mod tree;

/// Ethereum key pair
#[derive(Clone)]
pub struct EthKeyPair {
    pub private_key: Vec<u8>, // 32-byte private key (can be used to reconstruct SigningKey)
    pub public_key: Vec<u8>,  // 64-byte uncompressed public key (without 0x04 prefix)
    pub eth_address: Vec<u8>, // 20-byte Ethereum address
}

/// Application key service.
///
/// Every key here comes from one [`KeyTree`]: a random root per process, from which the
/// node's **common signer** and each app's signer, TLS secret and root secret are derived,
/// each under a purpose of its own. The common signer is the node's own identity — it
/// exists before any app does, it is what `GetEvidence` attests when no app_id is given,
/// and the empty app_id resolves to it everywhere. The root rotates with the process, so
/// all of these do too. KBS/KMS secret retrieval is handled separately via kms_client.
pub struct AppKeyService {
    tree: KeyTree,
    /// The node's common key pair, fixed for the process lifetime.
    common: EthKeyPair,
    /// Derived-key cache: app_id -> EthKeyPair
    app_keys: Mutex<HashMap<String, EthKeyPair>>,
}

impl AppKeyService {
    pub fn new() -> Self {
        Self::with_tree(KeyTree::generate())
    }

    fn with_tree(tree: KeyTree) -> Self {
        let common = Self::keypair_from_signing_key(tree.signing_key(Purpose::NodeSigner))
            .expect("a derived signing key always has a public key");
        info!(
            common_signer = %format!("0x{}", hex::encode(&common.eth_address)),
            "Initialized app key service (key tree rooted this boot; every key derives from it)"
        );
        Self {
            tree,
            common,
            app_keys: Mutex::new(HashMap::new()),
        }
    }

    /// A service with a fixed root, so a test can pin what it derives.
    #[cfg(test)]
    pub(crate) fn with_root(root: [u8; 32]) -> Self {
        Self::with_tree(KeyTree::from_root(root))
    }

    /// The node's common key pair: its own signer, the identity of the node itself.
    pub fn common_key(&self) -> &EthKeyPair {
        &self.common
    }

    /// Derive an app's key pair from the tree — from the app's root secret, one level down.
    /// Deterministic per root, and one-way: the app's key says nothing about its root secret,
    /// the node root, the node signer, or any other app's key.
    fn derive_eth_keypair(&self, app_id: &str) -> TappResult<EthKeyPair> {
        Self::keypair_from_signing_key(self.tree.signing_key(Purpose::AppSigner(app_id)))
    }

    /// The secret the TLS key for `app_id` is made from — the node's own (:50052) for the
    /// empty app_id. Only the `local` TLS source uses this; `kms` takes its secret from the
    /// KMS.
    pub fn tls_secret(&self, app_id: &str) -> Zeroizing<[u8; 32]> {
        if app_id.is_empty() {
            self.tree.secret(Purpose::NodeTls)
        } else {
            self.tree.secret(Purpose::AppTls(app_id))
        }
    }

    /// The LUKS passphrase of the app's `scratch` volume. From the tree, so it dies with the
    /// root — which IS the scratch lifetime: after a restart it no longer opens the old
    /// volume, and `ensure_scratch` wipes and recreates it.
    pub fn scratch_secret(&self, app_id: &str) -> Zeroizing<[u8; 32]> {
        self.tree.secret(Purpose::AppScratch(app_id))
    }

    /// The app's root secret for this boot (`GetAppSecretKey.root_secret`): 32 bytes for
    /// the app to derive symmetric and post-quantum keys of its own from, and what its signer
    /// is derived from. Symmetric, and every derivation from it one-way, so a quantum
    /// adversary has nothing to start from: recovering the signer's private key from its
    /// public one gives nothing back. `None` for the empty app_id: the node has no root
    /// secret to hand out.
    pub fn root_secret(&self, app_id: &str) -> Option<Zeroizing<[u8; 32]>> {
        (!app_id.is_empty()).then(|| self.tree.secret(Purpose::AppRoot(app_id)))
    }

    fn keypair_from_signing_key(signing_key: SigningKey) -> TappResult<EthKeyPair> {
        let private_key = signing_key.to_bytes().to_vec();
        let verifying_key = signing_key.verifying_key();

        // Get uncompressed public key
        let public_key_point = verifying_key.to_encoded_point(false);
        let public_key_bytes = public_key_point.as_bytes();

        // Remove the 0x04 prefix to get 64 bytes for address calculation
        let public_key_without_prefix = &public_key_bytes[1..];

        // Store 64-byte public key (without 0x04 prefix), consistent with verify_signature()
        let public_key = public_key_without_prefix.to_vec();

        // Calculate Ethereum address from 64-byte public key (without prefix)
        let mut hasher = Keccak256::new();
        hasher.update(public_key_without_prefix);
        let hash = hasher.finalize();
        let eth_address = hash[12..].to_vec(); // Last 20 bytes

        Ok(EthKeyPair {
            private_key,
            public_key,
            eth_address,
        })
    }

    /// Get or create key for an app (in-memory mode)
    async fn get_or_create_in_memory_key(&self, app_id: &str) -> TappResult<EthKeyPair> {
        // The empty app_id IS the common signer — the node's own identity,
        // available before any app exists.
        if app_id.is_empty() {
            return Ok(self.common.clone());
        }
        let mut keys = self.app_keys.lock().await;

        if let Some(key_pair) = keys.get(app_id) {
            debug!(app_id = %app_id, "Using existing in-memory key");
            return Ok(key_pair.clone());
        }

        info!(app_id = %app_id, "Deriving app key from the key tree");
        let key_pair = self.derive_eth_keypair(app_id)?;

        // Cache it (derivation is deterministic; the cache is an optimization)
        keys.insert(app_id.to_string(), key_pair.clone());

        Ok(key_pair)
    }

    /// Get private key for an app (local access only)
    /// WARNING: Returns sensitive private key material
    pub async fn get_private_key(&self, app_id: &str) -> TappResult<Vec<u8>> {
        if app_id.is_empty() {
            return Ok(self.common.private_key.clone());
        }
        let keys = self.app_keys.lock().await;
        if let Some(key_pair) = keys.get(app_id) {
            warn!(
                app_id = %app_id,
                "Private key retrieved - ensure this is for local access only"
            );
            Ok(key_pair.private_key.clone())
        } else {
            Err(DockerError::ServiceNotFound {
                service_name: format!("Key for app_id: {}", app_id),
            }
            .into())
        }
    }

    /// Get public key for an app
    pub async fn get_public_key(&self, app_id: &str) -> TappResult<(Vec<u8>, Vec<u8>)> {
        if app_id.is_empty() {
            let c = &self.common;
            return Ok((c.eth_address.clone(), c.public_key.clone()));
        }
        let keys = self.app_keys.lock().await;
        if let Some(key_pair) = keys.get(app_id) {
            Ok((key_pair.eth_address.clone(), key_pair.public_key.clone()))
        } else {
            Err(DockerError::ServiceNotFound {
                service_name: format!("Key for app_id: {}", app_id),
            }
            .into())
        }
    }

    /// Fixed node identity API. Other purposes obtain generic KMS bytes under
    /// dedicated materials; no curve-switch parameter is accepted here.
    pub async fn get_app_key(&self, app_id: &str) -> TappResult<EthKeyPair> {
        self.get_or_create_in_memory_key(app_id).await
    }
}

/// Sign a message using a private key
pub fn sign_message(private_key: &[u8], message: &[u8]) -> TappResult<Vec<u8>> {
    if private_key.len() != 32 {
        return Err(DockerError::ContainerOperationFailed {
            operation: "sign_message".to_string(),
            reason: format!("Private key must be 32 bytes, got {}", private_key.len()),
        }
        .into());
    }

    let signing_key =
        SigningKey::from_slice(private_key).map_err(|e| DockerError::ContainerOperationFailed {
            operation: "sign_message".to_string(),
            reason: format!("Invalid private key: {}", e),
        })?;

    let signature: Signature = signing_key.sign(message);
    Ok(signature.to_bytes().to_vec())
}

/// Sign a message using EIP-191 `personal_sign` format.
/// Wraps the message with `"\x19Ethereum Signed Message:\n{len}"`, hashes with
/// Keccak-256, and returns a 65-byte signature `r || s || v` where v is 0 or 1.
pub fn sign_message_eip191(private_key: &[u8], message: &[u8]) -> TappResult<Vec<u8>> {
    if private_key.len() != 32 {
        return Err(DockerError::ContainerOperationFailed {
            operation: "sign_message_eip191".to_string(),
            reason: format!("Private key must be 32 bytes, got {}", private_key.len()),
        }
        .into());
    }

    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut prefixed = Vec::with_capacity(prefix.len() + message.len());
    prefixed.extend_from_slice(prefix.as_bytes());
    prefixed.extend_from_slice(message);
    let hash = Keccak256::digest(&prefixed);

    let signing_key =
        SigningKey::from_slice(private_key).map_err(|e| DockerError::ContainerOperationFailed {
            operation: "sign_message_eip191".to_string(),
            reason: format!("Invalid private key: {}", e),
        })?;

    let (sig, rid) = signing_key.sign_prehash_recoverable(&hash).map_err(|e| {
        DockerError::ContainerOperationFailed {
            operation: "sign_message_eip191".to_string(),
            reason: format!("Sign failed: {}", e),
        }
    })?;

    let mut out = sig.to_bytes().to_vec();
    out.push(rid.to_byte());
    Ok(out)
}

/// Verify a signature using a public key
pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> TappResult<bool> {
    if public_key.len() != 64 {
        return Err(DockerError::ContainerOperationFailed {
            operation: "verify_signature".to_string(),
            reason: format!("Public key must be 64 bytes, got {}", public_key.len()),
        }
        .into());
    }

    // Add 0x04 prefix for uncompressed public key
    let public_key_with_prefix = [&[0x04u8], &public_key[..]].concat();

    let verifying_key = VerifyingKey::from_sec1_bytes(&public_key_with_prefix).map_err(|e| {
        DockerError::ContainerOperationFailed {
            operation: "verify_signature".to_string(),
            reason: format!("Invalid public key: {}", e),
        }
    })?;

    let sig =
        Signature::from_slice(signature).map_err(|e| DockerError::ContainerOperationFailed {
            operation: "verify_signature".to_string(),
            reason: format!("Invalid signature: {}", e),
        })?;

    match verifying_key.verify(message, &sig) {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// The Ethereum identity of a KMS secret used directly as a secp256k1 private key: its
/// 20-byte address and its 33-byte compressed public key.
///
/// This is the convention the evidence relies on (`report_data::KmsKey`): an app that signs
/// with the secret `GetSecretResource` returned signs as this address. `None` when the bytes
/// are not a private key at all: not 32 bytes, zero, or not below the curve order. For a KMS
/// secret, a 32-byte HKDF output, the last two happen with probability ~2^-128.
pub fn eth_identity_of_secret(secret: &[u8]) -> Option<([u8; 20], [u8; 33])> {
    if secret.len() != 32 {
        return None;
    }
    let key = SigningKey::from_slice(secret).ok()?;
    let point = key.verifying_key().to_encoded_point(true);
    let compressed: [u8; 33] = point.as_bytes().try_into().ok()?;
    Some((eth_address_of_public_key(&compressed)?, compressed))
}

/// The Ethereum address of a SEC1-encoded secp256k1 public key, compressed or not. `None`
/// when the bytes are not a point on the curve.
pub fn eth_address_of_public_key(sec1: &[u8]) -> Option<[u8; 20]> {
    let key = VerifyingKey::from_sec1_bytes(sec1).ok()?;
    let point = key.to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    hash[12..].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_read_as_the_private_key_it_spells() {
        // Private key 1: its public key is the generator, and its address is a well-known one.
        let mut one = [0u8; 32];
        one[31] = 1;
        let (address, public_key) = eth_identity_of_secret(&one).unwrap();
        assert_eq!(
            hex::encode(address),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        assert_eq!(
            hex::encode(public_key),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        // The same address from the uncompressed form of the point.
        let uncompressed = hex::decode(
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        assert_eq!(eth_address_of_public_key(&uncompressed), Some(address));
    }

    #[test]
    fn bytes_that_are_no_private_key_have_no_identity() {
        let order = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
            .unwrap();
        for not_a_key in [
            vec![0u8; 32],
            order,
            vec![1u8; 31],
            vec![1u8; 33],
            Vec::new(),
        ] {
            assert!(
                eth_identity_of_secret(&not_a_key).is_none(),
                "{}",
                hex::encode(&not_a_key)
            );
        }
        assert!(eth_address_of_public_key(b"not a point").is_none());
    }

    #[test]
    fn test_sign_and_verify() {
        let key_pair = AppKeyService::with_root([3; 32]).common_key().clone();

        // Test message
        let message = b"Hello, TAPP!";

        // Sign the message
        let signature = sign_message(&key_pair.private_key, message).unwrap();

        // Verify the signature
        let is_valid = verify_signature(&key_pair.public_key, message, &signature).unwrap();
        assert!(is_valid);

        // Verify with wrong message should fail
        let wrong_message = b"Wrong message";
        let is_valid = verify_signature(&key_pair.public_key, wrong_message, &signature).unwrap();
        assert!(!is_valid);
    }
}
