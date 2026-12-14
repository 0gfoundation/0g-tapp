//! Algorithm-neutral KMS access and the frozen commitment relations, one per KMS key version.
//! A secret is not assumed to be an EC scalar. Dedicated purposes interpret it
//! through explicit identity constructors (app signer, TLS, or an application adapter).
use crate::identity::{commitment_scheme, KeyCommitment};
use ark_bn254::Fr;
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CommitmentError {
    #[error("KMS secret must contain exactly 32 bytes")]
    SecretLength,
    #[error("invalid KMS material")]
    Material,
    #[error("app id is too long")]
    AppId,
    #[error("Poseidon commitment failed")]
    Poseidon,
    #[error("KMS response commitment does not match the requested context and secret")]
    Mismatch,
    #[error("no KMS key version {0}: there are versions 1 and 2")]
    KeyVersion(u32),
}

/// The commitment to a version-1 KMS key (`poseidon-bn254-4-v1`); see [`commitment_for`].
pub fn commitment(
    app_id: &str,
    material: &str,
    secret: &[u8],
) -> Result<KeyCommitment, CommitmentError> {
    commitment_for(1, app_id, material, secret)
}

/// The commitment to a KMS key of `key_version`:
///
/// ctx=SHA256(tag || 0 || U32BE(len(app UTF8)) || app UTF8
///            || U32BE(len(decoded material)) || decoded material),
/// tag = "tapp-kms-commit-v1" (scheme `poseidon-bn254-4-v1`, a version-1 key) or
///       "tapp-kms-commit-v2" (scheme `poseidon-bn254-4-v2`, a version-2 key).
/// C=circomlib Poseidon4(ctx_hi,ctx_lo,S_hi,S_lo), each limb an unsigned u128.
/// BN254 t=5, RF=8, RP=60, x^5, initial capacity=0; canonical 32-byte BE output.
pub fn commitment_for(
    key_version: u32,
    app_id: &str,
    material: &str,
    secret: &[u8],
) -> Result<KeyCommitment, CommitmentError> {
    let (tag, scheme): (&[u8], _) = match (key_version, commitment_scheme(key_version)) {
        (1, Some(scheme)) => (b"tapp-kms-commit-v1\0", scheme),
        (2, Some(scheme)) => (b"tapp-kms-commit-v2\0", scheme),
        _ => return Err(CommitmentError::KeyVersion(key_version)),
    };
    if secret.len() != 32 {
        return Err(CommitmentError::SecretLength);
    }
    let material =
        crate::report_data::check_material(material).map_err(|_| CommitmentError::Material)?;
    let decoded = hex::decode(&material).map_err(|_| CommitmentError::Material)?;
    let app_len = u32::try_from(app_id.len()).map_err(|_| CommitmentError::AppId)?;
    let mut h = Sha256::new();
    h.update(tag);
    h.update(app_len.to_be_bytes());
    h.update(app_id.as_bytes());
    h.update((decoded.len() as u32).to_be_bytes());
    h.update(&decoded);
    let context = h.finalize();
    let mut inputs = [[0u8; 32]; 4];
    for (i, limb) in [&context[..16], &context[16..], &secret[..16], &secret[16..]]
        .iter()
        .enumerate()
    {
        inputs[i][16..].copy_from_slice(limb);
    }
    let mut poseidon = Poseidon::<Fr>::new_circom(4).map_err(|_| CommitmentError::Poseidon)?;
    let c = poseidon
        .hash_bytes_be(&[&inputs[0], &inputs[1], &inputs[2], &inputs[3]])
        .map_err(|_| CommitmentError::Poseidon)?;
    Ok(KeyCommitment {
        commitment: format!("0x{}", hex::encode(c)),
        material,
        scheme: scheme.into(),
    })
}

/// Validate the returned relation for a version-1 key; see [`verify_commitment_for`].
pub fn verify_commitment(
    app_id: &str,
    material: &str,
    secret: &[u8],
    scheme: &str,
    value: &[u8],
) -> Result<KeyCommitment, CommitmentError> {
    verify_commitment_for(1, app_id, material, secret, scheme, value)
}

/// Validate the returned relation for a key of `key_version`, the version asked for: a
/// commitment of another version is a mismatch. This authenticates no remote peer by itself.
/// The caller must already be using its trusted local tapp socket/channel.
pub fn verify_commitment_for(
    key_version: u32,
    app_id: &str,
    material: &str,
    secret: &[u8],
    scheme: &str,
    value: &[u8],
) -> Result<KeyCommitment, CommitmentError> {
    let expected = commitment_for(key_version, app_id, material, secret)?;
    if scheme != expected.scheme
        || value != hex::decode(&expected.commitment[2..]).map_err(|_| CommitmentError::Mismatch)?
    {
        return Err(CommitmentError::Mismatch);
    }
    Ok(expected)
}

pub struct SecretResource {
    pub secret: [u8; 32],
    pub commitment: KeyCommitment,
    pub measured_in_evidence: bool,
}

/// The version-1 key of `material`; see [`get_secret_for`].
pub async fn get_secret(
    client: &mut crate::proto::tapp_service_client::TappServiceClient<tonic::transport::Channel>,
    app_id: &str,
    material: &str,
) -> anyhow::Result<SecretResource> {
    get_secret_for(client, app_id, material, 1).await
}

/// The KMS key of `material` in `key_version` (1, or 2 from tapp-server >= 0.12.0), refusing
/// a key of any other version: a tapp-server that predates versions ignores the request's and
/// answers version 1.
pub async fn get_secret_for(
    client: &mut crate::proto::tapp_service_client::TappServiceClient<tonic::transport::Channel>,
    app_id: &str,
    material: &str,
    key_version: u32,
) -> anyhow::Result<SecretResource> {
    let normalized = crate::report_data::check_material(material)
        .map_err(|_| anyhow::anyhow!("invalid KMS material"))?;
    let r = client
        .get_secret_resource(crate::proto::GetSecretResourceRequest {
            app_id: app_id.into(),
            material: normalized.clone(),
            key_version,
        })
        .await?
        .into_inner();
    if !r.success || !r.measured_in_evidence {
        anyhow::bail!("KMS secret retrieval was not successfully measured");
    }
    // 0 from a tapp-server that predates versions: all its keys are version 1.
    let answered = r.key_version.max(1);
    if answered != key_version {
        anyhow::bail!(
            "asked for a version-{key_version} KMS key and got version {answered}: this \
             tapp-server predates version-2 keys (needs >= 0.12.0)"
        );
    }
    let c = verify_commitment_for(
        key_version,
        app_id,
        &normalized,
        &r.secret,
        &r.commitment_scheme,
        &r.commitment,
    )?;
    let secret = r
        .secret
        .try_into()
        .map_err(|_| CommitmentError::SecretLength)?;
    Ok(SecretResource {
        secret,
        commitment: c,
        measured_in_evidence: r.measured_in_evidence,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn circomlib_poseidon4_known_answer() {
        use light_poseidon::PoseidonHasher;
        let params =
            light_poseidon::parameters::bn254_x5::get_poseidon_parameters::<Fr>(5).unwrap();
        assert_eq!(
            (
                params.width,
                params.full_rounds,
                params.partial_rounds,
                params.alpha
            ),
            (5, 8, 60, 5)
        );
        let actual = Poseidon::<Fr>::new_circom(4)
            .unwrap()
            .hash(&[
                Fr::from(1u64),
                Fr::from(2u64),
                Fr::from(3u64),
                Fr::from(4u64),
            ])
            .unwrap();
        assert_eq!(
            actual.to_string(),
            "18821383157269793795438455681495246036402687001665670618754263018637548127333"
        );
    }
    #[test]
    fn commitment_separates_contexts_and_covers_all_secret_bits() {
        let secret = [0xff; 32]; // not a secp scalar; still a valid generic secret
        let c = commitment("app", "0xAB", &secret).unwrap();
        assert_eq!(c, commitment("app", "ab", &secret).unwrap());
        assert_eq!(c.problem(), None);
        assert_ne!(c, commitment("app2", "ab", &secret).unwrap());
        assert_ne!(c, commitment("app", "ac", &secret).unwrap());
        let mut changed = secret;
        changed[0] ^= 1;
        assert_ne!(c, commitment("app", "ab", &changed).unwrap());
        changed = secret;
        changed[31] ^= 1;
        assert_ne!(c, commitment("app", "ab", &changed).unwrap());
        assert!(commitment("app", "ab", &[0; 31]).is_err());
        assert!(commitment("app", "zz", &secret).is_err());
        assert!(verify_commitment(
            "other",
            "ab",
            &secret,
            &c.scheme,
            &hex::decode(&c.commitment[2..]).unwrap()
        )
        .is_err());
    }
    #[test]
    fn a_version_2_commitment_is_another_commitment_under_its_own_tag() {
        let secret = [0x42; 32];
        let v1 = commitment("sandbox", "666465", &secret).unwrap();
        let v2 = commitment_for(2, "sandbox", "666465", &secret).unwrap();
        assert_eq!(v1, commitment_for(1, "sandbox", "666465", &secret).unwrap());
        assert_eq!(
            (v1.scheme.as_str(), v2.scheme.as_str()),
            ("poseidon-bn254-4-v1", "poseidon-bn254-4-v2")
        );
        assert_eq!((v1.key_version(), v2.key_version()), (Some(1), Some(2)));
        assert_eq!(v2.problem(), None);
        // Even for the same secret bytes: the version is in the relation, not only in the label.
        assert_ne!(v1.commitment, v2.commitment);
        assert!(matches!(
            commitment_for(3, "sandbox", "666465", &secret),
            Err(CommitmentError::KeyVersion(3))
        ));

        // The relation spelled out independently: the v1 framing under the v2 tag.
        let mut h = Sha256::new();
        h.update(b"tapp-kms-commit-v2\0");
        h.update(7u32.to_be_bytes());
        h.update(b"sandbox");
        h.update(3u32.to_be_bytes());
        h.update(b"fde");
        let ctx = h.finalize();
        let limb = |b: &[u8]| {
            let mut out = [0u8; 32];
            out[16..].copy_from_slice(b);
            out
        };
        let expected = Poseidon::<Fr>::new_circom(4)
            .unwrap()
            .hash_bytes_be(&[
                &limb(&ctx[..16]),
                &limb(&ctx[16..]),
                &limb(&secret[..16]),
                &limb(&secret[16..]),
            ])
            .unwrap();
        assert_eq!(v2.commitment, format!("0x{}", hex::encode(expected)));

        // A commitment checks only as the version asked for.
        let value = hex::decode(&v2.commitment[2..]).unwrap();
        assert!(verify_commitment_for(2, "sandbox", "666465", &secret, &v2.scheme, &value).is_ok());
        assert!(
            verify_commitment_for(1, "sandbox", "666465", &secret, &v2.scheme, &value).is_err()
        );
        assert!(verify_commitment("sandbox", "666465", &secret, &v1.scheme, &value).is_err());
    }
    #[test]
    fn version_2_commitment_known_answer() {
        let c =
            commitment_for(2, "sandbox", crate::identity::APP_SIGNER_MATERIAL, &[1; 32]).unwrap();
        assert_eq!(
            c.commitment,
            "0x11736da95b5782379950e5a84a54510eafd9f786eb3a0454efa4ae999cdf2f94"
        );
    }
    #[test]
    fn full_context_commitment_known_answer() {
        let c = commitment("sandbox", crate::identity::APP_SIGNER_MATERIAL, &[1; 32]).unwrap();
        assert_eq!(
            c.commitment,
            "0x0d2e61c0c36e0879b239181b05600f6e64fec76cc972c63198b0286533460ab3"
        );
        let identity = crate::identity::KeyIdentity::app_signer(&[1; 32], c).unwrap();
        assert_eq!(
            identity.public_key,
            "0x031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
        );
        assert_eq!(
            identity.ethereum_address().as_deref(),
            Some("0x1a642f0e3c3af545e7acbd38b07251b3990914f1")
        );
    }
}
