use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ClaimEnvelope;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedClaimEnvelope {
    pub envelope: ClaimEnvelope,
    pub prev_chain_digest: Option<String>,
    pub signature: String,
    pub verifying_key: String,
    pub chain_digest: String,
}

impl SignedClaimEnvelope {
    pub fn sign(envelope: ClaimEnvelope, signing_key: &SigningKey, prev_chain_digest: Option<&str>) -> Self {
        let claim_digest_bytes = hex::decode(&envelope.claim.digest).expect("claim digest must be valid hex");
        let prev_bytes: Vec<u8> = prev_chain_digest.and_then(|d| hex::decode(d).ok()).unwrap_or_default();

        let message = Self::compute_message(&claim_digest_bytes, &prev_bytes);
        let signature: Signature = signing_key.sign(&message);
        let verifying_key: VerifyingKey = signing_key.verifying_key();

        let sig_hex = hex::encode(signature.to_bytes());
        let vk_hex = hex::encode(verifying_key.to_bytes());

        let chain_digest = Self::compute_chain_digest(&claim_digest_bytes, &prev_bytes, &signature.to_bytes());

        Self {
            envelope,
            prev_chain_digest: prev_chain_digest.map(String::from),
            signature: sig_hex,
            verifying_key: vk_hex,
            chain_digest,
        }
    }

    pub fn verify(&self) -> bool {
        if !self.envelope.verify_integrity() {
            return false;
        }

        let Ok(claim_digest_bytes) = hex::decode(&self.envelope.claim.digest) else { return false };
        let prev_bytes: Vec<u8> = self.prev_chain_digest.as_deref()
            .and_then(|d| hex::decode(d).ok()).unwrap_or_default();

        let Ok(vk_bytes) = hex::decode(&self.verifying_key) else { return false };
        let Ok(vk_array) = <[u8; 32]>::try_from(vk_bytes.as_slice()) else { return false };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&vk_array) else { return false };

        let Ok(sig_bytes) = hex::decode(&self.signature) else { return false };
        let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else { return false };
        let signature = Signature::from_bytes(&sig_array);

        let message = Self::compute_message(&claim_digest_bytes, &prev_bytes);
        if verifying_key.verify(&message, &signature).is_err() {
            return false;
        }

        let expected_chain = Self::compute_chain_digest(&claim_digest_bytes, &prev_bytes, &sig_array);
        self.chain_digest == expected_chain
    }

    fn compute_message(claim_digest_bytes: &[u8], prev_bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(claim_digest_bytes);
        hasher.update(prev_bytes);
        hasher.finalize().into()
    }

    fn compute_chain_digest(claim_digest_bytes: &[u8], prev_bytes: &[u8], signature_bytes: &[u8; 64]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(claim_digest_bytes);
        hasher.update(prev_bytes);
        hasher.update(signature_bytes.as_slice());
        hex::encode(hasher.finalize())
    }
}

pub fn verify_chain(entries: &[SignedClaimEnvelope]) -> Result<(), usize> {
    for (i, entry) in entries.iter().enumerate() {
        if !entry.verify() {
            return Err(i);
        }
        if i > 0 {
            let expected_prev = &entries[i - 1].chain_digest;
            match &entry.prev_chain_digest {
                Some(prev) if prev == expected_prev => {}
                _ => return Err(i),
            }
        } else if entry.prev_chain_digest.is_some() {
            return Err(0);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClaimEnvelope, MeasurementClaim};
    use rand_core::OsRng;

    fn make_envelope(id: &str, value: &str) -> ClaimEnvelope {
        let claim = MeasurementClaim::new(id, value, metric, sensor, None);
        ClaimEnvelope::new(claim, Some(test-provenance.into()))
    }

    fn fresh_key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn sign_and_verify_genesis() {
        let key = fresh_key();
        let signed = SignedClaimEnvelope::sign(make_envelope(g1, 42.0), &key, None);
        assert!(signed.prev_chain_digest.is_none());
        assert!(signed.verify());
    }

    #[test]
    fn sign_and_verify_chained_entry() {
        let key = fresh_key();
        let e0 = SignedClaimEnvelope::sign(make_envelope(c0, 1), &key, None);
        let e1 = SignedClaimEnvelope::sign(make_envelope(c1, 2), &key, Some(&e0.chain_digest));
        assert_eq!(e1.prev_chain_digest.as_deref(), Some(e0.chain_digest.as_str()));
        assert!(e1.verify());
    }

    #[test]
    fn verify_chain_three_entries() {
        let key = fresh_key();
        let e0 = SignedClaimEnvelope::sign(make_envelope(t0, 10), &key, None);
        let e1 = SignedClaimEnvelope::sign(make_envelope(t1, 20), &key, Some(&e0.chain_digest));
        let e2 = SignedClaimEnvelope::sign(make_envelope(t2, 30), &key, Some(&e1.chain_digest));
        assert!(verify_chain(&[e0, e1, e2]).is_ok());
    }

    #[test]
    fn tampered_signature_fails_verify() {
        let key = fresh_key();
        let mut signed = SignedClaimEnvelope::sign(make_envelope(tv3, 7), &key, None);
        let last = signed.signature.pop().unwrap();
        signed.signature.push(if last == 'a' { 'b' } else { 'a' });
        assert!(!signed.verify());
    }

    #[test]
    fn broken_chain_detected_at_correct_index() {
        let key = fresh_key();
        let e0 = SignedClaimEnvelope::sign(make_envelope(bc0, 1), &key, None);
        let mut e1 = SignedClaimEnvelope::sign(make_envelope(bc1, 2), &key, Some(&e0.chain_digest));
        let e2 = SignedClaimEnvelope::sign(make_envelope(bc2, 3), &key, Some(&e1.chain_digest));
        e1.prev_chain_digest = Some(00.repeat(32));
        assert_eq!(verify_chain(&[e0, e1, e2]), Err(1));
    }

    #[test]
    fn serde_roundtrip_preserves_verify() {
        let key = fresh_key();
        let signed = SignedClaimEnvelope::sign(make_envelope(sr1, 77), &key, None);
        let json = serde_json::to_string(&signed).unwrap();
        let back: SignedClaimEnvelope = serde_json::from_str(&json).unwrap();
        assert!(back.verify());
    }
}
