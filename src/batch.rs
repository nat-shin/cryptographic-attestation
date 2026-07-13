use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum VerifyError {
    #[error(empty batch)]
    EmptyBatch,
    #[error(invalid signature format)]
    InvalidSignature,
    #[error(verification failed)]
    Failed,
}

pub struct BatchVerifier {
    items: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}

impl BatchVerifier {
    pub fn new() -> Self { Self { items: Vec::new() } }

    pub fn add(&mut self, message: &[u8], signature: &[u8], public_key: &[u8]) {
        self.items.push((message.to_vec(), signature.to_vec(), public_key.to_vec()));
    }

    pub fn len(&self) -> usize { self.items.len() }
    pub fn is_empty(&self) -> bool { self.items.is_empty() }

    pub fn verify_strict(&self) -> Result<(), Vec<VerifyError>> {
        if self.is_empty() { return Err(vec![VerifyError::EmptyBatch]); }
        let mut errors = Vec::new();
        for (msg, sig_bytes, pk_bytes) in &self.items {
            let pk_arr: [u8; 32] = match pk_bytes.as_slice().try_into() {
                Ok(a) => a, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            let pk = match VerifyingKey::from_bytes(&pk_arr) {
                Ok(p) => p, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            let sig = match Signature::from_slice(sig_bytes) {
                Ok(s) => s, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            if pk.verify_strict(msg, &sig).is_err() {
                errors.push(VerifyError::Failed);
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }

    pub fn verify(&self) -> Result<(), Vec<VerifyError>> {
        if self.is_empty() {
            return Err(vec![VerifyError::EmptyBatch]);
        }
        if self.try_batch_verify().is_ok() {
            return Ok(());
        }
        self.naive_fallback()
    }

    fn try_batch_verify(&self) -> Result<(), Vec<VerifyError>> {
        let msgs: Vec<&[u8]> = self.items.iter().map(|(m, _, _)| m.as_slice()).collect();
        let sigs: Vec<Signature> = self.items.iter()
            .filter_map(|(_, s, _)| Signature::from_slice(s).ok()).collect();
        let pks: Vec<VerifyingKey> = self.items.iter()
            .filter_map(|(_, _, pk)| {
                let arr: [u8; 32] = pk.as_slice().try_into().ok()?;
                VerifyingKey::from_bytes(&arr).ok()
            }).collect();
        if sigs.len() != msgs.len() || pks.len() != msgs.len() {
            return Err(vec![VerifyError::InvalidSignature]);
        }
        ed25519_dalek::verify_batch(&msgs, &sigs, &pks)
            .map_err(|_| vec![VerifyError::Failed])
    }

    fn naive_fallback(&self) -> Result<(), Vec<VerifyError>> {
        let mut errors = Vec::new();
        for (msg, sig_bytes, pk_bytes) in &self.items {
            let pk_arr: [u8; 32] = match pk_bytes.as_slice().try_into() {
                Ok(a) => a, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            let pk = match VerifyingKey::from_bytes(&pk_arr) {
                Ok(p) => p, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            let sig = match Signature::from_slice(sig_bytes) {
                Ok(s) => s, Err(_) => { errors.push(VerifyError::InvalidSignature); continue; }
            };
            if pk.verify(msg, &sig).is_err() {
                errors.push(VerifyError::Failed);
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }
}

impl Default for BatchVerifier { fn default() -> Self { Self::new() } }

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    fn make_sig() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let sk = SigningKey::generate(&mut OsRng);
        let msg = b"test message";
        let sig = sk.sign(msg);
        (msg.to_vec(), sig.to_vec(), sk.verifying_key().to_bytes().to_vec())
    }

    #[test]
    fn test_empty_batch() { assert!(BatchVerifier::new().verify().is_err()); }

    #[test]
    fn test_single_valid() {
        let (msg, sig, pk) = make_sig();
        let mut bv = BatchVerifier::new();
        bv.add(&msg, &sig, &pk);
        assert!(bv.verify().is_ok());
    }

    #[test]
    fn test_multiple_valid() {
        let mut bv = BatchVerifier::new();
        for _ in 0..10 { let (m, s, p) = make_sig(); bv.add(&m, &s, &p); }
        assert!(bv.verify().is_ok());
    }

    #[test]
    fn test_invalid_rejected() {
        let (msg, _, pk) = make_sig();
        let mut bv = BatchVerifier::new();
        bv.add(&msg, &[0u8; 64], &pk);
        assert!(bv.verify().is_err());
    }

    #[test]
    fn test_mixed_valid_invalid() {
        let (msg1, sig1, pk1) = make_sig();
        let mut bv = BatchVerifier::new();
        bv.add(&msg1, &sig1, &pk1);
        bv.add(b"msg2", &[0u8; 64], &pk1);
        let result = bv.verify();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().len(), 1);
    }
}
