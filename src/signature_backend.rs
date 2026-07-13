use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use thiserror::Error;

#[derive(Error, Debug, PartialEq)]
pub enum SigError {
    #[error(signing failed)]
    SignFailed,
    #[error(verification failed)]
    VerifyFailed,
    #[error(invalid key)]
    InvalidKey,
}

pub type SigResult<T> = Result<T, SigError>;

pub trait SignatureBackend {
    type PublicKey: AsRef<[u8]>;
    type SecretKey: AsRef<[u8]>;
    type Signature: AsRef<[u8]>;

    fn generate() -> (Self::SecretKey, Self::PublicKey);
    fn sign(sk: &Self::SecretKey, msg: &[u8]) -> SigResult<Self::Signature>;
    fn verify(pk: &Self::PublicKey, msg: &[u8], sig: &Self::Signature) -> SigResult<()>;

    fn verify_batch(items: &[(&[u8], Self::Signature, Self::PublicKey)]) -> Vec<usize> {
        let mut failed = Vec::new();
        for (i, (msg, sig, pk)) in items.iter().enumerate() {
            if Self::verify(pk, msg, sig).is_err() {
                failed.push(i);
            }
        }
        failed
    }

    fn algorithm_name() -> &'static str;
}

pub struct Ed25519Backend;

impl SignatureBackend for Ed25519Backend {
    type PublicKey = [u8; 32];
    type SecretKey = [u8; 32];
    type Signature = [u8; 64];

    fn generate() -> (Self::SecretKey, Self::PublicKey) {
        let sk = SigningKey::generate(&mut OsRng);
        (sk.to_bytes(), sk.verifying_key().to_bytes())
    }

    fn sign(sk: &Self::SecretKey, msg: &[u8]) -> SigResult<Self::Signature> {
        let sk = SigningKey::from_bytes(sk);
        Ok(sk.sign(msg).to_bytes())
    }

    fn verify(pk: &Self::PublicKey, msg: &[u8], sig: &Self::Signature) -> SigResult<()> {
        let pk = VerifyingKey::from_bytes(pk).map_err(|_| SigError::InvalidKey)?;
        let sig = Signature::from_slice(sig).map_err(|_| SigError::InvalidKey)?;
        pk.verify(msg, &sig).map_err(|_| SigError::VerifyFailed)
    }

    fn algorithm_name() -> &'static str { Ed25519 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify_ed25519() {
        let (sk, pk) = Ed25519Backend::generate();
        let msg = b"hello signature backend";
        let sig = Ed25519Backend::sign(&sk, msg).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(Ed25519Backend::verify(&pk, msg, &sig).is_ok());
    }

    #[test]
    fn test_rejects_tampered() {
        let (sk, pk) = Ed25519Backend::generate();
        let msg = b"test";
        let mut sig = Ed25519Backend::sign(&sk, msg).unwrap();
        sig[0] ^= 0xff;
        assert!(Ed25519Backend::verify(&pk, msg, &sig).is_err());
    }

    #[test]
    fn test_verify_batch() {
        let mut items = Vec::new();
        for _ in 0..5 {
            let (sk, pk) = Ed25519Backend::generate();
            let msg = b"batch test";
            let sig = Ed25519Backend::sign(&sk, msg).unwrap();
            items.push((&msg[..], sig, pk));
        }
        let failed = Ed25519Backend::verify_batch(&items);
        assert!(failed.is_empty());
    }

    #[test]
    fn test_algorithm_name() {
        assert_eq!(Ed25519Backend::algorithm_name(), Ed25519);
    }
}
