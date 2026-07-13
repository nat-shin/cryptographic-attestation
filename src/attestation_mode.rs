use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationMode {
    Measurement,
    Inference,
    Analogy,
    Citation,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attestation_mode_serde() {
        let mode = AttestationMode::Measurement;
        let json = serde_json::to_string(&mode).unwrap();
        let back: AttestationMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, AttestationMode::Measurement);
    }

    #[test]
    fn test_attestation_mode_all_variants_roundtrip() {
        let modes = [
            AttestationMode::Measurement,
            AttestationMode::Inference,
            AttestationMode::Analogy,
            AttestationMode::Citation,
        ];
        for mode in &modes {
            let json = serde_json::to_string(mode).unwrap();
            let back: AttestationMode = serde_json::from_str(&json).unwrap();
            assert_eq!(*mode, back);
        }
    }
}
