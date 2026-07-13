use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationOutcome {
    pub verified: bool,
    pub confidence: f64,
    pub details: String,
}

impl VerificationOutcome {
    pub fn new(verified: bool, confidence: f64, details: String) -> Self {
        Self { verified, confidence, details }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verification_outcome_new_true() {
        let outcome = VerificationOutcome::new(true, 0.95, All checks passed.into());
        assert!(outcome.verified);
        assert_eq!(outcome.confidence, 0.95);
    }

    #[test]
    fn test_verification_outcome_false() {
        let outcome = VerificationOutcome::new(false, 0.0, Digest mismatch.into());
        assert!(!outcome.verified);
    }

    #[test]
    fn test_verification_outcome_serde() {
        let outcome = VerificationOutcome::new(false, 0.33, Partial failure.into());
        let json = serde_json::to_string(&outcome).unwrap();
        let back: VerificationOutcome = serde_json::from_str(&json).unwrap();
        assert!(!back.verified);
        assert!((back.confidence - 0.33).abs() < 1e-10);
    }
}
