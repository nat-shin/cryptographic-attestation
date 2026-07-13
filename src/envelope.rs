use crate::MeasurementClaim;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimEnvelope {
    pub claim: MeasurementClaim,
    pub provenance: Option<String>,
}

impl ClaimEnvelope {
    pub fn new(claim: MeasurementClaim, provenance: Option<String>) -> Self {
        Self { claim, provenance }
    }

    pub fn verify_integrity(&self) -> bool {
        self.claim.verify_integrity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_claim_envelope_new_with_provenance() {
        let claim = MeasurementClaim::new(env1, 100, test, source, None);
        let envelope = ClaimEnvelope::new(claim, Some(test-provenance.into()));
        assert_eq!(envelope.claim.claim_id, env1);
        assert!(envelope.verify_integrity());
    }

    #[test]
    fn test_claim_envelope_no_provenance() {
        let claim = MeasurementClaim::new(env2, 200, test, source, None);
        let envelope = ClaimEnvelope::new(claim, None);
        assert!(envelope.verify_integrity());
        assert!(envelope.provenance.is_none());
    }

    #[test]
    fn test_claim_envelope_rejects_tampered() {
        let claim = MeasurementClaim::new(env3, 300, test, source, None);
        let mut envelope = ClaimEnvelope::new(claim, None);
        envelope.claim.measured_value = 999.into();
        assert!(!envelope.verify_integrity());
    }

    #[test]
    fn test_claim_envelope_serde_roundtrip() {
        let claim = MeasurementClaim::new(env5, 500, test, source, None);
        let envelope = ClaimEnvelope::new(claim, Some(ci-pipeline.into()));
        let json = serde_json::to_string(&envelope).unwrap();
        let back: ClaimEnvelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back.claim.claim_id, env5);
        assert!(back.verify_integrity());
    }
}
