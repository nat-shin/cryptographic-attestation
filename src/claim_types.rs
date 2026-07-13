use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementBounds {
    pub min_inclusive: Option<f64>,
    pub max_inclusive: Option<f64>,
    pub exact_match: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementClaim {
    pub claim_id: String,
    pub measured_value: String,
    pub metric_name: String,
    pub source: String,
    pub expected_bounds: Option<MeasurementBounds>,
    pub digest: String,
    pub metadata: HashMap<String, String>,
}

impl MeasurementClaim {
    pub fn new(
        claim_id: impl Into<String>,
        measured_value: impl Into<String>,
        metric_name: impl Into<String>,
        source: impl Into<String>,
        expected_bounds: Option<MeasurementBounds>,
    ) -> Self {
        let claim_id = claim_id.into();
        let measured_value = measured_value.into();
        let metric_name = metric_name.into();
        let source = source.into();
        let digest_input = format!({}|{}|{}|{}, claim_id, measured_value, metric_name, source);
        let digest = hex::encode(Sha256::digest(digest_input.as_bytes()));
        Self {
            claim_id,
            measured_value,
            metric_name,
            source,
            expected_bounds,
            digest,
            metadata: HashMap::new(),
        }
    }

    pub fn verify_integrity(&self) -> bool {
        let input = format!(
            {}|{}|{}|{},
            self.claim_id, self.measured_value, self.metric_name, self.source
        );
        hex::encode(Sha256::digest(input.as_bytes())) == self.digest
    }

    pub fn passes_bounds(&self) -> Option<bool> {
        let bounds = self.expected_bounds.as_ref()?;
        if let Some(exact) = &bounds.exact_match {
            return Some(self.measured_value == *exact);
        }
        let value: f64 = self.measured_value.parse().ok()?;
        let min_ok = bounds.min_inclusive.is_none_or(|min| value >= min);
        let max_ok = bounds.max_inclusive.is_none_or(|max| value <= max);
        Some(min_ok && max_ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_measurement_claim_constructor() {
        let claim = MeasurementClaim::new(claim-1, 42.0, temperature, sensor-alpha, None);
        assert_eq!(claim.claim_id, claim-1);
        assert_eq!(claim.measured_value, 42.0);
        assert!(claim.metadata.is_empty());
        assert!(!claim.digest.is_empty());
    }

    #[test]
    fn test_verify_integrity_valid() {
        let claim = MeasurementClaim::new(c2, 99.5, humidity, sensor, None);
        assert!(claim.verify_integrity());
    }

    #[test]
    fn test_verify_integrity_tampered() {
        let mut claim = MeasurementClaim::new(c3, 36.6, temperature, thermometer, None);
        claim.measured_value = 38.0.into();
        assert!(!claim.verify_integrity());
    }

    #[test]
    fn test_passes_bounds_no_bounds() {
        let claim = MeasurementClaim::new(c4, 50, weight, scale, None);
        assert_eq!(claim.passes_bounds(), None);
    }

    #[test]
    fn test_passes_bounds_within_range() {
        let claim = MeasurementClaim::new(c5, 50, weight, scale,
            Some(MeasurementBounds { min_inclusive: Some(0.0), max_inclusive: Some(100.0), exact_match: None }));
        assert_eq!(claim.passes_bounds(), Some(true));
    }

    #[test]
    fn test_passes_bounds_exact_match() {
        let claim = MeasurementClaim::new(c7, expected_value, status, checker,
            Some(MeasurementBounds { min_inclusive: None, max_inclusive: None, exact_match: Some(expected_value.into()) }));
        assert_eq!(claim.passes_bounds(), Some(true));
    }

    #[test]
    fn test_serde_roundtrip() {
        let claim = MeasurementClaim::new(c9, 42.0, temperature, sensor, None);
        let json = serde_json::to_string(&claim).unwrap();
        let back: MeasurementClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(claim.claim_id, back.claim_id);
        assert!(back.verify_integrity());
    }
}
