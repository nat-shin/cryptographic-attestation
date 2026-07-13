use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClaimAttestation {
    Measurement(MeasurementAttestation),
    Inference(InferenceClaim),
    Analogy(AnalogyClaim),
    Citation(CitationClaim),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementAttestation {
    pub measured_value: String,
    pub expected_bounds: Option<super::claim_types::MeasurementBounds>,
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceClaim {
    pub model: String,
    pub confidence: f64,
    pub entropy: f64,
    pub calibration_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalogyClaim {
    pub source_domain: String,
    pub target_domain: String,
    pub similarity_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitationClaim {
    pub source: String,
    pub resolution_confidence: f64,
    pub verified: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_measurement_attestation_serde() {
        let att = ClaimAttestation::Measurement(MeasurementAttestation {
            measured_value: 42.0.into(),
            expected_bounds: None,
            unit: Some(celsius.into()),
        });
        let json = serde_json::to_string(&att).unwrap();
        let back: ClaimAttestation = serde_json::from_str(&json).unwrap();
        match back {
            ClaimAttestation::Measurement(m) => {
                assert_eq!(m.measured_value, 42.0);
                assert_eq!(m.unit, Some(celsius.into()));
            }
            _ => panic!(wrong variant),
        }
    }

    #[test]
    fn test_inference_claim_serde() {
        let inf = InferenceClaim {
            model: claude-4.into(),
            confidence: 0.88,
            entropy: 0.45,
            calibration_score: 0.92,
        };
        let json = serde_json::to_string(&inf).unwrap();
        let back: InferenceClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(back.model, claude-4);
        assert!((back.confidence - 0.88).abs() < 1e-10);
    }

    #[test]
    fn test_analogy_claim_serde() {
        let a = AnalogyClaim {
            source_domain: physics.into(),
            target_domain: economics.into(),
            similarity_score: 0.75,
        };
        let json = serde_json::to_string(&a).unwrap();
        let back: AnalogyClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(back.similarity_score, 0.75);
    }

    #[test]
    fn test_citation_claim_serde() {
        let c = CitationClaim {
            source: arxiv:2301.00001.into(),
            resolution_confidence: 0.8,
            verified: false,
        };
        let json = serde_json::to_string(&c).unwrap();
        let back: CitationClaim = serde_json::from_str(&json).unwrap();
        assert_eq!(back.source, arxiv:2301.00001);
        assert!(!back.verified);
    }

    #[test]
    fn test_claim_attestation_all_variants_serde() {
        let variants: Vec<ClaimAttestation> = vec![
            ClaimAttestation::Measurement(MeasurementAttestation {
                measured_value: 1.into(), expected_bounds: None, unit: None,
            }),
            ClaimAttestation::Inference(InferenceClaim {
                model: m.into(), confidence: 0.5, entropy: 0.5, calibration_score: 0.5,
            }),
            ClaimAttestation::Analogy(AnalogyClaim {
                source_domain: a.into(), target_domain: b.into(), similarity_score: 0.5,
            }),
            ClaimAttestation::Citation(CitationClaim {
                source: s.into(), resolution_confidence: 0.5, verified: true,
            }),
        ];
        for v in &variants {
            let json = serde_json::to_string(v).unwrap();
            let _back: ClaimAttestation = serde_json::from_str(&json).unwrap();
        }
    }
}
