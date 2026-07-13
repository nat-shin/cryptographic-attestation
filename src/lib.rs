#![forbid(unsafe_code)]
#![deny(dead_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![forbid(unused_must_use)]

pub mod attestation_mode;
pub mod batch;
pub mod claim;
pub mod claim_types;
pub mod envelope;
pub mod integration;
pub mod journal;
pub mod signature_backend;
pub mod signed_envelope;
pub mod verification;

pub use attestation_mode::AttestationMode;
pub use claim::ClaimAttestation;
pub use claim_types::{MeasurementBounds, MeasurementClaim};
pub use envelope::ClaimEnvelope;
pub use integration::VerifiableClaim;
pub use signed_envelope::SignedClaimEnvelope;
pub use verification::VerificationOutcome;
