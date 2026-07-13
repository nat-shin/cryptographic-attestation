use crate::VerificationOutcome;

#[async_trait::async_trait]
pub trait VerifiableClaim: Send + Sync {
    type SourceContext;
    async fn verify(&self, source: &Self::SourceContext) -> VerificationOutcome;
    fn claim_type(&self) -> &'static str;
}
