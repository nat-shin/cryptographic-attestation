# Cryptographic Attestation

> **ESTADO: DESCONTINUADO / ARCHIVADO (2026-12-26)** — proyecto cancelado: no se encontraron socios/inversores; se conserva como referencia histórica, sin mantenimiento.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-blue)](https://www.rust-lang.org)
[![forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbidden-red.svg)](https://doc.rust-lang.org/reference/attributes.html)

**Ed25519 signing + Merkle-chain verification for verifiable claim attestations.**

Self-contained, offline-verifiable attestation envelopes. Every envelope embeds the
public key no server, no shared secret, no key distribution required. Signatures
form a hash chain where tampering any entry breaks all subsequent links.

## Features

- **Ed25519 signatures** via ed25519-dalek with batch verification and SIMD fallback
- **Hash-chained envelopes** each entry links to the previous via SHA-256 chain digest
- **Offline verification** public key embedded in every envelope
- **ML-DSA (FIPS 204) ready** pq-migration feature gate for post-quantum swap
- **Zero-copy journal** rkyv-based serialization for audit trails
- **`#![forbid(unsafe_code)]`** throughout

## Quickstart

```bash
cargo add cryptographic-attestation
```

```rust
use cryptographic_attestation::{
    ClaimEnvelope, MeasurementClaim, SignedClaimEnvelope, verify_chain,
};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;

let claim = MeasurementClaim::new(cpu-temp-1, 72.5, temperature, sensor-01, None);
let envelope = ClaimEnvelope::new(claim, Some(production.into()));
let key = SigningKey::generate(&mut OsRng);
let signed = SignedClaimEnvelope::sign(envelope, &key, None);
assert!(signed.verify());
```

## Modules

| Module | Description |
|--------|-------------|
| signature_backend | SignatureBackend trait + Ed25519/ML-DSA impls |
| signed_envelope | Hash-chained, self-contained signed envelopes |
| claim_types | MeasurementClaim with SHA-256 integrity + bounds checking |
| claim | Top-level ClaimAttestation enum (4 variants) |
| batch | Batch Ed25519 verification with SIMD (AVX2) fallback |
| journal | rkyv zero-copy serialization for audit logs |

## License

MIT
