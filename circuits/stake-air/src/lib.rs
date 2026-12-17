//! z0 private staking as dedicated AIRs (stake proofs v2): attestation + claim, bond exit and
//! bond creation, built from payment-air's components (Keccak-f, SHA3 sponges, byte layer,
//! Merkle, ML-DSA-87, ML-KEM-1024, AES-256-GCM, NTT, range table) plus the stake-specific AIRs
//! in [`airs`]. Each relation has a verifier that rebuilds every public value from the
//! canonical statement and the ledger-derived context.

pub mod airs;
pub mod attest;
pub mod bench;
pub mod create;
pub mod exit;
pub mod field;
pub mod layout;
pub mod prove;
pub mod prover;
pub mod suite;
pub mod unbond;
pub mod verifier;

pub use payment_air::{engine, Engine, F, SC};
