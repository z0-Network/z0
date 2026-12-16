//! z0 fork, ZK milestone 3 (feature `pq128`): zero-knowledge building blocks for SWIRL.
//! Under feature `zk` (M3.4) they are
//! wired into the real prover and verifier ([`protocol`]); still not a zero-knowledge proof system
//! (trace evaluations: M3.5; PCS openings: M4).

pub mod gkr;
pub mod keccak_gkr;
#[cfg(feature = "zk")]
pub mod keccak_link;
pub mod mask_vector;
pub mod masked_skip_sumcheck;
pub mod masked_sumcheck;
#[cfg(feature = "zk")]
pub mod protocol;
