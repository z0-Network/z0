//! Staking relation v2: native witness checks (`docs/wallet.md` "Staking").
//!
//! Three relations, each with a public statement, a private witness, a native checker and
//! a private prover transport (`transport`) that a prover consumes:
//!
//! 1. **Bond creation** ([`check_bond_creation`]): ordinary payment notes are spent into one
//!    bond note. Public: input nullifiers, the bond commitment, the denomination, the term,
//!    the creation epoch and the fee. The hidden bond policy is proven to activate at
//!    the activation delay after `creation_epoch` and to unlock `term` epochs later, with the
//!    denomination and term from the fixed menus.
//! 2. **Bond exit** ([`check_bond_exit`]): the unlock lag after `unlock_epoch`, the bond
//!    returns to one ordinary RecipientV2 payment note of `denomination - fee`. Public: the
//!    bond nullifier, the exit tag (refused by nodes for slashed bonds), the denomination,
//!    the exit epoch, the output commitment and envelope, and the fee.
//! 4. **Unbond request** ([`check_unbond`], stake statement v3): the owner of an open-ended
//!    bond ends it; the exit opens one epoch plus the unlock lag after the request's epoch.
//!
//! Stake statement v3 (chains with note version 3, [`StakeParams::open_bonds`]): bonds have no
//! term (creation term 0, hidden unlock [`OPEN_UNLOCK_EPOCH`]), the menu adds 100 Z0
//! ([`DENOMINATIONS_V3`]), and an attestation carries the root of the ended set and proves its
//! bond's end tag is not in it ([`EndedSet`], [`EndedWitness`]).
//!
//! 3. **Attestation and claim** ([`check_attestation`]): one eligible active bond attests the
//!    checkpoint of epoch `e` and mints one `Staking`-role claim note of exactly
//!    `floor(D * B / W_elig)`. Public: the snapshot anchor, epoch, duty, checkpoint id,
//!    denomination, `B`, `W_elig`, the vote nullifier, the equivocation tag, a session key and
//!    the public claim opening. Private: which bond, its voting key, its owner and its epochs.
//!
//! What this crate is NOT: a proof system, a ledger, consensus, persistence or networking.
//! Anchors, spent sets, used vote nullifiers, slashed exit tags, `B` and `W_elig` are caller
//! inputs that the caller must authenticate from its own node state.
//!
//! The payment relation in `z0-relation` is unchanged: it still refuses bond notes with
//! `BondSpendUnsupported`. Bond notes here use their own opening and commitment domains, so a
//! bond commitment can never be opened as a payment note (or the reverse) without a SHA3-512
//! collision across domains.
//!
//! # Security assumptions that need cryptographer review
//!
//! * **Equivocation tag** (proposal section 6.2). Each bond commits a stake secret `k` in
//!   GF(p), p = 2^255 - 19. An attestation for (epoch, duty) publishes
//!   `t = a + c * k (mod p)` with `a = H_wide(mask domain, chain, k, epoch, duty)` and
//!   `c = H_wide(challenge domain, chain, epoch, duty, checkpoint_id)`. Two attestations with
//!   the same vote nullifier and different checkpoints give `k = (t1 - t2) / (c1 - c2)`.
//!   Assumed: (a) one tag hides `k` because `a` is a PRF output keyed by `k` itself, used
//!   once per (epoch, duty); this circular use (the key also appears linearly) is standard in
//!   e-cash double-spend tags but is an assumption here, modelled with SHA3-512 as a random
//!   oracle; (b) an equivocator cannot find two checkpoints with equal `c` (a 255-bit
//!   collision, about 2^127 classical work); (c) `a` differs per epoch, so tags of different
//!   epochs are unlinkable.
//! * **Self-authenticating evidence.** The vote nullifier is `H(chain, k, epoch, duty)` and
//!   does not include the bond commitment, so extracted `k` is checked against the shared
//!   vote nullifier and nodes can derive every future vote nullifier and the exit tag
//!   `H(chain, k)` of the slashed bond without learning which bond it is. A consequence: two
//!   bonds that share `k` share vote nullifiers (only one can attest per epoch) and are
//!   slashed together. Fresh `k` per bond is a wallet obligation.
//! * **Hot key separation.** The staking daemon needs the voting key and `k`, not the owner
//!   key or the owner's nullifier secret. A stolen `k` deanonymizes that bond's attestations
//!   and lets the thief sign nothing (the voting key is still needed) and spend nothing.
//! * **Claim recipient.** The claim note is a public reward opening. The checker refuses a
//!   claim capability whose owner key is the bond's voting key or owner key, but freshness of
//!   the capability across epochs cannot be enforced and remains a wallet obligation.
//! * **Session key.** Bound as a public 2592-byte ML-DSA-87 key; refused if it equals the
//!   voting or owner key. Per-epoch freshness is a wallet obligation.
//! * **Field arithmetic is not constant time** (`field.rs`).
//! * **Reimplemented origin inclusion** (`origin_view.rs`). The bond creation transport checks
//!   origin and reward maturity like the payment transport, but `z0-relation` keeps those
//!   helpers crate-private, so this crate reimplements the origin-tree node hash from the
//!   documented domains (tests cross-check it against `OriginFrontier`).
//! * **No change output in bond creation.** Inputs must sum exactly to the denomination plus
//!   the fee. A wallet first pays itself the exact amount. Bond creation carries no envelope:
//!   the bond opening and `k` are backed up by the wallet.

#![forbid(unsafe_code)]

mod attest;
mod bond;
mod codec;
mod ended;
mod error;
mod field;
mod unbond;
mod input_view;
mod transport;
mod origin_view;
mod params;

pub use attest::{
    check_attestation_before_signing,
    check_attestation, claim_amount, claim_share, extract_equivocation_key, voter_binding_message, AttestationContext,
    AttestationOutcome, AttestationStatement, AttestationWitness, ClaimOpening,
    EquivocationEvidence, VoterBinding, CLAIM_OPENING_VERSION, STAKING_ROLE, VOTER_SIGNATURE_BYTES,
};
pub use bond::{
    check_bond_creation, check_bond_creation_bound, check_bond_exit, v1_owner_binding, BondCreateContext, BondCreateStatement,
    BondCreateWitness, BondExitContext, BondExitStatement, BondExitWitness, BondNote,
    BondParameters, ExitOutputWitness, OwnerBinding, StakeSecret, BOND_NOTE_VERSION, BOND_OPENING_BYTES,
    MAX_BOND_INPUTS,
};
pub use ended::{
    empty_ended_root, ended_pair_commitment, pinned_ended_root, pinned_ended_witness, EndedSet, EndedWitness, ENDED_DEPTH, ENDED_EMPTY_LEAF,
    ENDED_HIGH, ENDED_LOW,
};
pub use error::StakeError;
pub use unbond::{check_unbond, leave_epoch_in_range, unbond_leave_epoch, UnbondContext, UnbondStatement, UnbondWitness};
pub use transport::{
    check_transport_attestation, check_transport_attestation_for_duty, check_transport_bond_create, check_transport_bond_create_bound, check_transport_bond_create_with,
    check_transport_bond_exit, check_transport_bond_exit_with, decode_transport_attestation_input, decode_transport_bond_create_input,
    decode_transport_bond_exit_input, evaluate_transport_attestation, evaluate_transport_bond_create, evaluate_transport_bond_create_with,
    evaluate_transport_bond_exit, evaluate_transport_bond_exit_with, expected_transport_attestation_output,
    expected_transport_attestation_output_for_duty, expected_transport_bond_create_output, expected_transport_bond_create_output_with,
    expected_transport_bond_exit_output, expected_transport_bond_exit_output_with, transport_stake_output_digest, TransportAttestationContext,
    TransportAttestationInput, TransportBondCreateContext, TransportBondCreateInput, TransportBondExitContext,
    TransportBondExitInput, TransportStakeChecksPassed, TransportStakeError, TransportStakeOriginWitness,
    check_transport_unbond, decode_transport_unbond_input, evaluate_transport_unbond, expected_transport_unbond_output,
    TransportUnbondContext, TransportUnbondInput, MAX_TRANSPORT_UNBOND_INPUT_BYTES,
    StakeUnresolvedGate, TRANSPORT_STAKE_FORMAT_VERSION, TRANSPORT_STAKE_OUTPUT_DOMAIN,
    TRANSPORT_STAKE_UNRESOLVED_GATES, MAX_TRANSPORT_ATTESTATION_INPUT_BYTES, MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES,
    MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES,
};
#[cfg(feature = "prover-input")]
pub use transport::{
    encode_private_transport_attestation, encode_private_transport_bond_create, encode_private_transport_bond_exit,
    encode_private_transport_unbond,
};
pub use params::{
    activation_delay_for, checkpoint_duty_id, denominations_for, epoch_of_height, session_key_duty_id, week_key_duty_id, ACTIVATION_DELAY_EPOCHS,
    DAY_EPOCH_BLOCKS, DENOMINATIONS, DENOMINATIONS_V3, DENOMINATION_COINS, DENOMINATION_COINS_V3, EPOCH_BLOCKS, OPEN_TERM_EPOCHS, OPEN_UNLOCK_EPOCH,
    StakeParams, TERM_MENU_EPOCHS, UNLOCK_LAG_EPOCHS,
};

use sha3::{Digest, Sha3_512};
use z0_relation::{Digest64, RelationError, MAX_STATEMENT_BYTES};

/// Version of every statement and transport format in this crate.
pub const STAKE_FORMAT_VERSION: u16 = 1;

pub(crate) fn frame(output: &mut Vec<u8>, field: &[u8]) {
    // Callers use fixed fields or bounded statement encodings.
    output.extend_from_slice(&(field.len() as u32).to_be_bytes());
    output.extend_from_slice(field);
}

pub(crate) fn statement_frame(output: &mut Vec<u8>, field: &[u8]) -> Result<(), StakeError> {
    let next = output
        .len()
        .checked_add(4)
        .and_then(|len| len.checked_add(field.len()))
        .ok_or(StakeError::LimitExceeded)?;
    if next > MAX_STATEMENT_BYTES {
        return Err(StakeError::LimitExceeded);
    }
    frame(output, field);
    Ok(())
}

/// The same framed SHA3-512 construction as `z0-relation`, under this crate's domains.
pub(crate) fn hash_fields(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    hash.update((domain.len() as u32).to_be_bytes());
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

pub(crate) fn short_tag(digest: &Digest64) -> [u8; 32] {
    let mut tag = [0; 32];
    tag.copy_from_slice(&digest[..32]);
    tag
}

impl From<RelationError> for StakeError {
    fn from(error: RelationError) -> Self {
        match error {
            RelationError::InvalidEncoding => Self::InvalidEncoding,
            RelationError::Crypto(error) => Self::Crypto(error),
            other => Self::Relation(other),
        }
    }
}
