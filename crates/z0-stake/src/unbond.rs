//! Stake statement v3: the unbond request of an open-ended bond
//! (`docs/wallet.md` "Staking on main").
//!
//! A request mined in epoch `E` ends the bond at the boundary `E + 1`: from then on it cannot
//! attest or register (its end tag joins the ended set of every later epoch's context), its size
//! leaves `W_elig`, and its exit opens at `E + 1` + the unlock lag. The ledger keeps the public
//! record (end tag, size, epoch); nothing else about the bond is shown.
//!
//! Public: the note-tree anchor, the end tag `H("z0.stake.exit-tag.v1", chain, k)` (the exit tag
//! the exit publishes again), the denomination and the request epoch. Proven: an open-ended bond
//! of that denomination is a leaf under the anchor, its stake secret gives the end tag, and its
//! OWNER key signed the statement (not the hot voting key: a stolen voter cannot unstake). There
//! is no fee: nothing is spent and nothing is created (attestations pay none either; one request
//! per bond, the ledger refuses a second one with the same tag).

use std::collections::BTreeSet;

use z0_core::Amount;
use z0_crypto::{verify_authorization, Context};
use z0_relation::{key_binding, ChainId, Digest64, MerklePath, MAX_STATEMENT_BYTES};

use crate::{codec::Reader, hash_fields, params::is_denomination_for, short_tag, statement_frame, BondNote, StakeError, StakeParams, StakeSecret, STAKE_FORMAT_VERSION};

const UNBOND_DOMAIN: &[u8] = b"z0.stake.unbond-request-statement.v1";
const UNBOND_AUTH_DOMAIN: &[u8] = b"z0.stake.unbond-request-authorization.v1";
const UNBOND_CONTEXT_DOMAIN: &[u8] = b"z0.stake.unbond-request-auth-context.v1";

/// Public unbond request statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnbondStatement {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    /// Note-tree root at the reference height (as a bond exit).
    pub anchor: Digest64,
    /// `H(exit-tag, chain, k)`: recorded by the ledger; the exit names it again.
    pub end_tag: Digest64,
    /// Public denomination (leaves `W_elig` at the next epoch).
    pub denomination: Amount,
    /// Epoch of the consuming block (`epoch(r + 1)`); the request must be mined in it.
    pub request_epoch: u64,
    /// First epoch whose `W_elig` no longer counts the bond: `max(request_epoch + 1,
    /// activation)`, so a request before activation never removes weight the registry has not
    /// counted yet. Proven: `activation <= leave_epoch`; the ledger requires
    /// `request_epoch + 1 <= leave_epoch <= request_epoch + 1 +` the activation delay. (It shows
    /// `request_epoch + 2` only for a bond created in the request's own epoch.)
    pub leave_epoch: u64,
}

/// The `leave_epoch` of a bond with activation `activation` requested in `request_epoch`.
pub fn unbond_leave_epoch(request_epoch: u64, activation: u64) -> u64 {
    request_epoch.saturating_add(1).max(activation)
}

/// Whether `leave` is a valid `leave_epoch` for `request_epoch` (the ledger's public check).
pub fn leave_epoch_in_range(params: &StakeParams, request_epoch: u64, leave: u64) -> bool {
    match request_epoch.checked_add(1) {
        Some(first) => first <= leave && leave - first <= params.activation_delay_epochs(),
        None => false,
    }
}

impl UnbondStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, StakeError> {
        let mut bytes = Vec::new();
        statement_frame(&mut bytes, UNBOND_DOMAIN)?;
        statement_frame(&mut bytes, &STAKE_FORMAT_VERSION.to_be_bytes())?;
        statement_frame(&mut bytes, &self.chain_id)?;
        statement_frame(&mut bytes, &self.protocol_version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.validation_tag)?;
        statement_frame(&mut bytes, &self.anchor)?;
        statement_frame(&mut bytes, &self.end_tag)?;
        statement_frame(&mut bytes, &self.denomination.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.request_epoch.to_be_bytes())?;
        statement_frame(&mut bytes, &self.leave_epoch.to_be_bytes())?;
        Ok(bytes)
    }

    /// Bounded decode with exact consumption. Parsing authenticates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StakeError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        if reader.field()? != UNBOND_DOMAIN || reader.u16()? != STAKE_FORMAT_VERSION {
            return Err(StakeError::UnsupportedEncoding);
        }
        let statement = Self {
            chain_id: reader.fixed()?,
            protocol_version: reader.u32()?,
            validation_tag: reader.fixed()?,
            anchor: reader.fixed()?,
            end_tag: reader.fixed()?,
            denomination: Amount::from_atomic(reader.u64()?),
            request_epoch: reader.u64()?,
            leave_epoch: reader.u64()?,
        };
        reader.finish()?;
        Ok(statement)
    }

    /// The bond owner signs this digest of the full statement.
    pub fn authorization_message(&self) -> Result<Digest64, StakeError> {
        Ok(hash_fields(UNBOND_AUTH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    pub fn authorization_context(&self) -> Result<Context, StakeError> {
        let digest = self.authorization_message()?;
        Ok(Context {
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            output_tag: short_tag(&hash_fields(UNBOND_CONTEXT_DOMAIN, &[&digest])),
        })
    }
}

/// Local secret witness of an unbond request.
pub struct UnbondWitness {
    pub bond: BondNote,
    pub stake_secret: StakeSecret,
    pub membership: MerklePath,
    pub owner_public_key: Vec<u8>,
    pub authorization: Vec<u8>,
}

/// Explicit external state. The caller authenticates its contents.
pub struct UnbondContext<'a> {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub request_epoch: u64,
    /// The chain's relation parameters (activation delay).
    pub params: StakeParams,
    pub accepted_anchors: &'a BTreeSet<Digest64>,
    /// End tags already requested (a bond requests once).
    pub ended_tags: &'a BTreeSet<Digest64>,
    /// Exit tags of slashed bonds (they can neither request nor exit).
    pub slashed_exit_tags: &'a BTreeSet<Digest64>,
}

/// Check one unbond request without changing any external set.
pub fn check_unbond(statement: &UnbondStatement, witness: &UnbondWitness, context: &UnbondContext<'_>) -> Result<(), StakeError> {
    if statement.chain_id != context.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if statement.protocol_version != context.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    if statement.validation_tag != context.validation_tag {
        return Err(StakeError::ContextMismatch);
    }
    if !context.accepted_anchors.contains(&statement.anchor) {
        return Err(StakeError::UntrustedAnchor);
    }
    if statement.request_epoch != context.request_epoch || !leave_epoch_in_range(&context.params, statement.request_epoch, statement.leave_epoch) {
        return Err(StakeError::WrongEpoch);
    }
    let bond = &witness.bond;
    if bond.chain_id() != statement.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if bond.creation_version() > statement.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    if !bond.is_open() {
        return Err(StakeError::NotOpenBond);
    }
    if bond.activation_epoch() > statement.leave_epoch {
        return Err(StakeError::WrongEpoch);
    }
    if bond.denomination() != statement.denomination || !is_denomination_for(true, bond.denomination()) {
        return Err(StakeError::WrongDenomination);
    }
    if bond.exit_tag(&witness.stake_secret)? != statement.end_tag {
        return Err(StakeError::ExitTagMismatch);
    }
    if context.slashed_exit_tags.contains(&statement.end_tag) {
        return Err(StakeError::Slashed);
    }
    if context.ended_tags.contains(&statement.end_tag) {
        return Err(StakeError::BondEnded);
    }
    if witness.membership.root(&statement.chain_id, &bond.commitment()) != statement.anchor {
        return Err(StakeError::MembershipFailed);
    }
    if key_binding(&witness.owner_public_key)? != bond.owner_key_binding() {
        return Err(StakeError::OwnerKeyMismatch);
    }
    verify_authorization(&witness.owner_public_key, &statement.authorization_context()?, &statement.authorization_message()?, &witness.authorization)?;
    Ok(())
}
