//! Private prover stake transports and deterministic checking kernels.
//!
//! Like `z0_relation::transport`, each format carries one original public statement,
//! the expected validation context and the private witness, decoded with exact bounds and
//! strict EOF. The kernels run the ORIGINAL native checkers of this crate. These are the
//! inputs a P2 fixed-program guest (`guest-bond`, `guest-stake`) would read.
//!
//! These are PRIVATE PROVER formats, not production transactions, RPC, backup or proof
//! formats. Success is checker success for the defined checks only: not a
//! proof, a verified receipt, spending authority, block validity or consensus acceptance.
//!
//! Scope:
//! 1. Bond creation inputs are ordinary recipient payment openings of the chain's note version
//!    (`StakeParams::note_version`): RecipientV2, exactly 410 bytes, or RecipientV3, exactly
//!    418 bytes. One transport never mixes them, and the exit output has the same version.
//!    Each input comes with its public recipient capability (needed to re-open it with the original
//!    `NoteOpening::recover_recipient`) and an origin witness checked like payments: same
//!    note, included in the expected origin tree, reward origins at least 10080 blocks old.
//! 2. The context carried in the input must equal the caller's EXPECTED context exactly.
//!    Epochs are derived from the expected parent height (consuming height = parent + 1).
//! 3. Freshness is not decided here: the kernels pass empty spent, used and slashed sets.
//! 4. Anchor and snapshot authority, origin tree authority, `B` and `W_elig` authority,
//!    checkpoint validity and finality are listed as unresolved gates.

use std::collections::BTreeSet;

use sha3::{Digest, Sha3_512};
use z0_core::{unverified_reward_blocks_remaining_with, Amount, RewardHeightError};
use z0_crypto::{
    EncryptionWitness, AUTHORIZATION_KEY_BYTES, AUTHORIZATION_SIGNATURE_BYTES,
};
use z0_relation::{
    ChainId, Digest64, InputWitness, MerklePath, NoteOpening, NullifierSecret, OriginRecord,
    OrdinaryRecipientSource, RecipientCapability, RecoveryContext, MAX_CAPABILITY_BYTES,
    MAX_MERKLE_DEPTH, MAX_STATEMENT_BYTES, ORIGIN_DEPTH, ORIGIN_RECORD_BYTES,
    RECIPIENT_NOTE_VERSION, TAGGED_NOTE_VERSION, TAGGED_ORDINARY_OPENING_BYTES,
};
use zeroize::Zeroizing;

use crate::{
    check_attestation, check_bond_creation_bound, check_unbond, codec::Reader, hash_fields, v1_owner_binding, OwnerBinding,
    EndedWitness, UnbondContext, UnbondStatement, UnbondWitness,
    params::StakeParams,
    input_view::{input_view, parse_opening, RECIPIENT_COMMITMENT_DOMAIN, TAGGED_COMMITMENT_DOMAIN},
    origin_view::{origin_included, origin_view},
    AttestationContext, AttestationStatement, AttestationWitness, BondCreateContext,
    BondCreateStatement, BondCreateWitness, BondExitContext, BondExitStatement, BondExitWitness,
    BondNote, ExitOutputWitness, StakeError, StakeSecret, BOND_OPENING_BYTES, MAX_BOND_INPUTS,
};

pub const TRANSPORT_STAKE_FORMAT_VERSION: u16 = 1;
const BOND_CREATE_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-bond-create-input.v1";
const BOND_EXIT_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-bond-exit-input.v1";
const ATTESTATION_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-attestation-input.v1";
const UNBOND_INPUT_DOMAIN: &[u8] = b"z0.stake.prover-unbond-request-input.v1";
/// Domain of every public stake checker output.
pub const TRANSPORT_STAKE_OUTPUT_DOMAIN: &[u8] = b"z0.stake.checker-public-output.v1";

const KIND_BOND_CREATE: u8 = 1;
const KIND_BOND_EXIT: u8 = 2;
const KIND_ATTESTATION: u8 = 3;
/// Public output kind of a finality session-key registration (an attestation with that duty).
const KIND_SESSION_REGISTRATION: u8 = 7;
/// Public output kind of an unbond request (stake statement v3).
const KIND_UNBOND: u8 = 8;

const DIGEST: usize = 64;
const fn framed(len: usize) -> usize {
    4 + len
}
const fn max(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}
const LONGEST_DOMAIN: usize = max(
    max(BOND_CREATE_INPUT_DOMAIN.len(), UNBOND_INPUT_DOMAIN.len()),
    max(BOND_EXIT_INPUT_DOMAIN.len(), ATTESTATION_INPUT_DOMAIN.len()),
);
const HEADER_MAX: usize = framed(LONGEST_DOMAIN) + framed(2);
const STATEMENT_MAX: usize = framed(MAX_STATEMENT_BYTES);
const PATH_MAX: usize = framed(8) + framed(MAX_MERKLE_DEPTH * DIGEST);

const BOND_CREATE_CONTEXT_BYTES: usize =
    framed(32) + framed(4) + framed(32) + framed(DIGEST) + framed(8) + framed(DIGEST) + framed(8);
const BOND_CREATE_ITEM_MAX: usize = framed(TAGGED_ORDINARY_OPENING_BYTES)
    + framed(MAX_CAPABILITY_BYTES)
    + framed(32)
    + PATH_MAX
    + framed(AUTHORIZATION_KEY_BYTES)
    + framed(AUTHORIZATION_SIGNATURE_BYTES)
    + framed(ORIGIN_RECORD_BYTES)
    + framed(8)
    + framed(ORIGIN_DEPTH * DIGEST);
/// Upper bound of a bond creation input with a maximal statement and 8 inputs.
pub const MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES: usize = HEADER_MAX
    + STATEMENT_MAX
    + BOND_CREATE_CONTEXT_BYTES
    + framed(4)
    + MAX_BOND_INPUTS * BOND_CREATE_ITEM_MAX
    + framed(BOND_OPENING_BYTES);

const BOND_EXIT_CONTEXT_BYTES: usize =
    framed(32) + framed(4) + framed(32) + framed(DIGEST) + framed(8);
/// Upper bound of a bond exit input.
pub const MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES: usize = HEADER_MAX
    + STATEMENT_MAX
    + BOND_EXIT_CONTEXT_BYTES
    + framed(BOND_OPENING_BYTES)
    + framed(32)
    + framed(32)
    + PATH_MAX
    + framed(AUTHORIZATION_KEY_BYTES)
    + framed(AUTHORIZATION_SIGNATURE_BYTES)
    + framed(MAX_CAPABILITY_BYTES)
    + 3 * framed(32);

const ATTESTATION_CONTEXT_BYTES: usize = framed(32)
    + framed(4)
    + framed(32)
    + framed(DIGEST)
    + framed(8)
    + framed(DIGEST)
    + framed(8)
    + framed(8);
/// Upper bound of an attestation input (statement v3: plus the ended-set witness).
pub const MAX_TRANSPORT_ATTESTATION_INPUT_BYTES: usize = HEADER_MAX
    + STATEMENT_MAX
    + ATTESTATION_CONTEXT_BYTES
    + framed(BOND_OPENING_BYTES)
    + framed(32)
    + PATH_MAX
    + framed(AUTHORIZATION_KEY_BYTES)
    + framed(AUTHORIZATION_SIGNATURE_BYTES)
    + 2 * framed(DIGEST)
    + PATH_MAX;

const UNBOND_CONTEXT_BYTES: usize = BOND_EXIT_CONTEXT_BYTES;
/// Upper bound of an unbond request input.
pub const MAX_TRANSPORT_UNBOND_INPUT_BYTES: usize = HEADER_MAX
    + STATEMENT_MAX
    + UNBOND_CONTEXT_BYTES
    + framed(BOND_OPENING_BYTES)
    + framed(32)
    + PATH_MAX
    + framed(AUTHORIZATION_KEY_BYTES)
    + framed(AUTHORIZATION_SIGNATURE_BYTES);

/// Errors carry categories only and never secret values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportStakeError {
    /// Framing, length, domain, version, count or trailing byte failure.
    Encoding,
    /// The complete input exceeds its maximum size.
    TooLarge,
    /// Original relation refusal.
    Stake(StakeError),
    /// The origin record does not describe the same input note and creation context.
    OriginNoteMismatch,
    /// The origin record is not included in the expected origin tree.
    OriginInclusion,
    /// Reward origin height arithmetic failed.
    RewardHeight(RewardHeightError),
    /// Reward origin is younger than the 10080 block maturity.
    ImmatureReward,
    /// An ordinary origin claims creation after the authenticated parent.
    OriginAfterParent,
    /// The input's context differs from the caller's expected context.
    ContextMismatch,
}

impl From<StakeError> for TransportStakeError {
    fn from(error: StakeError) -> Self {
        match error {
            StakeError::InvalidEncoding => Self::Encoding,
            other => Self::Stake(other),
        }
    }
}

impl From<z0_relation::RelationError> for TransportStakeError {
    fn from(error: z0_relation::RelationError) -> Self {
        StakeError::from(error).into()
    }
}

/// Gates the kernels do not decide. There is no satisfied variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakeUnresolvedGate {
    /// Input, bond and vote nullifier freshness against real state and atomic insertion.
    NullifierFreshnessAndAtomicInsertion,
    /// Slashed exit tags and blacklisted vote nullifiers from equivocation evidence.
    SlashingEvidenceState,
    /// Authenticity of the anchor or bond registry snapshot.
    AnchorAndSnapshotAuthority,
    /// Authenticity of the origin tree, its record classes and heights.
    OriginTreeAuthority,
    /// Authenticity of `B` (epoch staking budget) and `W_elig` from public bond records.
    RewardInputsAuthority,
    /// The checkpoint id is the canonical checkpoint of the epoch on this chain.
    CheckpointValidity,
    /// Checkpoint eligibility and finality of every creating transition.
    CheckpointEligibilityAndFinality,
}

/// Every stake result carries all of these, in this order.
pub const TRANSPORT_STAKE_UNRESOLVED_GATES: [StakeUnresolvedGate; 7] = [
    StakeUnresolvedGate::NullifierFreshnessAndAtomicInsertion,
    StakeUnresolvedGate::SlashingEvidenceState,
    StakeUnresolvedGate::AnchorAndSnapshotAuthority,
    StakeUnresolvedGate::OriginTreeAuthority,
    StakeUnresolvedGate::RewardInputsAuthority,
    StakeUnresolvedGate::CheckpointValidity,
    StakeUnresolvedGate::CheckpointEligibilityAndFinality,
];

/// Checker success for the defined checks only. Not a proof or authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportStakeChecksPassed {
    public_output: Vec<u8>,
    unresolved: [StakeUnresolvedGate; 7],
}

impl TransportStakeChecksPassed {
    /// Versioned public bindings: relation kind, statement digest and expected context.
    pub fn public_output(&self) -> &[u8] {
        &self.public_output
    }

    pub fn unresolved_gates(&self) -> &[StakeUnresolvedGate; 7] {
        &self.unresolved
    }
}

/// SHA3-512 of a public output, for fixture pinning only.
pub fn transport_stake_output_digest(output: &[u8]) -> Digest64 {
    Sha3_512::digest(output).into()
}

fn public_output(kind: u8, statement_bytes: &[u8], context_fields: &[&[u8]]) -> Vec<u8> {
    let statement_digest = hash_fields(TRANSPORT_STAKE_OUTPUT_DOMAIN, &[&[kind], statement_bytes]);
    let mut out = Vec::with_capacity(512);
    let head: [&[u8]; 4] = [
        TRANSPORT_STAKE_OUTPUT_DOMAIN,
        &TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes(),
        &[kind],
        &statement_digest,
    ];
    // 0 = all TRANSPORT_STAKE_UNRESOLVED_GATES unresolved. No other value exists.
    let tail: [&[u8]; 1] = [&[0u8]];
    for field in head.iter().chain(context_fields).chain(tail.iter()) {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn read_exact(field: &[u8], length: usize) -> Result<Vec<u8>, TransportStakeError> {
    if field.len() != length {
        return Err(TransportStakeError::Encoding);
    }
    Ok(field.to_vec())
}

fn read_digests(field: &[u8], max: usize, exact: bool) -> Result<Vec<Digest64>, TransportStakeError> {
    if !field.len().is_multiple_of(DIGEST) {
        return Err(TransportStakeError::Encoding);
    }
    let count = field.len() / DIGEST;
    if count > max || (exact && count != max) {
        return Err(TransportStakeError::Encoding);
    }
    let mut digests = Vec::with_capacity(count);
    for chunk in field.chunks_exact(DIGEST) {
        let mut digest = [0u8; DIGEST];
        digest.copy_from_slice(chunk);
        digests.push(digest);
    }
    Ok(digests)
}

fn read_path(reader: &mut Reader<'_>) -> Result<MerklePath, TransportStakeError> {
    let index = reader.u64()?;
    let siblings = read_digests(reader.field()?, MAX_MERKLE_DEPTH, false)?;
    Ok(MerklePath::new(index, siblings)?)
}

fn read_header(reader: &mut Reader<'_>, domain: &[u8]) -> Result<(), TransportStakeError> {
    if reader.field()? != domain || reader.u16()? != TRANSPORT_STAKE_FORMAT_VERSION {
        return Err(TransportStakeError::Encoding);
    }
    Ok(())
}

fn consuming_epoch(parent_height: u64, params: &StakeParams) -> Result<u64, TransportStakeError> {
    let height = parent_height
        .checked_add(1)
        .ok_or(TransportStakeError::RewardHeight(RewardHeightError::HeightExhausted))?;
    Ok(params.epoch_of(height))
}

/// Context fields of a public output, plus the relation parameters when they are not the dev's
/// (dev outputs keep their exact bytes; another profile's output is bound to its parameters):
/// the two heights (8 bytes each) when either differs, then the note version (2 bytes) when it
/// is not 2. The field lengths tell the forms apart.
fn output_fields(mut fields: Vec<Vec<u8>>, params: &StakeParams) -> Vec<Vec<u8>> {
    let dev = StakeParams::DEV;
    if (params.epoch_blocks, params.reward_maturity_blocks) != (dev.epoch_blocks, dev.reward_maturity_blocks) {
        fields.push(params.epoch_blocks.to_be_bytes().to_vec());
        fields.push(params.reward_maturity_blocks.to_be_bytes().to_vec());
    }
    if params.note_version != RECIPIENT_NOTE_VERSION {
        fields.push(params.note_version.to_be_bytes().to_vec());
    }
    fields
}

fn check_params(params: &StakeParams) -> Result<(), TransportStakeError> {
    if params.is_valid() {
        Ok(())
    } else {
        Err(TransportStakeError::Encoding)
    }
}

// Bond creation

/// Expected bond creation context, from the verifier's own authenticated node state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportBondCreateContext {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    pub origin_count: u64,
    pub origin_root: Digest64,
    /// Authenticated candidate parent height p. The consuming height is p + 1.
    pub parent_height: u64,
}

impl TransportBondCreateContext {
    fn fields(&self) -> [Vec<u8>; 7] {
        [
            self.chain_id.to_vec(),
            self.protocol_version.to_be_bytes().to_vec(),
            self.validation_tag.to_vec(),
            self.anchor.to_vec(),
            self.origin_count.to_be_bytes().to_vec(),
            self.origin_root.to_vec(),
            self.parent_height.to_be_bytes().to_vec(),
        ]
    }
}

/// Private origin witness for one bond creation input. No Debug, Clone or serialization.
pub struct TransportStakeOriginWitness {
    record: OriginRecord,
    index: u64,
    siblings: Zeroizing<Vec<Digest64>>,
}

impl TransportStakeOriginWitness {
    pub fn new(record: OriginRecord, index: u64, siblings: Vec<Digest64>) -> Result<Self, TransportStakeError> {
        if siblings.len() != ORIGIN_DEPTH {
            return Err(TransportStakeError::Encoding);
        }
        Ok(Self {
            record,
            index,
            siblings: Zeroizing::new(siblings),
        })
    }
}

/// Decoded private bond creation input. No Debug, Clone or serialization.
pub struct TransportBondCreateInput {
    statement_bytes: Vec<u8>,
    statement: BondCreateStatement,
    context: TransportBondCreateContext,
    witness: BondCreateWitness,
    origins: Vec<TransportStakeOriginWitness>,
}

impl TransportBondCreateInput {
    pub fn carried_context(&self) -> &TransportBondCreateContext {
        &self.context
    }
    pub fn statement(&self) -> &BondCreateStatement {
        &self.statement
    }
}

/// Re-open one ordinary recipient payment opening from its exact private bytes (410 for
/// RecipientV2, 418 for RecipientV3) with the original `recover_recipient`, which checks the
/// capability, the nullifier secret binding, the canonical encoding and the commitment.
fn read_ordinary_input(
    opening: &[u8],
    capability: &[u8],
    secret: &NullifierSecret,
) -> Result<NoteOpening, TransportStakeError> {
    if opening.len() != OrdinaryRecipientSource::BYTES && opening.len() != TAGGED_ORDINARY_OPENING_BYTES {
        return Err(TransportStakeError::Encoding);
    }
    let view = parse_opening(opening)?;
    let tagged = view.note_version == TAGGED_NOTE_VERSION;
    if tagged != (opening.len() == TAGGED_ORDINARY_OPENING_BYTES) {
        return Err(TransportStakeError::Encoding);
    }
    let capability = RecipientCapability::from_bytes(capability, view.chain_id)?;
    let context = RecoveryContext {
        chain_id: view.chain_id,
        creation_version: view.creation_version,
        expected_commitment: hash_fields(if tagged { TAGGED_COMMITMENT_DOMAIN } else { RECIPIENT_COMMITMENT_DOMAIN }, &[opening]),
    };
    let note = NoteOpening::recover_recipient(opening, &context, &capability, secret)?;
    let ordinary = if tagged { view.ordinary && note.encoding_version() == TAGGED_NOTE_VERSION } else { note.ordinary_recipient_source().is_ok() };
    if !ordinary {
        return Err(TransportStakeError::Stake(StakeError::NotOrdinaryInput));
    }
    Ok(note)
}

/// Decode a private bond creation input with exact bounds and strict EOF.
pub fn decode_transport_bond_create_input(bytes: &[u8]) -> Result<TransportBondCreateInput, TransportStakeError> {
    if bytes.len() > MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    let mut reader = Reader::new(bytes);
    read_header(&mut reader, BOND_CREATE_INPUT_DOMAIN)?;
    let statement_bytes = reader.field()?;
    let statement = BondCreateStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let context = TransportBondCreateContext {
        chain_id: reader.fixed()?,
        protocol_version: reader.u32()?,
        validation_tag: reader.fixed()?,
        anchor: reader.fixed()?,
        origin_count: reader.u64()?,
        origin_root: reader.fixed()?,
        parent_height: reader.u64()?,
    };
    let count = usize::try_from(reader.u32()?).map_err(|_| TransportStakeError::Encoding)?;
    if !(1..=MAX_BOND_INPUTS).contains(&count) || count != statement.input_nullifiers.len() {
        return Err(TransportStakeError::Encoding);
    }
    let mut inputs = Vec::with_capacity(count);
    let mut origins = Vec::with_capacity(count);
    for _ in 0..count {
        let opening = reader.field()?;
        let capability = reader.field()?;
        let nullifier_secret = NullifierSecret::from_backup(Zeroizing::new(reader.fixed()?));
        let opening = read_ordinary_input(opening, capability, &nullifier_secret)?;
        let membership = read_path(&mut reader)?;
        let owner_public_key = read_exact(reader.field()?, AUTHORIZATION_KEY_BYTES)?;
        let authorization = read_exact(reader.field()?, AUTHORIZATION_SIGNATURE_BYTES)?;
        let record =
            OriginRecord::from_private_record(reader.field()?).map_err(|_| TransportStakeError::Encoding)?;
        let origin_index = reader.u64()?;
        let origin_siblings = read_digests(reader.field()?, ORIGIN_DEPTH, true)?;
        inputs.push(InputWitness {
            opening,
            nullifier_secret,
            membership,
            owner_public_key,
            authorization,
        });
        origins.push(TransportStakeOriginWitness::new(record, origin_index, origin_siblings)?);
    }
    let bond = BondNote::from_private_bytes(reader.field()?)?;
    reader.finish()?;
    Ok(TransportBondCreateInput {
        statement_bytes: statement_bytes.to_vec(),
        statement,
        context,
        witness: BondCreateWitness { inputs, bond },
        origins,
    })
}

/// Run the original bond creation relation and the payment-equivalent origin and maturity
/// checks over the same decoded witness. The input's context must equal `expected`.
pub fn check_transport_bond_create(
    input: &TransportBondCreateInput,
    expected: &TransportBondCreateContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_bond_create_with(input, expected, &StakeParams::DEV)
}

/// [`check_transport_bond_create`] under the profile's relation parameters (epoch length for the
/// creation epoch, maturity for reward-class inputs, the note version of every input).
pub fn check_transport_bond_create_with(
    input: &TransportBondCreateInput,
    expected: &TransportBondCreateContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_bond_create_bound(input, expected, params, &v1_owner_binding)
}

/// [`check_transport_bond_create_with`] with the inputs' owner key binding `owner_binding`
/// ([`check_bond_creation_bound`]).
pub fn check_transport_bond_create_bound(
    input: &TransportBondCreateInput,
    expected: &TransportBondCreateContext,
    params: &StakeParams,
    owner_binding: OwnerBinding<'_>,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_params(params)?;
    if input.context != *expected {
        return Err(TransportStakeError::ContextMismatch);
    }
    if input.witness.inputs.iter().any(|item| item.opening.encoding_version() != params.note_version) {
        return Err(TransportStakeError::Stake(StakeError::UnsupportedEncoding));
    }
    // Stake statement v3 chains create open-ended bonds only (term 0), the others fixed-term
    // bonds only (as the stake circuits and the ledger).
    if input.statement.is_open() != params.open_bonds() {
        return Err(TransportStakeError::Stake(StakeError::TermNotInMenu));
    }
    let context = expected;
    let accepted_anchors = BTreeSet::from([context.anchor]);
    let spent_nullifiers = BTreeSet::new();
    check_bond_creation_bound(
        &input.statement,
        &input.witness,
        &BondCreateContext {
            chain_id: context.chain_id,
            protocol_version: context.protocol_version,
            validation_tag: context.validation_tag,
            creation_epoch: consuming_epoch(context.parent_height, params)?,
            params: *params,
            accepted_anchors: &accepted_anchors,
            spent_nullifiers: &spent_nullifiers,
        },
        owner_binding,
    )?;
    if input.origins.len() != input.witness.inputs.len() {
        return Err(TransportStakeError::Encoding);
    }
    for (item, origin) in input.witness.inputs.iter().zip(&input.origins) {
        let note = input_view(&item.opening)?;
        let claims = origin_view(&origin.record)?;
        if claims.chain_id != note.chain_id
            || claims.chain_id != context.chain_id
            || claims.note != item.opening.commitment()
            || claims.note_version != item.opening.encoding_version()
            || claims.creation_protocol != note.creation_version
        {
            return Err(TransportStakeError::OriginNoteMismatch);
        }
        if !origin_included(
            &origin.record,
            &context.chain_id,
            context.origin_count,
            &context.origin_root,
            origin.index,
            &origin.siblings,
        ) {
            return Err(TransportStakeError::OriginInclusion);
        }
        if claims.reward {
            let remaining = unverified_reward_blocks_remaining_with(context.parent_height, claims.height, params.reward_maturity_blocks)
                .map_err(TransportStakeError::RewardHeight)?;
            if remaining != 0 {
                return Err(TransportStakeError::ImmatureReward);
            }
        } else if claims.height > context.parent_height {
            return Err(TransportStakeError::OriginAfterParent);
        }
    }
    let fields = output_fields(context.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(TransportStakeChecksPassed {
        public_output: public_output(KIND_BOND_CREATE, &input.statement_bytes, &fields),
        unresolved: TRANSPORT_STAKE_UNRESOLVED_GATES,
    })
}

pub fn evaluate_transport_bond_create(
    bytes: &[u8],
    expected: &TransportBondCreateContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    evaluate_transport_bond_create_with(bytes, expected, &StakeParams::DEV)
}

pub fn evaluate_transport_bond_create_with(
    bytes: &[u8],
    expected: &TransportBondCreateContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_bond_create_with(&decode_transport_bond_create_input(bytes)?, expected, params)
}

/// Public output a verifier reconstructs from public data only. Equality establishes
/// binding only, never validity or authority.
pub fn expected_transport_bond_create_output(
    statement_bytes: &[u8],
    expected: &TransportBondCreateContext,
) -> Result<Vec<u8>, TransportStakeError> {
    expected_transport_bond_create_output_with(statement_bytes, expected, &StakeParams::DEV)
}

pub fn expected_transport_bond_create_output_with(
    statement_bytes: &[u8],
    expected: &TransportBondCreateContext,
    params: &StakeParams,
) -> Result<Vec<u8>, TransportStakeError> {
    let statement = BondCreateStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let fields = output_fields(expected.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(public_output(KIND_BOND_CREATE, statement_bytes, &fields))
}

// Bond exit

/// Expected bond exit context, from the verifier's own authenticated node state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportBondExitContext {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    /// Authenticated candidate parent height p. The exit epoch is that of height p + 1.
    pub parent_height: u64,
}

impl TransportBondExitContext {
    fn fields(&self) -> [Vec<u8>; 5] {
        [
            self.chain_id.to_vec(),
            self.protocol_version.to_be_bytes().to_vec(),
            self.validation_tag.to_vec(),
            self.anchor.to_vec(),
            self.parent_height.to_be_bytes().to_vec(),
        ]
    }
}

/// Decoded private bond exit input. No Debug, Clone or serialization.
pub struct TransportBondExitInput {
    statement_bytes: Vec<u8>,
    statement: BondExitStatement,
    context: TransportBondExitContext,
    witness: BondExitWitness,
}

impl TransportBondExitInput {
    pub fn carried_context(&self) -> &TransportBondExitContext {
        &self.context
    }
    pub fn statement(&self) -> &BondExitStatement {
        &self.statement
    }
}

pub fn decode_transport_bond_exit_input(bytes: &[u8]) -> Result<TransportBondExitInput, TransportStakeError> {
    if bytes.len() > MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    let mut reader = Reader::new(bytes);
    read_header(&mut reader, BOND_EXIT_INPUT_DOMAIN)?;
    let statement_bytes = reader.field()?;
    let statement = BondExitStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let context = TransportBondExitContext {
        chain_id: reader.fixed()?,
        protocol_version: reader.u32()?,
        validation_tag: reader.fixed()?,
        anchor: reader.fixed()?,
        parent_height: reader.u64()?,
    };
    let bond = BondNote::from_private_bytes(reader.field()?)?;
    let nullifier_secret = NullifierSecret::from_backup(Zeroizing::new(reader.fixed()?));
    let stake_secret = StakeSecret::from_backup(Zeroizing::new(reader.fixed()?))?;
    let membership = read_path(&mut reader)?;
    let owner_public_key = read_exact(reader.field()?, AUTHORIZATION_KEY_BYTES)?;
    let authorization = read_exact(reader.field()?, AUTHORIZATION_SIGNATURE_BYTES)?;
    let capability = RecipientCapability::from_bytes(reader.field()?, statement.chain_id)?;
    let serial = reader.fixed()?;
    let blinding = Zeroizing::new(reader.fixed()?);
    let randomness = Zeroizing::new(reader.fixed::<32>()?);
    reader.finish()?;
    Ok(TransportBondExitInput {
        statement_bytes: statement_bytes.to_vec(),
        statement,
        context,
        witness: BondExitWitness {
            bond,
            nullifier_secret,
            stake_secret,
            membership,
            owner_public_key,
            authorization,
            output: ExitOutputWitness {
                capability,
                serial,
                blinding,
                encryption: EncryptionWitness::from_private_prover_randomness(&randomness),
            },
        },
    })
}

pub fn check_transport_bond_exit(
    input: &TransportBondExitInput,
    expected: &TransportBondExitContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_bond_exit_with(input, expected, &StakeParams::DEV)
}

/// [`check_transport_bond_exit`] under the profile's relation parameters (epoch length for the exit
/// epoch, the note version of the output: the version of its recipient capability).
pub fn check_transport_bond_exit_with(
    input: &TransportBondExitInput,
    expected: &TransportBondExitContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_params(params)?;
    if input.context != *expected {
        return Err(TransportStakeError::ContextMismatch);
    }
    if input.witness.output.capability.version() != params.note_version {
        return Err(TransportStakeError::Stake(StakeError::UnsupportedEncoding));
    }
    let accepted_anchors = BTreeSet::from([expected.anchor]);
    let empty = BTreeSet::new();
    crate::bond::check_bond_exit_for(
        &input.statement,
        &input.witness,
        &BondExitContext {
            chain_id: expected.chain_id,
            protocol_version: expected.protocol_version,
            validation_tag: expected.validation_tag,
            exit_epoch: consuming_epoch(expected.parent_height, params)?,
            params: *params,
            accepted_anchors: &accepted_anchors,
            spent_nullifiers: &empty,
            slashed_exit_tags: &empty,
        },
        Some(params.open_bonds()),
    )?;
    let fields = output_fields(expected.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(TransportStakeChecksPassed {
        public_output: public_output(KIND_BOND_EXIT, &input.statement_bytes, &fields),
        unresolved: TRANSPORT_STAKE_UNRESOLVED_GATES,
    })
}

pub fn evaluate_transport_bond_exit(
    bytes: &[u8],
    expected: &TransportBondExitContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    evaluate_transport_bond_exit_with(bytes, expected, &StakeParams::DEV)
}

pub fn evaluate_transport_bond_exit_with(
    bytes: &[u8],
    expected: &TransportBondExitContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_bond_exit_with(&decode_transport_bond_exit_input(bytes)?, expected, params)
}

pub fn expected_transport_bond_exit_output(
    statement_bytes: &[u8],
    expected: &TransportBondExitContext,
) -> Result<Vec<u8>, TransportStakeError> {
    expected_transport_bond_exit_output_with(statement_bytes, expected, &StakeParams::DEV)
}

pub fn expected_transport_bond_exit_output_with(
    statement_bytes: &[u8],
    expected: &TransportBondExitContext,
    params: &StakeParams,
) -> Result<Vec<u8>, TransportStakeError> {
    let statement = BondExitStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let fields = output_fields(expected.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(public_output(KIND_BOND_EXIT, statement_bytes, &fields))
}

// Attestation and claim

/// Expected attestation context, from the verifier's own authenticated node state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportAttestationContext {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub snapshot_anchor: Digest64,
    pub epoch: u64,
    pub checkpoint_id: Digest64,
    pub reward_budget: Amount,
    pub eligible_weight: Amount,
}

impl TransportAttestationContext {
    fn fields(&self) -> [Vec<u8>; 8] {
        [
            self.chain_id.to_vec(),
            self.protocol_version.to_be_bytes().to_vec(),
            self.validation_tag.to_vec(),
            self.snapshot_anchor.to_vec(),
            self.epoch.to_be_bytes().to_vec(),
            self.checkpoint_id.to_vec(),
            self.reward_budget.atomic().to_be_bytes().to_vec(),
            self.eligible_weight.atomic().to_be_bytes().to_vec(),
        ]
    }
}

/// Decoded private attestation input. No Debug, Clone or serialization.
pub struct TransportAttestationInput {
    statement_bytes: Vec<u8>,
    statement: AttestationStatement,
    context: TransportAttestationContext,
    witness: AttestationWitness,
}

impl TransportAttestationInput {
    pub fn carried_context(&self) -> &TransportAttestationContext {
        &self.context
    }
    pub fn statement(&self) -> &AttestationStatement {
        &self.statement
    }
}

pub fn decode_transport_attestation_input(bytes: &[u8]) -> Result<TransportAttestationInput, TransportStakeError> {
    if bytes.len() > MAX_TRANSPORT_ATTESTATION_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    let mut reader = Reader::new(bytes);
    read_header(&mut reader, ATTESTATION_INPUT_DOMAIN)?;
    let statement_bytes = reader.field()?;
    let statement = AttestationStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let context = TransportAttestationContext {
        chain_id: reader.fixed()?,
        protocol_version: reader.u32()?,
        validation_tag: reader.fixed()?,
        snapshot_anchor: reader.fixed()?,
        epoch: reader.u64()?,
        checkpoint_id: reader.fixed()?,
        reward_budget: Amount::from_atomic(reader.u64()?),
        eligible_weight: Amount::from_atomic(reader.u64()?),
    };
    let bond = BondNote::from_private_bytes(reader.field()?)?;
    let stake_secret = StakeSecret::from_backup(Zeroizing::new(reader.fixed()?))?;
    let membership = read_path(&mut reader)?;
    let voting_public_key = read_exact(reader.field()?, AUTHORIZATION_KEY_BYTES)?;
    let authorization = read_exact(reader.field()?, AUTHORIZATION_SIGNATURE_BYTES)?;
    // Statement v3: the ended-set non-membership witness (exactly when the statement has a root).
    let ended = if statement.ended_root.is_some() {
        let low = reader.fixed()?;
        let high = reader.fixed()?;
        let path = read_path(&mut reader)?;
        Some(EndedWitness { low, high, path })
    } else {
        None
    };
    reader.finish()?;
    Ok(TransportAttestationInput {
        statement_bytes: statement_bytes.to_vec(),
        statement,
        context,
        witness: AttestationWitness {
            bond,
            stake_secret,
            membership,
            voting_public_key,
            authorization,
            ended,
        },
    })
}

pub fn check_transport_attestation(
    input: &TransportAttestationInput,
    expected: &TransportAttestationContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_attestation_for_duty(input, expected, &crate::checkpoint_duty_id())
}

/// The attestation relation for duty `duty`: the checkpoint duty (`check_transport_attestation`) or a
/// finality session-key registration duty `session_key_duty_id(q)`, which the caller derives.
/// A registration's public output has its own kind byte and carries the duty.
pub fn check_transport_attestation_for_duty(
    input: &TransportAttestationInput,
    expected: &TransportAttestationContext,
    duty: &[u8; 32],
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    if input.context != *expected {
        return Err(TransportStakeError::ContextMismatch);
    }
    let used = BTreeSet::new();
    check_attestation(
        &input.statement,
        &input.witness,
        &AttestationContext {
            chain_id: expected.chain_id,
            protocol_version: expected.protocol_version,
            validation_tag: expected.validation_tag,
            snapshot_anchor: expected.snapshot_anchor,
            epoch: expected.epoch,
            checkpoint_id: expected.checkpoint_id,
            reward_budget: expected.reward_budget,
            eligible_weight: expected.eligible_weight,
            duty_id: *duty,
            used_vote_nullifiers: &used,
        },
    )?;
    Ok(TransportStakeChecksPassed {
        public_output: attestation_output(&input.statement_bytes, expected, duty),
        unresolved: TRANSPORT_STAKE_UNRESOLVED_GATES,
    })
}

fn attestation_output(statement_bytes: &[u8], expected: &TransportAttestationContext, duty: &[u8; 32]) -> Vec<u8> {
    let fields = expected.fields();
    let mut fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    if *duty == crate::checkpoint_duty_id() {
        return public_output(KIND_ATTESTATION, statement_bytes, &fields);
    }
    fields.push(duty);
    public_output(KIND_SESSION_REGISTRATION, statement_bytes, &fields)
}

pub fn evaluate_transport_attestation(
    bytes: &[u8],
    expected: &TransportAttestationContext,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_attestation(&decode_transport_attestation_input(bytes)?, expected)
}

pub fn expected_transport_attestation_output(
    statement_bytes: &[u8],
    expected: &TransportAttestationContext,
) -> Result<Vec<u8>, TransportStakeError> {
    expected_transport_attestation_output_for_duty(statement_bytes, expected, &crate::checkpoint_duty_id())
}

pub fn expected_transport_attestation_output_for_duty(
    statement_bytes: &[u8],
    expected: &TransportAttestationContext,
    duty: &[u8; 32],
) -> Result<Vec<u8>, TransportStakeError> {
    let statement = AttestationStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    Ok(attestation_output(statement_bytes, expected, duty))
}

// Unbond request (stake statement v3)

/// Expected unbond request context, from the verifier's own authenticated node state (the
/// fields of a bond exit's: the request epoch is that of height `parent_height + 1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportUnbondContext {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    /// Authenticated candidate parent height p. The request epoch is that of height p + 1.
    pub parent_height: u64,
}

impl TransportUnbondContext {
    fn fields(&self) -> [Vec<u8>; 5] {
        [
            self.chain_id.to_vec(),
            self.protocol_version.to_be_bytes().to_vec(),
            self.validation_tag.to_vec(),
            self.anchor.to_vec(),
            self.parent_height.to_be_bytes().to_vec(),
        ]
    }
}

/// Decoded private unbond request input. No Debug, Clone or serialization.
pub struct TransportUnbondInput {
    statement_bytes: Vec<u8>,
    statement: UnbondStatement,
    context: TransportUnbondContext,
    witness: UnbondWitness,
}

impl TransportUnbondInput {
    pub fn carried_context(&self) -> &TransportUnbondContext {
        &self.context
    }
    pub fn statement(&self) -> &UnbondStatement {
        &self.statement
    }
}

pub fn decode_transport_unbond_input(bytes: &[u8]) -> Result<TransportUnbondInput, TransportStakeError> {
    if bytes.len() > MAX_TRANSPORT_UNBOND_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    let mut reader = Reader::new(bytes);
    read_header(&mut reader, UNBOND_INPUT_DOMAIN)?;
    let statement_bytes = reader.field()?;
    let statement = UnbondStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let context = TransportUnbondContext {
        chain_id: reader.fixed()?,
        protocol_version: reader.u32()?,
        validation_tag: reader.fixed()?,
        anchor: reader.fixed()?,
        parent_height: reader.u64()?,
    };
    let bond = BondNote::from_private_bytes(reader.field()?)?;
    let stake_secret = StakeSecret::from_backup(Zeroizing::new(reader.fixed()?))?;
    let membership = read_path(&mut reader)?;
    let owner_public_key = read_exact(reader.field()?, AUTHORIZATION_KEY_BYTES)?;
    let authorization = read_exact(reader.field()?, AUTHORIZATION_SIGNATURE_BYTES)?;
    reader.finish()?;
    Ok(TransportUnbondInput {
        statement_bytes: statement_bytes.to_vec(),
        statement,
        context,
        witness: UnbondWitness { bond, stake_secret, membership, owner_public_key, authorization },
    })
}

/// The unbond request relation under the profile's relation parameters (the epoch length of the
/// request epoch). Refused on a chain without open-ended bonds (`StakeParams::open_bonds`).
pub fn check_transport_unbond(
    input: &TransportUnbondInput,
    expected: &TransportUnbondContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_params(params)?;
    if !params.open_bonds() {
        return Err(TransportStakeError::Stake(StakeError::NotOpenBond));
    }
    if input.context != *expected {
        return Err(TransportStakeError::ContextMismatch);
    }
    let accepted_anchors = BTreeSet::from([expected.anchor]);
    let empty = BTreeSet::new();
    check_unbond(
        &input.statement,
        &input.witness,
        &UnbondContext {
            chain_id: expected.chain_id,
            protocol_version: expected.protocol_version,
            validation_tag: expected.validation_tag,
            request_epoch: consuming_epoch(expected.parent_height, params)?,
            params: *params,
            accepted_anchors: &accepted_anchors,
            ended_tags: &empty,
            slashed_exit_tags: &empty,
        },
    )?;
    let fields = output_fields(expected.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(TransportStakeChecksPassed {
        public_output: public_output(KIND_UNBOND, &input.statement_bytes, &fields),
        unresolved: TRANSPORT_STAKE_UNRESOLVED_GATES,
    })
}

pub fn evaluate_transport_unbond(
    bytes: &[u8],
    expected: &TransportUnbondContext,
    params: &StakeParams,
) -> Result<TransportStakeChecksPassed, TransportStakeError> {
    check_transport_unbond(&decode_transport_unbond_input(bytes)?, expected, params)
}

pub fn expected_transport_unbond_output(
    statement_bytes: &[u8],
    expected: &TransportUnbondContext,
    params: &StakeParams,
) -> Result<Vec<u8>, TransportStakeError> {
    let statement = UnbondStatement::from_bytes(statement_bytes)?;
    if statement.canonical_bytes()?.as_slice() != statement_bytes {
        return Err(TransportStakeError::Encoding);
    }
    let fields = output_fields(expected.fields().to_vec(), params);
    let fields: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(public_output(KIND_UNBOND, statement_bytes, &fields))
}

// Private fixture encoders

#[cfg(feature = "prover-input")]
mod encode {
    use super::*;

    pub(super) fn put(out: &mut Zeroizing<Vec<u8>>, field: &[u8]) {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }

    pub(super) fn put_path(out: &mut Zeroizing<Vec<u8>>, path: &MerklePath) {
        let view = path.private_prover_view();
        put(out, &view.index().to_be_bytes());
        let mut siblings = Zeroizing::new(Vec::with_capacity(view.siblings().len() * DIGEST));
        for sibling in view.siblings() {
            siblings.extend_from_slice(sibling);
        }
        put(out, &siblings);
    }

    pub(super) fn header(domain: &[u8], capacity: usize) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        put(&mut out, domain);
        put(&mut out, &TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes());
        out
    }
}

/// Explicitly private matching encoder for fixtures. The result holds secrets:
/// never write it to logs, RPC or backups. `capabilities[i]` is input `i`'s capability.
#[cfg(feature = "prover-input")]
pub fn encode_private_transport_bond_create(
    statement: &BondCreateStatement,
    context: &TransportBondCreateContext,
    witness: &BondCreateWitness,
    capabilities: &[RecipientCapability],
    origins: &[TransportStakeOriginWitness],
) -> Result<Zeroizing<Vec<u8>>, TransportStakeError> {
    use encode::*;
    let count = witness.inputs.len();
    if capabilities.len() != count || origins.len() != count {
        return Err(TransportStakeError::Encoding);
    }
    let mut out = header(BOND_CREATE_INPUT_DOMAIN, MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES);
    put(&mut out, &statement.canonical_bytes()?);
    for field in context.fields() {
        put(&mut out, &field);
    }
    put(&mut out, &u32::try_from(count).map_err(|_| TransportStakeError::Encoding)?.to_be_bytes());
    for ((item, capability), origin) in witness.inputs.iter().zip(capabilities).zip(origins) {
        put(&mut out, &item.opening.private_opening_bytes());
        put(&mut out, &capability.to_bytes());
        put(&mut out, item.nullifier_secret.export_backup().as_ref());
        put_path(&mut out, &item.membership);
        put(&mut out, &item.owner_public_key);
        put(&mut out, &item.authorization);
        put(&mut out, origin.record.private_record().as_ref());
        put(&mut out, &origin.index.to_be_bytes());
        let mut siblings = Zeroizing::new(Vec::with_capacity(ORIGIN_DEPTH * DIGEST));
        for sibling in origin.siblings.iter() {
            siblings.extend_from_slice(sibling);
        }
        put(&mut out, &siblings);
    }
    put(&mut out, &witness.bond.private_opening_bytes());
    if out.len() > MAX_TRANSPORT_BOND_CREATE_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    Ok(out)
}

/// Explicitly private matching encoder for fixtures. The result holds secrets.
#[cfg(feature = "prover-input")]
pub fn encode_private_transport_bond_exit(
    statement: &BondExitStatement,
    context: &TransportBondExitContext,
    witness: &BondExitWitness,
) -> Result<Zeroizing<Vec<u8>>, TransportStakeError> {
    use encode::*;
    let mut out = header(BOND_EXIT_INPUT_DOMAIN, MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES);
    put(&mut out, &statement.canonical_bytes()?);
    for field in context.fields() {
        put(&mut out, &field);
    }
    put(&mut out, &witness.bond.private_opening_bytes());
    put(&mut out, witness.nullifier_secret.export_backup().as_ref());
    put(&mut out, witness.stake_secret.export_backup().as_ref());
    put_path(&mut out, &witness.membership);
    put(&mut out, &witness.owner_public_key);
    put(&mut out, &witness.authorization);
    put(&mut out, &witness.output.capability.to_bytes());
    put(&mut out, &witness.output.serial);
    put(&mut out, witness.output.blinding.as_ref());
    put(&mut out, witness.output.encryption.private_prover_randomness().as_ref());
    if out.len() > MAX_TRANSPORT_BOND_EXIT_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    Ok(out)
}

/// Explicitly private matching encoder for fixtures. The result holds secrets.
#[cfg(feature = "prover-input")]
pub fn encode_private_transport_attestation(
    statement: &AttestationStatement,
    context: &TransportAttestationContext,
    witness: &AttestationWitness,
) -> Result<Zeroizing<Vec<u8>>, TransportStakeError> {
    use encode::*;
    let mut out = header(ATTESTATION_INPUT_DOMAIN, MAX_TRANSPORT_ATTESTATION_INPUT_BYTES);
    put(&mut out, &statement.canonical_bytes()?);
    for field in context.fields() {
        put(&mut out, &field);
    }
    put(&mut out, &witness.bond.private_opening_bytes());
    put(&mut out, witness.stake_secret.export_backup().as_ref());
    put_path(&mut out, &witness.membership);
    put(&mut out, &witness.voting_public_key);
    put(&mut out, &witness.authorization);
    match (&statement.ended_root, &witness.ended) {
        (None, None) => {}
        (Some(_), Some(e)) => {
            put(&mut out, &e.low);
            put(&mut out, &e.high);
            put_path(&mut out, &e.path);
        }
        // the witness goes with the v3 statement only
        _ => return Err(TransportStakeError::Encoding),
    }
    if out.len() > MAX_TRANSPORT_ATTESTATION_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    Ok(out)
}

/// Explicitly private matching encoder for fixtures and the wallet's prover input. The result
/// holds secrets.
#[cfg(feature = "prover-input")]
pub fn encode_private_transport_unbond(
    statement: &UnbondStatement,
    context: &TransportUnbondContext,
    witness: &UnbondWitness,
) -> Result<Zeroizing<Vec<u8>>, TransportStakeError> {
    use encode::*;
    let mut out = header(UNBOND_INPUT_DOMAIN, MAX_TRANSPORT_UNBOND_INPUT_BYTES);
    put(&mut out, &statement.canonical_bytes()?);
    for field in context.fields() {
        put(&mut out, &field);
    }
    put(&mut out, &witness.bond.private_opening_bytes());
    put(&mut out, witness.stake_secret.export_backup().as_ref());
    put_path(&mut out, &witness.membership);
    put(&mut out, &witness.owner_public_key);
    put(&mut out, &witness.authorization);
    if out.len() > MAX_TRANSPORT_UNBOND_INPUT_BYTES {
        return Err(TransportStakeError::TooLarge);
    }
    Ok(out)
}
