//! Bond notes, the stake secret, bond creation and bond exit.

use std::collections::BTreeSet;

use z0_core::Amount;
use z0_crypto::{
    verify_authorization, verify_encryption_witness, Context, EncryptionWitness, SealedNote,
};
use z0_relation::{
    key_binding, output_encryption_context, ChainId, Digest64, InputWitness, MerklePath,
    NoteOpening, NoteParameters, NotePolicy, NullifierSecret, PaymentOutput, RecipientCapability,
    MAX_STATEMENT_BYTES, NATIVE_ASSET_ID,
};
use zeroize::Zeroizing;

use crate::{
    codec::Reader,
    field::Fe,
    frame, hash_fields,
    input_view::input_view,
    params::{is_denomination_for, is_menu_term},
    short_tag, statement_frame, StakeError, StakeParams, OPEN_TERM_EPOCHS, OPEN_UNLOCK_EPOCH,
    STAKE_FORMAT_VERSION,
};

/// Version of the bond note opening.
pub const BOND_NOTE_VERSION: u16 = 1;
/// Ordinary payment notes spent by one bond creation.
pub const MAX_BOND_INPUTS: usize = 8;

const BOND_OPENING_DOMAIN: &[u8] = b"z0.stake.bond-opening.v1";
const BOND_COMMITMENT_DOMAIN: &[u8] = b"z0.stake.bond-commitment.v1";
const BOND_SECRET_BINDING_DOMAIN: &[u8] = b"z0.stake.bond-nullifier-secret-binding.v1";
const BOND_NULLIFIER_DOMAIN: &[u8] = b"z0.stake.bond-nullifier.v1";
const STAKE_SECRET_BINDING_DOMAIN: &[u8] = b"z0.stake.stake-secret-binding.v1";
/// Vote-nullifier domain (proposal section 6.2): keyed by the stake secret, not the commitment.
const VOTE_NULLIFIER_DOMAIN: &[u8] = b"z0.stake.vote-nullifier.v2";
const EXIT_TAG_DOMAIN: &[u8] = b"z0.stake.exit-tag.v1";
const BOND_CREATE_DOMAIN: &[u8] = b"z0.stake.bond-create-statement.v1";
const BOND_CREATE_AUTH_DOMAIN: &[u8] = b"z0.stake.bond-create-authorization.v1";
const BOND_CREATE_CONTEXT_DOMAIN: &[u8] = b"z0.stake.bond-create-auth-context.v1";
const BOND_EXIT_DOMAIN: &[u8] = b"z0.stake.bond-exit-statement.v1";
const BOND_EXIT_AUTH_DOMAIN: &[u8] = b"z0.stake.bond-exit-authorization.v1";
const BOND_EXIT_CONTEXT_DOMAIN: &[u8] = b"z0.stake.bond-exit-auth-context.v1";

/// Exact length of a bond opening: 14 framed fields.
pub const BOND_OPENING_BYTES: usize = 14 * 4
    + BOND_OPENING_DOMAIN.len()
    + 2
    + 32
    + 4
    + 32
    + 8
    + 4 * 64
    + 8
    + 8
    + 32
    + 32;

/// Bond-level secret `k` in GF(2^255 - 19), canonical 32-byte big-endian.
///
/// It keys the vote nullifier, the equivocation tag and the exit tag. It is revealed by
/// equivocation. No Debug, Clone or general serialization.
pub struct StakeSecret(Zeroizing<[u8; 32]>);

impl StakeSecret {
    /// Uniform secret from 64 bytes of operating system entropy.
    pub fn generate() -> Result<Self, StakeError> {
        let mut wide = Zeroizing::new([0u8; 64]);
        getrandom::fill(wide.as_mut()).map_err(|_| z0_crypto::Error::EntropyUnavailable)?;
        Ok(Self::from_element(Fe::from_wide(&wide)))
    }

    /// Import a protected backup. Non-canonical values are refused.
    pub fn from_backup(bytes: Zeroizing<[u8; 32]>) -> Result<Self, StakeError> {
        if Fe::from_canonical_bytes(&bytes).is_none() {
            return Err(StakeError::InvalidEncoding);
        }
        Ok(Self(bytes))
    }

    /// Deliberate secret export for a separately protected backup.
    pub fn export_backup(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.0)
    }

    /// `H(chain, k, epoch, duty)`. One per bond secret, epoch and duty. Excludes the bond
    /// commitment on purpose, so a revealed `k` yields the bond's future vote nullifiers.
    pub fn vote_nullifier(&self, chain: &ChainId, epoch: u64, duty_id: &[u8; 32]) -> Digest64 {
        hash_fields(
            VOTE_NULLIFIER_DOMAIN,
            &[chain, self.0.as_ref(), &epoch.to_be_bytes(), duty_id],
        )
    }

    /// Published by the exit. Nodes refuse it once equivocation has revealed `k`.
    pub fn exit_tag(&self, chain: &ChainId) -> Digest64 {
        hash_fields(EXIT_TAG_DOMAIN, &[chain, self.0.as_ref()])
    }

    pub(crate) fn binding(&self, chain: &ChainId) -> Digest64 {
        hash_fields(STAKE_SECRET_BINDING_DOMAIN, &[chain, self.0.as_ref()])
    }

    pub(crate) fn element(&self) -> Fe {
        // Construction guarantees canonical bytes.
        Fe::from_canonical_bytes(&self.0).unwrap_or(Fe::ZERO)
    }

    pub(crate) fn from_element(value: Fe) -> Self {
        Self(Zeroizing::new(value.to_bytes()))
    }
}

/// Public-shape bond parameters chosen by the creator.
pub struct BondParameters {
    pub chain_id: ChainId,
    pub creation_version: u32,
    pub denomination: Amount,
    pub activation_epoch: u64,
    /// Exclusive: the bond attests epochs `[activation_epoch, unlock_epoch)`.
    pub unlock_epoch: u64,
    pub serial: [u8; 32],
}

/// Private bond note opening. Native asset only. No Debug, Clone or serialization trait.
///
/// Everything here is hidden by the commitment; the creation statement publishes only the
/// denomination, term and creation epoch, from which activation and unlock are derived.
pub struct BondNote {
    chain_id: ChainId,
    creation_version: u32,
    denomination: Amount,
    owner_key_binding: Digest64,
    nullifier_secret_binding: Digest64,
    voting_key_binding: Digest64,
    stake_secret_binding: Digest64,
    activation_epoch: u64,
    unlock_epoch: u64,
    serial: [u8; 32],
    blinding: Zeroizing<[u8; 32]>,
}

impl BondNote {
    /// Entropy and uniqueness of serial, blinding and both secrets are caller obligations.
    /// Menu membership is checked by the relations, not here.
    pub fn new(
        parameters: BondParameters,
        owner_public_key: &[u8],
        voting_public_key: &[u8],
        nullifier_secret: &NullifierSecret,
        stake_secret: &StakeSecret,
        blinding: [u8; 32],
    ) -> Result<Self, StakeError> {
        let note = Self {
            chain_id: parameters.chain_id,
            creation_version: parameters.creation_version,
            denomination: parameters.denomination,
            owner_key_binding: key_binding(owner_public_key)?,
            nullifier_secret_binding: nullifier_binding(&parameters.chain_id, nullifier_secret),
            voting_key_binding: key_binding(voting_public_key)?,
            stake_secret_binding: stake_secret.binding(&parameters.chain_id),
            activation_epoch: parameters.activation_epoch,
            unlock_epoch: parameters.unlock_epoch,
            serial: parameters.serial,
            blinding: Zeroizing::new(blinding),
        };
        note.check_shape()?;
        Ok(note)
    }

    fn check_shape(&self) -> Result<(), StakeError> {
        if self.activation_epoch >= self.unlock_epoch {
            return Err(StakeError::InvalidBondPolicy);
        }
        if self.voting_key_binding == self.owner_key_binding {
            return Err(StakeError::RestrictedKeyNotDistinct);
        }
        Ok(())
    }

    /// Parse the exact private encoding. Re-encoding must reproduce the bytes.
    /// Establishes no commitment, membership or ownership fact.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() != BOND_OPENING_BYTES {
            return Err(StakeError::InvalidEncoding);
        }
        let mut reader = Reader::new(bytes);
        if reader.field()? != BOND_OPENING_DOMAIN || reader.u16()? != BOND_NOTE_VERSION {
            return Err(StakeError::UnsupportedEncoding);
        }
        let chain_id = reader.fixed()?;
        let creation_version = reader.u32()?;
        if reader.fixed::<32>()? != NATIVE_ASSET_ID {
            return Err(StakeError::UnsupportedEncoding);
        }
        let note = Self {
            chain_id,
            creation_version,
            denomination: Amount::from_atomic(reader.u64()?),
            owner_key_binding: reader.fixed()?,
            nullifier_secret_binding: reader.fixed()?,
            voting_key_binding: reader.fixed()?,
            stake_secret_binding: reader.fixed()?,
            activation_epoch: reader.u64()?,
            unlock_epoch: reader.u64()?,
            serial: reader.fixed()?,
            blinding: Zeroizing::new(reader.fixed()?),
        };
        reader.finish()?;
        note.check_shape()?;
        if note.private_opening_bytes().as_slice() != bytes {
            return Err(StakeError::InvalidEncoding);
        }
        Ok(note)
    }

    /// Explicit private export. Never publish or log these bytes.
    pub fn private_opening_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(BOND_OPENING_BYTES));
        frame(&mut bytes, BOND_OPENING_DOMAIN);
        frame(&mut bytes, &BOND_NOTE_VERSION.to_be_bytes());
        frame(&mut bytes, &self.chain_id);
        frame(&mut bytes, &self.creation_version.to_be_bytes());
        frame(&mut bytes, &NATIVE_ASSET_ID);
        frame(&mut bytes, &self.denomination.atomic().to_be_bytes());
        frame(&mut bytes, &self.owner_key_binding);
        frame(&mut bytes, &self.nullifier_secret_binding);
        frame(&mut bytes, &self.voting_key_binding);
        frame(&mut bytes, &self.stake_secret_binding);
        frame(&mut bytes, &self.activation_epoch.to_be_bytes());
        frame(&mut bytes, &self.unlock_epoch.to_be_bytes());
        frame(&mut bytes, &self.serial);
        frame(&mut bytes, self.blinding.as_ref());
        bytes
    }

    pub fn commitment(&self) -> Digest64 {
        hash_fields(BOND_COMMITMENT_DOMAIN, &[&self.private_opening_bytes()])
    }

    /// Spend nullifier of the bond note, published once by the exit.
    pub fn nullifier(&self, secret: &NullifierSecret) -> Result<Digest64, StakeError> {
        if nullifier_binding(&self.chain_id, secret) != self.nullifier_secret_binding {
            return Err(StakeError::NullifierSecretMismatch);
        }
        Ok(hash_fields(
            BOND_NULLIFIER_DOMAIN,
            &[&self.chain_id, secret.export_backup().as_ref(), &self.commitment()],
        ))
    }

    pub fn vote_nullifier(
        &self,
        secret: &StakeSecret,
        epoch: u64,
        duty_id: &[u8; 32],
    ) -> Result<Digest64, StakeError> {
        self.check_stake_secret(secret)?;
        Ok(secret.vote_nullifier(&self.chain_id, epoch, duty_id))
    }

    pub fn exit_tag(&self, secret: &StakeSecret) -> Result<Digest64, StakeError> {
        self.check_stake_secret(secret)?;
        Ok(secret.exit_tag(&self.chain_id))
    }

    pub(crate) fn check_stake_secret(&self, secret: &StakeSecret) -> Result<(), StakeError> {
        if secret.binding(&self.chain_id) != self.stake_secret_binding {
            return Err(StakeError::StakeSecretMismatch);
        }
        Ok(())
    }

    pub const fn chain_id(&self) -> ChainId {
        self.chain_id
    }
    pub const fn creation_version(&self) -> u32 {
        self.creation_version
    }
    pub const fn denomination(&self) -> Amount {
        self.denomination
    }
    pub const fn activation_epoch(&self) -> u64 {
        self.activation_epoch
    }
    pub const fn unlock_epoch(&self) -> u64 {
        self.unlock_epoch
    }
    /// An open-ended bond (stake statement v3): no term, unlock epoch [`OPEN_UNLOCK_EPOCH`].
    pub const fn is_open(&self) -> bool {
        self.unlock_epoch == OPEN_UNLOCK_EPOCH
    }
    /// First epoch at which the exit relation accepts this fixed-term bond. An open-ended bond's
    /// exit epoch is public (its unbond request's epoch + 1 + the unlock lag, checked by the
    /// ledger), so this is an error for it.
    pub fn exit_epoch(&self, params: &StakeParams) -> Result<u64, StakeError> {
        self.unlock_epoch
            .checked_add(params.unlock_lag_epochs())
            .ok_or(StakeError::InvalidBondPolicy)
    }
    pub(crate) const fn owner_key_binding(&self) -> Digest64 {
        self.owner_key_binding
    }
    pub(crate) const fn voting_key_binding(&self) -> Digest64 {
        self.voting_key_binding
    }
}

fn nullifier_binding(chain: &ChainId, secret: &NullifierSecret) -> Digest64 {
    hash_fields(BOND_SECRET_BINDING_DOMAIN, &[chain, secret.export_backup().as_ref()])
}

fn auth_context(chain_id: ChainId, protocol_version: u32, domain: &[u8], digest: &Digest64) -> Context {
    Context {
        chain_id,
        protocol_version,
        output_tag: short_tag(&hash_fields(domain, &[digest])),
    }
}

fn read_count(reader: &mut Reader<'_>, max: usize) -> Result<usize, StakeError> {
    let count = usize::try_from(reader.u32()?).map_err(|_| StakeError::LimitExceeded)?;
    if !(1..=max).contains(&count) {
        return Err(StakeError::LimitExceeded);
    }
    Ok(count)
}

// Bond creation

/// Public bond creation statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BondCreateStatement {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    pub input_nullifiers: Vec<Digest64>,
    pub bond_commitment: Digest64,
    /// Public denomination (D11).
    pub denomination: Amount,
    /// Public term from `TERM_MENU_EPOCHS`, or [`OPEN_TERM_EPOCHS`] (0) for an open-ended bond
    /// (stake statement v3).
    pub term_epochs: u64,
    /// Epoch of the consuming block. Activation and unlock are derived from it.
    pub creation_epoch: u64,
    pub native_fee: Amount,
}

impl BondCreateStatement {
    pub fn activation_epoch(&self, params: &StakeParams) -> Result<u64, StakeError> {
        self.creation_epoch
            .checked_add(params.activation_delay_epochs())
            .ok_or(StakeError::InvalidBondPolicy)
    }

    /// An open-ended bond (term 0, stake statement v3).
    pub const fn is_open(&self) -> bool {
        self.term_epochs == OPEN_TERM_EPOCHS
    }

    /// `activation + term`, or [`OPEN_UNLOCK_EPOCH`] for an open-ended bond.
    pub fn unlock_epoch(&self, params: &StakeParams) -> Result<u64, StakeError> {
        if self.is_open() {
            self.activation_epoch(params)?;
            return Ok(OPEN_UNLOCK_EPOCH);
        }
        self.activation_epoch(params)?
            .checked_add(self.term_epochs)
            .ok_or(StakeError::InvalidBondPolicy)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, StakeError> {
        if !(1..=MAX_BOND_INPUTS).contains(&self.input_nullifiers.len()) {
            return Err(StakeError::LimitExceeded);
        }
        let mut bytes = Vec::new();
        statement_frame(&mut bytes, BOND_CREATE_DOMAIN)?;
        statement_frame(&mut bytes, &STAKE_FORMAT_VERSION.to_be_bytes())?;
        statement_frame(&mut bytes, &self.chain_id)?;
        statement_frame(&mut bytes, &self.protocol_version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.validation_tag)?;
        statement_frame(&mut bytes, &self.anchor)?;
        statement_frame(&mut bytes, &(self.input_nullifiers.len() as u32).to_be_bytes())?;
        for nullifier in &self.input_nullifiers {
            statement_frame(&mut bytes, nullifier)?;
        }
        statement_frame(&mut bytes, &self.bond_commitment)?;
        statement_frame(&mut bytes, &self.denomination.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.term_epochs.to_be_bytes())?;
        statement_frame(&mut bytes, &self.creation_epoch.to_be_bytes())?;
        statement_frame(&mut bytes, &self.native_fee.atomic().to_be_bytes())?;
        Ok(bytes)
    }

    /// Bounded decode with exact consumption. Parsing authenticates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StakeError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        if reader.field()? != BOND_CREATE_DOMAIN || reader.u16()? != STAKE_FORMAT_VERSION {
            return Err(StakeError::UnsupportedEncoding);
        }
        let chain_id = reader.fixed()?;
        let protocol_version = reader.u32()?;
        let validation_tag = reader.fixed()?;
        let anchor = reader.fixed()?;
        let count = read_count(&mut reader, MAX_BOND_INPUTS)?;
        let mut input_nullifiers = Vec::with_capacity(count);
        for _ in 0..count {
            input_nullifiers.push(reader.fixed()?);
        }
        let statement = Self {
            chain_id,
            protocol_version,
            validation_tag,
            anchor,
            input_nullifiers,
            bond_commitment: reader.fixed()?,
            denomination: Amount::from_atomic(reader.u64()?),
            term_epochs: reader.u64()?,
            creation_epoch: reader.u64()?,
            native_fee: Amount::from_atomic(reader.u64()?),
        };
        reader.finish()?;
        Ok(statement)
    }

    /// Every input owner signs this digest of the full statement.
    pub fn authorization_message(&self) -> Result<Digest64, StakeError> {
        Ok(hash_fields(BOND_CREATE_AUTH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    pub fn authorization_context(&self) -> Result<Context, StakeError> {
        let digest = self.authorization_message()?;
        Ok(auth_context(
            self.chain_id,
            self.protocol_version,
            BOND_CREATE_CONTEXT_DOMAIN,
            &digest,
        ))
    }
}

/// Local secret witness: ordinary inputs (the original payment input witness type) and the
/// new bond opening.
pub struct BondCreateWitness {
    pub inputs: Vec<InputWitness>,
    pub bond: BondNote,
}

/// Explicit external state. The caller authenticates its contents.
pub struct BondCreateContext<'a> {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub creation_epoch: u64,
    /// The chain's relation parameters (activation delay).
    pub params: StakeParams,
    pub accepted_anchors: &'a BTreeSet<Digest64>,
    pub spent_nullifiers: &'a BTreeSet<Digest64>,
}

/// The owner key binding an input note commits to, as a function of the input's public key.
pub type OwnerBinding<'a> = &'a dyn Fn(&[u8]) -> Result<Digest64, StakeError>;

/// `SHA3-512(pk)`, the binding of the v1-binding payment suites.
pub fn v1_owner_binding(public_key: &[u8]) -> Result<Digest64, StakeError> {
    Ok(key_binding(public_key)?)
}

/// Check one bond creation without changing any external set.
pub fn check_bond_creation(
    statement: &BondCreateStatement,
    witness: &BondCreateWitness,
    context: &BondCreateContext<'_>,
) -> Result<(), StakeError> {
    check_bond_creation_bound(statement, witness, context, &v1_owner_binding)
}

/// [`check_bond_creation`] with the inputs' owner key binding `owner_binding`: the one the
/// chain's payment suite proves (the d2 binding under a `pa2-d2...` suite, which this crate
/// cannot compute). The bond note itself keeps the v1 binding.
pub fn check_bond_creation_bound(
    statement: &BondCreateStatement,
    witness: &BondCreateWitness,
    context: &BondCreateContext<'_>,
    owner_binding: OwnerBinding<'_>,
) -> Result<(), StakeError> {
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
    if statement.creation_epoch != context.creation_epoch {
        return Err(StakeError::WrongEpoch);
    }
    if witness.inputs.len() != statement.input_nullifiers.len()
        || !(1..=MAX_BOND_INPUTS).contains(&witness.inputs.len())
    {
        return Err(StakeError::LimitExceeded);
    }
    let open = statement.is_open();
    if !is_denomination_for(open, statement.denomination) {
        return Err(StakeError::WrongDenomination);
    }
    if !open && !is_menu_term(statement.term_epochs) {
        return Err(StakeError::TermNotInMenu);
    }
    let activation_epoch = statement.activation_epoch(&context.params)?;
    let unlock_epoch = statement.unlock_epoch(&context.params)?;

    let message = statement.authorization_message()?;
    let authorization_context = statement.authorization_context()?;
    let mut seen = BTreeSet::new();
    for nullifier in &statement.input_nullifiers {
        if !seen.insert(*nullifier) {
            return Err(StakeError::DuplicateNullifier);
        }
        if context.spent_nullifiers.contains(nullifier) {
            return Err(StakeError::AlreadySpent);
        }
    }
    let mut inputs_total = Amount::ZERO;
    for (input, nullifier) in witness.inputs.iter().zip(&statement.input_nullifiers) {
        let view = input_view(&input.opening)?;
        if view.chain_id != statement.chain_id {
            return Err(StakeError::ChainMismatch);
        }
        if view.creation_version > statement.protocol_version {
            return Err(StakeError::VersionMismatch);
        }
        if !view.ordinary {
            return Err(StakeError::NotOrdinaryInput);
        }
        if view.asset_id != NATIVE_ASSET_ID {
            return Err(StakeError::NonNativeInput);
        }
        if input.opening.nullifier(&input.nullifier_secret)? != *nullifier {
            return Err(StakeError::NullifierMismatch);
        }
        if input
            .membership
            .root(&statement.chain_id, &input.opening.commitment())
            != statement.anchor
        {
            return Err(StakeError::MembershipFailed);
        }
        if owner_binding(&input.owner_public_key)? != view.owner_key_binding {
            return Err(StakeError::OwnerKeyMismatch);
        }
        verify_authorization(
            &input.owner_public_key,
            &authorization_context,
            &message,
            &input.authorization,
        )?;
        inputs_total = inputs_total
            .checked_add(view.amount)
            .map_err(|_| StakeError::AmountOverflow)?;
    }

    let bond = &witness.bond;
    if bond.chain_id != statement.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if bond.creation_version != statement.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    if bond.commitment() != statement.bond_commitment {
        return Err(StakeError::CommitmentMismatch);
    }
    if bond.denomination != statement.denomination {
        return Err(StakeError::WrongDenomination);
    }
    // The hidden policy must equal the public derivation: activation after the fixed
    // delay, unlock exactly one menu term later.
    if bond.activation_epoch != activation_epoch {
        return Err(StakeError::ActivationMismatch);
    }
    if bond.unlock_epoch != unlock_epoch {
        return Err(StakeError::TermNotInMenu);
    }
    let outputs_total = statement
        .denomination
        .checked_add(statement.native_fee)
        .map_err(|_| StakeError::AmountOverflow)?;
    if inputs_total != outputs_total {
        return Err(StakeError::ConservationFailed);
    }
    Ok(())
}

// Bond exit

/// Public bond exit statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BondExitStatement {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub anchor: Digest64,
    pub bond_nullifier: Digest64,
    /// `H(chain, k)`: refused by nodes when equivocation has revealed `k`.
    pub exit_tag: Digest64,
    /// Public exit amount before the fee (D11).
    pub denomination: Amount,
    /// Epoch of the consuming block.
    pub exit_epoch: u64,
    /// One ordinary RecipientV2 payment note of `denomination - native_fee`.
    pub output: PaymentOutput,
    pub native_fee: Amount,
}

impl BondExitStatement {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, StakeError> {
        let mut bytes = Vec::new();
        statement_frame(&mut bytes, BOND_EXIT_DOMAIN)?;
        statement_frame(&mut bytes, &STAKE_FORMAT_VERSION.to_be_bytes())?;
        statement_frame(&mut bytes, &self.chain_id)?;
        statement_frame(&mut bytes, &self.protocol_version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.validation_tag)?;
        statement_frame(&mut bytes, &self.anchor)?;
        statement_frame(&mut bytes, &self.bond_nullifier)?;
        statement_frame(&mut bytes, &self.exit_tag)?;
        statement_frame(&mut bytes, &self.denomination.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.exit_epoch.to_be_bytes())?;
        statement_frame(&mut bytes, &self.output.commitment)?;
        statement_frame(&mut bytes, &self.output.envelope.to_bytes()?)?;
        statement_frame(&mut bytes, &self.native_fee.atomic().to_be_bytes())?;
        Ok(bytes)
    }

    /// Bounded decode with exact consumption. Parsing authenticates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StakeError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        if reader.field()? != BOND_EXIT_DOMAIN || reader.u16()? != STAKE_FORMAT_VERSION {
            return Err(StakeError::UnsupportedEncoding);
        }
        let statement = Self {
            chain_id: reader.fixed()?,
            protocol_version: reader.u32()?,
            validation_tag: reader.fixed()?,
            anchor: reader.fixed()?,
            bond_nullifier: reader.fixed()?,
            exit_tag: reader.fixed()?,
            denomination: Amount::from_atomic(reader.u64()?),
            exit_epoch: reader.u64()?,
            output: PaymentOutput {
                commitment: reader.fixed()?,
                envelope: SealedNote::from_bytes(reader.field()?)?,
            },
            native_fee: Amount::from_atomic(reader.u64()?),
        };
        reader.finish()?;
        Ok(statement)
    }

    /// The bond owner signs this digest of the full statement.
    pub fn authorization_message(&self) -> Result<Digest64, StakeError> {
        Ok(hash_fields(BOND_EXIT_AUTH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    pub fn authorization_context(&self) -> Result<Context, StakeError> {
        let digest = self.authorization_message()?;
        Ok(auth_context(
            self.chain_id,
            self.protocol_version,
            BOND_EXIT_CONTEXT_DOMAIN,
            &digest,
        ))
    }

    /// Encryption context of the exit output: the payment output context at index 0.
    pub fn output_encryption_context(&self) -> Result<Context, StakeError> {
        Ok(output_encryption_context(
            self.chain_id,
            self.protocol_version,
            self.validation_tag,
            0,
            &self.output.commitment,
        )?)
    }
}

/// Private description of the exit output note. The note is rebuilt from the public
/// capability, so its recipient key binding is checked by construction.
pub struct ExitOutputWitness {
    pub capability: RecipientCapability,
    pub serial: [u8; 32],
    pub blinding: Zeroizing<[u8; 32]>,
    pub encryption: EncryptionWitness,
}

impl ExitOutputWitness {
    /// The ordinary output note of `amount` at `creation_version`.
    pub fn note(&self, creation_version: u32, amount: Amount) -> Result<NoteOpening, StakeError> {
        Ok(NoteOpening::new_recipient(
            NoteParameters {
                chain_id: self.capability.chain_id(),
                creation_version,
                asset_id: NATIVE_ASSET_ID,
                amount,
                serial: self.serial,
                policy: NotePolicy::Payment,
            },
            &self.capability,
            *self.blinding,
        )?)
    }
}

/// Local secret witness of a bond exit.
pub struct BondExitWitness {
    pub bond: BondNote,
    pub nullifier_secret: NullifierSecret,
    pub stake_secret: StakeSecret,
    pub membership: MerklePath,
    pub owner_public_key: Vec<u8>,
    pub authorization: Vec<u8>,
    pub output: ExitOutputWitness,
}

/// Explicit external state. The caller authenticates its contents.
pub struct BondExitContext<'a> {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub exit_epoch: u64,
    /// The chain's relation parameters (unlock lag).
    pub params: StakeParams,
    pub accepted_anchors: &'a BTreeSet<Digest64>,
    pub spent_nullifiers: &'a BTreeSet<Digest64>,
    /// Exit tags of bonds whose stake secret equivocation evidence has revealed.
    pub slashed_exit_tags: &'a BTreeSet<Digest64>,
}

/// Check one bond exit without changing any external set. This is the new bond spend path;
/// the payment relation keeps refusing bonds.
pub fn check_bond_exit(
    statement: &BondExitStatement,
    witness: &BondExitWitness,
    context: &BondExitContext<'_>,
) -> Result<(), StakeError> {
    check_bond_exit_for(statement, witness, context, None)
}

/// [`check_bond_exit`] under a chain's rule (`open_chain`: [`crate::StakeParams::open_bonds`]),
/// exactly as the stake circuits prove it: on a chain with open-ended bonds the exit epoch is
/// the ledger's check (against the unbond request) for every bond and the menu is the v3 one;
/// on a fixed-term chain every bond needs `unlock + U` (an open-ended bond has none: refused).
/// `None`: by the bond's own kind.
pub(crate) fn check_bond_exit_for(
    statement: &BondExitStatement,
    witness: &BondExitWitness,
    context: &BondExitContext<'_>,
    open_chain: Option<bool>,
) -> Result<(), StakeError> {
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
    if statement.exit_epoch != context.exit_epoch {
        return Err(StakeError::WrongEpoch);
    }
    let bond = &witness.bond;
    if bond.chain_id != statement.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if bond.creation_version > statement.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    let open = open_chain.unwrap_or(bond.is_open());
    if bond.denomination != statement.denomination || !is_denomination_for(open, bond.denomination) {
        return Err(StakeError::WrongDenomination);
    }
    // A fixed-term bond: `unlock + U` from its hidden policy. An open-ended bond: the ledger
    // checks the exit epoch against its public record of the bond's unbond request (by the exit
    // tag), so the relation has nothing to compare.
    if !open && statement.exit_epoch < bond.exit_epoch(&context.params)? {
        return Err(StakeError::ExitBeforeUnlock);
    }
    if bond.nullifier(&witness.nullifier_secret)? != statement.bond_nullifier {
        return Err(StakeError::NullifierMismatch);
    }
    if context.spent_nullifiers.contains(&statement.bond_nullifier) {
        return Err(StakeError::AlreadySpent);
    }
    if bond.exit_tag(&witness.stake_secret)? != statement.exit_tag {
        return Err(StakeError::ExitTagMismatch);
    }
    if context.slashed_exit_tags.contains(&statement.exit_tag) {
        return Err(StakeError::Slashed);
    }
    if witness.membership.root(&statement.chain_id, &bond.commitment()) != statement.anchor {
        return Err(StakeError::MembershipFailed);
    }
    if key_binding(&witness.owner_public_key)? != bond.owner_key_binding {
        return Err(StakeError::OwnerKeyMismatch);
    }
    let message = statement.authorization_message()?;
    verify_authorization(
        &witness.owner_public_key,
        &statement.authorization_context()?,
        &message,
        &witness.authorization,
    )?;
    let amount = statement
        .denomination
        .checked_sub(statement.native_fee)
        .map_err(|_| StakeError::ConservationFailed)?;
    if amount == Amount::ZERO {
        return Err(StakeError::ConservationFailed);
    }
    let output = &witness.output;
    if output.capability.chain_id() != statement.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    let note = output.note(statement.protocol_version, amount)?;
    if note.commitment() != statement.output.commitment {
        return Err(StakeError::CommitmentMismatch);
    }
    verify_encryption_witness(
        output.capability.recipient_public_key(),
        &statement.output_encryption_context()?,
        &note.private_opening_bytes(),
        &output.encryption,
        &statement.output.envelope,
    )?;
    Ok(())
}
