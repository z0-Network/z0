//! Statement v2: one bond attests the checkpoint of one epoch and mints one claim note.

use std::collections::BTreeSet;

use z0_core::Amount;
use z0_crypto::{verify_authorization, Context, AUTHORIZATION_KEY_BYTES};
use z0_relation::{
    key_binding, ChainId, Digest64, MerklePath, NoteOpening, NoteParameters, NotePolicy,
    RecipientCapability, MAX_CAPABILITY_BYTES, MAX_STATEMENT_BYTES, NATIVE_ASSET_ID,
};

use crate::{
    codec::Reader, ended::EndedWitness, field::Fe, hash_fields, params::is_denomination_for, short_tag, statement_frame,
    BondNote, StakeError, StakeParams, StakeSecret,
};

/// Role byte of a staking reward opening (`z0_ledger::RewardRole::Staking`).
pub const STAKING_ROLE: u8 = 2;
/// Version byte of the reward opening codec shared with `z0-ledger`.
pub const CLAIM_OPENING_VERSION: u8 = 1;
/// Statement version 2: the dev `StakeStatement` of `z0-relation` is version 1.
const ATTESTATION_VERSION: u16 = 2;
/// Stake statement v3 (open-ended bonds): the v2 fields plus the ended-set root.
const ATTESTATION_VERSION_V3: u16 = 3;

const ATTESTATION_DOMAIN: &[u8] = b"z0.stake.attestation-statement.v2";
const ATTESTATION_DOMAIN_V3: &[u8] = b"z0.stake.attestation-statement.v3";
/// Stake statement v4: v2 or v3 plus the finality voting key the claim is weighted by.
const ATTESTATION_VERSION_V4: u16 = 4;
const ATTESTATION_DOMAIN_V4: &[u8] = b"z0.stake.attestation-statement.v4";
const VOTER_BINDING_DOMAIN: &[u8] = b"z0.stake.voter-binding.v1";
/// ML-DSA-87 signature of a voting key over [`voter_binding_message`].
pub const VOTER_SIGNATURE_BYTES: usize = 4627;
const ATTESTATION_AUTH_DOMAIN: &[u8] = b"z0.stake.attestation-authorization.v2";
const ATTESTATION_CONTEXT_DOMAIN: &[u8] = b"z0.stake.attestation-auth-context.v2";
const MASK_DOMAIN: &[u8] = b"z0.stake.equivocation-mask.v1";
const CHALLENGE_DOMAIN: &[u8] = b"z0.stake.equivocation-challenge.v1";

const CLAIM_FIXED_BYTES: usize = 1 + 1 + 2 + 8 + 32 + 32;

/// Public opening of the claim note: a `Staking`-role reward opening.
///
/// Byte format (identical to `z0_ledger::RewardOpening`):
/// `version u8 | role u8 | capability length u16 BE | capability | amount u64 BE | serial |
/// blinding`. The note is an ordinary RecipientV2 payment note created at the attestation's
/// protocol version. Its origin is reward class, so it matures after the chain's reward maturity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimOpening {
    /// `RecipientCapability::to_bytes()`. Must be fresh per claim (wallet obligation).
    pub capability: Vec<u8>,
    pub amount: Amount,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
}

impl ClaimOpening {
    pub fn to_bytes(&self) -> Result<Vec<u8>, StakeError> {
        if self.capability.len() > MAX_CAPABILITY_BYTES {
            return Err(StakeError::LimitExceeded);
        }
        let mut out = Vec::with_capacity(CLAIM_FIXED_BYTES + self.capability.len());
        out.push(CLAIM_OPENING_VERSION);
        out.push(STAKING_ROLE);
        out.extend_from_slice(&(self.capability.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.capability);
        out.extend_from_slice(&self.amount.atomic().to_be_bytes());
        out.extend_from_slice(&self.serial);
        out.extend_from_slice(&self.blinding);
        Ok(out)
    }

    /// Strict decode: version 1, role `Staking` only, exact length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() < CLAIM_FIXED_BYTES || bytes.len() > CLAIM_FIXED_BYTES + MAX_CAPABILITY_BYTES
        {
            return Err(StakeError::InvalidEncoding);
        }
        if bytes[0] != CLAIM_OPENING_VERSION || bytes[1] != STAKING_ROLE {
            return Err(StakeError::UnsupportedEncoding);
        }
        let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if bytes.len() != CLAIM_FIXED_BYTES + length {
            return Err(StakeError::InvalidEncoding);
        }
        let capability = bytes[4..4 + length].to_vec();
        let rest = &bytes[4 + length..];
        let mut amount = [0u8; 8];
        amount.copy_from_slice(&rest[..8]);
        let mut serial = [0u8; 32];
        serial.copy_from_slice(&rest[8..40]);
        let mut blinding = [0u8; 32];
        blinding.copy_from_slice(&rest[40..72]);
        Ok(Self {
            capability,
            amount: Amount::from_atomic(u64::from_be_bytes(amount)),
            serial,
            blinding,
        })
    }

    pub fn capability(&self, chain: ChainId) -> Result<RecipientCapability, StakeError> {
        Ok(RecipientCapability::from_bytes(&self.capability, chain)?)
    }

    /// The claim note commitment on `chain` at `creation_version`.
    pub fn commitment(&self, chain: ChainId, creation_version: u32) -> Result<Digest64, StakeError> {
        let capability = self.capability(chain)?;
        let note = NoteOpening::new_recipient(
            NoteParameters {
                chain_id: chain,
                creation_version,
                asset_id: NATIVE_ASSET_ID,
                amount: self.amount,
                serial: self.serial,
                policy: NotePolicy::Payment,
            },
            &capability,
            self.blinding,
        )?;
        Ok(note.commitment())
    }
}

/// `floor(D * B / W_elig)` with a 128-bit intermediate. `W_elig` must be positive and at
/// least `D` (the attesting bond is itself eligible), so the result never exceeds `B`.
pub fn claim_amount(
    denomination: Amount,
    reward_budget: Amount,
    eligible_weight: Amount,
) -> Result<Amount, StakeError> {
    if eligible_weight == Amount::ZERO || denomination > eligible_weight {
        return Err(StakeError::InvalidRewardInputs);
    }
    let amount = u128::from(denomination.atomic()) * u128::from(reward_budget.atomic())
        / u128::from(eligible_weight.atomic());
    // amount <= reward_budget <= u64::MAX because denomination <= eligible_weight.
    Ok(Amount::from_atomic(
        u64::try_from(amount).map_err(|_| StakeError::AmountOverflow)?,
    ))
}

/// Public statement v2 of one attestation and its claim.
///
/// Changes from the dev `StakeStatement` (proposal section 3.3): the voting key binding is private;
/// exactly one bond; the weight is a public denomination; a session key, the claim opening
/// and an equivocation tag are bound; spentness of the bond is not consulted (bonds cannot
/// exit before unlock + lag, and slashed bonds are blacklisted by vote nullifier and exit tag).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestationStatement {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    /// Authenticated bond registry root used for epoch `epoch`.
    pub snapshot_anchor: Digest64,
    /// Stake statement v3 only (open-ended bonds): the root of the ended set of epoch `epoch`
    /// (every unbond request mined before the epoch, `crate::ended`); the bond proves its end
    /// tag is not in it. `None` = statement v2 (fixed-term bonds) and its encoding.
    pub ended_root: Option<Digest64>,
    pub epoch: u64,
    /// The duty: `checkpoint_duty_id()` (the epoch checkpoint attestation, with its claim), or
    /// `session_key_duty_id(q)` (registration of the session key for finality key period q).
    pub duty_id: [u8; 32],
    /// Opaque checkpoint decision (for example `H(chain, e, block_id(e*L), C_{e-1})`).
    pub checkpoint_id: Digest64,
    /// Public weight: one approved denomination.
    pub denomination: Amount,
    /// `B`: staking budget of the completed epoch the claim is paid from.
    pub reward_budget: Amount,
    /// `W_elig`: total eligible weight of this epoch.
    pub eligible_weight: Amount,
    pub vote_nullifier: Digest64,
    /// `t = a + c * k mod (2^255 - 19)`, 32 bytes big-endian.
    pub equivocation_tag: [u8; 32],
    /// Fresh ML-DSA-87 public key for later fast-lock signatures (proposal section 2.3).
    pub session_public_key: Vec<u8>,
    pub claim: ClaimOpening,
    /// Stake statement v4: the finality voting key whose counted votes in the epoch before
    /// weight the claim, with its signature. `None` = statement v2 or v3.
    pub voter: Option<VoterBinding>,
}

/// A finality voting key named by an attestation (stake statement v4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoterBinding {
    /// The key's id as the ledger lists it (`key_id` of its registration).
    pub key_id: Digest64,
    /// The key's ML-DSA-87 signature over [`voter_binding_message`].
    pub signature: Vec<u8>,
}

/// What a voting key signs to back the claim of the attestation with `vote_nullifier` for
/// `epoch` on `chain`.
pub fn voter_binding_message(chain: &ChainId, epoch: u64, vote_nullifier: &Digest64, key_id: &Digest64) -> Digest64 {
    hash_fields(VOTER_BINDING_DOMAIN, &[chain, &epoch.to_be_bytes(), vote_nullifier, key_id])
}

/// `floor(D * B * voted / (W_elig * periods))`: the share of a bond whose voting key cast a
/// counted vote in `voted` of the `periods` key periods of the epoch before. `W_elig` must be
/// positive and at least `D`, `periods` positive and at least `voted`.
pub fn claim_share(denomination: Amount, reward_budget: Amount, eligible_weight: Amount, voted: u64, periods: u64) -> Result<Amount, StakeError> {
    if periods == 0 || voted > periods || eligible_weight == Amount::ZERO || denomination > eligible_weight {
        return Err(StakeError::InvalidRewardInputs);
    }
    let share = (u128::from(denomination.atomic()) * u128::from(reward_budget.atomic())).checked_mul(u128::from(voted)).ok_or(StakeError::AmountOverflow)?;
    let amount = share / (u128::from(eligible_weight.atomic()) * u128::from(periods));
    Ok(Amount::from_atomic(u64::try_from(amount).map_err(|_| StakeError::AmountOverflow)?))
}

impl AttestationStatement {
    /// The bond stays unexitable through this epoch (`epoch` + the unlock lag).
    pub fn required_lock_through_epoch(&self, params: &StakeParams) -> Result<u64, StakeError> {
        self.epoch
            .checked_add(params.unlock_lag_epochs())
            .ok_or(StakeError::WrongEpoch)
    }

    /// Statement v3 (it carries an ended-set root).
    pub const fn is_v3(&self) -> bool {
        self.ended_root.is_some()
    }

    /// Statement v4 (it names a voting key).
    pub const fn is_v4(&self) -> bool {
        self.voter.is_some()
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, StakeError> {
        let mut bytes = Vec::new();
        match (&self.ended_root, &self.voter) {
            (None, None) => {
                statement_frame(&mut bytes, ATTESTATION_DOMAIN)?;
                statement_frame(&mut bytes, &ATTESTATION_VERSION.to_be_bytes())?;
            }
            (Some(_), None) => {
                statement_frame(&mut bytes, ATTESTATION_DOMAIN_V3)?;
                statement_frame(&mut bytes, &ATTESTATION_VERSION_V3.to_be_bytes())?;
            }
            (_, Some(v)) => {
                if v.signature.len() != VOTER_SIGNATURE_BYTES {
                    return Err(StakeError::InvalidEncoding);
                }
                statement_frame(&mut bytes, ATTESTATION_DOMAIN_V4)?;
                statement_frame(&mut bytes, &ATTESTATION_VERSION_V4.to_be_bytes())?;
            }
        }
        statement_frame(&mut bytes, &self.chain_id)?;
        statement_frame(&mut bytes, &self.protocol_version.to_be_bytes())?;
        statement_frame(&mut bytes, &self.validation_tag)?;
        statement_frame(&mut bytes, &self.snapshot_anchor)?;
        // v4 says whether it carries the ended-set root; v2 and v3 are told apart by their domain
        if self.voter.is_some() {
            statement_frame(&mut bytes, &[u8::from(self.ended_root.is_some())])?;
        }
        if let Some(root) = &self.ended_root {
            statement_frame(&mut bytes, root)?;
        }
        statement_frame(&mut bytes, &self.epoch.to_be_bytes())?;
        statement_frame(&mut bytes, &self.duty_id)?;
        statement_frame(&mut bytes, &self.checkpoint_id)?;
        statement_frame(&mut bytes, &self.denomination.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.reward_budget.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.eligible_weight.atomic().to_be_bytes())?;
        statement_frame(&mut bytes, &self.vote_nullifier)?;
        statement_frame(&mut bytes, &self.equivocation_tag)?;
        statement_frame(&mut bytes, &self.session_public_key)?;
        statement_frame(&mut bytes, &self.claim.to_bytes()?)?;
        if let Some(v) = &self.voter {
            statement_frame(&mut bytes, &v.key_id)?;
            statement_frame(&mut bytes, &v.signature)?;
        }
        Ok(bytes)
    }

    /// Bounded decode with exact consumption. Parsing authenticates nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StakeError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StakeError::LimitExceeded);
        }
        let mut reader = Reader::new(bytes);
        let (mut v3, v4) = match (reader.field()?, reader.u16()?) {
            (d, ATTESTATION_VERSION) if d == ATTESTATION_DOMAIN => (false, false),
            (d, ATTESTATION_VERSION_V3) if d == ATTESTATION_DOMAIN_V3 => (true, false),
            (d, ATTESTATION_VERSION_V4) if d == ATTESTATION_DOMAIN_V4 => (false, true),
            _ => return Err(StakeError::UnsupportedEncoding),
        };
        let chain_id = reader.fixed()?;
        let protocol_version = reader.u32()?;
        let validation_tag = reader.fixed()?;
        let snapshot_anchor = reader.fixed()?;
        if v4 {
            v3 = match reader.fixed::<1>()?[0] {
                0 => false,
                1 => true,
                _ => return Err(StakeError::InvalidEncoding),
            };
        }
        let statement = Self {
            chain_id,
            protocol_version,
            validation_tag,
            snapshot_anchor,
            ended_root: if v3 { Some(reader.fixed()?) } else { None },
            epoch: reader.u64()?,
            duty_id: reader.fixed()?,
            checkpoint_id: reader.fixed()?,
            denomination: Amount::from_atomic(reader.u64()?),
            reward_budget: Amount::from_atomic(reader.u64()?),
            eligible_weight: Amount::from_atomic(reader.u64()?),
            vote_nullifier: reader.fixed()?,
            equivocation_tag: reader.fixed()?,
            session_public_key: {
                let key = reader.field()?;
                if key.len() != AUTHORIZATION_KEY_BYTES {
                    return Err(StakeError::InvalidEncoding);
                }
                key.to_vec()
            },
            claim: ClaimOpening::from_bytes(reader.field()?)?,
            voter: if v4 {
                let key_id = reader.fixed()?;
                let signature = reader.field()?;
                if signature.len() != VOTER_SIGNATURE_BYTES {
                    return Err(StakeError::InvalidEncoding);
                }
                Some(VoterBinding { key_id, signature: signature.to_vec() })
            } else {
                None
            },
        };
        reader.finish()?;
        Ok(statement)
    }

    /// The bond's voting key signs this digest of the full statement.
    pub fn authorization_message(&self) -> Result<Digest64, StakeError> {
        Ok(hash_fields(ATTESTATION_AUTH_DOMAIN, &[&self.canonical_bytes()?]))
    }

    pub fn authorization_context(&self) -> Result<Context, StakeError> {
        let digest = self.authorization_message()?;
        Ok(Context {
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            output_tag: short_tag(&hash_fields(ATTESTATION_CONTEXT_DOMAIN, &[&digest])),
        })
    }

    /// Commitment of the claim note this attestation mints.
    pub fn claim_commitment(&self) -> Result<Digest64, StakeError> {
        self.claim.commitment(self.chain_id, self.protocol_version)
    }
}

fn challenge(chain: &ChainId, epoch: u64, duty_id: &[u8; 32], checkpoint_id: &Digest64) -> Fe {
    Fe::from_wide(&hash_fields(
        CHALLENGE_DOMAIN,
        &[chain, &epoch.to_be_bytes(), duty_id, checkpoint_id],
    ))
}

impl StakeSecret {
    /// `t = a + c * k` with `a = H_wide(mask, chain, k, epoch, duty)` and
    /// `c = H_wide(challenge, chain, epoch, duty, checkpoint)`.
    pub fn equivocation_tag(
        &self,
        chain: &ChainId,
        epoch: u64,
        duty_id: &[u8; 32],
        checkpoint_id: &Digest64,
    ) -> [u8; 32] {
        let secret = self.export_backup();
        let mask = Fe::from_wide(&hash_fields(
            MASK_DOMAIN,
            &[chain, secret.as_ref(), &epoch.to_be_bytes(), duty_id],
        ));
        let c = challenge(chain, epoch, duty_id, checkpoint_id);
        mask.add(c.mul(self.element())).to_bytes()
    }
}

/// Local secret witness of one attestation. No owner key, owner signature or owner
/// nullifier secret is needed: the staking daemon holds only the voting key and `k`.
pub struct AttestationWitness {
    pub bond: BondNote,
    pub stake_secret: StakeSecret,
    pub membership: MerklePath,
    pub voting_public_key: Vec<u8>,
    pub authorization: Vec<u8>,
    /// Statement v3: the bond's end tag is not in the ended set under `ended_root`.
    pub ended: Option<EndedWitness>,
}

/// Explicit external state. The caller authenticates every value, including `B`, `W_elig`
/// and the canonical checkpoint of `epoch`.
pub struct AttestationContext<'a> {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    pub snapshot_anchor: Digest64,
    pub epoch: u64,
    pub checkpoint_id: Digest64,
    pub reward_budget: Amount,
    pub eligible_weight: Amount,
    /// The duty the caller expects (`checkpoint_duty_id()` or `session_key_duty_id(q)`).
    pub duty_id: [u8; 32],
    /// Vote nullifiers already included, plus those derived from revealed stake secrets.
    pub used_vote_nullifiers: &'a BTreeSet<Digest64>,
}

/// Values a successful attestation contributes to node accounting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestationOutcome {
    /// Attesting weight: the denomination.
    pub weight: Amount,
    /// Claim note amount `floor(D * B / W_elig)`.
    pub claim_amount: Amount,
    pub claim_commitment: Digest64,
}

/// Check one attestation and its claim without changing any external set.
/// A successful result always includes verification of the actual authorization signature.
pub fn check_attestation(
    statement: &AttestationStatement,
    witness: &AttestationWitness,
    context: &AttestationContext<'_>,
) -> Result<AttestationOutcome, StakeError> {
    check_attestation_before_signing(statement, witness, context)?;
    verify_authorization(
        &witness.voting_public_key,
        &statement.authorization_context()?,
        &statement.authorization_message()?,
        &witness.authorization,
    )?;
    Ok(AttestationOutcome {
        weight: statement.denomination,
        claim_amount: statement.claim.amount,
        claim_commitment: statement.claim_commitment()?,
    })
}

/// Validate the unsigned inputs before a restricted wallet signs them.
/// This checks no authorization signature and is not proof or consensus acceptance.
/// External context must be authenticated by the caller, as for check_attestation.
pub fn check_attestation_before_signing(
    statement: &AttestationStatement,
    witness: &AttestationWitness,
    context: &AttestationContext<'_>,
) -> Result<(), StakeError> {
    if statement.chain_id != context.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if statement.protocol_version != context.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    if statement.validation_tag != context.validation_tag
        || statement.checkpoint_id != context.checkpoint_id
        || statement.reward_budget != context.reward_budget
        || statement.eligible_weight != context.eligible_weight
    {
        return Err(StakeError::ContextMismatch);
    }
    if statement.snapshot_anchor != context.snapshot_anchor {
        return Err(StakeError::UntrustedAnchor);
    }
    if statement.epoch != context.epoch {
        return Err(StakeError::WrongEpoch);
    }
    if statement.duty_id != context.duty_id {
        return Err(StakeError::WrongDuty);
    }
    if !is_denomination_for(statement.is_v3(), statement.denomination) {
        return Err(StakeError::WrongDenomination);
    }
    let reward = claim_amount(
        statement.denomination,
        statement.reward_budget,
        statement.eligible_weight,
    )?;
    if reward == Amount::ZERO {
        return Err(StakeError::ZeroClaim);
    }
    // A statement that names its voting key claims at most the full share (the ledger caps it
    // by that key's votes); any other claims exactly the full share.
    if statement.voter.is_some() {
        if statement.claim.amount == Amount::ZERO || statement.claim.amount > reward {
            return Err(StakeError::ClaimAmountMismatch);
        }
    } else if statement.claim.amount != reward {
        return Err(StakeError::ClaimAmountMismatch);
    }

    let bond = &witness.bond;
    if bond.chain_id() != statement.chain_id {
        return Err(StakeError::ChainMismatch);
    }
    if bond.creation_version() > statement.protocol_version {
        return Err(StakeError::VersionMismatch);
    }
    if bond.denomination() != statement.denomination {
        return Err(StakeError::WrongDenomination);
    }
    if statement.epoch < bond.activation_epoch() {
        return Err(StakeError::NotActive);
    }
    // Attesting epoch e < unlock keeps the bond unexitable through e + U, because exit
    // needs an epoch >= unlock + U > e + U. (An open-ended bond: its unbond request ends it,
    // through the ended set below, and its exit opens U + 1 epochs after the request's.)
    if statement.epoch >= bond.unlock_epoch() {
        return Err(StakeError::BondExpired);
    }
    match (&statement.ended_root, &witness.ended) {
        (None, _) if bond.is_open() => return Err(StakeError::EndedProofMissing),
        (None, _) => {}
        (Some(_), None) => return Err(StakeError::EndedProofMissing),
        (Some(root), Some(ended)) => {
            let tag = bond.exit_tag(&witness.stake_secret)?;
            ended.check(&statement.chain_id, &tag, root)?;
        }
    }
    if witness
        .membership
        .root(&statement.chain_id, &bond.commitment())
        != statement.snapshot_anchor
    {
        return Err(StakeError::MembershipFailed);
    }
    let voting_binding = key_binding(&witness.voting_public_key)?;
    if voting_binding == bond.owner_key_binding() {
        return Err(StakeError::RestrictedKeyNotDistinct);
    }
    if voting_binding != bond.voting_key_binding() {
        return Err(StakeError::VotingKeyMismatch);
    }
    let session_binding = key_binding(&statement.session_public_key)?;
    if session_binding == voting_binding || session_binding == bond.owner_key_binding() {
        return Err(StakeError::SessionKeyNotDistinct);
    }
    let claim_capability = statement.claim.capability(statement.chain_id)?;
    if claim_capability.owner_key_binding() == voting_binding
        || claim_capability.owner_key_binding() == bond.owner_key_binding()
    {
        return Err(StakeError::ClaimRecipientLinkable);
    }
    let vote_nullifier =
        bond.vote_nullifier(&witness.stake_secret, statement.epoch, &statement.duty_id)?;
    if vote_nullifier != statement.vote_nullifier {
        return Err(StakeError::VoteNullifierMismatch);
    }
    if context.used_vote_nullifiers.contains(&vote_nullifier) {
        return Err(StakeError::VoteAlreadyUsed);
    }
    let tag = witness.stake_secret.equivocation_tag(
        &statement.chain_id,
        statement.epoch,
        &statement.duty_id,
        &statement.checkpoint_id,
    );
    if tag != statement.equivocation_tag {
        return Err(StakeError::EquivocationTagMismatch);
    }
    statement.claim_commitment()?;
    Ok(())
}

/// Stake secret revealed by equivocation. No Debug or Clone.
pub struct EquivocationEvidence {
    chain_id: ChainId,
    secret: StakeSecret,
}

impl EquivocationEvidence {
    /// The slashed bond's exit tag: nodes refuse any exit that publishes it.
    pub fn exit_tag(&self) -> Digest64 {
        self.secret.exit_tag(&self.chain_id)
    }

    /// The slashed bond's vote nullifier for any epoch and duty (blacklist and claim voiding).
    pub fn vote_nullifier(&self, epoch: u64, duty_id: &[u8; 32]) -> Digest64 {
        self.secret.vote_nullifier(&self.chain_id, epoch, duty_id)
    }

    /// The revealed secret itself.
    pub fn stake_secret(&self) -> &StakeSecret {
        &self.secret
    }
}

/// Extract the stake secret from two attestations of one bond for two different
/// checkpoints of the same epoch and duty.
///
/// Self-authenticating: the extracted `k` must reproduce the shared vote nullifier
/// `H(chain, k, epoch, duty)`, so nobody without `k` can frame a bond. The statements need
/// not have been accepted by the ledger (the second one never is: its vote nullifier is a
/// repeat), but nodes should still require valid proofs of both before acting.
pub fn extract_equivocation_key(
    first: &AttestationStatement,
    second: &AttestationStatement,
) -> Result<EquivocationEvidence, StakeError> {
    if first.chain_id != second.chain_id
        || first.epoch != second.epoch
        || first.duty_id != second.duty_id
        || first.vote_nullifier != second.vote_nullifier
        || first.checkpoint_id == second.checkpoint_id
    {
        return Err(StakeError::NotEquivocation);
    }
    let first_tag = Fe::from_canonical_bytes(&first.equivocation_tag).ok_or(StakeError::InvalidEncoding)?;
    let second_tag =
        Fe::from_canonical_bytes(&second.equivocation_tag).ok_or(StakeError::InvalidEncoding)?;
    let first_challenge = challenge(&first.chain_id, first.epoch, &first.duty_id, &first.checkpoint_id);
    let second_challenge =
        challenge(&second.chain_id, second.epoch, &second.duty_id, &second.checkpoint_id);
    let inverse = first_challenge
        .sub(second_challenge)
        .invert()
        .ok_or(StakeError::NotEquivocation)?;
    let secret = StakeSecret::from_element(first_tag.sub(second_tag).mul(inverse));
    if secret.vote_nullifier(&first.chain_id, first.epoch, &first.duty_id) != first.vote_nullifier {
        return Err(StakeError::EvidenceInvalid);
    }
    Ok(EquivocationEvidence {
        chain_id: first.chain_id,
        secret,
    })
}
