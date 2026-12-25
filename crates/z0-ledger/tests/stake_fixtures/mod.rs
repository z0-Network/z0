//! Dev-native staking fixtures shared by the ledger and node staking tests.
//!
//! Builds REAL P1 private prover transports (`z0-stake` with `prover-input`):
//! real ML-DSA-87 signatures, ML-KEM-1024 envelopes and SHA3 commitments, with keys from fixed
//! seeds. The "proof" of every stake transaction is the revealed private witness that
//! `NativeStakeVerifier` checks. Synthetic test values only.
#![allow(dead_code)]

use z0_core::Amount;
use z0_crypto::{seal_for_relation, AuthorizationKey, RecipientKey};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_ledger::stake::frame_pair;
use z0_ledger::{StakeKind, StakeTx};
use z0_relation::{
    output_encryption_context, ChainId, Digest64, InputWitness, MerklePath, NoteOpening, NoteParameters, NotePolicy,
    NullifierSecret, OriginKindClaim, OriginRecord, PaymentOutput, RecipientCapability, NATIVE_ASSET_ID,
};
use z0_stake::{
    checkpoint_duty_id, encode_private_transport_attestation, encode_private_transport_bond_create, encode_private_transport_bond_exit,
    encode_private_transport_unbond, unbond_leave_epoch, AttestationStatement, AttestationWitness, BondCreateStatement, VoterBinding,
    BondCreateWitness, BondExitStatement, BondExitWitness, BondNote, BondParameters, ClaimOpening, EndedSet, EndedWitness, ExitOutputWitness, pinned_ended_root, pinned_ended_witness,
    TransportAttestationContext, TransportBondCreateContext, TransportBondExitContext, TransportStakeOriginWitness,
    TransportUnbondContext, StakeSecret, UnbondStatement, UnbondWitness, OPEN_UNLOCK_EPOCH,
};
use zeroize::Zeroizing;

pub const COIN: u64 = 100_000_000;
pub const FEE: u64 = 1_000;
pub const D1000: u64 = 1_000 * COIN;

pub fn auth(seed: u8) -> AuthorizationKey {
    AuthorizationKey::from_backup_seed(Zeroizing::new([seed; 32])).unwrap()
}

pub fn kem(seed: u8) -> RecipientKey {
    RecipientKey::from_backup_seed(Zeroizing::new([seed; 64])).unwrap()
}

pub fn nf(seed: u8) -> NullifierSecret {
    NullifierSecret::from_bytes([seed; 32])
}

pub fn stake_secret(seed: u8) -> StakeSecret {
    let mut bytes = [seed; 32];
    bytes[0] = 0x01; // canonical (< 2^255 - 19)
    StakeSecret::from_backup(Zeroizing::new(bytes)).unwrap()
}

thread_local! {
    static NOTE_VERSION_3: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EPOCH_BLOCKS: std::cell::Cell<u64> = const { std::cell::Cell::new(z0_stake::EPOCH_BLOCKS) };
}

/// Build exits and unbond requests for a chain whose staking epoch is `blocks` on this thread
/// (main: 2880). The default is the dev epoch.
pub fn use_epoch_blocks(blocks: u64) {
    EPOCH_BLOCKS.with(|v| v.set(blocks));
}

pub fn epoch_blocks() -> u64 {
    EPOCH_BLOCKS.with(|v| v.get())
}

/// Build the fixtures of a chain with note version 3 on this thread (every capability is a
/// version 3 capability with the v1 owner binding, so every note is a version 3 note).
pub fn use_note_version_3() {
    NOTE_VERSION_3.with(|v| v.set(true));
}

pub fn note_version_3() -> bool {
    NOTE_VERSION_3.with(|v| v.get())
}

pub fn capability(chain: ChainId, seed: u8) -> RecipientCapability {
    if note_version_3() {
        let binding = z0_relation::key_binding(&auth(seed).public_key()).unwrap();
        return RecipientCapability::new_v3(chain, binding, &kem(seed).public_key(), &nf(seed)).unwrap();
    }
    RecipientCapability::new(chain, &auth(seed).public_key(), &kem(seed).public_key(), &nf(seed)).unwrap()
}

/// A spendable reward note owned by key seed `seed` (owner, KEM and nullifier secret).
pub struct Coin {
    pub seed: u8,
    pub opening: RewardOpening,
}

impl Coin {
    pub fn new(chain: ChainId, seed: u8, amount: u64) -> Self {
        Coin {
            seed,
            opening: RewardOpening {
                role: RewardRole::Miner,
                capability: capability(chain, seed).to_bytes(),
                amount,
                serial: [seed; 32],
                blinding: [seed ^ 0x5A; 32],
            },
        }
    }

    pub fn commitment(&self, chain: ChainId, protocol: u32) -> Digest64 {
        self.opening.commitment(chain, protocol).unwrap()
    }

    pub fn note(&self, chain: ChainId, protocol: u32) -> NoteOpening {
        NoteOpening::new_recipient(
            NoteParameters {
                chain_id: chain,
                creation_version: protocol,
                asset_id: NATIVE_ASSET_ID,
                amount: Amount::from_atomic(self.opening.amount),
                serial: self.opening.serial,
                policy: NotePolicy::Payment,
            },
            &capability(chain, self.seed),
            self.opening.blinding,
        )
        .unwrap()
    }
}

/// The chain constants a fixture binds.
#[derive(Clone, Copy)]
pub struct Net {
    pub chain: ChainId,
    pub protocol: u32,
    pub tag: [u8; 32],
}

/// A bond and the secrets of its owner (seed `seed`): owner key `auth(seed)`, voting key
/// `auth(seed + 1)`, bond nullifier secret `nf(seed + 2)`, stake secret `stake_secret(seed + 3)`.
pub struct Bond {
    pub seed: u8,
    pub denomination: u64,
    pub creation_epoch: u64,
    pub term: u64,
}

impl Bond {
    /// The creation epoch plus the activation delay of this thread's epoch length (one epoch
    /// on main, two on the dev).
    pub fn activation(&self) -> u64 {
        self.creation_epoch + z0_stake::activation_delay_for(epoch_blocks())
    }

    /// `activation + term`; an open-ended bond (term 0, stake statement v3): `u64::MAX`.
    pub fn unlock(&self) -> u64 {
        if self.term == 0 {
            return OPEN_UNLOCK_EPOCH;
        }
        self.activation() + self.term
    }

    pub fn note(&self, net: &Net) -> BondNote {
        BondNote::new(
            BondParameters {
                chain_id: net.chain,
                creation_version: net.protocol,
                denomination: Amount::from_atomic(self.denomination),
                activation_epoch: self.activation(),
                unlock_epoch: self.unlock(),
                serial: [self.seed; 32],
            },
            &auth(self.seed).public_key(),
            &auth(self.seed + 1).public_key(),
            &nf(self.seed + 2),
            &stake_secret(self.seed + 3),
            [self.seed ^ 0xA5; 32],
        )
        .unwrap()
    }

    pub fn commitment(&self, net: &Net) -> Digest64 {
        self.note(net).commitment()
    }

    pub fn secret(&self) -> StakeSecret {
        stake_secret(self.seed + 3)
    }

    pub fn exit_tag(&self, net: &Net) -> Digest64 {
        self.secret().exit_tag(&net.chain)
    }

    pub fn vote_nullifier(&self, net: &Net, epoch: u64) -> Digest64 {
        self.secret().vote_nullifier(&net.chain, epoch, &checkpoint_duty_id())
    }
}

/// One bond creation input: the coin, its note-tree path and origin witness.
pub struct Input<'a> {
    pub coin: &'a Coin,
    pub leaf_index: u64,
    pub siblings: Vec<Digest64>,
    /// Origin record height and kind, index and path in the origin snapshot at r.
    pub origin_height: u64,
    pub origin_index: u64,
    pub origin_siblings: Vec<Digest64>,
}

/// A bond creation transaction proven against `context` (anchor, origin snapshot at r).
pub fn bond_create(net: &Net, bond: &Bond, inputs: &[Input<'_>], context: &TransportBondCreateContext, fee: u64) -> StakeTx {
    let note = bond.note(net);
    let statement = BondCreateStatement {
        chain_id: net.chain,
        protocol_version: net.protocol,
        validation_tag: net.tag,
        anchor: context.anchor,
        input_nullifiers: inputs.iter().map(|i| i.coin.note(net.chain, net.protocol).nullifier(&nf(i.coin.seed)).unwrap()).collect(),
        bond_commitment: note.commitment(),
        denomination: Amount::from_atomic(bond.denomination),
        term_epochs: bond.term,
        creation_epoch: bond.creation_epoch,
        native_fee: Amount::from_atomic(fee),
    };
    let ctx = statement.authorization_context().unwrap();
    let msg = statement.authorization_message().unwrap();
    let witness = BondCreateWitness {
        inputs: inputs
            .iter()
            .map(|i| InputWitness {
                opening: i.coin.note(net.chain, net.protocol),
                nullifier_secret: nf(i.coin.seed),
                membership: MerklePath::new(i.leaf_index, i.siblings.clone()).unwrap(),
                owner_public_key: auth(i.coin.seed).public_key(),
                authorization: auth(i.coin.seed).sign(&ctx, &msg).unwrap(),
            })
            .collect(),
        bond: note,
    };
    let capabilities: Vec<RecipientCapability> = inputs.iter().map(|i| capability(net.chain, i.coin.seed)).collect();
    let origins: Vec<TransportStakeOriginWitness> = inputs
        .iter()
        .map(|i| {
            let record = OriginRecord::new(
                net.chain,
                i.coin.commitment(net.chain, net.protocol),
                i.coin.note(net.chain, net.protocol).encoding_version(),
                net.protocol,
                net.tag,
                i.origin_height,
                OriginKindClaim::Reward,
            );
            TransportStakeOriginWitness::new(record, i.origin_index, i.origin_siblings.clone()).unwrap()
        })
        .collect();
    let proof = encode_private_transport_bond_create(&statement, context, &witness, &capabilities, &origins).unwrap();
    StakeTx {
        kind: StakeKind::BondCreate,
        statement: statement.canonical_bytes().unwrap(),
        proof: proof.to_vec(),
        reference_height: context.parent_height, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE,
    }
}

/// The exit output note's recipient seed.
pub const EXIT_RECIPIENT: u8 = 0xE0;

/// A bond exit proven against `context` with the bond at `leaf_index`/`siblings` under its anchor.
pub fn bond_exit(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportBondExitContext, fee: u64) -> (StakeTx, Digest64) {
    let note = bond.note(net);
    let amount = Amount::from_atomic(bond.denomination - fee);
    let recipient = kem(EXIT_RECIPIENT);
    let output_capability = capability(net.chain, EXIT_RECIPIENT);
    let serial = [bond.seed ^ 0x16; 32];
    let blinding = [bond.seed ^ 0x17; 32];
    let output_note = NoteOpening::new_recipient(
        NoteParameters { chain_id: net.chain, creation_version: net.protocol, asset_id: NATIVE_ASSET_ID, amount, serial, policy: NotePolicy::Payment },
        &output_capability,
        blinding,
    )
    .unwrap();
    let commitment = output_note.commitment();
    let enc = output_encryption_context(net.chain, net.protocol, net.tag, 0, &commitment).unwrap();
    let (envelope, encryption) = seal_for_relation(&recipient.public_key(), &enc, &output_note.private_opening_bytes()).unwrap();
    let exit_epoch = (context.parent_height + 1) / epoch_blocks();
    let statement = BondExitStatement {
        chain_id: net.chain,
        protocol_version: net.protocol,
        validation_tag: net.tag,
        anchor: context.anchor,
        bond_nullifier: note.nullifier(&nf(bond.seed + 2)).unwrap(),
        exit_tag: note.exit_tag(&bond.secret()).unwrap(),
        denomination: Amount::from_atomic(bond.denomination),
        exit_epoch,
        output: PaymentOutput { commitment, envelope },
        native_fee: Amount::from_atomic(fee),
    };
    let ctx = statement.authorization_context().unwrap();
    let msg = statement.authorization_message().unwrap();
    let witness = BondExitWitness {
        bond: note,
        nullifier_secret: nf(bond.seed + 2),
        stake_secret: bond.secret(),
        membership: MerklePath::new(leaf_index, siblings).unwrap(),
        owner_public_key: auth(bond.seed).public_key(),
        authorization: auth(bond.seed).sign(&ctx, &msg).unwrap(),
        output: ExitOutputWitness { capability: output_capability, serial, blinding: Zeroizing::new(blinding), encryption },
    };
    let proof = encode_private_transport_bond_exit(&statement, context, &witness).unwrap();
    let tx = StakeTx {
        kind: StakeKind::BondExit,
        statement: statement.canonical_bytes().unwrap(),
        proof: proof.to_vec(),
        reference_height: context.parent_height, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE,
    };
    (tx, commitment)
}

/// An attestation of `context.checkpoint_id` for `context.epoch` by `bond`, with a fresh session
/// key and claim capability from `fresh`. The claim is `floor(D*B/W_elig)` of the context.
pub fn attest(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportAttestationContext, fresh: u8) -> (StakeTx, AttestationStatement) {
    attest_duty(net, bond, leaf_index, siblings, context, fresh, checkpoint_duty_id())
}

/// A finality session-key registration for key period `period`: the attestation of `attest`
/// with duty `session_key_duty_id(period)` (its claim is never paid).
pub fn register(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportAttestationContext, fresh: u8, period: u64) -> (StakeTx, AttestationStatement) {
    attest_duty(net, bond, leaf_index, siblings, context, fresh, z0_stake::session_key_duty_id(period))
}

pub fn attest_duty(
    net: &Net,
    bond: &Bond,
    leaf_index: u64,
    siblings: Vec<Digest64>,
    context: &TransportAttestationContext,
    fresh: u8,
    duty: [u8; 32],
) -> (StakeTx, AttestationStatement) {
    attest_duty_ended(net, bond, leaf_index, siblings, context, fresh, duty, None)
}

/// [`attest`] of stake statement v3: `ended` is the ended set of the context's epoch
/// (`Ledger::ended_tags`). Panics if the bond's end tag is in it (an ended bond has no witness).
pub fn attest_open(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportAttestationContext, fresh: u8, ended: &[Digest64]) -> (StakeTx, AttestationStatement) {
    attest_duty_ended(net, bond, leaf_index, siblings, context, fresh, checkpoint_duty_id(), Some(ended))
}

#[allow(clippy::too_many_arguments)]
pub fn attest_duty_ended(
    net: &Net,
    bond: &Bond,
    leaf_index: u64,
    siblings: Vec<Digest64>,
    context: &TransportAttestationContext,
    fresh: u8,
    duty: [u8; 32],
    ended: Option<&[Digest64]>,
) -> (StakeTx, AttestationStatement) {
    let ended_set = ended.map(|tags| EndedSet::from_tags(tags.iter()));
    let root = ended_set.as_ref().map(|s| s.root(&net.chain));
    let witness = ended_set.as_ref().map(|s| s.witness(&net.chain, &bond.exit_tag(net)).expect("the bond has not ended"));
    attest_raw(net, bond, leaf_index, siblings, context, fresh, duty, root, witness)
}

/// A registration that names its bond (finality `bond_forfeit`): checkpoint id = the bond's exit
/// tag, ended root pinned to that tag.
pub fn register_bond(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportAttestationContext, fresh: u8, period: u64) -> (StakeTx, AttestationStatement) {
    register_bond_as(net, bond, leaf_index, siblings, context, fresh, period, bond.exit_tag(net))
}

/// [`register_bond`] naming `tag` (a lie unless it is the bond's own).
#[allow(clippy::too_many_arguments)]
pub fn register_bond_as(
    net: &Net,
    bond: &Bond,
    leaf_index: u64,
    siblings: Vec<Digest64>,
    context: &TransportAttestationContext,
    fresh: u8,
    period: u64,
    tag: Digest64,
) -> (StakeTx, AttestationStatement) {
    let mut ctx = context.clone();
    ctx.checkpoint_id = tag;
    let root = pinned_ended_root(&net.chain, &tag);
    let witness = pinned_ended_witness(&net.chain, &bond.exit_tag(net));
    attest_raw(net, bond, leaf_index, siblings, &ctx, fresh, z0_stake::session_key_duty_id(period), root, witness)
}

#[allow(clippy::too_many_arguments)]
fn attest_raw(
    net: &Net,
    bond: &Bond,
    leaf_index: u64,
    siblings: Vec<Digest64>,
    context: &TransportAttestationContext,
    fresh: u8,
    duty: [u8; 32],
    ended_root: Option<Digest64>,
    ended: Option<EndedWitness>,
) -> (StakeTx, AttestationStatement) {
    attest_with_voter(net, bond, leaf_index, siblings, context, fresh, duty, ended_root, ended, None, None)
}

/// [`attest_raw`] naming the finality voting key `voter` (stake statement v4) and claiming
/// `amount` instead of the full share.
#[allow(clippy::too_many_arguments)]
pub fn attest_with_voter(
    net: &Net,
    bond: &Bond,
    leaf_index: u64,
    siblings: Vec<Digest64>,
    context: &TransportAttestationContext,
    fresh: u8,
    duty: [u8; 32],
    ended_root: Option<Digest64>,
    ended: Option<EndedWitness>,
    voter: Option<VoterBinding>,
    amount: Option<Amount>,
) -> (StakeTx, AttestationStatement) {
    let note = bond.note(net);
    let secret = bond.secret();
    let claim = amount.unwrap_or(z0_stake::claim_amount(note.denomination(), context.reward_budget, context.eligible_weight).unwrap());
    let statement = AttestationStatement {
        ended_root,
        chain_id: net.chain,
        protocol_version: net.protocol,
        validation_tag: net.tag,
        snapshot_anchor: context.snapshot_anchor,
        epoch: context.epoch,
        duty_id: duty,
        checkpoint_id: context.checkpoint_id,
        denomination: note.denomination(),
        reward_budget: context.reward_budget,
        eligible_weight: context.eligible_weight,
        vote_nullifier: secret.vote_nullifier(&net.chain, context.epoch, &duty),
        equivocation_tag: secret.equivocation_tag(&net.chain, context.epoch, &duty, &context.checkpoint_id),
        session_public_key: auth(fresh).public_key(),
        claim: ClaimOpening {
            capability: capability(net.chain, fresh.wrapping_add(1)).to_bytes(),
            amount: claim,
            serial: [fresh; 32],
            blinding: [fresh.wrapping_add(2); 32],
        },
        voter,
    };
    let ctx = statement.authorization_context().unwrap();
    let msg = statement.authorization_message().unwrap();
    let witness = AttestationWitness {
        ended,
        bond: note,
        stake_secret: secret,
        membership: MerklePath::new(leaf_index, siblings).unwrap(),
        voting_public_key: auth(bond.seed + 1).public_key(),
        authorization: auth(bond.seed + 1).sign(&ctx, &msg).unwrap(),
    };
    let proof = encode_private_transport_attestation(&statement, context, &witness).unwrap();
    let tx = StakeTx { kind: StakeKind::Attestation, statement: statement.canonical_bytes().unwrap(), proof: proof.to_vec(), reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE };
    (tx, statement)
}

/// An unbond request of an open-ended `bond` proven against `context` (stake statement v3), for
/// the epoch of height `context.parent_height + 1` ([`use_epoch_blocks`]).
pub fn unbond(net: &Net, bond: &Bond, leaf_index: u64, siblings: Vec<Digest64>, context: &TransportUnbondContext) -> StakeTx {
    let note = bond.note(net);
    let request_epoch = (context.parent_height + 1) / epoch_blocks();
    let statement = UnbondStatement {
        chain_id: net.chain,
        protocol_version: net.protocol,
        validation_tag: net.tag,
        anchor: context.anchor,
        end_tag: bond.exit_tag(net),
        denomination: Amount::from_atomic(bond.denomination),
        request_epoch,
        leave_epoch: unbond_leave_epoch(request_epoch, bond.activation()),
    };
    let ctx = statement.authorization_context().unwrap();
    let msg = statement.authorization_message().unwrap();
    let witness = UnbondWitness {
        bond: note,
        stake_secret: bond.secret(),
        membership: MerklePath::new(leaf_index, siblings).unwrap(),
        owner_public_key: auth(bond.seed).public_key(),
        authorization: auth(bond.seed).sign(&ctx, &msg).unwrap(),
    };
    let proof = encode_private_transport_unbond(&statement, context, &witness).unwrap();
    StakeTx::new(StakeKind::Unbond, statement.canonical_bytes().unwrap(), proof.to_vec(), context.parent_height)
}

/// Equivocation evidence from two attestation transactions of one bond in one epoch.
pub fn evidence(a: &StakeTx, b: &StakeTx) -> StakeTx {
    StakeTx { kind: StakeKind::Evidence, statement: frame_pair(&a.statement, &b.statement), proof: frame_pair(&a.proof, &b.proof), reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE }
}

/// The claim note commitment an attestation statement mints.
pub fn claim_commitment(s: &AttestationStatement) -> Digest64 {
    s.claim_commitment().unwrap()
}

/// Test reward policy: any number of reward notes with valid public openings (role Miner),
/// issuing the sum of their amounts. Lets a test mint the large notes a bond needs.
pub struct MintRewards {
    pub chain: ChainId,
    pub protocol: u32,
}

impl z0_ledger::RewardPolicy for MintRewards {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], outputs: &[Digest64], openings: &[Vec<u8>]) -> Result<u64, String> {
        if outputs.len() != openings.len() {
            return Err("openings".into());
        }
        let mut total = 0u64;
        for (c, raw) in outputs.iter().zip(openings) {
            let o = RewardOpening::from_bytes(raw)?;
            if o.role != RewardRole::Miner || o.commitment(self.chain, self.protocol)? != *c {
                return Err("bad test reward".into());
            }
            total = total.checked_add(o.amount).ok_or("overflow")?;
        }
        Ok(total)
    }
}
