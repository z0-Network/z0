//! Shared synthetic fixtures. Keys and secrets come from fixed seeds, so every commitment,
//! nullifier and tag is deterministic. ML-DSA signatures are hedged and the ML-KEM sealing
//! randomness is fresh, so signatures and envelopes differ between runs.
#![allow(dead_code)]

use std::collections::BTreeSet;

use sha3::{Digest, Sha3_512};
use z0_core::Amount;
use z0_crypto::{seal_for_relation, AuthorizationKey, RecipientKey};
use z0_relation::*;
use z0_stake::*;
use zeroize::Zeroizing;

pub const CHAIN: ChainId = [0x5a; 32];
pub const TAG: [u8; 32] = [0x7a; 32];
pub const PROTOCOL: u32 = 1;
pub const COIN: u64 = 100_000_000;
pub const FEE: u64 = 1_000;
/// Consuming height 20 * 1440 + 100: creation epoch 20, activation 22, unlock 52 (term 30).
pub const CREATE_PARENT: u64 = 20 * EPOCH_BLOCKS + 99;
pub const CREATION_EPOCH: u64 = 20;
pub const ACTIVATION: u64 = 22;
pub const TERM: u64 = 30;
pub const UNLOCK: u64 = 52;
/// First accepted exit epoch: unlock + 7.
pub const EXIT_EPOCH: u64 = 59;
pub const ATTEST_EPOCH: u64 = 30;
/// B = 1440 blocks * 4.8 coins; W_elig = 123,456 coins.
pub const BUDGET: u64 = 6_912 * COIN;
pub const ELIGIBLE: u64 = 123_456 * COIN;

pub fn d1000() -> Amount {
    DENOMINATIONS[0]
}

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
    static OWNER_BINDING: std::cell::Cell<Option<fn(&[u8]) -> Digest64>> = const { std::cell::Cell::new(None) };
}

/// Run `f` with version 3 capabilities whose owner binding is `binding(pk)`, as under a payment
/// suite that proves another binding than `SHA3-512(pk)`.
pub fn with_owner_binding<T>(binding: fn(&[u8]) -> Digest64, f: impl FnOnce() -> T) -> T {
    OWNER_BINDING.with(|b| b.set(Some(binding)));
    let result = with_note_version_3(f);
    OWNER_BINDING.with(|b| b.set(None));
    result
}

/// Run `f` with the fixtures of a chain with note version 3: every capability built in it is a
/// version 3 capability, so every note is a version 3 note.
pub fn with_note_version_3<T>(f: impl FnOnce() -> T) -> T {
    NOTE_VERSION_3.with(|v| v.set(true));
    let result = f();
    NOTE_VERSION_3.with(|v| v.set(false));
    result
}

pub fn capability(owner: &AuthorizationKey, recipient: &RecipientKey, secret: &NullifierSecret) -> RecipientCapability {
    if NOTE_VERSION_3.with(|v| v.get()) {
        let pk = owner.public_key();
        let binding = OWNER_BINDING.with(|b| b.get()).map_or_else(|| key_binding(&pk).unwrap(), |f| f(&pk));
        return RecipientCapability::new_v3(CHAIN, binding, &recipient.public_key(), secret).unwrap();
    }
    RecipientCapability::new(CHAIN, &owner.public_key(), &recipient.public_key(), secret).unwrap()
}

pub fn framed_hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut hash = Sha3_512::new();
    for field in core::iter::once(domain).chain(fields.iter().copied()) {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

/// Membership tree of the relation-dev Merkle hashing, padded to a power of two.
pub fn membership_tree(leaves: &[Digest64]) -> (Digest64, Vec<MerklePath>) {
    let size = leaves.len().next_power_of_two().max(2);
    let mut layer: Vec<Digest64> = leaves.iter().map(|c| merkle_leaf(&CHAIN, c)).collect();
    layer.resize(size, merkle_leaf(&CHAIN, &[0xEE; 64]));
    let mut paths = vec![Vec::new(); leaves.len()];
    while layer.len() > 1 {
        for (i, path) in paths.iter_mut().enumerate() {
            let position = i >> path.len();
            path.push(layer[position ^ 1]);
        }
        layer = layer.chunks(2).map(|p| merkle_parent(&CHAIN, &p[0], &p[1])).collect();
    }
    let paths = paths
        .into_iter()
        .enumerate()
        .map(|(i, siblings)| MerklePath::new(i as u64, siblings).unwrap())
        .collect();
    (layer[0], paths)
}

/// Independent origin tree reference using the documented domains.
pub fn origin_tree(leaves: &[Digest64]) -> (Digest64, Vec<Vec<Digest64>>) {
    let version = ORIGIN_BINDING_VERSION.to_be_bytes();
    let parent = |level: usize, l: &Digest64, r: &Digest64| {
        framed_hash(
            b"z0.relation.origin-node.v1",
            &[&version, &CHAIN, &(level as u16).to_be_bytes(), l, r],
        )
    };
    let mut empty = vec![framed_hash(b"z0.relation.origin-empty.v1", &[&version, &CHAIN])];
    for level in 0..ORIGIN_DEPTH {
        let e = empty[level];
        empty.push(parent(level, &e, &e));
    }
    let mut layer: Vec<Digest64> = leaves.to_vec();
    let mut paths = vec![Vec::new(); leaves.len()];
    for level in 0..ORIGIN_DEPTH {
        for (i, path) in paths.iter_mut().enumerate() {
            let sibling = (i >> level) ^ 1;
            path.push(*layer.get(sibling).unwrap_or(&empty[level]));
        }
        let mut next = Vec::new();
        for pair in 0..layer.len().div_ceil(2) {
            let l = layer[2 * pair];
            let r = *layer.get(2 * pair + 1).unwrap_or(&empty[level]);
            next.push(parent(level, &l, &r));
        }
        if next.is_empty() {
            next.push(empty[level + 1]);
        }
        layer = next;
    }
    (layer[0], paths)
}

pub struct BondSpec {
    pub denomination: Amount,
    pub activation: u64,
    pub unlock: u64,
    pub seed: u8,
    /// Seed of the bond's stake secret `k`.
    pub secret: u8,
}

impl Default for BondSpec {
    fn default() -> Self {
        Self { denomination: d1000(), activation: ACTIVATION, unlock: UNLOCK, seed: 0x40, secret: 0x13 }
    }
}

/// Bond owned by `auth(0x10)` with voting key `auth(0x11)`.
pub fn bond(spec: &BondSpec) -> BondNote {
    BondNote::new(
        BondParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            denomination: spec.denomination,
            activation_epoch: spec.activation,
            unlock_epoch: spec.unlock,
            serial: [spec.seed; 32],
        },
        &auth(0x10).public_key(),
        &auth(0x11).public_key(),
        &nf(0x12),
        &stake_secret(spec.secret),
        [spec.seed.wrapping_add(1); 32],
    )
    .unwrap()
}

// --------------------------------------------------------------------------------------
// Bond creation
// --------------------------------------------------------------------------------------

pub struct Create {
    pub statement: BondCreateStatement,
    pub witness: BondCreateWitness,
    pub capabilities: Vec<RecipientCapability>,
    pub origins: Vec<TransportStakeOriginWitness>,
    pub context: TransportBondCreateContext,
    pub signers: Vec<AuthorizationKey>,
}

pub struct CreateSpec {
    pub amounts: Vec<u64>,
    pub reward_origin_height: u64,
    pub statement_denomination: Amount,
    pub term: u64,
    pub bond: BondSpec,
    pub fee: u64,
}

impl Default for CreateSpec {
    fn default() -> Self {
        Self {
            amounts: vec![600 * COIN, 400 * COIN + FEE],
            reward_origin_height: 100,
            statement_denomination: d1000(),
            term: TERM,
            bond: BondSpec::default(),
            fee: FEE,
        }
    }
}

pub fn create(spec: &CreateSpec) -> Create {
    let mut openings = Vec::new();
    let mut capabilities = Vec::new();
    let mut signers = Vec::new();
    let mut secrets = Vec::new();
    for (i, amount) in spec.amounts.iter().enumerate() {
        let owner = auth(0x20 + i as u8);
        let cap = capability(&owner, &kem(0x30 + i as u8), &nf(0x38 + i as u8));
        openings.push(
            NoteOpening::new_recipient(
                NoteParameters {
                    chain_id: CHAIN,
                    creation_version: PROTOCOL,
                    asset_id: NATIVE_ASSET_ID,
                    amount: Amount::from_atomic(*amount),
                    serial: [0x50 + i as u8; 32],
                    policy: NotePolicy::Payment,
                },
                &cap,
                [0x60 + i as u8; 32],
            )
            .unwrap(),
        );
        capabilities.push(cap);
        signers.push(owner);
        secrets.push(nf(0x38 + i as u8));
    }
    let commitments: Vec<Digest64> = openings.iter().map(NoteOpening::commitment).collect();
    let (anchor, paths) = membership_tree(&commitments);
    // Input 0 has an ordinary origin, the others a reward origin.
    let records: Vec<OriginRecord> = openings
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let (height, kind) = if i == 0 {
                (90, OriginKindClaim::Ordinary)
            } else {
                (spec.reward_origin_height, OriginKindClaim::Reward)
            };
            OriginRecord::new(CHAIN, o.commitment(), o.encoding_version(), PROTOCOL, TAG, height, kind)
        })
        .collect();
    let (origin_root, origin_paths) =
        origin_tree(&records.iter().map(OriginRecord::commitment).collect::<Vec<_>>());
    let bond = bond(&spec.bond);
    let statement = BondCreateStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: openings
            .iter()
            .zip(&secrets)
            .map(|(o, s)| o.nullifier(s).unwrap())
            .collect(),
        bond_commitment: bond.commitment(),
        denomination: spec.statement_denomination,
        term_epochs: spec.term,
        creation_epoch: CREATION_EPOCH,
        native_fee: Amount::from_atomic(spec.fee),
    };
    let inputs = openings
        .into_iter()
        .zip(secrets)
        .zip(paths)
        .zip(&signers)
        .map(|(((opening, nullifier_secret), membership), owner)| InputWitness {
            opening,
            nullifier_secret,
            membership,
            owner_public_key: owner.public_key(),
            authorization: vec![],
        })
        .collect();
    let origins = records
        .into_iter()
        .zip(origin_paths)
        .enumerate()
        .map(|(i, (record, path))| TransportStakeOriginWitness::new(record, i as u64, path).unwrap())
        .collect();
    let mut built = Create {
        statement,
        witness: BondCreateWitness { inputs, bond },
        capabilities,
        origins,
        context: TransportBondCreateContext {
            chain_id: CHAIN,
            protocol_version: PROTOCOL,
            validation_tag: TAG,
            anchor,
            origin_count: spec.amounts.len() as u64,
            origin_root,
            parent_height: CREATE_PARENT,
        },
        signers,
    };
    built.sign();
    built
}

impl Create {
    pub fn sign(&mut self) {
        let context = self.statement.authorization_context().unwrap();
        let message = self.statement.authorization_message().unwrap();
        for (input, signer) in self.witness.inputs.iter_mut().zip(&self.signers) {
            input.authorization = signer.sign(&context, &message).unwrap();
        }
    }

    pub fn check(&self) -> Result<(), StakeError> {
        let anchors = BTreeSet::from([self.statement.anchor]);
        let spent = BTreeSet::new();
        check_bond_creation(
            &self.statement,
            &self.witness,
            &BondCreateContext {
                chain_id: CHAIN,
                protocol_version: PROTOCOL,
                validation_tag: TAG,
                creation_epoch: CREATION_EPOCH,
                params: z0_stake::StakeParams::DEV,
                accepted_anchors: &anchors,
                spent_nullifiers: &spent,
            },
        )
    }

    pub fn bytes(&self) -> Zeroizing<Vec<u8>> {
        encode_private_transport_bond_create(
            &self.statement,
            &self.context,
            &self.witness,
            &self.capabilities,
            &self.origins,
        )
        .unwrap()
    }
}

// --------------------------------------------------------------------------------------
// Bond exit
// --------------------------------------------------------------------------------------

pub struct Exit {
    pub statement: BondExitStatement,
    pub witness: BondExitWitness,
    pub context: TransportBondExitContext,
}

pub fn exit_parent(epoch: u64) -> u64 {
    epoch * EPOCH_BLOCKS - 1
}

pub fn exit(exit_epoch: u64, bond_spec: &BondSpec) -> Exit {
    let owner = auth(0x10);
    let bond = bond(bond_spec);
    let other = self::bond(&BondSpec { seed: 0x41, secret: 0x42, ..BondSpec::default() });
    let (anchor, mut paths) = membership_tree(&[other.commitment(), bond.commitment()]);
    let membership = paths.remove(1);
    let recipient = kem(0x14);
    let output_capability = capability(&owner, &recipient, &nf(0x15));
    let amount = bond.denomination().checked_sub(Amount::from_atomic(FEE)).unwrap();
    // Built independently of ExitOutputWitness::note, which the checker uses.
    let note = NoteOpening::new_recipient(
        NoteParameters {
            chain_id: CHAIN,
            creation_version: PROTOCOL,
            asset_id: NATIVE_ASSET_ID,
            amount,
            serial: [0x16; 32],
            policy: NotePolicy::Payment,
        },
        &output_capability,
        [0x17; 32],
    )
    .unwrap();
    let commitment = note.commitment();
    let encryption_context = output_encryption_context(CHAIN, PROTOCOL, TAG, 0, &commitment).unwrap();
    let (envelope, encryption) =
        seal_for_relation(&recipient.public_key(), &encryption_context, &note.private_opening_bytes()).unwrap();
    let output = ExitOutputWitness {
        capability: output_capability,
        serial: [0x16; 32],
        blinding: Zeroizing::new([0x17; 32]),
        encryption,
    };
    let statement = BondExitStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        bond_nullifier: bond.nullifier(&nf(0x12)).unwrap(),
        exit_tag: bond.exit_tag(&stake_secret(bond_spec.secret)).unwrap(),
        denomination: bond.denomination(),
        exit_epoch,
        output: PaymentOutput { commitment, envelope },
        native_fee: Amount::from_atomic(FEE),
    };
    let mut built = Exit {
        statement,
        witness: BondExitWitness {
            bond,
            nullifier_secret: nf(0x12),
            stake_secret: stake_secret(bond_spec.secret),
            membership,
            owner_public_key: owner.public_key(),
            authorization: vec![],
            output,
        },
        context: TransportBondExitContext {
            chain_id: CHAIN,
            protocol_version: PROTOCOL,
            validation_tag: TAG,
            anchor,
            parent_height: exit_parent(exit_epoch),
        },
    };
    built.sign();
    built
}

impl Exit {
    pub fn sign(&mut self) {
        let context = self.statement.authorization_context().unwrap();
        let message = self.statement.authorization_message().unwrap();
        self.witness.authorization = auth(0x10).sign(&context, &message).unwrap();
    }

    pub fn check_with(&self, slashed: &BTreeSet<Digest64>) -> Result<(), StakeError> {
        let anchors = BTreeSet::from([self.statement.anchor]);
        let spent = BTreeSet::new();
        check_bond_exit(
            &self.statement,
            &self.witness,
            &BondExitContext {
                chain_id: CHAIN,
                protocol_version: PROTOCOL,
                validation_tag: TAG,
                exit_epoch: self.statement.exit_epoch,
                params: z0_stake::StakeParams::DEV,
                accepted_anchors: &anchors,
                spent_nullifiers: &spent,
                slashed_exit_tags: slashed,
            },
        )
    }

    pub fn check(&self) -> Result<(), StakeError> {
        self.check_with(&BTreeSet::new())
    }

    pub fn bytes(&self) -> Zeroizing<Vec<u8>> {
        encode_private_transport_bond_exit(&self.statement, &self.context, &self.witness).unwrap()
    }
}

// --------------------------------------------------------------------------------------
// Attestation and claim
// --------------------------------------------------------------------------------------

pub struct Attest {
    pub statement: AttestationStatement,
    pub witness: AttestationWitness,
    pub context: TransportAttestationContext,
}

pub struct AttestSpec {
    pub epoch: u64,
    pub checkpoint: Digest64,
    /// Seed of the fresh session key and claim capability.
    pub fresh: u8,
    pub bond: BondSpec,
}

impl Default for AttestSpec {
    fn default() -> Self {
        Self { epoch: ATTEST_EPOCH, checkpoint: [0xC0; 64], fresh: 0x80, bond: BondSpec::default() }
    }
}

pub fn claim_capability(seed: u8) -> RecipientCapability {
    capability(&auth(seed), &kem(seed), &nf(seed))
}

pub fn attest(spec: &AttestSpec) -> Attest {
    let bond = bond(&spec.bond);
    let other = self::bond(&BondSpec { seed: 0x41, secret: 0x42, ..BondSpec::default() });
    let (anchor, mut paths) = membership_tree(&[other.commitment(), bond.commitment()]);
    let membership = paths.remove(1);
    let secret = stake_secret(spec.bond.secret);
    let duty = checkpoint_duty_id();
    let amount = claim_amount(bond.denomination(), Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE)).unwrap();
    let statement = AttestationStatement {
        ended_root: None,
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        snapshot_anchor: anchor,
        epoch: spec.epoch,
        duty_id: duty,
        checkpoint_id: spec.checkpoint,
        denomination: bond.denomination(),
        reward_budget: Amount::from_atomic(BUDGET),
        eligible_weight: Amount::from_atomic(ELIGIBLE),
        vote_nullifier: secret.vote_nullifier(&CHAIN, spec.epoch, &duty),
        equivocation_tag: secret.equivocation_tag(&CHAIN, spec.epoch, &duty, &spec.checkpoint),
        session_public_key: auth(spec.fresh).public_key(),
        claim: ClaimOpening {
            capability: claim_capability(spec.fresh.wrapping_add(1)).to_bytes(),
            amount,
            serial: [spec.fresh; 32],
            blinding: [spec.fresh.wrapping_add(2); 32],
        },
        voter: None,
    };
    let mut built = Attest {
        context: TransportAttestationContext {
            chain_id: CHAIN,
            protocol_version: PROTOCOL,
            validation_tag: TAG,
            snapshot_anchor: anchor,
            epoch: spec.epoch,
            checkpoint_id: spec.checkpoint,
            reward_budget: Amount::from_atomic(BUDGET),
            eligible_weight: Amount::from_atomic(ELIGIBLE),
        },
        statement,
        witness: AttestationWitness {
            ended: None,
            bond,
            stake_secret: secret,
            membership,
            voting_public_key: auth(0x11).public_key(),
            authorization: vec![],
        },
    };
    built.sign();
    built
}

impl Attest {
    pub fn sign(&mut self) {
        self.sign_with(&auth(0x11));
    }

    pub fn sign_with(&mut self, key: &AuthorizationKey) {
        let context = self.statement.authorization_context().unwrap();
        let message = self.statement.authorization_message().unwrap();
        self.witness.authorization = key.sign(&context, &message).unwrap();
    }

    pub fn check_with(&self, used: &BTreeSet<Digest64>) -> Result<AttestationOutcome, StakeError> {
        check_attestation(
            &self.statement,
            &self.witness,
            &AttestationContext {
                chain_id: CHAIN,
                protocol_version: PROTOCOL,
                validation_tag: TAG,
                snapshot_anchor: self.context.snapshot_anchor,
                epoch: self.statement.epoch,
                checkpoint_id: self.statement.checkpoint_id,
                reward_budget: self.statement.reward_budget,
                eligible_weight: self.statement.eligible_weight,
                duty_id: z0_stake::checkpoint_duty_id(),
                used_vote_nullifiers: used,
            },
        )
    }

    pub fn check(&self) -> Result<AttestationOutcome, StakeError> {
        self.check_with(&BTreeSet::new())
    }

    pub fn bytes(&self) -> Zeroizing<Vec<u8>> {
        encode_private_transport_attestation(&self.statement, &self.context, &self.witness).unwrap()
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}
