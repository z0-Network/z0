//! Attestation + claim (staking statement v2) as one proof.
//!
//! The prover parses the PRIVATE PROVER attestation input of z0-stake (the bytes
//! `evaluate_transport_attestation` decides) and proves, over the hidden bond:
//!
//! * the 494-byte bond opening decodes (constant frames, domain, version, native asset), its
//!   chain is the statement's, `creation_version <= protocol_version`, its denomination is the
//!   public one, and `activation <= epoch < unlock` (which implies the opening's
//!   `activation < unlock`);
//! * the bond commitment `H(bond-commitment, opening)` is a leaf of the depth-32 note tree under
//!   the public snapshot anchor;
//! * `SHA3-512(voting pk)` is the opening's voting binding and differs from its owner binding;
//!   the public session key binding and claim recipient's owner binding differ from both;
//! * ML-DSA-87 verification of the voting signature over the statement's authorization message
//!   (v1 keys: ExpandA in-circuit);
//! * `H(stake-secret-binding, chain, k)` is the opening's stake binding, `k < p`;
//! * the public vote nullifier is `H(vote-nullifier, chain, k, epoch, duty)`;
//! * the public tag is `t = (H_wide(mask, chain, k, epoch, duty) + c*k) mod p`.
//!
//! Stake statement v3 (open-ended bonds, [`attestation_program_v`] with `open = true`) adds the
//! public ended-set root and proves the bond's end tag `H(exit-tag, chain, k)` is NOT in the
//! ended set: a private adjacent pair `(low, high)` with `low < tag < high` (64-byte big-endian
//! comparisons) whose commitment `H(ended-pair, chain, low, high)` is a depth-32 leaf under the
//! root (the note tree's leaf and node hashing). The v2 program is unchanged.
//!
//! Everything that is a function of public bytes only (statement framing and canonicity,
//! context equality, duty, denomination menu, `floor(D*B/W) > 0` equal to the claim amount,
//! claim capability decoding and commitment, session key binding, the challenge c, tag
//! canonicity, the authorization message M') is computed natively by the verifier
//! ([`public_attestation`]), which then binds the proof to those exact public values.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{p3_matrix::dense::RowMajorMatrix, proof::Proof, AirRef};
use payment_air::{
    merkle::DIG,
    mldsa::{D2Key, PK_BYTES, SIG_BYTES},
    mldsa_air::{add_mldsa_program, build_mldsa_airs, MldsaIn, MldsaNative, MldsaObjs, NTT_OUT, SIGNATURE_CONTEXT},
    mldsa_v1key::{add_v1_key_program, build_v1_key_airs, V1KeyObjs},
    ntt::{ntt_air, range_bus, ModParams, Q_DSA},
    program::{build, evaluate, Native, ObjId, Program, Seg, Witness},
    programs::{MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    verifier::{zero_witness, ExpectedStatement, ShapeVerifier, VerifyError},
    F, SC,
};
use z0_core::Amount;
use z0_relation::key_binding;
use z0_stake::{checkpoint_duty_id, claim_amount, denominations_for, AttestationStatement, TransportAttestationContext};

use crate::{
    airs::{loc, Cmp, StakeChecks, TagAir},
    field::Fe,
    layout::{self, bond, hash_fields, Rd},
};

pub const DEPTH: usize = 32;

// ------------------------------------------------------------------------------------------
// input (private)

#[derive(Clone)]
pub struct AttestFields {
    pub statement: Vec<u8>,
    pub context: TransportAttestationContext,
    pub bond: Vec<u8>,
    pub k: [u8; 32],
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    /// Stake statement v3: the ended-set non-membership witness.
    pub ended: Option<EndedFields>,
}

/// The ended-set witness of a v3 attestation: the adjacent pair and its depth-32 path.
#[derive(Clone)]
pub struct EndedFields {
    pub low: [u8; 64],
    pub high: [u8; 64],
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
}

/// Parse the attestation input with a depth-32 path. `None` = not representable
/// (structural encoding failures, which the kernel refuses as `Encoding`, or a path depth other
/// than 32, as attestation paths have a fixed depth).
pub fn parse_attestation_input(bytes: &[u8]) -> Option<AttestFields> {
    let mut r = Rd(bytes);
    r.header(layout::ATTESTATION_INPUT_DOMAIN)?;
    let statement = r.field()?.to_vec();
    let context = TransportAttestationContext {
        chain_id: r.fixed()?,
        protocol_version: r.u32()?,
        validation_tag: r.fixed()?,
        snapshot_anchor: r.fixed()?,
        epoch: r.u64()?,
        checkpoint_id: r.fixed()?,
        reward_budget: Amount::from_atomic(r.u64()?),
        eligible_weight: Amount::from_atomic(r.u64()?),
    };
    let bond = r.field()?.to_vec();
    let k = r.fixed()?;
    let (index, siblings) = r.path(DEPTH)?;
    let pk = r.field()?.to_vec();
    let sig = r.field()?.to_vec();
    // statement v3: the trailing ended-set witness
    let ended = if r.done() {
        None
    } else {
        let low = r.fixed()?;
        let high = r.fixed()?;
        let (index, siblings) = r.path(DEPTH)?;
        Some(EndedFields { low, high, index, siblings })
    };
    if !r.done() || bond.len() != bond::LEN || pk.len() != PK_BYTES || sig.len() != SIG_BYTES {
        return None;
    }
    Some(AttestFields { statement, context, bond, k, index, siblings, pk, sig, ended })
}

/// Encode fields back into the format (tests mutate fields, then re-encode).
pub fn encode_attestation_input(f: &AttestFields) -> Vec<u8> {
    let mut o = vec![];
    let put = layout::frame;
    put(&mut o, layout::ATTESTATION_INPUT_DOMAIN);
    put(&mut o, &layout::TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes());
    put(&mut o, &f.statement);
    let c = &f.context;
    put(&mut o, &c.chain_id);
    put(&mut o, &c.protocol_version.to_be_bytes());
    put(&mut o, &c.validation_tag);
    put(&mut o, &c.snapshot_anchor);
    put(&mut o, &c.epoch.to_be_bytes());
    put(&mut o, &c.checkpoint_id);
    put(&mut o, &c.reward_budget.atomic().to_be_bytes());
    put(&mut o, &c.eligible_weight.atomic().to_be_bytes());
    put(&mut o, &f.bond);
    put(&mut o, &f.k);
    put(&mut o, &f.index.to_be_bytes());
    put(&mut o, &f.siblings.concat());
    put(&mut o, &f.pk);
    put(&mut o, &f.sig);
    if let Some(e) = &f.ended {
        put(&mut o, &e.low);
        put(&mut o, &e.high);
        put(&mut o, &e.index.to_be_bytes());
        put(&mut o, &e.siblings.concat());
    }
    o
}

// ------------------------------------------------------------------------------------------
// public statement (verifier side)

#[derive(Clone, Debug)]
pub struct PublicAttestation {
    pub chain: [u8; 32],
    pub pv: [u8; 4],
    pub mprime: Vec<u8>,
    pub anchor: [u8; 64],
    pub epoch: [u8; 8],
    pub denomination: [u8; 8],
    pub vote_nullifier: [u8; 64],
    pub challenge: [u8; 32],
    pub tag: [u8; 32],
    pub session_binding: [u8; 64],
    pub claim_owner_binding: [u8; 64],
    /// The duty the caller expects: `checkpoint_duty_id()` (checkpoint attestation with its
    /// claim) or `session_key_duty_id(q)` (finality session-key registration). A public input,
    /// so one program and one verifying key prove both (sa2; DESIGN A2).
    pub duty: [u8; 32],
    /// Stake statement v3: the ended-set root of the attestation's epoch.
    pub ended_root: Option<[u8; 64]>,
}

/// The challenge `c = H_wide(challenge, chain, epoch, duty, checkpoint) mod p` (public).
pub fn challenge(chain: &[u8; 32], epoch: u64, duty: &[u8; 32], checkpoint: &[u8; 64]) -> [u8; 32] {
    Fe::from_wide(&hash_fields(layout::CHALLENGE_DOMAIN, &[chain, &epoch.to_be_bytes(), duty, checkpoint])).to_bytes()
}

/// The public part of `check_transport_attestation_for_duty`, checked natively, and the public values.
/// `duty` is the duty the caller expects (derived by the ledger, never read from the statement).
pub fn public_attestation(statement_bytes: &[u8], ctx: &TransportAttestationContext, duty: &[u8; 32]) -> Result<PublicAttestation, String> {
    let st = AttestationStatement::from_bytes(statement_bytes).map_err(|e| format!("statement: {e:?}"))?;
    if st.canonical_bytes().map_err(|e| format!("{e:?}"))?.as_slice() != statement_bytes {
        return Err("statement not canonical".into());
    }
    if st.chain_id != ctx.chain_id || st.protocol_version != ctx.protocol_version {
        return Err("chain or version differs from the context".into());
    }
    if st.validation_tag != ctx.validation_tag
        || st.checkpoint_id != ctx.checkpoint_id
        || st.reward_budget != ctx.reward_budget
        || st.eligible_weight != ctx.eligible_weight
    {
        return Err("context mismatch".into());
    }
    if st.snapshot_anchor != ctx.snapshot_anchor {
        return Err("snapshot anchor not accepted".into());
    }
    if st.epoch != ctx.epoch {
        return Err("wrong epoch".into());
    }
    let duty = *duty;
    if st.duty_id != duty {
        return Err("wrong duty".into());
    }
    if !denominations_for(st.ended_root.is_some()).contains(&st.denomination) {
        return Err("denomination not in the menu".into());
    }
    let reward = claim_amount(st.denomination, st.reward_budget, st.eligible_weight).map_err(|e| format!("{e:?}"))?;
    if reward == Amount::ZERO {
        return Err("zero claim".into());
    }
    if st.voter.is_some() {
        if st.claim.amount == Amount::ZERO || st.claim.amount > reward {
            return Err("claim amount above floor(D*B/W)".into());
        }
    } else if st.claim.amount != reward {
        return Err("claim amount differs from floor(D*B/W)".into());
    }
    let session_binding = key_binding(&st.session_public_key).map_err(|e| format!("session key: {e:?}"))?;
    let cap = st.claim.capability(st.chain_id).map_err(|e| format!("claim capability: {e:?}"))?;
    st.claim_commitment().map_err(|e| format!("claim commitment: {e:?}"))?;
    if Fe::from_canonical_bytes(&st.equivocation_tag).is_none() {
        return Err("equivocation tag not canonical".into());
    }
    let ctx_auth = st.authorization_context().map_err(|e| format!("{e:?}"))?;
    let msg = st.authorization_message().map_err(|e| format!("{e:?}"))?;
    Ok(PublicAttestation {
        chain: st.chain_id,
        pv: st.protocol_version.to_be_bytes(),
        mprime: layout::mprime(&ctx_auth, &msg),
        anchor: st.snapshot_anchor,
        epoch: st.epoch.to_be_bytes(),
        denomination: st.denomination.atomic().to_be_bytes(),
        vote_nullifier: st.vote_nullifier,
        challenge: challenge(&st.chain_id, st.epoch, &duty, &st.checkpoint_id),
        tag: st.equivocation_tag,
        session_binding,
        claim_owner_binding: cap.owner_key_binding(),
        duty,
        ended_root: st.ended_root,
    })
}

// ------------------------------------------------------------------------------------------
// the program

#[derive(Clone, Debug)]
pub struct AttestIds {
    pub chain: ObjId,
    pub pv: ObjId,
    pub mprime: ObjId,
    pub anchor: ObjId,
    pub epoch: ObjId,
    pub denomination: ObjId,
    pub vote_nullifier: ObjId,
    pub challenge: ObjId,
    pub tag: ObjId,
    pub session_binding: ObjId,
    pub claim_owner_binding: ObjId,
    pub duty: ObjId,
    pub bond: ObjId,
    pub k: ObjId,
    pub sibs: Vec<ObjId>,
    pub pk: ObjId,
    pub sig: ObjId,
    pub commit: ObjId,
    pub mask: ObjId,
    pub v1: V1KeyObjs,
    pub dsa: MldsaObjs,
    pub checks: StakeChecks,
    /// Stake statement v3: the ended-set objects.
    pub ended: Option<EndedIds>,
}

/// Objects of the ended-set non-membership part (stake statement v3).
#[derive(Clone, Debug)]
pub struct EndedIds {
    /// Public root.
    pub root: ObjId,
    pub low: ObjId,
    pub high: ObjId,
    /// A private copy of the end tag (the comparisons read byte blobs).
    pub end_tag: ObjId,
    pub sibs: Vec<ObjId>,
}

/// Domain of an ended-set pair commitment (`z0_stake::ended_pair_commitment`).
pub const ENDED_PAIR_DOMAIN: &[u8] = b"z0.stake.ended-pair.v1";

/// Fixed program of an attestation (one bond, depth-32 membership, v1 voting key), stake
/// statement v2.
pub fn attestation_program() -> (Program, AttestIds) {
    attestation_program_v(false)
}

/// The attestation program of stake statement v2 (`open = false`, [`attestation_program`]) or
/// v3 (`open = true`: open-ended bonds, ended-set non-membership).
pub fn attestation_program_v(open: bool) -> (Program, AttestIds) {
    let mut p = Program::new();
    // public objects, in public-value order
    let chain = p.public(32);
    let pv = p.public(4);
    let mprime = p.public(layout::MPRIME_LEN);
    let anchor = p.public(64);
    let epoch = p.public(8);
    let denomination = p.public(8);
    let vote_nullifier = p.public(64);
    let challenge = p.public(32);
    let tag = p.public(32);
    let session_binding = p.public(64);
    let claim_owner_binding = p.public(64);
    let duty = p.public(32);
    let ended_root = open.then(|| p.public(64));
    // private
    let bond_o = p.blob(bond::LEN);
    let k = p.blob(32);
    let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
    let pk = p.blob(PK_BYTES);
    let sig = p.blob(SIG_BYTES);
    let ended_blobs = ended_root.map(|root| {
        let low = p.blob(64);
        let high = p.blob(64);
        let end_tag = p.blob(64);
        let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
        EndedIds { root, low, high, end_tag, sibs }
    });

    // bond opening codec
    for (off, bytes) in bond::constants() {
        p.assert_const(bond_o, off, &bytes);
    }
    p.assert_eq(bond_o, bond::CHAIN, chain, 0, 32);
    p.assert_eq(bond_o, bond::DENOMINATION, denomination, 0, 8);
    // commitment and membership
    let s = p.framed(layout::BOND_COMMITMENT_DOMAIN, &[p.whole(bond_o)]);
    let commit = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(commit, 0, 64)]);
    let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    for (level, &sib) in sibs.iter().enumerate() {
        let node = p.merkle_level(cur, sib, level as u32, false);
        let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
        cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    }
    p.assert_eq(cur, 0, anchor, 0, 64);
    // stake secret: binding, vote nullifier, mask
    let s = p.framed(layout::STAKE_SECRET_BINDING_DOMAIN, &[p.whole(chain), p.whole(k)]);
    let ssb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(ssb, 0, bond_o, bond::STAKE_BINDING, 64);
    let ked = [p.whole(chain), p.whole(k), p.whole(epoch), p.whole(duty)];
    let s = p.framed(layout::VOTE_NULLIFIER_DOMAIN, &ked);
    let vn = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(vn, 0, vote_nullifier, 0, 64);
    let s = p.framed(layout::MASK_DOMAIN, &ked);
    let mask = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    // stake statement v3: the end tag is not in the ended set
    if let Some(e) = &ended_blobs {
        let s = p.framed(layout::EXIT_TAG_DOMAIN, &[p.whole(chain), p.whole(k)]);
        let et = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(et, 0, e.end_tag, 0, 64);
        let s = p.framed(ENDED_PAIR_DOMAIN, &[p.whole(chain), p.whole(e.low), p.whole(e.high)]);
        let pair = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(pair, 0, 64)]);
        let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        for (level, &sib) in e.sibs.iter().enumerate() {
            let node = p.merkle_level(cur, sib, level as u32, false);
            let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
            cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        }
        p.assert_eq(cur, 0, e.root, 0, 64);
    }
    // voting key and signature
    let v1 = add_v1_key_program(&mut p, pk);
    p.assert_eq(v1.binding, 0, bond_o, bond::VOTING_BINDING, 64);
    let tr = Seg::Obj(v1.tr, 0, 64);
    let mseg = p.whole(mprime);
    let dsa = add_mldsa_program(&mut p, sig, tr, SIGNATURE_CONTEXT, vec![mseg]);
    // comparisons, distinctness, tag
    let (owner, voting) = (loc(bond_o, bond::OWNER_BINDING), loc(bond_o, bond::VOTING_BINDING));
    let mut cmps = vec![
        Cmp { a: loc(bond_o, bond::CREATION_VERSION), b: loc(pv, 0), n: 4, strict: false },
        Cmp { a: loc(bond_o, bond::ACTIVATION), b: loc(epoch, 0), n: 8, strict: false },
        Cmp { a: loc(epoch, 0), b: loc(bond_o, bond::UNLOCK), n: 8, strict: true },
    ];
    if let Some(e) = &ended_blobs {
        cmps.push(Cmp { a: loc(e.low, 0), b: loc(e.end_tag, 0), n: 64, strict: true });
        cmps.push(Cmp { a: loc(e.end_tag, 0), b: loc(e.high, 0), n: 64, strict: true });
    }
    let checks = StakeChecks {
        cmps,
        neqs: vec![
            (voting, owner),
            (loc(session_binding, 0), voting),
            (loc(session_binding, 0), owner),
            (loc(claim_owner_binding, 0), voting),
            (loc(claim_owner_binding, 0), owner),
        ],
        tag: Some(TagAir { a: loc(mask, 0), k: loc(k, 0), c: loc(challenge, 0), t: loc(tag, 0) }),
    };
    checks.register(&mut p);
    let ids = AttestIds {
        chain,
        pv,
        mprime,
        anchor,
        epoch,
        denomination,
        vote_nullifier,
        challenge,
        tag,
        session_binding,
        claim_owner_binding,
        duty,
        bond: bond_o,
        k,
        sibs,
        pk,
        sig,
        commit,
        mask,
        v1,
        dsa,
        checks,
        ended: ended_blobs,
    };
    (p, ids)
}

pub fn expected_statement(ids: &AttestIds, pubs: &PublicAttestation) -> ExpectedStatement {
    let mut s = ExpectedStatement::default();
    let mut put = |o: ObjId, v: &[u8]| {
        s.public.insert(o, v.to_vec());
    };
    put(ids.chain, &pubs.chain);
    put(ids.pv, &pubs.pv);
    put(ids.mprime, &pubs.mprime);
    put(ids.anchor, &pubs.anchor);
    put(ids.epoch, &pubs.epoch);
    put(ids.denomination, &pubs.denomination);
    put(ids.vote_nullifier, &pubs.vote_nullifier);
    put(ids.challenge, &pubs.challenge);
    put(ids.tag, &pubs.tag);
    put(ids.session_binding, &pubs.session_binding);
    put(ids.claim_owner_binding, &pubs.claim_owner_binding);
    put(ids.duty, &pubs.duty);
    if let (Some(e), Some(root)) = (&ids.ended, &pubs.ended_root) {
        put(e.root, root);
    }
    s
}

// ------------------------------------------------------------------------------------------
// prover

pub struct BuiltStake<I> {
    pub program: Program,
    pub ids: I,
    pub airs: Vec<AirRef<SC>>,
    pub traces: Vec<(RowMajorMatrix<F>, Vec<F>)>,
    pub n_program_airs: usize,
}

impl<I> BuiltStake<I> {
    /// Total trace cells (main + preprocessed are not separated here: main only).
    pub fn cells(&self) -> usize {
        self.traces.iter().map(|(t, _)| t.values.len()).sum()
    }
}

/// Build the attestation proof input. Errors are prover refusals (no proof exists or the
/// prover cannot represent the input).
pub fn build_attestation(f: &AttestFields, expected: &TransportAttestationContext) -> Result<BuiltStake<AttestIds>, String> {
    build_attestation_for_duty(f, expected, &checkpoint_duty_id())
}

/// [`build_attestation`] for duty `duty` (a session-key registration: `session_key_duty_id(q)`).
pub fn build_attestation_for_duty(
    f: &AttestFields,
    expected: &TransportAttestationContext,
    duty: &[u8; 32],
) -> Result<BuiltStake<AttestIds>, String> {
    if f.context != *expected {
        return Err("carried context differs from the expected context".into());
    }
    let pubs = public_attestation(&f.statement, expected, duty)?;
    if pubs.ended_root.is_some() != f.ended.is_some() {
        return Err("the ended-set witness goes with a v3 statement exactly".into());
    }
    let (p, ids) = attestation_program_v(pubs.ended_root.is_some());
    let key = D2Key::from_pk(&f.pk);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &f.sig);
    let mut w = Witness::default();
    for (o, v) in expected_statement(&ids, &pubs).public {
        w.bytes.insert(o, v);
    }
    w.bytes.insert(ids.bond, f.bond.clone());
    w.bytes.insert(ids.k, f.k.to_vec());
    for (o, s) in ids.sibs.iter().zip(&f.siblings) {
        w.bytes.insert(*o, s.to_vec());
    }
    w.bytes.insert(ids.pk, f.pk.clone());
    w.bytes.insert(ids.sig, f.sig.clone());
    w.bytes.insert(ids.dsa.w1e, nat.w1e.clone());
    w.bits = (0..DEPTH).map(|l| (f.index >> l) & 1 == 1).collect();
    if let (Some(e), Some(ef)) = (&ids.ended, &f.ended) {
        w.bytes.insert(e.low, ef.low.to_vec());
        w.bytes.insert(e.high, ef.high.to_vec());
        w.bytes.insert(e.end_tag, hash_fields(layout::EXIT_TAG_DOMAIN, &[&pubs.chain, &f.k]).to_vec());
        for (o, s) in e.sibs.iter().zip(&ef.siblings) {
            w.bytes.insert(*o, s.to_vec());
        }
        // the ended path's merkle steps follow the note path's
        w.bits.extend((0..DEPTH).map(|l| (ef.index >> l) & 1 == 1));
    }
    let nv = evaluate(&p, &w);
    Ok(assemble(p, ids, &nv, &key, &nat))
}

/// The AIRs of the attestation program (`open`: with the ended-set path) without a witness, in
/// key order; a verifier rebuilds the preprocessed commitment of the key from them.
pub fn setup_airs(open: bool) -> Vec<AirRef<SC>> {
    let (p, ids) = attestation_program_v(open);
    let nv = evaluate(&p, &zero_witness(&p));
    let key = D2Key::from_pk(&[0; PK_BYTES]);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &[0; SIG_BYTES]);
    assemble(p, ids, &nv, &key, &nat).airs
}

fn assemble(p: Program, ids: AttestIds, nv: &Native, key: &D2Key, nat: &MldsaNative) -> BuiltStake<AttestIds> {
    let built = build(&p, nv);
    let n_program_airs = built.airs.len();
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (mut airs, mut traces) = (built.airs, built.traces);
    let (a, t, mut dsa_trs) = build_v1_key_airs(&[(0, &ids.v1)], &nv.vals, &rc);
    airs.extend(a);
    traces.extend(t);
    let stream = nv.vals[ids.dsa.stream as usize].clone();
    let din = MldsaIn { u: 0, objs: &ids.dsa, nat, a_hat: &key.a_hat, t1_2d_hat: &key.t1_2d_hat, stream: &stream };
    let (a, t, trs) = build_mldsa_airs(&[din], &mult, &rc, NTT_OUT, false);
    airs.extend(a);
    traces.extend(t);
    dsa_trs.extend(trs);
    let (a, t) = ids.checks.build(&nv.vals, &rc);
    airs.extend(a);
    traces.extend(t);
    let (na, nt) = ntt_air(ModParams { q: Q_DSA }, &dsa_trs, &rc);
    airs.push(Arc::new(na));
    traces.push((nt, vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    BuiltStake { program: p, ids, airs, traces, n_program_airs }
}

// ------------------------------------------------------------------------------------------
// verifier

/// Attestation verifier: the pinned key of the attestation program and the public value rebuild.
pub struct AttestationVerifier {
    pub inner: ShapeVerifier,
    pub ids: AttestIds,
}

impl AttestationVerifier {
    /// From a setup build (only its witness-independent AIR list is used) and an engine; keygen
    /// is deterministic, so this equals the pinned key of a reviewed build.
    pub fn new(engine: payment_air::Engine, setup: &BuiltStake<AttestIds>) -> Self {
        let extra = setup.airs[setup.n_program_airs..].to_vec();
        let inner = ShapeVerifier::new(engine, setup.program.clone(), extra)
            .with_prep(&setup.airs)
            .expect("the setup build's preprocessed commitment is its key's");
        Self { inner, ids: setup.ids.clone() }
    }

    /// The checkpoint attestation (duty `checkpoint_duty_id()`).
    pub fn verify(&self, proof: &Proof<SC>, statement_bytes: &[u8], ctx: &TransportAttestationContext) -> Result<(), VerifyError> {
        self.verify_for_duty(proof, statement_bytes, ctx, &checkpoint_duty_id())
    }

    /// An attestation for the duty the caller expects (e.g. a session-key registration).
    pub fn verify_for_duty(
        &self,
        proof: &Proof<SC>,
        statement_bytes: &[u8],
        ctx: &TransportAttestationContext,
        duty: &[u8; 32],
    ) -> Result<(), VerifyError> {
        self.inner.verify(proof, &self.expected(statement_bytes, ctx, duty)?)
    }

    /// [`Self::verify_for_duty`] for proof bytes off the wire.
    pub fn verify_bytes_for_duty(
        &self,
        proof: &[u8],
        statement_bytes: &[u8],
        ctx: &TransportAttestationContext,
        duty: &[u8; 32],
    ) -> Result<(), VerifyError> {
        self.verify_bytes_for_duty_with(proof, statement_bytes, ctx, duty, self.inner.prep.as_ref())
    }

    /// [`Self::verify_bytes_for_duty`] against the preprocessed tree `prep`.
    pub fn verify_bytes_for_duty_with(
        &self,
        proof: &[u8],
        statement_bytes: &[u8],
        ctx: &TransportAttestationContext,
        duty: &[u8; 32],
        prep: Option<&payment_air::wire::Prep>,
    ) -> Result<(), VerifyError> {
        self.inner.verify_bytes_with(proof, &self.expected(statement_bytes, ctx, duty)?, prep)
    }

    /// The statement a proof of `statement_bytes` against `ctx` must carry.
    pub fn expected(&self, statement_bytes: &[u8], ctx: &TransportAttestationContext, duty: &[u8; 32]) -> Result<ExpectedStatement, VerifyError> {
        let pubs = public_attestation(statement_bytes, ctx, duty).map_err(VerifyError::Statement)?;
        if pubs.ended_root.is_some() != self.ids.ended.is_some() {
            return Err(VerifyError::Statement("statement version differs from the verifier's program".into()));
        }
        Ok(expected_statement(&self.ids, &pubs))
    }
}
