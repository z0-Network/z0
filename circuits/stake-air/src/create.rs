//! Bond creation as one proof: 1..=8 ordinary payment inputs are spent into one bond note,
//! `sum inputs = D + fee` (no change output), with the bond's hidden policy equal to the public
//! derivation (`activation = creation + 2`, `unlock = activation + term`).
//!
//! In the circuit: every input exactly as payment-air's input program in v1 key mode
//! (opening codec, nullifier secret binding, nullifier, depth-32 membership, origin record and
//! depth-32 origin path with `index < count`, `SHA3-512(pk)` owner binding, ML-DSA-87 over the
//! creation statement, `creation_version <= protocol_version`, maturity) plus native asset only,
//! and payment-air's conservation AIR with no outputs and the public `D + fee` as the fee item.
//! The bond: opening codec, chain, `creation_version == protocol_version`, denomination,
//! activation and unlock equal to the public values, voting != owner binding, commitment equal
//! to the public bond commitment.
//!
//! Owner key binding ([`KeyMode`], as payment-air's): [`KeyMode::V1`] proves
//! `SHA3-512(pk)` with ExpandA in-circuit (the accept set of `check_transport_bond_create`);
//! [`KeyMode::D2`] proves the d2 binding `H(d2 domain, tr, C_A, C_T)` with the Poseidon2
//! commitments to the expanded matrix and to `t1` (payment-air DESIGN 10), the binding a
//! version 3 capability carries under a `pa2-d2...` payment suite. The mode is the key set's
//! (manifest line `binding d2`, [`crate::suite`]); the bond itself keeps the v1 binding (its
//! owner binding is the stake relation's own and the exit program proves it).
//!
//! Transport-only checks done by the prover, not in-circuit: each input's recipient capability
//! re-opens its opening (`NoteOpening::recover_recipient`). The capability is not part of the
//! statement and adds nothing to soundness: the opening is bound by its commitment (tree leaf),
//! its owner binding by the in-circuit key binding and its nullifier binding by the in-circuit
//! secret binding.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{proof::Proof, AirRef};
pub use payment_air::payment::KeyMode;
use payment_air::{
    checks::{build_checks, opening, record, register_checks_v, ChecksSpec},
    d2air::D2_STAGE,
    merkle::{DIG, INDEX_BITS},
    mldsa::{D2Key, D2_BINDING_DOMAIN, PK_BYTES, SIG_BYTES},
    mldsa_air::{add_mldsa_program, build_d2_commit_air, build_mldsa_airs, MldsaIn, MldsaNative, MldsaObjs, NTT_OUT, SIGNATURE_CONTEXT},
    mldsa_v1key::{add_v1_key_program, build_v1_key_airs, V1KeyObjs},
    ntt::{ntt_air, range_bus, ModParams, Q_DSA},
    program::{build, evaluate, Native, ObjId, Program, Seg, Witness},
    programs::{MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN, ORIGIN_NODE_DOMAIN},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    verifier::{zero_witness, ExpectedStatement, ShapeVerifier, VerifyError},
    F, SC,
};
use z0_relation::{NoteOpening, NullifierSecret, RecipientCapability, RecoveryContext, NATIVE_ASSET_ID};
use z0_stake::{BondCreateStatement, TransportBondCreateContext, StakeParams, MAX_BOND_INPUTS, OPEN_TERM_EPOCHS, TERM_MENU_EPOCHS};

use crate::{
    airs::{loc, StakeChecks},
    attest::BuiltStake,
    exit::bond_opening_checks,
    layout::{self, bond, hash_fields, Rd},
};

pub const DEPTH: usize = 32;
const COMMITMENT_V2: &[u8] = b"z0.relation.note-commitment.v2";
const COMMITMENT_V3: &[u8] = b"z0.relation.note-commitment.v3";
/// Note versions of the input openings: 2 (`note-opening.v2`, 410 bytes) or 3 (`note-opening.v3`,
/// 418 bytes: the same fields, then the subaddress tag). The nullifier and binding domains are
/// the same in both (payment-air DESIGN 19).
pub const NOTE_V2: u16 = 2;
pub const NOTE_V3: u16 = 3;

pub(crate) fn commitment_domain(note_version: u16) -> &'static [u8] {
    if note_version == NOTE_V3 {
        COMMITMENT_V3
    } else {
        COMMITMENT_V2
    }
}
const SECRET_V2: &[u8] = b"z0.relation.nullifier-secret-binding.v2";
const NULLIFIER_V2: &[u8] = b"z0.relation.note-nullifier.v2";

// ------------------------------------------------------------------------------------------
// input

#[derive(Clone)]
pub struct CreateInput {
    pub opening: Vec<u8>,
    pub capability: Vec<u8>,
    pub secret: [u8; 32],
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub record: Vec<u8>,
    pub origin_index: u64,
    pub origin_siblings: Vec<[u8; 64]>,
}

#[derive(Clone)]
pub struct CreateFields {
    pub statement: Vec<u8>,
    pub context: TransportBondCreateContext,
    pub inputs: Vec<CreateInput>,
    pub bond: Vec<u8>,
}

pub fn parse_create_input(bytes: &[u8]) -> Option<CreateFields> {
    let mut r = Rd(bytes);
    r.header(layout::BOND_CREATE_INPUT_DOMAIN)?;
    let statement = r.field()?.to_vec();
    let context = TransportBondCreateContext {
        chain_id: r.fixed()?,
        protocol_version: r.u32()?,
        validation_tag: r.fixed()?,
        anchor: r.fixed()?,
        origin_count: r.u64()?,
        origin_root: r.fixed()?,
        parent_height: r.u64()?,
    };
    let n = r.u32()? as usize;
    if !(1..=MAX_BOND_INPUTS).contains(&n) {
        return None;
    }
    let mut inputs = vec![];
    for _ in 0..n {
        let opening = r.field()?.to_vec();
        let capability = r.field()?.to_vec();
        let secret = r.fixed()?;
        let (index, siblings) = r.path(DEPTH)?;
        let pk = r.field()?.to_vec();
        let sig = r.field()?.to_vec();
        let record = r.field()?.to_vec();
        let origin_index = r.u64()?;
        let os = r.field()?;
        if os.len() != 64 * DEPTH || origin_index >> DEPTH != 0 {
            return None;
        }
        let origin_siblings = os.chunks(64).map(|c| c.try_into().unwrap()).collect();
        if (opening.len() != opening::LEN && opening.len() != opening::LEN_V3) || pk.len() != PK_BYTES || sig.len() != SIG_BYTES || record.len() != record::LEN {
            return None;
        }
        inputs.push(CreateInput { opening, capability, secret, index, siblings, pk, sig, record, origin_index, origin_siblings });
    }
    let bond = r.field()?.to_vec();
    if !r.done() || bond.len() != bond::LEN {
        return None;
    }
    Some(CreateFields { statement, context, inputs, bond })
}

pub fn encode_create_input(f: &CreateFields) -> Vec<u8> {
    let mut o = vec![];
    let put = layout::frame;
    put(&mut o, layout::BOND_CREATE_INPUT_DOMAIN);
    put(&mut o, &layout::TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes());
    put(&mut o, &f.statement);
    let c = &f.context;
    put(&mut o, &c.chain_id);
    put(&mut o, &c.protocol_version.to_be_bytes());
    put(&mut o, &c.validation_tag);
    put(&mut o, &c.anchor);
    put(&mut o, &c.origin_count.to_be_bytes());
    put(&mut o, &c.origin_root);
    put(&mut o, &c.parent_height.to_be_bytes());
    put(&mut o, &(f.inputs.len() as u32).to_be_bytes());
    for i in &f.inputs {
        put(&mut o, &i.opening);
        put(&mut o, &i.capability);
        put(&mut o, &i.secret);
        put(&mut o, &i.index.to_be_bytes());
        put(&mut o, &i.siblings.concat());
        put(&mut o, &i.pk);
        put(&mut o, &i.sig);
        put(&mut o, &i.record);
        put(&mut o, &i.origin_index.to_be_bytes());
        put(&mut o, &i.origin_siblings.concat());
    }
    put(&mut o, &f.bond);
    o
}

// ------------------------------------------------------------------------------------------
// public statement

#[derive(Clone, Debug)]
pub struct PublicCreate {
    pub n_in: usize,
    pub chain: [u8; 32],
    pub pv: [u8; 4],
    pub mprime: Vec<u8>,
    pub anchor: [u8; 64],
    pub nullifiers: Vec<[u8; 64]>,
    pub bond_commitment: [u8; 64],
    pub denomination: [u8; 8],
    pub activation: [u8; 8],
    pub unlock: [u8; 8],
    pub total: [u8; 8],
    pub origin_root: [u8; 64],
    pub t0: [u8; 8],
    pub t1: [u8; 8],
    pub t1v: u8,
    pub origin_count: u64,
}

pub fn public_create(statement_bytes: &[u8], ctx: &TransportBondCreateContext) -> Result<PublicCreate, String> {
    public_create_with(statement_bytes, ctx, &StakeParams::DEV)
}

/// The public part of `check_transport_bond_create_with` under relation parameters `params`: the
/// creation epoch is `(p + 1) / epoch_blocks` and the reward maturity threshold is
/// `t1 = p + 1 - reward_maturity_blocks`. Neither constant is in the AIRs (both enter as
/// public values computed here), so one key set serves every parameter set and the suite
/// manifest fixes which one a key directory is for.
pub fn public_create_with(statement_bytes: &[u8], ctx: &TransportBondCreateContext, params: &StakeParams) -> Result<PublicCreate, String> {
    if !params.is_valid() {
        return Err("invalid stake relation parameters".into());
    }
    let st = BondCreateStatement::from_bytes(statement_bytes).map_err(|e| format!("statement: {e:?}"))?;
    if st.canonical_bytes().map_err(|e| format!("{e:?}"))?.as_slice() != statement_bytes {
        return Err("statement not canonical".into());
    }
    if st.chain_id != ctx.chain_id || st.protocol_version != ctx.protocol_version || st.validation_tag != ctx.validation_tag {
        return Err("statement does not match the context".into());
    }
    if st.anchor != ctx.anchor {
        return Err("anchor not accepted".into());
    }
    let epoch = ctx.parent_height.checked_add(1).map(|h| params.epoch_of(h)).ok_or("height exhausted")?;
    if st.creation_epoch != epoch {
        return Err("wrong creation epoch".into());
    }
    let n = st.input_nullifiers.len();
    for a in 0..n {
        for b in a + 1..n {
            if st.input_nullifiers[a] == st.input_nullifiers[b] {
                return Err("duplicate nullifier".into());
            }
        }
    }
    if !params.is_denomination(st.denomination) {
        return Err("denomination not in the menu".into());
    }
    // Stake statement v3 (note version 3): open-ended bonds only, term 0 and the public unlock
    // u64::MAX (the AIR is unchanged: it binds the opening's unlock to the public value).
    let term_ok = if params.open_bonds() { st.term_epochs == OPEN_TERM_EPOCHS } else { TERM_MENU_EPOCHS.contains(&st.term_epochs) };
    if !term_ok {
        return Err("term not in the menu".into());
    }
    let activation = st.activation_epoch(params).map_err(|e| format!("{e:?}"))?;
    let unlock = st.unlock_epoch(params).map_err(|e| format!("{e:?}"))?;
    let total = st.denomination.checked_add(st.native_fee).map_err(|_| "D + fee overflows")?;
    if ctx.origin_count > 1u64 << INDEX_BITS {
        return Err("origin count above capacity".into());
    }
    let ctx_auth = st.authorization_context().map_err(|e| format!("{e:?}"))?;
    let msg = st.authorization_message().map_err(|e| format!("{e:?}"))?;
    let t1 = ctx.parent_height.checked_add(1).and_then(|c| c.checked_sub(params.reward_maturity_blocks));
    Ok(PublicCreate {
        n_in: n,
        chain: st.chain_id,
        pv: st.protocol_version.to_be_bytes(),
        mprime: layout::mprime(&ctx_auth, &msg),
        anchor: st.anchor,
        nullifiers: st.input_nullifiers.clone(),
        bond_commitment: st.bond_commitment,
        denomination: st.denomination.atomic().to_be_bytes(),
        activation: activation.to_be_bytes(),
        unlock: unlock.to_be_bytes(),
        total: total.atomic().to_be_bytes(),
        origin_root: ctx.origin_root,
        t0: ctx.parent_height.to_be_bytes(),
        t1: t1.unwrap_or(0).to_be_bytes(),
        t1v: t1.is_some() as u8,
        origin_count: ctx.origin_count,
    })
}

// ------------------------------------------------------------------------------------------
// program

#[derive(Clone, Debug)]
pub struct CreateInIds {
    pub nullifier: ObjId,
    pub op: ObjId,
    pub secret: ObjId,
    pub sibs: Vec<ObjId>,
    pub pk: ObjId,
    pub sig: ObjId,
    pub record: ObjId,
    pub osibs: Vec<ObjId>,
    /// [`KeyMode::V1`]: the in-circuit `SHA3-512(pk)` key program (`pk` is its input).
    pub v1: Option<V1KeyObjs>,
    /// [`KeyMode::D2`]: `tr` (witness) and the commitments `C_A`, `C_T` (from the d2 commit AIR).
    pub tr_d2: ObjId,
    pub ca: ObjId,
    pub ct_d2: ObjId,
    pub dsa: MldsaObjs,
}

#[derive(Clone, Debug)]
pub struct CreateIds {
    pub n_in: usize,
    /// The note version of the inputs this program takes (2 or 3).
    pub note_version: u16,
    /// The owner key binding of the inputs this program proves.
    pub key_mode: KeyMode,
    pub chain: ObjId,
    pub pv: ObjId,
    pub mprime: ObjId,
    pub anchor: ObjId,
    pub bond_commitment: ObjId,
    pub denomination: ObjId,
    pub activation: ObjId,
    pub unlock: ObjId,
    pub total: ObjId,
    pub oroot: ObjId,
    pub t0: ObjId,
    pub t1: ObjId,
    pub t1v: ObjId,
    pub ins: Vec<CreateInIds>,
    pub bond: ObjId,
    pub checks: ChecksSpec,
    pub stake: StakeChecks,
}

/// The bond creation program for `n_in` version 2 inputs.
pub fn create_program(n_in: usize) -> (Program, CreateIds) {
    create_program_v(n_in, NOTE_V2)
}

/// The bond creation program for `n_in` inputs of `note_version` ([`NOTE_V2`] or [`NOTE_V3`];
/// anything else panics). Version 2 is the program of [`create_program`], unchanged. Version 3
/// differs in the opening length, the opening and commitment domains, the encoding version and
/// the note version the origin record must name; every check reads the same offsets.
pub fn create_program_v(n_in: usize, note_version: u16) -> (Program, CreateIds) {
    create_program_m(n_in, note_version, KeyMode::V1)
}

/// [`create_program_v`] with the inputs' owner key binding `mode`. [`KeyMode::V1`] is the
/// program of [`create_program_v`], unchanged; [`KeyMode::D2`] replaces each input's key program
/// by the d2 binding (as payment-air's input program in d2 key mode). Stake suites have no
/// [`KeyMode::D2N`] keys: it panics.
pub fn create_program_m(n_in: usize, note_version: u16, mode: KeyMode) -> (Program, CreateIds) {
    assert!(note_version == NOTE_V2 || note_version == NOTE_V3, "note version {note_version}");
    assert!(!matches!(mode, KeyMode::D2N | KeyMode::D2G | KeyMode::D2W), "stake suites have v1 and d2 keys only");
    let mut p = Program::new();
    let chain = p.public(32);
    let pv = p.public(4);
    let mprime = p.public(layout::MPRIME_LEN);
    let anchor = p.public(64);
    let nullifiers: Vec<ObjId> = (0..n_in).map(|_| p.public(64)).collect();
    let bond_commitment = p.public(64);
    let denomination = p.public(8);
    let activation = p.public(8);
    let unlock = p.public(8);
    let total = p.public(8);
    let oroot = p.public(64);
    let (t0, t1, t1v) = (p.public(8), p.public(8), p.public(1));

    let mut ins = vec![];
    for u in 0..n_in {
        let op = p.blob(opening::len(note_version));
        let secret = p.blob(32);
        let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
        let sig = p.blob(SIG_BYTES);
        let rec = p.blob(record::LEN);
        let osibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
        let (pk, tr_d2, ca, ct_d2) = match mode {
            KeyMode::V1 => (p.blob(PK_BYTES), 0, 0, 0),
            KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => (0, p.blob(64), p.external(64), p.external(64)),
        };
        p.assert_const(op, opening::ASSET, &NATIVE_ASSET_ID);
        let s = p.framed(commitment_domain(note_version), &[p.whole(op)]);
        let commit = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(op, opening::CHAIN, chain, 0, 32);
        let s = p.framed(SECRET_V2, &[p.whole(chain), p.whole(secret)]);
        let nfb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(nfb, 0, op, opening::NF_BINDING, 64);
        let s = p.framed(NULLIFIER_V2, &[p.whole(chain), p.whole(secret), Seg::Obj(commit, 0, 64)]);
        let nul = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(nul, 0, nullifiers[u], 0, 64);
        let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(commit, 0, 64)]);
        let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        for (level, &sib) in sibs.iter().enumerate() {
            let node = p.merkle_level(cur, sib, level as u32, false);
            let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
            cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        }
        p.assert_eq(cur, 0, anchor, 0, 64);
        p.assert_eq(rec, record::CHAIN, chain, 0, 32);
        p.assert_eq(rec, record::NOTE, commit, 0, 64);
        p.assert_const(rec, record::NOTE_VERSION, &note_version.to_be_bytes());
        p.assert_eq(rec, record::PROTOCOL, op, opening::CREATION_VERSION, 4);
        let mut ocur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![p.whole(rec)], 1);
        for (level, &osib) in osibs.iter().enumerate() {
            let node = p.merkle_level(ocur, osib, (INDEX_BITS * u + level) as u32, true);
            let s = p.framed(
                ORIGIN_NODE_DOMAIN,
                &[
                    Seg::Const(1u16.to_be_bytes().to_vec()),
                    p.whole(chain),
                    Seg::Const((level as u16).to_be_bytes().to_vec()),
                    Seg::Obj(node, 0, DIG),
                    Seg::Obj(node, DIG, DIG),
                ],
            );
            ocur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        }
        p.assert_eq(ocur, 0, oroot, 0, 64);
        let (v1, tr) = match mode {
            KeyMode::V1 => {
                let v = add_v1_key_program(&mut p, pk);
                p.assert_eq(v.binding, 0, op, opening::OWNER_BINDING, 64);
                let tr = Seg::Obj(v.tr, 0, 64);
                (Some(v), tr)
            }
            KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => {
                let s = p.framed(D2_BINDING_DOMAIN, &[p.whole(tr_d2), p.whole(ca), p.whole(ct_d2)]);
                let b = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
                p.assert_eq(b, 0, op, opening::OWNER_BINDING, 64);
                (None, p.whole(tr_d2))
            }
        };
        let mseg = p.whole(mprime);
        let dsa = add_mldsa_program(&mut p, sig, tr, SIGNATURE_CONTEXT, vec![mseg]);
        ins.push(CreateInIds { nullifier: nullifiers[u], op, secret, sibs, pk, sig, record: rec, osibs, v1, tr_d2, ca, ct_d2, dsa });
    }
    p.index_cmp = true;

    // the bond
    let bond_o = p.blob(bond::LEN);
    let bc = bond_opening_checks(&mut p, bond_o, chain, (denomination, 0));
    p.assert_eq(bc, 0, bond_commitment, 0, 64);
    p.assert_eq(bond_o, bond::CREATION_VERSION, pv, 0, 4);
    p.assert_eq(bond_o, bond::ACTIVATION, activation, 0, 8);
    p.assert_eq(bond_o, bond::UNLOCK, unlock, 0, 8);

    let checks = ChecksSpec {
        inputs: ins.iter().map(|i| i.op).collect(),
        outputs: vec![],
        records: ins.iter().map(|i| i.record).collect(),
        protocol_version: (pv, 0),
        fee: (total, 0),
        t0: (t0, 0),
        t1: (t1, 0),
        t1v: (t1v, 0),
    };
    register_checks_v(&mut p, &checks, note_version);
    let stake = StakeChecks { cmps: vec![], neqs: vec![(loc(bond_o, bond::VOTING_BINDING), loc(bond_o, bond::OWNER_BINDING))], tag: None };
    stake.register(&mut p);
    let ids = CreateIds { n_in, note_version, key_mode: mode, chain, pv, mprime, anchor, bond_commitment, denomination, activation, unlock, total, oroot, t0, t1, t1v, ins, bond: bond_o, checks, stake };
    (p, ids)
}

pub fn expected_statement(ids: &CreateIds, pubs: &PublicCreate) -> ExpectedStatement {
    let mut s = ExpectedStatement::default();
    let mut put = |o: ObjId, v: &[u8]| {
        s.public.insert(o, v.to_vec());
    };
    put(ids.chain, &pubs.chain);
    put(ids.pv, &pubs.pv);
    put(ids.mprime, &pubs.mprime);
    put(ids.anchor, &pubs.anchor);
    for (i, n) in ids.ins.iter().zip(&pubs.nullifiers) {
        put(i.nullifier, n);
    }
    put(ids.bond_commitment, &pubs.bond_commitment);
    put(ids.denomination, &pubs.denomination);
    put(ids.activation, &pubs.activation);
    put(ids.unlock, &pubs.unlock);
    put(ids.total, &pubs.total);
    put(ids.oroot, &pubs.origin_root);
    put(ids.t0, &pubs.t0);
    put(ids.t1, &pubs.t1);
    put(ids.t1v, &[pubs.t1v]);
    s.count = Some(pubs.origin_count);
    s
}

/// The transport-only capability check of `read_ordinary_input` (prover side, see module docs).
/// The opening's length decides its version, as there.
fn capability_reopens(i: &CreateInput, chain: [u8; 32]) -> Result<(), String> {
    let note_version = if i.opening.len() == opening::LEN_V3 { NOTE_V3 } else { NOTE_V2 };
    let creation_version = u32::from_be_bytes(i.opening[opening::CREATION_VERSION..opening::CREATION_VERSION + 4].try_into().unwrap());
    let opening_chain: [u8; 32] = i.opening[opening::CHAIN..opening::CHAIN + 32].try_into().unwrap();
    let cap = RecipientCapability::from_bytes(&i.capability, opening_chain).map_err(|e| format!("capability: {e:?}"))?;
    let ctx = RecoveryContext { chain_id: opening_chain, creation_version, expected_commitment: hash_fields(commitment_domain(note_version), &[&i.opening]) };
    let note = NoteOpening::recover_recipient(&i.opening, &ctx, &cap, &NullifierSecret::from_bytes(i.secret)).map_err(|e| format!("opening: {e:?}"))?;
    let ordinary = if note_version == NOTE_V3 {
        note.encoding_version() == NOTE_V3 && i.opening[opening::POLICY] == 0
    } else {
        note.ordinary_recipient_source().is_ok()
    };
    if !ordinary {
        return Err("not an ordinary input".into());
    }
    let _ = chain;
    Ok(())
}

pub fn build_create(f: &CreateFields, expected: &TransportBondCreateContext) -> Result<BuiltStake<CreateIds>, String> {
    build_create_with(f, expected, &StakeParams::DEV)
}

/// [`build_create`] under relation parameters `params`.
pub fn build_create_with(f: &CreateFields, expected: &TransportBondCreateContext, params: &StakeParams) -> Result<BuiltStake<CreateIds>, String> {
    build_create_m(f, expected, params, KeyMode::V1)
}

/// [`build_create_with`] for the inputs' owner key binding `mode` (the key set's).
pub fn build_create_m(f: &CreateFields, expected: &TransportBondCreateContext, params: &StakeParams, mode: KeyMode) -> Result<BuiltStake<CreateIds>, String> {
    if f.context != *expected {
        return Err("carried context differs from the expected context".into());
    }
    let pubs = public_create_with(&f.statement, expected, params)?;
    if pubs.n_in != f.inputs.len() {
        return Err("input count differs from the statement".into());
    }
    for i in &f.inputs {
        if i.opening.len() != opening::len(params.note_version) {
            return Err(format!("an input is not a version {} note", params.note_version));
        }
        capability_reopens(i, pubs.chain)?;
    }
    let (p, ids) = create_program_m(pubs.n_in, params.note_version, mode);
    let keys: Vec<D2Key> = f.inputs.iter().map(|i| D2Key::from_pk(&i.pk)).collect();
    let nats: Vec<MldsaNative> = f.inputs.iter().zip(&keys).map(|(i, k)| MldsaNative::new(&k.a_hat, &k.t1_2d_hat, &i.sig)).collect();
    let mut w = Witness::default();
    for (o, v) in expected_statement(&ids, &pubs).public {
        w.bytes.insert(o, v);
    }
    let mut bits = vec![];
    for (((ii, fi), nat), key) in ids.ins.iter().zip(&f.inputs).zip(&nats).zip(&keys) {
        w.bytes.insert(ii.op, fi.opening.clone());
        w.bytes.insert(ii.secret, fi.secret.to_vec());
        for l in 0..DEPTH {
            w.bytes.insert(ii.sibs[l], fi.siblings[l].to_vec());
            w.bytes.insert(ii.osibs[l], fi.origin_siblings[l].to_vec());
        }
        w.bytes.insert(ii.sig, fi.sig.clone());
        w.bytes.insert(ii.record, fi.record.clone());
        match mode {
            KeyMode::V1 => {
                w.bytes.insert(ii.pk, fi.pk.clone());
            }
            KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => {
                w.bytes.insert(ii.tr_d2, key.tr.to_vec());
                w.bytes.insert(ii.ca, key.commit_a().to_vec());
                w.bytes.insert(ii.ct_d2, key.commit_t().to_vec());
            }
        }
        w.bytes.insert(ii.dsa.w1e, nat.w1e.clone());
        bits.extend((0..DEPTH).map(|l| (fi.index >> l) & 1 == 1));
        bits.extend((0..DEPTH).map(|l| (fi.origin_index >> l) & 1 == 1));
    }
    w.bytes.insert(ids.bond, f.bond.clone());
    w.bits = bits;
    w.count = Some(pubs.origin_count);
    let nv = evaluate(&p, &w);
    Ok(assemble(p, ids, &nv, mode, &keys, &nats))
}

/// The AIRs of the bond creation program for `n_in` inputs of `note_version` under `mode`,
/// without a witness, in key order; a verifier rebuilds the preprocessed commitment of the key
/// from them.
pub fn setup_airs(n_in: usize, note_version: u16, mode: KeyMode) -> Vec<AirRef<SC>> {
    let (p, ids) = create_program_m(n_in, note_version, mode);
    let nv = evaluate(&p, &zero_witness(&p));
    let keys = vec![D2Key::from_pk(&[0; PK_BYTES]); n_in];
    let nats: Vec<MldsaNative> = keys.iter().map(|k| MldsaNative::new(&k.a_hat, &k.t1_2d_hat, &[0; SIG_BYTES])).collect();
    assemble(p, ids, &nv, mode, &keys, &nats).airs
}

fn assemble(p: Program, ids: CreateIds, nv: &Native, mode: KeyMode, keys: &[D2Key], nats: &[MldsaNative]) -> BuiltStake<CreateIds> {
    let built = build(&p, nv);
    let n_program_airs = built.airs.len();
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (mut airs, mut traces) = (built.airs, built.traces);
    let mut dsa_trs = vec![];
    let t_stage = match mode {
        KeyMode::V1 => {
            let v1s: Vec<(usize, &V1KeyObjs)> = ids.ins.iter().enumerate().map(|(u, i)| (u, i.v1.as_ref().expect("v1 key program"))).collect();
            let (a, t, trs) = build_v1_key_airs(&v1s, &nv.vals, &rc);
            airs.extend(a);
            traces.extend(t);
            dsa_trs.extend(trs);
            NTT_OUT
        }
        KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => {
            let ks: Vec<_> = ids.ins.iter().zip(keys).enumerate().map(|(u, (i, k))| (u, k, i.ca, i.ct_d2)).collect();
            let (a, t) = build_d2_commit_air(&ks, &mult, &rc);
            airs.push(Arc::new(a));
            traces.push((t, vec![]));
            D2_STAGE
        }
    };
    let streams: Vec<Vec<u8>> = ids.ins.iter().map(|i| nv.vals[i.dsa.stream as usize].clone()).collect();
    let dins: Vec<MldsaIn<'_>> = (0..ids.n_in)
        .map(|u| MldsaIn { u, objs: &ids.ins[u].dsa, nat: &nats[u], a_hat: &keys[u].a_hat, t1_2d_hat: &keys[u].t1_2d_hat, stream: &streams[u] })
        .collect();
    let (a, t, trs) = build_mldsa_airs(&dins, &mult, &rc, t_stage, false);
    airs.extend(a);
    traces.extend(t);
    dsa_trs.extend(trs);
    let (a, t) = build_checks(&ids.checks, &nv.vals, &rc);
    airs.extend(a);
    traces.extend(t);
    let (a, t) = ids.stake.build(&nv.vals, &rc);
    airs.extend(a);
    traces.extend(t);
    let (na, nt) = ntt_air(ModParams { q: Q_DSA }, &dsa_trs, &rc);
    airs.push(Arc::new(na));
    traces.push((nt, vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    BuiltStake { program: p, ids, airs, traces, n_program_airs }
}

pub struct CreateVerifier {
    pub inner: ShapeVerifier,
    pub ids: CreateIds,
    /// The relation parameters this verifier enforces (fixed per key set).
    pub params: StakeParams,
}

impl CreateVerifier {
    pub fn new(engine: payment_air::Engine, setup: &BuiltStake<CreateIds>) -> Self {
        let extra = setup.airs[setup.n_program_airs..].to_vec();
        let params = StakeParams::DEV.with_note_version(setup.ids.note_version);
        let inner = ShapeVerifier::new(engine, setup.program.clone(), extra)
            .with_prep(&setup.airs)
            .expect("the setup build's preprocessed commitment is its key's");
        Self { inner, ids: setup.ids.clone(), params }
    }

    pub fn verify(&self, proof: &Proof<SC>, statement_bytes: &[u8], ctx: &TransportBondCreateContext) -> Result<(), VerifyError> {
        self.inner.verify(proof, &self.expected(statement_bytes, ctx)?)
    }

    /// [`Self::verify`] for proof bytes off the wire.
    pub fn verify_bytes(&self, proof: &[u8], statement_bytes: &[u8], ctx: &TransportBondCreateContext) -> Result<(), VerifyError> {
        self.verify_bytes_with(proof, statement_bytes, ctx, self.inner.prep.as_ref())
    }

    /// [`Self::verify_bytes`] against the preprocessed tree `prep`.
    pub fn verify_bytes_with(
        &self,
        proof: &[u8],
        statement_bytes: &[u8],
        ctx: &TransportBondCreateContext,
        prep: Option<&payment_air::wire::Prep>,
    ) -> Result<(), VerifyError> {
        self.inner.verify_bytes_with(proof, &self.expected(statement_bytes, ctx)?, prep)
    }

    /// The statement a proof of `statement_bytes` against `ctx` must carry.
    pub fn expected(&self, statement_bytes: &[u8], ctx: &TransportBondCreateContext) -> Result<ExpectedStatement, VerifyError> {
        let pubs = public_create_with(statement_bytes, ctx, &self.params).map_err(VerifyError::Statement)?;
        if pubs.n_in != self.ids.n_in {
            return Err(VerifyError::Statement("input count differs from the verifier's".into()));
        }
        if self.params.note_version != self.ids.note_version {
            return Err(VerifyError::Statement("note version differs from the verifier's program".into()));
        }
        Ok(expected_statement(&self.ids, &pubs))
    }
}
