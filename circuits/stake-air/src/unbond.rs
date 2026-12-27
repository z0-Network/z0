//! Unbond request of an open-ended bond (stake statement v3) as one proof: about the exit
//! program without its nullifier and output.
//!
//! In the circuit, over the hidden bond:
//!
//! * the bond opening decodes (constants), its chain and denomination are public ones,
//!   `creation_version <= protocol_version`, its unlock is `u64::MAX` (an open-ended bond),
//!   `activation <= leave_epoch` (public) and voting != owner binding;
//! * the bond commitment is a depth-32 leaf under the public anchor;
//! * `H(stake-secret-binding, chain, k)` is the opening's stake binding, `k < p`, and the public
//!   end tag is `H(exit-tag, chain, k)` (the exit tag the bond's exit names again);
//! * `SHA3-512(owner pk)` is the owner binding; ML-DSA-87 verification of the OWNER's signature
//!   over the request statement (v1 keys): a stolen voting key cannot unstake.
//!
//! The verifier checks natively: statement framing and canonicity, context equality, the request
//! epoch derived from the parent height, `request + 1 <= leave_epoch <= request + 3`, the v3
//! denomination menu, and rebuilds M' and every public value. Freshness (one request per tag,
//! slashed tags) is a ledger rule.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{proof::Proof, AirRef};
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
    SC,
};
use z0_stake::{leave_epoch_in_range, StakeParams, TransportUnbondContext, UnbondStatement};

use crate::{
    airs::{loc, Cmp, StakeChecks},
    attest::BuiltStake,
    exit::bond_opening_checks,
    field::Fe,
    layout::{self, bond, Rd},
};

pub const DEPTH: usize = 32;

// ------------------------------------------------------------------------------------------
// input

#[derive(Clone)]
pub struct UnbondFields {
    pub statement: Vec<u8>,
    pub context: TransportUnbondContext,
    pub bond: Vec<u8>,
    pub k: [u8; 32],
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_unbond_input(bytes: &[u8]) -> Option<UnbondFields> {
    let mut r = Rd(bytes);
    r.header(layout::UNBOND_INPUT_DOMAIN)?;
    let statement = r.field()?.to_vec();
    let context = TransportUnbondContext {
        chain_id: r.fixed()?,
        protocol_version: r.u32()?,
        validation_tag: r.fixed()?,
        anchor: r.fixed()?,
        parent_height: r.u64()?,
    };
    let bond = r.field()?.to_vec();
    let k = r.fixed()?;
    let (index, siblings) = r.path(DEPTH)?;
    let pk = r.field()?.to_vec();
    let sig = r.field()?.to_vec();
    if !r.done() || bond.len() != bond::LEN || pk.len() != PK_BYTES || sig.len() != SIG_BYTES {
        return None;
    }
    Some(UnbondFields { statement, context, bond, k, index, siblings, pk, sig })
}

pub fn encode_unbond_input(f: &UnbondFields) -> Vec<u8> {
    let mut o = vec![];
    let put = layout::frame;
    put(&mut o, layout::UNBOND_INPUT_DOMAIN);
    put(&mut o, &layout::TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes());
    put(&mut o, &f.statement);
    let c = &f.context;
    put(&mut o, &c.chain_id);
    put(&mut o, &c.protocol_version.to_be_bytes());
    put(&mut o, &c.validation_tag);
    put(&mut o, &c.anchor);
    put(&mut o, &c.parent_height.to_be_bytes());
    put(&mut o, &f.bond);
    put(&mut o, &f.k);
    put(&mut o, &f.index.to_be_bytes());
    put(&mut o, &f.siblings.concat());
    put(&mut o, &f.pk);
    put(&mut o, &f.sig);
    o
}

// ------------------------------------------------------------------------------------------
// public statement

#[derive(Clone, Debug)]
pub struct PublicUnbond {
    pub chain: [u8; 32],
    pub pv: [u8; 4],
    pub mprime: Vec<u8>,
    pub anchor: [u8; 64],
    pub end_tag: [u8; 64],
    pub denomination: [u8; 8],
    pub leave_epoch: [u8; 8],
}

/// The public part of `check_transport_unbond` under relation parameters `params` (which must
/// have open-ended bonds): the request epoch is `(p + 1) / epoch_blocks`.
pub fn public_unbond_with(statement_bytes: &[u8], ctx: &TransportUnbondContext, params: &StakeParams) -> Result<PublicUnbond, String> {
    if !params.is_valid() {
        return Err("invalid stake relation parameters".into());
    }
    if !params.open_bonds() {
        return Err("no open-ended bonds under these relation parameters".into());
    }
    let st = UnbondStatement::from_bytes(statement_bytes).map_err(|e| format!("statement: {e:?}"))?;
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
    if st.request_epoch != epoch || !leave_epoch_in_range(params, epoch, st.leave_epoch) {
        return Err("wrong request epoch".into());
    }
    if !params.is_denomination(st.denomination) {
        return Err("denomination not in the menu".into());
    }
    let ctx_auth = st.authorization_context().map_err(|e| format!("{e:?}"))?;
    let msg = st.authorization_message().map_err(|e| format!("{e:?}"))?;
    Ok(PublicUnbond {
        chain: st.chain_id,
        pv: st.protocol_version.to_be_bytes(),
        mprime: layout::mprime(&ctx_auth, &msg),
        anchor: st.anchor,
        end_tag: st.end_tag,
        denomination: st.denomination.atomic().to_be_bytes(),
        leave_epoch: st.leave_epoch.to_be_bytes(),
    })
}

// ------------------------------------------------------------------------------------------
// program

#[derive(Clone, Debug)]
pub struct UnbondIds {
    pub chain: ObjId,
    pub pv: ObjId,
    pub mprime: ObjId,
    pub anchor: ObjId,
    pub end_tag: ObjId,
    pub denomination: ObjId,
    pub leave_epoch: ObjId,
    pub bond: ObjId,
    pub k: ObjId,
    pub pm1: ObjId,
    pub sibs: Vec<ObjId>,
    pub pk: ObjId,
    pub sig: ObjId,
    pub v1: V1KeyObjs,
    pub dsa: MldsaObjs,
    pub checks: StakeChecks,
}

/// The fixed unbond request program (one bond, depth-32 membership, v1 owner key).
pub fn unbond_program() -> (Program, UnbondIds) {
    let mut p = Program::new();
    let chain = p.public(32);
    let pv = p.public(4);
    let mprime = p.public(layout::MPRIME_LEN);
    let anchor = p.public(64);
    let end_tag = p.public(64);
    let denomination = p.public(8);
    let leave_epoch = p.public(8);

    let bond_o = p.blob(bond::LEN);
    let k = p.blob(32);
    let pm1 = p.blob(32);
    p.assert_const(pm1, 0, &Fe::p_minus_1_bytes());
    let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
    let pk = p.blob(PK_BYTES);
    let sig = p.blob(SIG_BYTES);

    let commit = bond_opening_checks(&mut p, bond_o, chain, (denomination, 0));
    // an open-ended bond: no unlock epoch
    p.assert_const(bond_o, bond::UNLOCK, &u64::MAX.to_be_bytes());
    let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(commit, 0, 64)]);
    let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    for (level, &sib) in sibs.iter().enumerate() {
        let node = p.merkle_level(cur, sib, level as u32, false);
        let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
        cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    }
    p.assert_eq(cur, 0, anchor, 0, 64);
    // stake secret and end tag
    let s = p.framed(layout::STAKE_SECRET_BINDING_DOMAIN, &[p.whole(chain), p.whole(k)]);
    let ssb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(ssb, 0, bond_o, bond::STAKE_BINDING, 64);
    let s = p.framed(layout::EXIT_TAG_DOMAIN, &[p.whole(chain), p.whole(k)]);
    let et = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(et, 0, end_tag, 0, 64);
    // owner key and signature
    let v1 = add_v1_key_program(&mut p, pk);
    p.assert_eq(v1.binding, 0, bond_o, bond::OWNER_BINDING, 64);
    let tr = Seg::Obj(v1.tr, 0, 64);
    let mseg = p.whole(mprime);
    let dsa = add_mldsa_program(&mut p, sig, tr, SIGNATURE_CONTEXT, vec![mseg]);
    let checks = StakeChecks {
        cmps: vec![
            Cmp { a: loc(bond_o, bond::CREATION_VERSION), b: loc(pv, 0), n: 4, strict: false },
            Cmp { a: loc(bond_o, bond::ACTIVATION), b: loc(leave_epoch, 0), n: 8, strict: false },
            Cmp { a: loc(k, 0), b: loc(pm1, 0), n: 32, strict: false },
        ],
        neqs: vec![(loc(bond_o, bond::VOTING_BINDING), loc(bond_o, bond::OWNER_BINDING))],
        tag: None,
    };
    checks.register(&mut p);
    let ids = UnbondIds { chain, pv, mprime, anchor, end_tag, denomination, leave_epoch, bond: bond_o, k, pm1, sibs, pk, sig, v1, dsa, checks };
    (p, ids)
}

pub fn expected_statement(ids: &UnbondIds, pubs: &PublicUnbond) -> ExpectedStatement {
    let mut s = ExpectedStatement::default();
    let mut put = |o: ObjId, v: &[u8]| {
        s.public.insert(o, v.to_vec());
    };
    put(ids.chain, &pubs.chain);
    put(ids.pv, &pubs.pv);
    put(ids.mprime, &pubs.mprime);
    put(ids.anchor, &pubs.anchor);
    put(ids.end_tag, &pubs.end_tag);
    put(ids.denomination, &pubs.denomination);
    put(ids.leave_epoch, &pubs.leave_epoch);
    s
}

/// Build the unbond request proof input under relation parameters `params`.
pub fn build_unbond_with(f: &UnbondFields, expected: &TransportUnbondContext, params: &StakeParams) -> Result<BuiltStake<UnbondIds>, String> {
    if f.context != *expected {
        return Err("carried context differs from the expected context".into());
    }
    let pubs = public_unbond_with(&f.statement, expected, params)?;
    let (p, ids) = unbond_program();
    let key = D2Key::from_pk(&f.pk);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &f.sig);
    let mut w = Witness::default();
    for (o, v) in expected_statement(&ids, &pubs).public {
        w.bytes.insert(o, v);
    }
    w.bytes.insert(ids.bond, f.bond.clone());
    w.bytes.insert(ids.k, f.k.to_vec());
    w.bytes.insert(ids.pm1, Fe::p_minus_1_bytes().to_vec());
    for (o, s) in ids.sibs.iter().zip(&f.siblings) {
        w.bytes.insert(*o, s.to_vec());
    }
    w.bytes.insert(ids.pk, f.pk.clone());
    w.bytes.insert(ids.sig, f.sig.clone());
    w.bytes.insert(ids.dsa.w1e, nat.w1e.clone());
    w.bits = (0..DEPTH).map(|l| (f.index >> l) & 1 == 1).collect();
    let nv = evaluate(&p, &w);
    Ok(assemble(p, ids, &nv, &key, &nat))
}

/// The AIRs of the unbond program without a witness, in key order; a verifier rebuilds the
/// preprocessed commitment of the key from them.
pub fn setup_airs() -> Vec<AirRef<SC>> {
    let (p, ids) = unbond_program();
    let nv = evaluate(&p, &zero_witness(&p));
    let key = D2Key::from_pk(&[0; PK_BYTES]);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &[0; SIG_BYTES]);
    assemble(p, ids, &nv, &key, &nat).airs
}

fn assemble(p: Program, ids: UnbondIds, nv: &Native, key: &D2Key, nat: &MldsaNative) -> BuiltStake<UnbondIds> {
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
    traces.push((rc.generate_trace::<payment_air::F>(), vec![]));
    airs.push(Arc::new(rc.air));
    BuiltStake { program: p, ids, airs, traces, n_program_airs }
}

pub struct UnbondVerifier {
    pub inner: ShapeVerifier,
    pub ids: UnbondIds,
    /// The relation parameters this verifier enforces (fixed per key set).
    pub params: StakeParams,
}

impl UnbondVerifier {
    pub fn verify(&self, proof: &Proof<SC>, statement_bytes: &[u8], ctx: &TransportUnbondContext) -> Result<(), VerifyError> {
        self.inner.verify(proof, &self.expected(statement_bytes, ctx)?)
    }

    /// [`Self::verify`] for proof bytes off the wire.
    pub fn verify_bytes(&self, proof: &[u8], statement_bytes: &[u8], ctx: &TransportUnbondContext) -> Result<(), VerifyError> {
        self.verify_bytes_with(proof, statement_bytes, ctx, self.inner.prep.as_ref())
    }

    /// [`Self::verify_bytes`] against the preprocessed tree `prep`.
    pub fn verify_bytes_with(
        &self,
        proof: &[u8],
        statement_bytes: &[u8],
        ctx: &TransportUnbondContext,
        prep: Option<&payment_air::wire::Prep>,
    ) -> Result<(), VerifyError> {
        self.inner.verify_bytes_with(proof, &self.expected(statement_bytes, ctx)?, prep)
    }

    /// The statement a proof of `statement_bytes` against `ctx` must carry.
    pub fn expected(&self, statement_bytes: &[u8], ctx: &TransportUnbondContext) -> Result<ExpectedStatement, VerifyError> {
        let pubs = public_unbond_with(statement_bytes, ctx, &self.params).map_err(VerifyError::Statement)?;
        Ok(expected_statement(&self.ids, &pubs))
    }
}
