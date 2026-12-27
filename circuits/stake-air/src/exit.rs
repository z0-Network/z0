//! Bond exit as one proof: the bond note returns to one ordinary RecipientV2 payment note of
//! `denomination - fee`, at an epoch `>= unlock + 7`.
//!
//! In the circuit, over the hidden bond and output:
//!
//! * the bond opening decodes (constants), its chain and denomination are public ones,
//!   `creation_version <= protocol_version`, `activation < unlock` and voting != owner binding
//!   (`check_shape` of the decoder), and `unlock <= exit_epoch - 7` (the verifier supplies
//!   `exit_epoch - 7`, refusing `exit_epoch < 7`, where no bond can exit);
//! * the bond commitment is a depth-32 leaf under the public anchor;
//! * `H(bond-nullifier-secret-binding, chain, s)` is the opening's nullifier binding and the
//!   public bond nullifier is `H(bond-nullifier, chain, s, commitment)`;
//! * `H(stake-secret-binding, chain, k)` is the opening's stake binding, `k < p`, and the
//!   public exit tag is `H(exit-tag, chain, k)`;
//! * `SHA3-512(owner pk)` is the owner binding; ML-DSA-87 verification of the owner's
//!   signature over the exit statement (v1 keys);
//! * the output note: payment-air's output program (commitment, chain, version, policy,
//!   native asset, the public amount, recipient key binding, ML-KEM-1024 encapsulation check,
//!   SHA3 KDF and AES-256-GCM equal to the public envelope).
//!
//! The verifier checks natively: statement framing and canonicity, context equality, the exit
//! epoch derived from the parent height, the denomination menu, `amount = D - fee > 0`, the
//! envelope shape, and rebuilds M', the output encryption context and every public value.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{proof::Proof, AirRef};
use payment_air::{
    aes_air::{build_gcm_airs, register_gcm_lookups, GcmSpec},
    checks::opening,
    kem::Encaps,
    kem_air::{add_kem_hashes, build_kem_airs, KemObjs, KemOut},
    merkle::DIG,
    mldsa::{D2Key, PK_BYTES, SIG_BYTES},
    mldsa_air::{add_mldsa_program, build_mldsa_airs, MldsaIn, MldsaNative, MldsaObjs, NTT_OUT, SIGNATURE_CONTEXT},
    mldsa_v1key::{add_v1_key_program, build_v1_key_airs, V1KeyObjs},
    ntt::{ntt_air, range_bus, ModParams, Q_DSA, Q_KEM},
    program::{build, evaluate, frame_len, Native, ObjId, Program, Seg, Witness},
    programs::{MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    verifier::{zero_witness, ExpectedStatement, ShapeVerifier, VerifyError},
    F, SC,
};
use z0_core::Amount;
use z0_relation::{NoteOpening, NoteParameters, NotePolicy, RecipientCapability, NATIVE_ASSET_ID};
use z0_stake::{BondExitStatement, TransportBondExitContext, StakeParams};

use crate::create::{commitment_domain, NOTE_V2, NOTE_V3};
use crate::{
    airs::{loc, Cmp, StakeChecks},
    attest::BuiltStake,
    field::Fe,
    layout::{self, bond, Rd},
};

pub const DEPTH: usize = 32;
pub const EK: usize = 1568;
/// Ciphertext length of the output envelope of a version 2 note: the opening and the GCM tag.
pub const ENVELOPE_CT: usize = opening::LEN + 16;
/// The same for an output of `note_version` (2 or 3).
pub const fn envelope_ct(note_version: u16) -> usize {
    opening::len(note_version) + 16
}
const RECIPIENT_KEY_V2: &[u8] = b"z0.relation.recipient-key-binding.v2";
const ENCRYPTION_DOMAIN: &[u8] = b"z0.crypto.recipient-envelope.v1";
const RECIPIENT_DOMAIN: &[u8] = b"z0.crypto.recipient-key.v1";
const KDF_DOMAIN: &[u8] = b"z0.crypto.sha3-kdf.v1";

// ------------------------------------------------------------------------------------------
// input

#[derive(Clone)]
pub struct ExitFields {
    pub statement: Vec<u8>,
    pub context: TransportBondExitContext,
    pub bond: Vec<u8>,
    pub nf: [u8; 32],
    pub k: [u8; 32],
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub capability: Vec<u8>,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
    pub m: [u8; 32],
}

pub fn parse_exit_input(bytes: &[u8]) -> Option<ExitFields> {
    let mut r = Rd(bytes);
    r.header(layout::BOND_EXIT_INPUT_DOMAIN)?;
    let statement = r.field()?.to_vec();
    let context = TransportBondExitContext {
        chain_id: r.fixed()?,
        protocol_version: r.u32()?,
        validation_tag: r.fixed()?,
        anchor: r.fixed()?,
        parent_height: r.u64()?,
    };
    let bond = r.field()?.to_vec();
    let nf = r.fixed()?;
    let k = r.fixed()?;
    let (index, siblings) = r.path(DEPTH)?;
    let pk = r.field()?.to_vec();
    let sig = r.field()?.to_vec();
    let capability = r.field()?.to_vec();
    let serial = r.fixed()?;
    let blinding = r.fixed()?;
    let m = r.fixed()?;
    if !r.done() || bond.len() != bond::LEN || pk.len() != PK_BYTES || sig.len() != SIG_BYTES {
        return None;
    }
    Some(ExitFields { statement, context, bond, nf, k, index, siblings, pk, sig, capability, serial, blinding, m })
}

pub fn encode_exit_input(f: &ExitFields) -> Vec<u8> {
    let mut o = vec![];
    let put = layout::frame;
    put(&mut o, layout::BOND_EXIT_INPUT_DOMAIN);
    put(&mut o, &layout::TRANSPORT_STAKE_FORMAT_VERSION.to_be_bytes());
    put(&mut o, &f.statement);
    let c = &f.context;
    put(&mut o, &c.chain_id);
    put(&mut o, &c.protocol_version.to_be_bytes());
    put(&mut o, &c.validation_tag);
    put(&mut o, &c.anchor);
    put(&mut o, &c.parent_height.to_be_bytes());
    put(&mut o, &f.bond);
    put(&mut o, &f.nf);
    put(&mut o, &f.k);
    put(&mut o, &f.index.to_be_bytes());
    put(&mut o, &f.siblings.concat());
    put(&mut o, &f.pk);
    put(&mut o, &f.sig);
    put(&mut o, &f.capability);
    put(&mut o, &f.serial);
    put(&mut o, &f.blinding);
    put(&mut o, &f.m);
    o
}

// ------------------------------------------------------------------------------------------
// public statement

#[derive(Clone, Debug)]
pub struct PublicExit {
    pub chain: [u8; 32],
    pub pv: [u8; 4],
    pub mprime: Vec<u8>,
    pub anchor: [u8; 64],
    pub bond_nullifier: [u8; 64],
    pub exit_tag: [u8; 64],
    pub denomination: [u8; 8],
    pub max_unlock: [u8; 8],
    pub amount: [u8; 8],
    pub commit: [u8; 64],
    pub enc_ctx: Vec<u8>,
    pub kem: Vec<u8>,
    pub nonce: [u8; 12],
    pub ct: Vec<u8>,
}

pub fn public_exit(statement_bytes: &[u8], ctx: &TransportBondExitContext) -> Result<PublicExit, String> {
    public_exit_with(statement_bytes, ctx, &StakeParams::DEV)
}

/// The public part of `check_transport_bond_exit_with` under relation parameters `params`: the exit
/// epoch is `(p + 1) / epoch_blocks` (a verifier-side value; not in the AIRs).
pub fn public_exit_with(statement_bytes: &[u8], ctx: &TransportBondExitContext, params: &StakeParams) -> Result<PublicExit, String> {
    if !params.is_valid() {
        return Err("invalid stake relation parameters".into());
    }
    let st = BondExitStatement::from_bytes(statement_bytes).map_err(|e| format!("statement: {e:?}"))?;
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
    if st.exit_epoch != epoch {
        return Err("wrong exit epoch".into());
    }
    if !params.is_denomination(st.denomination) {
        return Err("denomination not in the menu".into());
    }
    let amount = st.denomination.checked_sub(st.native_fee).map_err(|_| "fee exceeds the denomination")?;
    if amount == Amount::ZERO {
        return Err("zero exit output".into());
    }
    // unlock + U <= exit epoch  <=>  unlock <= exit epoch - U (no bond unlocks before epoch 1).
    // Stake statement v3 (open-ended bonds, unlock u64::MAX): the bound is u64::MAX, the AIR is
    // unchanged and the ledger checks the epoch against the bond's public unbond request
    // (`request epoch + 1 + U`), which the exit names by its exit tag.
    let max_unlock = if params.open_bonds() {
        u64::MAX
    } else {
        st.exit_epoch.checked_sub(params.unlock_lag_epochs()).ok_or("exit before any unlock")?
    };
    let env = &st.output.envelope;
    if env.kem_ciphertext.len() != EK || env.ciphertext.len() != envelope_ct(params.note_version) {
        return Err("envelope shape".into());
    }
    let enc_ctx = st.output_encryption_context().map_err(|e| format!("{e:?}"))?.encode();
    let ctx_auth = st.authorization_context().map_err(|e| format!("{e:?}"))?;
    let msg = st.authorization_message().map_err(|e| format!("{e:?}"))?;
    Ok(PublicExit {
        chain: st.chain_id,
        pv: st.protocol_version.to_be_bytes(),
        mprime: layout::mprime(&ctx_auth, &msg),
        anchor: st.anchor,
        bond_nullifier: st.bond_nullifier,
        exit_tag: st.exit_tag,
        denomination: st.denomination.atomic().to_be_bytes(),
        max_unlock: max_unlock.to_be_bytes(),
        amount: amount.atomic().to_be_bytes(),
        commit: st.output.commitment,
        enc_ctx,
        kem: env.kem_ciphertext.clone(),
        nonce: env.nonce,
        ct: env.ciphertext.clone(),
    })
}

// ------------------------------------------------------------------------------------------
// program

/// Object ids of one ordinary output (payment-air's output program).
#[derive(Clone, Debug)]
pub struct OutIds {
    pub commit: ObjId,
    pub enc_ctx: ObjId,
    pub kem_pub: ObjId,
    pub nonce: ObjId,
    pub ct_pub: ObjId,
    pub op: ObjId,
    pub ek: ObjId,
    pub m: ObjId,
    pub kem: KemObjs,
    pub gcm: GcmSpec,
    pub kdf: ObjId,
}

/// Public objects of one version 2 output (call in public-value order).
pub fn output_publics(p: &mut Program) -> (ObjId, ObjId, ObjId, ObjId, ObjId) {
    output_publics_v(p, NOTE_V2)
}

/// Public objects of one output of `note_version` (call in public-value order).
pub fn output_publics_v(p: &mut Program, note_version: u16) -> (ObjId, ObjId, ObjId, ObjId, ObjId) {
    (p.public(64), p.public(80), p.public(EK), p.public(12), p.public(envelope_ct(note_version)))
}

/// payment-air's output program (`payment_program`, outputs loop), for one version 2 output
/// whose amount is the public `amount`.
pub fn add_output(p: &mut Program, chain: ObjId, pv: ObjId, amount: (ObjId, usize), publics: (ObjId, ObjId, ObjId, ObjId, ObjId)) -> OutIds {
    add_output_v(p, chain, pv, amount, publics, NOTE_V2)
}

/// [`add_output`] for an output of `note_version` (`publics` from [`output_publics_v`] of the
/// same version). A version 3 opening is 8 bytes longer (the framed tag), under the version 3
/// opening and commitment domains; the envelope encrypts all of it, so the tag is bound by the
/// commitment and the ciphertext like every other opening byte.
pub fn add_output_v(p: &mut Program, chain: ObjId, pv: ObjId, amount: (ObjId, usize), publics: (ObjId, ObjId, ObjId, ObjId, ObjId), note_version: u16) -> OutIds {
    assert!(note_version == NOTE_V2 || note_version == NOTE_V3, "note version {note_version}");
    let (pt_len, ct_len) = (opening::len(note_version), envelope_ct(note_version));
    let (commit_pub, enc_ctx, kem_pub, nonce, ct_pub) = publics;
    let op = p.blob(pt_len);
    let ek = p.blob(EK);
    let m = p.blob(32);
    for (off, bytes) in opening::constants_v(note_version) {
        p.assert_const(op, off, &bytes);
    }
    p.assert_const(op, opening::ASSET, &NATIVE_ASSET_ID);
    p.assert_eq(op, opening::AMOUNT, amount.0, amount.1, 8);
    let s = p.framed(commitment_domain(note_version), &[p.whole(op)]);
    let cj = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(cj, 0, commit_pub, 0, 64);
    p.assert_eq(op, opening::CHAIN, chain, 0, 32);
    p.assert_eq(op, opening::CREATION_VERSION, pv, 0, 4);
    let s = p.framed(RECIPIENT_KEY_V2, &[p.whole(chain), p.whole(ek)]);
    let rkb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(rkb, 0, op, opening::RECIPIENT_BINDING, 64);
    let ko = add_kem_hashes(p, ek, m, kem_pub);
    let s = p.framed(RECIPIENT_DOMAIN, &[p.whole(ek)]);
    let rbind = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    let mut aad = vec![frame_len(ENCRYPTION_DOMAIN.len()), Seg::Const(ENCRYPTION_DOMAIN.to_vec())];
    aad.extend([frame_len(2), Seg::Const(layout::AUTH_SUITE_VERSION.to_be_bytes().to_vec())]);
    aad.extend([frame_len(80), p.whole(enc_ctx)]);
    aad.extend([frame_len(64), Seg::Obj(rbind, 0, 64)]);
    aad.extend([frame_len(EK), p.whole(kem_pub)]);
    aad.extend([frame_len(12), p.whole(nonce)]);
    let aad_len = 4 + ENCRYPTION_DOMAIN.len() + 4 + 2 + 4 + 80 + 4 + 64 + 4 + EK + 4 + 12;
    let mut ks = vec![frame_len(KDF_DOMAIN.len()), Seg::Const(KDF_DOMAIN.to_vec()), frame_len(32), Seg::Obj(ko.g, 0, 32), frame_len(aad_len)];
    ks.extend(aad.clone());
    let key = p.hash(RATE_SHA3_512, SHA3_DOMAIN, ks, 1);
    let ct_obj = p.external(ct_len);
    p.assert_eq(ct_obj, 0, ct_pub, 0, ct_len);
    let spec = GcmSpec { key_obj: key, key_off: 0, nonce_obj: nonce, pt_obj: op, pt_len, aad, ct_obj };
    register_gcm_lookups(p, &spec);
    OutIds { commit: commit_pub, enc_ctx, kem_pub, nonce, ct_pub, op, ek, m, kem: ko, gcm: spec, kdf: key }
}

#[derive(Clone, Debug)]
pub struct ExitIds {
    /// The note version of the output this program makes (2 or 3).
    pub note_version: u16,
    pub chain: ObjId,
    pub pv: ObjId,
    pub mprime: ObjId,
    pub anchor: ObjId,
    pub bond_nullifier: ObjId,
    pub exit_tag: ObjId,
    pub denomination: ObjId,
    pub max_unlock: ObjId,
    pub amount: ObjId,
    pub bond: ObjId,
    pub nf: ObjId,
    pub k: ObjId,
    pub pm1: ObjId,
    pub sibs: Vec<ObjId>,
    pub pk: ObjId,
    pub sig: ObjId,
    pub v1: V1KeyObjs,
    pub dsa: MldsaObjs,
    pub out: OutIds,
    pub checks: StakeChecks,
}

/// Bond opening constants, chain and denomination equalities; returns the commitment object.
pub fn bond_opening_checks(p: &mut Program, bond_o: ObjId, chain: ObjId, denomination: (ObjId, usize)) -> ObjId {
    for (off, bytes) in bond::constants() {
        p.assert_const(bond_o, off, &bytes);
    }
    p.assert_eq(bond_o, bond::CHAIN, chain, 0, 32);
    p.assert_eq(bond_o, bond::DENOMINATION, denomination.0, denomination.1, 8);
    let s = p.framed(layout::BOND_COMMITMENT_DOMAIN, &[p.whole(bond_o)]);
    p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1)
}

/// The bond exit program with a version 2 output.
pub fn exit_program() -> (Program, ExitIds) {
    exit_program_v(NOTE_V2)
}

/// The bond exit program with an output of `note_version` ([`NOTE_V2`] or [`NOTE_V3`]; anything
/// else panics). Version 2 is the program of [`exit_program`], unchanged.
pub fn exit_program_v(note_version: u16) -> (Program, ExitIds) {
    assert!(note_version == NOTE_V2 || note_version == NOTE_V3, "note version {note_version}");
    let mut p = Program::new();
    let chain = p.public(32);
    let pv = p.public(4);
    let mprime = p.public(layout::MPRIME_LEN);
    let anchor = p.public(64);
    let bond_nullifier = p.public(64);
    let exit_tag = p.public(64);
    let denomination = p.public(8);
    let max_unlock = p.public(8);
    let amount = p.public(8);
    let opubs = output_publics_v(&mut p, note_version);

    let bond_o = p.blob(bond::LEN);
    let nf = p.blob(32);
    let k = p.blob(32);
    let pm1 = p.blob(32);
    p.assert_const(pm1, 0, &Fe::p_minus_1_bytes());
    let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
    let pk = p.blob(PK_BYTES);
    let sig = p.blob(SIG_BYTES);

    let commit = bond_opening_checks(&mut p, bond_o, chain, (denomination, 0));
    let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(commit, 0, 64)]);
    let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    for (level, &sib) in sibs.iter().enumerate() {
        let node = p.merkle_level(cur, sib, level as u32, false);
        let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
        cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    }
    p.assert_eq(cur, 0, anchor, 0, 64);
    // nullifier
    let s = p.framed(layout::BOND_SECRET_BINDING_DOMAIN, &[p.whole(chain), p.whole(nf)]);
    let nfb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(nfb, 0, bond_o, bond::NF_BINDING, 64);
    let s = p.framed(layout::BOND_NULLIFIER_DOMAIN, &[p.whole(chain), p.whole(nf), Seg::Obj(commit, 0, 64)]);
    let nul = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(nul, 0, bond_nullifier, 0, 64);
    // stake secret and exit tag
    let s = p.framed(layout::STAKE_SECRET_BINDING_DOMAIN, &[p.whole(chain), p.whole(k)]);
    let ssb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(ssb, 0, bond_o, bond::STAKE_BINDING, 64);
    let s = p.framed(layout::EXIT_TAG_DOMAIN, &[p.whole(chain), p.whole(k)]);
    let et = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
    p.assert_eq(et, 0, exit_tag, 0, 64);
    // owner key and signature
    let v1 = add_v1_key_program(&mut p, pk);
    p.assert_eq(v1.binding, 0, bond_o, bond::OWNER_BINDING, 64);
    let tr = Seg::Obj(v1.tr, 0, 64);
    let mseg = p.whole(mprime);
    let dsa = add_mldsa_program(&mut p, sig, tr, SIGNATURE_CONTEXT, vec![mseg]);
    // output
    let out = add_output_v(&mut p, chain, pv, (amount, 0), opubs, note_version);
    let checks = StakeChecks {
        cmps: vec![
            Cmp { a: loc(bond_o, bond::CREATION_VERSION), b: loc(pv, 0), n: 4, strict: false },
            Cmp { a: loc(bond_o, bond::ACTIVATION), b: loc(bond_o, bond::UNLOCK), n: 8, strict: true },
            Cmp { a: loc(bond_o, bond::UNLOCK), b: loc(max_unlock, 0), n: 8, strict: false },
            Cmp { a: loc(k, 0), b: loc(pm1, 0), n: 32, strict: false },
        ],
        neqs: vec![(loc(bond_o, bond::VOTING_BINDING), loc(bond_o, bond::OWNER_BINDING))],
        tag: None,
    };
    checks.register(&mut p);
    let ids = ExitIds { note_version, chain, pv, mprime, anchor, bond_nullifier, exit_tag, denomination, max_unlock, amount, bond: bond_o, nf, k, pm1, sibs, pk, sig, v1, dsa, out, checks };
    (p, ids)
}

pub fn expected_statement(ids: &ExitIds, pubs: &PublicExit) -> ExpectedStatement {
    let mut s = ExpectedStatement::default();
    let mut put = |o: ObjId, v: &[u8]| {
        s.public.insert(o, v.to_vec());
    };
    put(ids.chain, &pubs.chain);
    put(ids.pv, &pubs.pv);
    put(ids.mprime, &pubs.mprime);
    put(ids.anchor, &pubs.anchor);
    put(ids.bond_nullifier, &pubs.bond_nullifier);
    put(ids.exit_tag, &pubs.exit_tag);
    put(ids.denomination, &pubs.denomination);
    put(ids.max_unlock, &pubs.max_unlock);
    put(ids.amount, &pubs.amount);
    put(ids.out.commit, &pubs.commit);
    put(ids.out.enc_ctx, &pubs.enc_ctx);
    put(ids.out.kem_pub, &pubs.kem);
    put(ids.out.nonce, &pubs.nonce);
    put(ids.out.ct_pub, &pubs.ct);
    s
}

pub fn resolve_segs(segs: &[Seg], vals: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![];
    for s in segs {
        match s {
            Seg::Const(c) => out.extend_from_slice(c),
            Seg::Obj(o, off, n) => out.extend_from_slice(&vals[*o as usize][*off..off + n]),
        }
    }
    out
}

pub fn build_exit(f: &ExitFields, expected: &TransportBondExitContext) -> Result<BuiltStake<ExitIds>, String> {
    build_exit_with(f, expected, &StakeParams::DEV)
}

/// [`build_exit`] under relation parameters `params`.
pub fn build_exit_with(f: &ExitFields, expected: &TransportBondExitContext, params: &StakeParams) -> Result<BuiltStake<ExitIds>, String> {
    if f.context != *expected {
        return Err("carried context differs from the expected context".into());
    }
    let pubs = public_exit_with(&f.statement, expected, params)?;
    // the output opening is rebuilt from the recipient capability (as `ExitOutputWitness::note`)
    let cap = RecipientCapability::from_bytes(&f.capability, pubs.chain).map_err(|e| format!("capability: {e:?}"))?;
    let amount = Amount::from_atomic(u64::from_be_bytes(pubs.amount));
    let note = NoteOpening::new_recipient(
        NoteParameters {
            chain_id: cap.chain_id(),
            creation_version: u32::from_be_bytes(pubs.pv),
            asset_id: NATIVE_ASSET_ID,
            amount,
            serial: f.serial,
            policy: NotePolicy::Payment,
        },
        &cap,
        f.blinding,
    )
    .map_err(|e| format!("output note: {e:?}"))?;
    let out_opening = note.private_opening_bytes().to_vec();
    if note.encoding_version() != params.note_version || out_opening.len() != opening::len(params.note_version) {
        return Err(format!("the output capability does not make a version {} note", params.note_version));
    }
    let ek = cap.recipient_public_key().to_vec();
    let (p, ids) = exit_program_v(params.note_version);
    let key = D2Key::from_pk(&f.pk);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &f.sig);
    let en = payment_air::kem::encaps(&ek, &f.m).ok_or("ML-KEM sampling exceeded the fixed stream")?;
    let mut w = Witness::default();
    for (o, v) in expected_statement(&ids, &pubs).public {
        w.bytes.insert(o, v);
    }
    w.bytes.insert(ids.bond, f.bond.clone());
    w.bytes.insert(ids.nf, f.nf.to_vec());
    w.bytes.insert(ids.k, f.k.to_vec());
    w.bytes.insert(ids.pm1, Fe::p_minus_1_bytes().to_vec());
    for (o, s) in ids.sibs.iter().zip(&f.siblings) {
        w.bytes.insert(*o, s.to_vec());
    }
    w.bytes.insert(ids.pk, f.pk.clone());
    w.bytes.insert(ids.sig, f.sig.clone());
    w.bytes.insert(ids.dsa.w1e, nat.w1e.clone());
    w.bytes.insert(ids.out.op, out_opening.clone());
    w.bytes.insert(ids.out.ek, ek.clone());
    w.bytes.insert(ids.out.m, f.m.to_vec());
    w.bytes.insert(ids.out.kem.ct, en.ct.clone());
    w.bytes.insert(ids.out.gcm.ct_obj, vec![0; envelope_ct(params.note_version)]);
    w.bits = (0..DEPTH).map(|l| (f.index >> l) & 1 == 1).collect();
    let nat0 = evaluate(&p, &w);
    let kdf: [u8; 32] = nat0.vals[ids.out.kdf as usize][..32].try_into().unwrap();
    let aad = resolve_segs(&ids.out.gcm.aad, &nat0.vals);
    w.bytes.insert(ids.out.gcm.ct_obj, payment_air::aes::gcm_encrypt(&kdf, &pubs.nonce, &aad, &out_opening));
    let nv = evaluate(&p, &w);
    Ok(assemble(p, ids, &nv, &key, &nat, &en, &f.m))
}

/// The AIRs of the exit program for outputs of `note_version` without a witness, in key order;
/// a verifier rebuilds the preprocessed commitment of the key from them.
pub fn setup_airs(note_version: u16) -> Result<Vec<AirRef<SC>>, String> {
    let (p, ids) = exit_program_v(note_version);
    let nv = evaluate(&p, &zero_witness(&p));
    let key = D2Key::from_pk(&[0; PK_BYTES]);
    let nat = MldsaNative::new(&key.a_hat, &key.t1_2d_hat, &[0; SIG_BYTES]);
    let en = payment_air::kem::encaps(&[0; EK], &[0; 32]).ok_or("ML-KEM sampling exceeded the fixed stream")?;
    Ok(assemble(p, ids, &nv, &key, &nat, &en, &[0; 32]).airs)
}

fn assemble(p: Program, ids: ExitIds, nv: &Native, key: &D2Key, nat: &MldsaNative, en: &Encaps, m: &[u8; 32]) -> BuiltStake<ExitIds> {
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
    let kouts = [KemOut { o: 0, objs: &ids.out.kem, en, m }];
    let (a, t, kem_trs) = build_kem_airs(&kouts, &mult, &rc, false);
    airs.extend(a);
    traces.extend(t);
    let (a, t) = build_gcm_airs(std::slice::from_ref(&ids.out.gcm), &nv.vals, &mult, &rc);
    airs.extend(a);
    traces.extend(t);
    let (a, t) = ids.checks.build(&nv.vals, &rc);
    airs.extend(a);
    traces.extend(t);
    let (na, nt) = ntt_air(ModParams { q: Q_DSA }, &dsa_trs, &rc);
    airs.push(Arc::new(na));
    traces.push((nt, vec![]));
    let (na, nt) = ntt_air(ModParams { q: Q_KEM }, &kem_trs, &rc);
    airs.push(Arc::new(na));
    traces.push((nt, vec![]));
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    BuiltStake { program: p, ids, airs, traces, n_program_airs }
}

pub struct ExitVerifier {
    pub inner: ShapeVerifier,
    pub ids: ExitIds,
    /// The relation parameters this verifier enforces (fixed per key set).
    pub params: StakeParams,
}

impl ExitVerifier {
    pub fn new(engine: payment_air::Engine, setup: &BuiltStake<ExitIds>) -> Self {
        let extra = setup.airs[setup.n_program_airs..].to_vec();
        let params = StakeParams::DEV.with_note_version(setup.ids.note_version);
        let inner = ShapeVerifier::new(engine, setup.program.clone(), extra)
            .with_prep(&setup.airs)
            .expect("the setup build's preprocessed commitment is its key's");
        Self { inner, ids: setup.ids.clone(), params }
    }

    pub fn verify(&self, proof: &Proof<SC>, statement_bytes: &[u8], ctx: &TransportBondExitContext) -> Result<(), VerifyError> {
        self.inner.verify(proof, &self.expected(statement_bytes, ctx)?)
    }

    /// [`Self::verify`] for proof bytes off the wire.
    pub fn verify_bytes(&self, proof: &[u8], statement_bytes: &[u8], ctx: &TransportBondExitContext) -> Result<(), VerifyError> {
        self.verify_bytes_with(proof, statement_bytes, ctx, self.inner.prep.as_ref())
    }

    /// [`Self::verify_bytes`] against the preprocessed tree `prep`.
    pub fn verify_bytes_with(
        &self,
        proof: &[u8],
        statement_bytes: &[u8],
        ctx: &TransportBondExitContext,
        prep: Option<&payment_air::wire::Prep>,
    ) -> Result<(), VerifyError> {
        self.inner.verify_bytes_with(proof, &self.expected(statement_bytes, ctx)?, prep)
    }

    /// The statement a proof of `statement_bytes` against `ctx` must carry.
    pub fn expected(&self, statement_bytes: &[u8], ctx: &TransportBondExitContext) -> Result<ExpectedStatement, VerifyError> {
        if self.params.note_version != self.ids.note_version {
            return Err(VerifyError::Statement("note version differs from the verifier's program".into()));
        }
        let pubs = public_exit_with(statement_bytes, ctx, &self.params).map_err(VerifyError::Statement)?;
        Ok(expected_statement(&self.ids, &pubs))
    }
}
