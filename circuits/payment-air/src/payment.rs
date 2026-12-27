//! A full `n_in -> n_out` payment (1..=8 inputs, 1..=8 outputs, fixed shapes) as one proof
//! (relation v2 AIRs), and its verifier entry point.
//!
//! The prover parses the PRIVATE PROVER input of `z0-relation` (`transport.rs`, the same
//! bytes `check_transport_payment` decides on), builds one program with every hash, Merkle path and
//! equality of `check_transport_payment` for the shape, and adds the ML-DSA-87 verifications (one AIR
//! instance per kind for all inputs), the ML-KEM-1024 encapsulations and AES-256-GCM envelopes
//! (one instance per kind for all outputs), codec / version / maturity / per-asset conservation
//! AIRs and the shared NTT and range-check tables. [`KeyMode::V1`] proves the v1 owner binding
//! `SHA3-512(pk)` (with ExpandA in-circuit), so the accept set equals `check_transport_payment`'s;
//! [`KeyMode::D2`] is the d2 owner binding (v3 notes, the approved key format).
//!
//! [`PaymentVerifier`] checks the public parts of `check_transport_payment` natively
//! (statement framing, context equality, accepted anchor, shape, distinct nullifiers and output
//! commitments, envelope encodings) and rebuilds every public value of the proof from the
//! canonical statement bytes and the ledger-supplied context before verifying.

use std::{collections::HashMap, sync::Arc};

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{p3_matrix::dense::RowMajorMatrix, proof::Proof, AirRef};
use z0_relation::{output_encryption_context, TransportContext, PaymentStatement};

use crate::{
    aes_air::{build_gcm_airs_with, register_gcm_lookups, GcmSpec},
    checks::{build_checks, opening, record, register_checks_v, ChecksSpec},
    d2air::D2_STAGE,
    kem_air::{add_kem_hashes, build_kem_airs, KemObjs, KemOut},
    merkle::{DIG, INDEX_BITS},
    mldsa::{D2Key, D2_BINDING_DOMAIN, PK_BYTES, SIG_BYTES},
    mldsa_air::{add_mldsa_program, build_d2_commit_air, build_mldsa_airs, MldsaIn, MldsaNative, MldsaObjs, SIGNATURE_CONTEXT},
    mldsa_v1key::{add_v1_key_program, build_v1_key_airs, V1KeyObjs},
    ntt::{ntt_air, range_bus, ModParams, Q_DSA, Q_KEM},
    program::{build, evaluate, frame_len, ObjId, Program, Seg, Witness},
    programs::{MERKLE_LEAF_DOMAIN, MERKLE_NODE_DOMAIN, ORIGIN_NODE_DOMAIN},
    sponge::{RATE_SHA3_512, SHA3_DOMAIN},
    verifier::{expected_public_values, ExpectedStatement, ShapeVerifier, VerifyError},
    Engine, F, SC,
};

pub const DEPTH: usize = 32;
/// Largest number of inputs and of outputs (`MAX_PAYMENT_ITEMS` of the relation).
pub const MAX_ITEMS: usize = 8;
const COMMITMENT_V2: &[u8] = b"z0.relation.note-commitment.v2";
const COMMITMENT_V3: &[u8] = b"z0.relation.note-commitment.v3";
const SECRET_V2: &[u8] = b"z0.relation.nullifier-secret-binding.v2";
const NULLIFIER_V2: &[u8] = b"z0.relation.note-nullifier.v2";
const RECIPIENT_KEY_V2: &[u8] = b"z0.relation.recipient-key-binding.v2";
const AUTHORIZATION_DOMAIN: &[u8] = b"z0.crypto.authorization.v1";
const ENCRYPTION_DOMAIN: &[u8] = b"z0.crypto.recipient-envelope.v1";
const RECIPIENT_DOMAIN: &[u8] = b"z0.crypto.recipient-key.v1";
const KDF_DOMAIN: &[u8] = b"z0.crypto.sha3-kdf.v1";
const SUITE_VERSION: u16 = 1;
const TRANSPORT_INPUT_DOMAIN: &[u8] = b"z0.relation.prover-payment-input.v1";
const EK: usize = 1568;

/// Note version of the suites without a `note` line in their manifest (410-byte openings).
pub const NOTE_V2: u16 = 2;
/// Note version 3: 418-byte openings whose last field is the subaddress tag, under the domains
/// `note-opening.v3` / `note-commitment.v3`. The nullifier and binding domains are those of
/// version 2. A program is for one note version: its inputs and outputs are all of it.
pub const NOTE_V3: u16 = 3;

fn commitment_domain(note_version: u16) -> &'static [u8] {
    if note_version == NOTE_V3 {
        COMMITMENT_V3
    } else {
        COMMITMENT_V2
    }
}

/// Envelope ciphertext of an output: the opening and the 16-byte GCM tag (426 bytes; note
/// version 3: 434, 27 AES blocks).
pub const fn envelope_ct(note_version: u16) -> usize {
    opening::len(note_version) + 16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    /// owner binding = SHA3-512(pk): relation v1 semantics (differential against check_transport_payment)
    V1,
    /// owner binding = d2 binding
    D2,
    /// d2 binding, circuit revision 2: the same statement with the narrow sponge and
    /// digest-bytes AIRs (suite `pa2-d2n-pqzk`, keys of their own)
    D2N,
    /// revision 2 with the Keccak-f instances of the sponges proven by the Keccak GKR instead of
    /// Keccak-f AIRs (suite `pa2-d2g-pqzk`, keys of their own; builds with feature `keccak-gkr` only)
    D2G,
    /// D2G with one shared sponge for the wide rates and the ML-DSA hint and pointwise and ML-KEM
    /// base multiplication AIRs in the row layout (suite `pa2-d2w-pqzk`, keys of their own)
    D2W,
}

impl KeyMode {
    /// The owner binding is the d2 binding.
    pub fn d2(self) -> bool {
        matches!(self, KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W)
    }

    /// The ML-DSA and ML-KEM AIRs use the row layout.
    pub fn rows(self) -> bool {
        self == KeyMode::D2W
    }

    /// The Keccak-f instances of the sponges are proven by the Keccak GKR.
    pub fn gkr(self) -> bool {
        matches!(self, KeyMode::D2G | KeyMode::D2W)
    }
}

/// Reward maturity of the suites PA2-V1 / PA2-D2 (blocks; one week at 60 s blocks):
/// their key directories carry no `maturity` line, so their manifests and pins are unchanged.
pub const DEV_MATURITY: u64 = 10_080;
/// Reward maturity of the mainnet suite (PA2-D2-PQZK): one week at 30 s blocks.
pub const MAINNET_MATURITY: u64 = 20_160;

/// A fixed payment shape: number of inputs and outputs (1..=8 each).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Shape {
    pub n_in: usize,
    pub n_out: usize,
}

impl Shape {
    pub fn new(n_in: usize, n_out: usize) -> Option<Self> {
        ((1..=MAX_ITEMS).contains(&n_in) && (1..=MAX_ITEMS).contains(&n_out)).then_some(Self { n_in, n_out })
    }
}

// ------------------------------------------------------------------------------------------
// input (private) - framing of `encode_private_transport_input`

#[derive(Clone, Debug)]
pub struct InputFields {
    pub opening: Vec<u8>,
    pub secret: Vec<u8>,
    pub index: u64,
    pub siblings: Vec<[u8; 64]>,
    pub pk: Vec<u8>,
    pub sig: Vec<u8>,
    pub record: Vec<u8>,
    pub origin_index: u64,
    pub origin_siblings: Vec<[u8; 64]>,
}

#[derive(Clone, Debug)]
pub struct OutputFields {
    pub opening: Vec<u8>,
    pub ek: Vec<u8>,
    pub m: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct TransportFields {
    pub statement: Vec<u8>,
    pub context: TransportContext,
    pub inputs: Vec<InputFields>,
    pub outputs: Vec<OutputFields>,
}

impl TransportFields {
    pub fn shape(&self) -> Shape {
        Shape { n_in: self.inputs.len(), n_out: self.outputs.len() }
    }

    /// The note version of the openings, by their length (2: 410 bytes, 3: 418 bytes); `None`
    /// when they are not all of one version.
    pub fn note_version(&self) -> Option<u16> {
        let mut lens = self.inputs.iter().map(|i| i.opening.len()).chain(self.outputs.iter().map(|o| o.opening.len()));
        let first = lens.next()?;
        let version = match first {
            opening::LEN => NOTE_V2,
            opening::LEN_V3 => NOTE_V3,
            _ => return None,
        };
        lens.all(|l| l == first).then_some(version)
    }
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn field(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let v = self.0.get(4..4 + n)?;
        self.0 = &self.0[4 + n..];
        Some(v)
    }
    fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.field()?.try_into().ok()
    }
}

fn digests(field: &[u8], n: usize) -> Option<Vec<[u8; 64]>> {
    (field.len() == 64 * n).then(|| field.chunks(64).map(|c| c.try_into().unwrap()).collect())
}

/// Parse the input of an `n_in -> n_out` shape (1..=8 each) with depth-32 paths. The openings
/// are all of one note version ([`TransportFields::note_version`]).
/// `None` = this prover cannot represent it (the kernel refuses all of these as
/// Encoding, or they are unsupported shapes).
pub fn parse_transport_input(bytes: &[u8]) -> Option<TransportFields> {
    let mut r = Rd(bytes);
    if r.field()? != TRANSPORT_INPUT_DOMAIN || u16::from_be_bytes(r.fixed()?) != 1 {
        return None;
    }
    let statement = r.field()?.to_vec();
    let context = TransportContext {
        chain_id: r.fixed()?,
        protocol_version: u32::from_be_bytes(r.fixed()?),
        validation_tag: r.fixed()?,
        anchor: r.fixed()?,
        origin_count: u64::from_be_bytes(r.fixed()?),
        origin_root: r.fixed()?,
        parent_height: u64::from_be_bytes(r.fixed()?),
    };
    let n_in = u32::from_be_bytes(r.fixed()?) as usize;
    if !(1..=MAX_ITEMS).contains(&n_in) {
        return None;
    }
    let mut inputs = vec![];
    for _ in 0..n_in {
        let input = InputFields {
            opening: r.field()?.to_vec(),
            secret: r.fixed::<32>()?.to_vec(),
            index: u64::from_be_bytes(r.fixed()?),
            siblings: digests(r.field()?, DEPTH)?,
            pk: r.field()?.to_vec(),
            sig: r.field()?.to_vec(),
            record: r.field()?.to_vec(),
            origin_index: u64::from_be_bytes(r.fixed()?),
            origin_siblings: digests(r.field()?, DEPTH)?,
        };
        if input.pk.len() != PK_BYTES || input.sig.len() != SIG_BYTES || input.record.len() != record::LEN {
            return None;
        }
        if input.index >> DEPTH != 0 || input.origin_index >> DEPTH != 0 {
            return None;
        }
        inputs.push(input);
    }
    let n_out = u32::from_be_bytes(r.fixed()?) as usize;
    if !(1..=MAX_ITEMS).contains(&n_out) {
        return None;
    }
    let mut outputs = vec![];
    for _ in 0..n_out {
        let o = OutputFields { opening: r.field()?.to_vec(), ek: r.field()?.to_vec(), m: r.fixed()? };
        if o.ek.len() != EK {
            return None;
        }
        outputs.push(o);
    }
    if !r.0.is_empty() {
        return None;
    }
    let fields = TransportFields { statement, context, inputs, outputs };
    fields.note_version()?;
    Some(fields)
}

// ------------------------------------------------------------------------------------------
// public statement (verifier side)

/// Public bytes the proof binds, rebuilt from the canonical statement bytes and the context.
#[derive(Clone, Debug)]
pub struct PublicPayment {
    pub shape: Shape,
    pub chain: [u8; 32],
    pub pv: [u8; 4],
    pub mprime: Vec<u8>,
    pub anchor: [u8; 64],
    pub nullifiers: Vec<[u8; 64]>,
    pub commits: Vec<[u8; 64]>,
    pub enc_ctx: Vec<Vec<u8>>,
    pub kem: Vec<Vec<u8>>,
    pub nonce: Vec<[u8; 12]>,
    pub ct: Vec<Vec<u8>>,
    pub fee: [u8; 8],
    pub origin_root: [u8; 64],
    pub t0: [u8; 8],
    pub t1: [u8; 8],
    pub t1v: u8,
    pub origin_count: u64,
}

fn frame(out: &mut Vec<u8>, f: &[u8]) {
    out.extend_from_slice(&(f.len() as u32).to_be_bytes());
    out.extend_from_slice(f);
}

/// Public checks of `check_transport_payment` done natively by the verifier, and the public values.
pub fn public_payment(statement_bytes: &[u8], ctx: &TransportContext) -> Result<PublicPayment, String> {
    public_payment_m(statement_bytes, ctx, DEV_MATURITY)
}

/// The public statement of a payment under a suite whose reward maturity is `maturity` blocks:
/// the reward threshold `T_reward = parent_height + 1 - maturity` (public value `t1`, with
/// `t1_valid = 0` when it does not exist) is what binds the maturity into every proof.
pub fn public_payment_m(statement_bytes: &[u8], ctx: &TransportContext, maturity: u64) -> Result<PublicPayment, String> {
    public_payment_v(statement_bytes, ctx, maturity, NOTE_V2)
}

/// [`public_payment_m`] under a suite whose notes have version `note_version`: the envelope
/// ciphertexts have that version's length.
pub fn public_payment_v(statement_bytes: &[u8], ctx: &TransportContext, maturity: u64, note_version: u16) -> Result<PublicPayment, String> {
    let st = PaymentStatement::from_bytes(statement_bytes).map_err(|e| format!("statement: {e:?}"))?;
    if st.canonical_bytes().map_err(|e| format!("{e:?}"))?.as_slice() != statement_bytes {
        return Err("statement not canonical".into());
    }
    let shape = Shape::new(st.input_nullifiers.len(), st.outputs.len()).ok_or("unsupported shape")?;
    if st.chain_id != ctx.chain_id || st.protocol_version != ctx.protocol_version || st.validation_tag != ctx.validation_tag {
        return Err("statement does not match the context".into());
    }
    if st.anchor != ctx.anchor {
        return Err("anchor not accepted".into());
    }
    for a in 0..shape.n_in {
        for b in a + 1..shape.n_in {
            if st.input_nullifiers[a] == st.input_nullifiers[b] {
                return Err("duplicate nullifier".into());
            }
        }
    }
    for a in 0..shape.n_out {
        for b in a + 1..shape.n_out {
            if st.outputs[a].commitment == st.outputs[b].commitment {
                return Err("duplicate output commitment".into());
            }
        }
    }
    if ctx.origin_count > 1u64 << 32 {
        return Err("origin count above capacity".into());
    }
    let message = st.authorization_message().map_err(|e| format!("{e:?}"))?;
    let auth_ctx = st.authorization_context().map_err(|e| format!("{e:?}"))?;
    let mut mprime = vec![];
    frame(&mut mprime, AUTHORIZATION_DOMAIN);
    frame(&mut mprime, &SUITE_VERSION.to_be_bytes());
    frame(&mut mprime, &auth_ctx.encode());
    frame(&mut mprime, &message);
    let mut enc_ctx = vec![];
    let mut kem = vec![];
    let mut nonce = vec![];
    let mut ct = vec![];
    for (j, o) in st.outputs.iter().enumerate() {
        let c = output_encryption_context(st.chain_id, st.protocol_version, st.validation_tag, j as u32, &o.commitment)
            .map_err(|e| format!("{e:?}"))?;
        enc_ctx.push(c.encode());
        if o.envelope.kem_ciphertext.len() != EK || o.envelope.ciphertext.len() != envelope_ct(note_version) {
            return Err("envelope shape".into());
        }
        kem.push(o.envelope.kem_ciphertext.clone());
        nonce.push(o.envelope.nonce);
        ct.push(o.envelope.ciphertext.clone());
    }
    let t1 = ctx.parent_height.checked_add(1).and_then(|c| c.checked_sub(maturity));
    Ok(PublicPayment {
        shape,
        chain: st.chain_id,
        pv: st.protocol_version.to_be_bytes(),
        mprime,
        anchor: st.anchor,
        nullifiers: st.input_nullifiers.clone(),
        commits: st.outputs.iter().map(|o| o.commitment).collect(),
        enc_ctx,
        kem,
        nonce,
        ct,
        fee: st.native_fee.atomic().to_be_bytes(),
        origin_root: ctx.origin_root,
        t0: ctx.parent_height.to_be_bytes(),
        t1: t1.unwrap_or(0).to_be_bytes(),
        t1v: t1.is_some() as u8,
        origin_count: ctx.origin_count,
    })
}

// ------------------------------------------------------------------------------------------
// the program of the shape

/// Object ids of one input.
#[derive(Clone, Debug)]
pub struct InputIds {
    pub nullifier: ObjId,
    pub op: ObjId,
    pub secret: ObjId,
    pub sibs: Vec<ObjId>,
    pub pk: ObjId,
    pub tr_d2: ObjId,
    pub ca: ObjId,
    pub ct_d2: ObjId,
    pub sig: ObjId,
    pub record: ObjId,
    pub osibs: Vec<ObjId>,
    pub commit: ObjId,
    pub v1: Option<V1KeyObjs>,
    pub dsa: MldsaObjs,
}

/// Object ids of one output.
#[derive(Clone, Debug)]
pub struct OutputIds {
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

/// Object ids of the payment program.
#[derive(Clone, Debug)]
pub struct PaymentIds {
    pub mode: KeyMode,
    pub shape: Shape,
    /// the note version of the program's openings (2 or 3)
    pub note_version: u16,
    pub chain: ObjId,
    pub pv: ObjId,
    pub mprime: ObjId,
    pub anchor: ObjId,
    pub fee: ObjId,
    pub oroot: ObjId,
    pub t0: ObjId,
    pub t1: ObjId,
    pub t1v: ObjId,
    pub ins: Vec<InputIds>,
    pub outs: Vec<OutputIds>,
    pub checks: ChecksSpec,
}

/// The fixed program of an `n_in -> n_out` payment with version 2 notes.
pub fn payment_program(mode: KeyMode, shape: Shape) -> (Program, PaymentIds) {
    payment_program_v(mode, shape, NOTE_V2)
}

/// The fixed program of an `n_in -> n_out` payment whose notes have version `note_version`
/// ([`NOTE_V2`] or [`NOTE_V3`]; anything else panics). Version 2 is the program of
/// [`payment_program`], unchanged. Version 3 differs in the opening (418 bytes: domain, version
/// field and the frame of the tag are constants, the tag is free), the commitment domain, the
/// note version the origin record must carry (3) and the envelope length (434 bytes).
pub fn payment_program_v(mode: KeyMode, shape: Shape, note_version: u16) -> (Program, PaymentIds) {
    assert!(note_version == NOTE_V2 || note_version == NOTE_V3, "note version {note_version}");
    let op_len = opening::len(note_version);
    let ct_len = envelope_ct(note_version);
    let commitment = commitment_domain(note_version);
    let mut p = Program::new();
    p.narrow = matches!(mode, KeyMode::D2N | KeyMode::D2G | KeyMode::D2W);
    p.keccak_gkr = mode.gkr();
    p.shared_sponge = mode == KeyMode::D2W;
    // Only the zk engine checks the sponges' Keccak-f instances of D2G (through the key's links).
    assert!(cfg!(feature = "keccak-gkr") || !p.keccak_gkr, "suites pa2-d2g-pqzk and pa2-d2w-pqzk need the Keccak GKR");
    // ---- public objects (this order is the public-value order) ----
    let chain = p.public(32);
    let pv = p.public(4);
    let mprime = p.public(4 + AUTHORIZATION_DOMAIN.len() + 4 + 2 + 4 + 80 + 4 + 64);
    let anchor = p.public(64);
    let nullifiers: Vec<ObjId> = (0..shape.n_in).map(|_| p.public(64)).collect();
    let mut opub = vec![];
    for _ in 0..shape.n_out {
        opub.push((p.public(64), p.public(80), p.public(EK), p.public(12), p.public(ct_len)));
    }
    let fee = p.public(8);
    let oroot = p.public(64);
    let (t0, t1, t1v) = (p.public(8), p.public(8), p.public(1));

    // ---- inputs ----
    let mut ins = vec![];
    for u in 0..shape.n_in {
        let op = p.blob(op_len);
        let secret = p.blob(32);
        let sibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
        let sig = p.blob(SIG_BYTES);
        let record = p.blob(record::LEN);
        let osibs: Vec<ObjId> = (0..DEPTH).map(|_| p.blob(64)).collect();
        let (pk, tr_d2, ca, ct_d2) = match mode {
            KeyMode::V1 => (p.blob(PK_BYTES), 0, 0, 0),
            KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => (0, p.blob(64), p.external(64), p.external(64)),
        };
        let s = p.framed(commitment, &[p.whole(op)]);
        let commit = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(op, opening::CHAIN, chain, 0, 32);
        let s = p.framed(SECRET_V2, &[p.whole(chain), p.whole(secret)]);
        let nfb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(nfb, 0, op, opening::NF_BINDING, 64);
        let s = p.framed(NULLIFIER_V2, &[p.whole(chain), p.whole(secret), Seg::Obj(commit, 0, 64)]);
        let nul = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(nul, 0, nullifiers[u], 0, 64);
        // membership (Merkle bits: this path's 32 levels, then the origin path's 32)
        let s = p.framed(MERKLE_LEAF_DOMAIN, &[p.whole(chain), Seg::Obj(commit, 0, 64)]);
        let mut cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        for level in 0..DEPTH {
            let node = p.merkle_level(cur, sibs[level], level as u32, false);
            let s = p.framed(MERKLE_NODE_DOMAIN, &[p.whole(chain), Seg::Obj(node, 0, DIG), Seg::Obj(node, DIG, DIG)]);
            cur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        }
        p.assert_eq(cur, 0, anchor, 0, 64);
        // origin (BIT labels 32 u + level: the index comparator row of input u)
        p.assert_eq(record, record::CHAIN, chain, 0, 32);
        p.assert_eq(record, record::NOTE, commit, 0, 64);
        p.assert_const(record, record::NOTE_VERSION, &note_version.to_be_bytes());
        p.assert_eq(record, record::PROTOCOL, op, opening::CREATION_VERSION, 4);
        let mut ocur = p.hash(RATE_SHA3_512, SHA3_DOMAIN, vec![p.whole(record)], 1);
        for level in 0..DEPTH {
            let node = p.merkle_level(ocur, osibs[level], (INDEX_BITS * u + level) as u32, true);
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
        // authorization key
        let (v1, tr_seg) = match mode {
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
        let dsa = add_mldsa_program(&mut p, sig, tr_seg, SIGNATURE_CONTEXT, vec![mseg]);
        ins.push(InputIds { nullifier: nullifiers[u], op, secret, sibs, pk, tr_d2, ca, ct_d2, sig, record, osibs, commit, v1, dsa });
    }
    p.index_cmp = true;

    // ---- outputs ----
    let mut outs = vec![];
    for (j, &(commit_pub, enc_ctx, kem_pub, nonce, ct_pub)) in opub.iter().enumerate() {
        let _ = j;
        let op = p.blob(op_len);
        let ek = p.blob(EK);
        let m = p.blob(32);
        let s = p.framed(commitment, &[p.whole(op)]);
        let cj = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(cj, 0, commit_pub, 0, 64);
        p.assert_eq(op, opening::CHAIN, chain, 0, 32);
        p.assert_eq(op, opening::CREATION_VERSION, pv, 0, 4);
        let s = p.framed(RECIPIENT_KEY_V2, &[p.whole(chain), p.whole(ek)]);
        let rkb = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        p.assert_eq(rkb, 0, op, opening::RECIPIENT_BINDING, 64);
        let ko = add_kem_hashes(&mut p, ek, m, kem_pub);
        let s = p.framed(RECIPIENT_DOMAIN, &[p.whole(ek)]);
        let rbind = p.hash(RATE_SHA3_512, SHA3_DOMAIN, s, 1);
        let mut aad = vec![frame_len(ENCRYPTION_DOMAIN.len()), Seg::Const(ENCRYPTION_DOMAIN.to_vec())];
        aad.extend([frame_len(2), Seg::Const(SUITE_VERSION.to_be_bytes().to_vec())]);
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
        let spec = GcmSpec { key_obj: key, key_off: 0, nonce_obj: nonce, pt_obj: op, pt_len: op_len, aad, ct_obj };
        register_gcm_lookups(&mut p, &spec);
        outs.push(OutputIds { commit: commit_pub, enc_ctx, kem_pub, nonce, ct_pub, op, ek, m, kem: ko, gcm: spec, kdf: key });
    }

    let checks = ChecksSpec {
        inputs: ins.iter().map(|i| i.op).collect(),
        outputs: outs.iter().map(|o| o.op).collect(),
        records: ins.iter().map(|i| i.record).collect(),
        protocol_version: (pv, 0),
        fee: (fee, 0),
        t0: (t0, 0),
        t1: (t1, 0),
        t1v: (t1v, 0),
    };
    register_checks_v(&mut p, &checks, note_version);

    let ids = PaymentIds { mode, shape, note_version, chain, pv, mprime, anchor, fee, oroot, t0, t1, t1v, ins, outs, checks };
    (p, ids)
}

/// The expected statement objects (public values) of the payment program.
pub fn expected_statement(ids: &PaymentIds, pubp: &PublicPayment) -> ExpectedStatement {
    let mut s = ExpectedStatement::default();
    let mut put = |o: ObjId, v: &[u8]| {
        s.public.insert(o, v.to_vec());
    };
    put(ids.chain, &pubp.chain);
    put(ids.pv, &pubp.pv);
    put(ids.mprime, &pubp.mprime);
    put(ids.anchor, &pubp.anchor);
    for (i, n) in ids.ins.iter().zip(&pubp.nullifiers) {
        put(i.nullifier, n);
    }
    for (j, o) in ids.outs.iter().enumerate() {
        put(o.commit, &pubp.commits[j]);
        put(o.enc_ctx, &pubp.enc_ctx[j]);
        put(o.kem_pub, &pubp.kem[j]);
        put(o.nonce, &pubp.nonce[j]);
        put(o.ct_pub, &pubp.ct[j]);
    }
    put(ids.fee, &pubp.fee);
    put(ids.oroot, &pubp.origin_root);
    put(ids.t0, &pubp.t0);
    put(ids.t1, &pubp.t1);
    put(ids.t1v, &[pubp.t1v]);
    s.count = Some(pubp.origin_count);
    s
}

// ------------------------------------------------------------------------------------------
// prover

pub struct BuiltPayment {
    pub program: Program,
    pub ids: PaymentIds,
    pub airs: Vec<AirRef<SC>>,
    pub traces: Vec<(RowMajorMatrix<F>, Vec<F>)>,
    pub n_program_airs: usize,
    /// the suite's reward maturity the public values were built with
    pub maturity: u64,
    /// the note version of the program
    pub note_version: u16,
    pub mode: KeyMode,
}

/// Build the whole payment proof input for the shape of `fields`.
pub fn build_payment(fields: &TransportFields, expected_ctx: &TransportContext, mode: KeyMode) -> Result<BuiltPayment, String> {
    build_payment_m(fields, expected_ctx, mode, DEV_MATURITY)
}

/// [`build_payment`] under a suite whose reward maturity is `maturity` blocks. The note version
/// is that of the input's openings.
pub fn build_payment_m(fields: &TransportFields, expected_ctx: &TransportContext, mode: KeyMode, maturity: u64) -> Result<BuiltPayment, String> {
    let note_version = fields.note_version().ok_or("the openings are not all of one note version")?;
    build_payment_v(fields, expected_ctx, mode, maturity, note_version)
}

/// [`build_payment_m`] under a suite whose notes have version `note_version`: an input with
/// openings of another version is refused.
pub fn build_payment_v(
    fields: &TransportFields,
    expected_ctx: &TransportContext,
    mode: KeyMode,
    maturity: u64,
    note_version: u16,
) -> Result<BuiltPayment, String> {
    if fields.note_version() != Some(note_version) {
        return Err(format!("this suite's notes have version {note_version}; the input's openings do not"));
    }
    if fields.context != *expected_ctx {
        // the carried context is transport only; a prover refuses a mismatch like the kernel does
        return Err("carried context differs from the expected context".into());
    }
    let pubp = public_payment_v(&fields.statement, expected_ctx, maturity, note_version)?;
    let shape = fields.shape();
    if pubp.shape != shape {
        return Err("witness shape differs from the statement".into());
    }
    let (p, ids) = payment_program_v(mode, shape, note_version);
    let keys: Vec<D2Key> = fields.inputs.iter().map(|i| D2Key::from_pk(&i.pk)).collect();
    let dsa_nats: Vec<MldsaNative> =
        fields.inputs.iter().zip(&keys).map(|(i, k)| MldsaNative::new(&k.a_hat, &k.t1_2d_hat, &i.sig)).collect();
    let mut encs = vec![];
    for o in &fields.outputs {
        encs.push(crate::kem::encaps(&o.ek, &o.m).ok_or("ML-KEM sampling exceeded the fixed stream")?);
    }
    // witness (externals first with placeholders, then the GCM ciphertexts from the evaluated KDF)
    let mut w = Witness::default();
    for (o, v) in expected_statement(&ids, &pubp).public {
        w.bytes.insert(o, v);
    }
    let mut bits = vec![];
    for ((ii, f), (key, nat)) in ids.ins.iter().zip(&fields.inputs).zip(keys.iter().zip(&dsa_nats)) {
        w.bytes.insert(ii.op, f.opening.clone());
        w.bytes.insert(ii.secret, f.secret.clone());
        for l in 0..DEPTH {
            w.bytes.insert(ii.sibs[l], f.siblings[l].to_vec());
            w.bytes.insert(ii.osibs[l], f.origin_siblings[l].to_vec());
        }
        w.bytes.insert(ii.sig, f.sig.clone());
        w.bytes.insert(ii.record, f.record.clone());
        match mode {
            KeyMode::V1 => {
                w.bytes.insert(ii.pk, f.pk.clone());
            }
            KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => {
                w.bytes.insert(ii.tr_d2, key.tr.to_vec());
                w.bytes.insert(ii.ca, key.commit_a().to_vec());
                w.bytes.insert(ii.ct_d2, key.commit_t().to_vec());
            }
        }
        w.bytes.insert(ii.dsa.w1e, nat.w1e.clone());
        bits.extend((0..DEPTH).map(|l| (f.index >> l) & 1 == 1));
        bits.extend((0..DEPTH).map(|l| (f.origin_index >> l) & 1 == 1));
    }
    for ((oi, f), en) in ids.outs.iter().zip(&fields.outputs).zip(&encs) {
        w.bytes.insert(oi.op, f.opening.clone());
        w.bytes.insert(oi.ek, f.ek.clone());
        w.bytes.insert(oi.m, f.m.to_vec());
        w.bytes.insert(oi.kem.ct, en.ct.clone());
        w.bytes.insert(oi.gcm.ct_obj, vec![0; envelope_ct(note_version)]);
    }
    w.bits = bits;
    w.count = Some(pubp.origin_count);
    let nat0 = evaluate(&p, &w);
    for (j, oi) in ids.outs.iter().enumerate() {
        let key: [u8; 32] = nat0.vals[oi.kdf as usize][..32].try_into().unwrap();
        let aad: Vec<u8> = resolve_segs(&oi.gcm.aad, &nat0.vals);
        let ct = crate::aes::gcm_encrypt(&key, &pubp.nonce[j], &aad, &fields.outputs[j].opening);
        w.bytes.insert(oi.gcm.ct_obj, ct);
    }
    let nat = evaluate(&p, &w);
    let ms: Vec<[u8; 32]> = fields.outputs.iter().map(|o| o.m).collect();
    Ok(assemble(mode, shape, p, ids, &nat, &keys, &dsa_nats, &encs, &ms, maturity, note_version))
}

/// The AIRs of a payment shape without a witness, in key order: the program evaluated on zero
/// bytes and the other AIRs built from zero keys. Their preprocessed traces depend on the shape
/// only, so a verifier rebuilds the preprocessed commitment of the shape's key from them.
pub fn setup_airs(mode: KeyMode, shape: Shape, note_version: u16) -> Result<Vec<AirRef<SC>>, String> {
    let (p, ids) = payment_program_v(mode, shape, note_version);
    let nat = evaluate(&p, &crate::verifier::zero_witness(&p));
    let keys = vec![D2Key::from_pk(&[0; PK_BYTES]); shape.n_in];
    let dsa_nats: Vec<MldsaNative> = keys.iter().map(|k| MldsaNative::new(&k.a_hat, &k.t1_2d_hat, &[0; SIG_BYTES])).collect();
    let enc = crate::kem::encaps(&[0; crate::kem::EK_BYTES], &[0; 32]).ok_or("ML-KEM sampling exceeded the fixed stream")?;
    let encs = vec![enc; shape.n_out];
    let ms = vec![[0; 32]; shape.n_out];
    Ok(assemble(mode, shape, p, ids, &nat, &keys, &dsa_nats, &encs, &ms, DEV_MATURITY, note_version).airs)
}

/// AIRs and traces of a payment from its evaluated program.
#[allow(clippy::too_many_arguments)]
fn assemble(
    mode: KeyMode,
    shape: Shape,
    p: Program,
    ids: PaymentIds,
    nat: &crate::program::Native,
    keys: &[D2Key],
    dsa_nats: &[MldsaNative],
    encs: &[crate::kem::Encaps],
    ms: &[[u8; 32]],
    maturity: u64,
    note_version: u16,
) -> BuiltPayment {
    let built = build(&p, nat);
    let n_program_airs = built.airs.len();
    let xor = built.xor.clone();
    assert!(xor.is_none() || built.names.last().map(String::as_str) == Some("xor"));
    let tally = built.byte_tally.clone();
    let mult = move |o: u32, off: usize| *tally.get(&(o, off)).unwrap_or(&0);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (mut airs, mut traces) = (built.airs, built.traces);
    let mut dsa_trs = vec![];
    let t_stage = match mode {
        KeyMode::V1 => {
            let v1s: Vec<(usize, &V1KeyObjs)> = ids.ins.iter().enumerate().map(|(u, i)| (u, i.v1.as_ref().unwrap())).collect();
            let (a, t, trs) = build_v1_key_airs(&v1s, &nat.vals, &rc);
            airs.extend(a);
            traces.extend(t);
            dsa_trs.extend(trs);
            crate::mldsa_air::NTT_OUT
        }
        KeyMode::D2 | KeyMode::D2N | KeyMode::D2G | KeyMode::D2W => {
            let ks: Vec<_> = ids.ins.iter().zip(keys).enumerate().map(|(u, (i, k))| (u, k, i.ca, i.ct_d2)).collect();
            let (a, t) = build_d2_commit_air(&ks, &mult, &rc);
            airs.push(Arc::new(a));
            traces.push((t, vec![]));
            D2_STAGE
        }
    };
    let streams: Vec<Vec<u8>> = ids.ins.iter().map(|i| nat.vals[i.dsa.stream as usize].clone()).collect();
    let dins: Vec<MldsaIn<'_>> = (0..shape.n_in)
        .map(|u| MldsaIn {
            u,
            objs: &ids.ins[u].dsa,
            nat: &dsa_nats[u],
            a_hat: &keys[u].a_hat,
            t1_2d_hat: &keys[u].t1_2d_hat,
            stream: &streams[u],
        })
        .collect();
    let (a, t, trs) = build_mldsa_airs(&dins, &mult, &rc, t_stage, mode.rows());
    airs.extend(a);
    traces.extend(t);
    dsa_trs.extend(trs);
    let kouts: Vec<KemOut<'_>> =
        (0..shape.n_out).map(|j| KemOut { o: j, objs: &ids.outs[j].kem, en: &encs[j], m: &ms[j] }).collect();
    let (a, t, kem_trs) = build_kem_airs(&kouts, &mult, &rc, mode.rows());
    airs.extend(a);
    traces.extend(t);
    let specs: Vec<GcmSpec> = ids.outs.iter().map(|o| o.gcm.clone()).collect();
    let (a, t) = build_gcm_airs_with(&specs, &nat.vals, &mult, &rc, xor.as_deref());
    airs.extend(a);
    traces.extend(t);
    if let Some(x) = &xor {
        traces[n_program_airs - 1] = (crate::program::Built::xor_trace(x), vec![]);
    }
    let (a, t) = build_checks(&ids.checks, &nat.vals, &rc);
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
    BuiltPayment { program: p, ids, airs, traces, n_program_airs, maturity, note_version, mode }
}

fn resolve_segs(segs: &[Seg], vals: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![];
    for s in segs {
        match s {
            Seg::Const(c) => out.extend_from_slice(c),
            Seg::Obj(o, off, n) => out.extend_from_slice(&vals[*o as usize][*off..off + n]),
        }
    }
    out
}

// ------------------------------------------------------------------------------------------
// verifier

/// Verifier of payment proofs of one shape: pinned verifying key (from the AIRs of a setup
/// build; the AIRs depend only on the shape, key mode and note version) and the public statement rebuilt from
/// the canonical statement bytes and the ledger context.
pub struct PaymentVerifier {
    pub inner: ShapeVerifier,
    pub ids: PaymentIds,
    /// the suite's reward maturity (blocks): public value `t1` is rebuilt with it
    pub maturity: u64,
    /// set when `inner.prep` was read from the cache file
    pub(crate) rebuild: Option<crate::prep_cache::Rebuild>,
}

impl PaymentVerifier {
    /// `setup` is any successfully built payment of the shape (its witness is not used: only
    /// the AIR list, which is shape-only).
    pub fn new(engine: Engine, setup: &BuiltPayment) -> Self {
        let extra = setup.airs[setup.n_program_airs..].to_vec();
        let inner = ShapeVerifier::new(engine, setup.program.clone(), extra)
            .with_prep(&setup.airs)
            .expect("the setup build's preprocessed commitment is its key's")
            .with_encoding(crate::wire::Encoding::of(setup.mode));
        Self { inner, ids: setup.ids.clone(), maturity: setup.maturity, rebuild: None }
    }

    pub fn verify(&self, proof: &Proof<SC>, statement_bytes: &[u8], ctx: &TransportContext) -> Result<(), VerifyError> {
        self.inner.verify(proof, &self.expected(statement_bytes, ctx)?)
    }

    /// Verify proof bytes off the wire.
    pub fn verify_bytes(&self, proof: &[u8], statement_bytes: &[u8], ctx: &TransportContext) -> Result<(), VerifyError> {
        let expected = self.expected(statement_bytes, ctx)?;
        let Some(rebuild) = &self.rebuild else {
            return self.inner.verify_bytes(proof, &expected);
        };
        let what = format!("payment {}x{}", self.ids.shape.n_in, self.ids.shape.n_out);
        rebuild.verify(&self.inner, &what, |prep| self.inner.verify_bytes_with(proof, &expected, prep))
    }

    /// The public values of a proof of this statement against `ctx`, flattened in key order:
    /// the values the verifier rebuilds and compares before it checks the proof.
    pub fn public_values(&self, statement_bytes: &[u8], ctx: &TransportContext) -> Result<Vec<F>, VerifyError> {
        let expected = self.expected(statement_bytes, ctx)?;
        Ok(expected_public_values(&self.inner.program, &self.inner.names, self.inner.extra_airs, &expected)?.concat())
    }

    /// The proof of wire bytes `proof` with every opening filled in, once it verifies against the
    /// statement and `ctx`: the input of a circuit that verifies it.
    pub fn full_proof(&self, proof: &[u8], statement_bytes: &[u8], ctx: &TransportContext) -> Result<Proof<SC>, VerifyError> {
        let expected = self.expected(statement_bytes, ctx)?;
        let Some(rebuild) = &self.rebuild else {
            return self.inner.full_proof_with(proof, &expected, self.inner.prep.as_ref());
        };
        let what = format!("payment {}x{}", self.ids.shape.n_in, self.ids.shape.n_out);
        let full = std::sync::Mutex::new(None);
        rebuild.verify(&self.inner, &what, |prep| {
            let p = self.inner.full_proof_with(proof, &expected, prep)?;
            *full.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
            Ok(())
        })?;
        full.into_inner().unwrap_or_else(|e| e.into_inner()).ok_or_else(|| VerifyError::Proof("no proof".into()))
    }

    /// Whether the tree read from the cache file was rebuilt.
    pub fn prep_rebuilt(&self) -> bool {
        self.rebuild.as_ref().is_some_and(|r| r.rebuilt())
    }

    /// Wire bytes of a proof that verifies under this key.
    pub fn encode(&self, proof: &Proof<SC>) -> Result<Vec<u8>, String> {
        self.inner.encode(proof)
    }

    fn expected(&self, statement_bytes: &[u8], ctx: &TransportContext) -> Result<ExpectedStatement, VerifyError> {
        let pubp = public_payment_v(statement_bytes, ctx, self.maturity, self.ids.note_version).map_err(VerifyError::Statement)?;
        if pubp.shape != self.ids.shape {
            return Err(VerifyError::Statement("statement shape differs from the verifier's".into()));
        }
        Ok(expected_statement(&self.ids, &pubp))
    }
}

/// The public objects in program order with their values (for inspection).
pub fn public_objects(ids: &PaymentIds, pubp: &PublicPayment) -> HashMap<ObjId, Vec<u8>> {
    expected_statement(ids, pubp).public
}

/// Bench workload: a payment fixture file (input bytes) in the given key mode.
pub fn bench_payment(path: &str, mode: KeyMode) -> (Vec<AirRef<SC>>, Vec<(RowMajorMatrix<F>, Vec<F>)>) {
    let bytes = std::fs::read(path).expect("fixture (run the payment_air tests once)");
    let f = parse_transport_input(&bytes).expect("fixture parses");
    let b = build_payment(&f, &f.context, mode).expect("payment builds");
    (b.airs, b.traces)
}
