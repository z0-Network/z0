//! Bond exit as ONE proof, differential against `evaluate_transport_bond_exit` (z0-stake).

mod common;

use common::*;
use stake_air::{
    exit::{build_exit_with, encode_exit_input, parse_exit_input, ExitFields, ExitIds, ExitVerifier},
    field::Fe,
    layout::{self, bond, hash_fields},
    prove::{decode_proof, encode_proof, Keys},
};
use z0_core::Amount;
use z0_crypto::seal_for_relation;
use z0_relation::{output_encryption_context, NoteOpening, NoteParameters, NotePolicy, PaymentOutput, NATIVE_ASSET_ID};
use z0_stake::{
    encode_private_transport_bond_exit, evaluate_transport_bond_exit_with, BondExitStatement, BondExitWitness, BondNote, ExitOutputWitness, TransportBondExitContext,
    DENOMINATIONS,
};
use zeroize::Zeroizing;

const FEE: u64 = 1_000;
const EXIT_EPOCH: u64 = 59;

#[derive(Clone)]
struct Exit {
    st: BondExitStatement,
    f: ExitFields,
    ctx: TransportBondExitContext,
    signer: u8,
}

impl Exit {
    fn resign(&mut self) {
        self.f.statement = self.st.canonical_bytes().unwrap();
        let key = auth(self.signer);
        self.f.sig = key.sign(&self.st.authorization_context().unwrap(), &self.st.authorization_message().unwrap()).unwrap();
    }
    fn bytes(&self) -> Vec<u8> {
        encode_exit_input(&self.f)
    }
}

fn set_ctx(e: &mut Exit, f: impl Fn(&mut TransportBondExitContext)) {
    f(&mut e.ctx);
    f(&mut e.f.context);
}

fn make(exit_epoch: u64, b: &BondBytes, k: [u8; 32], fee: u64, recipient_seed: u8) -> Exit {
    let (anchor, sibs) = tree32(&CHAIN, &b.commitment(), 0x1357_9bdf, 0x44);
    let owner = auth(0x10);
    let recipient = kem(recipient_seed);
    let cap = capability(&owner, &recipient, &nf(0x15));
    let amount = b.denomination.checked_sub(Amount::from_atomic(fee)).unwrap_or(Amount::ZERO);
    let note = NoteOpening::new_recipient(
        NoteParameters { chain_id: CHAIN, creation_version: PROTOCOL, asset_id: NATIVE_ASSET_ID, amount, serial: [0x16; 32], policy: NotePolicy::Payment },
        &cap,
        [0x17; 32],
    )
    .unwrap();
    let commitment = note.commitment();
    let ectx = output_encryption_context(CHAIN, PROTOCOL, TAG, 0, &commitment).unwrap();
    let (envelope, encryption) = seal_for_relation(&recipient.public_key(), &ectx, &note.private_opening_bytes()).unwrap();
    let m: [u8; 32] = *encryption.private_prover_randomness();
    let st = BondExitStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        bond_nullifier: hash_fields(layout::BOND_NULLIFIER_DOMAIN, &[&CHAIN, &[0x12; 32], &b.commitment()]),
        exit_tag: hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k]),
        denomination: b.denomination,
        exit_epoch,
        output: PaymentOutput { commitment, envelope },
        native_fee: Amount::from_atomic(fee),
    };
    let ctx = TransportBondExitContext { chain_id: CHAIN, protocol_version: PROTOCOL, validation_tag: TAG, anchor, parent_height: exit_epoch * stake_params().epoch_blocks - 1 };
    let f = ExitFields {
        statement: vec![],
        context: ctx.clone(),
        bond: b.bytes(),
        nf: [0x12; 32],
        k,
        index: 0x1357_9bdf,
        siblings: sibs,
        pk: owner.public_key(),
        sig: vec![],
        capability: cap.to_bytes(),
        serial: [0x16; 32],
        blinding: [0x17; 32],
        m,
    };
    let mut e = Exit { st, f, ctx, signer: 0x10 };
    e.resign();
    e
}

fn standard() -> Exit {
    let k = k_bytes(0x13);
    make(EXIT_EPOCH, &BondBytes::standard(&k, 0x40), k, FEE, 0x14)
}

struct Harness {
    keys: Keys,
    v: ExitVerifier,
    agree: usize,
    accepted: usize,
}

impl Harness {
    fn new() -> Self {
        let e = standard();
        let setup = build_exit_with(&e.f, &e.ctx, &stake_params()).expect("setup build");
        let t = std::time::Instant::now();
        let keys = Keys::new(&setup.airs);
        eprintln!("keygen {:.1} s, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), setup.airs.len(), setup.cells());
        let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
        Self { keys, v: ExitVerifier { inner, ids: setup.ids.clone(), params: stake_params() }, agree: 0, accepted: 0 }
    }
    fn circuit(&self, bytes: &[u8], ctx: &TransportBondExitContext) -> (Result<(), String>, Option<Vec<u8>>) {
        let Some(f) = parse_exit_input(bytes) else { return (Err("parse".into()), None) };
        let built = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_exit_with(&f, ctx, &stake_params()))) {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return (Err(e), None),
            Err(_) => return (Err("witness generation panicked".into()), None),
        };
        let t = std::time::Instant::now();
        let proof = match self.keys.prove(built.traces) {
            Ok(p) => p,
            Err(e) => return (Err(e), None),
        };
        let pt = t.elapsed().as_secs_f64();
        let pb = encode_proof(&proof);
        let t = std::time::Instant::now();
        let r = self.v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"));
        eprintln!("  prove {pt:.2} s, verify {:.2} s, proof {} bytes", t.elapsed().as_secs_f64(), pb.len());
        (r, Some(pb))
    }
    fn case(&mut self, label: &str, e: &Exit) -> Option<Vec<u8>> {
        let bytes = e.bytes();
        let oracle = evaluate_transport_bond_exit_with(&bytes, &e.ctx, &stake_params());
        let (circuit, proof) = self.circuit(&bytes, &e.ctx);
        eprintln!("CASE {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept"), circuit.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
        self.agree += 1;
        self.accepted += oracle.is_ok() as usize;
        proof
    }
}

fn edit(base: &Exit, f: impl FnOnce(&mut Exit)) -> Exit {
    let mut e = base.clone();
    f(&mut e);
    e
}

fn with_bond(base: &Exit, f: impl FnOnce(&mut BondBytes)) -> Exit {
    let mut b = BondBytes::standard(&base.f.k, 0x40);
    f(&mut b);
    make(base.st.exit_epoch, &b, base.f.k, FEE, 0x14)
}

#[test]
fn setup_airs_have_the_preprocessed_traces_of_an_exit() {
    let e = standard();
    let built = build_exit_with(&e.f, &e.ctx, &stake_params()).expect("build");
    let setup = stake_air::exit::setup_airs(note_version()).expect("setup AIRs");
    assert_eq!(setup.len(), built.airs.len());
    assert!(preprocessed(&setup) == preprocessed(&built.airs));
}

/// One bond exit proof on the wire: size, cost, and refusal of changed bytes by the node entry.
#[test]
#[ignore]
fn bond_exit_wire_size() {
    let e = standard();
    let built = build_exit_with(&e.f, &e.ctx, &stake_params()).expect("build");
    let keys = Keys::new(&built.airs);
    let t = std::time::Instant::now();
    let inner = keys
        .shape_verifier(stake_air::engine(20), &built.program, built.airs.len() - built.n_program_airs)
        .with_prep(&stake_air::exit::setup_airs(note_version()).expect("setup AIRs"))
        .expect("the setup AIRs rebuild the key's preprocessed commitment");
    let load_s = t.elapsed().as_secs_f64();
    let v = ExitVerifier { inner, ids: built.ids.clone(), params: stake_params() };
    let t = std::time::Instant::now();
    let proof = keys.prove(built.traces).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let full = encode_proof(&proof);
    let bytes = v.inner.encode(&proof).unwrap();
    let report = bits(&keys.vk, &proof);
    let mut sv = stake_air::verifier::StakeVerifier::with_params(stake_params());
    sv.exit = Some(v);
    let t = std::time::Instant::now();
    sv.verify_bond_exit(&e.f.statement, &bytes, &e.ctx).expect("the exit verifies");
    let verify_s = t.elapsed().as_secs_f64();
    eprintln!(
        "bond exit {}: {} bytes on the wire ({} engine encoding), prove {prove_s:.1} s, verify from bytes {verify_s:.2} s, \
         verifier load {load_s:.2} s, {}, {report}",
        payment_air::PARAMS_ID,
        bytes.len(),
        full.len(),
        peak_rss()
    );
    for b in changed_wire(&bytes, 48) {
        assert!(sv.verify_bond_exit(&e.f.statement, &b, &e.ctx).is_err());
    }
    if full != bytes {
        assert!(sv.verify_bond_exit(&e.f.statement, &full, &e.ctx).is_err(), "engine encoding on the wire");
    }
}

#[test]
fn exit_transport_matches_stake_dev_encoder() {
    let e = standard();
    let k = e.f.k;
    let bond = BondNote::from_private_bytes(&e.f.bond).unwrap();
    let cap = z0_relation::RecipientCapability::from_bytes(&e.f.capability, CHAIN).unwrap();
    let w = BondExitWitness {
        bond,
        nullifier_secret: nf(0x12),
        stake_secret: z0_stake::StakeSecret::from_backup(Zeroizing::new(k)).unwrap(),
        membership: z0_relation::MerklePath::new(e.f.index, e.f.siblings.clone()).unwrap(),
        owner_public_key: e.f.pk.clone(),
        authorization: e.f.sig.clone(),
        output: ExitOutputWitness {
            capability: cap,
            serial: e.f.serial,
            blinding: Zeroizing::new(e.f.blinding),
            encryption: z0_crypto::EncryptionWitness::from_private_prover_randomness(&Zeroizing::new(e.f.m)),
        },
    };
    let theirs = encode_private_transport_bond_exit(&e.st, &e.ctx, &w).unwrap();
    assert_eq!(theirs.as_slice(), e.bytes().as_slice());
    evaluate_transport_bond_exit_with(&e.bytes(), &e.ctx, &stake_params()).expect("valid exit fixture");
}

#[test]
fn bond_exit_differential() {
    let mut h = Harness::new();
    let base = standard();
    let ok = h.case("valid (exit at unlock + 7)", &base).expect("valid proof");
    let k = base.f.k;
    let late = make(70, &BondBytes::standard(&k, 0x40), k, FEE, 0x14);
    h.case("valid (exit at epoch 70)", &late);
    let mut b10 = BondBytes::standard(&k, 0x40);
    b10.denomination = DENOMINATIONS[1];
    h.case("valid 10k bond, zero fee", &make(EXIT_EPOCH, &b10, k, 0, 0x14));

    // P2 verifier cases on the valid proof
    let proof = decode_proof(&ok).unwrap();
    let mut p2 = 0;
    fn refuse<E: std::fmt::Debug>(label: &str, r: Result<(), E>) {
        eprintln!("CASE {label}: oracle n/a | verifier {:?}", r.as_ref().map(|_| "accept"));
        assert!(r.is_err(), "{label} must be refused");
    }
    refuse("other statement (exit at 70)", h.v.verify(&proof, &late.f.statement, &late.ctx));
    for (label, ch) in [
        ("context anchor", Box::new(|c: &mut TransportBondExitContext| c.anchor[0] ^= 1) as Box<dyn Fn(&mut TransportBondExitContext)>),
        ("context validation tag", Box::new(|c| c.validation_tag[3] ^= 1)),
        ("context protocol version", Box::new(|c| c.protocol_version = 2)),
        ("context parent height in another epoch", Box::new(|c| c.parent_height += stake_params().epoch_blocks)),
        ("context chain", Box::new(|c| c.chain_id[0] ^= 1)),
    ] {
        let mut c = base.ctx.clone();
        ch(&mut c);
        refuse(label, h.v.verify(&proof, &base.f.statement, &c));
        p2 += 1;
    }
    let mut s = base.f.statement.clone();
    let at = s.len() / 2;
    s[at] ^= 1;
    refuse("flipped statement byte", h.v.verify(&proof, &s, &base.ctx));
    for at in [8usize, ok.len() / 2, ok.len() - 9] {
        let mut b = ok.clone();
        b[at] ^= 1;
        let r = decode_proof(&b).map_err(|e| format!("{e}")).and_then(|p| h.v.verify(&p, &base.f.statement, &base.ctx).map_err(|e| format!("{e:?}")));
        refuse(&format!("proof byte flip at {at}"), r);
        p2 += 1;
    }
    p2 += 2;
    // the same valid proof under the other profile's relation parameters (same keys)
    let other = other_params();
    let mine = std::mem::replace(&mut h.v.params, other);
    refuse("valid proof, verifier with the other profile's epoch/maturity", h.v.verify(&proof, &base.f.statement, &base.ctx));
    h.v.params = mine;
    p2 += 1;
    // the same valid proof and input under the other note version (same heights, same keys)
    let mine = std::mem::replace(&mut h.v.params, other_note_params());
    refuse("valid proof, verifier with the other note version", h.v.verify(&proof, &base.f.statement, &base.ctx));
    h.v.params = mine;
    refuse("valid input, native relation with the other note version", evaluate_transport_bond_exit_with(&base.bytes(), &base.ctx, &other_note_params()).map(|_| ()));
    assert!(build_exit_with(&base.f, &base.ctx, &other_note_params()).is_err(), "no witness under the other note version");
    p2 += 2;

    let mut cases: Vec<(String, Exit)> = vec![];
    let mut push = |l: &str, e: Exit| cases.push((l.to_string(), e));
    push("exit before unlock + 7 (epoch 58, consistent)", make(58, &BondBytes::standard(&k, 0x40), k, FEE, 0x14));
    push("exit at epoch 6 (< lag)", {
        let mut b = BondBytes::standard(&k, 0x40);
        b.activation = 0;
        b.unlock = 1;
        make(6, &b, k, FEE, 0x14)
    });
    push("wrong nullifier secret byte", edit(&base, |e| e.f.nf[3] ^= 1));
    push("wrong nullifier secret, consistent nullifier (re-signed)", edit(&base, |e| {
        e.f.nf = [0x21; 32];
        e.st.bond_nullifier = hash_fields(layout::BOND_NULLIFIER_DOMAIN, &[&CHAIN, &[0x21; 32], &BondBytes::standard(&k, 0x40).commitment()]);
        e.resign()
    }));
    push("wrong secret k byte", edit(&base, |e| e.f.k[7] ^= 1));
    let k2 = k_bytes(0x77);
    push("wrong secret k', consistent exit tag (re-signed)", edit(&base, |e| {
        e.f.k = k2;
        e.st.exit_tag = hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k2]);
        e.resign()
    }));
    push("exit tag of another k (re-signed)", edit(&base, |e| {
        e.st.exit_tag = hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k2]);
        e.resign()
    }));
    let mut knc = Fe::p_minus_1_bytes();
    let mut carry = 4u16;
    for i in (0..32).rev() {
        let v = knc[i] as u16 + carry;
        knc[i] = v as u8;
        carry = v >> 8;
    }
    push("non-canonical k = p + 3 (consistent)", make(EXIT_EPOCH, &BondBytes::standard(&knc, 0x40), knc, FEE, 0x14));
    push("bond opening blinding byte", edit(&base, |e| e.f.bond[bond::LEN - 1] ^= 1));
    push("wrong bond: another serial, not in the tree", edit(&base, |e| e.f.bond = BondBytes::standard(&k, 0x41).bytes()));
    push("membership sibling byte", edit(&base, |e| e.f.siblings[30][1] ^= 1));
    push("membership index bit", edit(&base, |e| e.f.index ^= 1));
    push("bond creation version 2", with_bond(&base, |b| b.creation_version = 2));
    push("bond activation >= unlock", with_bond(&base, |b| {
        b.activation = 52;
        b.unlock = 52
    }));
    push("bond voting key = owner key", with_bond(&base, |b| b.voting_binding = b.owner_binding));
    push("bond with another chain", with_bond(&base, |b| b.chain = [0x5b; 32]));
    push("bond denomination 10k, statement 1k (re-signed)", edit(&base, |e| {
        let mut b = BondBytes::standard(&k, 0x40);
        b.denomination = DENOMINATIONS[1];
        let n = make(EXIT_EPOCH, &b, k, FEE, 0x14);
        e.f.bond = n.f.bond.clone();
        e.f.siblings = n.f.siblings.clone();
        e.st.anchor = n.st.anchor;
        e.st.bond_nullifier = n.st.bond_nullifier;
        set_ctx(e, |c| c.anchor = n.st.anchor);
        e.resign()
    }));
    push("wrong owner key (another key signs, its pk supplied)", edit(&base, |e| {
        e.signer = 0x55;
        e.f.pk = auth(0x55).public_key();
        e.resign()
    }));
    push("voting key signs the exit (voting pk supplied)", edit(&base, |e| {
        e.signer = 0x11;
        e.f.pk = auth(0x11).public_key();
        e.resign()
    }));
    push("signature z byte", edit(&base, |e| e.f.sig[1200] ^= 1));
    push("statement fee + 1 (re-signed)", edit(&base, |e| {
        e.st.native_fee = Amount::from_atomic(FEE + 1);
        e.resign()
    }));
    push("fee = denomination (zero output)", make(EXIT_EPOCH, &BondBytes::standard(&k, 0x40), k, DENOMINATIONS[0].atomic(), 0x14));
    push("output encryption randomness byte", edit(&base, |e| e.f.m[0] ^= 1));
    push("output blinding byte", edit(&base, |e| e.f.blinding[9] ^= 1));
    push("output serial byte", edit(&base, |e| e.f.serial[0] ^= 1));
    push("output capability for another recipient key", edit(&base, |e| e.f.capability = capability(&auth(0x10), &kem(0x18), &nf(0x15)).to_bytes()));
    push("context exit epoch differs (parent in epoch 60)", edit(&base, |e| set_ctx(e, |c| c.parent_height += stake_params().epoch_blocks)));
    push("context anchor differs", edit(&base, |e| set_ctx(e, |c| c.anchor[5] ^= 1)));
    push("context validation tag differs", edit(&base, |e| set_ctx(e, |c| c.validation_tag[0] ^= 1)));
    push("carried context differs", edit(&base, |e| e.f.context.parent_height -= 1));
    push("statement denomination 100k (re-signed)", edit(&base, |e| {
        e.st.denomination = DENOMINATIONS[2];
        e.resign()
    }));
    for (label, e) in &cases {
        h.case(label, e);
    }
    let _ = std::any::type_name::<ExitIds>();
    eprintln!("SUMMARY bond exit: {} differential cases agree ({} accepted), {} P2 verifier refusals", h.agree, h.accepted, p2 + 2);
    // Stake statement v3: the exit epoch is the ledger's check (the unbond request), so the
    // relations also accept the exits at epochs 58 and 6.
    assert_eq!(h.accepted, if open_bonds() { 5 } else { 3 });
}

#[test]
fn write_bench_fixture() {
    // The bench fixtures hold version 2 notes. A STAKE_NOTE=3 run writes its own next to them.
    let dir = if note_version() == 3 { "bench/fixtures/note3" } else { "bench/fixtures" };
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/exit.bin"), standard().bytes()).unwrap();
}

/// A cached preprocessed tree that changes under a loaded verifier is rebuilt from the AIRs once,
/// the proof is checked again, and the rebuilt tree is kept.
#[cfg(all(feature = "pqzk", unix))]
#[test]
fn cached_tree_is_rebuilt_when_a_proof_fails_against_it() {
    use stake_air::{prove::LOG_STACKED, suite::{add_verifier_cached, StakeProgram}, verifier::StakeVerifier};
    let e = standard();
    let built = build_exit_with(&e.f, &e.ctx, &stake_params()).expect("build");
    let keys = Keys::new(&built.airs);
    let proof = keys.prove(built.traces).expect("proves");
    let dir = std::env::temp_dir().join(format!("stake-air-prep-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut v = StakeVerifier::with_params(stake_params());
    add_verifier_cached(&mut v, StakeProgram::Exit, keys.vk.clone(), LOG_STACKED, Some(&dir)).expect("verifier");
    let file = dir.join("prep_exit.bin");
    let written = std::fs::read(&file).expect("the tree is cached");
    let bytes = v.exit.as_ref().unwrap().inner.encode(&proof).unwrap();
    v.verify_bond_exit(&e.f.statement, &bytes, &e.ctx).expect("verifies from the cache");
    let mut wrong = bytes.clone();
    let at = wrong.len() / 2;
    wrong[at] ^= 1;
    assert!(v.verify_bond_exit(&e.f.statement, &wrong, &e.ctx).is_err());
    assert!(!v.prep_rebuilt(StakeProgram::Exit), "a wrong proof alone leaves an intact file in place");

    let mut bad = written.clone();
    bad[written.len() / 4..written.len() * 3 / 4].iter_mut().for_each(|b| *b ^= 0x55);
    let mut f = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    std::io::Write::write_all(&mut f, &bad).unwrap();
    drop(f);
    v.verify_bond_exit(&e.f.statement, &bytes, &e.ctx).expect("verifies with a rebuilt tree");
    assert!(v.prep_rebuilt(StakeProgram::Exit));
    v.verify_bond_exit(&e.f.statement, &bytes, &e.ctx).expect("and keeps it");
    assert!(v.verify_bond_exit(&e.f.statement, &wrong, &e.ctx).is_err(), "a changed proof is still refused");

    // without a cache directory nothing is rebuilt and nothing is written
    let mut plain = StakeVerifier::with_params(stake_params());
    add_verifier_cached(&mut plain, StakeProgram::Exit, keys.vk.clone(), LOG_STACKED, None).expect("verifier");
    plain.verify_bond_exit(&e.f.statement, &bytes, &e.ctx).expect("verifies");
    std::fs::remove_dir_all(&dir).ok();
}
