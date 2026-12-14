//! Attestation + claim as ONE proof, decided differentially against `evaluate_transport_attestation`
//! (z0-stake, the specification): for every case the circuit (witness generation + proof +
//! `AttestationVerifier` with the expected statement and context) accepts iff the oracle accepts.
//!
//! Cases: the accept/refuse set of the P2 verifier tests (`pipeline/verifier/tests/stake.rs`:
//! other statement, six context fields, flipped statement byte, rewritten public values,
//! tampered proof bytes) plus witness mutations (secret, epoch, bond, context, reward, tag,
//! keys, signature, membership, version, denomination).

mod common;

use common::*;
use stake_air::{
    attest::{build_attestation, parse_attestation_input, setup_airs, AttestationVerifier, AttestIds},
    layout::{bond, hash_fields},
    prove::{decode_proof, encode_proof, Keys},
};
use z0_core::Amount;
use z0_crypto::AuthorizationKey;
use z0_relation::key_binding;
use z0_stake::{evaluate_transport_attestation, extract_equivocation_key, TransportAttestationContext, DENOMINATIONS};

struct Harness {
    keys: Keys,
    v: AttestationVerifier,
    agree: usize,
    accepted: usize,
}

impl Harness {
    fn new() -> Self {
        let a = attest(&AttestSpec::default());
        let f = parse_attestation_input(&a.bytes()).unwrap();
        let setup = build_attestation(&f, &a.ctx).expect("setup build");
        let t = std::time::Instant::now();
        let keys = Keys::new(&setup.airs);
        eprintln!("keygen {:.1} s, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), setup.airs.len(), setup.cells());
        let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
        let v = AttestationVerifier { inner, ids: setup.ids.clone() };
        Self { keys, v, agree: 0, accepted: 0 }
    }

    /// Circuit verdict on bytes (prover + verifier), and the proof if any.
    fn circuit(&self, bytes: &[u8], ctx: &TransportAttestationContext) -> (Result<(), String>, Option<Vec<u8>>) {
        let Some(f) = parse_attestation_input(bytes) else { return (Err("parse".into()), None) };
        let built = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_attestation(&f, ctx))) {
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
        let bytes = encode_proof(&proof);
        let t = std::time::Instant::now();
        let r = self.v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"));
        eprintln!("  prove {pt:.2} s, verify {:.2} s, proof {} bytes", t.elapsed().as_secs_f64(), bytes.len());
        (r, Some(bytes))
    }

    fn case(&mut self, label: &str, a: &Attest) -> Option<Vec<u8>> {
        self.case_ctx(label, &a.bytes(), &a.ctx)
    }

    fn case_ctx(&mut self, label: &str, bytes: &[u8], ctx: &TransportAttestationContext) -> Option<Vec<u8>> {
        let oracle = evaluate_transport_attestation(bytes, ctx);
        let (circuit, proof) = self.circuit(bytes, ctx);
        eprintln!("CASE {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept"), circuit.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
        self.agree += 1;
        self.accepted += oracle.is_ok() as usize;
        proof
    }
}

fn edit(base: &Attest, f: impl FnOnce(&mut Attest)) -> Attest {
    let mut a = base.clone();
    f(&mut a);
    a
}

/// Rebuild the tree around the current bond bytes (statement and context anchors follow).
fn retree(a: &mut Attest) {
    let (root, sibs) = tree32(&CHAIN, &hash_fields(stake_air::layout::BOND_COMMITMENT_DOMAIN, &[&a.f.bond]), a.f.index, 0x33);
    a.f.siblings = sibs;
    a.st.snapshot_anchor = root;
    a.ctx.snapshot_anchor = root;
    a.f.context.snapshot_anchor = root;
}

fn set_epoch(a: &mut Attest, epoch: u64) {
    a.st.epoch = epoch;
    a.ctx.epoch = epoch;
    a.f.context.epoch = epoch;
    a.st.vote_nullifier = vote_nullifier(&a.f.k, epoch);
    a.st.equivocation_tag = equivocation_tag(&a.f.k, epoch, &a.st.checkpoint_id);
}

fn with_bond(base: &Attest, f: impl FnOnce(&mut BondBytes)) -> Attest {
    let mut b = BondBytes::standard(&base.f.k, 0x40);
    f(&mut b);
    edit(base, |a| {
        a.f.bond = b.bytes();
        retree(a);
        a.resign();
    })
}

#[test]
fn attestation_differential() {
    let mut h = Harness::new();
    let base = attest(&AttestSpec::default());

    // ---- accepted ----
    let ok = h.case("valid (epoch 30)", &base).expect("valid proof");
    let first = edit(&base, |a| {
        set_epoch(a, ACTIVATION);
        a.resign()
    });
    h.case("valid at the activation epoch", &first);
    let last = edit(&base, |a| {
        set_epoch(a, UNLOCK - 1);
        a.resign()
    });
    h.case("valid at the last epoch (unlock - 1)", &last);
    let next = edit(&base, |a| {
        set_epoch(a, ATTEST_EPOCH + 1);
        a.resign()
    });
    h.case("valid next epoch (another statement of the same bond)", &next);
    let mut spec = AttestSpec::default();
    spec.bond.denomination = DENOMINATIONS[1];
    let big = attest(&spec);
    h.case("valid 10k bond", &big);
    let other_cp = edit(&base, |a| {
        a.st.checkpoint_id = [0xC1; 64];
        a.ctx.checkpoint_id = [0xC1; 64];
        a.f.context.checkpoint_id = [0xC1; 64];
        a.st.equivocation_tag = equivocation_tag(&a.f.k, ATTEST_EPOCH, &[0xC1; 64]);
        a.resign()
    });
    h.case("valid second checkpoint, same epoch (equivocation half)", &other_cp);
    // both halves are valid proofs; the pair reveals k natively (evidence path)
    let ev = extract_equivocation_key(&base.st, &other_cp.st).expect("equivocation extracts k");
    assert_eq!(ev.stake_secret().export_backup().as_ref(), &base.f.k);

    // ---- P2 verifier cases (pipeline/verifier/tests/stake.rs), on the valid proof ----
    let proof = decode_proof(&ok).unwrap();
    let mut p2 = 0;
    fn refuse<E: std::fmt::Debug>(label: &str, r: Result<(), E>) {
        eprintln!("CASE {label}: oracle n/a | verifier {:?}", r.as_ref().map(|_| "accept"));
        assert!(r.is_err(), "{label} must be refused");
    }
    refuse("other statement (next epoch) with its context", h.v.verify(&proof, &next.f.statement, &next.ctx));
    p2 += 1;
    let fields: Vec<(&str, Box<dyn Fn(&mut TransportAttestationContext)>)> = vec![
        ("context epoch + 1", Box::new(|c| c.epoch += 1)),
        ("context checkpoint", Box::new(|c| c.checkpoint_id[0] ^= 1)),
        ("context snapshot anchor", Box::new(|c| c.snapshot_anchor[63] ^= 1)),
        ("context B + 1", Box::new(|c| c.reward_budget = Amount::from_atomic(c.reward_budget.atomic() + 1))),
        ("context W x 2", Box::new(|c| c.eligible_weight = Amount::from_atomic(c.eligible_weight.atomic() * 2))),
        ("context validation tag", Box::new(|c| c.validation_tag[0] ^= 1)),
    ];
    for (label, e) in &fields {
        let mut c = base.ctx.clone();
        e(&mut c);
        refuse(label, h.v.verify(&proof, &base.f.statement, &c));
        p2 += 1;
    }
    let mut s = base.f.statement.clone();
    let at = s.len() / 2;
    s[at] ^= 1;
    refuse("flipped statement byte", h.v.verify(&proof, &s, &base.ctx));
    p2 += 1;
    // public values rewritten to the next statement's: the proof binds them
    let mut pr = decode_proof(&ok).unwrap();
    let pubs = stake_air::attest::public_attestation(&next.f.statement, &next.ctx, &z0_stake::checkpoint_duty_id()).unwrap();
    let want = stake_air::attest::expected_statement(&h.v.ids, &pubs);
    let pv = payment_air::verifier::expected_public_values(&h.v.inner.program, &h.v.inner.names, h.v.inner.extra_airs, &want).unwrap();
    pr.public_values = pv;
    refuse("public values rewritten to another statement", h.v.verify(&pr, &next.f.statement, &next.ctx));
    p2 += 1;
    for at in [8usize, ok.len() / 3, ok.len() / 2, ok.len() - 9] {
        let mut b = ok.clone();
        b[at] ^= 1;
        let r = decode_proof(&b).map_err(|e| format!("{e}")).and_then(|p| h.v.verify(&p, &base.f.statement, &base.ctx).map_err(|e| format!("{e:?}")));
        refuse(&format!("proof byte flip at {at}"), r);
        p2 += 1;
    }
    assert!(decode_proof(&ok[..ok.len() - 1]).map(|p| h.v.verify(&p, &base.f.statement, &base.ctx).is_ok()).unwrap_or(false) == false);
    assert!(decode_proof(&[]).is_err());
    p2 += 2;

    // ---- witness / statement mutations (all refused by the oracle) ----
    let mut cases: Vec<(String, Attest)> = vec![];
    let mut push = |l: &str, a: Attest| cases.push((l.to_string(), a));
    push("wrong secret: k byte flipped", edit(&base, |a| a.f.k[5] ^= 1));
    let k2 = k_bytes(0x77);
    push("wrong secret, consistent (vn and tag of k', re-signed)", edit(&base, |a| {
        a.f.k = k2;
        a.st.vote_nullifier = vote_nullifier(&k2, ATTEST_EPOCH);
        a.st.equivocation_tag = equivocation_tag(&k2, ATTEST_EPOCH, &a.st.checkpoint_id);
        a.resign()
    }));
    // non-canonical k = k_small + p: same tag value mod p; bond bound to the non-canonical bytes
    let mut kb = k_bytes(0x00);
    kb[0] = 0;
    kb[31] = 3; // k = 3
    let mut knc = stake_air::field::Fe::p_minus_1_bytes();
    // knc = p - 1 + 4 = p + 3 (fits: p + 3 < 2^255)
    let mut carry = 4u16;
    for i in (0..32).rev() {
        let v = knc[i] as u16 + carry;
        knc[i] = v as u8;
        carry = v >> 8;
    }
    let mut spec = AttestSpec::default();
    spec.k = knc;
    spec.bond = BondBytes::standard(&knc, 0x40);
    push("non-canonical stake secret k = p + 3 (consistent)", attest(&spec));
    push("context epoch differs from the statement", edit(&base, |a| {
        a.ctx.epoch += 1;
        a.f.context.epoch += 1
    }));
    push("epoch before activation (consistent, re-signed)", edit(&base, |a| {
        set_epoch(a, ACTIVATION - 1);
        a.resign()
    }));
    // An open-ended bond (stake statement v3) has no unlock: accepted then.
    push(if open_bonds() { "epoch 52 (open-ended bond: no unlock)" } else { "epoch = unlock (expired, consistent)" }, edit(&base, |a| {
        set_epoch(a, UNLOCK);
        a.resign()
    }));
    if open_bonds() {
        // Stake statement v3: the ended-set non-membership.
        let tag = hash_fields(stake_air::layout::EXIT_TAG_DOMAIN, &[&CHAIN, &base.f.k]);
        let mut ended = ended_set();
        ended.insert(tag);
        push("v3: the bond's own end tag in the ended set (root re-signed, old witness)", edit(&base, |a| {
            a.st.ended_root = Some(ended.root(&CHAIN));
            a.resign()
        }));
        push("v3: ended-set witness low byte", edit(&base, |a| a.f.ended.as_mut().unwrap().low[63] ^= 1));
        push("v3: ended-set witness sibling byte", edit(&base, |a| a.f.ended.as_mut().unwrap().siblings[3][0] ^= 1));
        push("v3: ended-set witness index bit", edit(&base, |a| a.f.ended.as_mut().unwrap().index ^= 1));
        push("v2 statement (no ended root) of an open-ended bond (re-signed)", edit(&base, |a| {
            a.st.ended_root = None;
            a.f.ended = None;
            a.resign()
        }));
    }
    push("wrong bond: other serial, not in the tree", edit(&base, |a| {
        let mut b = BondBytes::standard(&a.f.k, 0x41);
        b.serial = [0x99; 32];
        a.f.bond = b.bytes();
    }));
    push("bond opening blinding byte", edit(&base, |a| a.f.bond[bond::LEN - 1] ^= 1));
    push("bond opening domain byte (re-treed)", edit(&base, |a| {
        a.f.bond[5] ^= 1;
        retree(a);
        a.resign()
    }));
    push("bond with another chain (re-treed)", with_bond(&base, |b| b.chain = [0x5b; 32]));
    push("bond creation version 2 > protocol 1 (re-treed)", with_bond(&base, |b| b.creation_version = 2));
    push("bond denomination 10k, statement 1k (re-treed)", with_bond(&base, |b| b.denomination = DENOMINATIONS[1]));
    push("bond voting key = owner key (re-treed, owner signs)", {
        let mut a = with_bond(&base, |b| b.voting_binding = b.owner_binding);
        a.signer = 0x10;
        a.f.pk = auth(0x10).public_key();
        a.resign();
        a
    });
    push("bond activation > unlock (re-treed)", with_bond(&base, |b| {
        b.activation = 40;
        b.unlock = 30
    }));
    push("membership sibling byte", edit(&base, |a| a.f.siblings[17][9] ^= 1));
    push("membership index bit", edit(&base, |a| a.f.index ^= 1 << 20));
    push("context checkpoint differs", edit(&base, |a| {
        a.ctx.checkpoint_id[0] ^= 1;
        a.f.context.checkpoint_id[0] ^= 1
    }));
    push("context B differs", edit(&base, |a| {
        a.ctx.reward_budget = Amount::from_atomic(BUDGET + 1);
        a.f.context.reward_budget = a.ctx.reward_budget
    }));
    push("context W differs", edit(&base, |a| {
        a.ctx.eligible_weight = Amount::from_atomic(ELIGIBLE * 2);
        a.f.context.eligible_weight = a.ctx.eligible_weight
    }));
    push("context validation tag differs", edit(&base, |a| {
        a.ctx.validation_tag[0] ^= 1;
        a.f.context.validation_tag[0] ^= 1
    }));
    push("context snapshot anchor differs", edit(&base, |a| {
        a.ctx.snapshot_anchor[0] ^= 1;
        a.f.context.snapshot_anchor[0] ^= 1
    }));
    push("context protocol version differs", edit(&base, |a| {
        a.ctx.protocol_version = 2;
        a.f.context.protocol_version = 2
    }));
    push("carried context differs from the expected one", edit(&base, |a| a.f.context.epoch += 1));
    push("wrong reward: claim + 1 (re-signed)", edit(&base, |a| {
        a.st.claim.amount = Amount::from_atomic(a.st.claim.amount.atomic() + 1);
        a.resign()
    }));
    push("wrong reward: claim - 1 (re-signed)", edit(&base, |a| {
        a.st.claim.amount = Amount::from_atomic(a.st.claim.amount.atomic() - 1);
        a.resign()
    }));
    push("double-sign tag: tag of another checkpoint (re-signed)", edit(&base, |a| {
        a.st.equivocation_tag = equivocation_tag(&a.f.k, ATTEST_EPOCH, &[0xC1; 64]);
        a.resign()
    }));
    push("tag + 1 (re-signed)", edit(&base, |a| {
        let t = &mut a.st.equivocation_tag;
        t[31] = t[31].wrapping_add(1);
        a.resign()
    }));
    push("vote nullifier of another epoch (re-signed)", edit(&base, |a| {
        a.st.vote_nullifier = vote_nullifier(&a.f.k, ATTEST_EPOCH + 1);
        a.resign()
    }));
    push("wrong voting key (another key signs, its pk supplied)", {
        let mut a = base.clone();
        a.signer = 0x55;
        a.f.pk = auth(0x55).public_key();
        a.resign();
        a
    });
    push("voting pk byte (signature by the right key)", edit(&base, |a| a.f.pk[100] ^= 1));
    push("session key = voting key (re-signed)", edit(&base, |a| {
        a.st.session_public_key = auth(0x11).public_key();
        a.resign()
    }));
    push("session key = owner key (re-signed)", edit(&base, |a| {
        a.st.session_public_key = auth(0x10).public_key();
        a.resign()
    }));
    push("claim recipient owned by the voting key (re-signed)", edit(&base, |a| {
        a.st.claim.capability = capability(&auth(0x11), &kem(0x81), &nf(0x81)).to_bytes();
        a.resign()
    }));
    push("claim recipient owned by the bond owner (re-signed)", edit(&base, |a| {
        a.st.claim.capability = capability(&auth(0x10), &kem(0x81), &nf(0x81)).to_bytes();
        a.resign()
    }));
    push("signature z byte", edit(&base, |a| a.f.sig[1000] ^= 1));
    push("signature c~ byte", edit(&base, |a| a.f.sig[5] ^= 0x80));
    push("statement claim serial changed, old signature", edit(&base, |a| {
        a.st.claim.serial[0] ^= 1;
        a.f.statement = a.st.canonical_bytes().unwrap()
    }));
    push("statement denomination 10k (re-signed)", edit(&base, |a| {
        a.st.denomination = DENOMINATIONS[1];
        a.st.claim.amount = z0_stake::claim_amount(DENOMINATIONS[1], a.st.reward_budget, a.st.eligible_weight).unwrap();
        a.resign()
    }));
    push("duty id changed (re-signed)", edit(&base, |a| {
        a.st.duty_id[0] ^= 1;
        a.resign()
    }));
    for (label, a) in &cases {
        h.case(label, a);
    }
    let _ = (key_binding, AuthorizationKey::from_backup_seed, std::any::type_name::<AttestIds>);
    eprintln!("SUMMARY attestation: {} differential cases agree ({} accepted), {} P2 verifier refusals", h.agree, h.accepted, p2);
    assert_eq!(h.accepted, if open_bonds() { 7 } else { 6 });
}

#[test]
fn write_bench_fixture() {
    // STAKE_NOTE=3: a stake statement v3 attestation (the v3 attestation program), next to the
    // other version 3 fixtures.
    let dir = if open_bonds() { "bench/fixtures/note3" } else { "bench/fixtures" };
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/attest.bin"), attest(&AttestSpec::default()).bytes()).unwrap();
}

/// The attestation proof without TagAir (equivocation tag unconstrained), or
/// without any other AIR, is refused.
#[test]
fn attestation_without_an_air_is_refused() {
    use openvm_stark_backend::{
        prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
        StarkEngine,
    };
    use payment_air::verifier::VerifyError;

    let a = attest(&AttestSpec::default());
    let f = parse_attestation_input(&a.bytes()).unwrap();
    let built = build_attestation(&f, &a.ctx).expect("build");
    let keys = Keys::new(&built.airs);
    assert!(keys.vk.inner.per_air.iter().all(|x| x.is_required), "every AIR required");
    let v = AttestationVerifier {
        inner: keys.shape_verifier(stake_air::engine(20), &built.program, built.airs.len() - built.n_program_airs),
        ids: built.ids.clone(),
    };
    let tag = built.airs.iter().position(|x| x.name().contains("TagAir")).expect("TagAir in the program");

    let e = stake_air::engine(20);
    let d_pk = e.device().transport_pk_to_device(&keys.pk);
    let traces = built.traces.clone();
    let ctx = ProvingContext::new(
        traces.into_iter().enumerate().filter(|(i, _)| *i != tag).map(|(i, (t, pv))| (i, AirProvingContext::simple(t, pv))).collect(),
    );
    if let Ok(Ok(p)) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.prove(&d_pk, ctx))) {
        let r = v.verify(&p, &f.statement, &a.ctx);
        assert!(matches!(r, Err(VerifyError::AirAbsent { air }) if air == tag), "{r:?}");
        assert!(e.verify(&keys.vk, &p).is_err());
    }

    let proof = keys.prove(built.traces).expect("honest proof");
    v.verify(&proof, &f.statement, &a.ctx).expect("honest proof verifies");
    for i in 0..built.airs.len() {
        let mut p = proof.clone();
        p.trace_vdata[i] = None;
        p.public_values[i].clear();
        assert!(e.verify(&keys.vk, &p).is_err(), "engine accepts a proof without AIR {i}");
        let r = v.verify(&p, &f.statement, &a.ctx);
        assert!(matches!(r, Err(VerifyError::AirAbsent { air }) if air == i), "AIR {i}: {r:?}");
    }
    eprintln!("attestation: TagAir is AIR {tag}; every one of {} AIRs is required", built.airs.len());
}

/// One attestation proof on the wire: size, cost, and refusal of changed bytes by the node entry.
#[test]
#[ignore]
fn attestation_wire_size() {
    let Harness { keys, mut v, .. } = Harness::new();
    let base = attest(&AttestSpec::default());
    let f = parse_attestation_input(&base.bytes()).unwrap();
    let built = build_attestation(&f, &base.ctx).expect("build");
    let open = built.ids.ended.is_some();
    let t = std::time::Instant::now();
    v.inner = v.inner.with_prep(&setup_airs(open)).expect("the setup AIRs rebuild the key's preprocessed commitment");
    let load_s = t.elapsed().as_secs_f64();
    let other = keys.shape_verifier(stake_air::engine(20), &built.program, built.airs.len() - built.n_program_airs);
    assert!(other.with_prep(&setup_airs(!open)).is_err() || cfg!(not(feature = "pqzk")), "the other program's AIRs");
    let t = std::time::Instant::now();
    let proof = keys.prove(built.traces).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let full = encode_proof(&proof);
    let with_rows = payment_air::wire::encode(&v.inner.engine, &keys.vk, &proof, None, payment_air::wire::Encoding::Pruned).unwrap();
    let bytes = v.inner.encode(&proof).unwrap();
    let mut sv = stake_air::verifier::StakeVerifier::default();
    sv.attestation = Some(v);
    let t = std::time::Instant::now();
    sv.verify_attestation(&f.statement, &bytes, &base.ctx).expect("the attestation verifies");
    let verify_s = t.elapsed().as_secs_f64();
    eprintln!(
        "attestation {}: {} bytes on the wire ({} with the preprocessed rows, {} engine encoding), prove {prove_s:.1} s, \
         verify from bytes {verify_s:.2} s, verifier load {load_s:.2} s, {}, {}",
        payment_air::PARAMS_ID,
        bytes.len(),
        with_rows.len(),
        full.len(),
        peak_rss(),
        bits(&keys.vk, &proof)
    );
    for b in changed_wire(&bytes, 48) {
        assert!(sv.verify_attestation(&f.statement, &b, &base.ctx).is_err());
    }
    if full != bytes {
        assert!(sv.verify_attestation(&f.statement, &full, &base.ctx).is_err(), "engine encoding on the wire");
    }
    if with_rows != bytes {
        assert!(sv.verify_attestation(&f.statement, &with_rows, &base.ctx).is_err(), "preprocessed rows on the wire");
    }
}

#[test]
fn setup_airs_have_the_preprocessed_traces_of_an_attestation() {
    let a = attest(&AttestSpec::default());
    let f = parse_attestation_input(&a.bytes()).unwrap();
    let built = build_attestation(&f, &a.ctx).expect("build");
    let setup = setup_airs(built.ids.ended.is_some());
    assert_eq!(setup.len(), built.airs.len());
    assert!(preprocessed(&setup) == preprocessed(&built.airs));
}