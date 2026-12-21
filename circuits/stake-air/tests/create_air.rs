//! Bond creation as ONE proof (1 to 8 inputs), differential against `evaluate_transport_bond_create`.

mod common;

use common::*;
use stake_air::{
    create::{build_create_m, build_create_with, encode_create_input, parse_create_input, setup_airs, CreateFields, CreateInput, CreateVerifier, KeyMode},
    layout::bond,
    prove::{decode_proof, encode_proof, Keys},
};
use z0_core::Amount;
use z0_relation::{
    merkle_leaf, merkle_parent, InputWitness, MerklePath, NoteOpening, NoteParameters, NotePolicy, OriginKindClaim, OriginRecord, ORIGIN_BINDING_VERSION,
    NATIVE_ASSET_ID,
};
use z0_stake::{
    encode_private_transport_bond_create, evaluate_transport_bond_create_with, BondCreateStatement, BondCreateWitness, BondNote, TransportBondCreateContext, TransportStakeOriginWitness,
    DENOMINATIONS,
};

const FEE: u64 = 1_000;
const CREATION_EPOCH: u64 = 20;
/// Parent height of the fixtures: epoch 20 of this run's relation parameters, +99.
fn create_parent() -> u64 {
    CREATION_EPOCH * stake_params().epoch_blocks + 99
}

#[derive(Clone)]
struct Create {
    st: BondCreateStatement,
    f: CreateFields,
    ctx: TransportBondCreateContext,
    signers: Vec<u8>,
}

impl Create {
    fn resign(&mut self) {
        self.f.statement = self.st.canonical_bytes().unwrap();
        let (c, m) = (self.st.authorization_context().unwrap(), self.st.authorization_message().unwrap());
        for (i, s) in self.f.inputs.iter_mut().zip(&self.signers) {
            i.sig = auth(*s).sign(&c, &m).unwrap();
        }
    }
    fn bytes(&self) -> Vec<u8> {
        encode_create_input(&self.f)
    }
}

fn origin_tree(leaves: &[[u8; 64]]) -> ([u8; 64], Vec<Vec<[u8; 64]>>) {
    let version = ORIGIN_BINDING_VERSION.to_be_bytes();
    let h = |d: &[u8], f: &[&[u8]]| stake_air::layout::hash_fields(d, f);
    let parent = |level: usize, l: &[u8; 64], r: &[u8; 64]| h(b"z0.relation.origin-node.v1", &[&version, &CHAIN, &(level as u16).to_be_bytes(), l, r]);
    let mut empty = vec![h(b"z0.relation.origin-empty.v1", &[&version, &CHAIN])];
    for level in 0..DEPTH {
        let e = empty[level];
        empty.push(parent(level, &e, &e));
    }
    let mut layer = leaves.to_vec();
    let mut paths = vec![Vec::new(); leaves.len()];
    for level in 0..DEPTH {
        for (i, path) in paths.iter_mut().enumerate() {
            path.push(*layer.get((i >> level) ^ 1).unwrap_or(&empty[level]));
        }
        let mut next = vec![];
        for pair in 0..layer.len().div_ceil(2) {
            next.push(parent(level, &layer[2 * pair], layer.get(2 * pair + 1).unwrap_or(&empty[level])));
        }
        if next.is_empty() {
            next.push(empty[level + 1]);
        }
        layer = next;
    }
    (layer[0], paths)
}

/// Depth-32 note tree with `commitments` at `base..base + n` (base a multiple of 8).
fn note_tree(commitments: &[[u8; 64]], base: u64) -> ([u8; 64], Vec<(u64, Vec<[u8; 64]>)>) {
    let mut leaves: Vec<[u8; 64]> = (0..8u8).map(|i| merkle_leaf(&CHAIN, &[0x90 + i; 64])).collect();
    for (u, c) in commitments.iter().enumerate() {
        leaves[u] = merkle_leaf(&CHAIN, c);
    }
    let mut layers = vec![leaves];
    for l in 0..3 {
        let next = layers[l].chunks(2).map(|c| merkle_parent(&CHAIN, &c[0], &c[1])).collect();
        layers.push(next);
    }
    let upper: Vec<[u8; 64]> = (3..DEPTH).map(|l| merkle_leaf(&CHAIN, &[l as u8; 64])).collect();
    let mut root = layers[3][0];
    for (j, s) in upper.iter().enumerate() {
        let l = j + 3;
        root = if (base >> l) & 1 == 1 { merkle_parent(&CHAIN, s, &root) } else { merkle_parent(&CHAIN, &root, s) };
    }
    let paths = (0..commitments.len())
        .map(|u| {
            let mut sibs: Vec<[u8; 64]> = (0..3).map(|l| layers[l][(u >> l) ^ 1]).collect();
            sibs.extend(upper.iter().copied());
            (base + u as u64, sibs)
        })
        .collect();
    (root, paths)
}

struct Spec {
    amounts: Vec<u64>,
    reward_height: u64,
    asset: [u8; 32],
    bond: BondBytes,
    term: u64,
    denomination: Amount,
    fee: u64,
}

fn spec(n: usize) -> Spec {
    let d = DENOMINATIONS[0].atomic();
    let amounts = if n == 1 { vec![d + FEE] } else { vec![600 * COIN, d - 600 * COIN + FEE] };
    // Stake statement v3 (note version 3): open-ended bonds, term 0 (the bond's unlock u64::MAX).
    let term = if open_bonds() { z0_stake::OPEN_TERM_EPOCHS } else { 30 };
    // The bond activates the delay of this run's parameters after its creation epoch (one epoch
    // on main, two on the dev).
    let mut bond = BondBytes::standard(&k_bytes(0x13), 0x40);
    bond.activation = CREATION_EPOCH + stake_params().activation_delay_epochs();
    if !open_bonds() {
        bond.unlock = bond.activation + term;
    }
    Spec { amounts, reward_height: 100, asset: NATIVE_ASSET_ID, bond, term, denomination: DENOMINATIONS[0], fee: FEE }
}

fn make(s: &Spec) -> Create {
    let mut openings = vec![];
    let mut caps = vec![];
    for (i, &a) in s.amounts.iter().enumerate() {
        let cap = capability(&auth(0x20 + i as u8), &kem(0x30 + i as u8), &nf(0x38 + i as u8));
        let o = NoteOpening::new_recipient(
            NoteParameters { chain_id: CHAIN, creation_version: PROTOCOL, asset_id: s.asset, amount: Amount::from_atomic(a), serial: [0x50 + i as u8; 32], policy: NotePolicy::Payment },
            &cap,
            [0x60 + i as u8; 32],
        )
        .unwrap();
        openings.push(o);
        caps.push(cap);
    }
    let commits: Vec<[u8; 64]> = openings.iter().map(|o| o.commitment()).collect();
    let (anchor, paths) = note_tree(&commits, 0x0abc_def0);
    let records: Vec<OriginRecord> = openings
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let (h, kind) = if i == 0 && s.amounts.len() > 1 { (90, OriginKindClaim::Ordinary) } else { (s.reward_height, OriginKindClaim::Reward) };
            OriginRecord::new(CHAIN, o.commitment(), o.encoding_version(), PROTOCOL, TAG, h, kind)
        })
        .collect();
    let (oroot, opaths) = origin_tree(&records.iter().map(|r| r.commitment()).collect::<Vec<_>>());
    let st = BondCreateStatement {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        input_nullifiers: openings.iter().enumerate().map(|(i, o)| o.nullifier(&nf(0x38 + i as u8)).unwrap()).collect(),
        bond_commitment: s.bond.commitment(),
        denomination: s.denomination,
        term_epochs: s.term,
        creation_epoch: CREATION_EPOCH,
        native_fee: Amount::from_atomic(s.fee),
    };
    let ctx = TransportBondCreateContext {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        anchor,
        origin_count: s.amounts.len() as u64,
        origin_root: oroot,
        parent_height: create_parent(),
    };
    let inputs = (0..s.amounts.len())
        .map(|i| CreateInput {
            opening: openings[i].private_opening_bytes().to_vec(),
            capability: caps[i].to_bytes(),
            secret: [0x38 + i as u8; 32],
            index: paths[i].0,
            siblings: paths[i].1.clone(),
            pk: auth(0x20 + i as u8).public_key(),
            sig: vec![],
            record: records[i].private_record().to_vec(),
            origin_index: i as u64,
            origin_siblings: opaths[i].clone(),
        })
        .collect();
    let f = CreateFields { statement: vec![], context: ctx.clone(), inputs, bond: s.bond.bytes() };
    let mut c = Create { st, f, ctx, signers: (0..s.amounts.len()).map(|i| 0x20 + i as u8).collect() };
    c.resign();
    c
}

#[test]
fn create_transport_matches_stake_dev_encoder() {
    let c = make(&spec(2));
    let bondnote = BondNote::from_private_bytes(&c.f.bond).unwrap();
    let inputs: Vec<InputWitness> = c
        .f
        .inputs
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let cap = z0_relation::RecipientCapability::from_bytes(&x.capability, CHAIN).unwrap();
            // The commitment domain of this run's note version (STAKE_NOTE=3: version 3 notes).
            let domain: &[u8] = if note_version() == 3 { b"z0.relation.note-commitment.v3" } else { b"z0.relation.note-commitment.v2" };
            let ctx = z0_relation::RecoveryContext { chain_id: CHAIN, creation_version: PROTOCOL, expected_commitment: stake_air::layout::hash_fields(domain, &[&x.opening]) };
            InputWitness {
                opening: NoteOpening::recover_recipient(&x.opening, &ctx, &cap, &nf(0x38 + i as u8)).unwrap(),
                nullifier_secret: nf(0x38 + i as u8),
                membership: MerklePath::new(x.index, x.siblings.clone()).unwrap(),
                owner_public_key: x.pk.clone(),
                authorization: x.sig.clone(),
            }
        })
        .collect();
    let caps: Vec<_> = c.f.inputs.iter().map(|x| z0_relation::RecipientCapability::from_bytes(&x.capability, CHAIN).unwrap()).collect();
    let origins: Vec<_> = c
        .f
        .inputs
        .iter()
        .map(|x| TransportStakeOriginWitness::new(OriginRecord::from_private_record(&x.record).unwrap(), x.origin_index, x.origin_siblings.clone()).unwrap())
        .collect();
    let theirs = encode_private_transport_bond_create(&c.st, &c.ctx, &BondCreateWitness { inputs, bond: bondnote }, &caps, &origins).unwrap();
    assert_eq!(theirs.as_slice(), c.bytes().as_slice());
    evaluate_transport_bond_create_with(&c.bytes(), &c.ctx, &stake_params()).expect("valid creation fixture");
    assert!(parse_create_input(&theirs).is_some());
}

struct Harness {
    keys: Keys,
    v: CreateVerifier,
    agree: usize,
    accepted: usize,
}

impl Harness {
    fn new(n: usize) -> Self {
        // key the program of this input count (spec(n) only distinguishes 1 and 2 inputs)
        let c = make(&if n <= 2 { spec(n) } else { wide_spec(n) });
        let setup = build_create_with(&c.f, &c.ctx, &stake_params()).expect("setup build");
        let t = std::time::Instant::now();
        let keys = Keys::new(&setup.airs);
        eprintln!("keygen {:.1} s, {} inputs, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), n, setup.airs.len(), setup.cells());
        let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
        Self { keys, v: CreateVerifier { inner, ids: setup.ids.clone(), params: stake_params() }, agree: 0, accepted: 0 }
    }
    fn case(&mut self, label: &str, c: &Create) -> Option<Vec<u8>> {
        let bytes = c.bytes();
        let oracle = evaluate_transport_bond_create_with(&bytes, &c.ctx, &stake_params());
        let mut proof_bytes = None;
        let circuit: Result<(), String> = (|| {
            let f = parse_create_input(&bytes).ok_or("parse")?;
            let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_create_with(&f, &c.ctx, &stake_params()))).map_err(|_| "witness generation panicked".to_string())??;
            let t = std::time::Instant::now();
            let p = self.keys.prove(built.traces)?;
            let pt = t.elapsed().as_secs_f64();
            let pb = encode_proof(&p);
            let t = std::time::Instant::now();
            let r = self.v.verify(&p, &f.statement, &c.ctx).map_err(|e| format!("{e:?}"));
            eprintln!("  prove {pt:.2} s, verify {:.2} s, proof {} bytes", t.elapsed().as_secs_f64(), pb.len());
            proof_bytes = Some(pb);
            r
        })();
        eprintln!("CASE {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept"), circuit.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
        self.agree += 1;
        self.accepted += oracle.is_ok() as usize;
        proof_bytes
    }
}

fn edit(base: &Create, f: impl FnOnce(&mut Create)) -> Create {
    let mut c = base.clone();
    f(&mut c);
    c
}

fn with_bond(n: usize, f: impl FnOnce(&mut BondBytes)) -> Create {
    let mut s = spec(n);
    f(&mut s.bond);
    make(&s)
}

#[test]
fn bond_create_differential() {
    let mut total = (0, 0);
    // ---- 1 input ----
    {
        let mut h = Harness::new(1);
        let base = make(&spec(1));
        h.case("1 input: valid (reward origin)", &base);
        let mut s = spec(1);
        s.reward_height = create_parent() + 1 - stake_params().reward_maturity_blocks;
        h.case("1 input: valid, reward at exact maturity", &make(&s));
        s.reward_height += 1;
        h.case("1 input: immature reward by one block", &make(&s));
        h.case("1 input: conservation, input exceeds D + fee by one", &make(&Spec { amounts: vec![DENOMINATIONS[0].atomic() + FEE + 1], ..spec(1) }));
        h.case("1 input: signature byte", &edit(&base, |c| c.f.inputs[0].sig[700] ^= 1));
        total = (total.0 + h.agree, total.1 + h.accepted);
    }
    // ---- 2 inputs ----
    let mut h = Harness::new(2);
    let base = make(&spec(2));
    let ok = h.case("2 inputs: valid (ordinary + reward origins)", &base).expect("valid");
    let mut s = spec(2);
    s.bond.denomination = DENOMINATIONS[1];
    s.denomination = DENOMINATIONS[1];
    s.amounts = vec![600 * COIN, DENOMINATIONS[1].atomic() - 600 * COIN + FEE];
    h.case("2 inputs: valid 10k bond", &make(&s));
    // A fixed 90-epoch term: valid on a fixed-term chain, refused on an open-bonds chain (v3).
    let mut s = spec(2);
    s.term = 90;
    s.bond.unlock = s.bond.activation + 90;
    h.case(if open_bonds() { "2 inputs: 90-epoch term on an open-bonds chain" } else { "2 inputs: valid 90-epoch term" }, &make(&s));
    // A 100 Z0 bond: in the v3 menu only.
    let mut s = spec(2);
    s.bond.denomination = z0_stake::DENOMINATIONS_V3[0];
    s.denomination = z0_stake::DENOMINATIONS_V3[0];
    s.amounts = vec![40 * COIN, 60 * COIN + FEE];
    h.case(if open_bonds() { "2 inputs: valid 100 Z0 bond (v3 menu)" } else { "2 inputs: 100 Z0 bond (not in the v2 menu)" }, &make(&s));

    // P2 verifier: the proof under other contexts/statements
    let proof = decode_proof(&ok).unwrap();
    let mut p2 = 0;
    fn refuse<E: std::fmt::Debug>(label: &str, r: Result<(), E>) {
        eprintln!("CASE {label}: oracle n/a | verifier {:?}", r.as_ref().map(|_| "accept"));
        assert!(r.is_err(), "{label} must be refused");
    }
    for (label, ch) in [
        ("context parent height in another epoch", Box::new(|c: &mut TransportBondCreateContext| c.parent_height += stake_params().epoch_blocks) as Box<dyn Fn(&mut TransportBondCreateContext)>),
        ("context parent height -1 (maturity thresholds move)", Box::new(|c| c.parent_height -= 1)),
        ("context origin root", Box::new(|c| c.origin_root[0] ^= 1)),
        ("context origin count", Box::new(|c| c.origin_count += 1)),
        ("context anchor", Box::new(|c| c.anchor[0] ^= 1)),
        ("context validation tag", Box::new(|c| c.validation_tag[0] ^= 1)),
    ] {
        let mut c = base.ctx.clone();
        ch(&mut c);
        refuse(label, h.v.verify(&proof, &base.f.statement, &c));
        p2 += 1;
    }
    let mut stb = base.f.statement.clone();
    let at = stb.len() - 3;
    stb[at] ^= 1;
    refuse("flipped statement byte (fee)", h.v.verify(&proof, &stb, &base.ctx));
    p2 += 1;
    let mut b = ok.clone();
    let at = b.len() / 2;
    b[at] ^= 1;
    refuse("proof byte flip", decode_proof(&b).map_err(|e| e).and_then(|p| h.v.verify(&p, &base.f.statement, &base.ctx).map_err(|e| format!("{e:?}"))));
    p2 += 1;
    // the same valid proof under the other profile's relation parameters (same keys)
    let mine = std::mem::replace(&mut h.v.params, other_params());
    refuse("valid proof, verifier with the other profile's epoch/maturity", h.v.verify(&proof, &base.f.statement, &base.ctx));
    h.v.params = mine;
    p2 += 1;

    let mut cases: Vec<(String, Create)> = vec![];
    let mut push = |l: &str, c: Create| cases.push((l.to_string(), c));
    push("conservation: inputs exceed D + fee by one (consistent)", make(&Spec { amounts: vec![600 * COIN, DENOMINATIONS[0].atomic() - 600 * COIN + FEE + 1], ..spec(2) }));
    push("conservation: inputs short by one", make(&Spec { amounts: vec![600 * COIN, DENOMINATIONS[0].atomic() - 600 * COIN + FEE - 1], ..spec(2) }));
    push("non-native asset inputs (consistent)", make(&Spec { asset: [1; 32], ..spec(2) }));
    push("statement fee + 1 (re-signed)", edit(&base, |c| {
        c.st.native_fee = Amount::from_atomic(FEE + 1);
        c.resign()
    }));
    push("input 1 nullifier secret byte", edit(&base, |c| c.f.inputs[1].secret[0] ^= 1));
    push("input 0 signature byte", edit(&base, |c| c.f.inputs[0].sig[300] ^= 1));
    push("signatures of inputs 0 and 1 swapped", edit(&base, |c| {
        let s = c.f.inputs[0].sig.clone();
        c.f.inputs[0].sig = c.f.inputs[1].sig.clone();
        c.f.inputs[1].sig = s
    }));
    push("input 0 owner pk replaced (that key signs)", edit(&base, |c| {
        c.signers[0] = 0x66;
        c.f.inputs[0].pk = auth(0x66).public_key();
        c.resign()
    }));
    push("input 1 membership sibling", edit(&base, |c| c.f.inputs[1].siblings[20][3] ^= 1));
    push("input 0 membership index", edit(&base, |c| c.f.inputs[0].index ^= 1 << 9));
    push("input 0 origin record height", edit(&base, |c| c.f.inputs[0].record[payment_air::checks::record::HEIGHT + 7] ^= 1));
    push("input 1 origin sibling", edit(&base, |c| c.f.inputs[1].origin_siblings[2][0] ^= 1));
    push("origin index beyond count", edit(&base, |c| {
        c.ctx.origin_count = 1;
        c.f.context.origin_count = 1
    }));
    push("input 0 capability of another owner (transport)", edit(&base, |c| c.f.inputs[0].capability = capability(&auth(0x29), &kem(0x30), &nf(0x38)).to_bytes()));
    push("bond denomination 10k, statement 1k", with_bond(2, |b| b.denomination = DENOMINATIONS[1]));
    push("bond activation one epoch after creation + delay", with_bond(2, |b| {
        b.activation += 1;
        b.unlock = b.activation + 30
    }));
    push("bond unlock one epoch after activation + term", with_bond(2, |b| b.unlock = b.activation + 31));
    push("bond creation version 0", with_bond(2, |b| b.creation_version = 0));
    push("bond voting key = owner key", with_bond(2, |b| b.voting_binding = b.owner_binding));
    push("bond with another chain", with_bond(2, |b| b.chain = [0x5b; 32]));
    push("bond opening byte differs from the statement commitment", edit(&base, |c| c.f.bond[bond::LEN - 2] ^= 1));
    push("bond opening domain byte (statement commitment follows, re-signed)", edit(&base, |c| {
        c.f.bond[6] ^= 1;
        c.st.bond_commitment = stake_air::layout::hash_fields(stake_air::layout::BOND_COMMITMENT_DOMAIN, &[&c.f.bond]);
        c.resign()
    }));
    push("statement term 31 (not in the menu, re-signed)", edit(&base, |c| {
        c.st.term_epochs = 31;
        c.resign()
    }));
    push("statement creation epoch 21 (re-signed)", edit(&base, |c| {
        c.st.creation_epoch = 21;
        c.resign()
    }));
    push("duplicate nullifier in the statement (re-signed)", edit(&base, |c| {
        c.st.input_nullifiers[1] = c.st.input_nullifiers[0];
        c.resign()
    }));
    push("carried context differs", edit(&base, |c| c.f.context.parent_height += 1));
    push("context anchor differs", edit(&base, |c| {
        c.ctx.anchor[1] ^= 1;
        c.f.context.anchor[1] ^= 1
    }));
    push("input count 1 with a 2-input statement", edit(&base, |c| {
        c.f.inputs.pop();
    }));
    for (label, c) in &cases {
        h.case(label, c);
    }
    total = (total.0 + h.agree, total.1 + h.accepted);
    eprintln!("SUMMARY bond creation: {} differential cases agree ({} accepted), {} P2 verifier refusals", total.0, total.1, p2);
    assert_eq!(total.1, 5);
}

#[test]
fn write_bench_fixture() {
    // The bench fixtures hold version 2 notes. A STAKE_NOTE=3 run writes its own next to them,
    // with the d2-bound twins (`export_keys --d2`).
    let dir = if note_version() == 3 { "bench/fixtures/note3" } else { "bench/fixtures" };
    std::fs::create_dir_all(dir).unwrap();
    for n in 1..=2 {
        std::fs::write(format!("{dir}/create{n}.bin"), make(&spec(n)).bytes()).unwrap();
        if note_version() == 3 {
            std::fs::write(format!("{dir}/d2-create{n}.bin"), with_d2(|| make(&spec(n))).bytes()).unwrap();
        }
    }
}

/// The d2 owner binding (STAKE_NOTE=3): twins from one spec, one with v1-bound capabilities
/// (decided by the native relation, which knows `SHA3-512(pk)` only), one with d2-bound ones
/// (decided by the d2 creation program); every edit is applied to both and they must agree. A
/// v1-bound input under the d2 program, and a d2-bound one under the v1 program, are refused.
#[test]
fn bond_create_d2_twin_differential() {
    if note_version() != 3 {
        eprintln!("bond_create_d2_twin_differential: STAKE_NOTE=3 only (the d2 binding is a version 3 capability's)");
        return;
    }
    let params = stake_params();
    let twin = |s: &Spec| (make(s), with_d2(|| make(s)));
    let (v1, d2) = twin(&spec(1));
    assert_ne!(v1.f.inputs[0].opening, d2.f.inputs[0].opening, "the twins differ in the owner binding");
    let setup = build_create_m(&d2.f, &d2.ctx, &params, KeyMode::D2).expect("d2 setup build");
    let t = std::time::Instant::now();
    let keys = Keys::new(&setup.airs);
    eprintln!("d2 keygen {:.1} s, {} AIRs, {} main cells", t.elapsed().as_secs_f64(), setup.airs.len(), setup.cells());
    let inner = keys.shape_verifier(stake_air::engine(20), &setup.program, setup.airs.len() - setup.n_program_airs);
    let v = CreateVerifier { inner, ids: setup.ids.clone(), params };
    assert_eq!(v.ids.key_mode, KeyMode::D2);
    let circuit = |c: &Create, mode: KeyMode| -> Result<(), String> {
        let f = parse_create_input(&c.bytes()).ok_or("parse")?;
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_create_m(&f, &c.ctx, &params, mode))).map_err(|_| "witness generation panicked".to_string())??;
        let p = keys.prove(built.traces)?;
        v.verify(&p, &f.statement, &c.ctx).map_err(|e| format!("{e:?}"))
    };
    let mut accepted = 0;
    let mut case = |label: &str, edit: &dyn Fn(&mut Create)| {
        let (mut a, mut b) = (v1.clone(), d2.clone());
        edit(&mut a);
        edit(&mut b);
        let oracle = evaluate_transport_bond_create_with(&a.bytes(), &a.ctx, &params);
        let c = circuit(&b, KeyMode::D2);
        eprintln!("CASE d2 {label}: oracle (v1 twin) {:?} | d2 circuit {:?}", oracle.as_ref().map(|_| "accept"), c.as_ref().map(|_| "accept"));
        assert_eq!(oracle.is_ok(), c.is_ok(), "{label}: oracle (v1 twin) and d2 circuit disagree");
        accepted += oracle.is_ok() as usize;
    };
    case("valid", &|_| {});
    case("signature byte", &|c| c.f.inputs[0].sig[700] ^= 1);
    case("nullifier secret byte", &|c| c.f.inputs[0].secret[0] ^= 1);
    case("owner pk replaced (that key signs)", &|c| {
        c.signers[0] = 0x66;
        c.f.inputs[0].pk = auth(0x66).public_key();
        c.resign()
    });
    case("statement fee + 1 (re-signed)", &|c| {
        c.st.native_fee = Amount::from_atomic(FEE + 1);
        c.resign()
    });
    case("membership sibling", &|c| c.f.inputs[0].siblings[20][3] ^= 1);
    assert_eq!(accepted, 1);
    // The other binding under each program: refused.
    let r = circuit(&v1, KeyMode::D2);
    eprintln!("CASE v1-bound input under the d2 program: {:?}", r.as_ref().map(|_| "accept"));
    assert!(r.is_err(), "a v1-bound input is refused by the d2 program");
    assert!(evaluate_transport_bond_create_with(&d2.bytes(), &d2.ctx, &params).is_err(), "the native (v1) relation refuses a d2-bound input");
}

// ---- 3..=8 inputs: the remaining create programs (one test per input count, run one at a time) ----

fn wide_spec(n: usize) -> Spec {
    let total = DENOMINATIONS[0].atomic() + FEE;
    let each = total / n as u64;
    let mut amounts = vec![each; n];
    amounts[n - 1] = total - each * (n as u64 - 1);
    Spec { amounts, ..spec(2) }
}

fn wide(n: usize) {
    let mut h = Harness::new(n);
    let base = make(&wide_spec(n));
    h.case(&format!("{n} inputs: valid"), &base);
    let mut s = wide_spec(n);
    s.reward_height = create_parent() + 2 - stake_params().reward_maturity_blocks;
    h.case(&format!("{n} inputs: last input immature by one block"), &make(&s));
    let mut s = wide_spec(n);
    s.amounts[n - 1] += 1;
    h.case(&format!("{n} inputs: conservation, inputs exceed D + fee by one"), &make(&s));
    h.case(&format!("{n} inputs: last input signature byte"), &edit(&base, |c| c.f.inputs[n - 1].sig[700] ^= 1));
    eprintln!("SUMMARY bond creation {n} inputs: {} differential cases agree ({} accepted)", h.agree, h.accepted);
    assert_eq!((h.agree, h.accepted), (4, 1));
}

#[test]
fn bond_create_wide_3() {
    wide(3)
}
#[test]
fn bond_create_wide_4() {
    wide(4)
}
#[test]
fn bond_create_wide_5() {
    wide(5)
}
#[test]
fn bond_create_wide_6() {
    wide(6)
}
#[test]
fn bond_create_wide_7() {
    wide(7)
}
#[test]
fn bond_create_wide_8() {
    wide(8)
}

/// One bond creation proof (one input, d2 owner binding, STAKE_NOTE=3) on the wire: size, cost,
/// and refusal of changed bytes by the node entry.
#[test]
#[ignore]
fn bond_create_wire_size() {
    assert_eq!(note_version(), 3, "the d2 binding is a version 3 capability's");
    let params = stake_params();
    let base = with_d2(|| make(&spec(1)));
    let built = build_create_m(&base.f, &base.ctx, &params, KeyMode::D2).expect("build");
    let keys = Keys::new(&built.airs);
    let shape = || keys.shape_verifier(stake_air::engine(20), &built.program, built.airs.len() - built.n_program_airs);
    let t = std::time::Instant::now();
    let inner = shape().with_prep(&setup_airs(1, note_version(), KeyMode::D2)).expect("the setup AIRs rebuild the key's preprocessed commitment");
    let load_s = t.elapsed().as_secs_f64();
    assert!(shape().with_prep(&setup_airs(1, note_version(), KeyMode::V1)).is_err() || cfg!(not(feature = "pqzk")), "v1 binding AIRs");
    let v = CreateVerifier { inner, ids: built.ids.clone(), params };
    let t = std::time::Instant::now();
    let proof = keys.prove(built.traces).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let full = encode_proof(&proof);
    let with_rows = payment_air::wire::encode(&v.inner.engine, &keys.vk, &proof, None, payment_air::wire::Encoding::Pruned).unwrap();
    let bytes = v.inner.encode(&proof).unwrap();
    let mut sv = stake_air::verifier::StakeVerifier::with_params(stake_params());
    sv.create.push(v);
    let t = std::time::Instant::now();
    sv.verify_bond_create(&base.f.statement, &bytes, &base.ctx).expect("the creation verifies");
    let verify_s = t.elapsed().as_secs_f64();
    eprintln!(
        "bond creation 1 input d2 {}: {} bytes on the wire ({} with the preprocessed rows, {} engine encoding), prove {prove_s:.1} s, \
         verify from bytes {verify_s:.2} s, verifier load {load_s:.2} s, {}, {}",
        payment_air::PARAMS_ID,
        bytes.len(),
        with_rows.len(),
        full.len(),
        peak_rss(),
        bits(&keys.vk, &proof)
    );
    for b in changed_wire(&bytes, 48) {
        assert!(sv.verify_bond_create(&base.f.statement, &b, &base.ctx).is_err());
    }
    if full != bytes {
        assert!(sv.verify_bond_create(&base.f.statement, &full, &base.ctx).is_err(), "engine encoding on the wire");
    }
    if with_rows != bytes {
        assert!(sv.verify_bond_create(&base.f.statement, &with_rows, &base.ctx).is_err(), "preprocessed rows on the wire");
    }
}

#[test]
fn setup_airs_have_the_preprocessed_traces_of_a_creation() {
    let params = stake_params();
    let mut cases = vec![(1, KeyMode::V1), (2, KeyMode::V1)];
    if note_version() == 3 {
        cases.extend([(1, KeyMode::D2), (2, KeyMode::D2)]);
    }
    for (n, mode) in cases {
        let c = if mode == KeyMode::D2 { with_d2(|| make(&spec(n))) } else { make(&spec(n)) };
        let built = build_create_m(&c.f, &c.ctx, &params, mode).expect("build");
        let setup = setup_airs(n, note_version(), mode);
        assert_eq!(setup.len(), built.airs.len());
        assert!(preprocessed(&setup) == preprocessed(&built.airs), "{n} inputs {mode:?}");
    }
}

#[test]
#[should_panic(expected = "stake suites have no d2n or d2g key mode")]
fn d2n_key_mode_refused() {
    stake_air::create::create_program_m(1, stake_air::create::NOTE_V3, KeyMode::D2N);
}
