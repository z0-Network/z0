//! Adversarial checks of the uniform node (stacked AIRs, public value digest, transcript in two
//! parts). The witness is checked against the constraints and the bus balance directly, so a
//! changed witness that passes here is a node proof an honest prover could produce.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use openvm_stark_backend::{
    air_builders::{
        debug::{check_constraints, check_logup},
        symbolic::{get_symbolic_builder, symbolic_expression::SymbolicExpression, symbolic_variable::Entry},
    },
    keygen::types::TraceWidth,
};

use super::*;
use z0_recursion::poseidon2_24::DIGEST;

type Witness = Vec<(RowMajorMatrix<BabyBear>, Vec<BabyBear>)>;

/// Main traces and public values of a uniform node, as `UniformNode::proving_ctx`.
fn node_witness(node: &UniformNode<SC>) -> (Witness, usize) {
    let per_child: Vec<Vec<RowMajorMatrix<BabyBear>>> = node.children.iter().map(|c| c.traces().into_iter().map(|(_, t)| t).collect()).collect();
    let digest = node.children[0].digest_on();
    let n = per_child[0].len() - usize::from(digest);
    let mut out: Witness = (0..n - 1).map(|j| (stack_traces(&per_child.iter().map(|c| &c[j]).collect::<Vec<_>>()), vec![])).collect();
    for (c, traces) in node.children.iter().zip(&per_child) {
        let public = if digest { vec![] } else { preamble_trace(&c.pre, &c.values).1 };
        out.push((traces[n - 1].clone(), public));
    }
    if digest {
        let values: Vec<BabyBear> = node.children.iter().flat_map(|c| c.public_values()).collect();
        let (t, d) = digest_trace(NODE_TAG, &values);
        out.push((t, d.to_vec()));
    }
    (out, n - 1)
}

fn width(air: &AirRef<SC>) -> TraceWidth {
    TraceWidth { preprocessed: BaseAir::<BabyBear>::preprocessed_trace(air.as_ref()).map(|p| p.width()), cached_mains: vec![], common_main: BaseAir::<BabyBear>::width(air.as_ref()) }
}

/// Constraints of the AIRs `check` (all if `None`) and the balance of every bus.
fn satisfied(airs: &[AirRef<SC>], w: &Witness, check: Option<&[usize]>) -> bool {
    assert_eq!(airs.len(), w.len());
    let preps: Vec<Option<RowMajorMatrix<BabyBear>>> = airs.iter().map(|a| BaseAir::<BabyBear>::preprocessed_trace(a.as_ref())).collect();
    let ok = catch_unwind(AssertUnwindSafe(|| {
        for (i, air) in airs.iter().enumerate() {
            if check.is_some_and(|c| !c.contains(&i)) {
                continue;
            }
            let prep = preps[i].as_ref();
            assert_eq!(prep.map(|p| p.height()), Some(w[i].0.height()), "trace height of {}", air.name());
            check_constraints::<_, SC>(air.as_ref(), &air.name(), &prep.map(|p| p.as_view()), &[w[i].0.as_view()], &w[i].1);
        }
    }));
    if ok.is_err() {
        return false;
    }
    let names: Vec<String> = airs.iter().map(|a| a.name()).collect();
    let interactions: Vec<_> = airs.iter().map(|a| get_symbolic_builder(a.as_ref(), &width(a)).constraints().interactions).collect();
    let prep_views: Vec<_> = preps.iter().map(|p| p.as_ref().map(|p| p.as_view())).collect();
    let mains: Vec<Vec<_>> = w.iter().map(|(t, _)| vec![t.as_view()]).collect();
    let pvs: Vec<Vec<BabyBear>> = w.iter().map(|(_, p)| p.clone()).collect();
    catch_unwind(AssertUnwindSafe(|| check_logup(&names, &interactions, &prep_views, &mains, &pvs))).is_ok()
}

fn quiet<T>(f: impl FnOnce() -> T) -> T {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let out = f();
    std::panic::set_hook(hook);
    out
}

fn fib_node() -> UniformNode<SC> {
    let (_, vk, proofs) = fib_proofs(2);
    UniformNode::of(proofs.into_iter().map(|p| leaf::<SC>(&vk, p, false)).collect())
}

/// Swap the two children's blocks of one stacked table, or copy child 0's block over child 1's:
/// every such witness must be refused unless the blocks are equal.
#[test]
#[ignore]
fn review_children_do_not_mix() {
    let node = fib_node();
    let airs = node.airs();
    let (honest, stacked) = node_witness(&node);
    assert!(satisfied(&airs, &honest, None), "honest node witness");
    let (mut refused, mut equal, mut accepted) = (0, 0, Vec::new());
    for j in 0..stacked {
        let t = &honest[j].0;
        let half = t.values.len() / 2;
        if t.values[..half] == t.values[half..] {
            equal += 1;
            continue;
        }
        for copy in [false, true] {
            let mut w = honest.clone();
            let v = &mut w[j].0.values;
            let first = v[..half].to_vec();
            if copy {
                v[half..].copy_from_slice(&first);
            } else {
                let second = v[half..].to_vec();
                v[..half].copy_from_slice(&second);
                v[half..].copy_from_slice(&first);
            }
            if quiet(|| satisfied(&airs, &w, Some(&[j]))) {
                accepted.push((j, airs[j].name(), copy));
            } else {
                refused += 1;
            }
        }
    }
    eprintln!("stacked tables {stacked}: {refused} mixed witnesses refused, {equal} tables equal in both children, accepted {accepted:?}");
    assert!(accepted.is_empty());
}

/// The node's public values must be the digest of child 0's then child 1's public values, as
/// read from their transcripts: a digest of another order, of one child twice, or a changed
/// element is refused even with a consistent digest table.
#[test]
#[ignore]
fn review_digest_binds_children_in_order() {
    let node = fib_node();
    let airs = node.airs();
    let (honest, _) = node_witness(&node);
    let d = honest.len() - 1;
    let pv: Vec<Vec<BabyBear>> = node.children.iter().map(|c| c.public_values()).collect();
    assert_eq!(honest[d].1, node_digest(&[pv[0].clone(), pv[1].clone()].concat()).to_vec());
    assert!(satisfied(&airs, &honest, None));
    let forged = |values: Vec<BabyBear>| {
        let mut w = honest.clone();
        let (t, dg) = digest_trace(NODE_TAG, &values);
        w[d] = (t, dg.to_vec());
        quiet(|| satisfied(&airs, &w, None))
    };
    assert!(!forged([pv[1].clone(), pv[0].clone()].concat()), "children swapped");
    assert!(!forged([pv[0].clone(), pv[0].clone()].concat()), "child 0 twice");
    assert!(!forged([pv[1].clone(), pv[1].clone()].concat()), "child 1 twice");
    let mut other = [pv[0].clone(), pv[1].clone()].concat();
    *other.last_mut().unwrap() += BabyBear::ONE;
    assert!(!forged(other), "one value changed");
    let mut w = honest.clone();
    w[d].1[0] += BabyBear::ONE;
    assert!(!quiet(|| satisfied(&airs, &w, None)), "public digest changed, table honest");
}

/// Constraint evaluation with memo by node, for one assignment of a row pair.
struct Env<'a> {
    prep: [&'a [BabyBear]; 2],
    main: [&'a [BabyBear]; 2],
    public: &'a [BabyBear],
    sel: [BabyBear; 3],
}

fn eval(e: &SymbolicExpression<BabyBear>, env: &Env, memo: &mut HashMap<usize, BabyBear>) -> BabyBear {
    let key = e as *const _ as usize;
    if let Some(&v) = memo.get(&key) {
        return v;
    }
    let v = match e {
        SymbolicExpression::Variable(v) => match v.entry {
            Entry::Preprocessed { offset } => env.prep[offset][v.index],
            Entry::Main { offset, .. } => env.main[offset][v.index],
            Entry::Public => env.public[v.index],
            Entry::Challenge => panic!("challenge in a constraint"),
        },
        SymbolicExpression::IsFirstRow => env.sel[0],
        SymbolicExpression::IsLastRow => env.sel[1],
        SymbolicExpression::IsTransition => env.sel[2],
        SymbolicExpression::Constant(c) => *c,
        SymbolicExpression::Add { x, y, .. } => eval(x, env, memo) + eval(y, env, memo),
        SymbolicExpression::Sub { x, y, .. } => eval(x, env, memo) - eval(y, env, memo),
        SymbolicExpression::Neg { x, .. } => -eval(x, env, memo),
        SymbolicExpression::Mul { x, y, .. } => eval(x, env, memo) * eval(y, env, memo),
    };
    memo.insert(key, v);
    v
}

fn uses_next(e: &SymbolicExpression<BabyBear>) -> bool {
    match e {
        SymbolicExpression::Variable(v) => matches!(v.entry, Entry::Preprocessed { offset: 1 } | Entry::Main { offset: 1, .. }),
        SymbolicExpression::Add { x, y, .. } | SymbolicExpression::Sub { x, y, .. } | SymbolicExpression::Mul { x, y, .. } => uses_next(x) || uses_next(y),
        SymbolicExpression::Neg { x, .. } => uses_next(x),
        _ => false,
    }
}

/// At the last row of every child's block no constraint of a stacked AIR may depend on the next
/// row's main values (the first row of the next child), and no interaction reads the next row.
#[test]
#[ignore]
fn review_no_constraint_crosses_a_block() {
    let node = fib_node();
    let airs = node.airs();
    let k = node.children.len();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = |n: usize| -> Vec<BabyBear> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                BabyBear::from_u32((seed % 0x7800_0001) as u32)
            })
            .collect()
    };
    let (mut checked, mut crossing) = (0, Vec::new());
    for air in &airs {
        let name = air.name();
        let sym = get_symbolic_builder(air.as_ref(), &width(air)).constraints();
        for i in &sym.interactions {
            assert!(!i.message.iter().any(uses_next) && !uses_next(&i.count), "{name}: interaction reads the next row");
        }
        if !name.starts_with("Stacked") {
            continue;
        }
        let prep = BaseAir::<BabyBear>::preprocessed_trace(air.as_ref()).unwrap();
        let (h, wm) = (prep.height(), BaseAir::<BabyBear>::width(air.as_ref()));
        assert_eq!(h % k, 0);
        let block = h / k;
        let public = rnd(16);
        for c in 0..k {
            let r = c * block + block - 1;
            let (pl, pn) = (prep.row_slice(r).unwrap().to_vec(), prep.row_slice((r + 1) % h).unwrap().to_vec());
            let sel = [BabyBear::from_bool(r == 0), BabyBear::from_bool(r == h - 1), BabyBear::from_bool(r != h - 1)];
            for _ in 0..2 {
                let (local, n1, n2) = (rnd(wm), rnd(wm), rnd(wm));
                let a = Env { prep: [&pl, &pn], main: [&local, &n1], public: &public, sel };
                let b = Env { prep: [&pl, &pn], main: [&local, &n2], public: &public, sel };
                let (mut ma, mut mb) = (HashMap::new(), HashMap::new());
                for (ci, e) in sym.constraints.iter().enumerate() {
                    if eval(e, &a, &mut ma) != eval(e, &b, &mut mb) {
                        crossing.push((c, ci));
                    }
                }
            }
        }
        checked += 1;
    }
    crossing.sort();
    crossing.dedup();
    eprintln!("stacked AIRs checked at every block end: {checked}; constraints that read the next block: {crossing:?}");
    assert!(checked > 20);
    assert!(crossing.is_empty());
}

/// Padding makes the tops of lists that differ only by repeated last entries equal; the root
/// binds the count, so their roots differ (first found with the count left out).
#[test]
fn review_padded_count_is_bound_by_the_root() {
    let leaf = |i: u32| vec![BabyBear::from_u32(i), BabyBear::from_u32(100 + i)];
    let five: Vec<Vec<BabyBear>> = (0..5).map(leaf).collect();
    let mut eight = five.clone();
    eight.resize(8, leaf(4));
    assert_eq!(top_digest(&five, 4), top_digest(&eight, 4));
    assert_ne!(root_statement(&five, 4), root_statement(&eight, 4));
    let mut six = five.clone();
    six.push(leaf(4));
    assert_eq!(top_digest(&five, 2), top_digest(&six, 2));
    assert_ne!(root_statement(&five, 2), root_statement(&six, 2));
    let mut sixteen = five.clone();
    sixteen.resize(16, leaf(4));
    assert_eq!(top_digest(&five, 4), top_digest(&sixteen, 4));
    assert_ne!(root_statement(&five, 4), root_statement(&sixteen, 4));
    let mut seventeen = sixteen.clone();
    seventeen.push(leaf(4));
    assert_ne!(top_digest(&five, 4), top_digest(&seventeen, 4), "another depth");
}

/// Main traces and public values of one verifier circuit, as `VerifierCircuit::contexts`.
fn circuit_witness(fx: &VerifierCircuit<SC>) -> Witness {
    fx.traces()
        .into_iter()
        .map(|(name, t)| {
            let public = match name {
                "preamble" if !fx.digest_on() => preamble_trace(&fx.pre, &fx.values).1,
                "digest" => fx.digest_public(),
                _ => vec![],
            };
            (t, public)
        })
        .collect()
}

/// The root circuit takes the count as a free public value: a prover can label one tree with
/// any count. Only the native check of the count against the block binds it; inside the circuit
/// the absorbed count and the public count must agree.
#[test]
#[ignore]
fn review_root_count_is_chosen_by_the_prover() {
    let (_, vk, proofs) = fib_proofs(1);
    let root = |n: usize| {
        leaf::<SC>(&vk, proofs[0].clone(), false).as_root(n)
    };
    let (three, four) = (root(3), root(4));
    let airs = three.airs();
    let honest = circuit_witness(&three);
    assert!(satisfied(&airs, &honest, None), "count 3");
    assert!(satisfied(&airs, &circuit_witness(&four), None), "same circuit, same child, count 4");
    let d = honest.len() - 1;
    assert_eq!(honest[d].1.len(), DIGEST + 1);
    let mut w = honest.clone();
    w[d].1[DIGEST] = BabyBear::from_usize(4);
    assert!(!quiet(|| satisfied(&airs, &w, None)), "public count other than the absorbed one");
    let mut w = honest.clone();
    w[d].1 = root_values(4, &three.public_values());
    assert!(!quiet(|| satisfied(&airs, &w, None)), "public values of count 4 over a trace of count 3");
}

/// The key the native verifier picks (`tree_depth`) is the depth `top_digest` builds, and the
/// root statements of lists of distinct leaves differ for every count.
#[test]
fn review_depth_and_statement_for_every_count() {
    let leaf = |i: u32| vec![BabyBear::from_u32(i), BabyBear::from_u32(7 * i + 1), BabyBear::from_u32(3)];
    for fan_in in 2..=5 {
        let mut seen = std::collections::HashSet::new();
        for n in 1..=130usize {
            let leaves: Vec<Vec<BabyBear>> = (0..n as u32).map(leaf).collect();
            let mut level: Vec<Vec<BabyBear>> = leaves.iter().map(|v| leaf_digest(v).to_vec()).collect();
            let mut levels = 0;
            while level.len() > 1 {
                level = level_digests(&level, fan_in);
                levels += 1;
            }
            assert_eq!(levels, tree_depth(n, fan_in), "fan-in {fan_in}, count {n}");
            assert_eq!(level[0], top_digest(&leaves, fan_in));
            let st = root_statement(&leaves, fan_in);
            assert_eq!(st, root_values(n, &level[0]));
            assert_eq!(st[DIGEST], BabyBear::from_usize(n));
            assert!(seen.insert(st), "fan-in {fan_in}, count {n}: a statement seen before");
        }
    }
}

/// Public values `v` and `v || s`, where `s` are the rate elements the last block leaves
/// unwritten, gave one leaf digest while the sponge had no length in its domain (found in the
/// follow-up review). With the length in the domain they differ, as do `v` with zeros appended.
#[test]
fn review_leaf_digest_is_length_injective() {
    use openvm_stark_backend::p3_symmetric::Permutation;
    let perm = p3_baby_bear::default_babybear_poseidon2_24();
    let carried = |v: &[BabyBear]| -> Vec<BabyBear> {
        let mut state = [BabyBear::ZERO; 24];
        state[23] = BabyBear::from_u32(domain(LEAF_TAG, v.len()));
        let full = v.len() / 8 * 8;
        for chunk in v[..full].chunks(8) {
            state[..8].copy_from_slice(chunk);
            perm.permute_mut(&mut state);
        }
        state[v.len() - full..8].to_vec()
    };
    let other = vec![BabyBear::from_u32(9); 4];
    for len in [5usize, 13, 61] {
        let v: Vec<BabyBear> = (0..len as u32).map(|i| BabyBear::from_u32(i % 256)).collect();
        let s = carried(&v);
        let longer = [v.clone(), s.clone()].concat();
        assert_ne!(leaf_digest(&v), leaf_digest(&longer), "length {len}");
        assert_ne!(leaf_digest(&v), leaf_digest(&[v.clone(), s[..1].to_vec()].concat()));
        assert_ne!(leaf_digest(&v), leaf_digest(&[v.clone(), vec![BabyBear::ZERO; 8 - len % 8]].concat()), "zeros appended");
        assert_ne!(root_statement(&[v.clone(), other.clone()], 2), root_statement(&[longer, other.clone()], 2));
    }
}

/// Key pre-hashes of a leaf circuit, a two-child node and a root over Fibonacci proofs, for
/// comparing keys across commits that should not change the circuits.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn review_print_key_pre_hashes() {
    let (_, vk, proofs) = fib_proofs(2);
    let mut p = pq_app_params(20).unwrap();
    p.w_stack = p.w_stack.max(64);
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(p));
    let child = |i: usize| leaf::<SC>(&vk, proofs[i].clone(), false);
    let leaf = child(0);
    eprintln!("review key leaf: {:?}", leaf.keygen(&engine).1.pre_hash);
    let node = UniformNode::of(vec![child(0), child(1)]);
    eprintln!("review key node: {:?}", node.keygen(&engine).1.pre_hash);
    let root = child(0).as_root(3);
    eprintln!("review key root: {:?}", root.keygen(&engine).1.pre_hash);
}
