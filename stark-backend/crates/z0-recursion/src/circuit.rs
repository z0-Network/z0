//! Leaf, node and root circuits: the native verifier of inner proofs as AIRs, their traces and
//! public values, and the proving context of each.
//!
//! [`VerifierCircuit`] verifies one proof of the inner configuration. [`UniformNode`] verifies
//! proofs of one key with every AIR stacked once for all children and exposes the digest of
//! their public values; [`Node`] puts circuits of any keys side by side, each on its own buses.
//! A circuit of `k` children uses buses `child * BUSES + bus`.

use std::sync::Arc;

use openvm_stark_backend::{
    keygen::types::{MultiStarkProvingKey, MultiStarkVerifyingKey},
    p3_air::BaseAir,
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, DeviceDataTransporter, ProvingContext},
    verifier::verify,
    AirRef, AnyAir, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, P24DuplexSpongeRecorder, Pq128InnerConfig, PqConfig, PqRefEngine};
use p3_baby_bear::BabyBear;

use crate::{
    batch::{batch_claim_trace, batch_replay, batch_sumcheck_trace, BatchClaimAir, BatchLayout, BatchShape, BatchSumcheckAir, BatchWitness},
    batch_final::batch_final_program,
    digest::{digest_trace, root_values, DigestAir, LEAF_TAG, NODE_TAG, ROOT_TAG},
    ef10::{coeffs, from_coeffs, Ef10, D},
    gkr::{gkr_layer_trace, gkr_sumcheck_trace, GkrLayerAir, GkrSumcheckAir},
    merkle::{merkle_rows, merkle_trace, Digest, MerklePath, MerklePathAir},
    mixed::MIX_TAG,
    preamble::{add_lookups, preamble_layout, preamble_trace, Bound, PreambleAir},
    program::{program_trace, Program, ProgramAir},
    stack::{stack_claim_trace, stack_replay, stack_uni_trace, uni_trace, StackClaimAir, StackLayout, StackUniAir, StackWitness},
    stack_final::{claim_positions, stack_final_program},
    stacked::{stack_traces, Stacked},
    transcript::{transcript_rows, transcript_split, transcript_trace, TranscriptAir},
    whir::{
        batch_trace, fold_trace, initial_batch_trace, initial_claim_trace, query_trace, sumcheck_trace, whir_witness, SumcheckRound,
        WhirBatchAir, WhirFoldAir, WhirInitialBatchAir, WhirInitialClaimAir, WhirLayout, WhirQueryAir, WhirSumcheckAir, WhirWitness,
    },
    whir_final::{
        base_points, final_coeff_trace, final_horner_trace_for, final_mle_trace, final_point_trace, final_witness, lane_count, lane_horner_trace,
        FinalCoeffAir, FinalHornerAir, FinalLayout, FinalMleAir, FinalPointAir, FinalWitness, LaneHornerAir, HORNER_STEPS,
    },
    whir_hash::{
        bind_trace, commit_trace, leaf_bind_trace, leaf_hash_trace, leaf_rows, node_trace, top_trace, BindAir, CommitAir, CosetOpening, HashBase, HashPlan, LeafBindAir,
        LeafHashAir, LeafShape, NodeAir, TopAir, TopNode, ROWS_PER_NODE,
    },
};

/// The configuration of the proofs a circuit verifies.
pub type SC = Pq128InnerConfig;

pub const TRANSCRIPT_BUS: u16 = 3;
pub const CLAIM_BUS: u16 = 4;
pub const QUERY_BUS: u16 = 7;
pub const VALUE_BUS: u16 = 8;
pub const FOLD_BUS: u16 = 9;
pub const INDEX_BUS: u16 = 10;
pub const FINAL_BUS: u16 = 11;
pub const CELL_BUS: u16 = 12;
pub const TABLE_BUS: u16 = 13;
pub const EVAL_BUS: u16 = 14;
pub const TERM_BUS: u16 = 15;
pub const TREE_BUS: u16 = 16;
pub const DIGEST_BUS: u16 = 17;
pub const ROOT_BUS: u16 = 18;
pub const COMMIT_BUS: u16 = 19;
pub const STACK_BUS: u16 = 21;
pub const STACK_CLAIM_BUS: u16 = 22;
pub const GKR_CLAIM_BUS: u16 = 23;
pub const GKR_OUT_BUS: u16 = 24;
pub const GKR_RESULT_BUS: u16 = 25;
pub const BATCH_SUM_BUS: u16 = 26;
pub const BATCH_CLAIM_BUS: u16 = 27;
pub const BATCH_NODE_BUS: u16 = 28;
pub const STACK_NODE_BUS: u16 = 29;
pub const TRANSCRIPT_CHAIN_BUS: u16 = 30;

/// Switches of the reductions, all on by default; off gives the baseline circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// Public values as one digest (`digest::DigestAir`).
    pub digest: bool,
    /// The final polynomial at the query points in lanes.
    pub lanes: bool,
    /// Products used once by an addition merged into it (`Program::fused`).
    pub fuse: bool,
    /// The transcript table in two parts when that holds fewer rows.
    pub split_transcript: bool,
    /// Node and root proofs with the ZK layer. Off by default: they cover public data only.
    pub zk_nodes: bool,
    /// Merkle openings as one walk over the union of the paths of a tree (`HashPlan::union_at`).
    pub union: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { digest: true, lanes: true, fuse: true, split_transcript: true, zk_nodes: false, union: true }
    }
}

impl Options {
    /// The parameters of a node or root proof: plain unless `zk_nodes`.
    pub fn node_params(&self, params: SystemParams) -> SystemParams {
        if self.zk_nodes {
            params
        } else {
            params.with_plain()
        }
    }

    fn program(&self, program: Program) -> Program {
        if self.fuse {
            program.fused()
        } else {
            program
        }
    }
}

/// A circuit with its witness: the AIRs, and one proving context per AIR in the same order.
pub trait Circuit<RC: PqConfig> {
    fn airs(&self) -> Vec<AirRef<RC>>;

    fn proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>>;

    fn keygen<E: StarkEngine<SC = RC>>(&self, engine: &E) -> (MultiStarkProvingKey<RC>, MultiStarkVerifyingKey<RC>) {
        engine.keygen_optional(&self.airs())
    }

    fn prove<E: StarkEngine<SC = RC>>(&self, engine: &E, pk: &MultiStarkProvingKey<RC>) -> Proof<RC> {
        let ctx = self.proving_ctx();
        let device = engine.device();
        let d_pk = device.transport_pk_to_device(pk);
        let d_ctx = device.transport_proving_ctx_to_device(&ctx);
        engine.prove(&d_pk, d_ctx).expect("a satisfied circuit proves")
    }

    fn keygen_and_prove<E: StarkEngine<SC = RC>>(&self, engine: &E) -> (MultiStarkVerifyingKey<RC>, Proof<RC>) {
        let (pk, vk) = self.keygen(engine);
        (vk, self.prove(engine, &pk))
    }
}

fn parts(rows: &[usize]) -> Vec<std::ops::Range<usize>> {
    if rows.is_empty() {
        return Vec::new();
    }
    match crate::split_point(rows) {
        Some(cut) => vec![0..cut, cut..rows.len()],
        None => std::iter::once(0..rows.len()).collect(),
    }
}

/// The tree-top nodes per AIR. The union walk cuts its table into up to three tables of
/// power-of-two heights when they hold fewer rows than one (its nodes are independent blocks of
/// four rows); the per-path walk keeps one table.
pub fn top_parts(nodes: usize, union: bool) -> Vec<std::ops::Range<usize>> {
    let rows = nodes * ROWS_PER_NODE;
    let single = rows.max(1).next_power_of_two();
    if !union || rows <= ROWS_PER_NODE || rows == single {
        return vec![0..nodes];
    }
    let (mut sizes, mut left) = (Vec::new(), rows);
    while sizes.len() < 2 && left > 0 && !left.is_power_of_two() {
        let p = 1usize << left.ilog2();
        sizes.push(p);
        left -= p;
    }
    if left > 0 {
        sizes.push(left.next_power_of_two().max(ROWS_PER_NODE));
    }
    if sizes.iter().sum::<usize>() >= single {
        return vec![0..nodes];
    }
    let mut parts = Vec::new();
    let mut at = 0;
    for size in sizes {
        let end = (at + size / ROWS_PER_NODE).min(nodes);
        parts.push(at..end);
        at = end;
    }
    parts
}

const TOP_NAMES: [&str; 3] = ["tree tops", "tree tops, part 2", "tree tops, part 3"];

/// Position of the coset node AIR in the circuit's list, with the two GKR AIRs.
const NODE_AIR: usize = 22;

/// Changes to a proof and its transcript after the native verification of the original.
pub type Change<'a> = &'a dyn Fn(&mut Proof<SC>, &mut [BabyBear]);

fn log2_rows(n: usize) -> usize {
    n.max(1).next_power_of_two().trailing_zeros() as usize
}

/// The verifier circuit of one app proof and its witness.
pub struct VerifierCircuit<RC> {
    pub params: SystemParams,
    pub is_sample: Vec<bool>,
    pub values: Vec<BabyBear>,
    pub proof: Proof<SC>,
    pub shape: BatchShape,
    pub bl: BatchLayout,
    pub sl: StackLayout,
    pub bw: BatchWitness,
    pub sw: StackWitness,
    pub batch_program: Program,
    pub stack_program: Program,
    pub layout: WhirLayout,
    pub whir_start: usize,
    pub whir: WhirWitness,
    pub fl: FinalLayout,
    pub fw: FinalWitness,
    pub plan: HashPlan,
    pub t_commit: Vec<usize>,
    /// The preamble: what binds each element before the first challenge.
    pub pre: Vec<Bound>,
    pub commits: Vec<Digest>,
    /// Added to every bus number: circuits side by side in one node use disjoint buses.
    pub bus_offset: u16,
    /// The node hashes for all its children: this circuit has no leaf, path and tree-top AIRs
    /// of its own and uses the node's hashing buses, with its ids starting at the plan's base.
    pub shared_hashing: bool,
    /// Lanes of the final Horner evaluation of the query points (0: one point per row).
    pub lanes: usize,
    /// Test only: `p(x)` of this (block, lane) of the lanes is off by one.
    pub lane_tamper: Option<(usize, usize)>,
    /// The AIRs serve this many children of one shape (`stacked::Stacked`).
    pub stack: usize,
    /// The circuit's public values are the digest of the proofs' public values
    /// (`digest::DigestAir`) instead of those values (unless `Z0_PV_DIGEST=0`).
    pub digest: bool,
    /// Domain tag of the digest: leaf, node or root (`digest::LEAF_TAG` ..).
    pub digest_tag: u32,
    /// A root: the count of payments under it, absorbed first and exposed after the digest.
    pub count: Option<usize>,
    /// The transcript table in two parts when that holds fewer rows.
    pub split_transcript: bool,
    pub _outer: std::marker::PhantomData<RC>,
}

/// Buses one verifier circuit uses (the next circuit of a node starts here).
pub const BUSES: u16 = 32;

impl<RC: PqConfig> VerifierCircuit<RC> {
    /// The circuit that verifies `proof` under `vk` (a proof of the inner configuration with the
    /// parameters of the key).
    pub fn from_proof(vk: &MultiStarkVerifyingKey<SC>, proof: Proof<SC>, opts: &Options) -> Self {
        Self::from_proof_at(vk, proof, HashBase::default(), opts)
    }

    /// As [`Self::from_proof`], with the ids on the hashing buses starting at `base`.
    pub fn from_proof_at(vk: &MultiStarkVerifyingKey<SC>, proof: Proof<SC>, base: HashBase, opts: &Options) -> Self {
        Self::build(vk, proof, None, true, base, opts)
    }

    /// The circuit of the native verification of `proof`, after `change` (applied once the
    /// commitments are known) to the proof and its transcript. `strict`: the replays of the
    /// batch constraints and the stacked reduction must accept.
    /// Every layout comes from the key, the ZK layer included.
    pub fn build(vk: &MultiStarkVerifyingKey<SC>, mut proof: Proof<SC>, change: Option<Change>, strict: bool, base: HashBase, opts: &Options) -> Self {
        let params = vk.inner.params.clone();
        let engine = PqRefEngine::<SC>::new(params.clone());
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        let (is_sample, mut values) = (log.samples().to_vec(), log.values().to_vec());
        let layout = WhirLayout::new(&params);
        let whir_start = values.len() - layout.len();
        let widths: Vec<usize> = proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect();

        // The commitments, in the transcript: common main and the folded codewords.
        let honest = Self::cosets(&proof, &layout, &whir_witness::<SC>(&params, &layout, &proof.whir_proof, &proof.stacking_proof.stacking_openings, &values[whir_start..]));
        let roots = HashPlan::new(&honest, params.whir.leaf).roots;
        let trees = widths.len() + layout.rounds.len() - 1;
        let mut commits = vec![[BabyBear::ZERO; 16]; trees];
        for (c, root) in honest.iter().zip(&roots) {
            commits[c.commit] = *root;
        }
        assert_eq!(commits[0], proof.common_main_commit);
        let t_commit: Vec<usize> = commits
            .iter()
            .map(|root| (0..values.len() - 16).find(|&t| values[t..t + 16] == root[..] && is_sample[t..t + 16].iter().all(|&s| !s)).expect("commitment in the transcript"))
            .collect();
        if let Some(change) = change {
            change(&mut proof, &mut values);
        }

        // Batch constraints and the stacked reduction.
        let heights: Vec<Option<usize>> = proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
        let shape = BatchShape::new(&vk.inner, &heights);
        let bl = BatchLayout::new(&shape);
        let pre = preamble_layout(vk, &heights);
        assert_eq!(pre.len(), shape.preamble);
        let sl = StackLayout::new(&params, whir_start, widths.iter().sum()).with_keccak(shape.zk.as_ref().and_then(|g| g.keccak.as_ref()));
        // Not in the transcript: zero for a proof with the ZK layer, as the native verifier
        // requires, so that the circuit is built only for the canonical bytes.
        assert!(bl.zk.is_none() || proof.gkr_proof.q0_claim == Ef10::ZERO, "q0_claim of a proof with the ZK layer");
        assert_eq!(&is_sample[bl.t_alpha..bl.end], &bl.is_sample()[..]);
        assert_eq!(bl.end, sl.t_lambda);
        assert_eq!(&is_sample[sl.t_lambda..whir_start], &sl.is_sample(widths.iter().sum())[..]);
        let (bw, batch_ok) = batch_replay(&shape, &bl, &values).expect("GKR replay");
        assert!(batch_ok || !strict, "batch replay");
        let batch_program = opts.program(batch_final_program(&vk.inner, &shape, &bl));
        let ext = |t: usize| -> Ef10 { from_coeffs(&core::array::from_fn(|k| values[t + k])) };
        let claims: Vec<(Ef10, Ef10)> = claim_positions(&shape, &bl).into_iter().map(|t| (ext(t), ext(t + D))).collect();
        let stack_program = opts.program(stack_final_program(&shape, &bl, &sl));
        let offset = bl.zk.as_ref().map(|_| crate::zk::program_offset(&stack_program, &values));
        let (sw, stack_ok) = stack_replay(&sl, &claims, offset, &values);
        assert!(stack_ok || !strict, "stack replay");

        let whir = whir_witness::<SC>(&params, &layout, &proof.whir_proof, &proof.stacking_proof.stacking_openings, &values[whir_start..]);
        let fl = FinalLayout::new(&params, &layout, whir_start, widths.iter().sum());
        let fw = final_witness(&fl, &whir, &proof.whir_proof.final_poly, &values);
        let cosets = Self::cosets(&proof, &layout, &whir);
        let plan = if opts.union { HashPlan::union_at(&cosets, params.whir.leaf, base) } else { HashPlan::new_at(&cosets, params.whir.leaf, base) };
        Self {
            params,
            is_sample,
            values,
            proof,
            shape,
            bl,
            sl,
            bw,
            sw,
            batch_program,
            stack_program,
            layout,
            whir_start,
            whir,
            fl,
            fw,
            plan,
            t_commit,
            pre,
            commits,
            bus_offset: 0,
            shared_hashing: false,
            lanes: 0,
            lane_tamper: None,
            stack: 1,
            digest: opts.digest,
            digest_tag: LEAF_TAG,
            count: None,
            split_transcript: opts.split_transcript,
            _outer: std::marker::PhantomData,
        }
        .with_lanes(opts.lanes)
    }

    /// The final Horner evaluation of the query points in lanes, or one point per row.
    pub fn with_lanes(mut self, lanes: bool) -> Self {
        self.lanes = if lanes { lane_count(&self.fl, base_points(&self.fl).len()) } else { 0 };
        self
    }

    pub fn with_lane_count(mut self, lanes: usize) -> Self {
        self.lanes = lanes;
        self
    }

    /// The points of [`FinalHornerAir`]: all of them, or the out-of-domain points when the
    /// query points are in lanes.
    pub fn horner_ids(&self) -> Vec<usize> {
        let base = if self.lanes > 0 { base_points(&self.fl) } else { Vec::new() };
        (0..self.fl.num_points()).filter(|id| !base.contains(id)).collect()
    }

    /// `air` as it runs in this circuit: alone, or for every child of a node of one shape.
    pub fn mk<A>(&self, air: A) -> AirRef<RC>
    where
        A: AnyAir<RC> + 'static,
        Stacked<A>: AnyAir<RC> + 'static,
    {
        if self.stack > 1 {
            Arc::new(Stacked::new(air, self.stack))
        } else {
            Arc::new(air)
        }
    }

    /// The root over a tree of `count` payments: its digest is tagged as a root and binds the
    /// count. Without a digest (no public values) the circuit is unchanged.
    pub fn as_root(mut self, count: usize) -> Self {
        if self.digest_on() {
            self.digest_tag = ROOT_TAG;
            self.count = Some(count);
        }
        self
    }

    /// The same circuit as child `child` of a node that hashes for its children.
    pub fn as_child(mut self, child: usize) -> Self {
        self.bus_offset = child as u16 * BUSES;
        self.shared_hashing = true;
        self
    }

    /// One proving context per AIR, in the order of `airs`.
    pub fn contexts(&self) -> Vec<AirProvingContext<CpuColMajorBackend<RC>>> {
        self.traces()
            .iter()
            .map(|(name, t)| {
                // The public values of the circuit: those of the app proof.
                let public = match *name {
                    "preamble" if !self.digest_on() => preamble_trace(&self.pre, &self.values).1,
                    "digest" => self.digest_public(),
                    _ => vec![],
                };
                AirProvingContext::simple(ColMajorMatrix::from_row_major(t), public)
            })
            .collect()
    }

    /// Every opened coset of the proof: all queries of all rounds, all trees.
    pub fn cosets(proof: &Proof<SC>, layout: &WhirLayout, whir: &WhirWitness) -> Vec<CosetOpening> {
        let wp = &proof.whir_proof;
        let initial = wp.initial_round_opened_rows.len();
        let mut cosets = Vec::new();
        for (r, round) in whir.rounds.iter().enumerate() {
            for q in 0..layout.rounds[r].num_queries {
                let index = round.queries[q].index as u32;
                if r == 0 {
                    for tree in 0..initial {
                        cosets.push(CosetOpening {
                            round: 0,
                            query: q,
                            tree,
                            commit: tree,
                            leaves: wp.initial_round_opened_rows[tree][q].clone(),
                            salt: initial_salt(wp, tree, q),
                            index,
                            siblings: wp.initial_round_merkle_proofs[tree][q].clone(),
                        });
                    }
                } else {
                    cosets.push(CosetOpening {
                        round: r,
                        query: q,
                        tree: 0,
                        commit: initial + r - 1,
                        leaves: wp.codeword_opened_values[r - 1][q].iter().map(|v| coeffs(*v).to_vec()).collect(),
                        salt: codeword_salt(wp, r - 1, q),
                        index,
                        siblings: wp.codeword_merkle_proofs[r - 1][q].clone(),
                    });
                }
            }
        }
        cosets
    }

    /// Prints the main cells per AIR and returns their sum.
    pub fn describe(&self, name: &str) -> usize {
        let mut total = 0;
        let traces = self.traces();
        for (air, t) in &traces {
            total += t.values.len();
            println!("{air}: {} rows x {} columns = {} cells", t.height(), t.width(), t.values.len());
        }
        self.profile(name, &traces);
        println!(
            "{name}: {total} main cells in {} AIRs; transcript {} elements; {} leaf, {} node and {} path permutations; programs of {} and {} gates",
            self.traces().len(),
            self.values.len(),
            leaf_rows(&self.plan.leaf_shapes),
            self.plan.nodes.len() * ROWS_PER_NODE,
            merkle_rows(&self.depths()),
            self.batch_program.gates.len(),
            self.stack_program.gates.len()
        );
        total
    }

    /// The cost of the circuit by component: main cells, Poseidon2 permutations by use, what the
    /// transcript holds, and the width (columns the verifier of this circuit's proof opens).
    pub fn profile(&self, name: &str, traces: &[(&'static str, RowMajorMatrix<BabyBear>)]) {
        const GROUPS: [(&str, &[&str]); 10] = [
            ("merkle paths and tree tops", &["merkle paths", "merkle paths, part 2", "tree tops", "tree tops, part 2", "tree tops, part 3"]),
            ("leaf hashing", &["leaf hashes", "leaf hashes, part 2"]),
            ("coset compression", &["coset nodes"]),
            ("transcript (duplex sponge)", &["transcript"]),
            ("constraint evaluation (gkr, batch)", &["gkr sumcheck", "gkr layers", "batch terms", "batch univariate", "batch sumcheck", "batch final program"]),
            ("stacked reduction", &["stack claims", "stack univariate", "stack sumcheck", "stack final program"]),
            ("whir folding and sumcheck", &["whir initial claim", "whir initial batch", "whir sumcheck", "whir query", "whir fold", "whir batch"]),
            ("final polynomial at the points", &["final coefficients", "final horner", "final lanes"]),
            ("out-of-domain, eq and final mle", &["final points", "final mle"]),
            ("commitments, binding, preamble", &["commitments", "path binding", "preamble", "digest"]),
        ];
        let total: usize = traces.iter().map(|(_, t)| t.values.len()).sum();
        for (group, names) in GROUPS {
            let cells: usize = traces.iter().filter(|(n, _)| names.contains(n)).map(|(_, t)| t.values.len()).sum();
            println!("profile {name}: {group}: {cells} cells ({:.1}%)", 100.0 * cells as f64 / total as f64);
        }
        let assigned: usize = GROUPS.iter().map(|(_, names)| traces.iter().filter(|(n, _)| names.contains(n)).map(|(_, t)| t.values.len()).sum::<usize>()).sum();
        assert_eq!(assigned, total, "every AIR in one group");
        let p = &self.plan;
        let tops: usize = p.top_shape.len() * ROWS_PER_NODE;
        println!(
            "profile {name}: permutations: transcript {}, leaf {}, coset {}, path {}, tree top {}",
            transcript_rows(&self.is_sample).len(),
            leaf_rows(&p.leaf_shapes),
            p.nodes.len() * ROWS_PER_NODE,
            merkle_rows(&self.depths()),
            tops
        );
        let col_openings: usize = self.proof.batch_constraint_proof.column_openings.iter().flatten().map(|v| v.len()).sum::<usize>() * D;
        let stacking: usize = self.openings().len() * D;
        let whir = self.layout.len();
        println!(
            "profile {name}: transcript elements {}: column openings {col_openings}, stacking openings {stacking}, whir {whir}, other {}",
            self.values.len(),
            self.values.len() - col_openings - stacking - whir
        );
        let airs = self.airs();
        let main: usize = airs.iter().map(|a| BaseAir::<BabyBear>::width(a.as_ref())).sum();
        let prep: usize = airs.iter().map(|a| BaseAir::<BabyBear>::preprocessed_trace(a.as_ref()).map_or(0, |m| m.width())).sum();
        println!("profile {name}: width: {} AIRs, {main} main and {prep} preprocessed columns", airs.len());
        println!(
            "profile {name}: program gates [inputs, constants, mul-add, inverse]: batch {:?}, stack {:?}; final horner lanes {}",
            self.batch_program.kinds(),
            self.stack_program.kinds(),
            self.lanes
        );
    }

    pub fn widths(&self) -> Vec<usize> {
        self.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect()
    }

    pub fn openings(&self) -> Vec<Ef10> {
        self.proof.stacking_proof.stacking_openings.iter().flatten().copied().collect()
    }

    pub fn log_domain(&self) -> usize {
        self.params.l_skip + self.params.n_stack + self.params.log_blowup
    }

    /// Merkle trees per query: every commitment in round 0, the folded codeword later.
    pub fn trees(&self) -> Vec<usize> {
        (0..self.layout.rounds.len()).map(|r| if r == 0 { self.widths().len() } else { 1 }).collect()
    }

    pub fn depths(&self) -> Vec<usize> {
        self.plan.paths.iter().map(|p| p.siblings.len()).collect()
    }

    /// The leaves per leaf hash AIR: one AIR, or two where that holds fewer rows.
    pub fn leaf_parts(&self) -> Vec<std::ops::Range<usize>> {
        let rows: Vec<usize> = self.plan.leaf_shapes.iter().map(|s| leaf_rows(core::slice::from_ref(s))).collect();
        parts(&rows)
    }

    /// The tables of independent rows that are cut in two when that holds fewer rows: name,
    /// position in the AIR list, rows per item, the first item of the second part, items.
    pub fn row_splits(&self) -> Vec<(&'static str, usize, usize, usize, usize)> {
        let tables = [
            ("batch final program", 4 + self.gkr_airs(), 1, self.batch_program.gates.len()),
            ("stack final program", 8 + self.gkr_airs(), 1, self.stack_program.gates.len()),
            ("final horner", 16 + self.gkr_airs(), FinalHornerAir::rows_per_point(&self.fl), self.horner_ids().len()),
        ];
        tables
            .into_iter()
            .filter_map(|(name, at, unit, items)| crate::split_point(&vec![unit; items]).map(|cut| (name, at, unit, cut, items)))
            .collect()
    }

    /// The GKR AIRs: two without the ZK layer, none with it (ZK-GKR is in the stacked
    /// reduction's program).
    pub fn gkr_airs(&self) -> usize {
        if self.bl.gkr.is_some() { 2 } else { 0 }
    }

    pub fn node_air(&self) -> usize {
        NODE_AIR + self.gkr_airs() - 2
    }

    /// The paths per Merkle path AIR.
    pub fn path_parts(&self) -> Vec<std::ops::Range<usize>> {
        let rows: Vec<usize> = self.depths().iter().map(|d| merkle_rows(&[*d])).collect();
        parts(&rows)
    }


    /// How often every transcript position is looked up by the circuit.
    pub fn lookups(&self) -> Vec<u32> {
        let (fl, at) = (&self.fl, self.whir_start);
        let mut k = vec![0u32; self.values.len()];
        // GKR, batch constraints, the stacked reduction.
        self.bl.add_lookups(&mut k);
        self.batch_program.add_lookups(&mut k);
        self.sl.add_lookups(&mut k);
        for t in claim_positions(&self.shape, &self.bl) {
            k[t..t + 2 * D].iter_mut().for_each(|x| *x += 1);
        }
        self.stack_program.add_lookups(&mut k);
        // The preamble and the commitments.
        add_lookups(&self.pre, &mut k);
        assert!(self.t_commit.iter().all(|&t| t >= self.pre.len() || self.pre[t..t + 16].iter().all(|b| !matches!(b, Bound::Public(_)))));
        for &t in &self.t_commit {
            k[t..t + 16].iter_mut().for_each(|x| *x += 1);
        }
        // The WHIR algebra.
        let mut add = |from: usize, len: usize, n: u32| {
            for i in 0..len {
                k[from + i] += n;
            }
        };
        let total = self.openings().len();
        add(at + self.layout.mu, D, 2);
        add(at - total * D, total * D, 1);
        for round in &self.layout.rounds {
            for &(ev1, ev2, alpha) in &round.sumcheck {
                add(at + ev1, D, 1);
                add(at + ev2, D, 1);
                add(at + alpha, D, 1 + round.num_queries as u32);
            }
            add(at + round.queries, round.num_queries, 1);
            add(at + round.gamma, D, 1);
            if let Some((_, _, y0)) = round.commit_z0_y0 {
                add(at + y0, D, 1);
            }
        }
        add(fl.t_final_poly, D << fl.f, 1);
        for (m, &t) in fl.t_alpha.iter().enumerate() {
            add(t, D, if m >= fl.k { 2 } else { 1 });
        }
        for i in 0..fl.rounds - 1 {
            add(fl.t_z0[i], D, 1);
            add(fl.t_gamma[i], D, 1);
        }
        add(fl.t_u[0], D, 1);
        for i in fl.l_skip..fl.t {
            add(fl.t_u[i + 1 - fl.l_skip], D, 1);
        }
        for d in 0..fl.f {
            add(fl.t_u[fl.t + fl.f - d - fl.l_skip], D, 1 << d);
        }
        k
    }

    /// Uses of every coefficient of the final polynomial: per point of [`FinalHornerAir`], per
    /// block of [`LaneHornerAir`] and once by the multilinear evaluation.
    pub fn coeff_lookups(&self) -> usize {
        let lane_blocks = if self.lanes > 0 { LaneHornerAir::blocks(base_points(&self.fl).len(), self.lanes) } else { 0 };
        self.horner_ids().len() + lane_blocks + 1
    }

    pub fn transcript_log_rows(&self) -> usize {
        log2_rows(transcript_rows(&self.is_sample).len())
    }

    /// Transcript positions of the proof's public values, in order.
    pub fn public_positions(&self) -> Vec<usize> {
        (0..self.pre.len()).filter(|&t| matches!(self.pre[t], Bound::Public(_))).collect()
    }

    pub fn public_values(&self) -> Vec<BabyBear> {
        self.public_positions().into_iter().map(|t| self.values[t]).collect()
    }

    /// What the digest AIR absorbs: the count for a root, then the proof's public values.
    pub fn digest_input(&self) -> Vec<BabyBear> {
        let count = self.count.map(BabyBear::from_usize);
        count.into_iter().chain(self.public_values()).collect()
    }

    /// The public values of the circuit with a digest: the digest, and the count for a root.
    pub fn digest_public(&self) -> Vec<BabyBear> {
        match self.count {
            Some(n) => {
                assert_eq!(self.digest_tag, ROOT_TAG);
                root_values(n, &self.public_values())
            }
            None => digest_trace(self.digest_tag, &self.digest_input()).1.to_vec(),
        }
    }

    pub fn digest_on(&self) -> bool {
        self.digest && !self.public_positions().is_empty()
    }

    /// The preamble the preamble AIR binds: with a digest the public values are bound by the
    /// digest AIR instead.
    pub fn bound_pre(&self) -> Vec<Bound> {
        if !self.digest_on() {
            return self.pre.clone();
        }
        self.pre.iter().map(|b| if matches!(b, Bound::Public(_)) { Bound::Commitment } else { *b }).collect()
    }

    /// The transcript table in two parts when that holds fewer rows: the cut and the rows of
    /// the second part.
    pub fn transcript_cut(&self) -> Option<(usize, usize)> {
        transcript_split(transcript_rows(&self.is_sample).len()).filter(|_| self.split_transcript)
    }

    pub fn traces(&self) -> Vec<(&'static str, RowMajorMatrix<BabyBear>)> {
        let p = &self.plan;
        let samples: Vec<Vec<BabyBear>> =
            self.layout.rounds.iter().map(|r| (0..r.num_queries).map(|q| self.values[self.whir_start + r.queries + q]).collect()).collect();
        let whir_rounds: Vec<SumcheckRound> = self.whir.rounds.iter().flat_map(|r| r.sumcheck.iter().copied()).collect();
        let stack_rounds: Vec<SumcheckRound> =
            self.sw.rounds.iter().zip(&self.sw.u[1..]).map(|(&(claim, ev1, ev2), &alpha)| SumcheckRound { claim, ev1, ev2, alpha }).collect();
        let (lp, pp, depths) = (self.leaf_parts(), self.path_parts(), self.depths());
        let leaf_trace = |r: std::ops::Range<usize>| leaf_hash_trace(&p.leaf_inputs[r.clone()], log2_rows(leaf_rows(&p.leaf_shapes[r]))).0;
        let path_trace = |r: std::ops::Range<usize>| merkle_trace(&p.paths[r.clone()], log2_rows(merkle_rows(&depths[r]))).0;
        let mut traces = vec![
            ("transcript", transcript_trace(&self.is_sample, &self.values, self.transcript_log_rows()).0),
            ("batch terms", batch_claim_trace(&self.bw)),
            ("batch univariate", uni_trace(&self.bw.uni_coeffs, self.bw.r[0], self.shape.l_skip).0),
            ("batch sumcheck", batch_sumcheck_trace(&self.bl, &self.bw)),
            ("batch final program", program_trace(&self.batch_program, &self.values).0),
            ("stack claims", stack_claim_trace(&self.sw).0),
            ("stack univariate", stack_uni_trace(&self.sl, &self.sw).0),
            ("stack sumcheck", sumcheck_trace(&stack_rounds).0),
            ("stack final program", program_trace(&self.stack_program, &self.values).0),
            ("whir initial claim", initial_claim_trace(self.whir.mu, &self.openings()).0),
            ("whir initial batch", initial_batch_trace(&self.layout, self.whir.mu, &self.proof.whir_proof.initial_round_opened_rows).0),
            ("whir sumcheck", sumcheck_trace(&whir_rounds).0),
            ("whir query", query_trace(&self.layout, self.log_domain(), &samples).0),
            ("whir fold", fold_trace(&self.layout, &self.whir).0),
            ("whir batch", batch_trace(&self.layout, &self.whir).0),
            ("final coefficients", final_coeff_trace(&self.fw.final_poly)),
            ("final horner", final_horner_trace_for(&self.fl, &self.fw, &self.horner_ids()).0),
            ("final points", final_point_trace(&self.fl, &self.fw).0),
            ("final mle", final_mle_trace(&self.fl, &self.fw).0),
            ("leaf hashes", leaf_trace(lp[0].clone())),
            ("coset nodes", node_trace(&p.node_inputs, log2_rows(p.nodes.len() * ROWS_PER_NODE)).0),
            ("merkle paths", path_trace(pp.first().cloned().unwrap_or(0..0))),
            ("commitments", commit_trace(&self.commits)),
            ("path binding", if p.union { leaf_bind_trace(&p.bound) } else { bind_trace(&p.bound) }),
            ("tree tops", top_trace(&p.top_nodes, log2_rows(p.top_shape.len() * ROWS_PER_NODE))),
            ("preamble", preamble_trace(&self.bound_pre(), &self.values).0),
        ];
        let tp = top_parts(p.top_nodes.len(), p.union);
        if tp.len() > 1 {
            let at = traces.iter().position(|(n, _)| *n == "tree tops").unwrap();
            for (i, r) in tp.iter().enumerate() {
                traces[at + i] = (TOP_NAMES[i], top_trace(&p.top_nodes[r.clone()], log2_rows(r.len() * ROWS_PER_NODE)));
                if i + 1 < tp.len() {
                    traces.insert(at + i + 1, (TOP_NAMES[i + 1], RowMajorMatrix::new(vec![], 1)));
                }
            }
        }
        if let Some(gkr) = &self.bw.gkr {
            traces.insert(1, ("gkr sumcheck", gkr_sumcheck_trace(gkr)));
            traces.insert(2, ("gkr layers", gkr_layer_trace(gkr)));
        }
        if self.lanes > 0 {
            let at = traces.len() - 1;
            let mut lanes = lane_horner_trace(&self.fl, &self.fw, &base_points(&self.fl), self.lanes);
            if let Some((block, lane)) = self.lane_tamper {
                let row = (block + 1) * FinalHornerAir::rows_per_point(&self.fl) - 1;
                let at = row * lanes.width + HORNER_STEPS * D + lane * (D + 1);
                lanes.values[at] += BabyBear::ONE;
            }
            traces.insert(at, ("final lanes", lanes));
        }
        // A coset leaf leaves no coset nodes, the union walk no paths.
        traces.retain(|(name, _)| (*name != "coset nodes" || !p.nodes.is_empty()) && (*name != "merkle paths" || !p.union));
        for (name, _, unit, cut, items) in self.row_splits() {
            let at = traces.iter().position(|(n, _)| *n == name).unwrap();
            let second = crate::rows_part(&traces[at].1, cut * unit..items * unit);
            traces[at].1 = crate::rows_part(&traces[at].1, 0..cut * unit);
            traces.insert(at + 1, (name, second));
        }
        if let Some((cut, tail)) = self.transcript_cut() {
            let full = &traces[0].1;
            let w = full.width;
            let second = RowMajorMatrix::new(full.values[cut * w..(cut + tail) * w].to_vec(), w);
            traces[0].1 = RowMajorMatrix::new(full.values[..cut * w].to_vec(), w);
            traces.insert(1, ("transcript", second));
        }
        if self.digest_on() {
            traces.push(("digest", digest_trace(self.digest_tag, &self.digest_input()).0));
        }
        if self.shared_hashing {
            traces.retain(|(name, _)| !["leaf hashes", "merkle paths"].contains(name) && !TOP_NAMES.contains(name));
            return traces;
        }
        // The second parts of split tables follow their first parts.
        for (name, second, part) in [("merkle paths", "merkle paths, part 2", pp.get(1).map(|r| path_trace(r.clone()))), ("leaf hashes", "leaf hashes, part 2", lp.get(1).map(|r| leaf_trace(r.clone())))] {
            if let Some(t) = part {
                let at = traces.iter().position(|(n, _)| *n == name).unwrap();
                traces.insert(at + 1, (second, t));
            }
        }
        traces
    }
}

impl<RC: PqConfig> Circuit<RC> for VerifierCircuit<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        let (bl, sl, layout, at, fl, p) = (&self.bl, &self.sl, &self.layout, self.whir_start, &self.fl, &self.plan);
        let widths = self.widths();
        let o = self.bus_offset;
        // The hashing buses: the node's when it hashes for its children.
        let h = if self.shared_hashing { 0 } else { o };
        let base = p.base;
        let (lp, pp, depths) = (self.leaf_parts(), self.path_parts(), self.depths());
        let leaf_air = |r: std::ops::Range<usize>| -> AirRef<RC> {
            self.mk(LeafHashAir::new(h + CELL_BUS, h + VALUE_BUS, h + DIGEST_BUS, &p.leaf_shapes[r.clone()], log2_rows(leaf_rows(&p.leaf_shapes[r]))))
        };
        let path_air = |r: std::ops::Range<usize>| -> AirRef<RC> {
            self.mk(MerklePathAir::part(h + DIGEST_BUS, h + ROOT_BUS, &depths[r.clone()], &p.path_leaf_ids[r.clone()], base.path + r.start, log2_rows(merkle_rows(&depths[r]))))
        };
        let tp = top_parts(p.top_shape.len(), p.union);
        let top_air = |r: std::ops::Range<usize>| -> AirRef<RC> { self.mk(TopAir::new(h + COMMIT_BUS, &p.top_shape[r.clone()], log2_rows(r.len() * ROWS_PER_NODE))) };
        // With the ZK layer the claim AIRs meet the stacked reduction's program on its bus.
        let mut batch_claim = BatchClaimAir::new(o + TRANSCRIPT_BUS, o + GKR_RESULT_BUS, o + BATCH_SUM_BUS, bl);
        let mut stack_claim = StackClaimAir::from_transcript(o + TRANSCRIPT_BUS, o + STACK_BUS, sl, &claim_positions(&self.shape, bl));
        if bl.zk.is_some() {
            batch_claim = batch_claim.with_zk(o + STACK_CLAIM_BUS);
            stack_claim = stack_claim.with_zk(o + STACK_CLAIM_BUS);
        }
        let (batch_claim_air, stack_claim_air) = (self.mk(batch_claim), self.mk(stack_claim));
        let mut airs: Vec<AirRef<RC>> = vec![
            self.mk(TranscriptAir::new(o + TRANSCRIPT_BUS, &self.is_sample, &self.lookups(), self.transcript_log_rows())),
            batch_claim_air,
            self.mk(StackUniAir::with_positions(o + TRANSCRIPT_BUS, o + BATCH_SUM_BUS, o + BATCH_CLAIM_BUS, bl.t_coeffs, bl.n_uni, bl.t_r0, self.shape.l_skip)),
            self.mk(BatchSumcheckAir::new(o + TRANSCRIPT_BUS, o + BATCH_CLAIM_BUS, bl)),
            self.mk(ProgramAir::new(o + TRANSCRIPT_BUS, o + BATCH_NODE_BUS, o + BATCH_CLAIM_BUS, &self.batch_program)),
            stack_claim_air,
            self.mk(StackUniAir::new(o + TRANSCRIPT_BUS, o + STACK_BUS, o + STACK_CLAIM_BUS, sl)),
            self.mk(WhirSumcheckAir::from_groups(o + TRANSCRIPT_BUS, o + STACK_CLAIM_BUS, std::slice::from_ref(&sl.rounds))),
            self.mk(ProgramAir::new(o + TRANSCRIPT_BUS, o + STACK_NODE_BUS, o + STACK_CLAIM_BUS, &self.stack_program)),
            self.mk(WhirInitialClaimAir::new(o + TRANSCRIPT_BUS, o + CLAIM_BUS, layout, at, widths.iter().sum())),
            self.mk(WhirInitialBatchAir::new(o + TRANSCRIPT_BUS, h + CELL_BUS, h + VALUE_BUS, layout, at, &widths).with_base(base.tree, base.round)),
            self.mk(WhirSumcheckAir::new(o + TRANSCRIPT_BUS, o + CLAIM_BUS, layout, at)),
            self.mk(WhirQueryAir::new(o + TRANSCRIPT_BUS, o + QUERY_BUS, o + INDEX_BUS, layout, at, self.log_domain(), &self.trees())),
            self.mk(WhirFoldAir::new(o + TRANSCRIPT_BUS, o + QUERY_BUS, h + VALUE_BUS, o + FOLD_BUS, layout, at).with_value_round(base.round)),
            self.mk(WhirBatchAir::new(o + TRANSCRIPT_BUS, o + CLAIM_BUS, o + FOLD_BUS, o + FINAL_BUS, layout, at)),
            self.mk(FinalCoeffAir::new(o + TRANSCRIPT_BUS, o + TABLE_BUS, fl, self.coeff_lookups())),
            self.mk(FinalHornerAir::for_points(o + TABLE_BUS, o + EVAL_BUS, fl, &self.horner_ids())),
            self.mk(FinalPointAir::new(o + TRANSCRIPT_BUS, o + FINAL_BUS, o + EVAL_BUS, o + TERM_BUS, o + CLAIM_BUS, fl)),
            self.mk(FinalMleAir::new(o + TRANSCRIPT_BUS, o + TABLE_BUS, o + TREE_BUS, o + TERM_BUS, fl)),
            leaf_air(lp[0].clone()),
            self.mk(NodeAir::new(h + DIGEST_BUS, &p.nodes, log2_rows(p.nodes.len() * ROWS_PER_NODE))),
            path_air(pp.first().cloned().unwrap_or(0..0)),
            self.mk(CommitAir::new_at(o + TRANSCRIPT_BUS, h + COMMIT_BUS, &self.t_commit, &p.commit_lookups, &p.depths, base)),
            if p.union {
                self.mk(LeafBindAir::new_at(h + DIGEST_BUS, o + INDEX_BUS, h + COMMIT_BUS, &p.bindings, &p.path_leaf_ids, base))
            } else {
                self.mk(BindAir::new_at(h + ROOT_BUS, o + INDEX_BUS, h + COMMIT_BUS, &p.bindings, base))
            },
            top_air(tp[0].clone()),
            Arc::new(PreambleAir::new(o + TRANSCRIPT_BUS, &self.bound_pre())),
        ];
        if let Some(gkr) = &bl.gkr {
            airs.insert(1, self.mk(GkrSumcheckAir::new(o + TRANSCRIPT_BUS, o + GKR_CLAIM_BUS, o + GKR_OUT_BUS, gkr)));
            airs.insert(2, self.mk(GkrLayerAir::new(o + TRANSCRIPT_BUS, o + GKR_CLAIM_BUS, o + GKR_OUT_BUS, o + GKR_RESULT_BUS, gkr)));
        }
        for (i, r) in tp.iter().enumerate().skip(1) {
            airs.insert(self.node_air() + 4 + i, top_air(r.clone()));
        }
        if self.lanes > 0 {
            let at = airs.len() - 1;
            airs.insert(at, self.mk(LaneHornerAir::new(o + TABLE_BUS, o + EVAL_BUS, fl, &base_points(fl), self.lanes)));
        }
        if self.stack > 1 {
            // One preamble per child: the children's public values, in order.
            airs.pop();
            for child in 0..self.stack {
                airs.push(Arc::new(PreambleAir::new(o + TRANSCRIPT_BUS, &self.bound_pre()).for_child(child)));
            }
        }
        if self.digest_on() {
            airs.push(Arc::new(DigestAir::new(o + TRANSCRIPT_BUS, &self.public_positions(), self.stack, self.digest_tag, self.count.is_some())));
        }
        let node_air = self.node_air();
        // The row tables that are cut in two, from the last to the first (positions stay valid).
        let cut_rows = |airs: &mut Vec<AirRef<RC>>| {
            for (name, at, _, cut, items) in self.row_splits().into_iter().rev() {
                let part = |r: std::ops::Range<usize>| -> AirRef<RC> {
                    match name {
                        "batch final program" => self.mk(ProgramAir::new(o + TRANSCRIPT_BUS, o + BATCH_NODE_BUS, o + BATCH_CLAIM_BUS, &self.batch_program).part(r)),
                        "stack final program" => self.mk(ProgramAir::new(o + TRANSCRIPT_BUS, o + STACK_NODE_BUS, o + STACK_CLAIM_BUS, &self.stack_program).part(r)),
                        _ => self.mk(FinalHornerAir::for_points(o + TABLE_BUS, o + EVAL_BUS, fl, &self.horner_ids()).part(fl, r)),
                    }
                };
                airs[at] = part(0..cut);
                airs.insert(at + 1, part(cut..items));
            }
            if let Some((cut, tail)) = self.transcript_cut() {
                let whole = TranscriptAir::new(o + TRANSCRIPT_BUS, &self.is_sample, &self.lookups(), self.transcript_log_rows());
                let (head, rest) = whole.split(o + TRANSCRIPT_CHAIN_BUS, cut, tail);
                airs[0] = self.mk(head);
                airs.insert(1, self.mk(rest));
            }
        };
        if self.shared_hashing {
            // Leaf hashes, Merkle paths and tree tops are the node's. Coset nodes (none with
            // coset leaves) stay the child's, on the shared digest bus with its own ids.
            for _ in 0..tp.len() {
                airs.remove(node_air + 4);
            }
            airs.remove(node_air + 1);
            if p.nodes.is_empty() {
                airs.remove(node_air);
            }
            airs.remove(node_air - 1);
            cut_rows(&mut airs);
            return airs;
        }
        if p.union {
            airs.remove(node_air + 1);
        }
        if let Some(r) = pp.get(1) {
            airs.insert(node_air + 2, path_air(r.clone()));
        }
        if p.nodes.is_empty() {
            airs.remove(node_air);
        }
        if let Some(r) = lp.get(1) {
            airs.insert(node_air, leaf_air(r.clone()));
        }
        cut_rows(&mut airs);
        airs
    }

    fn proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        ProvingContext::new(self.contexts().into_iter().enumerate().collect())
    }
}

/// One node of an aggregation tree: the verifier circuits of its children side by side, each on
/// its own buses. Every child keeps its preamble, so the node's verifying key pins the verifying
/// key of every child and the node's public values are the children's, in order.
pub struct Node<RC> {
    pub children: Vec<VerifierCircuit<RC>>,
}

impl<RC: PqConfig> Node<RC> {
    /// A node over the given `(parameters, verifying key, proof)` children.
    pub fn new(proofs: Vec<(&MultiStarkVerifyingKey<SC>, Proof<SC>)>, opts: &Options) -> Self {
        let mut children: Vec<VerifierCircuit<RC>> = Vec::new();
        let mut base = HashBase::default();
        for (i, (vk, proof)) in proofs.into_iter().enumerate() {
            let child = VerifierCircuit::from_proof_at(vk, proof, base, opts).as_child(i);
            base = child.plan.next_base(child.layout.rounds.len());
            children.push(child);
        }
        Self { children }
    }

    /// A joining node of a tree over several shapes (`mixed`): each child's public values
    /// enter the node's as their digest under `mixed::MIX_TAG`.
    pub fn joining(proofs: Vec<(&MultiStarkVerifyingKey<SC>, Proof<SC>)>, opts: &Options) -> Self {
        let mut node = Self::new(proofs, opts);
        for c in &mut node.children {
            assert!(c.digest_on(), "a joined child exposes a digest");
            c.digest_tag = MIX_TAG;
        }
        node
    }

    /// Leaf shapes and Merkle path depths of all children, in order.
    pub fn leaf_shapes(&self) -> Vec<LeafShape> {
        self.children.iter().flat_map(|c| c.plan.leaf_shapes.iter().copied()).collect()
    }

    pub fn depths(&self) -> Vec<usize> {
        self.children.iter().flat_map(|c| c.depths()).collect()
    }

    pub fn leaf_parts(&self) -> Vec<std::ops::Range<usize>> {
        parts(&self.leaf_shapes().iter().map(|s| leaf_rows(core::slice::from_ref(s))).collect::<Vec<_>>())
    }

    pub fn path_parts(&self) -> Vec<std::ops::Range<usize>> {
        parts(&self.depths().iter().map(|d| merkle_rows(&[*d])).collect::<Vec<_>>())
    }

    fn union(&self) -> bool {
        self.children.iter().all(|c| c.plan.union)
    }

    pub fn top_shape(&self) -> Vec<(usize, usize)> {
        self.children.iter().flat_map(|c| c.plan.top_shape.iter().copied()).collect()
    }

    /// The hashing traces of the node: leaf hashes, Merkle paths and tree tops of all children.
    pub fn hash_traces(&self) -> Vec<(&'static str, RowMajorMatrix<BabyBear>)> {
        let shapes = self.leaf_shapes();
        let inputs: Vec<Vec<BabyBear>> = self.children.iter().flat_map(|c| c.plan.leaf_inputs.iter().cloned()).collect();
        let paths: Vec<MerklePath> = self.children.iter().flat_map(|c| c.plan.paths.iter().cloned()).collect();
        let depths = self.depths();
        let tops: Vec<TopNode> = self.children.iter().flat_map(|c| c.plan.top_nodes.iter().cloned()).collect();
        let mut traces = Vec::new();
        for r in self.leaf_parts() {
            traces.push(("node leaf hashes", leaf_hash_trace(&inputs[r.clone()], log2_rows(leaf_rows(&shapes[r]))).0));
        }
        for r in self.path_parts() {
            traces.push(("node merkle paths", merkle_trace(&paths[r.clone()], log2_rows(merkle_rows(&depths[r]))).0));
        }
        for r in top_parts(tops.len(), self.union()) {
            traces.push(("node tree tops", top_trace(&tops[r.clone()], log2_rows(r.len() * ROWS_PER_NODE))));
        }
        traces
    }

    pub fn describe(&self, name: &str) -> usize {
        let mut total: usize = self.children.iter().enumerate().map(|(i, c)| c.describe(&format!("{name}, child {i}"))).sum();
        for (air, t) in self.hash_traces() {
            total += t.values.len();
            println!("{air}: {} rows x {} columns = {} cells", t.height(), t.width(), t.values.len());
        }
        println!("{name}: {total} main cells in {} children and the shared hashing AIRs", self.children.len());
        total
    }
}

impl<RC: PqConfig> Circuit<RC> for Node<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        let mut airs: Vec<AirRef<RC>> = self.children.iter().flat_map(|c| c.airs()).collect();
        let (shapes, depths) = (self.leaf_shapes(), self.depths());
        let leaf_ids: Vec<usize> = self.children.iter().flat_map(|c| c.plan.path_leaf_ids.iter().copied()).collect();
        for r in self.leaf_parts() {
            airs.push(Arc::new(LeafHashAir::new(CELL_BUS, VALUE_BUS, DIGEST_BUS, &shapes[r.clone()], log2_rows(leaf_rows(&shapes[r])))));
        }
        for r in self.path_parts() {
            airs.push(Arc::new(MerklePathAir::part(DIGEST_BUS, ROOT_BUS, &depths[r.clone()], &leaf_ids[r.clone()], r.start, log2_rows(merkle_rows(&depths[r])))));
        }
        let tops = self.top_shape();
        for r in top_parts(tops.len(), self.union()) {
            airs.push(Arc::new(TopAir::new(COMMIT_BUS, &tops[r.clone()], log2_rows(r.len() * ROWS_PER_NODE))));
        }
        airs
    }

    fn proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        let mut contexts: Vec<AirProvingContext<CpuColMajorBackend<RC>>> = self.children.iter().flat_map(|c| c.contexts()).collect();
        contexts.extend(self.hash_traces().iter().map(|(_, t)| AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])));
        ProvingContext::new(contexts.into_iter().enumerate().collect())
    }
}

/// A node over proofs of one shape (one verifying key, one set of parameters): every AIR of the
/// verifier circuit runs once for all children (`stacked::Stacked`), so the node has the width of
/// one verifier circuit; each child keeps its own preamble, and the node's public values are
/// the digest of the children's, in order (`digest::DigestAir`).
pub struct UniformNode<RC> {
    pub children: Vec<VerifierCircuit<RC>>,
}

impl<RC: PqConfig> UniformNode<RC> {
    pub fn new(proofs: Vec<(&MultiStarkVerifyingKey<SC>, Proof<SC>)>, opts: &Options) -> Self {
        let children: Vec<VerifierCircuit<RC>> =
            proofs.into_iter().map(|(vk, proof)| VerifierCircuit::from_proof(vk, proof, opts)).collect();
        Self::of(children)
    }

    pub fn of(mut children: Vec<VerifierCircuit<RC>>) -> Self {
        let k = children.len();
        assert!(k.is_power_of_two() && k > 1);
        let c0 = &children[0];
        for c in &children[1..] {
            assert!(c.is_sample == c0.is_sample && c.t_commit == c0.t_commit && c.pre == c0.pre, "children of one shape");
        }
        children[0].stack = k;
        for c in &mut children {
            c.digest_tag = NODE_TAG;
        }
        Self { children }
    }

    pub fn describe(&self, name: &str) -> usize {
        let total = self.children[0].describe(&format!("{name}, one child")) * self.children.len();
        println!("{name}: {total} main cells for {} children of one shape, {} AIRs", self.children.len(), self.children[0].airs().len());
        total
    }
}

impl<RC: PqConfig> Circuit<RC> for UniformNode<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        self.children[0].airs()
    }

    fn proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        let per_child: Vec<Vec<RowMajorMatrix<BabyBear>>> = self.children.iter().map(|c| c.traces().into_iter().map(|(_, t)| t).collect()).collect();
        let digest = self.children[0].digest_on();
        // Per child: the stacked tables, then its preamble (and its digest table, unused here).
        let n = per_child[0].len() - usize::from(digest);
        let mut contexts: Vec<AirProvingContext<CpuColMajorBackend<RC>>> = (0..n - 1)
            .map(|j| {
                let t = stack_traces(&per_child.iter().map(|c| &c[j]).collect::<Vec<_>>());
                AirProvingContext::simple(ColMajorMatrix::from_row_major(&t), vec![])
            })
            .collect();
        for (c, traces) in self.children.iter().zip(&per_child) {
            let public = if digest { vec![] } else { preamble_trace(&c.pre, &c.values).1 };
            contexts.push(AirProvingContext::simple(ColMajorMatrix::from_row_major(&traces[n - 1]), public));
        }
        if digest {
            // One digest of all children's public values, in order.
            let values: Vec<BabyBear> = self.children.iter().flat_map(|c| c.public_values()).collect();
            let (t, d) = digest_trace(NODE_TAG, &values);
            contexts.push(AirProvingContext::simple(ColMajorMatrix::from_row_major(&t), d.to_vec()));
        }
        ProvingContext::new(contexts.into_iter().enumerate().collect())
    }
}

/// The salt of query `q` of commitment `tree` (only the common main is hiding).
#[cfg(feature = "zk-inner")]
fn initial_salt(wp: &openvm_stark_backend::proof::WhirProof<SC>, tree: usize, q: usize) -> Vec<BabyBear> {
    wp.initial_round_salts[tree].get(q).cloned().unwrap_or_default()
}

#[cfg(not(feature = "zk-inner"))]
fn initial_salt(_: &openvm_stark_backend::proof::WhirProof<SC>, _: usize, _: usize) -> Vec<BabyBear> {
    Vec::new()
}

/// The salt of query `q` of the codeword of WHIR round `round + 1`.
#[cfg(feature = "zk-inner")]
fn codeword_salt(wp: &openvm_stark_backend::proof::WhirProof<SC>, round: usize, q: usize) -> Vec<BabyBear> {
    wp.codeword_salts[round].get(q).map_or_else(Vec::new, |s| s.iter().flat_map(|&x| coeffs(x)).collect())
}

#[cfg(not(feature = "zk-inner"))]
fn codeword_salt(_: &openvm_stark_backend::proof::WhirProof<SC>, _: usize, _: usize) -> Vec<BabyBear> {
    Vec::new()
}
