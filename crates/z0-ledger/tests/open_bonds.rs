//! Open-ended bonds (stake statement v3, `docs/wallet.md` "Staking on main") on a chain with note version 3, with the dev-native stake verifier under the
//! relation parameters of that chain. Every stake "proof" is a revealed P1 private witness.

mod stake_fixtures;

use stake_fixtures::*;
use z0_core::STAKING_EPOCH_BLOCKS as L;
use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::stake::stake_leaf;
use z0_ledger::{
    Accepted, BlockBody, BlockId, ChainParams, Ledger, LedgerError, NativeStakeVerifierFor, PaymentProofVerifier, StakeKind,
    StakeParams, StakeReject, StakeTx,
};
use z0_relation::{Digest64, OriginKindClaim, OriginRecord, TransportContext, TAGGED_NOTE_VERSION};
use z0_stake::{EndedSet, TransportAttestationContext};

const NET: Net = Net { chain: [0x33; 32], protocol: 1, tag: [0x44; 32] };
const DEPTH: u64 = 60;

fn params() -> ChainParams {
    ChainParams { chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag, anchor_window: 720, payment_window: 240 }
}

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments in this test".into())
    }
}

fn header(height: u64, tag: u8) -> [u8; 64] {
    let mut h = [tag; 64];
    h[..8].copy_from_slice(&height.to_be_bytes());
    h
}

struct Leaf {
    commitment: Digest64,
    height: u64,
    reward: bool,
}

struct H {
    l: Ledger,
    leaves: Vec<Leaf>,
    counts: Vec<usize>,
}

impl H {
    fn new() -> Self {
        use_note_version_3();
        let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
        l.set_note_version(TAGGED_NOTE_VERSION).unwrap();
        l.set_stake_verifier(Box::new(NativeStakeVerifierFor(StakeParams::DEV.with_note_version(TAGGED_NOTE_VERSION)))).unwrap();
        l.set_finality_depth(Some(DEPTH)).unwrap();
        assert!(l.stake_params().open_bonds());
        H { l, leaves: vec![], counts: vec![0] }
    }

    fn tip(&self) -> u64 {
        self.l.tip_height()
    }

    fn block(&mut self, coins: &[&Coin], stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
        let height = self.tip() + 1;
        let body = BlockBody {
            header_commitment: header(height, 0xAB),
            reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
            payments: vec![],
            reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
            aggregate: None,
        };
        let parent = self.l.tip_id();
        let (id, how) = self.l.accept_block_full(parent, body, stake.clone())?;
        assert_eq!(how, Accepted::Connected);
        for c in coins {
            self.leaves.push(Leaf { commitment: c.commitment(NET.chain, NET.protocol), height, reward: true });
        }
        for tx in &stake {
            if let Some((commitment, reward, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push(Leaf { commitment, height, reward });
            }
        }
        self.counts.push(self.leaves.len());
        if height > DEPTH {
            self.l.finalize(height - DEPTH).unwrap();
        }
        Ok(id)
    }

    fn mine_to(&mut self, height: u64) {
        while self.tip() < height {
            self.block(&[], vec![]).unwrap();
        }
    }

    fn index(&self, c: &Digest64) -> usize {
        self.leaves.iter().position(|l| l.commitment == *c).expect("leaf")
    }

    fn note_path(&self, c: &Digest64, anchor_height: u64) -> (u64, Vec<Digest64>) {
        let count = self.counts[anchor_height as usize];
        let commitments: Vec<Digest64> = self.leaves[..count].iter().map(|l| l.commitment).collect();
        let index = self.index(c);
        let (root, siblings) = note_path(&NET.chain, &commitments, index).unwrap();
        assert_eq!(Some(root), self.l.note_root_at(anchor_height));
        (index as u64, siblings)
    }

    fn origin_path(&self, c: &Digest64, r: u64) -> (u64, Vec<Digest64>, u64) {
        let (count, root) = self.l.origin_snapshot_at(r).unwrap();
        let records: Vec<Digest64> = self.leaves[..count as usize]
            .iter()
            .map(|l| {
                let kind = if l.reward { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
                OriginRecord::new(NET.chain, l.commitment, TAGGED_NOTE_VERSION, NET.protocol, NET.tag, l.height, kind).commitment()
            })
            .collect();
        let index = self.index(c);
        let (got, siblings) = origin_path(&NET.chain, &records, index).unwrap();
        assert_eq!(got, root);
        (index as u64, siblings, self.leaves[index].height)
    }

    fn anchor_height(&self, r: u64) -> u64 {
        self.l.branch_final_height(self.l.tip_height()).min(r)
    }

    fn create(&self, bond: &Bond, coin: &Coin, r: u64) -> StakeTx {
        let a = self.anchor_height(r);
        let c = coin.commitment(NET.chain, NET.protocol);
        let (leaf_index, siblings) = self.note_path(&c, a);
        let (origin_index, origin_siblings, origin_height) = self.origin_path(&c, r);
        let context = self.l.bond_create_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        bond_create(&NET, bond, &[Input { coin, leaf_index, siblings, origin_height, origin_index, origin_siblings }], &context, FEE)
    }

    fn unbond(&self, bond: &Bond, r: u64) -> StakeTx {
        let a = self.anchor_height(r);
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), a);
        let context = self.l.unbond_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        unbond(&NET, bond, leaf_index, siblings, &context)
    }

    fn exit(&self, bond: &Bond, r: u64) -> StakeTx {
        let a = self.anchor_height(r);
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), a);
        let context = self.l.bond_exit_context(self.l.note_root_at(a).unwrap(), r).unwrap();
        bond_exit(&NET, bond, leaf_index, siblings, &context, FEE).0
    }

    /// An attestation of `context` naming the ended set `ended` (the ledger's own by default).
    fn attest_with(&self, bond: &Bond, context: &TransportAttestationContext, fresh: u8, ended: &[Digest64]) -> StakeTx {
        let (leaf_index, siblings) = self.note_path(&bond.commitment(&NET), context.epoch * L);
        attest_open(&NET, bond, leaf_index, siblings, context, fresh, ended).0
    }

    fn attest(&self, bond: &Bond, context: &TransportAttestationContext, fresh: u8) -> StakeTx {
        self.attest_with(bond, context, fresh, &self.l.ended_tags(context.epoch))
    }

    /// Mine to the first height of epoch `e` at which attestations are accepted.
    fn to_attestation_window(&mut self, e: u64) -> TransportAttestationContext {
        self.mine_to(e * L + 59);
        self.l.attestation_context().unwrap()
    }
}

fn stake_error(r: Result<BlockId, LedgerError>) -> StakeReject {
    match r {
        Err(LedgerError::Stake { reason, .. }) => reason,
        other => panic!("expected a stake refusal, got {other:?}"),
    }
}

fn open_bond(seed: u8, creation_epoch: u64) -> Bond {
    Bond { seed, denomination: D1000, creation_epoch, term: 0 }
}

/// The life of open-ended bonds: they attest without any transaction long past every old term;
/// an unbond request in epoch E leaves the attestation of E valid and ends the bond at E + 1
/// (ended set, W_elig); the exit opens at E + 8 exactly; a request before activation; slashing
/// during the unlock wait and before a request; a reorg reverts requests and the ended set.
#[test]
fn open_bonds_attest_unbond_and_exit() {
    let mut h = H::new();
    let coins: Vec<Coin> = (0..4).map(|i| Coin::new(NET.chain, 0x20 + i, D1000 + FEE)).collect();
    h.block(&coins.iter().collect::<Vec<_>>(), vec![]).unwrap();
    h.mine_to(10_080);
    let (a, b, c) = (open_bond(0x40, 7), open_bond(0x50, 7), open_bond(0x60, 7));
    // A fixed term and the v2 menu are refused on this chain.
    let fixed = Bond { term: 30, ..open_bond(0x70, 7) };
    assert_eq!(h.l.precheck_stake_tx(&h.create(&fixed, &coins[3], 10_080)), Err(StakeReject::BadTerm));
    let txs = vec![h.create(&a, &coins[0], 10_080), h.create(&b, &coins[1], 10_080), h.create(&c, &coins[2], 10_080)];
    h.block(&[], txs).unwrap();
    let record = h.l.bond(&a.commitment(&NET)).unwrap().clone();
    assert_eq!((record.term_epochs, record.activation_epoch, record.unlock_epoch), (0, 9, u64::MAX));
    assert_eq!((h.l.eligible_weight(8), h.l.eligible_weight(9), h.l.eligible_weight(5_000)), (0, 3 * D1000, 3 * D1000));

    // ---- Epoch 9 and epoch 41 (past the longest old term, 9 + 360 is far, 9 + 30 = 39 is not):
    // A attests with no transaction in between. A statement v2 (no ended root) is refused.
    let ctx = h.to_attestation_window(9);
    let empty = EndedSet::new().root(&NET.chain);
    assert_eq!(h.l.ended_root(9), empty);
    let (li, sibs) = h.note_path(&a.commitment(&NET), 9 * L);
    let (v2, _) = attest(&NET, &a, li, sibs, &ctx, 0x80);
    assert_eq!(h.l.precheck_stake_tx(&v2), Err(StakeReject::BondEnded));
    let ta = h.attest(&a, &ctx, 0x80);
    h.block(&[], vec![ta]).unwrap();
    // No request yet: an exit is refused (there is no unlock epoch to wait for).
    assert_eq!(h.l.precheck_stake_tx(&h.exit(&a, h.tip())), Err(StakeReject::NotUnbonded));
    let ctx = h.to_attestation_window(41);
    let ta = h.attest(&a, &ctx, 0x81);
    h.block(&[], vec![ta]).unwrap();
    assert_eq!(h.l.tally(41).count, 1);

    // ---- Epoch 42: A attests, then requests; C requests and still attests 42 after it.
    let e = 42;
    let ctx42 = h.to_attestation_window(e);
    h.block(&[], vec![h.attest(&a, &ctx42, 0x82)]).unwrap();
    let before_request = (h.l.tip_id(),);
    // A request proven for epoch 41 lands in 42: refused (proven again for 42).
    let stale = h.unbond(&a, e * L - 2);
    assert_eq!(h.l.precheck_stake_tx(&stale), Err(StakeReject::WrongEpoch));
    let (ra, rc) = (h.unbond(&a, h.tip()), h.unbond(&c, h.tip()));
    assert_eq!(h.l.precheck_stake_tx(&ra).unwrap().kind, StakeKind::Unbond);
    h.block(&[], vec![ra.clone(), rc]).unwrap();
    // A reorg to before the requests reverts them (and the ended set); back again, the same state.
    let main = (h.l.tip_id(), h.l.state_digest());
    let mut parent = before_request.0;
    for height in h.tip()..=h.tip() + 1 {
        let body = BlockBody { header_commitment: header(height, 0x5B), reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        parent = h.l.accept_block(parent, body).unwrap().0;
    }
    h.l.reorganize_to(parent).unwrap();
    assert!(h.l.unbonds().is_empty() && h.l.ended_tags(e + 1).is_empty());
    assert_eq!((h.l.ended_root(e + 1), h.l.eligible_weight(e + 1)), (empty, 3 * D1000));
    // (The full state digest also binds the finalized height, which never goes back.)
    h.l.reorganize_to(before_request.0).unwrap();
    assert_eq!((h.l.unbonds().len(), h.l.ended_root(e + 1), h.l.eligible_weight(e + 1)), (0, empty, 3 * D1000));
    h.l.reorganize_to(main.0).unwrap();
    assert_eq!(h.l.state_digest(), main.1);
    let ua = h.l.unbond_request(&a.exit_tag(&NET)).unwrap().clone();
    assert_eq!((ua.request_epoch, ua.leave_epoch, ua.denomination, ua.exit_epoch(&h.l.stake_params())), (e, e + 1, D1000, e + 8));
    assert_eq!(h.l.precheck_stake_tx(&h.unbond(&a, h.tip())), Err(StakeReject::BondEnded), "a second request");
    let tc42 = h.attest(&c, &ctx42, 0x83);
    h.block(&[], vec![tc42.clone(), h.attest(&b, &ctx42, 0x84)]).unwrap();
    assert_eq!(h.l.tally(e).count, 3, "the attestation of E stays valid before and after the request");
    // D: created in 42 (activation 44) and requested in 42 (leave 44: never counted, never subtracted early).
    let d = open_bond(0x70, e);
    h.block(&[], vec![h.create(&d, &coins[3], h.tip())]).unwrap();
    h.mine_to(h.tip() + DEPTH); // its note under a finalized anchor
    let rd = h.unbond(&d, h.tip());
    h.block(&[], vec![rd]).unwrap();
    assert_eq!(h.l.unbond_request(&d.exit_tag(&NET)).unwrap().leave_epoch, e + 2);
    assert_eq!(h.l.eligible_weight(e), 3 * D1000);
    assert_eq!((h.l.eligible_weight(e + 1), h.l.eligible_weight(e + 2)), (D1000, D1000), "A and C leave at E + 1; D never counts");
    assert_eq!(h.l.unbond_totals(), vec![(e, 3, 3 * D1000)]);
    assert_eq!(h.l.ended_root(e), empty, "requests of E end bonds from E + 1");

    // ---- Epoch 43: A cannot attest (the ended set of 43 has its tag), B can.
    let ctx43 = h.to_attestation_window(e + 1);
    assert_eq!(ctx43.eligible_weight.atomic(), D1000);
    let ended = h.l.ended_tags(e + 1);
    assert_eq!(ended.len(), 3);
    assert_eq!(h.l.ended_root(e + 1), EndedSet::from_tags(ended.iter()).root(&NET.chain));
    assert!(EndedSet::from_tags(ended.iter()).witness(&NET.chain, &a.exit_tag(&NET)).is_none(), "an ended bond has no witness");
    let stale_root = h.attest_with(&a, &ctx43, 0x90, &[]);
    assert_eq!(h.l.precheck_stake_tx(&stale_root), Err(StakeReject::BondEnded));
    let tb43 = h.attest(&b, &ctx43, 0x91);
    h.block(&[], vec![tb43.clone()]).unwrap();

    // ---- Slashing: B (active, not requested) equivocates in 43; C (in its unlock wait) is
    // convicted of its epoch-42 double vote.
    let mut fork = ctx43.clone();
    fork.checkpoint_id = [0xEE; 64];
    let tb_fork = h.attest(&b, &fork, 0x92);
    let mut fork42 = ctx42.clone();
    fork42.checkpoint_id = [0xED; 64];
    let tc_fork = h.attest_with(&c, &fork42, 0x93, &[]);
    h.block(&[], vec![evidence(&tb43, &tb_fork), evidence(&tc42, &tc_fork)]).unwrap();
    assert!(h.l.is_slashed(&b.exit_tag(&NET)) && h.l.is_slashed(&c.exit_tag(&NET)));
    let sc = h.l.slashes().iter().find(|s| s.exit_tag == c.exit_tag(&NET)).unwrap().clone();
    assert!(sc.weight_from >= sc.weight_until, "C already left W_elig at its leave epoch: nothing more to subtract");
    assert_eq!((h.l.eligible_weight(e + 1), h.l.eligible_weight(e + 2), h.l.eligible_weight(e + 500)), (D1000, 0, 0));
    assert_eq!(h.l.precheck_stake_tx(&h.unbond(&b, h.tip())), Err(StakeReject::ExitTagSlashed), "a slashed bond cannot request");

    // ---- Exit of A: refused in the last block of E + 7, accepted in the first block of E + 8.
    h.mine_to((e + 8) * L - 2);
    let early = h.exit(&a, h.tip());
    assert_eq!(stake_error(h.block(&[], vec![early])), StakeReject::ExitTooEarly);
    h.mine_to((e + 8) * L - 1);
    let (xa, xd) = (h.exit(&a, h.tip()), h.exit(&d, h.tip()));
    assert_eq!(h.l.precheck_stake_tx(&h.exit(&b, h.tip())), Err(StakeReject::ExitTagSlashed));
    assert_eq!(h.l.precheck_stake_tx(&h.exit(&c, h.tip())), Err(StakeReject::ExitTagSlashed), "slashed in the unlock wait");
    h.block(&[], vec![xa.clone(), xd]).unwrap();
    assert_eq!(h.tip(), (e + 8) * L);
    assert!(h.l.is_exited(&a.exit_tag(&NET)) && h.l.is_exited(&d.exit_tag(&NET)));
    assert_eq!(h.l.precheck_stake_tx(&xa), Err(StakeReject::NullifierSpent));
    assert_eq!(h.l.unbonds().len(), 3);
}

/// A note-version-2 chain keeps its rules: the unbond kind is refused and fixed terms stay.
#[test]
fn unbond_requests_need_open_bonds() {
    let mut l = Ledger::new(params(), [0; 64], Box::new(NoPayments), Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }));
    l.set_stake_verifier(Box::new(z0_ledger::NativeStakeVerifier)).unwrap();
    assert!(!l.stake_params().open_bonds());
    let tx = StakeTx::new(StakeKind::Unbond, vec![1; 8], vec![], 0);
    assert_eq!(l.precheck_stake_tx(&tx), Err(StakeReject::NoOpenBonds));
    assert_eq!(StakeKind::from_byte(8), Some(StakeKind::Unbond));
    assert_eq!(StakeKind::Unbond.name(), "unbond_request");
}
