//! Free address registration (`crate::freereg`): proof of work instead of a payment, at most
//! eight a block besides the paid ones, after the block's payments, undone with the block.

use std::collections::HashSet;
use std::sync::atomic::AtomicBool;

use super::split_coinbase::{body, miner, rule, BURN};
use super::*;
use crate::freereg::{self, FreeRegParams, FreeRegReject, FreeRegistration, MAX_BLOCK_FREE_REGISTRATIONS};
use crate::issuance::RewardOpening;
use z0_core::EmissionParams;
use z0_relation::{AttachmentEntry, PaymentAttachment, RecipientCapability};

const EASY: FreeRegParams = FreeRegParams { activation_height: 2, memory_kib: 8, target: u64::MAX / 2 };

fn fresh(free: Option<FreeRegParams>, max_per_block: u32) -> Ledger {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    l.set_finality_depth(Some(0)).unwrap();
    l.set_note_version(3).unwrap();
    l.set_registry(RegistryParams { activation_height: 0, burn: BURN, max_per_block }).unwrap();
    if let Some(f) = free {
        l.set_free_registration(f).unwrap();
    }
    let (outs, opens) = rule().genesis_rewards(&[0; 64]).unwrap();
    let opens = l.compact_reward_openings(opens);
    l.set_genesis_emission(EmissionParams::main(), outs, opens).unwrap();
    l
}

fn body_on(l: &Ledger, payments: Vec<PaymentTx>, tag: u64) -> BlockBody {
    let who = miner(99);
    let budget = l.next_block_budget().unwrap();
    let fees = l.miner_fees(&payments, &[]);
    let (_, opens) = rule().rewards_for_budget_with_payouts(l.tip_height() + 1, &budget, fees, &who.to_bytes(), &[], &tag.to_be_bytes()).unwrap();
    let opens: Vec<RewardOpening> = opens.iter().map(|o| RewardOpening::from_bytes(o).unwrap()).collect();
    body(l, &opens, payments, tag)
}

fn mine(l: &mut Ledger, payments: Vec<PaymentTx>, stake: Vec<StakeTx>) -> Result<BlockId, LedgerError> {
    let b = body_on(l, payments, 9_000 + l.tip_height());
    let tip = l.tip_id();
    l.accept_block_full(tip, b, stake).map(|r| r.0)
}

fn worked(l: &Ledger, who: &RecipientCapability, anchor: u64) -> FreeRegistration {
    let p = *l.free_registration().unwrap();
    let id = l.block_at(anchor).unwrap();
    let capability = who.to_bytes();
    let nonce = freereg::search(&p, &CHAIN, &id, &capability, 0, &AtomicBool::new(false), &mut |_| {}).unwrap().unwrap();
    FreeRegistration { anchor_height: anchor, nonce, capability }
}

fn free(l: &Ledger, who: &RecipientCapability) -> StakeTx {
    worked(l, who, l.tip_height()).to_stake_tx()
}

fn refused(l: &Ledger, tx: &StakeTx) -> FreeRegReject {
    match l.precheck_stake_tx(tx) {
        Err(stake::StakeReject::FreeRegistration(r)) => r,
        other => panic!("expected a free registration refusal, got {other:?}"),
    }
}

fn is_registered(l: &Ledger, who: &RecipientCapability) -> bool {
    l.registered(&who.registry_handle()).is_some()
}

#[test]
fn a_free_registration_needs_no_payment_and_burns_nothing() {
    let mut l = fresh(Some(EASY), 32);
    mine(&mut l, vec![], vec![]).unwrap();
    // Height 2 is the first that takes one; the next block is height 2.
    let a = miner(1);
    let tx = free(&l, &a);
    let before = l.state_digest();
    mine(&mut l, vec![], vec![tx]).unwrap();
    let entry = l.registered(&a.registry_handle()).unwrap();
    assert_eq!((entry.capability.clone(), entry.height), (a.to_bytes(), 2));
    assert_eq!(l.total_burned(), 0);
    assert_ne!(l.state_digest(), before);
    // The same address again is refused.
    let again = free(&l, &a);
    assert_eq!(refused(&l, &again), FreeRegReject::AlreadyRegistered);
}

#[test]
fn free_registration_is_refused_where_it_does_not_belong() {
    let a = miner(1);
    // Without the rule, and below its activation height.
    let mut l = fresh(None, 32);
    mine(&mut l, vec![], vec![]).unwrap();
    let tx = FreeRegistration { anchor_height: 1, nonce: 0, capability: a.to_bytes() }.to_stake_tx();
    assert_eq!(refused(&l, &tx), FreeRegReject::NotActive);
    let l = fresh(Some(EASY), 32);
    let tx = FreeRegistration { anchor_height: 0, nonce: 0, capability: a.to_bytes() }.to_stake_tx();
    assert_eq!(refused(&l, &tx), FreeRegReject::NotActive);

    let mut l = fresh(Some(EASY), 32);
    for _ in 0..4 {
        mine(&mut l, vec![], vec![]).unwrap();
    }
    // Work below the target is required.
    let mut bad = worked(&l, &a, l.tip_height());
    let id = l.block_at(bad.anchor_height).unwrap();
    bad.nonce = (0..).find(|n| freereg::work_value(EASY.memory_kib, &CHAIN, &id, &bad.capability, *n).unwrap() >= EASY.target).unwrap();
    assert_eq!(refused(&l, &bad.to_stake_tx()), FreeRegReject::Work);
    // The anchor must be an earlier block of the window.
    let ahead = FreeRegistration { anchor_height: l.tip_height() + 1, nonce: 0, capability: a.to_bytes() };
    assert_eq!(refused(&l, &ahead.to_stake_tx()), FreeRegReject::AnchorOutOfWindow);
    // Work for one anchor does not count for another.
    let mut moved = worked(&l, &a, l.tip_height());
    moved.anchor_height -= 1;
    let id = l.block_at(moved.anchor_height).unwrap();
    if freereg::work_value(EASY.memory_kib, &CHAIN, &id, &moved.capability, moved.nonce).unwrap() >= EASY.target {
        assert_eq!(refused(&l, &moved.to_stake_tx()), FreeRegReject::Work);
    }
    // No proof, reference height or other suite; a canonical capability of this chain.
    let mut tx = free(&l, &a);
    tx.proof = vec![1];
    assert_eq!(refused(&l, &tx), FreeRegReject::Decode);
    let mut tx = free(&l, &a);
    tx.reference_height = 1;
    assert_eq!(refused(&l, &tx), FreeRegReject::Decode);
    let mut garbled = worked(&l, &a, l.tip_height());
    garbled.capability.push(0);
    assert_eq!(refused(&l, &garbled.to_stake_tx()), FreeRegReject::Decode);
    // A valid one passes the same checks.
    assert!(l.precheck_stake_tx(&free(&l, &a)).is_ok());
}

#[test]
fn a_block_takes_eight_free_registrations_besides_the_paid_ones() {
    // Two paid registrations a block, and eight free ones on top.
    let mut l = fresh(Some(EASY), 2);
    mine(&mut l, vec![], vec![]).unwrap();
    let who: Vec<RecipientCapability> = (1..=10).map(miner).collect();
    let free_txs: Vec<StakeTx> = who[2..].iter().map(|w| free(&l, w)).collect();
    assert_eq!(free_txs.len(), MAX_BLOCK_FREE_REGISTRATIONS);
    let anchor = l.note_root_at(1).unwrap();
    let entries = who[..2].iter().cloned().map(AttachmentEntry::Registration).collect();
    let attachment = PaymentAttachment::new(CHAIN, entries).unwrap().to_bytes();
    let paid = pay_attached(&l, anchor, &[nul(1)], &[commit(101)], 2 * BURN, Some(attachment));
    let before = l.registry_snapshot().0;
    mine(&mut l, vec![paid], free_txs).unwrap();
    assert!(who.iter().all(|w| is_registered(&l, w)));
    assert_eq!((l.registry_snapshot().0 - before, l.total_burned()), (10, 2 * BURN));

    // A ninth free registration does not fit a block, and the selection leaves it out.
    let more: Vec<RecipientCapability> = (11..=19).map(miner).collect();
    let txs: Vec<StakeTx> = more.iter().map(|w| free(&l, w)).collect();
    assert!(mine(&mut l, vec![], txs.clone()).is_err());
    let picked = l.select_stake_txs(&txs, &HashSet::new());
    assert_eq!(picked.len(), MAX_BLOCK_FREE_REGISTRATIONS);
    // The same address twice in a block: the second is refused.
    let x = miner(30);
    let twice = vec![free(&l, &x), worked(&l, &x, l.tip_height() - 1).to_stake_tx()];
    assert_eq!(l.select_stake_txs(&twice, &HashSet::new()).len(), 1);
    assert!(mine(&mut l, vec![], twice).is_err());
}

#[test]
fn a_payment_of_the_same_block_registers_first() {
    let mut l = fresh(Some(EASY), 32);
    mine(&mut l, vec![], vec![]).unwrap();
    let a = miner(1);
    let anchor = l.note_root_at(1).unwrap();
    let attachment = PaymentAttachment::new(CHAIN, vec![AttachmentEntry::Registration(a.clone())]).unwrap().to_bytes();
    let paid = pay_attached(&l, anchor, &[nul(1)], &[commit(101)], BURN, Some(attachment));
    let tx = free(&l, &a);
    let before = l.registry_snapshot().0;
    mine(&mut l, vec![paid], vec![tx]).unwrap();
    assert!(is_registered(&l, &a));
    assert_eq!((l.registry_snapshot().0 - before, l.total_burned()), (1, BURN));
}

#[test]
fn a_disconnected_block_takes_its_free_registrations_with_it() {
    let mut l = fresh(Some(EASY), 32);
    mine(&mut l, vec![], vec![]).unwrap();
    let a = miner(1);
    let parent = l.tip_id();
    let tx = free(&l, &a);
    let (body_x, body_y) = (body_on(&l, vec![], 1), body_on(&l, vec![], 2));
    let (x, _) = l.accept_block_full(parent, body_x, vec![tx.clone()]).unwrap();
    let with_a = l.state_digest();
    let (y, _) = l.accept_block_full(parent, body_y, vec![]).unwrap();
    if l.tip_id() != y {
        l.reorganize_to(y).unwrap();
    }
    assert!(!is_registered(&l, &a));
    // The work names the common parent, so it is valid on this branch too.
    assert!(l.precheck_stake_tx(&tx).is_ok());
    l.reorganize_to(x).unwrap();
    assert!(is_registered(&l, &a));
    assert_eq!(l.state_digest(), with_a);
}

#[test]
fn the_rule_needs_the_registry_and_sane_parameters() {
    let mut l = Ledger::new(params(), [0; 64], Box::new(ContextBoundTestVerifier), Box::new(rule()));
    l.set_note_version(3).unwrap();
    assert!(l.set_free_registration(EASY).is_err());
    l.set_registry(RegistryParams { activation_height: 0, burn: BURN, max_per_block: 32 }).unwrap();
    assert!(l.set_free_registration(FreeRegParams { target: 0, ..EASY }).is_err());
    assert!(l.set_free_registration(FreeRegParams { memory_kib: 4, ..EASY }).is_err());
    assert!(l.set_free_registration(EASY).is_ok());
}

#[test]
fn the_statement_round_trips() {
    let r = FreeRegistration { anchor_height: 60_480, nonce: 7, capability: miner(1).to_bytes() };
    assert_eq!(FreeRegistration::from_bytes(&r.to_bytes()), Some(r.clone()));
    let mut b = r.to_bytes();
    b[0] = 2;
    assert_eq!(FreeRegistration::from_bytes(&b), None);
    assert_eq!(FreeRegistration::from_bytes(&r.to_bytes()[..17]), None);
}
