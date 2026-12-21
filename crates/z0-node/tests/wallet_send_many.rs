//! A payment to several recipients end to end against an embedded z0d, with the context-bound
//! TEST DOUBLE verifier of `wallet_send.rs` as suite 1. The wallet picks the smallest shape of
//! the prover's keys that fits (1x4 for three recipients, 1x8 for five), the pinned relation
//! accepts the witness natively, each recipient finds exactly its output by trial decryption,
//! and the sender records one outgoing transfer per recipient, the change and the payment to
//! itself. Without batch shapes in the keys the payment is refused before anything is built.
mod wallet_flow;

use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_512};
use wallet_flow::*;
use z0_ledger::PaymentProofVerifier;
use z0_node::Node;
use z0_relation::TransportContext;
use z0_wallet::{prepare_send_many, receive, submit, sync, Payee, PreparedSend, Wallet, BATCH_SHAPES};

struct ContextBound;
fn proof_for(statement: &[u8], c: &TransportContext) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.test-proof");
    h.update(statement);
    h.update(z0_ledger::encode_context(c));
    h.finalize().to_vec()
}
impl PaymentProofVerifier for ContextBound {
    fn verify(&self, s: &[u8], p: &[u8], c: &TransportContext) -> Result<(), String> {
        (p == proof_for(s, c).as_slice()).then_some(()).ok_or_else(|| "proof not bound to this context".into())
    }
}

fn payee(w: &Wallet, amount: u64) -> Payee {
    Payee { recipient: w.capability().to_vec(), label: String::new(), amount, tag: [0; 4] }
}

fn pay(node: &Mutex<Node>, a: &mut Wallet, payees: &[Payee], shapes: &[(usize, usize)]) -> PreparedSend {
    let mut rpc = InProcess(node);
    sync(a, &mut rpc).unwrap();
    let keys = a.unlock(PASS).unwrap();
    let p = prepare_send_many(a, &keys, &mut rpc, payees, FEE, 2, shapes).unwrap();
    let s = submit(&mut rpc, &p, &proof_for(&p.statement, &p.context)).unwrap();
    z0_wallet::record_pending(a, &p, &s, 0);
    assert_eq!(mine(node, "someone-else"), 1);
    p
}

fn received(node: &Mutex<Node>, w: &mut Wallet) -> u64 {
    let mut rpc = InProcess(node);
    sync(w, &mut rpc).unwrap();
    let keys = w.unlock(PASS).unwrap();
    receive(w, &keys, &mut rpc).unwrap().received
}

#[test]
fn one_payment_pays_several_recipients_with_the_smallest_shape() {
    let d = dir("many");
    let node = Mutex::new(Node::open_with_verifier(&d.join("node"), params(), Arc::new(ContextBound)).unwrap().0);
    let mut a = wallet(&d.join("a.json"));
    let mut others: Vec<Wallet> = (0..5).map(|k| wallet(&d.join(format!("w{k}.json")))).collect();
    let shapes: Vec<(usize, usize)> = [1, 2, 3, 4, 6, 8].iter().map(|&i| (i, 2)).chain(BATCH_SHAPES).collect();
    mature_chain(&node, &a, 100);
    while node.lock().unwrap().height() < 10_081 {
        mine(&node, "someone-else");
    }
    let mut rpc = InProcess(&node);
    sync(&mut a, &mut rpc).unwrap();
    let input = a.balance().spendable;
    let keys = a.unlock(PASS).unwrap();

    // Refused before any witness: no batch shape in the keys, too many recipients, a zero amount.
    let three: Vec<Payee> = others[..3].iter().enumerate().map(|(k, w)| payee(w, 1_000 * (k as u64 + 1))).collect();
    let suite3: Vec<(usize, usize)> = shapes.iter().copied().filter(|&(_, o)| o == 2).collect();
    let e = prepare_send_many(&a, &keys, &mut rpc, &three, FEE, 2, &suite3).unwrap_err().to_string();
    assert!(e.contains("payment suite 4"), "{e}");
    let eight: Vec<Payee> = (0..8).map(|_| payee(&others[0], 1)).collect();
    assert!(prepare_send_many(&a, &keys, &mut rpc, &eight, FEE, 2, &shapes).is_err());
    let zero = [payee(&others[0], 5), payee(&others[1], 0)];
    assert!(prepare_send_many(&a, &keys, &mut rpc, &zero, FEE, 2, &shapes).unwrap_err().to_string().contains("above zero"));
    // One recipient stays the usual 1 -> 2 payment.
    let one = prepare_send_many(&a, &keys, &mut rpc, &three[..1], FEE, 2, &shapes).unwrap();
    assert_eq!((one.inputs.len(), one.outputs.len(), one.more.len()), (1, 2, 0));
    drop(keys);

    // Three recipients and the change: 1x4.
    let p = pay(&node, &mut a, &three, &shapes);
    assert_eq!((p.inputs.len(), p.outputs.len(), p.more.len()), (1, 4, 2));
    assert_eq!(p.total(), 6_000);
    assert_eq!(p.change, input - 6_000 - FEE);
    assert_eq!(p.own_outputs.len(), 1, "the change only");
    let statement = z0_relation::PaymentStatement::from_bytes(&p.statement).unwrap();
    assert_eq!(statement.outputs.len(), 4);
    for (k, w) in others[..3].iter_mut().enumerate() {
        assert_eq!(received(&node, w), 1_000 * (k as u64 + 1), "recipient {k} finds exactly its output");
    }
    assert_eq!(received(&node, &mut others[3]), 0);
    let sent: Vec<(u64, u64)> = a.scan().sent.iter().map(|s| (s.amount, s.fee)).collect();
    assert_eq!(sent, [(1_000, FEE), (2_000, 0), (3_000, 0)], "one entry per recipient, the fee once");
    assert_eq!(a.scan().pending.iter().map(|x| x.amount).collect::<Vec<_>>(), [6_000]);
    let outgoing = z0_wallet::transfers::list(&a, false, true, 0);
    assert_eq!(outgoing.iter().map(|t| t.amount).collect::<Vec<_>>(), [1_000, 2_000, 3_000]);
    assert_eq!((a.balance().pending_out, a.balance().spendable), (input, 0), "the input is locked while the payment is pending");
    settle_many(&node, &mut a);
    assert_eq!(received(&node, &mut a), input - 6_000 - FEE, "the change comes back");

    // Five recipients, one of them this wallet: 1x8 with two zero-value notes to itself.
    let mut five: Vec<Payee> = others[..4].iter().map(|w| payee(w, 500)).collect();
    five.push(payee(&a, 700));
    let before = a.balance().spendable;
    let p = pay(&node, &mut a, &five, &shapes);
    assert_eq!((p.inputs.len(), p.outputs.len(), p.more.len(), p.own_outputs.len()), (1, 8, 4, 3));
    assert_eq!(p.change, before - 2_700 - FEE);
    assert_eq!(a.balance().pending_out, before);
    for w in others[..4].iter_mut() {
        assert_eq!(received(&node, w), 500);
    }
    settle_many(&node, &mut a);
    assert_eq!(received(&node, &mut a), before - 2_000 - FEE, "change and the own output, not the zero-value notes");
    let _ = std::fs::remove_dir_all(&d);
}

/// Mine past the anchor depth so the payment's outputs are spendable.
fn settle_many(node: &Mutex<Node>, a: &mut Wallet) {
    let depth = node.lock().unwrap().params().finality_depth.unwrap();
    for _ in 0..=depth {
        mine(node, "someone-else");
    }
    sync(a, &mut InProcess(node)).unwrap();
}
