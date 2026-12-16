//! Stored encoding of a chain without stake proof suites and checkpoint finality.
//!
//! `tests/fixtures/pre_finality_chain.bin` is written by `tests/fixtures/gen_prefinality.rs.txt`
//! (run as a test with `Z0_PREFINALITY_OUT`): 13030 blocks with bond creations and attestations,
//! finalized at depth 60, default stake suite, no finality records. It was regenerated on
//! 2026-11-30 when the hash domains got their final names, so it now pins the encoding from
//! that day on. Here every stored body re-encodes to the same bytes, every
//! block id is unchanged, the replayed state digest is the same, and the journal the current
//! code writes for the same operations is byte-identical to the stored one (same SHA3-512 and
//! length) and recovers.

mod finality_fixture;
mod stake_fixtures;

use finality_fixture::*;
use sha3::{Digest, Sha3_512};
use stake_fixtures::MintRewards;
use z0_ledger::{block_id_full, decode_block_body, encode_block_body, DurableLedger, NativeStakeVerifier, PaymentProofVerifier};
use z0_relation::TransportContext;

struct NoPayments;
impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("no payments".into())
    }
}

pub fn fixture() -> PreFinality {
    decode_fixture(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pre_finality_chain.bin")).unwrap())
}

fn open(path: &std::path::Path) -> DurableLedger {
    let rewards = Box::new(MintRewards { chain: CHAIN, protocol: PROTOCOL });
    let mut l = z0_ledger::Ledger::new(params(), [0; 64], Box::new(NoPayments), rewards);
    l.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
    // The fixture was written by a node finalizing at this depth; its bond anchors are final on
    // the branch by the same depth.
    l.set_finality_depth(Some(DEPTH)).unwrap();
    DurableLedger::open_configured(path, l).unwrap().0
}

#[test]
fn pre_finality_chain_replays_with_identical_bytes_ids_digest_and_journal() {
    let f = fixture();
    assert!(f.special.iter().any(|(_, b)| !decode_block_body(b).unwrap().1.is_empty()), "fixture has stake sections");
    let dir = std::env::temp_dir().join(format!("z0-finality-compat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.journal");
    let _ = std::fs::remove_file(&path);
    let mut dl = open(&path);
    let mut ids = [0u8; 64];
    let mut special = f.special.iter().peekable();
    for height in 1..=f.tip_height {
        let (body, stake) = match special.peek() {
            Some((h, bytes)) if *h == height => {
                special.next();
                let (body, stake) = decode_block_body(bytes).expect("old body decodes");
                assert_eq!(&encode_block_body(&body, &stake), bytes, "block {height}: body bytes unchanged");
                assert!(stake.iter().all(|t| t.proof_suite == z0_ledger::DEFAULT_STAKE_PROOF_SUITE));
                (body, stake)
            }
            _ => (empty_body(height), vec![]),
        };
        let parent = dl.ledger().tip_id();
        let expected = block_id_full(&parent, height, &body, &stake);
        let (id, _) = dl.accept_block_full(parent, body, stake).expect("old block replays");
        assert_eq!(id, expected);
        ids = chain_ids(&ids, &id);
        if height > DEPTH {
            dl.finalize(height - DEPTH).unwrap();
        }
    }
    assert_eq!(ids, f.ids_digest, "every block id unchanged");
    assert_eq!(dl.ledger().tip_id(), f.tip_id);
    assert_eq!(dl.ledger().state_digest(), f.state_digest, "same state digest");
    assert_eq!(dl.ledger().finalized_height(), f.finalized);
    drop(dl);
    let journal = std::fs::read(&path).unwrap();
    assert_eq!(journal.len() as u64, f.journal_len);
    assert_eq!(<[u8; 64]>::from(Sha3_512::digest(&journal)), f.journal_sha3, "journal bytes identical to the pre-finality ledger's");
    let dl = open(&path);
    assert_eq!(dl.ledger().state_digest(), f.state_digest, "the journal recovers");
    std::fs::remove_dir_all(&dir).ok();
}
