//! Treasury rule R5 on real coinbase shapes: a candidate laid out as the pool builds it, on the
//! template of a real DigiByte block, passes; real coinbases that pay their own pools fail; and
//! so does every way of paying the treasury less than everything.
mod parent_fixtures;

use parent_fixtures::bytes;
use z0_mining::addr::{base58_script, segwit_v0_script};
use z0_mining::anchor::check_treasury;
use z0_mining::auxpow::{AuxPow, MERGED_MINING_MARKER};
use z0_mining::btc::{put_compact_size, Block, BlockFormat, Tx, TxForm};
use z0_mining::header::sha256d;
use z0_mining::parents::push_script_num;
use z0_mining::registry::{AnchorTreasury, Subsidy};
use z0_mining::{AnchorError, U320};

const DGB_HEIGHT: u64 = 24_683_605;
const DOGE_HEIGHT: u64 = 6_485_096;
const KOINU: u64 = 100_000_000;

/// The registry's DigiByte entry (z0-node `approved_registry`): P2WPKH, 100%, no subsidy floor.
fn dgb_treasury() -> AnchorTreasury {
    let script = segwit_v0_script("dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9", "dgb").unwrap();
    AnchorTreasury { script, share_ppm: 1_000_000, reduced: None, subsidy: None }
}

/// The registry's Dogecoin entry: P2PKH, 100%, at least the 10,000 DOGE subsidy.
fn doge_treasury() -> AnchorTreasury {
    let script = base58_script("DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj", 0x1e, 0x16).unwrap();
    AnchorTreasury { script, share_ppm: 1_000_000, reduced: None, subsidy: Some(Subsidy { initial: 0, halving_interval: 0, tail: 10_000 * KOINU }) }
}

fn real_coinbase(chain: &str, height: u64) -> Tx {
    let format = if chain == "dgb" { BlockFormat::DigiByte } else { BlockFormat::Dogecoin };
    Block::from_bytes(format, &bytes("block", chain, height)).unwrap().txs.remove(0)
}

/// The pool's coinbase layout (pool src/sha/coinbase.rs `build_mm`): version 2, one null
/// input, scriptSig = height | marker | reversed root | size | nonce | tag | extranonces,
/// sequence ffffffff, the outputs, lock time 0.
fn pool_coinbase(height: u64, root: [u8; 32], outputs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut script = Vec::new();
    push_script_num(&mut script, height as i64);
    script.extend_from_slice(&MERGED_MINING_MARKER);
    let mut r = root;
    r.reverse();
    script.extend_from_slice(&r);
    script.extend_from_slice(&1u32.to_le_bytes());
    script.extend_from_slice(&0u32.to_le_bytes());
    script.extend_from_slice(b"/z0/");
    script.extend_from_slice(&[0xe1; 4]);
    script.extend_from_slice(&[0xe2; 4]);
    let mut tx = 2u32.to_le_bytes().to_vec();
    tx.push(1);
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&[0xff; 4]);
    put_compact_size(&mut tx, script.len() as u64);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    put_compact_size(&mut tx, outputs.len() as u64);
    for (value, spk) in outputs {
        tx.extend_from_slice(&value.to_le_bytes());
        put_compact_size(&mut tx, spk.len() as u64);
        tx.extend_from_slice(spk);
    }
    tx.extend_from_slice(&[0; 4]);
    tx
}

/// The candidate for the real DigiByte SHA256d block: its whole reward to the treasury, then
/// the block's own zero-value witness commitment.
fn dgb_candidate() -> (u64, Vec<(u64, Vec<u8>)>) {
    let real = real_coinbase("dgb", DGB_HEIGHT);
    let total: u64 = real.outputs.iter().map(|(v, _)| v).sum();
    let commitment = real.outputs.iter().find(|(v, s)| *v == 0 && s.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed])).unwrap().clone();
    (total, vec![(total, dgb_treasury().script), commitment])
}

fn dgb_check(tx: &[u8]) -> Result<(), AnchorError> {
    check_treasury(&dgb_treasury(), true, tx, DGB_HEIGHT, 0)
}

#[test]
fn a_pool_built_candidate_passes_as_seal_and_as_treasury_payment() {
    let (total, outputs) = dgb_candidate();
    assert_eq!(total, 24_516_336_428);
    let aux_hash = sha256d(b"z0 header");
    let tx = pool_coinbase(DGB_HEIGHT, aux_hash, &outputs);
    assert_eq!(dgb_check(&tx), Ok(()));
    // The same bytes are a valid seal: grammar, single marker, slot 0 of a one-slot tree.
    let mut header = bytes("block", "dgb", DGB_HEIGHT)[..80].to_vec();
    header[36..68].copy_from_slice(&sha256d(&tx));
    let seal = AuxPow { coinbase_tx: tx.clone(), coinbase_branch: vec![], chain_branch: vec![], chain_index: 0, parent_header: header.try_into().unwrap() };
    assert_eq!(seal.check(&aux_hash, 0x7A30, &U320::pow2(256).checked_sub(U320::ONE).unwrap()), Ok(()));
    // The Odo block's template has two zero-value data outputs; they change nothing.
    let odo = real_coinbase("dgb", 24_683_610);
    let total: u64 = odo.outputs.iter().map(|(v, _)| v).sum();
    let mut outputs = vec![(total, dgb_treasury().script)];
    outputs.extend(odo.outputs.iter().filter(|(v, _)| *v == 0).cloned());
    assert_eq!(outputs.len(), 3);
    assert_eq!(check_treasury(&dgb_treasury(), true, &pool_coinbase(24_683_610, aux_hash, &outputs), 24_683_610, 0), Ok(()));
}

#[test]
fn real_coinbases_that_pay_their_pools_fail() {
    for height in [24_683_603u64, 24_683_605, 24_683_610, 24_683_611, 24_683_612] {
        let tx = real_coinbase("dgb", height);
        let total: u64 = tx.outputs.iter().map(|(v, _)| v).sum();
        assert_eq!(check_treasury(&dgb_treasury(), true, &tx.legacy_bytes(), height, 0), Err(AnchorError::Underpaid { paid: 0, required: total }), "{height}");
    }
    let tx = real_coinbase("doge", DOGE_HEIGHT);
    assert_eq!(tx.outputs[0].0, 10_000 * KOINU);
    assert_eq!(check_treasury(&doge_treasury(), true, &tx.legacy_bytes(), DOGE_HEIGHT, 0), Err(AnchorError::Underpaid { paid: 0, required: 10_000 * KOINU }));
    // A real coinbase in the form its block carries (segwit) is not readable as a seal coinbase.
    let wire = bytes("block", "dgb", DGB_HEIGHT);
    let tx = real_coinbase("dgb", DGB_HEIGHT);
    assert!(tx.witness);
    let segwit = &wire[81..81 + tx.legacy_bytes().len() + 36];
    assert_eq!(Tx::from_bytes(segwit, TxForm::Segwit).unwrap(), tx);
    assert_eq!(dgb_check(segwit), Err(AnchorError::Coinbase));
}

#[test]
fn paying_elsewhere_or_in_part_fails() {
    let (total, good) = dgb_candidate();
    let root = sha256d(b"z0 header");
    let elsewhere = vec![0x00, 0x14, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99];
    let check = |outputs: &[(u64, Vec<u8>)]| dgb_check(&pool_coinbase(DGB_HEIGHT, root, outputs));
    let treasury = dgb_treasury().script;

    // Everything to another script.
    assert_eq!(check(&[(total, elsewhere.clone()), good[1].clone()]), Err(AnchorError::Underpaid { paid: 0, required: total }));
    // All but one base unit.
    assert_eq!(check(&[(total - 1, treasury.clone()), (1, elsewhere.clone()), good[1].clone()]), Err(AnchorError::Underpaid { paid: total - 1, required: total }));
    // The treasury in full plus a further paying output: the share is of the whole coinbase.
    assert_eq!(check(&[(total, treasury.clone()), (5, elsewhere.clone())]), Err(AnchorError::Underpaid { paid: total, required: total + 5 }));
    // The treasury split over two outputs is still everything.
    assert_eq!(check(&[(total - 7, treasury.clone()), (7, treasury.clone()), good[1].clone()]), Ok(()));
    // A script that only starts with, or ends with, the treasury script.
    let longer = [&treasury[..], &[0x51]].concat();
    assert_eq!(check(&[(total, longer)]), Err(AnchorError::Underpaid { paid: 0, required: total }));
    let nested = [&[0x6a][..], &treasury].concat();
    assert_eq!(check(&[(total, nested)]), Err(AnchorError::Underpaid { paid: 0, required: total }));
    // Nothing paid at all.
    assert_eq!(check(&[(0, treasury.clone())]), Err(AnchorError::EmptyCoinbase));
    // The coinbase of another height.
    assert_eq!(check_treasury(&dgb_treasury(), true, &pool_coinbase(DGB_HEIGHT - 1, root, &good), DGB_HEIGHT, 0), Err(AnchorError::Bip34));
}

#[test]
fn a_second_output_cannot_be_hidden() {
    let (total, good) = dgb_candidate();
    let root = sha256d(b"z0 header");
    let tx = pool_coinbase(DGB_HEIGHT, root, &good);
    assert_eq!(dgb_check(&tx), Ok(()));
    let hidden: Vec<u8> = [&5u64.to_le_bytes()[..], &[1, 0x51]].concat();
    let lock_time = tx.len() - 4;
    let script_len = tx[41] as usize;
    let count_at = 42 + script_len + 4;
    assert_eq!(tx[count_at], 2);

    // Output bytes after the counted outputs, before or after the lock time.
    let mut a = tx[..lock_time].to_vec();
    a.extend_from_slice(&hidden);
    a.extend_from_slice(&tx[lock_time..]);
    assert_eq!(dgb_check(&a), Err(AnchorError::Coinbase));
    let b = [&tx[..], &hidden].concat();
    assert_eq!(dgb_check(&b), Err(AnchorError::Coinbase));
    // A count that stops before the last output.
    let mut c = tx.clone();
    c[count_at] = 1;
    assert_eq!(dgb_check(&c), Err(AnchorError::Coinbase));
    // The count written in a longer form.
    let mut d = tx[..count_at].to_vec();
    d.extend_from_slice(&[0xfd, 2, 0]);
    d.extend_from_slice(&tx[count_at + 1..]);
    assert_eq!(dgb_check(&d), Err(AnchorError::Coinbase));
    // A second input, with its own bytes.
    let mut e = tx[..4].to_vec();
    e.push(2);
    e.extend_from_slice(&tx[5..count_at]);
    e.extend_from_slice(&[0x44; 36]);
    e.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff]);
    e.extend_from_slice(&tx[count_at..]);
    assert_eq!(dgb_check(&e), Err(AnchorError::Coinbase));
    // The segwit serialization of the same transaction.
    let mut f = tx[..4].to_vec();
    f.extend_from_slice(&[0, 1]);
    f.extend_from_slice(&tx[4..lock_time]);
    f.extend_from_slice(&[1, 32]);
    f.extend_from_slice(&[0; 32]);
    f.extend_from_slice(&tx[lock_time..]);
    assert!(Tx::from_bytes(&f, TxForm::Segwit).is_ok());
    assert_eq!(dgb_check(&f), Err(AnchorError::Coinbase));
    // Output values that overflow when summed.
    let overflow = pool_coinbase(DGB_HEIGHT, root, &[(total, dgb_treasury().script), (u64::MAX, vec![0x51])]);
    assert_eq!(dgb_check(&overflow), Err(AnchorError::Coinbase));
}

#[test]
fn dogecoin_subsidy_floor_and_fees() {
    let root = sha256d(b"z0 header");
    let t = doge_treasury();
    let check = |height: u64, outputs: &[(u64, Vec<u8>)]| check_treasury(&t, true, &pool_coinbase(height, root, outputs), height, 0);
    // The real block's 10,000 DOGE, to the treasury.
    assert_eq!(check(DOGE_HEIGHT, &[(10_000 * KOINU, t.script.clone())]), Ok(()));
    // A coinbase that claims less than the subsidy does not satisfy the rule by being small.
    assert_eq!(check(DOGE_HEIGHT, &[(9_999 * KOINU, t.script.clone())]), Err(AnchorError::Underpaid { paid: 9_999 * KOINU, required: 10_000 * KOINU }));
    // Block 6473909 paid subsidy and fees to two scripts (99% and 1%). All of it is owed.
    let real = Tx::from_bytes(&bytes("coinbase", "doge", 6_473_909), TxForm::Legacy).unwrap();
    let total: u64 = real.outputs.iter().map(|(v, _)| v).sum();
    assert_eq!(total, 1_000_220_337_926);
    assert_eq!(check(6_473_909, &[(total, t.script.clone())]), Ok(()));
    assert_eq!(
        check(6_473_909, &[(real.outputs[0].0, t.script.clone()), real.outputs[1].clone()]),
        Err(AnchorError::Underpaid { paid: real.outputs[0].0, required: total })
    );
}
