//! Random and mutated inputs through every parser of parent-chain data. Nothing may panic, and
//! whatever parses must re-encode to the very bytes it was read from (one encoding per value).
//! The generator is seeded, so a failure reproduces.
mod parent_fixtures;

use z0_mining::anchor::{check_treasury, AnchorProof, AnchorSection, BlockSeal};
use z0_mining::auxpow::{coinbase_outputs, coinbase_script_sig, merged_mining_commitment, AuxPow, PowHash};
use z0_mining::btc::{Block, BlockFormat, Reader, Tx, TxForm};
use z0_mining::registry::{AnchorTreasury, HeaderFormat};
use z0_mining::relay::{canonical_header, decode_batches, encode_batches, encode_namecoin_auxpow, parse_header, parse_namecoin_auxpow, RelayBatch};
use z0_mining::{Seal, U320};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Bytes that matter to the formats: CompactSize prefixes, flags, extremes.
const SPECIAL: [u8; 10] = [0x00, 0x01, 0x02, 0x08, 0x7f, 0x80, 0xfc, 0xfd, 0xfe, 0xff];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(b.len());
        match rng.below(9) {
            0 if !b.is_empty() => b[at] ^= 1 << rng.below(8),
            1 if !b.is_empty() => b[at] = SPECIAL[rng.below(SPECIAL.len())],
            2 if !b.is_empty() => b[at] = rng.next() as u8,
            3 => b.truncate(at),
            4 => {
                let n = 1 + rng.below(40);
                let extra = rng.bytes(n);
                b.splice(at..at, extra);
            }
            5 if !b.is_empty() => {
                let end = (at + 1 + rng.below(40)).min(b.len());
                b.drain(at..end);
            }
            6 if !b.is_empty() => {
                let end = (at + 1 + rng.below(80)).min(b.len());
                let copy = b[at..end].to_vec();
                b.splice(at..at, copy);
            }
            7 if b.len() >= at + 4 => {
                let v = [0u32, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0x0200_0000, 0x7fff_ffff, 0xffff_ffff][rng.below(9)];
                b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            _ => b.push(SPECIAL[rng.below(SPECIAL.len())]),
        }
    }
    b
}

/// Run `bytes` through every parser and check the round-trip properties.
fn exercise(bytes: &[u8], hash: &[u8; 32]) {
    let max = U320::pow2(256).checked_sub(U320::ONE).unwrap();

    if let Ok(h) = parse_header(HeaderFormat::DogeAuxPow, bytes) {
        match &h.auxpow {
            None => assert_eq!(bytes.len(), 80),
            Some(aux) => {
                let hash_block: [u8; 32] = bytes[80 + aux.coinbase_tx.len()..][..32].try_into().unwrap();
                assert_eq!([&bytes[..80], &encode_namecoin_auxpow(aux, hash_block)].concat(), bytes, "Dogecoin header: one encoding");
                // SHA256d in place of scrypt: the structure is what is under test.
                let _ = aux.check_native(&h.hash, 0x62, &max, PowHash::Sha256d);
                let _ = aux.check_with(&h.hash, 0x62, &max, PowHash::Sha256d);
            }
        }
        assert_eq!(canonical_header(HeaderFormat::DogeAuxPow, bytes).as_deref(), Ok(bytes), "a relay-form header is already canonical");
    }
    if let Ok(c) = canonical_header(HeaderFormat::DogeAuxPow, bytes) {
        assert_eq!(canonical_header(HeaderFormat::DogeAuxPow, &c), Ok(c.clone()), "canonical form is a fixed point");
        assert!(c.len() <= bytes.len());
    }
    for format in [HeaderFormat::Bitcoin80(PowHash::Scrypt), HeaderFormat::DgbMultiAlgo { odo_interval: 864_000 }] {
        assert_eq!(parse_header(format, bytes).is_ok(), bytes.len() == 80);
    }
    let _ = parse_header(HeaderFormat::QuantusSubstrate, bytes);
    let _ = parse_namecoin_auxpow(bytes);

    if let Ok(a) = AuxPow::from_bytes(bytes) {
        assert_eq!(a.to_bytes(), bytes, "seal: one encoding");
        let _ = a.check(hash, 0x7A30, &max);
        let _ = a.check_native(hash, 0x7A30, &max, PowHash::Sha256d);
    }
    if let Some(s) = BlockSeal::from_bytes(bytes) {
        assert_eq!(s.to_bytes(), bytes, "block seal: one encoding");
    }
    if let Some(s) = AnchorSection::from_bytes(bytes) {
        assert_eq!(s.to_bytes(), bytes, "anchor section: one encoding");
    }
    let mut at = 0;
    if let Some(batches) = decode_batches(bytes, &mut at) {
        let mut again = Vec::new();
        encode_batches(&batches, &mut again);
        assert_eq!(again, bytes[..at], "relay batches: one encoding");
    }

    if let Ok(outputs) = coinbase_outputs(bytes) {
        assert!(!outputs.is_empty());
        let tx = Tx::from_bytes(bytes, TxForm::Legacy).expect("a seal coinbase is a legacy transaction");
        assert!(tx.is_coinbase());
        assert_eq!(tx.outputs, outputs);
    }
    let _ = coinbase_script_sig(bytes);
    let _ = merged_mining_commitment(bytes);
    let treasury = AnchorTreasury { script: vec![0x51], share_ppm: 1_000_000, reduced: None, subsidy: None };
    let _ = check_treasury(&treasury, true, bytes, 7, 0);

    if let Ok(tx) = Tx::from_bytes(bytes, TxForm::Legacy) {
        assert_eq!(tx.legacy_bytes(), bytes, "legacy transaction: one encoding");
        assert!(!tx.inputs.is_empty());
    }
    for form in [TxForm::Dogecoin, TxForm::Segwit, TxForm::Litecoin] {
        if let Ok(tx) = Tx::from_bytes(bytes, form) {
            assert!(!tx.inputs.is_empty());
            assert!(tx.legacy_bytes().len() <= bytes.len());
            assert_eq!(Tx::from_bytes(&tx.legacy_bytes(), TxForm::Legacy).map(|t| t.txid()), Ok(tx.txid()));
        }
    }
    for format in [BlockFormat::DigiByte, BlockFormat::Dogecoin, BlockFormat::Litecoin] {
        if let Ok(b) = Block::from_bytes(format, bytes) {
            assert!(b.txs[0].is_coinbase());
        }
    }
    let mut r = Reader::new(bytes);
    let _ = r.compact_size();
    let _ = r.var_int();
    let _ = r.hashes();
    let _ = r.var_bytes();
}

/// Real data in every format the parsers read.
fn seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for e in parent_fixtures::entries() {
        if e.kind == "info" {
            continue;
        }
        let raw = parent_fixtures::hex(&e.fields[0]);
        if e.kind == "block" && e.chain == "doge" {
            let b = Block::from_bytes(BlockFormat::Dogecoin, &raw).unwrap();
            let header = [b.header.to_vec(), b.auxpow.clone().unwrap()].concat();
            let (aux, _) = parse_namecoin_auxpow(&header[80..]).unwrap();
            out.push(aux.to_bytes());
            out.push(aux.coinbase_tx.clone());
            let section = AnchorSection {
                relay: vec![RelayBatch { chain: 2, headers: vec![header.clone()] }, RelayBatch { chain: 1, headers: vec![header[..80].to_vec(); 2] }],
                anchors: vec![
                    AnchorProof::Parent { chain: 1 },
                    AnchorProof::CoChild {
                        chain: 2,
                        child_header: b.header,
                        chain_index: aux.chain_index,
                        chain_branch: aux.chain_branch.clone(),
                        child_coinbase: b.txs[0].legacy_bytes(),
                        coinbase_branch: aux.coinbase_branch.clone(),
                    },
                ],
            };
            out.push(section.to_bytes());
            let mut batches = Vec::new();
            encode_batches(&section.relay, &mut batches);
            out.push(batches);
            out.push(BlockSeal { seal: Seal::ScryptAuxPow(aux), anchors: Some(section) }.to_bytes());
            out.push(canonical_header(HeaderFormat::DogeAuxPow, &header).unwrap());
            out.push(header);
        }
        out.push(raw);
    }
    out
}

#[test]
fn seeds_pass_untouched() {
    let seeds = seeds();
    assert!(seeds.len() >= 25);
    for s in &seeds {
        exercise(s, &[0x5a; 32]);
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x7a30_2026_1205_0001);
    for i in 0..60_000 {
        let len = match i % 4 {
            0 => rng.below(16),
            1 => rng.below(120),
            2 => 80 + rng.below(400),
            _ => rng.below(1200),
        };
        let mut b = rng.bytes(len);
        // Half the inputs start like a transaction or a merge-mined header, to get past the
        // first field.
        if i % 2 == 0 && b.len() > 90 {
            b[..4].copy_from_slice(&[4, 1, 0x62, 0]);
            b[80..85].copy_from_slice(&[1, 0, 0, 0, 1]);
        } else if i % 5 == 0 && b.len() > 6 {
            b[..5].copy_from_slice(&[2, 0, 0, 0, 1]);
        }
        let hash: [u8; 32] = rng.bytes(32).try_into().unwrap();
        exercise(&b, &hash);
    }
}

#[test]
fn mutated_real_data_never_panics_and_never_gains_a_second_encoding() {
    let mut rng = Rng(0x7a30_2026_1205_0002);
    let seeds = seeds();
    let mut parsed_after_mutation = 0u32;
    for seed in &seeds {
        for _ in 0..2_500 {
            let b = mutate(&mut rng, seed);
            if b != *seed && (parse_header(HeaderFormat::DogeAuxPow, &b).is_ok() || AuxPow::from_bytes(&b).is_ok() || Tx::from_bytes(&b, TxForm::Legacy).is_ok()) {
                parsed_after_mutation += 1;
            }
            exercise(&b, &[0x5a; 32]);
        }
    }
    // The mutations do reach the accepting paths, not only the first length check.
    assert!(parsed_after_mutation > 1_000, "{parsed_after_mutation}");
}

#[test]
fn truncation_and_extension_of_real_headers_never_parse() {
    for height in [6_485_093u64, 6_485_096] {
        let b = Block::from_bytes(BlockFormat::Dogecoin, &parent_fixtures::bytes("block", "doge", height)).unwrap();
        let raw = canonical_header(HeaderFormat::DogeAuxPow, &[b.header.to_vec(), b.auxpow.unwrap()].concat()).unwrap();
        assert!(parse_header(HeaderFormat::DogeAuxPow, &raw).is_ok());
        for len in 0..raw.len() {
            assert!(parse_header(HeaderFormat::DogeAuxPow, &raw[..len]).is_err(), "{height}: prefix of {len}");
        }
        for extra in 1..40 {
            let longer = [&raw[..], &vec![0u8; extra]].concat();
            assert!(parse_header(HeaderFormat::DogeAuxPow, &longer).is_err(), "{height}: {extra} more");
        }
    }
}
