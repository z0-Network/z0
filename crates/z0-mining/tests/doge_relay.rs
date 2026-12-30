//! Relayed Dogecoin headers are judged as Dogecoin judges them (`CheckAuxPowProofOfWork`,
//! `CAuxPow::check`): real mainnet headers through the relay store with their real bits and
//! scrypt work, then every shape Dogecoin accepts or refuses that the z0 seal rule treats
//! differently.
mod parent_fixtures;

use parent_fixtures::{bytes, info};
use z0_mining::auxpow::{expected_chain_index, merkle_root, AuxPow, AuxPowError, PowHash, MERGED_MINING_MARKER};
use z0_mining::btc::{put_compact_size, Block, BlockFormat};
use z0_mining::header::sha256d;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::*;
use z0_mining::relay::{canonical_header, compact_to_target, encode_namecoin_auxpow, parse_header, parse_namecoin_auxpow, RelayError, RelayStore, MAX_RELAY_HEADER_BYTES};
use z0_mining::U320;

const REG: u32 = 0x207f_ffff;
const DOGE_ID: u8 = 2;

fn doge_entry(difficulty: DifficultyRule, checkpoint: RelayCheckpoint) -> AnchorChain {
    AnchorChain {
        id: DOGE_ID,
        name: "Dogecoin".into(),
        ticker: "DOGE".into(),
        families: vec![ProofFamily::ScryptAuxPow],
        positions: Positions { parent: true, cochild: Some(DOGE_AUX_CHAIN_ID) },
        activation: 0,
        deactivation: None,
        format: HeaderFormat::DogeAuxPow,
        difficulty,
        checkpoint,
        freshness_n: 5,
        max_tip_age: 7200,
        floor_target: compact_to_target(0x1e0f_ffff).unwrap(),
        max_headers_per_block: 32,
        treasury: AnchorTreasury { script: vec![0x51], share_ppm: 1_000_000, reduced: None, subsidy: None },
        bip34: true,
    }
}

/// Dogecoin mainnet (DigiShield) with the checkpoint at real block `height`.
fn mainnet_from(height: u64) -> AnchorChain {
    let (hash, cp) = info("doge", height);
    let history = (height - 12..height).map(|h| info("doge", h).1).collect();
    let checkpoint = RelayCheckpoint { hash, height, time: cp.time, bits: cp.bits, version: cp.version, next_difficulty: None, cumulative_work: U320::from_u64(1), history };
    doge_entry(DifficultyRule::DigiShield { timespan: 60, pow_limit: 0x1e0f_ffff, min_difficulty: None }, checkpoint)
}

fn store(c: &AnchorChain) -> RelayStore {
    RelayStore::new(&AnchorParams { chains: vec![c.clone()], required_from: u64::MAX, dev_qpow_unanchored: false })
}

/// Header and AuxPoW of a stored whole block, as the block carries them.
fn wire_header(height: u64) -> Vec<u8> {
    let b = Block::from_bytes(BlockFormat::Dogecoin, &bytes("block", "doge", height)).unwrap();
    [b.header.to_vec(), b.auxpow.unwrap()].concat()
}

/// The same in the relay encoding.
fn relay_header(height: u64) -> Vec<u8> {
    canonical_header(HeaderFormat::DogeAuxPow, &wire_header(height)).unwrap()
}

#[test]
fn real_mainnet_header_with_legacy_parent_coinbase() {
    let c = mainnet_from(6_485_092);
    // Only hashBlock differs between what the block carries and the relay encoding: this
    // miner filled the unhashed field, and a header has one relay encoding.
    let wire = wire_header(6_485_093);
    let raw = relay_header(6_485_093);
    assert_eq!(store(&c).prevalidate(&c, &wire).map(|_| ()), Err(RelayError::Encoding));
    let differing: Vec<usize> = (0..raw.len()).filter(|i| raw[*i] != wire[*i]).collect();
    assert!(raw.len() == wire.len() && !differing.is_empty() && differing.iter().all(|i| raw[*i] == 0) && differing[differing.len() - 1] - differing[0] < 32);
    assert_eq!(canonical_header(c.format, &raw).unwrap(), raw);
    let h = store(&c).prevalidate(&c, &raw).unwrap();
    assert_eq!(h.hash, info("doge", 6_485_093).0);
    let aux = h.auxpow.unwrap();
    assert_eq!((aux.coinbase_branch.len(), aux.chain_branch.len(), aux.chain_index), (7, 8, 56));
    // One changed bit anywhere in the AuxPoW breaks it.
    for at in [80 + 10, 80 + 150, raw.len() - 200, raw.len() - 10] {
        let mut bad = raw.clone();
        bad[at] ^= 1;
        assert!(store(&c).prevalidate(&c, &bad).is_err(), "bit flip at {at}");
    }
}

#[test]
fn a_stored_header_does_not_excuse_a_broken_auxpow() {
    let c = mainnet_from(6_485_092);
    let raw = relay_header(6_485_093);
    let mut warm = store(&c);
    warm.prevalidate(&c, &raw).unwrap();
    for at in [80 + 10, 80 + 150, raw.len() - 200, raw.len() - 10] {
        let mut bad = raw.clone();
        bad[at] ^= 1;
        assert_eq!(warm.prevalidate(&c, &bad).map(|_| ()), store(&c).prevalidate(&c, &bad).map(|_| ()), "bit flip at {at}");
        assert!(warm.prevalidate(&c, &bad).is_err(), "bit flip at {at}");
    }
    warm.prevalidate(&c, &raw).unwrap();
}

#[test]
fn the_block_that_froze_the_feed_relays_after_it() {
    // Dogecoin 6485095 carries its parent coinbase in segwit serialization. The test network's
    // feed stopped at 6485094 on it ("auxpow: WitnessSerializedCoinbase").
    let c = mainnet_from(6_485_094);
    let mut s = store(&c);
    let wire = bytes("header", "doge", 6_485_095);
    assert_eq!(s.prevalidate(&c, &wire).map(|_| ()), Err(RelayError::AuxPow(AuxPowError::WitnessSerializedCoinbase)));
    let raw = canonical_header(c.format, &wire).unwrap();
    // Marker, flag, and one witness stack of one 32-byte item are gone; nothing else moved.
    assert_eq!(raw.len(), wire.len() - 36);
    assert_eq!(canonical_header(c.format, &raw).unwrap(), raw);
    let h = s.prevalidate(&c, &raw).unwrap();
    assert_eq!(h.hash, info("doge", 6_485_095).0);
    assert_eq!(h.prev, info("doge", 6_485_094).0);
    // The next real header (scriptSig of 98 bytes, coinbase branch of 9) follows on it.
    let next = s.prevalidate(&c, &relay_header(6_485_096)).unwrap();
    assert_eq!(next.prev, h.hash);
    assert_eq!(s.get(DOGE_ID, &next.hash).unwrap().height, 6_485_096);
}

#[test]
fn real_mainnet_header_without_auxpow() {
    let c = mainnet_from(6_473_908);
    let raw = bytes("header", "doge", 6_473_909);
    assert_eq!(raw.len(), 80);
    let h = store(&c).prevalidate(&c, &raw).unwrap();
    assert!(h.auxpow.is_none());
    assert_eq!(h.version, 0x0062_0004);
    // Bytes after a header without the AuxPoW flag, or the flag without the bytes.
    let mut longer = raw.clone();
    longer.push(0);
    assert_eq!(store(&c).prevalidate(&c, &longer).map(|_| ()), Err(RelayError::AuxPowFlag));
    let mut flagged = raw.clone();
    flagged[1] |= 1;
    assert_eq!(store(&c).prevalidate(&c, &flagged).map(|_| ()), Err(RelayError::AuxPowFlag));
    assert_eq!(store(&c).prevalidate(&c, &raw[..79]).map(|_| ()), Err(RelayError::Encoding));
}

// ---------- built headers on a fixed-difficulty chain ----------

fn genesis() -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&0x0062_0004u32.to_le_bytes());
    h[68..72].copy_from_slice(&1_800_000_000u32.to_le_bytes());
    h[72..76].copy_from_slice(&REG.to_le_bytes());
    h
}

fn fixed() -> AnchorChain {
    let g = genesis();
    let checkpoint = RelayCheckpoint { hash: sha256d(&g), height: 100, time: 1_800_000_000, bits: REG, version: 0x0062_0004, next_difficulty: None, cumulative_work: U320::from_u64(1), history: vec![] };
    doge_entry(DifficultyRule::Fixed { bits: REG }, checkpoint)
}

/// What a test may bend in a merge-mined Dogecoin header.
#[derive(Clone)]
struct Shape {
    version: u32,
    parent_version: u32,
    /// scriptSig bytes before the commitment.
    prefix: Vec<u8>,
    marker: bool,
    /// scriptSig bytes after size and nonce.
    suffix: Vec<u8>,
    prevout: [u8; 36],
    extra_inputs: usize,
    outputs: usize,
    /// Depth of the merged-mining tree and of the parent's transaction tree.
    chain_depth: usize,
    coinbase_depth: usize,
    size_delta: u32,
    index_delta: u32,
    n_index: u32,
    meet_target: bool,
    /// Rewrites the scriptSig once the commitment is in place.
    script: fn(Vec<u8>, &[u8; 32]) -> Vec<u8>,
}

impl Default for Shape {
    fn default() -> Self {
        let mut prevout = [0u8; 36];
        prevout[32..].copy_from_slice(&[0xff; 4]);
        Self {
            version: 0x0062_0104,
            parent_version: 0x2000_0000,
            prefix: vec![0x03, 0x01, 0x02, 0x03],
            marker: true,
            suffix: vec![],
            prevout,
            extra_inputs: 0,
            outputs: 1,
            chain_depth: 3,
            coinbase_depth: 2,
            size_delta: 0,
            index_delta: 0,
            n_index: 0,
            meet_target: true,
            script: |s, _| s,
        }
    }
}

struct Built {
    header: [u8; 80],
    aux: AuxPow,
    n_index: u32,
}

impl Built {
    fn relay_bytes(&self) -> Vec<u8> {
        let mut native = encode_namecoin_auxpow(&self.aux, [0; 32]);
        if self.n_index != 0 {
            // nIndex sits after the coinbase, hashBlock and the coinbase branch.
            let mut at = self.aux.coinbase_tx.len() + 32;
            let mut count = Vec::new();
            put_compact_size(&mut count, self.aux.coinbase_branch.len() as u64);
            at += count.len() + 32 * self.aux.coinbase_branch.len();
            native[at..at + 4].copy_from_slice(&self.n_index.to_le_bytes());
        }
        [self.header.to_vec(), native].concat()
    }
}

fn build(s: &Shape) -> Built {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&s.version.to_le_bytes());
    header[4..36].copy_from_slice(&sha256d(&genesis()));
    header[36..68].copy_from_slice(&[7; 32]);
    header[68..72].copy_from_slice(&1_800_000_060u32.to_le_bytes());
    header[72..76].copy_from_slice(&REG.to_le_bytes());
    let hash = sha256d(&header);

    let depth = s.chain_depth as u32;
    let nonce = 5u32;
    let index = expected_chain_index(nonce, DOGE_AUX_CHAIN_ID, depth).wrapping_add(s.index_delta);
    let chain_branch: Vec<[u8; 32]> = (0..s.chain_depth).map(|i| [0x40 + i as u8; 32]).collect();
    let mut root = merkle_root(hash, &chain_branch, index);
    root.reverse();

    let mut script = s.prefix.clone();
    if s.marker {
        script.extend_from_slice(&MERGED_MINING_MARKER);
    }
    script.extend_from_slice(&root);
    script.extend_from_slice(&(1u32 << depth).wrapping_add(s.size_delta).to_le_bytes());
    script.extend_from_slice(&nonce.to_le_bytes());
    script.extend_from_slice(&s.suffix);
    let script = (s.script)(script, &root);

    let mut tx = 1u32.to_le_bytes().to_vec();
    put_compact_size(&mut tx, 1 + s.extra_inputs as u64);
    tx.extend_from_slice(&s.prevout);
    put_compact_size(&mut tx, script.len() as u64);
    tx.extend_from_slice(&script);
    tx.extend_from_slice(&[0xff; 4]);
    for i in 0..s.extra_inputs {
        tx.extend_from_slice(&[i as u8; 36]);
        tx.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff]);
    }
    put_compact_size(&mut tx, s.outputs as u64);
    for _ in 0..s.outputs {
        tx.extend_from_slice(&50u64.to_le_bytes());
        tx.extend_from_slice(&[1, 0x51]);
    }
    tx.extend_from_slice(&[0; 4]);

    let coinbase_branch: Vec<[u8; 32]> = (0..s.coinbase_depth).map(|i| [0x80 | i as u8; 32]).collect();
    let mut parent = [0u8; 80];
    parent[0..4].copy_from_slice(&s.parent_version.to_le_bytes());
    parent[36..68].copy_from_slice(&merkle_root(sha256d(&tx), &coinbase_branch, 0));
    parent[72..76].copy_from_slice(&0x1a01_0000u32.to_le_bytes());
    let target = compact_to_target(REG).unwrap();
    for n in 0u32.. {
        parent[76..80].copy_from_slice(&n.to_le_bytes());
        if (U320::from_le_bytes(&PowHash::Scrypt.hash(&parent)) <= target) == s.meet_target {
            break;
        }
    }
    Built { header, aux: AuxPow { coinbase_tx: tx, coinbase_branch, chain_branch, chain_index: index, parent_header: parent }, n_index: s.n_index }
}

fn relay(s: &Shape) -> Result<(), RelayError> {
    let c = fixed();
    store(&c).prevalidate(&c, &build(s).relay_bytes()).map(|_| ())
}

fn aux_err(e: AuxPowError) -> Result<(), RelayError> {
    Err(RelayError::AuxPow(e))
}

#[test]
fn shapes_dogecoin_accepts() {
    assert_eq!(relay(&Shape::default()), Ok(()));
    // The commitment without the marker, its root starting at offset 0 and at offset 20.
    assert_eq!(relay(&Shape { marker: false, prefix: vec![], ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { marker: false, prefix: vec![0xaa; 20], ..Shape::default() }), Ok(()));
    // No rule on the scriptSig length: longer than 100 bytes, and the bare commitment.
    assert_eq!(relay(&Shape { suffix: vec![0x55; 400], ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { prefix: vec![], ..Shape::default() }), Ok(()));
    // No rule that the parent transaction is a coinbase: any outpoint, more inputs, no outputs.
    assert_eq!(relay(&Shape { prevout: [0x33; 36], ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { extra_inputs: 3, ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { outputs: 0, ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { extra_inputs: 11_000, ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { outputs: 11_000, ..Shape::default() }), Ok(()));
    // A coinbase branch bounded only by the block size, and a count that needs three bytes.
    assert_eq!(relay(&Shape { coinbase_depth: 33, ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { coinbase_depth: 300, ..Shape::default() }), Ok(()));
    // The deepest merged-mining tree, and a tree of one.
    assert_eq!(relay(&Shape { chain_depth: 30, ..Shape::default() }), Ok(()));
    assert_eq!(relay(&Shape { chain_depth: 0, ..Shape::default() }), Ok(()));
    // The chain id sits in the high 16 bits: 0x2062 is not Dogecoin's.
    assert_eq!(relay(&Shape { parent_version: 0x2062_0000, ..Shape::default() }), Ok(()));
}

#[test]
fn shapes_dogecoin_refuses() {
    // Without the marker the root may start at offset 20 at the latest.
    assert_eq!(relay(&Shape { marker: false, prefix: vec![0xaa; 21], ..Shape::default() }), aux_err(AuxPowError::MissingMarker));
    // A second marker anywhere after the first.
    assert_eq!(relay(&Shape { suffix: MERGED_MINING_MARKER.to_vec(), ..Shape::default() }), aux_err(AuxPowError::MultipleMarkers));
    assert_eq!(relay(&Shape { prefix: MERGED_MINING_MARKER.to_vec(), ..Shape::default() }), aux_err(AuxPowError::MultipleMarkers));
    // The root is read at its first occurrence, which must follow the marker directly.
    assert_eq!(
        relay(&Shape { script: |s, root| [&root[..], &s[..]].concat(), ..Shape::default() }),
        aux_err(AuxPowError::RootNotAfterMarker)
    );
    assert_eq!(
        relay(&Shape { script: |mut s, _| { s.insert(8, 0); s }, ..Shape::default() }),
        aux_err(AuxPowError::RootNotAfterMarker)
    );
    // No root for this header at all.
    assert_eq!(relay(&Shape { script: |mut s, _| { s[10] ^= 1; s }, ..Shape::default() }), aux_err(AuxPowError::MissingChainRoot));
    // Size and nonce cut short, a size that is not 2^depth, a slot other than the derived one.
    assert_eq!(relay(&Shape { script: |mut s, _| { s.truncate(s.len() - 1); s }, ..Shape::default() }), aux_err(AuxPowError::MissingSizeAndNonce));
    assert_eq!(relay(&Shape { size_delta: 1, ..Shape::default() }), aux_err(AuxPowError::WrongTreeSize));
    assert_eq!(relay(&Shape { index_delta: 1, ..Shape::default() }), aux_err(AuxPowError::WrongChainIndex));
    assert_eq!(relay(&Shape { index_delta: 8, ..Shape::default() }), aux_err(AuxPowError::WrongChainIndex));
    // A chain branch over 30, a parent carrying Dogecoin's chain id, nIndex other than 0.
    assert_eq!(relay(&Shape { chain_depth: 31, ..Shape::default() }), aux_err(AuxPowError::Limits));
    assert_eq!(relay(&Shape { parent_version: 0x0062_0001, ..Shape::default() }), aux_err(AuxPowError::ParentHasOurChainId));
    assert_eq!(relay(&Shape { n_index: 1, ..Shape::default() }), aux_err(AuxPowError::NotCoinbase));
    // The header's own version: another chain id, or no AuxPoW flag on a header with AuxPoW.
    assert_eq!(relay(&Shape { version: 0x0063_0104, ..Shape::default() }), Err(RelayError::ChainId));
    assert_eq!(relay(&Shape { version: 0x0062_0004, ..Shape::default() }), Err(RelayError::AuxPowFlag));
    // Parent work above the target.
    assert_eq!(relay(&Shape { meet_target: false, ..Shape::default() }), Err(RelayError::InsufficientWork));
}

#[test]
fn one_header_has_one_encoding() {
    let c = fixed();
    let b = build(&Shape { coinbase_depth: 300, ..Shape::default() });
    let raw = b.relay_bytes();
    let (aux, used) = parse_namecoin_auxpow(&raw[80..]).unwrap();
    assert_eq!((aux, used), (b.aux.clone(), raw.len() - 80));
    assert_eq!(store(&c).prevalidate(&c, &raw).map(|h| h.hash), Ok(sha256d(&b.header)));

    // Every CompactSize in the encoding, widened by one step.
    let small = build(&Shape::default());
    let raw = small.relay_bytes();
    let tx = small.aux.coinbase_tx.len();
    let script_len = 80 + 4 + 1 + 36;
    let outputs = 80 + tx - 4 - 11;
    let coinbase_count = 80 + tx + 32;
    let chain_count = coinbase_count + 1 + 32 * small.aux.coinbase_branch.len() + 4;
    for at in [80 + 4, script_len, outputs, outputs + 9, coinbase_count, chain_count] {
        let mut wide = raw[..at].to_vec();
        wide.extend_from_slice(&[0xfd, raw[at], 0]);
        wide.extend_from_slice(&raw[at + 1..]);
        assert!(matches!(store(&c).prevalidate(&c, &wide), Err(RelayError::AuxPow(AuxPowError::Encoding))), "CompactSize at {at}");
    }
    // Nothing after the parent header, nothing missing before it.
    let mut longer = raw.clone();
    longer.push(0);
    assert_eq!(store(&c).prevalidate(&c, &longer).map(|_| ()), Err(RelayError::Encoding));
    for cut in 1..raw.len() - 80 {
        assert!(store(&c).prevalidate(&c, &raw[..raw.len() - cut]).is_err(), "cut {cut}");
    }
    // A count beyond the bytes present.
    let mut huge = raw[..coinbase_count].to_vec();
    huge.extend_from_slice(&[0xfe, 0x00, 0x00, 0x00, 0x02]);
    huge.extend_from_slice(&raw[coinbase_count + 1..]);
    assert!(matches!(store(&c).prevalidate(&c, &huge), Err(RelayError::AuxPow(AuxPowError::Encoding))));
    // hashBlock is not hashed: anything but zero would be a second encoding.
    let mut filled = raw.clone();
    filled[80 + tx + 31] = 1;
    assert_eq!(store(&c).prevalidate(&c, &filled).map(|_| ()), Err(RelayError::Encoding));
    assert_eq!(canonical_header(c.format, &filled).unwrap(), raw);
    // The size bound of one relayed header.
    let big = vec![0u8; MAX_RELAY_HEADER_BYTES + 1];
    assert_eq!(parse_header(HeaderFormat::DogeAuxPow, &big).unwrap_err(), RelayError::Encoding);
}

#[test]
fn a_built_header_in_segwit_form_is_normalised_by_the_feed() {
    let c = fixed();
    let b = build(&Shape::default());
    let raw = b.relay_bytes();
    let tx = b.aux.coinbase_tx.len();
    // version | 00 01 | inputs and outputs | one stack of two items | lock time
    let mut wire = raw[..84].to_vec();
    wire.extend_from_slice(&[0, 1]);
    wire.extend_from_slice(&raw[84..80 + tx - 4]);
    wire.extend_from_slice(&[2, 1, 0xaa, 0]);
    wire.extend_from_slice(&raw[80 + tx - 4..]);
    assert_eq!(store(&c).prevalidate(&c, &wire).map(|_| ()), aux_err(AuxPowError::WitnessSerializedCoinbase));
    assert_eq!(canonical_header(c.format, &wire).unwrap(), raw);
    // Other formats and plain headers pass through untouched.
    assert_eq!(canonical_header(HeaderFormat::Bitcoin80(PowHash::Scrypt), &wire).unwrap(), wire);
    assert_eq!(canonical_header(c.format, &raw[..80]).unwrap(), raw[..80].to_vec());
    assert_eq!(canonical_header(c.format, &raw[..90]), Err(RelayError::Encoding));
}
