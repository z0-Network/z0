//! Binary encoding of the peer messages (peer protocol version 2).
//!
//! A message is a tag byte followed by its fields. Integers are big-endian and fixed width; a
//! variable field is a u32 length and its bytes, a list a u32 count and its elements. Decoding
//! is strict: a length or count is checked against its maximum and against the bytes left
//! before anything is allocated, a bool is 0 or 1, and the message must be consumed exactly.
//! Every message therefore has one encoding.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use z0_ledger::aggregate::{self, AggregateSection};
use z0_ledger::stake::{MAX_ANY_STAKE_STATEMENT_BYTES, MAX_BLOCK_STAKE_TXS};
use z0_ledger::MAX_BLOCK_PAYMENTS;
use z0_relation::MAX_STATEMENT_BYTES;

use crate::compact::{BlockKey, Compact, ShortId, TxRef, WireTx, SHORT_ID_BYTES};
use crate::p2p::{Msg, PeerAddr, WireBlock, BATCH};

/// Longest network name in `Hello`.
pub const MAX_NETWORK_NAME: usize = 64;
/// Most locator entries in `GetBlocks`.
pub const MAX_LOCATOR: usize = 128;
/// Longest header field (the header itself is fixed size and checked when decoded).
pub const MAX_HEADER: usize = 1024;
/// Most transactions of one block: positions in `GetBlockTxs`, `BlockTxs` and prefilled.
pub const MAX_TXS: usize = MAX_BLOCK_PAYMENTS + MAX_BLOCK_STAKE_TXS;
/// Most addresses in `Addr` and `Full`.
pub const MAX_ADDRS: usize = 256;
/// An address: IPv6 (IPv4 mapped), port and the time it was last seen.
const ADDR_BYTES: usize = 16 + 2 + 8;

const HELLO: u8 = 1;
const GET_BLOCKS: u8 = 2;
const BLOCKS: u8 = 3;
const NEW_BLOCK: u8 = 4;
const COMPACT_BLOCK: u8 = 5;
const GET_BLOCK_TXS: u8 = 6;
const BLOCK_TXS: u8 = 7;
const GET_BLOCK: u8 = 8;
const NEW_PAYMENT: u8 = 9;
const NEW_STEM_PAYMENT: u8 = 10;
const NEW_STAKE: u8 = 11;
const NEW_STEM_STAKE: u8 = 12;
const COMPACT_BLOCK_AGGREGATE: u8 = 13;
const GET_ADDR: u8 = 14;
const ADDR: u8 = 15;
const FULL: u8 = 16;
const CHECK_REACH: u8 = 17;
const REACH: u8 = 18;
const RULES: u8 = 19;
const GET_DIGEST_BLOCKS: u8 = 20;
const DIGEST_BLOCKS: u8 = 21;
const GET_EPOCH_ROOT: u8 = 22;
const EPOCH_ROOT: u8 = 23;
const GET_ROOT_BLOCKS: u8 = 24;
const HAVE_TX: u8 = 25;
const GET_TX: u8 = 26;
const GET_CHAIN: u8 = 27;
const CHAIN: u8 = 28;
/// Transaction ids in one `HaveTx` or `GetTx`.
pub const MAX_TX_IDS: usize = 256;

/// Smallest encodings, for the count check of a list.
const BLOCK_MIN: usize = 12;
const TX_MIN: usize = 4 + 1 + 4 + 4 + 8 + 2;

/// A message that does not decode; names the part that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// A message of a later protocol version.
pub const UNKNOWN_TAG: Malformed = Malformed("unknown tag");

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed message: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn count(&mut self, n: usize) {
        self.u32(u32::try_from(n).expect("count below 2^32"));
    }
    fn bytes(&mut self, v: &[u8]) {
        self.count(v.len());
        self.raw(v);
    }
    fn block(&mut self, b: &WireBlock) {
        self.bytes(&b.header);
        self.bytes(&b.seal);
        self.bytes(&b.body);
    }
    fn payment(&mut self, statement: &[u8], proof: &[u8], reference_height: u64, proof_suite: u16) {
        self.bytes(statement);
        self.bytes(proof);
        self.u64(reference_height);
        self.u16(proof_suite);
    }
    fn socket(&mut self, a: &SocketAddr) {
        let ip = match a.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            IpAddr::V6(v6) => v6,
        };
        self.raw(&ip.octets());
        self.u16(a.port());
    }
    fn addrs(&mut self, v: &[PeerAddr]) {
        self.count(v.len());
        for a in v {
            self.socket(&a.addr);
            self.u64(a.seen);
        }
    }
    fn tx(&mut self, t: TxRef) {
        self.u32(t.index);
        self.u8(t.kind);
        self.payment(&t.statement, &t.proof, t.reference_height, t.proof_suite);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], Malformed> {
        if n > self.0.len() {
            return Err(Malformed(what));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N], Malformed> {
        Ok(self.take(N, what)?.try_into().expect("length taken"))
    }
    fn u8(&mut self, what: &'static str) -> Result<u8, Malformed> {
        Ok(self.array::<1>(what)?[0])
    }
    fn u16(&mut self, what: &'static str) -> Result<u16, Malformed> {
        Ok(u16::from_be_bytes(self.array(what)?))
    }
    fn u32(&mut self, what: &'static str) -> Result<u32, Malformed> {
        Ok(u32::from_be_bytes(self.array(what)?))
    }
    fn u64(&mut self, what: &'static str) -> Result<u64, Malformed> {
        Ok(u64::from_be_bytes(self.array(what)?))
    }
    fn bool(&mut self, what: &'static str) -> Result<bool, Malformed> {
        match self.u8(what)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed(what)),
        }
    }
    fn bytes(&mut self, max: usize, what: &'static str) -> Result<Vec<u8>, Malformed> {
        let n = self.u32(what)? as usize;
        if n > max {
            return Err(Malformed(what));
        }
        Ok(self.take(n, what)?.to_vec())
    }
    /// A list of at most `max` elements of at least `min` bytes each.
    fn list<T>(&mut self, max: usize, min: usize, what: &'static str, mut each: impl FnMut(&mut Self) -> Result<T, Malformed>) -> Result<Vec<T>, Malformed> {
        let n = self.u32(what)? as usize;
        if n > max || n.saturating_mul(min) > self.0.len() {
            return Err(Malformed(what));
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(each(self)?);
        }
        Ok(out)
    }
    fn block(&mut self) -> Result<WireBlock, Malformed> {
        Ok(WireBlock { header: self.bytes(MAX_HEADER, "header")?, seal: self.bytes(usize::MAX, "seal")?, body: self.bytes(usize::MAX, "body")? })
    }
    /// `stake`: vote batches, evidence and governance statements are larger than payments.
    fn payment(&mut self, stake: bool) -> Result<(Vec<u8>, Vec<u8>, u64, u16), Malformed> {
        let max = if stake { MAX_ANY_STAKE_STATEMENT_BYTES } else { MAX_STATEMENT_BYTES };
        Ok((self.bytes(max, "statement")?, self.bytes(usize::MAX, "proof")?, self.u64("reference height")?, self.u16("proof suite")?))
    }
    fn tx(&mut self) -> Result<WireTx, Malformed> {
        let (index, kind) = (self.u32("transaction index")?, self.u8("transaction kind")?);
        let (statement, proof, reference_height, proof_suite) = self.payment(kind != 0)?;
        Ok(WireTx { index, kind, statement, proof, reference_height, proof_suite })
    }
    fn aggregate(&mut self) -> Result<AggregateSection, Malformed> {
        let version = self.u8("aggregate version")?;
        if version != aggregate::SECTION_VERSION {
            return Err(Malformed("aggregate version"));
        }
        let (root_suite, count) = (self.u16("root suite")?, self.u32("aggregate count")?);
        if count == 0 {
            return Err(Malformed("aggregate count"));
        }
        let root_proof = self.bytes(aggregate::MAX_ROOT_PROOF_BYTES, "root proof")?;
        if root_proof.is_empty() {
            return Err(Malformed("root proof"));
        }
        Ok(AggregateSection { version, root_suite, count, root_proof })
    }
    fn socket(&mut self) -> Result<SocketAddr, Malformed> {
        let ip = Ipv6Addr::from(self.array::<16>("address")?);
        let port = self.u16("port")?;
        Ok(SocketAddr::new(ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), port))
    }
    fn addrs(&mut self) -> Result<Vec<PeerAddr>, Malformed> {
        self.list(MAX_ADDRS, ADDR_BYTES, "addresses", |r| Ok(PeerAddr { addr: r.socket()?, seen: r.u64("seen")? }))
    }
    fn key(&mut self, what: &'static str) -> Result<BlockKey, Malformed> {
        self.array(what)
    }
    fn short_id(&mut self) -> Result<ShortId, Malformed> {
        self.array::<SHORT_ID_BYTES>("short id")
    }
}

pub fn encode(m: &Msg) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(encoded_len(m)));
    match m {
        Msg::Hello { network, genesis, height } => {
            w.u8(HELLO);
            w.bytes(network.as_bytes());
            w.raw(genesis);
            w.u64(*height);
        }
        Msg::GetBlocks { locator } => {
            w.u8(GET_BLOCKS);
            w.count(locator.len());
            locator.iter().for_each(|k| w.raw(k));
        }
        Msg::Blocks { blocks, more } => {
            w.u8(BLOCKS);
            w.u8(u8::from(*more));
            w.count(blocks.len());
            blocks.iter().for_each(|b| w.block(b));
        }
        Msg::GetDigestBlocks { locator, below } => {
            w.u8(GET_DIGEST_BLOCKS);
            w.u64(*below);
            w.count(locator.len());
            locator.iter().for_each(|k| w.raw(k));
        }
        Msg::DigestBlocks { blocks, more } => {
            w.u8(DIGEST_BLOCKS);
            w.u8(u8::from(*more));
            w.count(blocks.len());
            for (b, digest_form) in blocks {
                w.u8(u8::from(*digest_form));
                w.block(b);
            }
        }
        Msg::NewBlock { block } => return encode_new_block(&block.header, &block.seal, &block.body),
        Msg::CompactBlock(c) => {
            // Announcements of blocks with an aggregate section have their own tag, so every
            // other announcement keeps its bytes.
            w.u8(if c.aggregate.is_some() { COMPACT_BLOCK_AGGREGATE } else { COMPACT_BLOCK });
            w.bytes(&c.header);
            w.bytes(&c.seal);
            w.bytes(&c.rewards);
            w.count(c.payments.len());
            c.payments.iter().for_each(|id| w.raw(id));
            w.count(c.stake.len());
            c.stake.iter().for_each(|id| w.raw(id));
            w.count(c.prefilled.len());
            c.prefilled.iter().for_each(|t| w.tx(t.borrowed()));
            if let Some(a) = &c.aggregate {
                a.encode_into(&mut w.0);
            }
        }
        Msg::GetBlockTxs { block, indexes } => {
            w.u8(GET_BLOCK_TXS);
            w.raw(block);
            w.count(indexes.len());
            indexes.iter().for_each(|i| w.u32(*i));
        }
        Msg::BlockTxs { block, txs } => return encode_block_txs(block, &txs.iter().map(WireTx::borrowed).collect::<Vec<_>>()),
        Msg::GetBlock { block } => {
            w.u8(GET_BLOCK);
            w.raw(block);
        }
        Msg::NewPayment { statement, proof, reference_height, proof_suite } | Msg::NewStemPayment { statement, proof, reference_height, proof_suite } => {
            w.u8(if matches!(m, Msg::NewPayment { .. }) { NEW_PAYMENT } else { NEW_STEM_PAYMENT });
            w.payment(statement, proof, *reference_height, *proof_suite);
        }
        Msg::NewStake { kind, statement, proof, reference_height, proof_suite } | Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite } => {
            w.u8(if matches!(m, Msg::NewStake { .. }) { NEW_STAKE } else { NEW_STEM_STAKE });
            w.u8(*kind);
            w.payment(statement, proof, *reference_height, *proof_suite);
        }
        Msg::GetAddr => w.u8(GET_ADDR),
        Msg::Addr { addrs } | Msg::Full { addrs } => {
            w.u8(if matches!(m, Msg::Addr { .. }) { ADDR } else { FULL });
            w.addrs(addrs);
        }
        Msg::CheckReach { port } => {
            w.u8(CHECK_REACH);
            w.u16(*port);
        }
        Msg::Reach { ok, addr } => {
            w.u8(REACH);
            w.u8(u8::from(*ok));
            w.socket(addr);
        }
        Msg::GetEpochRoot { start } => {
            w.u8(GET_EPOCH_ROOT);
            w.u64(*start);
        }
        Msg::EpochRoot { start, package } => {
            w.u8(EPOCH_ROOT);
            w.u64(*start);
            w.bytes(package);
        }
        Msg::GetRootBlocks { locator, below } => {
            w.u8(GET_ROOT_BLOCKS);
            w.u64(*below);
            w.count(locator.len());
            locator.iter().for_each(|k| w.raw(k));
        }
        Msg::Rules { changes } => {
            w.u8(RULES);
            w.u32(changes.len() as u32);
            for (h, c) in changes {
                w.u64(*h);
                w.0.extend_from_slice(c);
            }
        }
        Msg::HaveTx { ids } | Msg::GetTx { ids } => {
            w.u8(if matches!(m, Msg::HaveTx { .. }) { HAVE_TX } else { GET_TX });
            w.count(ids.len());
            for (kind, id) in ids {
                w.u8(*kind);
                w.raw(id);
            }
        }
        Msg::GetChain { locator } => {
            w.u8(GET_CHAIN);
            w.count(locator.len());
            locator.iter().for_each(|k| w.raw(k));
        }
        Msg::Chain { from, ids } => {
            w.u8(CHAIN);
            w.raw(from);
            w.count(ids.len());
            ids.iter().for_each(|k| w.raw(k));
        }
    }
    w.0
}

/// `encode(&Msg::NewBlock { .. })` of borrowed parts.
pub fn encode_new_block(header: &[u8], seal: &[u8], body: &[u8]) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(new_block_len(header, seal, body)));
    w.u8(NEW_BLOCK);
    w.bytes(header);
    w.bytes(seal);
    w.bytes(body);
    w.0
}

pub fn new_block_len(header: &[u8], seal: &[u8], body: &[u8]) -> usize {
    1 + 12 + header.len() + seal.len() + body.len()
}

/// `encode(&Msg::BlockTxs { .. })` of borrowed transactions.
pub fn encode_block_txs(block: &BlockKey, txs: &[TxRef]) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(block_txs_len(txs)));
    w.u8(BLOCK_TXS);
    w.raw(block);
    w.count(txs.len());
    txs.iter().for_each(|t| w.tx(*t));
    w.0
}

pub fn block_txs_len(txs: &[TxRef]) -> usize {
    1 + 64 + 4 + txs.iter().map(|t| 5 + 4 + t.statement.len() + 4 + t.proof.len() + 8 + 2).sum::<usize>()
}

/// The length of `encode(m)`, without encoding.
pub fn encoded_len(m: &Msg) -> usize {
    let block = |b: &WireBlock| 12 + b.header.len() + b.seal.len() + b.body.len();
    let payment = |statement: &[u8], proof: &[u8]| 4 + statement.len() + 4 + proof.len() + 8 + 2;
    let tx = |t: &WireTx| 5 + payment(&t.statement, &t.proof);
    1 + match m {
        Msg::Hello { network, .. } => 4 + network.len() + 64 + 8,
        Msg::GetBlocks { locator } => 4 + 64 * locator.len(),
        Msg::Blocks { blocks, .. } => 1 + 4 + blocks.iter().map(block).sum::<usize>(),
        Msg::GetDigestBlocks { locator, .. } => 8 + 4 + 64 * locator.len(),
        Msg::DigestBlocks { blocks, .. } => 1 + 4 + blocks.iter().map(|(b, _)| 1 + block(b)).sum::<usize>(),
        Msg::NewBlock { block: b } => block(b),
        Msg::CompactBlock(c) => {
            12 + c.header.len() + c.seal.len() + c.rewards.len() + 8 + SHORT_ID_BYTES * (c.payments.len() + c.stake.len()) + 4 + c.prefilled.iter().map(tx).sum::<usize>()
                + c.aggregate.as_ref().map_or(0, |a| aggregate::SECTION_OVERHEAD + a.root_proof.len())
        }
        Msg::GetBlockTxs { indexes, .. } => 64 + 4 + 4 * indexes.len(),
        Msg::BlockTxs { txs, .. } => 64 + 4 + txs.iter().map(tx).sum::<usize>(),
        Msg::GetBlock { .. } => 64,
        Msg::NewPayment { statement, proof, .. } | Msg::NewStemPayment { statement, proof, .. } => payment(statement, proof),
        Msg::NewStake { statement, proof, .. } | Msg::NewStemStake { statement, proof, .. } => 1 + payment(statement, proof),
        Msg::GetAddr => 0,
        Msg::Addr { addrs } | Msg::Full { addrs } => 4 + ADDR_BYTES * addrs.len(),
        Msg::CheckReach { .. } => 2,
        Msg::Reach { .. } => 1 + 18,
        Msg::Rules { changes } => 4 + 40 * changes.len(),
        Msg::GetEpochRoot { .. } => 8,
        Msg::EpochRoot { package, .. } => 8 + 4 + package.len(),
        Msg::GetRootBlocks { locator, .. } => 8 + 4 + 64 * locator.len(),
        Msg::HaveTx { ids } | Msg::GetTx { ids } => 4 + 65 * ids.len(),
        Msg::GetChain { locator } => 4 + 64 * locator.len(),
        Msg::Chain { ids, .. } => 64 + 4 + 64 * ids.len(),
    }
}

pub fn decode(bytes: &[u8]) -> Result<Msg, Malformed> {
    let mut r = Reader(bytes);
    let m = match r.u8("tag")? {
        HELLO => {
            let network = String::from_utf8(r.bytes(MAX_NETWORK_NAME, "network")?).map_err(|_| Malformed("network"))?;
            Msg::Hello { network, genesis: r.key("genesis")?, height: r.u64("height")? }
        }
        GET_BLOCKS => Msg::GetBlocks { locator: r.list(MAX_LOCATOR, 64, "locator", |r| r.key("locator"))? },
        BLOCKS => {
            let more = r.bool("more")?;
            Msg::Blocks { blocks: r.list(BATCH, BLOCK_MIN, "blocks", Reader::block)?, more }
        }
        GET_DIGEST_BLOCKS => {
            let below = r.u64("below")?;
            Msg::GetDigestBlocks { locator: r.list(MAX_LOCATOR, 64, "locator", |r| r.key("locator"))?, below }
        }
        DIGEST_BLOCKS => {
            let more = r.bool("more")?;
            let block = |r: &mut Reader| {
                let digest_form = r.bool("digest form")?;
                Ok((r.block()?, digest_form))
            };
            Msg::DigestBlocks { blocks: r.list(BATCH, BLOCK_MIN + 1, "blocks", block)?, more }
        }
        NEW_BLOCK => Msg::NewBlock { block: r.block()? },
        tag @ (COMPACT_BLOCK | COMPACT_BLOCK_AGGREGATE) => Msg::CompactBlock(Compact {
            header: r.bytes(MAX_HEADER, "header")?,
            seal: r.bytes(usize::MAX, "seal")?,
            rewards: r.bytes(usize::MAX, "rewards")?,
            payments: r.list(MAX_BLOCK_PAYMENTS, SHORT_ID_BYTES, "payment ids", Reader::short_id)?,
            stake: r.list(MAX_BLOCK_STAKE_TXS, SHORT_ID_BYTES, "stake ids", Reader::short_id)?,
            prefilled: r.list(MAX_TXS, TX_MIN, "prefilled", Reader::tx)?,
            aggregate: if tag == COMPACT_BLOCK_AGGREGATE { Some(r.aggregate()?) } else { None },
        }),
        GET_BLOCK_TXS => Msg::GetBlockTxs { block: r.key("block")?, indexes: r.list(MAX_TXS, 4, "indexes", |r| r.u32("index"))? },
        BLOCK_TXS => Msg::BlockTxs { block: r.key("block")?, txs: r.list(MAX_TXS, TX_MIN, "transactions", Reader::tx)? },
        GET_BLOCK => Msg::GetBlock { block: r.key("block")? },
        tag @ (NEW_PAYMENT | NEW_STEM_PAYMENT) => {
            let (statement, proof, reference_height, proof_suite) = r.payment(false)?;
            if tag == NEW_PAYMENT {
                Msg::NewPayment { statement, proof, reference_height, proof_suite }
            } else {
                Msg::NewStemPayment { statement, proof, reference_height, proof_suite }
            }
        }
        tag @ (NEW_STAKE | NEW_STEM_STAKE) => {
            let kind = r.u8("stake kind")?;
            let (statement, proof, reference_height, proof_suite) = r.payment(true)?;
            if tag == NEW_STAKE {
                Msg::NewStake { kind, statement, proof, reference_height, proof_suite }
            } else {
                Msg::NewStemStake { kind, statement, proof, reference_height, proof_suite }
            }
        }
        GET_ADDR => Msg::GetAddr,
        ADDR => Msg::Addr { addrs: r.addrs()? },
        FULL => Msg::Full { addrs: r.addrs()? },
        CHECK_REACH => Msg::CheckReach { port: r.u16("port")? },
        REACH => Msg::Reach { ok: r.bool("reach")?, addr: r.socket()? },
        RULES => Msg::Rules { changes: r.list(crate::rules::MAX_CHANGES, 40, "rules", |r| Ok((r.u64("rule height")?, r.array("rule")?)))? },
        GET_EPOCH_ROOT => Msg::GetEpochRoot { start: r.u64("start")? },
        EPOCH_ROOT => Msg::EpochRoot { start: r.u64("start")?, package: r.bytes(crate::epochs::MAX_PACKAGE_BYTES, "package")? },
        GET_ROOT_BLOCKS => {
            let below = r.u64("below")?;
            Msg::GetRootBlocks { locator: r.list(MAX_LOCATOR, 64, "locator", |r| r.key("locator"))?, below }
        }
        tag @ (HAVE_TX | GET_TX) => {
            let ids = r.list(MAX_TX_IDS, 65, "transaction ids", |r| Ok((r.u8("transaction kind")?, r.key("transaction id")?)))?;
            if tag == HAVE_TX {
                Msg::HaveTx { ids }
            } else {
                Msg::GetTx { ids }
            }
        }
        GET_CHAIN => Msg::GetChain { locator: r.list(MAX_LOCATOR, 64, "locator", |r| r.key("locator"))? },
        CHAIN => Msg::Chain { from: r.key("block")?, ids: r.list(crate::download::MAX_CHAIN, 64, "block ids", |r| r.key("block id"))? },
        _ => return Err(UNKNOWN_TAG),
    };
    if !r.0.is_empty() {
        return Err(Malformed("trailing bytes"));
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(index: u32, kind: u8) -> WireTx {
        WireTx { index, kind, statement: vec![index as u8; 40], proof: vec![kind; 300], reference_height: 7, proof_suite: 2 }
    }

    fn samples() -> Vec<Msg> {
        let block = WireBlock { header: vec![1; 181], seal: vec![2; 90], body: vec![3; 500] };
        let payment = (vec![4; 64], vec![5; 1000], 9, 1);
        vec![
            Msg::Hello { network: "z0-main".into(), genesis: [6; 64], height: 12 },
            Msg::GetBlocks { locator: vec![[7; 64], [8; 64]] },
            Msg::GetBlocks { locator: vec![] },
            Msg::Blocks { blocks: vec![block.clone(), block.clone()], more: true },
            Msg::Blocks { blocks: vec![], more: false },
            Msg::GetDigestBlocks { locator: vec![[7; 64]], below: 21_000 },
            Msg::DigestBlocks { blocks: vec![(block.clone(), true), (block.clone(), false)], more: true },
            Msg::NewBlock { block: block.clone() },
            Msg::CompactBlock(Compact {
                header: block.header.clone(),
                seal: block.seal.clone(),
                rewards: vec![9; 200],
                payments: vec![[1; 8], [2; 8]],
                stake: vec![[3; 8]],
                prefilled: vec![tx(2, 5)],
                aggregate: None,
            }),
            Msg::CompactBlock(Compact {
                header: block.header.clone(),
                seal: block.seal.clone(),
                rewards: vec![9; 200],
                payments: vec![[1; 8], [2; 8]],
                stake: vec![],
                prefilled: vec![tx(1, 0)],
                aggregate: Some(AggregateSection { version: aggregate::SECTION_VERSION, root_suite: 9, count: 1, root_proof: vec![7; 90] }),
            }),
            Msg::GetBlockTxs { block: [10; 64], indexes: vec![0, 3, 9] },
            Msg::BlockTxs { block: [11; 64], txs: vec![tx(0, 0), tx(3, 3)] },
            Msg::BlockTxs { block: [11; 64], txs: vec![] },
            Msg::GetBlock { block: [12; 64] },
            Msg::NewPayment { statement: payment.0.clone(), proof: payment.1.clone(), reference_height: payment.2, proof_suite: payment.3 },
            Msg::NewStemPayment { statement: payment.0.clone(), proof: payment.1.clone(), reference_height: payment.2, proof_suite: 3 },
            Msg::NewStake { kind: 3, statement: payment.0.clone(), proof: payment.1.clone(), reference_height: 0, proof_suite: 1 },
            Msg::NewStemStake { kind: 5, statement: payment.0, proof: payment.1, reference_height: 4, proof_suite: 1 },
            Msg::GetAddr,
            Msg::Addr { addrs: vec![PeerAddr { addr: "8.8.8.8:9931".parse().unwrap(), seen: 5 }, PeerAddr { addr: "[2a01:4f8::1]:9931".parse().unwrap(), seen: 6 }] },
            Msg::Addr { addrs: vec![] },
            Msg::Full { addrs: vec![PeerAddr { addr: "1.2.3.4:1".parse().unwrap(), seen: 0 }] },
            Msg::CheckReach { port: 9931 },
            Msg::Reach { ok: true, addr: "8.8.8.8:9931".parse().unwrap() },
            Msg::Rules { changes: vec![(10_000, [4; 32]), (20_000, [5; 32])] },
            Msg::GetEpochRoot { start: 2880 },
            Msg::EpochRoot { start: 2880, package: vec![8; 300] },
            Msg::EpochRoot { start: 0, package: vec![] },
            Msg::GetRootBlocks { locator: vec![[7; 64]], below: 5759 },
            Msg::HaveTx { ids: vec![(0, [13; 64]), (1, [14; 64])] },
            Msg::GetTx { ids: vec![(1, [14; 64])] },
            Msg::GetTx { ids: vec![] },
            Msg::GetChain { locator: vec![[15; 64]; 2] },
            Msg::Chain { from: [16; 64], ids: vec![[17; 64], [18; 64]] },
            Msg::Chain { from: [16; 64], ids: vec![] },
        ]
    }

    #[test]
    fn every_message_round_trips_at_its_computed_length() {
        for m in samples() {
            let bytes = encode(&m);
            assert_eq!(bytes.len(), encoded_len(&m), "{m:?}");
            assert_eq!(decode(&bytes).as_ref(), Ok(&m));
        }
    }

    #[test]
    fn a_cut_message_or_a_trailing_byte_is_refused() {
        for m in samples() {
            let bytes = encode(&m);
            for n in 0..bytes.len() {
                assert!(decode(&bytes[..n]).is_err(), "{m:?} cut at {n}");
            }
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(decode(&longer), Err(Malformed("trailing bytes")), "{m:?}");
        }
    }

    #[test]
    fn lengths_and_counts_are_checked_before_allocation() {
        let mut huge = vec![NEW_PAYMENT];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode(&huge), Err(Malformed("statement")));
        let mut huge = vec![NEW_PAYMENT, 0, 0, 0, 0];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode(&huge), Err(Malformed("proof")));
        // A statement above its maximum, with the bytes there.
        let long = Msg::NewPayment { statement: vec![0; MAX_STATEMENT_BYTES + 1], proof: vec![], reference_height: 0, proof_suite: 1 };
        assert_eq!(decode(&encode(&long)), Err(Malformed("statement")));
        // A vote batch or evidence statement may be larger than any payment statement, as
        // a stake message or inside a block.
        let vote = vec![7; MAX_STATEMENT_BYTES * 4];
        let stake = Msg::NewStake { kind: 6, statement: vote.clone(), proof: vec![1], reference_height: 0, proof_suite: 1 };
        assert_eq!(decode(&encode(&stake)), Ok(stake));
        let txs = Msg::BlockTxs { block: [0; 64], txs: vec![WireTx { index: 3, kind: 6, statement: vote, proof: vec![1], reference_height: 0, proof_suite: 1 }] };
        assert_eq!(decode(&encode(&txs)), Ok(txs));
        let too_long = Msg::NewStemStake { kind: 6, statement: vec![0; MAX_ANY_STAKE_STATEMENT_BYTES + 1], proof: vec![], reference_height: 0, proof_suite: 1 };
        assert_eq!(decode(&encode(&too_long)), Err(Malformed("statement")));
        // A count within the maximum but above what the bytes left can hold.
        let mut many = vec![BLOCK_TXS];
        many.extend_from_slice(&[0; 64]);
        many.extend_from_slice(&(MAX_TXS as u32).to_be_bytes());
        assert_eq!(decode(&many), Err(Malformed("transactions")));
        // Counts above the maximum, whatever follows.
        let over = |m: Msg, what| assert_eq!(decode(&encode(&m)), Err(Malformed(what)));
        over(Msg::GetBlocks { locator: vec![[0; 64]; MAX_LOCATOR + 1] }, "locator");
        over(Msg::GetBlockTxs { block: [0; 64], indexes: vec![0; MAX_TXS + 1] }, "indexes");
        over(Msg::HaveTx { ids: vec![(0, [0; 64]); MAX_TX_IDS + 1] }, "transaction ids");
        over(Msg::Chain { from: [0; 64], ids: vec![[0; 64]; crate::download::MAX_CHAIN + 1] }, "block ids");
        over(Msg::Blocks { blocks: vec![WireBlock { header: vec![], seal: vec![], body: vec![] }; BATCH + 1], more: false }, "blocks");
        let compact = |payments: usize, stake: usize| {
            Msg::CompactBlock(Compact { header: vec![], seal: vec![], rewards: vec![], payments: vec![[0; 8]; payments], stake: vec![[0; 8]; stake], prefilled: vec![], aggregate: None })
        };
        assert!(decode(&encode(&compact(MAX_BLOCK_PAYMENTS, MAX_BLOCK_STAKE_TXS))).is_ok());
        over(compact(MAX_BLOCK_PAYMENTS + 1, 0), "payment ids");
        over(compact(0, MAX_BLOCK_STAKE_TXS + 1), "stake ids");
        over(Msg::NewBlock { block: WireBlock { header: vec![0; MAX_HEADER + 1], seal: vec![], body: vec![] } }, "header");
    }

    #[test]
    fn unknown_tags_bad_bools_and_bad_text_are_refused() {
        assert_eq!(decode(&[]), Err(Malformed("tag")));
        assert_eq!(decode(&[0]), Err(Malformed("unknown tag")));
        assert_eq!(decode(&[29]), Err(UNKNOWN_TAG));
        assert_eq!(decode(&[[DIGEST_BLOCKS, 0, 0, 0, 0, 1, 2].as_slice(), &[0; 12]].concat()), Err(Malformed("digest form")));
        let many = Msg::Addr { addrs: vec![PeerAddr { addr: "8.8.8.8:1".parse().unwrap(), seen: 0 }; MAX_ADDRS + 1] };
        assert_eq!(decode(&encode(&many)), Err(Malformed("addresses")));
        assert_eq!(decode(&[REACH, 2]), Err(Malformed("reach")));
        // An aggregated announcement without aggregated payments or without a root proof.
        let agg = |count: u32, proof: Vec<u8>| {
            Msg::CompactBlock(Compact {
                header: vec![1; 10],
                seal: vec![],
                rewards: vec![],
                payments: vec![],
                stake: vec![],
                prefilled: vec![],
                aggregate: Some(AggregateSection { version: aggregate::SECTION_VERSION, root_suite: 9, count, root_proof: proof }),
            })
        };
        assert!(decode(&encode(&agg(1, vec![1]))).is_ok());
        assert_eq!(decode(&encode(&agg(0, vec![1]))), Err(Malformed("aggregate count")));
        assert_eq!(decode(&encode(&agg(1, vec![]))), Err(Malformed("root proof")));
        assert_eq!(decode(b"{\"Hello\":{}}"), Err(Malformed("unknown tag")));
        assert_eq!(decode(&[BLOCKS, 2, 0, 0, 0, 0]), Err(Malformed("more")));
        let mut hello = encode(&Msg::Hello { network: "ab".into(), genesis: [0; 64], height: 0 });
        hello[5] = 0xFF;
        assert_eq!(decode(&hello), Err(Malformed("network")));
        assert_eq!(decode(&encode(&Msg::Hello { network: "n".repeat(MAX_NETWORK_NAME + 1), genesis: [0; 64], height: 0 })), Err(Malformed("network")));
    }
}
