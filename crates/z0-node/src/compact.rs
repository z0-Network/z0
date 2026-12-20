//! Compact block relay: a block announced as header, seal, rewards and short transaction ids,
//! which the receiver rebuilds from its own pools (`p2p` module docs, "Block relay").
//!
//! The header binds every body byte through its body root, so a rebuilt block is either
//! exactly the block the miner sealed or it is refused here, before anything is forwarded or
//! verified. Short ids only select candidates; they are never trusted.

use std::collections::HashMap;
use std::sync::OnceLock;

use sha3::{Digest, Sha3_256};
use z0_ledger::aggregate::{is_aggregated, AggregateSection};
use z0_ledger::stake::MAX_BLOCK_STAKE_TXS;
use z0_ledger::{decode_block_body, encode_block_body, BlockBody, BlockId, PaymentTx, StakeKind, StakeTx, MAX_BLOCK_PAYMENTS};
use z0_mining::header::{body_root_from_digests, ChildHeader, TxDigests};
use z0_mining::BlockSeal;

use crate::store::StoredBlock;

pub const SHORT_ID_BYTES: usize = 8;
pub type ShortId = [u8; SHORT_ID_BYTES];
/// Key of a block in the relay messages: its header commitment.
pub type BlockKey = [u8; 64];

/// Short id of a transaction within the block `block`. It covers the whole transaction: kind
/// (0 for a payment, else the stake kind byte), statement and proof (by digest), reference
/// height and proof suite. Keyed by the block, so a collision cannot be prepared before the
/// block exists.
pub fn short_id(block: &BlockKey, kind: u8, digests: &TxDigests, reference_height: u64, proof_suite: u16) -> ShortId {
    let mut h = Sha3_256::new();
    h.update(b"z0.p2p.short-id.v1");
    h.update(block);
    h.update([kind]);
    h.update(digests.statement);
    h.update(digests.proof);
    h.update(reference_height.to_be_bytes());
    h.update(proof_suite.to_be_bytes());
    let digest = h.finalize();
    let mut id = [0u8; SHORT_ID_BYTES];
    id.copy_from_slice(&digest[..SHORT_ID_BYTES]);
    id
}

/// A whole transaction of a block on the wire, with its position: payments count from 0, the
/// stake transactions follow them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireTx {
    pub index: u32,
    /// 0 for a payment, else the stake kind byte.
    pub kind: u8,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    pub reference_height: u64,
    pub proof_suite: u16,
}

impl WireTx {
    fn payment(index: u32, tx: &PaymentTx) -> Self {
        TxRef::payment(index, tx).to_wire()
    }

    fn stake(index: u32, tx: &StakeTx) -> Self {
        TxRef::stake(index, tx).to_wire()
    }

    pub fn borrowed(&self) -> TxRef<'_> {
        TxRef { index: self.index, kind: self.kind, statement: &self.statement, proof: &self.proof, reference_height: self.reference_height, proof_suite: self.proof_suite }
    }

    /// Statement and proof bytes (serve-rate accounting).
    pub fn wire_size(&self) -> usize {
        self.statement.len() + self.proof.len()
    }
}

/// A [`WireTx`] borrowed from a held block.
#[derive(Clone, Copy, Debug)]
pub struct TxRef<'a> {
    pub index: u32,
    pub kind: u8,
    pub statement: &'a [u8],
    pub proof: &'a [u8],
    pub reference_height: u64,
    pub proof_suite: u16,
}

impl<'a> TxRef<'a> {
    fn payment(index: u32, tx: &'a PaymentTx) -> Self {
        Self { index, kind: 0, statement: &tx.statement, proof: &tx.proof, reference_height: tx.reference_height, proof_suite: tx.proof_suite }
    }

    fn stake(index: u32, tx: &'a StakeTx) -> Self {
        Self { index, kind: tx.kind as u8, statement: &tx.statement, proof: &tx.proof, reference_height: tx.reference_height, proof_suite: tx.proof_suite }
    }

    pub fn to_wire(self) -> WireTx {
        WireTx { index: self.index, kind: self.kind, statement: self.statement.to_vec(), proof: self.proof.to_vec(), reference_height: self.reference_height, proof_suite: self.proof_suite }
    }

    /// Statement and proof bytes (serve-rate accounting).
    pub fn wire_size(&self) -> usize {
        self.statement.len() + self.proof.len()
    }
}

/// The `CompactBlock` message. `rewards` is the block body encoding without payments and
/// without a stake section; `payments` and `stake` are the short ids in block order.
/// `aggregate` is the block's aggregate section; its aggregated payments are always prefilled,
/// since no pool holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compact {
    pub header: Vec<u8>,
    pub seal: Vec<u8>,
    pub rewards: Vec<u8>,
    pub payments: Vec<ShortId>,
    pub stake: Vec<ShortId>,
    pub prefilled: Vec<WireTx>,
    pub aggregate: Option<AggregateSection>,
}

/// A whole block with the digests of its transactions: what this node announces, and what it
/// answers `GetBlockTxs` and `GetBlock` from.
pub struct RelayBlock {
    pub key: BlockKey,
    pub parent: BlockId,
    pub header: Vec<u8>,
    pub seal: Vec<u8>,
    pub body: BlockBody,
    pub stake: Vec<StakeTx>,
    pub payment_digests: Vec<TxDigests>,
    pub stake_digests: Vec<TxDigests>,
    /// The body encoding, made on the first `GetBlock` and shared by every answer.
    encoded: OnceLock<Vec<u8>>,
}

impl RelayBlock {
    /// Decode a stored block. `pooled` may supply digests it already has for the payments and
    /// stake transactions (same order, `None` or missing: hashed here).
    pub fn from_stored(b: &StoredBlock, pooled: impl FnOnce(&[PaymentTx], &[StakeTx]) -> (Vec<Option<TxDigests>>, Vec<Option<TxDigests>>)) -> Option<Self> {
        let header = ChildHeader::from_bytes(&b.header)?;
        let (body, stake) = decode_block_body(&b.body)?;
        let (p, s) = pooled(&body.payments, &stake);
        let or_hash = |known: &[Option<TxDigests>], i: usize, statement: &[u8], proof: &[u8]| known.get(i).copied().flatten().unwrap_or_else(|| TxDigests::of(statement, proof));
        let payment_digests = body.payments.iter().enumerate().map(|(i, tx)| or_hash(&p, i, &tx.statement, &tx.proof)).collect();
        let stake_digests = stake.iter().enumerate().map(|(i, tx)| or_hash(&s, i, &tx.statement, &tx.proof)).collect();
        Some(Self { key: header.commitment(), parent: header.parent, header: b.header.clone(), seal: b.seal.clone(), body, stake, payment_digests, stake_digests, encoded: OnceLock::new() })
    }

    /// Statement and proof bytes held.
    pub fn bytes(&self) -> usize {
        self.body.payments.iter().map(|t| t.statement.len() + t.proof.len()).sum::<usize>()
            + self.stake.iter().map(|t| t.statement.len() + t.proof.len()).sum::<usize>()
            + self.body.aggregate.as_ref().map_or(0, |a| a.root_proof.len())
    }

    pub fn body_bytes(&self) -> Vec<u8> {
        self.encoded_body().to_vec()
    }

    /// The body encoding, made once.
    pub fn encoded_body(&self) -> &[u8] {
        self.encoded.get_or_init(|| encode_block_body(&self.body, &self.stake))
    }

    /// The announcement. Vote batches and aggregated payments travel whole: the miner
    /// assembled them, so no pool holds them.
    pub fn compact(&self) -> Compact {
        let rewards = BlockBody {
            header_commitment: self.body.header_commitment,
            reward_outputs: self.body.reward_outputs.clone(),
            payments: vec![],
            reward_openings: self.body.reward_openings.clone(),
            aggregate: None,
        };
        let payments = self.body.payments.iter().zip(&self.payment_digests).map(|(tx, d)| short_id(&self.key, 0, d, tx.reference_height, tx.proof_suite)).collect();
        let mut stake = Vec::with_capacity(self.stake.len());
        let mut prefilled: Vec<WireTx> =
            self.body.payments.iter().enumerate().filter(|(_, tx)| is_aggregated(tx.proof_suite)).map(|(i, tx)| WireTx::payment(i as u32, tx)).collect();
        for (i, (tx, d)) in self.stake.iter().zip(&self.stake_digests).enumerate() {
            stake.push(short_id(&self.key, tx.kind as u8, d, tx.reference_height, tx.proof_suite));
            if tx.kind == StakeKind::VoteBatch {
                prefilled.push(WireTx::stake((self.body.payments.len() + i) as u32, tx));
            }
        }
        Compact { header: self.header.clone(), seal: self.seal.clone(), rewards: encode_block_body(&rewards, &[]), payments, stake, prefilled, aggregate: self.body.aggregate.clone() }
    }

    /// The transaction at `index` (payments first, then stake transactions).
    pub fn wire_tx(&self, index: u32) -> Option<WireTx> {
        self.tx_ref(index).map(TxRef::to_wire)
    }

    /// [`Self::wire_tx`] without a copy.
    pub fn tx_ref(&self, index: u32) -> Option<TxRef<'_>> {
        let i = index as usize;
        match self.body.payments.get(i) {
            Some(tx) => Some(TxRef::payment(index, tx)),
            None => self.stake.get(i - self.body.payments.len()).map(|tx| TxRef::stake(index, tx)),
        }
    }
}

enum Slot<T> {
    Empty,
    /// Taken from a pool by short id.
    Pooled(T, TxDigests),
    /// Sent by the peer, whole.
    Given(T, TxDigests),
    /// Two different pooled transactions share the short id: asked for like a missing one.
    Clash,
}

impl<T> Slot<T> {
    fn missing(&self) -> bool {
        matches!(self, Slot::Empty | Slot::Clash)
    }

    fn offer(&mut self, tx: &T, d: &TxDigests)
    where
        T: Clone + PartialEq,
    {
        match self {
            Slot::Empty => *self = Slot::Pooled(tx.clone(), *d),
            Slot::Pooled(have, _) if *have != *tx => *self = Slot::Clash,
            _ => {}
        }
    }

    fn take(self) -> Option<(T, TxDigests)> {
        match self {
            Slot::Pooled(tx, d) | Slot::Given(tx, d) => Some((tx, d)),
            Slot::Empty | Slot::Clash => None,
        }
    }
}

/// A block being rebuilt from a `CompactBlock`.
pub struct Partial {
    pub key: BlockKey,
    pub header: ChildHeader,
    pub seal: BlockSeal,
    header_bytes: Vec<u8>,
    seal_bytes: Vec<u8>,
    rewards: BlockBody,
    aggregate: Option<AggregateSection>,
    payments: Vec<Slot<PaymentTx>>,
    stake: Vec<Slot<StakeTx>>,
    /// Positions by short id (a short id may repeat within a block).
    payment_ids: HashMap<ShortId, Vec<usize>>,
    stake_ids: HashMap<ShortId, Vec<usize>>,
    /// Positions asked for with `GetBlockTxs`.
    pub asked: Vec<u32>,
}

fn positions(ids: &[ShortId]) -> HashMap<ShortId, Vec<usize>> {
    let mut map: HashMap<ShortId, Vec<usize>> = HashMap::new();
    for (i, id) in ids.iter().enumerate() {
        map.entry(*id).or_default().push(i);
    }
    map
}

impl Partial {
    /// Decode an announcement; the error says what is malformed. Nothing here depends on the
    /// chain: a message that fails is the sender's fault.
    pub fn decode(c: Compact) -> Result<Self, &'static str> {
        let header = ChildHeader::from_bytes(&c.header).ok_or("header does not decode")?;
        let seal = BlockSeal::from_bytes(&c.seal).ok_or("seal does not decode")?;
        let (rewards, no_stake) = decode_block_body(&c.rewards).ok_or("rewards part does not decode")?;
        if !rewards.payments.is_empty() || !no_stake.is_empty() {
            return Err("rewards part carries transactions");
        }
        let key = header.commitment();
        if rewards.header_commitment != key {
            return Err("rewards part is not for this header");
        }
        if c.payments.len() > MAX_BLOCK_PAYMENTS || c.stake.len() > MAX_BLOCK_STAKE_TXS {
            return Err("too many short ids");
        }
        let mut partial = Self {
            key,
            header,
            seal,
            header_bytes: c.header,
            seal_bytes: c.seal,
            rewards,
            aggregate: c.aggregate,
            payments: c.payments.iter().map(|_| Slot::Empty).collect(),
            stake: c.stake.iter().map(|_| Slot::Empty).collect(),
            payment_ids: positions(&c.payments),
            stake_ids: positions(&c.stake),
            asked: vec![],
        };
        partial.give(c.prefilled)?;
        // The section comes with exactly its aggregated payments, all of them prefilled.
        let flagged = partial.payments.iter().filter(|s| matches!(s, Slot::Given(tx, _) if is_aggregated(tx.proof_suite))).count();
        match &partial.aggregate {
            None if flagged == 0 => {}
            Some(s) if flagged > 0 && s.count as usize == flagged => {}
            _ => return Err("aggregate section does not match its prefilled payments"),
        }
        Ok(partial)
    }

    /// Place whole transactions sent by the peer: positions strictly increasing and in range,
    /// a payment in a payment position and a stake transaction in a stake position.
    fn give(&mut self, txs: Vec<WireTx>) -> Result<(), &'static str> {
        let mut last = None;
        for tx in txs {
            if last.is_some_and(|l| tx.index <= l) {
                return Err("transaction positions out of order");
            }
            last = Some(tx.index);
            let i = tx.index as usize;
            let (statement, proof) = (tx.statement, tx.proof);
            let digests = TxDigests::of(&statement, &proof);
            let payments = self.payments.len();
            if i < payments {
                if tx.kind != 0 {
                    return Err("stake transaction in a payment position");
                }
                self.payments[i] = Slot::Given(PaymentTx { statement, proof, reference_height: tx.reference_height, proof_suite: tx.proof_suite }, digests);
            } else if let Some(slot) = self.stake.get_mut(i - payments) {
                let kind = StakeKind::from_byte(tx.kind).ok_or("stake kind")?;
                *slot = Slot::Given(StakeTx { kind, statement, proof, reference_height: tx.reference_height, proof_suite: tx.proof_suite }, digests);
            } else {
                return Err("transaction position out of range");
            }
        }
        Ok(())
    }

    /// Offer a pooled payment: it is taken if its short id is one of the block's.
    pub fn offer_payment(&mut self, tx: &PaymentTx, d: &TxDigests) {
        if self.payments.is_empty() || is_aggregated(tx.proof_suite) {
            return;
        }
        if let Some(at) = self.payment_ids.get(&short_id(&self.key, 0, d, tx.reference_height, tx.proof_suite)) {
            for i in at {
                self.payments[*i].offer(tx, d);
            }
        }
    }

    /// Offer a pooled stake transaction.
    pub fn offer_stake(&mut self, tx: &StakeTx, d: &TxDigests) {
        if self.stake.is_empty() {
            return;
        }
        if let Some(at) = self.stake_ids.get(&short_id(&self.key, tx.kind as u8, d, tx.reference_height, tx.proof_suite)) {
            for i in at {
                self.stake[*i].offer(tx, d);
            }
        }
    }

    /// Positions still without a transaction.
    pub fn missing(&self) -> Vec<u32> {
        let n = self.payments.len();
        let payments = self.payments.iter().enumerate().filter(|(_, s)| s.missing()).map(|(i, _)| i as u32);
        payments.chain(self.stake.iter().enumerate().filter(|(_, s)| s.missing()).map(|(i, _)| (n + i) as u32)).collect()
    }

    /// Take the answer to `GetBlockTxs`: exactly the positions asked for, in order.
    pub fn answer(&mut self, txs: Vec<WireTx>) -> Result<(), &'static str> {
        if txs.len() != self.asked.len() || txs.iter().zip(&self.asked).any(|(tx, asked)| tx.index != *asked) {
            return Err("not the transactions asked for");
        }
        // Aggregated payments come with the announcement, never asked for.
        if txs.iter().any(|tx| tx.kind == 0 && is_aggregated(tx.proof_suite)) {
            return Err("aggregated payment outside the announcement");
        }
        self.give(txs)
    }

    /// The whole block, if every position is filled and the body root of the result is the
    /// header's. `None` on a mismatch: a short id collision or a wrong transaction.
    pub fn complete(self) -> Option<RelayBlock> {
        self.complete_with(|_, root| Some(*root))
    }

    /// As `complete`, with the body root the header must carry for a body of root `base`
    /// given by `expected` (`Chain::expected_body_root`); `None` from it refuses the result.
    pub fn complete_with(self, expected: impl FnOnce(&ChildHeader, &[u8; 64]) -> Option<[u8; 64]>) -> Option<RelayBlock> {
        let mut body = self.rewards;
        body.aggregate = self.aggregate;
        let mut payment_digests = Vec::with_capacity(self.payments.len());
        for slot in self.payments {
            let (tx, d) = slot.take()?;
            body.payments.push(tx);
            payment_digests.push(d);
        }
        let mut stake = Vec::with_capacity(self.stake.len());
        let mut stake_digests = Vec::with_capacity(self.stake.len());
        for slot in self.stake {
            let (tx, d) = slot.take()?;
            stake.push(tx);
            stake_digests.push(d);
        }
        let anchors = self.seal.anchors.as_ref().and_then(|s| s.digest());
        let root = body_root_from_digests(&body, &stake, &payment_digests, &stake_digests, anchors.as_ref())?;
        if expected(&self.header, &root) != Some(self.header.body_root) {
            return None;
        }
        Some(RelayBlock { key: self.key, parent: self.header.parent, header: self.header_bytes, seal: self.seal_bytes, body, stake, payment_digests, stake_digests, encoded: OnceLock::new() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_mining::header::{body_root_full, HEADER_VERSION};

    fn payment(n: u8) -> PaymentTx {
        PaymentTx::new(vec![n; 40], vec![n ^ 0xFF; 300], 7)
    }

    fn stake(n: u8, kind: StakeKind) -> StakeTx {
        StakeTx::new(kind, vec![n; 20], vec![n; 50], 0)
    }

    /// A block of these transactions with a consistent header (no valid seal is needed here).
    fn block(payments: Vec<PaymentTx>, stake: Vec<StakeTx>) -> StoredBlock {
        block_with(payments, stake, None)
    }

    fn block_with(payments: Vec<PaymentTx>, stake: Vec<StakeTx>, aggregate: Option<AggregateSection>) -> StoredBlock {
        let mut body = BlockBody { header_commitment: [0; 64], reward_outputs: vec![[3; 64]], payments, reward_openings: vec![vec![1, 2, 3]], aggregate };
        let header = ChildHeader { version: HEADER_VERSION, family: 1, parent: [5; 64], height: 9, body_root: body_root_full(&body, &stake), time: 77, target: [0xFF; 32] };
        body.header_commitment = header.commitment();
        let seal = z0_mining::Seal::Qpow(z0_qpow::mine(z0_qpow::test_header(1, [0; 32]), header.aux_hash(), &[0xFF; 32], 1 << 10).unwrap());
        StoredBlock { header: header.to_bytes().to_vec(), seal: seal.to_bytes(), body: encode_block_body(&body, &stake) }
    }

    fn relay(b: &StoredBlock) -> RelayBlock {
        RelayBlock::from_stored(b, |_, _| (vec![], vec![])).unwrap()
    }

    #[test]
    fn a_block_is_rebuilt_from_pooled_transactions_and_the_answer() {
        let stored = block(vec![payment(1), payment(2), payment(3)], vec![stake(4, StakeKind::Attestation), stake(5, StakeKind::VoteBatch)]);
        let whole = relay(&stored);
        let compact = whole.compact();
        // The vote batch travels whole; everything else by short id.
        assert_eq!(compact.prefilled.iter().map(|t| t.index).collect::<Vec<_>>(), vec![4]);
        assert_eq!((compact.payments.len(), compact.stake.len()), (3, 2));

        let mut p = Partial::decode(compact).unwrap();
        assert_eq!(p.missing(), vec![0, 1, 2, 3]);
        // The pools hold two of the payments, the attestation and things the block does not carry.
        for tx in [payment(1), payment(3), payment(9)] {
            p.offer_payment(&tx, &TxDigests::of(&tx.statement, &tx.proof));
        }
        for tx in [stake(4, StakeKind::Attestation), stake(4, StakeKind::BondExit)] {
            p.offer_stake(&tx, &TxDigests::of(&tx.statement, &tx.proof));
        }
        assert_eq!(p.missing(), vec![1]);
        p.asked = p.missing();
        assert!(p.answer(vec![whole.wire_tx(2).unwrap()]).is_err(), "not the position asked for");
        p.answer(vec![whole.wire_tx(1).unwrap()]).unwrap();
        let rebuilt = p.complete().expect("the body root of the header");
        assert_eq!((rebuilt.key, rebuilt.body_bytes(), &rebuilt.header, &rebuilt.seal), (whole.key, stored.body.clone(), &stored.header, &stored.seal));
        assert_eq!(rebuilt.payment_digests, whole.payment_digests);
    }

    #[test]
    fn answers_from_a_held_block_have_the_bytes_of_the_messages() {
        use crate::p2p::{Msg, WireBlock};
        use crate::wire::{block_txs_len, decode, encode, encode_block_txs, encode_new_block, encoded_len, new_block_len};
        let stored = block(vec![payment(1), payment(2)], vec![stake(4, StakeKind::Attestation), stake(5, StakeKind::VoteBatch)]);
        let whole = relay(&stored);
        let len = |v: &[u8]| (v.len() as u32).to_be_bytes();

        // NewBlock: tag 4, then header, seal and body, each with its length
        let mut want = vec![4];
        for part in [&stored.header, &stored.seal, &stored.body] {
            want.extend(len(part));
            want.extend(part.iter());
        }
        let msg = Msg::NewBlock { block: WireBlock::from_stored(&stored) };
        let bytes = encode_new_block(&whole.header, &whole.seal, whole.encoded_body());
        assert_eq!(bytes, want);
        assert_eq!(encode(&msg), want);
        assert_eq!((new_block_len(&whole.header, &whole.seal, whole.encoded_body()), encoded_len(&msg)), (want.len(), want.len()));
        assert!(std::ptr::eq(whole.encoded_body(), whole.encoded_body()), "encoded once");
        assert_eq!(whole.body_bytes(), stored.body);

        // BlockTxs: tag 7, key, count, then index, kind, statement, proof, height and suite
        for indexes in [vec![0], vec![1, 2], vec![0, 1, 2, 3]] {
            let mut want = vec![7];
            want.extend(whole.key);
            want.extend((indexes.len() as u32).to_be_bytes());
            for i in &indexes {
                let t = whole.wire_tx(*i).unwrap();
                want.extend(t.index.to_be_bytes());
                want.push(t.kind);
                want.extend(len(&t.statement));
                want.extend(&t.statement);
                want.extend(len(&t.proof));
                want.extend(&t.proof);
                want.extend(t.reference_height.to_be_bytes());
                want.extend(t.proof_suite.to_be_bytes());
            }
            let refs: Vec<_> = indexes.iter().map(|i| whole.tx_ref(*i).unwrap()).collect();
            let msg = Msg::BlockTxs { block: whole.key, txs: indexes.iter().map(|i| whole.wire_tx(*i).unwrap()).collect() };
            assert_eq!(encode_block_txs(&whole.key, &refs), want);
            assert_eq!(encode(&msg), want);
            assert_eq!((block_txs_len(&refs), encoded_len(&msg)), (want.len(), want.len()));
            assert_eq!(decode(&want).unwrap(), msg);
        }
        assert!(whole.tx_ref(4).is_none());
    }

    #[test]
    fn a_wrong_transaction_under_the_right_short_id_is_caught_by_the_body_root() {
        let stored = block(vec![payment(1)], vec![]);
        let whole = relay(&stored);
        // The announcement names another transaction's short id, and the pool holds that one.
        let other = payment(2);
        let d = TxDigests::of(&other.statement, &other.proof);
        let mut compact = whole.compact();
        compact.payments = vec![short_id(&whole.key, 0, &d, other.reference_height, other.proof_suite)];
        let mut p = Partial::decode(compact).unwrap();
        p.offer_payment(&other, &d);
        assert!(p.missing().is_empty());
        assert!(p.complete().is_none());
    }

    #[test]
    fn two_pooled_transactions_under_one_short_id_count_as_missing() {
        let stored = block(vec![payment(1)], vec![]);
        let whole = relay(&stored);
        let mut p = Partial::decode(whole.compact()).unwrap();
        // Offered under the digests of the block's payment, as a short id collision would be.
        let d = whole.payment_digests[0];
        p.offer_payment(&payment(1), &d);
        p.offer_payment(&payment(1), &d);
        assert!(p.missing().is_empty(), "the same transaction twice is one candidate");
        let mut clash = payment(1);
        clash.proof[0] ^= 1;
        p.offer_payment(&clash, &d);
        assert_eq!(p.missing(), vec![0]);
        p.asked = vec![0];
        p.answer(vec![whole.wire_tx(0).unwrap()]).unwrap();
        assert!(p.complete().is_some());
    }

    #[test]
    fn short_ids_bind_the_block_and_every_part_of_the_transaction() {
        let d = TxDigests::of(b"statement", b"proof");
        let id = short_id(&[1; 64], 0, &d, 5, 1);
        assert_ne!(id, short_id(&[2; 64], 0, &d, 5, 1));
        assert_ne!(id, short_id(&[1; 64], 3, &d, 5, 1));
        assert_ne!(id, short_id(&[1; 64], 0, &TxDigests::of(b"statement", b"proof2"), 5, 1));
        assert_ne!(id, short_id(&[1; 64], 0, &TxDigests::of(b"statement2", b"proof"), 5, 1));
        assert_ne!(id, short_id(&[1; 64], 0, &d, 6, 1));
        assert_ne!(id, short_id(&[1; 64], 0, &d, 5, 2));
    }

    #[test]
    fn malformed_announcements_do_not_decode() {
        let stored = block(vec![payment(1)], vec![stake(4, StakeKind::Attestation)]);
        let whole = relay(&stored);
        let good = whole.compact();
        assert!(Partial::decode(good.clone()).is_ok());
        let tx = |index| whole.wire_tx(index).unwrap();
        let bad = [
            Compact { header: good.header[..100].to_vec(), ..good.clone() },
            Compact { seal: vec![0xFF], ..good.clone() },
            Compact { payments: vec![[0; SHORT_ID_BYTES]; MAX_BLOCK_PAYMENTS + 1], ..good.clone() },
            Compact { stake: vec![[0; SHORT_ID_BYTES]; MAX_BLOCK_STAKE_TXS + 1], ..good.clone() },
            // The rewards part must carry no transactions and be the header's.
            Compact { rewards: stored.body.clone(), ..good.clone() },
            Compact { prefilled: vec![tx(1), tx(0)], ..good.clone() },
            Compact { prefilled: vec![tx(0), tx(0)], ..good.clone() },
            Compact { prefilled: vec![WireTx { index: 2, ..tx(1) }], ..good.clone() },
            Compact { prefilled: vec![WireTx { index: 0, ..tx(1) }], ..good.clone() },
            Compact { prefilled: vec![WireTx { kind: 99, ..tx(1) }], ..good.clone() },
        ];
        for (i, c) in bad.into_iter().enumerate() {
            assert!(Partial::decode(c).is_err(), "case {i}");
        }
    }

    fn aggregated(n: u8) -> PaymentTx {
        PaymentTx { proof: vec![], proof_suite: z0_ledger::aggregate::AGGREGATED | 2, ..payment(n) }
    }

    fn section(count: u32) -> AggregateSection {
        AggregateSection { version: z0_ledger::aggregate::SECTION_VERSION, root_suite: 9, count, root_proof: vec![0xAB; 120] }
    }

    fn over_the_wire(c: Compact) -> Compact {
        match crate::wire::decode(&crate::wire::encode(&crate::p2p::Msg::CompactBlock(c))).unwrap() {
            crate::p2p::Msg::CompactBlock(c) => c,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_aggregated_block_is_rebuilt_with_its_section_and_the_same_id() {
        let stored = block_with(vec![payment(1), aggregated(2), aggregated(3)], vec![stake(4, StakeKind::VoteBatch)], Some(section(2)));
        let whole = relay(&stored);
        let compact = whole.compact();
        // The aggregated payments and the vote batch travel whole, the section with them.
        assert_eq!(compact.prefilled.iter().map(|t| t.index).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(compact.aggregate, Some(section(2)));
        let compact = over_the_wire(compact);
        let mut p = Partial::decode(compact).unwrap();
        assert_eq!(p.missing(), vec![0]);
        let tx = payment(1);
        p.offer_payment(&tx, &TxDigests::of(&tx.statement, &tx.proof));
        let rebuilt = p.complete().expect("the body root of the header");
        assert_eq!(rebuilt.body_bytes(), stored.body);
        assert_eq!(z0_ledger::block_id(&rebuilt.parent, 9, &rebuilt.body), z0_ledger::block_id(&whole.parent, 9, &whole.body));
        // Without its section, or with a section of another count, the announcement is malformed.
        let good = whole.compact();
        assert!(Partial::decode(Compact { aggregate: None, ..good.clone() }).is_err());
        assert!(Partial::decode(Compact { aggregate: Some(section(3)), ..good.clone() }).is_err());
        assert!(Partial::decode(Compact { prefilled: vec![good.prefilled[0].clone(), good.prefilled[2].clone()], ..good.clone() }).is_err());
        // A section on a block without aggregated payments.
        let plain = relay(&block(vec![payment(1)], vec![])).compact();
        assert!(Partial::decode(Compact { aggregate: Some(section(1)), ..plain }).is_err());
        // An aggregated payment is never taken from a `BlockTxs` answer.
        let mut p = Partial::decode(good.clone()).unwrap();
        p.asked = vec![0];
        assert!(p.answer(vec![WireTx { index: 0, ..whole.wire_tx(1).unwrap() }]).is_err());
        assert!(p.answer(vec![whole.wire_tx(0).unwrap()]).is_ok());
        // Another root proof under the same count: rebuilt, then caught by the body root.
        let mut other = good.clone();
        other.aggregate.as_mut().unwrap().root_proof[0] ^= 1;
        let mut p = Partial::decode(other).unwrap();
        p.offer_payment(&tx, &TxDigests::of(&tx.statement, &tx.proof));
        assert!(p.complete().is_none());
    }

    #[test]
    fn announcements_without_a_section_keep_their_format() {
        let stored = block(vec![payment(1), payment(2)], vec![stake(4, StakeKind::VoteBatch)]);
        let compact = relay(&stored).compact();
        assert_eq!(compact.aggregate, None);
        let bytes = crate::wire::encode(&crate::p2p::Msg::CompactBlock(compact.clone()));
        // The pre-aggregation layout: tag 5, then exactly the fields that existed before.
        assert_eq!(bytes[0], 5);
        let tx_len = |t: &WireTx| 4 + 1 + 4 + t.statement.len() + 4 + t.proof.len() + 8 + 2;
        let expect = 1 + 4 + compact.header.len() + 4 + compact.seal.len() + 4 + compact.rewards.len() + 4 + 8 * 2 + 4 + 8 + 4 + compact.prefilled.iter().map(tx_len).sum::<usize>();
        assert_eq!(bytes.len(), expect);
        assert_eq!(over_the_wire(compact.clone()), compact);
    }
}
