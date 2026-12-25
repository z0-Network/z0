//! Opt-in local ledger bridge tests with the original revealed native staking checker.
//! This test feature enables no node, daemon or network service.
//!
//! One lifecycle stores at most 14,520 blocks including genesis. It performs at most
//! 14,519 accepted block calls and 14,515 empty-block loop iterations, including a
//! 60-block alternate checkpoint branch. The other test uses only genesis.
#![cfg(all(unix, feature = "test-stake-native"))]

#[path = "../../z0-ledger/tests/stake_fixtures/mod.rs"]
mod fixtures;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fixtures::{auth, Bond, Coin, Input, MintRewards, Net, D1000, FEE};
use z0_core::Amount;
use z0_crypto::verify_authorization;
use z0_ledger::paths::{note_path, origin_path};
use z0_ledger::stake::stake_leaf;
use z0_ledger::{
    Accepted, BlockBody, BlockId, ChainParams, NativeStakeVerifier, Ledger,
    PaymentProofVerifier, StakeKind, StakeTx,
};
use z0_relation::{Digest64, TransportContext, MerklePath, OriginKindClaim, OriginRecord};
use z0_stake::{
    checkpoint_duty_id, encode_private_transport_attestation, AttestationStatement,
    AttestationWitness, ClaimOpening, TransportAttestationContext, EPOCH_BLOCKS,
};
use z0_wallet::stake_history::{HistoryError, HistoryTip};
use z0_wallet::stake_ledger::{sign_from_ledger, LedgerSigningError};
use z0_wallet::stake_signer::{
    RestrictedStakeSigner, SigningError, TrustedAnchorDirectory, ANCHOR_FILE_NAME,
};

const NET: Net = Net { chain: [0x31; 32], protocol: 1, tag: [0x42; 32] };
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Setup {
    root: PathBuf,
    history: PathBuf,
    anchor_directory: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let id = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("z0-stake-ledger-{}-{id}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let wallet = root.join("wallet");
        let anchor_directory = root.join("independent-anchor");
        DirBuilder::new().mode(0o700).create(&wallet).unwrap();
        DirBuilder::new().mode(0o700).create(&anchor_directory).unwrap();
        Self { history: wallet.join("history"), root, anchor_directory }
    }

    fn signer(&self, seed: u8) -> RestrictedStakeSigner {
        let trusted = TrustedAnchorDirectory::open_independently_trusted(&self.anchor_directory).unwrap();
        RestrictedStakeSigner::create_new(&self.history, &trusted, auth(seed)).unwrap()
    }

    fn anchor(&self) -> PathBuf {
        self.anchor_directory.join(ANCHOR_FILE_NAME)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct NoPayments;

impl PaymentProofVerifier for NoPayments {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("payments are disabled in this test".into())
    }
}

fn ledger(native_stake: bool) -> Ledger {
    let mut ledger = Ledger::new(
        ChainParams {
            chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag,
            anchor_window: 720, payment_window: 240,
        },
        [0; 64],
        Box::new(NoPayments),
        Box::new(MintRewards { chain: NET.chain, protocol: NET.protocol }),
    );
    if native_stake {
        ledger.set_stake_verifier(Box::new(NativeStakeVerifier)).unwrap();
    }
    ledger.set_finality_depth(Some(60)).unwrap();
    ledger
}

fn bond(seed: u8) -> Bond {
    Bond { seed, denomination: D1000, creation_epoch: 7, term: 30 }
}

struct Harness {
    ledger: Ledger,
    leaves: Vec<(Digest64, u64)>,
    accepted_blocks: u64,
    loop_blocks: u64,
}

impl Harness {
    fn new() -> Self {
        Self { ledger: ledger(true), leaves: vec![], accepted_blocks: 0, loop_blocks: 0 }
    }

    fn block(&mut self, coins: &[&Coin], stake: Vec<StakeTx>, tag: u8) -> BlockId {
        let height = self.ledger.tip_height() + 1;
        let mut header = [tag; 64];
        header[..8].copy_from_slice(&height.to_be_bytes());
        let body = BlockBody {
            header_commitment: header,
            reward_outputs: coins.iter().map(|c| c.commitment(NET.chain, NET.protocol)).collect(),
            payments: vec![],
            reward_openings: coins.iter().map(|c| c.opening.to_bytes()).collect(),
            aggregate: None,
        };
        let (id, accepted) = self.ledger.accept_block_full(self.ledger.tip_id(), body, stake.clone()).unwrap();
        assert_eq!(accepted, Accepted::Connected);
        self.accepted_blocks += 1;
        for coin in coins {
            self.leaves.push((coin.commitment(NET.chain, NET.protocol), height));
        }
        for tx in &stake {
            if let Some((commitment, _, _)) = stake_leaf(tx).unwrap() {
                self.leaves.push((commitment, height));
            }
        }
        id
    }

    fn mine_to(&mut self, target: u64) {
        assert!(target <= 14_459);
        while self.ledger.tip_height() < target {
            self.block(&[], vec![], 0xab);
            self.loop_blocks += 1;
        }
    }

    fn path(&self, commitment: Digest64, height: u64) -> MerklePath {
        let leaves: Vec<Digest64> = self.leaves.iter()
            .filter(|(_, created)| *created <= height).map(|(c, _)| *c).collect();
        let index = leaves.iter().position(|c| *c == commitment).unwrap();
        let (root, siblings) = note_path(&NET.chain, &leaves, index).unwrap();
        assert_eq!(Some(root), self.ledger.note_root_at(height));
        MerklePath::new(index as u64, siblings).unwrap()
    }

    fn create(&self, bond: &Bond, coin: &Coin, index: usize, coins: &[Coin]) -> StakeTx {
        let reference = 10_080;
        let anchor_height = self.ledger.branch_final_height(self.ledger.tip_height());
        let path = self.path(coin.commitment(NET.chain, NET.protocol), anchor_height);
        let records: Vec<Digest64> = coins.iter().map(|coin| OriginRecord::new(
            NET.chain, coin.commitment(NET.chain, NET.protocol),
            coin.note(NET.chain, NET.protocol).encoding_version(), NET.protocol,
            NET.tag, 1, OriginKindClaim::Reward,
        ).commitment()).collect();
        let (origin_root, origin_siblings) = origin_path(&NET.chain, &records, index).unwrap();
        assert_eq!(Some((2, origin_root)), self.ledger.origin_snapshot_at(reference));
        let context = self.ledger.bond_create_context(
            self.ledger.note_root_at(anchor_height).unwrap(), reference,
        ).unwrap();
        let input = Input {
            coin, leaf_index: index as u64, siblings: path.private_prover_view().siblings().to_vec(),
            origin_height: 1, origin_index: index as u64, origin_siblings,
        };
        fixtures::bond_create(&NET, bond, &[input], &context, FEE)
    }

    fn candidate(
        &self, bond: &Bond, context: &TransportAttestationContext, fresh: u8,
    ) -> (AttestationStatement, AttestationWitness) {
        let path = self.path(bond.commitment(&NET), context.epoch * EPOCH_BLOCKS);
        candidate(bond, context, path, fresh)
    }
}

fn candidate(
    bond: &Bond, context: &TransportAttestationContext, membership: MerklePath, fresh: u8,
) -> (AttestationStatement, AttestationWitness) {
    let note = bond.note(&NET);
    let secret = bond.secret();
    let duty = checkpoint_duty_id();
    let claim = z0_stake::claim_amount(
        note.denomination(), context.reward_budget, context.eligible_weight,
    ).unwrap();
    let statement = AttestationStatement {
        ended_root: None,
        chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag,
        snapshot_anchor: context.snapshot_anchor, epoch: context.epoch, duty_id: duty,
        checkpoint_id: context.checkpoint_id, denomination: note.denomination(),
        reward_budget: context.reward_budget, eligible_weight: context.eligible_weight,
        vote_nullifier: note.vote_nullifier(&secret, context.epoch, &duty).unwrap(),
        equivocation_tag: secret.equivocation_tag(
            &NET.chain, context.epoch, &duty, &context.checkpoint_id,
        ),
        session_public_key: auth(fresh).public_key(),
        claim: ClaimOpening {
            capability: fixtures::capability(NET.chain, fresh.wrapping_add(1)).to_bytes(),
            amount: claim, serial: [fresh; 32], blinding: [fresh.wrapping_add(2); 32],
        },
        voter: None,
    };
    (statement, AttestationWitness {
        ended: None,
        bond: note, stake_secret: secret, membership,
        voting_public_key: auth(bond.seed + 1).public_key(), authorization: vec![],
    })
}

#[test]
fn genesis_only_refuses_before_reserving_any_statement_context() {
    let setup = Setup::new();
    let a = bond(0x40);
    let mut signer = setup.signer(a.seed + 1);
    let ledger = ledger(false);
    let path = MerklePath::new(0, vec![[0; 64]; 32]).unwrap();
    // A self-consistent synthetic request cannot establish an attestation window in genesis.
    let context = TransportAttestationContext {
        chain_id: NET.chain, protocol_version: NET.protocol, validation_tag: NET.tag,
        snapshot_anchor: path.root(&NET.chain, &a.commitment(&NET)),
        epoch: 9, checkpoint_id: [0xc0; 64],
        reward_budget: Amount::from_atomic(D1000), eligible_weight: Amount::from_atomic(D1000),
    };
    let (statement, witness) = candidate(&a, &context, path, 0x80);
    let anchor = fs::read(setup.anchor()).unwrap();
    assert!(matches!(
        sign_from_ledger(&mut signer, &ledger, statement, witness),
        Err(LedgerSigningError::ContextUnavailable)
    ));
    assert_eq!(signer.history_tip(), HistoryTip::empty());
    assert_eq!(fs::read(setup.anchor()).unwrap(), anchor);
}

#[test]
fn local_ledger_controls_signing_context_votes_slashes_and_reorg_conflicts() {
    let setup = Setup::new();
    let (a, b) = (bond(0x40), bond(0x50));
    let mut signer = setup.signer(a.seed + 1);
    let mut h = Harness::new();
    let coins = [
        Coin::new(NET.chain, 0x20, D1000 + FEE),
        Coin::new(NET.chain, 0x21, D1000 + FEE),
    ];
    h.block(&[&coins[0], &coins[1]], vec![], 0xab);
    h.mine_to(10_080);
    h.ledger.finalize(10_020).unwrap();
    let creates = vec![h.create(&a, &coins[0], 0, &coins), h.create(&b, &coins[1], 1, &coins)];
    h.block(&[], creates, 0xab);
    h.mine_to(9 * EPOCH_BLOCKS + 59);
    let context = h.ledger.attestation_context().unwrap();
    let before = fs::read(setup.anchor()).unwrap();

    // An actual early branch position refuses the same otherwise valid request.
    let active_tip = h.ledger.tip_id();
    h.ledger.reorganize_to(h.ledger.block_at(13_018).unwrap()).unwrap();
    let (statement, witness) = h.candidate(&a, &context, 0x80);
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::ContextUnavailable)
    ));
    h.ledger.reorganize_to(active_tip).unwrap();

    for mutation in 0..9 {
        let (mut statement, witness) = h.candidate(&a, &context, 0x80);
        match mutation {
            0 => statement.chain_id[0] ^= 1,
            1 => statement.protocol_version += 1,
            2 => statement.validation_tag[0] ^= 1,
            3 => statement.epoch += 1,
            4 => statement.checkpoint_id[0] ^= 1,
            5 => statement.snapshot_anchor[0] ^= 1,
            6 => statement.reward_budget = Amount::from_atomic(statement.reward_budget.atomic() + 1),
            7 => statement.eligible_weight = Amount::from_atomic(statement.eligible_weight.atomic() + 1),
            8 => statement.duty_id[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(matches!(
            sign_from_ledger(&mut signer, &h.ledger, statement, witness),
            Err(LedgerSigningError::Signing(SigningError::InvalidInputs))
        ));
    }
    let ghost = bond(0x60);
    let (statement, witness) = candidate(
        &ghost, &context, h.path(a.commitment(&NET), 9 * EPOCH_BLOCKS), 0x80,
    );
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::BondNotRegistered)
    ));
    let (statement, mut witness) = h.candidate(&a, &context, 0x80);
    witness.stake_secret = fixtures::stake_secret(0x77);
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::InvalidOriginalWitness)
    ));
    assert_eq!(signer.history_tip(), HistoryTip::empty());
    assert_eq!(fs::read(setup.anchor()).unwrap(), before);

    let (statement, witness) = h.candidate(&a, &context, 0x80);
    let signed = sign_from_ledger(&mut signer, &h.ledger, statement, witness).unwrap();
    verify_authorization(
        &auth(a.seed + 1).public_key(), &signed.statement.authorization_context().unwrap(),
        &signed.statement.authorization_message().unwrap(), &signed.authorization,
    ).unwrap();
    let (_, mut witness) = h.candidate(&a, &context, 0x80);
    witness.authorization = signed.authorization;
    let proof = encode_private_transport_attestation(&signed.statement, &context, &witness).unwrap();
    let accepted_vote = StakeTx {
        kind: StakeKind::Attestation, statement: signed.statement.canonical_bytes().unwrap(),
        proof: proof.to_vec(), reference_height: 0, proof_suite: z0_ledger::DEFAULT_STAKE_PROOF_SUITE,
    };
    h.block(&[], vec![accepted_vote.clone()], 0xab);
    let (statement, witness) = h.candidate(&a, &context, 0x80);
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::VoteUsed)
    ));

    let mut conflicting = context.clone();
    conflicting.checkpoint_id = [0xee; 64];
    let path = h.path(a.commitment(&NET), 9 * EPOCH_BLOCKS);
    let (fork_vote, _) = fixtures::attest(
        &NET, &a, path.private_prover_view().index(), path.private_prover_view().siblings().to_vec(), &conflicting, 0x88,
    );
    h.block(&[], vec![fixtures::evidence(&accepted_vote, &fork_vote)], 0xab);
    h.mine_to(10 * EPOCH_BLOCKS + 59);
    let next_context = h.ledger.attestation_context().unwrap();
    let (statement, witness) = h.candidate(&a, &next_context, 0x90);
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::BondSlashed)
    ));

    // Reorg removes accepted votes and slashes, but the independent signing history remains.
    let fork_parent = h.ledger.block_at(9 * EPOCH_BLOCKS - 1).unwrap();
    h.ledger.reorganize_to(fork_parent).unwrap();
    h.leaves.retain(|(_, height)| *height <= 9 * EPOCH_BLOCKS - 1);
    for _ in 0..60 {
        h.block(&[], vec![], 0x5b);
        h.loop_blocks += 1;
    }
    let reorg_context = h.ledger.attestation_context().unwrap();
    assert_ne!(reorg_context.checkpoint_id, context.checkpoint_id);
    let anchored = fs::read(setup.anchor()).unwrap();
    let (statement, witness) = h.candidate(&a, &reorg_context, 0x80);
    assert!(matches!(
        sign_from_ledger(&mut signer, &h.ledger, statement, witness),
        Err(LedgerSigningError::Signing(SigningError::History(HistoryError::Conflict)))
    ));
    assert_eq!(fs::read(setup.anchor()).unwrap(), anchored);
    assert_eq!(h.accepted_blocks, 14_519);
    assert_eq!(h.loop_blocks, 14_515);
}
