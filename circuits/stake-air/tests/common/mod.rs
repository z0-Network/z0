//! Shared stake fixtures with depth-32 note-tree paths (the fixed AIR depth). Bond openings are
//! assembled byte by byte from `stake_air::layout` (cross-checked against `BondNote` in
//! `tests/layout.rs`), so tests can also build openings the native constructors refuse
//! (non-canonical k, voting key = owner key).
#![allow(dead_code)]

use stake_air::{
    attest::{challenge, encode_attestation_input, AttestFields, EndedFields},
    field::Fe,
    layout::{self, bond, hash_fields},
};
use z0_core::Amount;
use z0_crypto::{AuthorizationKey, RecipientKey};
use z0_relation::{key_binding, merkle_leaf, merkle_parent, NullifierSecret, RecipientCapability};
use z0_stake::{checkpoint_duty_id, claim_amount, AttestationStatement, ClaimOpening, TransportAttestationContext, DENOMINATIONS, EPOCH_BLOCKS};
use zeroize::Zeroizing;

pub const CHAIN: [u8; 32] = [0x5a; 32];
pub const TAG: [u8; 32] = [0x7a; 32];
pub const PROTOCOL: u32 = 1;
pub const COIN: u64 = 100_000_000;
pub const ACTIVATION: u64 = 22;
pub const UNLOCK: u64 = 52;
pub const ATTEST_EPOCH: u64 = 30;
pub const BUDGET: u64 = 6_912 * COIN;
pub const ELIGIBLE: u64 = 123_456 * COIN;
pub const DEPTH: usize = 32;
pub const _EPOCH: u64 = EPOCH_BLOCKS;

/// Peak resident memory of this process (the VmHWM line), for size reports.
pub fn peak_rss() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines().find(|l| l.starts_with("VmHWM")).unwrap_or("VmHWM unknown").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Queries, estimator bits of the key and widths of the round 0 commitments of a proof, for size
/// reports.
#[cfg(feature = "pqzk")]
pub fn bits(
    vk: &openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<payment_air::SC>,
    proof: &openvm_stark_backend::proof::Proof<payment_air::SC>,
) -> String {
    use openvm_stark_backend::soundness::pq::{PqEstimate, PqTarget};
    let e = PqEstimate::estimate_for_vk(vk, openvm_stark_sdk::config::pq::p24_hash_spec(), PqTarget::QROM_128);
    let q: Vec<usize> = vk.inner.params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let widths: Vec<usize> = proof.whir_proof.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect();
    format!(
        "queries {q:?}, final 2^{}, {:?}, rbr {:.2}, security {:.2}, target met {}, widths {widths:?}",
        vk.inner.params.log_final_poly_len(),
        vk.inner.params.whir.proximity,
        e.rbr_bits,
        e.security_bits,
        e.meets_target()
    )
}

#[cfg(not(feature = "pqzk"))]
pub fn bits<V, P>(_: &V, _: &P) -> String {
    String::new()
}

/// The preprocessed trace of each AIR; asserts that at least one AIR has one.
pub fn preprocessed(airs: &[openvm_stark_backend::AirRef<payment_air::SC>]) -> Vec<Option<Vec<payment_air::F>>> {
    let t: Vec<_> = airs
        .iter()
        .map(|a| openvm_stark_backend::p3_air::BaseAir::<payment_air::F>::preprocessed_trace(a.as_ref()).map(|t| t.values))
        .collect();
    assert!(t.iter().any(Option::is_some), "no preprocessed trace");
    t
}

/// Wire bytes of a valid proof changed at `n` places spread over the encoding (one bit each),
/// truncated by one byte, and extended by one byte.
pub fn changed_wire(bytes: &[u8], n: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let mut b = bytes.to_vec();
            let at = 4 + i * (b.len() - 5) / (n - 1);
            b[at] ^= 1 << (i % 8);
            b
        })
        .collect();
    out.push(bytes[..bytes.len() - 1].to_vec());
    let mut longer = bytes.to_vec();
    longer.push(0);
    out.push(longer);
    out
}

/// The note version of this test run: `STAKE_NOTE=3` runs the bond creation and exit suites
/// with version 3 notes (every capability the fixtures build is then a version 3 capability, so
/// every note is a version 3 note), anything else with version 2.
pub fn note_version() -> u16 {
    match std::env::var("STAKE_NOTE").as_deref() {
        Ok("3") => 3,
        _ => 2,
    }
}

/// Stake statement v3 (open-ended bonds) rides with note version 3: attestations name the ended
/// set, creations have term 0 and bonds the unlock `u64::MAX`.
pub fn open_bonds() -> bool {
    note_version() == 3
}

/// The unlock of this run's standard bond: [`UNLOCK`], or none (open-ended) under note version 3.
pub fn standard_unlock() -> u64 {
    if open_bonds() {
        z0_stake::OPEN_UNLOCK_EPOCH
    } else {
        UNLOCK
    }
}

/// The ended set of the v3 fixtures: three other bonds' end tags.
pub fn ended_set() -> z0_stake::EndedSet {
    let tags: Vec<[u8; 64]> = (1u8..=3).map(|i| hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, &k_bytes(0x60 + i)])).collect();
    z0_stake::EndedSet::from_tags(tags.iter())
}

/// The ended-set witness fields of the bond with stake secret `k` in `set` (`None`: ended).
pub fn ended_fields(set: &z0_stake::EndedSet, k: &[u8; 32]) -> Option<EndedFields> {
    let tag = hash_fields(layout::EXIT_TAG_DOMAIN, &[&CHAIN, k]);
    let w = set.witness(&CHAIN, &tag)?;
    let view = w.path.private_prover_view();
    Some(EndedFields { low: w.low, high: w.high, index: view.index(), siblings: view.siblings().to_vec() })
}

fn heights(main: bool) -> z0_stake::StakeParams {
    let p = if main { z0_stake::StakeParams::from_emission(z0_core::EmissionParams::main()) } else { z0_stake::StakeParams::DEV };
    p.with_note_version(note_version())
}

fn main_heights() -> bool {
    std::env::var("STAKE_PARAMS").as_deref() == Ok("main")
}

/// The relation parameters of this test run: `STAKE_PARAMS=main` runs the differential suites
/// under the mainnet profile (2880-block epoch, 20,160-block maturity), anything else under the
/// dev's (1440 / 10,080). The fixtures derive every height from them. The note version is
/// [`note_version`].
pub fn stake_params() -> z0_stake::StakeParams {
    heights(main_heights())
}

/// The parameters of the other profile than this run's, with the same note version
/// (cross-profile refusals).
pub fn other_params() -> z0_stake::StakeParams {
    heights(!main_heights())
}

/// This run's heights with the other note version (cross-version refusals).
pub fn other_note_params() -> z0_stake::StakeParams {
    stake_params().with_note_version(5 - note_version())
}

pub fn auth(seed: u8) -> AuthorizationKey {
    AuthorizationKey::from_backup_seed(Zeroizing::new([seed; 32])).unwrap()
}
pub fn kem(seed: u8) -> RecipientKey {
    RecipientKey::from_backup_seed(Zeroizing::new([seed; 64])).unwrap()
}
pub fn nf(seed: u8) -> NullifierSecret {
    NullifierSecret::from_bytes([seed; 32])
}
thread_local! {
    static D2: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with [`capability`] making d2-bound version 3 capabilities (the binding of a
/// `pa2-d2...` payment suite): the twin fixtures of the d2 creation program. Note version 3 only.
pub fn with_d2<T>(f: impl FnOnce() -> T) -> T {
    assert_eq!(note_version(), 3, "the d2 binding is a version 3 capability's");
    D2.with(|d| d.set(true));
    let out = f();
    D2.with(|d| d.set(false));
    out
}

pub fn capability(owner: &AuthorizationKey, recipient: &RecipientKey, secret: &NullifierSecret) -> RecipientCapability {
    if note_version() == 3 {
        // The owner binding the stake programs prove for an owner key: the v1 binding, or the
        // d2 binding inside `with_d2`.
        let binding = if D2.with(|d| d.get()) { payment_air::mldsa::D2Key::from_pk(&owner.public_key()).binding() } else { key_binding(&owner.public_key()).unwrap() };
        return RecipientCapability::new_v3(CHAIN, binding, &recipient.public_key(), secret).unwrap();
    }
    RecipientCapability::new(CHAIN, &owner.public_key(), &recipient.public_key(), secret).unwrap()
}
/// Canonical stake secret bytes from a seed (as the stake-dev fixtures: first byte 0x01).
pub fn k_bytes(seed: u8) -> [u8; 32] {
    let mut b = [seed; 32];
    b[0] = 0x01;
    b
}

/// The hidden fields of a bond opening.
#[derive(Clone)]
pub struct BondBytes {
    pub chain: [u8; 32],
    pub creation_version: u32,
    pub denomination: Amount,
    pub owner_binding: [u8; 64],
    pub nf_binding: [u8; 64],
    pub voting_binding: [u8; 64],
    pub stake_binding: [u8; 64],
    pub activation: u64,
    pub unlock: u64,
    pub serial: [u8; 32],
    pub blinding: [u8; 32],
}

impl BondBytes {
    /// Owner `auth(0x10)`, voting `auth(0x11)`, nullifier secret `nf(0x12)`, stake secret `k`.
    pub fn standard(k: &[u8; 32], seed: u8) -> Self {
        Self {
            chain: CHAIN,
            creation_version: PROTOCOL,
            denomination: DENOMINATIONS[0],
            owner_binding: key_binding(&auth(0x10).public_key()).unwrap(),
            nf_binding: hash_fields(layout::BOND_SECRET_BINDING_DOMAIN, &[&CHAIN, &[0x12; 32]]),
            voting_binding: key_binding(&auth(0x11).public_key()).unwrap(),
            stake_binding: hash_fields(layout::STAKE_SECRET_BINDING_DOMAIN, &[&CHAIN, k]),
            activation: ACTIVATION,
            unlock: standard_unlock(),
            serial: [seed; 32],
            blinding: [seed.wrapping_add(1); 32],
        }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut o = vec![];
        let f = layout::frame;
        f(&mut o, bond::DOMAIN);
        f(&mut o, &bond::VERSION.to_be_bytes());
        f(&mut o, &self.chain);
        f(&mut o, &self.creation_version.to_be_bytes());
        f(&mut o, &[0u8; 32]);
        f(&mut o, &self.denomination.atomic().to_be_bytes());
        f(&mut o, &self.owner_binding);
        f(&mut o, &self.nf_binding);
        f(&mut o, &self.voting_binding);
        f(&mut o, &self.stake_binding);
        f(&mut o, &self.activation.to_be_bytes());
        f(&mut o, &self.unlock.to_be_bytes());
        f(&mut o, &self.serial);
        f(&mut o, &self.blinding);
        assert_eq!(o.len(), bond::LEN);
        o
    }
    pub fn commitment(&self) -> [u8; 64] {
        hash_fields(layout::BOND_COMMITMENT_DOMAIN, &[&self.bytes()])
    }
}

/// A depth-32 note tree holding `leaf_commitment` at `index` (other positions: deterministic
/// filler digests). Returns (root, siblings).
pub fn tree32(chain: &[u8; 32], commitment: &[u8; 64], index: u64, filler: u8) -> ([u8; 64], Vec<[u8; 64]>) {
    let mut cur = merkle_leaf(chain, commitment);
    let mut sibs = vec![];
    for l in 0..DEPTH {
        let mut s = [filler; 64];
        s[0] = l as u8;
        let s = merkle_leaf(chain, &s);
        sibs.push(s);
        cur = if (index >> l) & 1 == 1 { merkle_parent(chain, &s, &cur) } else { merkle_parent(chain, &cur, &s) };
    }
    (cur, sibs)
}

pub fn vote_nullifier(k: &[u8; 32], epoch: u64) -> [u8; 64] {
    vote_nullifier_for(k, epoch, &checkpoint_duty_id())
}

pub fn vote_nullifier_for(k: &[u8; 32], epoch: u64, duty: &[u8; 32]) -> [u8; 64] {
    hash_fields(layout::VOTE_NULLIFIER_DOMAIN, &[&CHAIN, k, &epoch.to_be_bytes(), duty])
}

/// `t = (H_wide(mask, chain, k, epoch, duty) + c*k) mod p` (k may be non-canonical: reduced).
pub fn equivocation_tag(k: &[u8; 32], epoch: u64, checkpoint: &[u8; 64]) -> [u8; 32] {
    equivocation_tag_for(k, epoch, &checkpoint_duty_id(), checkpoint)
}

pub fn equivocation_tag_for(k: &[u8; 32], epoch: u64, duty: &[u8; 32], checkpoint: &[u8; 64]) -> [u8; 32] {
    let duty = *duty;
    let a = Fe::from_wide(&hash_fields(layout::MASK_DOMAIN, &[&CHAIN, k, &epoch.to_be_bytes(), &duty]));
    let mut wide = [0u8; 64];
    wide[32..].copy_from_slice(k);
    let kf = Fe::from_wide(&wide);
    let c = Fe::from_canonical_bytes(&challenge(&CHAIN, epoch, &duty, checkpoint)).unwrap();
    a.add(c.mul(kf)).to_bytes()
}

/// One attestation fixture: the native statement, the fields, the expected context
/// and the voting key's seed (for re-signing after an edit).
#[derive(Clone)]
pub struct Attest {
    pub st: AttestationStatement,
    pub f: AttestFields,
    pub ctx: TransportAttestationContext,
    pub signer: u8,
}

pub struct AttestSpec {
    pub epoch: u64,
    pub checkpoint: [u8; 64],
    pub k: [u8; 32],
    pub bond: BondBytes,
    pub index: u64,
    pub fresh: u8,
    pub signer: u8,
    /// `checkpoint_duty_id()` or `session_key_duty_id(q)` (a registration).
    pub duty: [u8; 32],
}

impl Default for AttestSpec {
    fn default() -> Self {
        let k = k_bytes(0x13);
        Self {
            epoch: ATTEST_EPOCH,
            checkpoint: [0xC0; 64],
            k,
            bond: BondBytes::standard(&k, 0x40),
            index: 0x2345_6789,
            fresh: 0x80,
            signer: 0x11,
            duty: checkpoint_duty_id(),
        }
    }
}

pub fn claim_capability(seed: u8) -> RecipientCapability {
    capability(&auth(seed), &kem(seed), &nf(seed))
}

pub fn attest(spec: &AttestSpec) -> Attest {
    let (anchor, sibs) = tree32(&CHAIN, &spec.bond.commitment(), spec.index, 0x33);
    let amount = claim_amount(spec.bond.denomination, Amount::from_atomic(BUDGET), Amount::from_atomic(ELIGIBLE)).unwrap();
    // Stake statement v3 under note version 3: the ended-set root and the bond's witness.
    let set = ended_set();
    let st = AttestationStatement {
        ended_root: open_bonds().then(|| set.root(&CHAIN)),
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        snapshot_anchor: anchor,
        epoch: spec.epoch,
        duty_id: spec.duty,
        checkpoint_id: spec.checkpoint,
        denomination: spec.bond.denomination,
        reward_budget: Amount::from_atomic(BUDGET),
        eligible_weight: Amount::from_atomic(ELIGIBLE),
        vote_nullifier: vote_nullifier_for(&spec.k, spec.epoch, &spec.duty),
        equivocation_tag: equivocation_tag_for(&spec.k, spec.epoch, &spec.duty, &spec.checkpoint),
        session_public_key: auth(spec.fresh).public_key(),
        claim: ClaimOpening {
            capability: claim_capability(spec.fresh.wrapping_add(1)).to_bytes(),
            amount,
            serial: [spec.fresh; 32],
            blinding: [spec.fresh.wrapping_add(2); 32],
        },
        voter: None,
    };
    let ctx = TransportAttestationContext {
        chain_id: CHAIN,
        protocol_version: PROTOCOL,
        validation_tag: TAG,
        snapshot_anchor: anchor,
        epoch: spec.epoch,
        checkpoint_id: spec.checkpoint,
        reward_budget: Amount::from_atomic(BUDGET),
        eligible_weight: Amount::from_atomic(ELIGIBLE),
    };
    let f = AttestFields {
        statement: vec![],
        context: ctx.clone(),
        bond: spec.bond.bytes(),
        k: spec.k,
        index: spec.index,
        siblings: sibs,
        pk: auth(spec.signer).public_key(),
        sig: vec![],
        ended: if open_bonds() { ended_fields(&set, &spec.k) } else { None },
    };
    let mut a = Attest { st, f, ctx, signer: spec.signer };
    a.resign();
    a
}

impl Attest {
    /// Re-encode the statement and sign it with the voting key (after an edit of `st`).
    pub fn resign(&mut self) {
        self.f.statement = self.st.canonical_bytes().unwrap();
        let key = auth(self.signer);
        self.f.sig = key.sign(&self.st.authorization_context().unwrap(), &self.st.authorization_message().unwrap()).unwrap();
    }
    pub fn bytes(&self) -> Vec<u8> {
        encode_attestation_input(&self.f)
    }
}
