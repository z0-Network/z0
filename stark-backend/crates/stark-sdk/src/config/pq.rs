//! z0 fork, feature `pq128`: post-quantum configurations (ZK milestone 2).
//!
//! Two configuration
//! families, both over the BabyBear base field and generic in the extension field:
//!
//! * [`BabyBearPoseidon2W24Config`] (inner layers: app, leaf, internal). Merkle hash and transcript
//!   are Poseidon2-BabyBear-24 sponges with rate 8 and capacity 16 (496 bits); digests are 16
//!   elements (496 bits). Leaves are hashed with a padding-free overwrite sponge (zero IV, as
//!   upstream); internal nodes with the same sponge over `left || right` and a domain tag in the
//!   last capacity element.
//! * [`BabyBearSha3Config`] (root / natively verified layer). Merkle hash SHA3-512 with leaf/node
//!   domain separation; Fiat-Shamir transcript built on SHAKE256 ([`Shake256Transcript`]).
//!
//! Extension fields: [`Ef10`] = BabyBear\[X\]/(X^10 - 11) (M-QROM target) and [`Ef6`] =
//! BabyBear\[X\]/(X^6 - 22) (classical M-ROM alternative, never a PQ claim). Both need the
//! vendored `p3-baby-bear`/`p3-monty-31` with feature `z0-pq-ext` (patched in the workspace).
//!
//! Parameter presets ([`pq_app_params`], [`pq_root_params`], ...) are derived from the target with
//! zero grinding and checked by the PQ estimator ([`openvm_stark_backend::soundness::pq`]); they
//! refuse to build below target. [`PqVerifier`] verifies only under a pinned, checked parameter
//! set.

use std::{
    io::{self, Read, Write},
    marker::PhantomData,
};

#[cfg(feature = "packed-proof")]
use openvm_stark_backend::{
    codec::{decode_packed31, encode_packed31, WIRE_FLAG_PACKED31},
    p3_field::BasedVectorSpace,
};
use openvm_stark_backend::{
    codec::{
        decode_extension_field32, decode_prime_field32, encode_extension_field32,
        encode_prime_field32, DecodableConfig, EncodableConfig,
    },
    hasher::MerkleHasher,
    interaction::LogUpSecurityParameters,
    keygen::types::MultiStarkVerifyingKey,
    p3_field::{
        extension::BinomialExtensionField, ExtensionField, PrimeCharacteristicRing, PrimeField32,
        TwoAdicField,
    },
    proof::Proof,
    prover::{Coordinator, CpuColMajorBackend, ReferenceDevice},
    soundness::{
        pq::{PqBelowTarget, PqEstimate, PqHashSpec, PqTarget, PqWorkload},
        GapBound,
    },
    transcript::duplex_sponge,
    verifier::{verify, VerifierError},
    FiatShamirTranscript, StarkEngine, StarkProtocolConfig, SystemParams, WhirProximityStrategy,
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use serde::{Deserialize, Serialize};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest as _, Sha3_256, Sha3_512, Shake256,
};

pub type F = BabyBear;
/// BabyBear^10 = BabyBear\[X\]/(X^10 - 11), ~309.1 bits. M-QROM target field.
pub type Ef10 = BinomialExtensionField<BabyBear, 10>;
/// BabyBear^6 = BabyBear\[X\]/(X^6 - 22), ~185.4 bits. Classical M-ROM alternative only.
pub type Ef6 = BinomialExtensionField<BabyBear, 6>;

// =============================================================================================
// Inner hash: Poseidon2-BabyBear-24, rate 8, capacity 16, 16-element digests
// =============================================================================================

/// Poseidon2 permutation width.
pub const P24_WIDTH: usize = 24;
/// Sponge rate (elements absorbed per permutation).
pub const P24_RATE: usize = 8;
/// Sponge capacity in elements (`16 * log2(p) ~ 496` bits).
pub const P24_CAPACITY: usize = P24_WIDTH - P24_RATE;
/// Digest length in elements (`16 * log2(p) ~ 496` bits).
pub const P24_DIGEST_SIZE: usize = 16;

pub use openvm_stark_backend::hasher_p24::{
    p24_merkle_hasher, P24Digest, P24MerkleHasher, P24Sponge, P24SpongeCompress, Perm24,
};

/// Fiat-Shamir transcript of the inner configuration: upstream duplex sponge (overwrite mode) over
/// Poseidon2-BabyBear-24, rate 8, capacity 16.
pub type P24DuplexSponge = duplex_sponge::DuplexSponge<F, Perm24, P24_WIDTH, P24_RATE>;
pub type P24DuplexSpongeRecorder =
    duplex_sponge::DuplexSpongeRecorder<F, Perm24, P24_WIDTH, P24_RATE>;
pub type P24DuplexSpongeValidator =
    duplex_sponge::DuplexSpongeValidator<F, Perm24, P24_WIDTH, P24_RATE>;

pub fn p24_perm() -> Perm24 {
    default_babybear_poseidon2_24()
}

pub fn p24_duplex_sponge() -> P24DuplexSponge {
    P24DuplexSponge::from(p24_perm())
}

pub fn p24_hash_spec() -> PqHashSpec {
    let bits = (F::ORDER_U32 as f64).log2();
    PqHashSpec {
        merkle_hash: "poseidon2-babybear-24/r8c16/d16".into(),
        merkle_digest_bits: P24_DIGEST_SIZE as f64 * bits,
        transcript: "poseidon2-babybear-24-duplex/r8c16".into(),
        transcript_capacity_bits: P24_CAPACITY as f64 * bits,
    }
}

/// Number of base-field salt coefficients in each experimental PQ hiding Merkle query group.
///
/// Ten BabyBear coefficients hold about 309 bits. Every salt of a proof expands from one 256-bit
/// seed (ChaCha12), so the salts carry at most 256 bits of entropy whatever their width; ten keep
/// all of it per query group. See design-compress.md, salts.
#[cfg(feature = "hiding-merkle")]
pub const PQ_MERKLE_SALT_ELEMS: usize = 10;

/// Inner-layer PQ configuration: BabyBear, extension `EF`, Poseidon2-BabyBear-24 hashes.
#[derive(Clone, Debug)]
pub struct BabyBearPoseidon2W24Config<EF> {
    params: SystemParams,
    hasher: P24MerkleHasher,
    _ef: PhantomData<fn() -> EF>,
}

impl<EF> BabyBearPoseidon2W24Config<EF> {
    pub fn default_from_params(params: SystemParams) -> Self {
        Self {
            params,
            hasher: p24_merkle_hasher(),
            _ef: PhantomData,
        }
    }
}

impl<EF> StarkProtocolConfig for BabyBearPoseidon2W24Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    type F = F;
    type EF = EF;
    type Digest = P24Digest;
    type Hasher = P24MerkleHasher;

    #[cfg(feature = "hiding-merkle")]
    const MERKLE_SALT_ELEMS: usize = PQ_MERKLE_SALT_ELEMS;

    fn params(&self) -> &SystemParams {
        &self.params
    }

    fn hasher(&self) -> &Self::Hasher {
        &self.hasher
    }
}

impl<EF> EncodableConfig for BabyBearPoseidon2W24Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn encode_base_field<W: Write>(val: &F, writer: &mut W) -> io::Result<()> {
        encode_prime_field32(val, writer)
    }

    fn encode_extension_field<W: Write>(val: &EF, writer: &mut W) -> io::Result<()> {
        encode_extension_field32::<F, _, _>(val, writer)
    }

    fn encode_digest<W: Write>(digest: &P24Digest, writer: &mut W) -> io::Result<()> {
        for val in digest {
            encode_prime_field32(val, writer)?;
        }
        Ok(())
    }

    #[cfg(feature = "packed-proof")]
    const ENCODE_WIRE_FLAGS: u32 = WIRE_FLAG_PACKED31;

    #[cfg(feature = "packed-proof")]
    fn encode_base_field_iter<'a, W: Write>(
        iter: impl Iterator<Item = &'a F>,
        writer: &mut W,
    ) -> io::Result<()> {
        encode_packed31(iter.map(|v| v.as_canonical_u32()), writer)
    }

    #[cfg(feature = "packed-proof")]
    fn encode_extension_field_iter<'a, W: Write>(
        iter: impl Iterator<Item = &'a EF>,
        writer: &mut W,
    ) -> io::Result<()>
    where
        EF: 'a,
    {
        let coeffs = iter.flat_map(|v| {
            let c: &[F] = v.as_basis_coefficients_slice();
            c.iter().map(|x| x.as_canonical_u32())
        });
        encode_packed31(coeffs, writer)
    }

    #[cfg(feature = "packed-proof")]
    fn encode_digest_iter<'a, W: Write>(
        iter: impl Iterator<Item = &'a P24Digest>,
        writer: &mut W,
    ) -> io::Result<()> {
        encode_packed31(iter.flat_map(|d| d.iter().map(|x| x.as_canonical_u32())), writer)
    }
}

#[cfg(feature = "packed-proof")]
fn decode_packed_elems<R: Read>(reader: &mut R, n: usize, per: usize) -> io::Result<Vec<F>> {
    openvm_stark_backend::codec::count_vecs(1)?;
    let len = n.checked_mul(per).ok_or_else(|| io::Error::other("packed length overflow"))?;
    Ok(decode_packed31(reader, len, F::ORDER_U32)?.into_iter().map(F::from_u32).collect())
}

impl<EF> DecodableConfig for BabyBearPoseidon2W24Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn decode_base_field<R: Read>(reader: &mut R) -> io::Result<F> {
        decode_prime_field32(reader)
    }

    fn decode_extension_field<R: Read>(reader: &mut R) -> io::Result<EF> {
        decode_extension_field32::<F, _, _>(reader)
    }

    fn decode_digest<R: Read>(reader: &mut R) -> io::Result<P24Digest> {
        let mut result = P24Digest::default();
        for val in &mut result {
            *val = decode_prime_field32(reader)?;
        }
        Ok(result)
    }

    #[cfg(feature = "packed-proof")]
    const DECODE_WIRE_FLAGS: u32 = WIRE_FLAG_PACKED31;

    #[cfg(feature = "packed-proof")]
    fn decode_base_field_n<R: Read>(reader: &mut R, n: usize) -> io::Result<Vec<F>> {
        decode_packed_elems(reader, n, 1)
    }

    #[cfg(feature = "packed-proof")]
    fn decode_extension_field_n<R: Read>(reader: &mut R, n: usize) -> io::Result<Vec<EF>> {
        let d = <EF as BasedVectorSpace<F>>::DIMENSION;
        decode_packed_elems(reader, n, d)?
            .chunks_exact(d)
            .map(|c| {
                EF::from_basis_coefficients_slice(c)
                    .ok_or_else(|| io::Error::other("from_basis_coefficients_slice failed"))
            })
            .collect()
    }

    #[cfg(feature = "packed-proof")]
    fn decode_digest_n<R: Read>(reader: &mut R, n: usize) -> io::Result<Vec<P24Digest>> {
        let width = P24Digest::default().len();
        let elems = decode_packed_elems(reader, n, width)?;
        Ok(elems.chunks_exact(width).map(|c| c.try_into().expect("chunk length")).collect())
    }
}

// =============================================================================================
// Root hash: SHA3-512 Merkle tree, SHAKE256 transcript
// =============================================================================================

/// SHA3-512 digest as eight little-endian 64-bit words (512 bits).
pub type Sha3Digest = [u64; 8];

const SHA3_LEAF_TAG: u8 = 0x00;
const SHA3_NODE_TAG: u8 = 0x01;

fn sha3_512_words(h: Sha3_512) -> Sha3Digest {
    let out = h.finalize();
    let mut d = [0u64; 8];
    for (w, chunk) in d.iter_mut().zip(out.chunks_exact(8)) {
        *w = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    d
}

fn digest_bytes(d: &Sha3Digest) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (chunk, w) in out.chunks_exact_mut(8).zip(d) {
        chunk.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// SHA3-512 Merkle hasher. Leaf: `SHA3-512(0x00 || le32(canonical(v_0)) || ...)`; node:
/// `SHA3-512(0x01 || left || right)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sha3MerkleHasher;

impl MerkleHasher for Sha3MerkleHasher {
    type F = F;
    type Digest = Sha3Digest;

    fn hash_slice(&self, vals: &[F]) -> Sha3Digest {
        let mut h = Sha3_512::new();
        sha3::Digest::update(&mut h, [SHA3_LEAF_TAG]);
        for v in vals {
            sha3::Digest::update(&mut h, v.as_canonical_u32().to_le_bytes());
        }
        sha3_512_words(h)
    }

    fn compress(&self, left: Sha3Digest, right: Sha3Digest) -> Sha3Digest {
        let mut h = Sha3_512::new();
        sha3::Digest::update(&mut h, [SHA3_NODE_TAG]);
        sha3::Digest::update(&mut h, digest_bytes(&left));
        sha3::Digest::update(&mut h, digest_bytes(&right));
        sha3_512_words(h)
    }
}

/// SHAKE256 Fiat-Shamir transcript.
///
/// The absorbed string is a prefix-free framing of the protocol messages: `0x01 || le32(x)` per
/// observed field element, `0x02 || 64 bytes` per observed digest, preceded by the domain string
/// [`Shake256Transcript::DOMAIN`]. A challenge is read from the SHAKE256 output stream of the
/// whole absorbed string; consecutive samples with no observation in between continue the same
/// stream; the first observation after a sample appends `0x03` (squeeze marker), so every
/// challenge is a function of the full transcript prefix. Field elements are sampled exactly
/// uniformly by rejection: 4 output bytes, top bit cleared, accepted iff `< p`.
#[derive(Clone)]
pub struct Shake256Transcript {
    absorb: Shake256,
    reader: Option<<Shake256 as ExtendableOutput>::Reader>,
}

impl Shake256Transcript {
    pub const DOMAIN: &'static [u8] = b"z0-zk-swirl/shake256-transcript/v1";
    const OBSERVE_TAG: u8 = 0x01;
    const COMMIT_TAG: u8 = 0x02;
    const SQUEEZE_TAG: u8 = 0x03;

    pub fn new() -> Self {
        Self::with_domain(Self::DOMAIN)
    }

    fn with_domain(domain: &[u8]) -> Self {
        let mut absorb = Shake256::default();
        absorb.update(domain);
        Self {
            absorb,
            reader: None,
        }
    }

    fn before_absorb(&mut self) {
        if self.reader.take().is_some() {
            self.absorb.update(&[Self::SQUEEZE_TAG]);
        }
    }
}

impl Default for Shake256Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Shake256Transcript {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Shake256Transcript")
            .field("squeezing", &self.reader.is_some())
            .finish()
    }
}

impl<SC> FiatShamirTranscript<SC> for Shake256Transcript
where
    SC: StarkProtocolConfig<F = F, Digest = Sha3Digest>,
{
    fn observe(&mut self, value: F) {
        self.before_absorb();
        self.absorb.update(&[Self::OBSERVE_TAG]);
        self.absorb.update(&value.as_canonical_u32().to_le_bytes());
    }

    fn sample(&mut self) -> F {
        let reader = self
            .reader
            .get_or_insert_with(|| self.absorb.clone().finalize_xof());
        loop {
            let mut buf = [0u8; 4];
            XofReader::read(reader, &mut buf);
            let x = u32::from_le_bytes(buf) & 0x7fff_ffff;
            if x < F::ORDER_U32 {
                return F::from_u32(x);
            }
        }
    }

    fn observe_commit(&mut self, digest: Sha3Digest) {
        self.before_absorb();
        self.absorb.update(&[Self::COMMIT_TAG]);
        self.absorb.update(&digest_bytes(&digest));
    }
}

pub fn sha3_hash_spec() -> PqHashSpec {
    PqHashSpec {
        merkle_hash: "sha3-512".into(),
        merkle_digest_bits: 512.0,
        transcript: "shake256".into(),
        transcript_capacity_bits: 512.0,
    }
}

/// Root-layer PQ configuration: BabyBear, extension `EF`, SHA3-512 Merkle, SHAKE256 transcript.
#[derive(Clone, Debug)]
pub struct BabyBearSha3Config<EF> {
    params: SystemParams,
    hasher: Sha3MerkleHasher,
    _ef: PhantomData<fn() -> EF>,
}

impl<EF> BabyBearSha3Config<EF> {
    pub fn default_from_params(params: SystemParams) -> Self {
        Self {
            params,
            hasher: Sha3MerkleHasher,
            _ef: PhantomData,
        }
    }
}

impl<EF> StarkProtocolConfig for BabyBearSha3Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    type F = F;
    type EF = EF;
    type Digest = Sha3Digest;
    type Hasher = Sha3MerkleHasher;

    #[cfg(feature = "hiding-merkle")]
    const MERKLE_SALT_ELEMS: usize = PQ_MERKLE_SALT_ELEMS;

    fn params(&self) -> &SystemParams {
        &self.params
    }

    fn hasher(&self) -> &Self::Hasher {
        &self.hasher
    }
}

impl<EF> EncodableConfig for BabyBearSha3Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn encode_base_field<W: Write>(val: &F, writer: &mut W) -> io::Result<()> {
        encode_prime_field32(val, writer)
    }

    fn encode_extension_field<W: Write>(val: &EF, writer: &mut W) -> io::Result<()> {
        encode_extension_field32::<F, _, _>(val, writer)
    }

    fn encode_digest<W: Write>(digest: &Sha3Digest, writer: &mut W) -> io::Result<()> {
        writer.write_all(&digest_bytes(digest))
    }
}

impl<EF> DecodableConfig for BabyBearSha3Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn decode_base_field<R: Read>(reader: &mut R) -> io::Result<F> {
        decode_prime_field32(reader)
    }

    fn decode_extension_field<R: Read>(reader: &mut R) -> io::Result<EF> {
        decode_extension_field32::<F, _, _>(reader)
    }

    fn decode_digest<R: Read>(reader: &mut R) -> io::Result<Sha3Digest> {
        let mut bytes = [0u8; 64];
        reader.read_exact(&mut bytes)?;
        let mut d = [0u64; 8];
        for (w, chunk) in d.iter_mut().zip(bytes.chunks_exact(8)) {
            *w = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Ok(d)
    }
}

// =============================================================================================
// Config families and engines
// =============================================================================================

// ---------------------------------------------------------------------------------------------
// z0 fork, M5 EXPERIMENTAL root profile (plan 13.14, [CR] P-2): SHAKE256 Merkle tree with
// 52-byte (416-bit) digests and the SHAKE256 transcript under its own domain. Not for mainnet
// until the cryptographer confirms P-2; `PqVerifier::new` refuses it (see `PqParamSet`).
// ---------------------------------------------------------------------------------------------

/// 52-byte (416-bit) digest as thirteen little-endian 32-bit words.
pub type Shake52Digest = [u32; 13];

const SHAKE52_LEAF_TAG: u8 = 0x10;
const SHAKE52_NODE_TAG: u8 = 0x11;

fn shake52_words(h: Shake256) -> Shake52Digest {
    let mut out = [0u8; 52];
    XofReader::read(&mut h.finalize_xof(), &mut out);
    let mut d = [0u32; 13];
    for (w, chunk) in d.iter_mut().zip(out.chunks_exact(4)) {
        *w = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    d
}

fn shake52_bytes(d: &Shake52Digest) -> [u8; 52] {
    let mut out = [0u8; 52];
    for (chunk, w) in out.chunks_exact_mut(4).zip(d) {
        chunk.copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// SHAKE256 Merkle hasher with 52-byte outputs. Leaf: `SHAKE256(0x10 || le32(canonical(v_0)) ||
/// ...)`; node: `SHAKE256(0x11 || left || right)`, each truncated to 52 bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct Shake52MerkleHasher;

impl MerkleHasher for Shake52MerkleHasher {
    type F = F;
    type Digest = Shake52Digest;

    fn hash_slice(&self, vals: &[F]) -> Shake52Digest {
        let mut h = Shake256::default();
        h.update(&[SHAKE52_LEAF_TAG]);
        for v in vals {
            h.update(&v.as_canonical_u32().to_le_bytes());
        }
        shake52_words(h)
    }

    fn compress(&self, left: Shake52Digest, right: Shake52Digest) -> Shake52Digest {
        let mut h = Shake256::default();
        h.update(&[SHAKE52_NODE_TAG]);
        h.update(&shake52_bytes(&left));
        h.update(&shake52_bytes(&right));
        shake52_words(h)
    }
}

/// SHAKE256 transcript of the d52 profile: the framing of [`Shake256Transcript`] under its own
/// domain string, with 52-byte digests after the commit tag.
#[derive(Clone, Debug, Default)]
pub struct Shake256D52Transcript(Shake256Transcript);

impl Shake256D52Transcript {
    pub const DOMAIN: &'static [u8] = b"z0-zk-swirl/shake256-transcript/v1/d52";

    pub fn new() -> Self {
        Self(Shake256Transcript::with_domain(Self::DOMAIN))
    }
}

impl<SC> FiatShamirTranscript<SC> for Shake256D52Transcript
where
    SC: StarkProtocolConfig<F = F, Digest = Shake52Digest>,
{
    fn observe(&mut self, value: F) {
        <Shake256Transcript as FiatShamirTranscript<Pq128RootConfig>>::observe(&mut self.0, value)
    }

    fn sample(&mut self) -> F {
        <Shake256Transcript as FiatShamirTranscript<Pq128RootConfig>>::sample(&mut self.0)
    }

    fn observe_commit(&mut self, digest: Shake52Digest) {
        self.0.before_absorb();
        self.0.absorb.update(&[Shake256Transcript::COMMIT_TAG]);
        self.0.absorb.update(&shake52_bytes(&digest));
    }
}

pub fn shake52_hash_spec() -> PqHashSpec {
    PqHashSpec {
        merkle_hash: "shake256-d52".into(),
        merkle_digest_bits: 416.0,
        transcript: "shake256".into(),
        transcript_capacity_bits: 512.0,
    }
}

/// EXPERIMENTAL root configuration (M5, [CR] P-2): BabyBear, extension `EF`, SHAKE256 Merkle
/// with 52-byte digests, SHAKE256 transcript.
#[derive(Clone, Debug)]
pub struct BabyBearShake52Config<EF> {
    params: SystemParams,
    hasher: Shake52MerkleHasher,
    _ef: PhantomData<fn() -> EF>,
}

impl<EF> BabyBearShake52Config<EF> {
    pub fn default_from_params(params: SystemParams) -> Self {
        Self {
            params,
            hasher: Shake52MerkleHasher,
            _ef: PhantomData,
        }
    }
}

impl<EF> StarkProtocolConfig for BabyBearShake52Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    type F = F;
    type EF = EF;
    type Digest = Shake52Digest;
    type Hasher = Shake52MerkleHasher;

    #[cfg(feature = "hiding-merkle")]
    const MERKLE_SALT_ELEMS: usize = PQ_MERKLE_SALT_ELEMS;

    fn params(&self) -> &SystemParams {
        &self.params
    }

    fn hasher(&self) -> &Self::Hasher {
        &self.hasher
    }
}

impl<EF> EncodableConfig for BabyBearShake52Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn encode_base_field<W: Write>(val: &F, writer: &mut W) -> io::Result<()> {
        encode_prime_field32(val, writer)
    }

    fn encode_extension_field<W: Write>(val: &EF, writer: &mut W) -> io::Result<()> {
        encode_extension_field32::<F, _, _>(val, writer)
    }

    fn encode_digest<W: Write>(digest: &Shake52Digest, writer: &mut W) -> io::Result<()> {
        writer.write_all(&shake52_bytes(digest))
    }
}

impl<EF> DecodableConfig for BabyBearShake52Config<EF>
where
    EF: TwoAdicField + ExtensionField<F>,
{
    fn decode_base_field<R: Read>(reader: &mut R) -> io::Result<F> {
        decode_prime_field32(reader)
    }

    fn decode_extension_field<R: Read>(reader: &mut R) -> io::Result<EF> {
        decode_extension_field32::<F, _, _>(reader)
    }

    fn decode_digest<R: Read>(reader: &mut R) -> io::Result<Shake52Digest> {
        let mut bytes = [0u8; 52];
        reader.read_exact(&mut bytes)?;
        let mut d = [0u32; 13];
        for (w, chunk) in d.iter_mut().zip(bytes.chunks_exact(4)) {
            *w = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        Ok(d)
    }
}

/// A PQ configuration: constructible from parameters, with a default transcript and a hash spec
/// for the estimator.
pub trait PqConfig: StarkProtocolConfig<F = F, EF: Ord> + EncodableConfig + DecodableConfig {
    /// Default Fiat-Shamir transcript of the configuration.
    type Transcript: FiatShamirTranscript<Self>;
    /// Stable identifier of the configuration (pinned together with the parameters). Hiding
    /// builds have a distinct versioned identity that includes the salt width.
    const CONFIG_ID: &'static str;

    fn from_params(params: SystemParams) -> Self;
    fn initial_transcript() -> Self::Transcript;
    fn hash_spec() -> PqHashSpec;
}

impl PqConfig for BabyBearPoseidon2W24Config<Ef10> {
    type Transcript = P24DuplexSponge;
    #[cfg(not(feature = "hiding-merkle"))]
    const CONFIG_ID: &'static str = "babybear^10(x^10-11)/poseidon2-bb24-r8c16-d16";
    #[cfg(feature = "hiding-merkle")]
    const CONFIG_ID: &'static str = "babybear^10(x^10-11)/poseidon2-bb24-r8c16-d16/hiding-v2-salt10";

    fn from_params(params: SystemParams) -> Self {
        Self::default_from_params(params)
    }
    fn initial_transcript() -> Self::Transcript {
        p24_duplex_sponge()
    }
    fn hash_spec() -> PqHashSpec {
        p24_hash_spec()
    }
}

impl PqConfig for BabyBearPoseidon2W24Config<Ef6> {
    type Transcript = P24DuplexSponge;
    #[cfg(not(feature = "hiding-merkle"))]
    const CONFIG_ID: &'static str = "babybear^6(x^6-22)/poseidon2-bb24-r8c16-d16";
    #[cfg(feature = "hiding-merkle")]
    const CONFIG_ID: &'static str = "babybear^6(x^6-22)/poseidon2-bb24-r8c16-d16/hiding-v2-salt10";

    fn from_params(params: SystemParams) -> Self {
        Self::default_from_params(params)
    }
    fn initial_transcript() -> Self::Transcript {
        p24_duplex_sponge()
    }
    fn hash_spec() -> PqHashSpec {
        p24_hash_spec()
    }
}

impl PqConfig for BabyBearSha3Config<Ef10> {
    type Transcript = Shake256Transcript;
    #[cfg(not(feature = "hiding-merkle"))]
    const CONFIG_ID: &'static str = "babybear^10(x^10-11)/sha3-512-merkle/shake256-transcript";
    #[cfg(feature = "hiding-merkle")]
    const CONFIG_ID: &'static str = "babybear^10(x^10-11)/sha3-512-merkle/shake256-transcript/hiding-v2-salt10";

    fn from_params(params: SystemParams) -> Self {
        Self::default_from_params(params)
    }
    fn initial_transcript() -> Self::Transcript {
        Shake256Transcript::new()
    }
    fn hash_spec() -> PqHashSpec {
        sha3_hash_spec()
    }
}

impl PqConfig for BabyBearSha3Config<Ef6> {
    type Transcript = Shake256Transcript;
    #[cfg(not(feature = "hiding-merkle"))]
    const CONFIG_ID: &'static str = "babybear^6(x^6-22)/sha3-512-merkle/shake256-transcript";
    #[cfg(feature = "hiding-merkle")]
    const CONFIG_ID: &'static str = "babybear^6(x^6-22)/sha3-512-merkle/shake256-transcript/hiding-v2-salt10";

    fn from_params(params: SystemParams) -> Self {
        Self::default_from_params(params)
    }
    fn initial_transcript() -> Self::Transcript {
        Shake256Transcript::new()
    }
    fn hash_spec() -> PqHashSpec {
        sha3_hash_spec()
    }
}

/// Inner layers, M-QROM target: BabyBear^10 + Poseidon2-BabyBear-24.
pub type Pq128InnerConfig = BabyBearPoseidon2W24Config<Ef10>;
/// Root layer, M-QROM target: BabyBear^10 + SHA3-512 Merkle + SHAKE256 transcript.
pub type Pq128RootConfig = BabyBearSha3Config<Ef10>;
/// z0 fork, M5 EXPERIMENTAL: the root configuration with 52-byte SHAKE256 digests ([CR] P-2).
pub type Pq128RootD52Config = BabyBearShake52Config<Ef10>;

/// Marker in the configuration id of every experimental (not mainnet-eligible) configuration.
pub const EXPERIMENTAL_CONFIG_MARKER: &str = "/EXPERIMENTAL";

impl PqConfig for BabyBearShake52Config<Ef10> {
    type Transcript = Shake256D52Transcript;
    #[cfg(not(feature = "hiding-merkle"))]
    const CONFIG_ID: &'static str =
        "babybear^10(x^10-11)/shake256-d52-merkle/shake256-d52-transcript/EXPERIMENTAL";
    #[cfg(feature = "hiding-merkle")]
    const CONFIG_ID: &'static str =
        "babybear^10(x^10-11)/shake256-d52-merkle/shake256-d52-transcript/hiding-v2-salt10/EXPERIMENTAL";

    fn from_params(params: SystemParams) -> Self {
        Self::default_from_params(params)
    }
    fn initial_transcript() -> Self::Transcript {
        Shake256D52Transcript::new()
    }
    fn hash_spec() -> PqHashSpec {
        shake52_hash_spec()
    }
}
/// Classical M-ROM alternative (not a PQ claim): BabyBear^6 + Poseidon2-BabyBear-24.
pub type Rom128InnerConfig = BabyBearPoseidon2W24Config<Ef6>;
/// Classical M-ROM alternative (not a PQ claim): BabyBear^6 + SHA3-512/SHAKE256.
pub type Rom128RootConfig = BabyBearSha3Config<Ef6>;

#[path = "pq_input.rs"]
mod input;
pub use input::{PqExpectedAirTrace, PqProofInputError, PqProofInputLimits};

/// Reference (column-major) engine for any PQ configuration.
pub struct PqRefEngine<SC: PqConfig> {
    device: ReferenceDevice<SC>,
}

impl<SC: PqConfig> StarkEngine for PqRefEngine<SC> {
    type SC = SC;
    type PB = CpuColMajorBackend<SC>;
    type PD = ReferenceDevice<SC>;
    type TS = SC::Transcript;

    fn new(params: SystemParams) -> Self {
        Self {
            device: ReferenceDevice::new(SC::from_params(params)),
        }
    }

    fn config(&self) -> &SC {
        self.device.config()
    }

    fn device(&self) -> &Self::PD {
        &self.device
    }

    fn initial_transcript(&self) -> Self::TS {
        SC::initial_transcript()
    }

    fn prover_from_transcript(
        &self,
        transcript: Self::TS,
    ) -> Coordinator<Self::SC, Self::PB, Self::PD, Self::TS> {
        Coordinator::new(CpuColMajorBackend::new(), self.device.clone(), transcript)
    }
}

#[cfg(feature = "cpu-backend")]
mod cpu_engine {
    use openvm_cpu_backend::{CpuBackend, CpuDevice};

    use super::*;

    /// Optimized (row-major) CPU engine for any PQ configuration. The SIMD Poseidon2-16 fast
    /// paths of the CPU backend do not apply (different digest type); the generic paths are used.
    pub struct PqCpuEngine<SC: PqConfig> {
        device: CpuDevice<SC>,
    }

    impl<SC: PqConfig> StarkEngine for PqCpuEngine<SC> {
        type SC = SC;
        type PB = CpuBackend<SC>;
        type PD = CpuDevice<SC>;
        type TS = SC::Transcript;

        fn new(params: SystemParams) -> Self {
            Self {
                device: CpuDevice::new(SC::from_params(params)),
            }
        }

        fn config(&self) -> &SC {
            self.device.config()
        }

        fn device(&self) -> &Self::PD {
            &self.device
        }

        fn initial_transcript(&self) -> Self::TS {
            SC::initial_transcript()
        }

        fn prover_from_transcript(
            &self,
            transcript: Self::TS,
        ) -> Coordinator<Self::SC, Self::PB, Self::PD, Self::TS> {
            Coordinator::new(CpuBackend::new(), self.device.clone(), transcript)
        }
    }
}

#[cfg(feature = "cpu-backend")]
pub use cpu_engine::PqCpuEngine;

// =============================================================================================
// Parameter presets (zero grinding, checked by the estimator)
// =============================================================================================

/// WHIR folding factor (as upstream).
pub const PQ_K_WHIR: usize = 4;
/// Final polynomial length bound (as upstream).
pub const PQ_WHIR_MAX_LOG_FINAL_POLY_LEN: usize = 10;
/// Inner-layer log blowup (plan 4.3: 1-2 for prover speed).
pub const PQ_INNER_LOG_BLOWUP: usize = 2;
/// Root-layer log blowup (plan 4.3: 4 for proof size).
pub const PQ_ROOT_LOG_BLOWUP: usize = 4;
/// LogUp message-length bound (2^7 field elements per message, as upstream).
pub const PQ_LOGUP_LOG_MAX_MESSAGE_LENGTH: u32 = 7;
/// LogUp interaction-count bound (as upstream).
pub const PQ_LOGUP_MAX_INTERACTION_COUNT: u32 = 1 << 30;

fn pq_logup() -> LogUpSecurityParameters {
    LogUpSecurityParameters {
        max_interaction_count: PQ_LOGUP_MAX_INTERACTION_COUNT,
        log_max_message_length: PQ_LOGUP_LOG_MAX_MESSAGE_LENGTH,
        pow_bits: 0,
    }
}

/// Builds `SystemParams` whose WHIR query counts target `target.required_rbr_bits()` with zero
/// grinding and unique decoding. Does not check the other terms; use [`checked_params`].
#[allow(clippy::too_many_arguments)]
pub fn pq_system_params(
    target: PqTarget,
    log_blowup: usize,
    l_skip: usize,
    n_stack: usize,
    w_stack: usize,
    max_constraint_degree: usize,
) -> SystemParams {
    SystemParams::new(
        log_blowup,
        l_skip,
        n_stack,
        w_stack,
        PQ_WHIR_MAX_LOG_FINAL_POLY_LEN,
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::UniqueDecoding,
        target.required_rbr_bits().ceil() as usize,
        pq_logup(),
        max_constraint_degree,
        0, // query pow
        PQ_K_WHIR,
    )
}

/// Runs the PQ estimator for configuration `SC` on `params` under `workload`.
pub fn estimate<SC: PqConfig>(
    params: &SystemParams,
    workload: PqWorkload,
    target: PqTarget,
) -> PqEstimate {
    PqEstimate::estimate(
        params,
        F::ORDER_U32 as f64,
        SC::D_EF,
        SC::hash_spec(),
        workload,
        target,
    )
}

/// `Ok(params)` iff `params` meet `target` for `SC` under `workload`.
pub fn checked_params<SC: PqConfig>(
    params: SystemParams,
    workload: PqWorkload,
    target: PqTarget,
) -> Result<SystemParams, PqBelowTarget> {
    estimate::<SC>(&params, workload, target).check()?;
    Ok(params)
}

/// App-layer preset (upstream App-VM family assumptions), M-QROM 128 with BabyBear^10.
pub fn pq_app_params(log_stacked_height: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let p = pq_system_params(
        PqTarget::QROM_128,
        PQ_INNER_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        3,
    );
    let w = PqWorkload::app_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, PqTarget::QROM_128)
}

/// z0 fork, M5 (plan 13.14, option b4): log blowup of the size-tuned app preset (rate 1/8).
pub const PQ_COMPACT_LOG_BLOWUP: usize = 3;
/// z0 fork, M5: final polynomial length of the size-tuned app preset (2^11 EF coefficients).
pub const PQ_COMPACT_LOG_FINAL_POLY_LEN: usize = 11;

/// z0 fork, M5 (plan 13.14, option b4): app preset tuned for proof size rather than prover time:
/// rate 1/8 (fewer queries in every WHIR round) and a 2^11 final polynomial (one WHIR round less),
/// same M-QROM 128 target, zero grinding and unique decoding as [`pq_app_params`]. Meant for a
/// larger stacked height than the speed preset (2^22-2^24 for the payment relation, so the opened
/// rows are narrow); about x2 the LDE and Merkle work of [`pq_app_params`] at the same height.
pub fn pq_app_params_compact(log_stacked_height: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let target = PqTarget::QROM_128;
    let p = SystemParams::new(
        PQ_COMPACT_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        PQ_COMPACT_LOG_FINAL_POLY_LEN,
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::UniqueDecoding,
        target.required_rbr_bits().ceil() as usize,
        pq_logup(),
        3,
        0, // query pow
        PQ_K_WHIR,
    );
    let w = PqWorkload::app_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, target)
}

/// z0 fork: WHIR folding factor of the narrow-opening app preset.
pub const PQ_FOLD2_K_WHIR: usize = 2;
/// z0 fork: final polynomial length bound of the fold2 presets.
pub const PQ_FOLD2_MAX_LOG_FINAL_POLY_LEN: usize = 12;

fn fold2_log_final_poly_len(log_stacked_height: usize) -> usize {
    PQ_FOLD2_MAX_LOG_FINAL_POLY_LEN.min(log_stacked_height.saturating_sub(2 * PQ_FOLD2_K_WHIR))
}

/// z0 fork: app preset with folding factor 2 instead of 4, otherwise [`pq_app_params`]: rate 1/4,
/// unique decoding, zero grinding, M-QROM 128. A WHIR query opens `2^k` rows of every stacked
/// column, so the opened rows of the initial round are a quarter of the speed preset's; the
/// price is more WHIR rounds (five instead of three at stacked height 2^20).
///
/// The upstream query rule gives each round the fewest queries that reach the target, so a round
/// at another rate can land closer to the target than round 0 does. Here every later round gets
/// at least the bits of round 0, which is the binding round of [`pq_app_params`]: the WHIR query
/// term of this preset is never below that of the speed preset.
///
/// The final polynomial is up to `2^12` values (at least two WHIR rounds): at stacked height
/// 2^20 four rounds instead of five, 52 KB less per payment proof than `2^10`.
pub fn pq_app_params_fold2(log_stacked_height: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let target = PqTarget::QROM_128;
    let mut p = SystemParams::new(
        PQ_INNER_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        fold2_log_final_poly_len(log_stacked_height),
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::UniqueDecoding,
        target.required_rbr_bits().ceil() as usize,
        pq_logup(),
        3,
        0, // query pow
        PQ_FOLD2_K_WHIR,
    );
    raise_later_rounds_to_round0(&mut p);
    let w = PqWorkload::app_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, target)
}

/// Name of the experimental app profile with Johnson-regime queries.
pub const PQ_APP_FOLD2_JOHNSON_M2: &str = "pq-app-fold2-johnson-m2";

/// z0 fork, **EXPERIMENTAL** app preset: [`pq_app_params_fold2`] with the WHIR rounds after the
/// first in the list-decoding regime at multiplicity `m = 2` (round 0 stays in unique decoding;
/// at rate 1/4 the Johnson bound at `m = 2` gives it nothing). The estimator's bits for the
/// later rounds are those of the engine's list-decoding mode, which uses the O(n) bound for
/// mutual correlated agreement up to the Johnson radius. That bound has no refereed proof;
/// the refereed O(n^2) bound does not reach the target over BabyBear^10. A proof under this
/// preset is sound at the stated level only if that bound holds.
pub fn pq_app_params_fold2_johnson_m2(log_stacked_height: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let target = PqTarget::QROM_128;
    let mut p = SystemParams::new(
        PQ_INNER_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        fold2_log_final_poly_len(log_stacked_height),
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::SplitUniqueList { m: 2, list_start_round: 1 },
        target.required_rbr_bits().ceil() as usize,
        pq_logup(),
        3,
        0, // query pow
        PQ_FOLD2_K_WHIR,
    );
    raise_later_rounds_to_round0(&mut p);
    let w = PqWorkload::app_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, target)
}

/// z0 fork: multiplicity of the launch preset [`pq_app_params_fold2_list`].
pub const PQ_LIST_M: usize = 4;

/// z0 fork: app preset of the payment and stake suites at launch. Every WHIR round, round 0
/// included, in the list-decoding regime at multiplicity `m`; otherwise [`pq_app_params_fold2`]
/// at rate 1/4 (the prover's codewords and trees keep their size), with the final polynomial at
/// `2^10`: at 2^20 a fifth round of 93 queries costs less than a final polynomial of `2^12`
/// (56 KB less per 1x2 payment proof, measured). Every round has at least 261 query bits.
///
/// The estimator's bits for the list-decoding rounds rest on the O(n) bound for mutual correlated
/// agreement up to the Johnson radius (BCHKS25 Theorem 1.5 with the global extension of
/// Haboeck), which is not refereed. With the refereed O(n^2) bound (BCIKS20 Theorem 5.1) the
/// proximity-gap term of round 0 over BabyBear^10 gives about 240 round-by-round bits, 118 in
/// the M-QROM, below the target.
pub fn pq_app_params_fold2_list(log_stacked_height: usize, m: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let target = PqTarget::QROM_128;
    let p = SystemParams::new(
        PQ_INNER_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        PQ_WHIR_MAX_LOG_FINAL_POLY_LEN,
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::ListDecoding { m },
        target.required_rbr_bits().ceil() as usize + 1,
        pq_logup(),
        3,
        0, // query pow
        PQ_FOLD2_K_WHIR,
    );
    let w = PqWorkload::app_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, target)
}

/// Stacked columns the ZK layer may add to the common main on top of `w_stack` (the mask
/// columns and `R_1`, `R_2`, `R_w`); the WHIR batching term of [`pq_app_params_tuned`] counts them.
pub const PQ_ZK_COLS_BOUND: usize = 16;

/// A WHIR parameter choice for a suite candidate: stacked height, rate, folding factor, final
/// polynomial, the multiplicity of the initial round (with the initial batching) and of the later
/// rounds (0 for unique decoding), and the stacked width bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhirTuning {
    pub log_stacked_height: usize,
    pub log_blowup: usize,
    pub k: usize,
    pub log_final_poly_len: usize,
    pub first: usize,
    pub rest: usize,
    pub w_stack: usize,
}

impl WhirTuning {
    /// The launch preset `pq_app_params_fold2_list(20, 4)` in this form.
    pub const LAUNCH: Self = Self {
        log_stacked_height: 20,
        log_blowup: PQ_INNER_LOG_BLOWUP,
        k: PQ_FOLD2_K_WHIR,
        log_final_poly_len: PQ_WHIR_MAX_LOG_FINAL_POLY_LEN,
        first: PQ_LIST_M,
        rest: PQ_LIST_M,
        w_stack: 2048,
    };
}

/// Workload of [`pq_app_params_tuned`]: the app family with the batching width raised by the
/// ZK columns.
pub fn tuned_workload(params: &SystemParams) -> PqWorkload {
    let mut w = PqWorkload::app_family(params);
    w.num_stacked_columns = params.w_stack + PQ_ZK_COLS_BOUND;
    w
}

/// z0 fork: app preset for suite candidates, M-QROM 128 with zero grinding, every WHIR round with
/// at least 261 query bits in its own regime. The estimator's list-decoding terms are those of the
/// launch preset (BCHKS25); [`refereed_estimate`] gives the figure on refereed bounds.
pub fn pq_app_params_tuned(t: WhirTuning) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let target = PqTarget::QROM_128;
    let p = SystemParams::new(
        t.log_blowup,
        l_skip,
        t.log_stacked_height.saturating_sub(l_skip),
        t.w_stack,
        t.log_final_poly_len,
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::PerRound { first: t.first, rest: t.rest },
        target.required_rbr_bits().ceil() as usize + 1,
        pq_logup(),
        3,
        0, // query pow
        t.k,
    );
    let w = tuned_workload(&p);
    checked_params::<Pq128InnerConfig>(p, w, target)
}

/// The estimate of `params` under refereed proximity-gap bounds (unique decoding as before, list
/// decoding by [`GapBound::Bciks20`]), with the workload of [`pq_app_params_tuned`].
pub fn refereed_estimate(params: &SystemParams) -> PqEstimate {
    PqEstimate::estimate_with_bound(
        GapBound::Bciks20,
        params,
        F::ORDER_U32 as f64,
        Pq128InnerConfig::D_EF,
        Pq128InnerConfig::hash_spec(),
        tuned_workload(params),
        PqTarget::QROM_128,
    )
}

/// Query bits of every WHIR round of `params` (unique decoding or the round's regime), round 0
/// first: `-queries * log2(max agreement)` at the round's rate.
pub fn whir_round_query_bits(params: &SystemParams) -> Vec<f64> {
    let whir = &params.whir;
    let mut log_inv_rate = params.log_blowup;
    let mut bits = Vec::with_capacity(whir.rounds.len());
    for (round, cfg) in whir.rounds.iter().enumerate() {
        bits.push(whir.proximity.in_round(round).whir_query_security_bits(cfg.num_queries, log_inv_rate));
        log_inv_rate += whir.k - 1;
    }
    bits
}

fn raise_later_rounds_to_round0(params: &mut SystemParams) {
    let Some(&floor) = whir_round_query_bits(params).first() else {
        return;
    };
    let k = params.whir.k;
    let proximity = params.whir.proximity;
    let mut log_inv_rate = params.log_blowup;
    for (round, cfg) in params.whir.rounds.iter_mut().enumerate() {
        let regime = proximity.in_round(round);
        while regime.whir_query_security_bits(cfg.num_queries, log_inv_rate) < floor {
            cfg.num_queries += 1;
        }
        log_inv_rate += k - 1;
    }
}

/// Leaf/internal-layer preset (upstream recursion family assumptions), M-QROM 128, BabyBear^10.
pub fn pq_recursion_params(
    l_skip: usize,
    n_stack: usize,
    w_stack: usize,
) -> Result<SystemParams, PqBelowTarget> {
    let p = pq_system_params(PqTarget::QROM_128, PQ_INNER_LOG_BLOWUP, l_skip, n_stack, w_stack, 4);
    let w = PqWorkload::recursion_family(&p);
    checked_params::<Pq128InnerConfig>(p, w, PqTarget::QROM_128)
}

/// Root-layer preset (`l_skip` 2, `n_stack` 18, `w_stack` 18, log blowup 4 as the upstream root),
/// M-QROM 128 with BabyBear^10 and SHA3-512/SHAKE256.
pub fn pq_root_params() -> Result<SystemParams, PqBelowTarget> {
    let p = pq_system_params(PqTarget::QROM_128, PQ_ROOT_LOG_BLOWUP, 2, 18, 18, 4);
    let w = PqWorkload::recursion_family(&p);
    checked_params::<Pq128RootConfig>(p, w, PqTarget::QROM_128)
}

/// z0 fork, M5: the mainnet-eligible root preset at a chosen rate (unique decoding, SHA3-512):
/// [`pq_root_params`] with `log_blowup` instead of 4 (3 = rate 1/8, 6 = rate 1/64).
pub fn pq_root_params_with_blowup(log_blowup: usize) -> Result<SystemParams, PqBelowTarget> {
    let p = pq_system_params(PqTarget::QROM_128, log_blowup, 2, 18, 18, 4);
    let w = PqWorkload::recursion_family(&p);
    checked_params::<Pq128RootConfig>(p, w, PqTarget::QROM_128)
}

/// Name of the experimental sub-1 MB root profile (plan 13.14).
pub const PQ_JOHNSON_M2_D52: &str = "pq-johnson-m2-d52";

/// z0 fork, M5 **EXPERIMENTAL** root preset `pq-johnson-m2-d52` (plan 13.14, [CR] P-1 and P-2):
/// WHIR queries in the Johnson regime at multiplicity m = 2 (the upstream list-decoding mode, on
/// the unrefereed O(n) MCA bound) and 52-byte digests ([`Pq128RootD52Config`]); otherwise the
/// root shape of [`pq_root_params`]. The estimator's bits are those of that bound. Not
/// mainnet-eligible: [`PqParamSet::is_experimental`] is true and [`PqVerifier::new`] refuses it.
pub fn pq_root_params_johnson_m2_d52(log_blowup: usize) -> Result<SystemParams, PqBelowTarget> {
    let target = PqTarget::QROM_128;
    let p = SystemParams::new(
        log_blowup,
        2,
        18,
        18,
        PQ_WHIR_MAX_LOG_FINAL_POLY_LEN,
        0, // folding pow
        0, // mu pow
        WhirProximityStrategy::ListDecoding { m: 2 },
        target.required_rbr_bits().ceil() as usize,
        pq_logup(),
        4,
        0, // query pow
        PQ_K_WHIR,
    );
    let w = PqWorkload::recursion_family(&p);
    checked_params::<Pq128RootD52Config>(p, w, target)
}

/// Classical M-ROM 128 app-layer preset with BabyBear^6 (comparison / fallback only).
pub fn rom_app_params(log_stacked_height: usize) -> Result<SystemParams, PqBelowTarget> {
    let l_skip = 4;
    let p = pq_system_params(
        PqTarget::ROM_128,
        PQ_INNER_LOG_BLOWUP,
        l_skip,
        log_stacked_height.saturating_sub(l_skip),
        2048,
        3,
    );
    let w = PqWorkload::app_family(&p);
    checked_params::<Rom128InnerConfig>(p, w, PqTarget::ROM_128)
}

// =============================================================================================
// Parameter pinning
// =============================================================================================

/// A pinned parameter set: configuration id, target and exact `SystemParams`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PqParamSet {
    pub config_id: String,
    pub target: PqTarget,
    pub params: SystemParams,
}

impl PqParamSet {
    /// SHA3-256 (hex) of the canonical JSON encoding: the value a verifier pins.
    pub fn params_id(&self) -> String {
        let json = serde_json::to_vec(self).expect("serializable");
        hex_lower(&Sha3_256::digest(&json))
    }

    /// z0 fork, M5: true for a set that mainnet profiles must not use until the cryptographer
    /// confirms it: WHIR queries outside unique decoding ([CR] P-1) or an experimental
    /// configuration such as the 52-byte-digest root ([CR] P-2). The decoding regime and the
    /// digest length are part of the set, so they are bound by `params_id`. The payment and stake
    /// suites do not go through [`PqVerifier`]: their launch set ([`pq_app_params_fold2_list`]) is
    /// pinned by its params id and the key manifests.
    pub fn is_experimental(&self) -> bool {
        self.params.whir.proximity != WhirProximityStrategy::UniqueDecoding
            || self.config_id.contains(EXPERIMENTAL_CONFIG_MARKER)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Independently expected public values for one AIR in a pinned verifying key.
///
/// Supply exactly one entry per AIR, in key order, with `air_id` equal to its zero-based key
/// index. `Some(values)` requires a present trace, even when `values` is empty; `None` requires
/// an absent optional AIR and empty proof public values in that slot. Entries must come from the
/// application statement being verified, not from the received proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqExpectedAirPublicValues {
    pub air_id: usize,
    pub public_values: Option<Vec<F>>,
}

impl PqExpectedAirPublicValues {
    pub fn present(air_id: usize, public_values: Vec<F>) -> Self {
        Self {
            air_id,
            public_values: Some(public_values),
        }
    }

    pub fn absent(air_id: usize) -> Self {
        Self {
            air_id,
            public_values: None,
        }
    }
}

/// A mismatch between a proof, the pinned AIR layout, and independently expected public values.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqPublicValuesError {
    #[error("{list} has {actual} AIR entries, expected exactly {expected} in key order")]
    AirCount {
        list: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("expected public claim at key index {index} has AIR id {actual}")]
    AirId { index: usize, actual: usize },
    #[error("required AIR {air_id} cannot be absent")]
    RequiredAirAbsent { air_id: usize },
    #[error("AIR {air_id} trace presence differs from the expected statement")]
    PresenceMismatch { air_id: usize },
    #[error("AIR {air_id} {list} has {actual} public values, expected exactly {expected}")]
    ValueCount {
        air_id: usize,
        list: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("AIR {air_id} public values differ from the independently expected statement")]
    ValuesMismatch { air_id: usize },
}

/// Errors of the pinned PQ verifier.
#[derive(Debug, thiserror::Error)]
pub enum PqVerifyError<EF: core::fmt::Debug + core::fmt::Display + PartialEq + Eq> {
    #[error("pinned parameter set is for config {pinned}, verifier config is {actual}")]
    ConfigMismatch {
        pinned: String,
        actual: &'static str,
    },
    #[error("verifying key parameters differ from the pinned parameter set")]
    ParamsMismatch,
    #[error("verifying key pre-hash is not the hash of its body")]
    PreHashMismatch,
    /// z0 fork, M5: an experimental parameter set (see [`PqParamSet::is_experimental`]) given to
    /// [`PqVerifier::new`]; only [`PqVerifier::new_experimental`] accepts it.
    #[error("parameter set {params_id} is experimental (not allowed on mainnet profiles)")]
    ExperimentalParams { params_id: String },
    #[error(transparent)]
    BelowTarget(#[from] PqBelowTarget),
    #[error(transparent)]
    PublicValues(#[from] PqPublicValuesError),
    #[error(transparent)]
    Input(#[from] PqProofInputError),
    #[error("proof rejected: {0:?}")]
    Proof(VerifierError<EF>),
}

/// Native verifier for one locally expected key and estimator-checked parameter set.
///
/// Construct this from a trusted local key, never from a key supplied with a proof. Use
/// [`Self::verify_with_public_values`] to bind the statement to independently expected public
/// values; the low-level [`Self::verify`] leaves that obligation to the application.
pub struct PqVerifier<SC: PqConfig> {
    config: SC,
    pinned: PqParamSet,
    expected_vk: MultiStarkVerifyingKey<SC>,
    estimate: PqEstimate,
}

impl<SC: PqConfig> PqVerifier<SC> {
    /// Owns the independently expected key. Refuses a configuration or parameter mismatch, or a
    /// key whose actual circuit shape is below the pinned target under the estimator.
    pub fn new(
        pinned: PqParamSet,
        expected_vk: MultiStarkVerifyingKey<SC>,
    ) -> Result<Self, PqVerifyError<SC::EF>> {
        if pinned.is_experimental() {
            return Err(PqVerifyError::ExperimentalParams { params_id: pinned.params_id() });
        }
        Self::new_experimental(pinned, expected_vk)
    }

    /// z0 fork, M5: like [`Self::new`], but also accepts experimental parameter sets (Johnson-regime
    /// WHIR, 52-byte digests). For measurements and tests, never for a mainnet profile.
    pub fn new_experimental(
        pinned: PqParamSet,
        expected_vk: MultiStarkVerifyingKey<SC>,
    ) -> Result<Self, PqVerifyError<SC::EF>> {
        if pinned.config_id != SC::CONFIG_ID {
            return Err(PqVerifyError::ConfigMismatch {
                pinned: pinned.config_id,
                actual: SC::CONFIG_ID,
            });
        }
        if expected_vk.inner.params != pinned.params {
            return Err(PqVerifyError::ParamsMismatch);
        }
        // Audit finding ZK-2: the transcript is bound to `pre_hash`; refuse a key whose pre-hash
        // is not the hash of the body that is actually evaluated.
        let config_for_hash = SC::from_params(pinned.params.clone());
        if openvm_stark_backend::keygen::compute_vk_pre_hash(&config_for_hash, &expected_vk.inner)
            != expected_vk.pre_hash
        {
            return Err(PqVerifyError::PreHashMismatch);
        }
        let estimate =
            PqEstimate::estimate_for_vk(&expected_vk, SC::hash_spec(), pinned.target).check()?;
        Ok(Self {
            config: SC::from_params(pinned.params.clone()),
            pinned,
            expected_vk,
            estimate,
        })
    }

    pub fn pinned(&self) -> &PqParamSet {
        &self.pinned
    }

    pub fn estimate(&self) -> &PqEstimate {
        &self.estimate
    }

    /// Checks exact public values, AIR identities, and presence against the independently expected
    /// statement and pinned key layout, before doing any cryptographic verification.
    ///
    /// Both proof vectors and `expected` must contain every AIR slot in key order. Expected AIR
    /// IDs must be exactly `0..num_airs`; omitted, extra, duplicate, or reordered entries are
    /// refused. An absent optional AIR has an explicit `None` claim, `None` trace data, and an
    /// empty public-value vector. Present AIRs must have exactly the key-declared public-value
    /// count, including zero when declared. The proof format has no separate AIR IDs: its slot
    /// index is the identity, irrespective of the internal trace-height sorting used by SWIRL.
    ///
    /// Success only checks this public statement boundary. It does not verify the proof or
    /// authenticate external state. Never construct `expected` by copying values from `proof`.
    pub fn check_public_values(
        &self,
        proof: &Proof<SC>,
        expected: &[PqExpectedAirPublicValues],
    ) -> Result<(), PqPublicValuesError> {
        let per_air = &self.expected_vk.inner.per_air;
        for (list, actual) in [
            ("expected claims", expected.len()),
            ("proof trace data", proof.trace_vdata.len()),
            ("proof public values", proof.public_values.len()),
        ] {
            if actual != per_air.len() {
                return Err(PqPublicValuesError::AirCount {
                    list,
                    expected: per_air.len(),
                    actual,
                });
            }
        }
        // Index only after all complete-vector lengths have been checked. A zip comparison could
        // silently accept a missing suffix, and a map could hide duplicate expected AIR IDs.
        for (air_id, avk) in per_air.iter().enumerate() {
            let claim = &expected[air_id];
            if claim.air_id != air_id {
                return Err(PqPublicValuesError::AirId {
                    index: air_id,
                    actual: claim.air_id,
                });
            }
            let expected_present = claim.public_values.is_some();
            let actual_present = proof.trace_vdata[air_id].is_some();
            if avk.is_required && (!expected_present || !actual_present) {
                return Err(PqPublicValuesError::RequiredAirAbsent { air_id });
            }
            if expected_present != actual_present {
                return Err(PqPublicValuesError::PresenceMismatch { air_id });
            }
            let expected_values = claim.public_values.as_deref().unwrap_or(&[]);
            let actual_values = &proof.public_values[air_id];
            let required_count = if expected_present {
                avk.params.num_public_values
            } else {
                0
            };
            for (list, actual) in [
                ("expected claim", expected_values.len()),
                ("proof", actual_values.len()),
            ] {
                if actual != required_count {
                    return Err(PqPublicValuesError::ValueCount {
                        air_id,
                        list,
                        expected: required_count,
                        actual,
                    });
                }
            }
            if actual_values.as_slice() != expected_values {
                return Err(PqPublicValuesError::ValuesMismatch { air_id });
            }
        }
        Ok(())
    }

    /// Verifies against both the locally expected key and independently expected public values.
    ///
    /// Public-claim mismatches are refused before native proof verification. The application must
    /// derive `expected` from its intended statement and trusted context; this method does not
    /// establish state freshness, payment authorization, privacy, or the estimator assumptions.
    pub fn verify_with_public_values(
        &self,
        proof: &Proof<SC>,
        expected: &[PqExpectedAirPublicValues],
    ) -> Result<PqEstimate, PqVerifyError<SC::EF>> {
        self.check_public_values(proof, expected)?;
        self.verify(proof)
    }

    /// Verifies only against the key fixed at construction. The proof cannot select another
    /// program with the same parameters. This low-level method verifies whichever public values
    /// the proof supplies; the application must independently bind them to its intended statement,
    /// or use [`Self::verify_with_public_values`]. This does not authenticate external state or
    /// establish the estimator's unresolved security assumptions.
    pub fn verify(&self, proof: &Proof<SC>) -> Result<PqEstimate, PqVerifyError<SC::EF>> {
        let mut ts = SC::initial_transcript();
        verify(&self.config, &self.expected_vk, proof, &mut ts).map_err(PqVerifyError::Proof)?;
        Ok(self.estimate.clone())
    }
}
