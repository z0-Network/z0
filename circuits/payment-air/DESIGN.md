# z0 payment relation v2 as dedicated AIRs (milestone M7)

Status 2026-11-29 (second pass: generic sponge, bus layer, Merkle AIRs, GPU, d2). Engineering design and measurements; not a security claim.
Inputs: the relation
`project/crates/z0-relation` and `z0-crypto` (read-only, the specification and the
differential oracle), OpenVM v2.1.0 (commit 05f3b73e, read-only) and its
backend `openvm-stark-backend` git tag v2.1.0 (upstream, **not** the zk-backend fork: default
100-bit classical, non-ZK parameters; the PQ/ZK parameter set comes from the fork later).

Goal: prove a 1->2 payment in seconds (Genoryn Krypton claims ~0.5 s) **without** weakening the
relation: SHA3-512 commitments/nullifiers/trees, ML-DSA-87 authorization verified in the proof,
ML-KEM-1024 + SHA3-512 KDF + AES-256-GCM envelope correctness in the proof.

---

## 1. What v2 must prove (semantics source of truth)

`check_transport_payment` = `check_payment` + origin association/inclusion + maturity, for the fixed
shape 1 input -> 2 outputs (other shapes are separate AIR sets / fixed heights, section 7):

| # | Check (Rust source) | v2 component |
|---|---|---|
| P1 | statement framing, chain/version/tag equal context (`payment.rs` `check_payment`) | public values; verifier-side |
| P2 | `authorization_message`, `authorization_context` (hash of public statement) | **computed by the verifier** from public bytes and fed in as public values (same function, same bytes) |
| P3 | input note: chain, `creation_version <= protocol_version`, policy = Payment, 410-byte RecipientV2 opening codec | codec AIR + comparators |
| P4 | `check_secret`: `nullifier_secret_binding = H(secret-domain, chain, secret)` | sponge |
| P5 | commitment `H(commitment-domain, opening)`; nullifier `H(nullifier-domain, chain, secret, commitment)` = public nullifier | sponge + digest bus |
| P6 | membership: leaf + 32 `merkle_parent` levels = public anchor | Merkle AIR + sponge |
| P7 | `key_binding(pk) = SHA3-512(pk)` = note's owner binding | sponge |
| P8 | `verify_authorization`: ML-DSA-87 `verify_with_context(authorization_bytes(ctx, msg), SIGNATURE_CONTEXT, sig)` | ML-DSA AIRs |
| P9 | outputs: chain, `creation_version == protocol_version`, commitment = public, commitments distinct | codec + sponge + inequality gadget |
| P10 | `check_recipient_key`: ML-KEM ek valid (FIPS 203 modulus check) and `recipient_key_binding` matches | ML-KEM decode + sponge |
| P11 | `output_encryption_context` hash; `verify_encryption_witness`: deterministic encaps with witness `m`, AAD (incl. SHA3-512 recipient binding), SHA3-512 KDF, AES-256-GCM, every ciphertext byte equal to the public envelope | ML-KEM, sponge, AES-GCM AIRs |
| P12 | conservation per asset with zero amounts skipped, u64 `checked_add` overflow = refusal, fee in native asset | conservation AIR |
| P13 | origin: record fields match note, record commitment, 32-level origin path at private index `< count`, root = public origin root | Merkle AIR (origin variant) |
| P14 | maturity: reward `parent+1 - h >= 10080` (with the exact `checked_add/checked_sub` error cases), ordinary `h <= parent` | comparator rows in conservation AIR |

Kept exactly equal: every byte that enters a hash, every comparison, every refusal. The only
deliberate deviations, each to be signed off and recorded:

* **Fixed membership depth 32.** v1 accepts any path length <= 32 whose root equals the anchor.
  `merkle_parent` has no level in its input, but leaf and node hashes are domain-separated, so a
  shorter path matching a depth-32 frontier root needs a SHA3-512 cross-domain collision. v2
  fixes depth = `FRONTIER_DEPTH` = 32 (fixed shape, no data-dependent heights). Equivalent up to
  SHA3-512 collisions; listed for the reviewer.
* **Public-only hashes move to the verifier** (P2 and the dev public-output digest, ~130
  permutations): they are functions of public bytes; the verifier computes them with the same
  Rust code and passes the 64-byte results as public values. No acceptance change.
* Spentness, anchor authority, origin-tree authority, finality stay outside (as in v1).
* **d2 key binding (owner-approved 2026-11-29; cryptographer review is a mainnet gate).** v2
  spends only notes whose owner binding is the d2 binding (section 10) instead of
  `SHA3-512(pk)`: P7 becomes "binding = H(d2-domain, tr, C_A, C_T)" and P8 verifies against the
  committed ``, `NTT(t1*2^d)` and `tr`. This is a relation change (new note/capability
  version); v1 notes stay spendable through the v1 relation and its pins.

Audit basis (plan question A3): the Rust checker is the oracle. Every sub-AIR gets (i) a
witness generator that *calls or mirrors the Rust code* and is checked against it, (ii)
differential tests on random and fixture inputs, (iii) "consistent but wrong" negative tests
(a fully consistent trace of a wrong computation must be refused, as done here for padding and
chaining), (iv) the full v1 refusal-fixture set run through the v2 prover: v2 must refuse exactly
what `check_transport_payment` refuses.

---

## 2. Sub-AIRs

All over BabyBear (p = 2^31 - 2^27 + 1), max constraint degree 3, one stark-backend proof with
all AIRs (multi-trace SWIRL; buses are LogUp-GKR interactions).

### 2.1 Keccak-f[1600] permutation (done)

`src/keccakf.rs`: OpenVM's `KeccakfPermAir` re-instantiated (its module is private in
`openvm-keccak256-circuit`, `lib.rs:11`), i.e. `p3-keccak-air =0.4.3` + a permutation id column,
receiving `(0, id, pre[100 u16 limbs])` and `(1, id, post[100])` on the last round row
(`export`). 24 rows x 2,634 columns per permutation. All 16-bit limbs are bit-derived inside the
AIR, so pre/post are canonical.

### 2.2 Sponge (done: SHA3-512, SHA3-256, SHAKE128, SHAKE256)

`src/sponge.rs`: one sponge AIR per rate (72, 136, 168 bytes), one row per permutation. Row
kinds: absorb rows (block received on BLOCK), the pad row (last absorb, pad10*1 with the
domain byte `dom` = 0x06 SHA3 / 0x1F SHAKE, bound through the BLOCK message), and squeeze rows
(zero block, full-state chaining) for multi-block XOF output. Columns `inst` (hash instance) and
`blk` (row index within the message) are constant/incrementing within a message. Constrained:
first-block zero state, chaining unless a message starts, bitwise XOR of the block into the rate,
the monotone data mask (its sum is the `data_len` in the BLOCK message), padding bytes, flag
structure (pad/squeeze/end, a squeeze row only after a pad or squeeze row of the same message,
the last real row ends a message), and unique permutation ids: a row counter starting at a
per-AIR base (`rate_lanes << 24`), because all sponge AIRs share one Keccak-f AIR and equal ids
in two AIRs would let post-states be swapped between them. Output rows provide OUT keys
`(inst, blk, rate limbs)` with a witness multiplicity, forced to 0 on absorb rows. Widths:
1,434 (rate 72), 2,522 (136), 3,066 (168) columns.

### 2.3 Byte layer and assembler (done for hashing and Merkle; codec fields next)

`src/program.rs` describes a fixed shape as objects and steps; it generates the preprocessed
tables (pinned by the verifying key), evaluates a witness natively (honest prover) and builds
all traces; tests mutate the native rows to build malicious traces.

* **Objects** `(obj, offset) -> byte` on the BYTE lookup bus: `BlobAir` (private bytes, one per
  row, 8 bit columns as range check, `(obj, off)` preprocessed), `PublicBytesAir` (one row, each
  column equal to a public value), `DigestBytesAir` (looks up an OUT key and provides the
  output block's bytes), and Merkle nodes (below). Object id 0 is reserved; every key provider
  forces multiplicity 0 on padding rows.
* **AssemblerAir** (one per rate): one row per absorbed block; preprocessed per byte either a
  constant (domain/length frames, field constants, padding) or a BYTE lookup `(obj, off)`; sends
  `(inst, blk, dom, data_len, 16-bit limbs)` on BLOCK. So every hash input is assembled from
  exactly the bytes of the objects named by the shape; the prover chooses only object contents.
* **EqAir**: byte equality of two object ranges (e.g. computed root = public anchor).

Still to add for the full relation: codec AIRs that read typed fields (amounts, versions,
policy byte, asset ids) from the same blob bytes, and XOF readers that consume OUT blocks
directly (ExpandA/SampleNTT/CBD/SampleInBall) instead of via bytes.

### 2.4 Merkle path (done: membership and origin)

`src/merkle.rs` `MerkleAir`: one row per level; preprocessed `(level, cur_obj, sib_obj,
out_obj)`; main: direction bit, current digest and sibling (both BYTE lookups), `left = cur +
bit (sib - cur)`, `right = sib + bit (cur - sib)`, and the 128-byte node object `left || right`
as BYTE keys. The assembler frames the node message exactly as `merkle_parent` (domain, chain,
left, right) or the origin `parent` (domain, version, chain, level u16, left, right). For the
origin tree each row also sends `(level, bit)` on BIT to `IndexAir`, a one-row comparator that
checks `index < count` against the public count bits (count <= 2^32, as `check_inclusion` and
`OriginSnapshot` require). Depth is fixed at 32 (membership: 98 permutations, origin: 131).

### 2.5 ML-DSA-87 verify (FIPS 204 Alg. 8 with z0's context string)

* decode pk (rho, t1 = 8x256 10-bit) and signature (c~ 64 B, z = 7x256 20-bit, hint h with
  omega = 75) from blob bytes; `HintBitUnpack` strictness (increasing indices, zero padding) must
  refuse exactly as `ml-dsa 0.1.1` does;
* `||z||inf < gamma1 - beta` (2^19 - 120): range lookups;
* tr = SHAKE256(pk, 64), u = SHAKE256(tr || 0 || |ctx| || ctx || M', 64);
*  = ExpandA(rho): 56 RejNTTPoly streams (SHAKE128, 3-byte samples, 23-bit value < q accepted):
  ~14.4 k sampler rows;
* c = SampleInBall(c~) (SHAKE256, tau = 60): sequential sampler rows;
* NTT/INTT over q = 8,380,417: 24 transforms (7 z, 1 c, 8 t1*2^13, 8 inverse) = 24,576
  butterflies; 64 pointwise products (56  o z^ + 8 c^ o t^1) = 16,384 mod-q MACs. q*q > p, so mod-q
  multiplication uses 12-bit limbs with range-checked carries (~25-35 columns and ~8 range
  lookups per mod-mul row); the NTT schedule and twiddles are preprocessed; coefficient flow
  between layers over a permutation bus `(poly, layer, index, value)`;
* UseHint/Decompose (2gamma2 = 523,776, 16 buckets, the `r+ - r0 = q-1` corner) for 2,048 coeffs;
  w1Encode (4 bits/coef) as the SHAKE256 input; check c~' = c~, hint weight <= omega.
* Estimated trace: ~70 k rows x 30-60 columns (~3 M cells) + ~0.3 M lookups, plus 313 Keccak
  permutations.

### 2.6 ML-KEM-1024 encaps check (FIPS 203 Alg. 17 + K-PKE.Encrypt), per output

ek decode + modulus check (`ByteEncode12(ByteDecode12(ek)) = ek`, i.e. every coefficient < q),
H(ek) = SHA3-256, (K, r) = G(m || H(ek)) SHA3-512,  by SampleNTT (SHAKE128, 12-bit pairs,
16 streams), CBD_2 from SHAKE256 PRF (9 polys), NTT (4) / INTT (5) with 7 layers x 128
butterflies, 20 x 128 base multiplications, Compress_11/Compress_5 (division-with-remainder
checks) and ByteEncode, equality with the public KEM ciphertext. q = 3,329: a*b < 2^24 < p, so
mod-q arithmetic is one native equation + two 12-bit range lookups. ~20 k rows x ~20 columns.

### 2.7 AES-256-GCM, per output

Key = KDF digest[0..32] (DIGEST bus). Key schedule, 29 block encryptions (H, J0, 27 CTR blocks
for the 410-byte note), one row per round: 16 S-box lookups (256-entry table), xtime and byte-XOR
lookups (8-bit bitwise table, as OpenVM's `BitwiseOperationLookupAir`). GHASH: 140 GF(2^128)
multiplications (112 AAD blocks of the ~1.8 KB AAD, 27 ciphertext, 1 length) as one ~800-column
row each (bit products, parity via range-checked halves, reduction). Output ciphertext and tag
equal to the public envelope bytes; plaintext = the output opening blob (same bytes as the
commitment preimage). ~600 rows, ~0.4 M cells, ~45 k lookups per output.

### 2.8 Conservation, comparisons, range tables

u64 amounts as 4 x 16-bit limbs from blob bytes; per-asset sums with the zero-amount skip and
overflow refusal; fee into the native asset; output-commitment inequality (one-hot limb with
inverse witness); version/height comparators; maturity arithmetic exactly as
`unverified_reward_blocks_remaining`. Lookup tables: 16-bit range, 8-bit bitwise (XOR/range),
AES S-box; reuse `openvm-circuit-primitives` by path when these land.

---

## 3. Buses (settled)

| Bus | Kind | Message | Senders -> receivers |
|---|---|---|---|
| KECCAK_STATE | permutation | `(0 or 1, perm id, 100 u16 limbs)` | sponges -> Keccak-f |
| BLOCK | permutation | `(inst, blk, dom, data_len, 4r u16 limbs)` | assembler -> sponge absorb rows |
| OUT | lookup | `(inst, blk, 4r u16 limbs of post rate)` | sponge pad/squeeze rows -> digest-bytes, XOF readers |
| BYTE | lookup | `(obj, offset, byte)` | blob, public, digest-bytes, Merkle nodes -> assembler, Merkle, Eq, codecs |
| BIT | permutation | `(level, bit)` | Merkle rows -> origin index comparator |
| POLY (planned) | permutation | `(poly id, stage, index, coeff)` | samplers/decoders -> NTT -> pointwise -> INTT -> UseHint/compress |
| RANGE16 / BITWISE8 / SBOX (planned) | lookup | value(s) | everyone -> preprocessed tables |

Hash-instance ids, object ids, offsets and (later) the NTT schedule are preprocessed constants of
the shape; the verifying key therefore pins the wiring (an `air_set_commit` in the plan's
`zk_payments` pin set).

---

## 4. Permutation count and trace sizes, 1 input -> 2 outputs

Keccak-f permutations (exact byte lengths from the Rust code; rate 72 for SHA3-512, 136 for
SHA3-256/SHAKE256, 168 for SHAKE128; computed with the script in section 9):

| Part | Permutations |
|---|---|
| statement-only hashes (auth message 64, auth ctx 2, dev output digest 64) | 130, **verifier-side** in v2 |
| input: nf-secret binding 2, commitment 7, nullifier 3, membership leaf 2 + 32 x 3, key binding 37, origin record 3 + 32 x 4 | 278 |
| ML-DSA-87: tr 20, u 3, ExpandA 56 x 5, SampleInBall 1, c~ check 9 | 313 |
| per output: commitment 7, recipient key binding 24, enc context 3, H(ek) 12, G 1, SampleNTT ~50, CBD PRF 9, AAD binding 23, KDF 27 | 156 x 2 = 312 |
| **in-circuit total** | **903** (1,033 if the statement hashes stayed in) |
| **with d2** (section 10): minus ExpandA 280, key binding 37, tr 20; plus d2 binding 4 | **570** = 13,680 Keccak rows -> a **2^14** trace (room for 682) |

d2 also removes the 8 NTTs of `t1*2^d` (24 -> 16 ML-DSA transforms) and adds a Poseidon2-24
commitment over 16,384 coefficients (2,048 permutations of width 24, ~1 M cells, one row each).

Note: the plan's 300-400 estimate (section 7.2a) undercounted (it omitted the 32-level origin
path, the envelope's SHA3 over the 1.5 KB key/ciphertext, and ML-KEM sampling).

| Component | Rows (padded) | Columns | Cells | Interactions/row |
|---|---|---|---|---|
| Keccak-f (903 perms x 24 = 21,672) | 32,768 | 2,634 | 86.3 M | 2 |
| Sponges (SHA3-512 448, SHA3-256 24, SHAKE256 ~51, SHAKE128 ~380 rows) | 512+32+64+512 | 1,428 / ~2,600 / ~2,600 / ~3,060 | ~3.1 M | 2-3 |
| Assembler + Blob + Public | ~2 k + ~16 k | ~100 / ~10 | ~0.4 M | 2-40 |
| Merkle (64 levels) | 64 | ~300 | <0.1 M | 3 |
| ML-DSA-87 | ~70 k (several AIRs) | 30-60 | ~3 M | ~8 |
| ML-KEM-1024 x 2 | ~40 k | ~20 | ~0.8 M | ~4 |
| AES-256-GCM x 2 | ~1.2 k | 150-800 | ~0.8 M | ~60 |
| Conservation, comparators | <100 | ~100 | <0.1 M | ~10 |
| Lookup tables (2^16 range, 2^16 bitwise, 256 S-box) | 65,536 | ~4 | ~0.5 M | 1-3 |
| **Total** | | | **~95 M**, Keccak ~91% | |

The Keccak-f AIR dominates by cells; the arithmetic AIRs dominate by lookup count (~1 M
interactions vs Keccak's 2 x 32 k). 903 permutations fill 2^15 Keccak rows at 66%: the payment
costs exactly what N = 1,024 permutations cost below (same trace height).

---

## 5. Measurements: Keccak-f and SHA3-512 AIRs

### 5.0 GPU (stark-backend CUDA backend, RTX 4050 Laptop 6 GB) - the headline

Same AIRs, same parameters (100-bit, non-ZK), same proof bytes as the CPU backend; built on
Windows (`gpu/README.md`: CUDA 13.2 + MSVC with a pre-included compat shim, unmodified upstream
sources; WSL has the driver but no Linux CUDA toolkit). `prove` = `engine.prove`; `e2e` adds
the engine set-up and host-to-device copies of pk and traces (trace generation excluded, it is
0.02-0.3 s on CPU). Warm runs (`bench/results/gpu_run1.jsonl`):

| Workload | cells | GPU prove s | GPU e2e s | verify s | proof bytes | CPU prove s (same) |
|---|---|---|---|---|---|---|
| Keccak-f N = 1 | 0.08 M | 0.07 | 0.21 | 0.026 | 335,697 | 2.8 |
| Keccak-f N = 1,024 | 86 M | **0.51-0.55** | 0.87 | 0.05 | 1,350,513 | 11.7 |
| Keccak-f N = 4,096 | 345 M | 1.77 | 2.9 | 0.14 | 4,405,537 | 36.0 |
| SHA3-512, full bus layer, N = 570 (= d2 payment) | 45 M | **0.35-0.37** | 0.66-0.70 | 0.09-0.18 | 1,292,597 | 11.1 (load 11) |
| SHA3-512, full bus layer, N = 903 (= v2 payment) | 89 M | **0.58-0.59** | 1.10-1.15 | 0.14-0.21 | 1,799,685 | 16.3 (load 9.5) |
| SHA3-512, full bus layer, N = 1,024 | 89 M | 0.56-0.57 | 0.93 | 0.10-0.13 | 1,813,045 | 22.9 (load 7.7) |
| SHA3-512, full bus layer, N = 4,096 | 357 M | 2.90 | 4.74 | 0.40 | 4,993,749 | |
| Membership path, depth 32 (98 perms) | 11 M | 0.16-0.20 | 0.38-0.51 | 0.10 | 1,127,193 | 7.3-9.0 |
| Origin path, depth 32 (131 perms) | 11 M | 0.15-0.19 | 0.37-0.45 | 0.10 | 1,128,402 | 8.7 |

CPU runs: `bench/results/run3.jsonl`, `run4.jsonl`. The box never dropped below load average 4
during this pass (other builds running; a 10-minute wait per run did not help), so CPU times
are pessimistic. GPU vs CPU on this box: **~20-30x** on the Keccak-dominated payment workload (and ~40-50x on
small programs, where the CPU's fixed overhead dominates). "Full bus layer" = blob, assembler,
sponge, digest bytes and Keccak-f AIRs as they will be in the payment.

Setup: `src/bin/bench.rs`, one process per configuration; upstream stark-backend v2.1.0,
`BabyBearPoseidon2CpuEngine`, `app_params_with_100_bits_security(log_stacked_height)` (BabyBear^4,
log_blowup 1, WHIR k 4, 20-bit query PoW: **100-bit classical, not ZK, not PQ**). Machine: the
shared 20-thread WSL box; **two other builds were running at the same time** (load average
5-36, recorded per run in `bench/results/*.jsonl`), so wall times are pessimistic and noisy
(the same configuration varied up to 3x between runs). `keccak` = plain p3-keccak-air (no bus);
`sha3` = SHA3-512 sponge AIR + Keccak-f perm AIR on the bus, messages of 482 bytes (7
permutations each, the plan's profile message) + one filler. Best run of `run1`/`run2` shown,
`run2` load in brackets.

**log_stacked_height 20** (the dev's app setting):

| N perms | mode | Keccak rows x cols | cells | prove s | verify s | proof bytes | peak RSS |
|---|---|---|---|---|---|---|---|
| 1 | keccak | 32 x 2,633 | 0.08 M | 2.84 (5) | 0.037 | 335,697 | 122 MB |
| 1 | sha3 | 32 x 2,634 + 1 x 1,428 | 0.09 M | 3.59 (6) | 0.030 | 382,933 | 124 MB |
| 64 | keccak | 2,048 x 2,633 | 5.4 M | 3.80 (6) | 0.041 | 397,921 | 237 MB |
| 64 | sha3 | 2,048 + 64 sponge rows | 5.5 M | 6.52 (8) | 0.053 | 448,277 | 276 MB |
| 1,024 | keccak | 32,768 x 2,633 | 86.3 M | 11.7 (10) | 0.055 | 1,350,513 | 2.33 GB |
| 1,024 | sha3 | 32,768 + 1,024 sponge rows | 87.8 M | 13.0 (13) | 0.17 | 1,416,277 | 2.36 GB |
| 4,096 | keccak | 131,072 x 2,633 | 345 M | 36.0 (15) | 0.15 | 4,405,537 | 9.24 GB |
| 4,096 | sha3 | 131,072 + 4,096 sponge rows | 351 M | 36.0 (20) | 0.15 | 4,522,581 | 9.40 GB |

**Stacked-height trade-off at N = 1,024 (sha3)**: log 18: 10.3 s, 4.46 MB proof; log 20: 13.0 s,
1.42 MB; log 22: 17.2 s, 0.67 MB (keccak-only: 8.7 / 11.7 / 12.7 s). N = 4,096 at log 22:
36.6-38.8 s, 1.39-1.45 MB. At small N the stacked height dominates: N = 1 at log 14 proves in
1.6-1.9 s even under load, at log 20 in 2.8-3.6 s.

Phase breakdown, sha3 N = 1,024, log 20, load 10.7 (12.5 s): main trace commit (RS encode +
Merkle of 88 M cells) 4.9 s (39%), zerocheck + LogUp-GKR 3.3 s (27%), stacked opening reduction
1.4 s (12%), WHIR 2.8 s (22%); PoW grinding 0.1-0.7 s depending on luck (20 query bits). Under
the plan's PQ mode grinding earns no credit and can be dropped for more queries.

**Sponge overhead** over the bare permutation: +2-11% wall at N >= 1,024 (1.7% more cells, two
102-field bus interactions per permutation on each side).

**Against the zkVM** (plan section 5.1: ~32.8 k RV32 instructions per permutation; the 1->2
payment, 35.7 M instructions, proves in ~27 min on this machine, i.e. ~45 us per instruction):
one permutation costs ~1.5 s of zkVM proving; in the dedicated AIR it costs 12.7 ms amortized at
N = 1,024 (13.0 s / 1,024) and 8.8 ms at N = 4,096: **~120-170x cheaper per permutation**, with a
single proof instead of ~109 segment proofs.

**Correctness tests** (`tests/sha3_air.rs`, all pass): digests read from the AIR trace equal
`sha3::Sha3_512` for 45 random/boundary-length messages (0, 71, 72, 143, 144 bytes, random up to
700) and for relation-shaped inputs (2,592-byte key, 474-byte framed opening, Merkle node,
4,562-byte framed statement), and the proofs verify. Refused (prover error or verifier rejection
of the batch-constraint/LogUp sum, checked to be protocol refusals, not panics): a flipped block
bit, a modified digest limb, a flipped Keccak-AIR cell, and four *internally consistent* wrong
computations with a valid permutation trace: Keccak-256 padding (0x01) instead of SHA3's 0x06, a
data mask extended over the padding byte, a broken chain (second block restarting from zero
state), a message without a final block; plus a duplicated permutation id.

---

## 6. Projection for a full 1->2 payment

Basis: the payment's Keccak work is measured directly (SHA3-512 through the full bus layer at the
payment's permutation count: N = 903 for v2, N = 570 for v2 + d2). The AIRs not yet built
(ML-DSA arithmetic, ML-KEM, AES-GCM, codecs, conservation, Poseidon2 commitment, lookup tables)
add ~9 M cells but ~1 M lookup interactions; assumption: **+30-60%** on top of the Keccak part
(they load LogUp-GKR, ~27% of today's time, more than the commit). Hardening factors from plan
5.3 (BabyBear^10 on sumcheck/WHIR, ~x1.8-2.8 overall since the base-field commit is ~40%;
Poseidon2-24 digests x1.2; ZK masks x1.1-1.3): **x2.5-4.5** in total. A compression/root layer
for a ~150-400 KB proof: **+30-60%**.

| Configuration | Keccak part (measured) | Full payment, 100-bit non-ZK | + PQ/ZK hardening | + compression (~150-400 KB) |
|---|---|---|---|---|
| CPU (20 threads, shared box, load 8-11), v2 | 16.3 s (bus layer, N = 903) | ~21-26 s | ~55-120 s | ~70-190 s |
| CPU, v2 + d2 | 11.1 s (bus layer, N = 570) | ~14-18 s | ~36-80 s | ~50-130 s |
| **GPU (RTX 4050 Laptop), v2** | **0.58 s** prove / 1.1 s e2e | ~0.8-1.8 s | ~2-8 s | ~3-13 s |
| **GPU, v2 + d2** | **0.36 s** prove / 0.68 s e2e | **~0.5-1.1 s** | **~1.3-5 s** | **~1.7-8 s** |
| v1 in the zkVM today (CPU) | | ~27 min, 85 MB | | |

Reading: with d2 on the laptop GPU the payment at today's parameters is projected at **about one
second**, Genoryn's class (~0.5 s, at ~160 *conjectured* classical bits, no in-proof signature
or envelope). The PQ/ZK hardening is the open multiplier (x2.5-4.5, plan estimate, not measured);
it falls on the GPU kernels like the rest, so ~1.5-5 s hardened is the realistic window on this
laptop GPU, less on a desktop GPU (an RTX 4090-class card has ~6-8x the 4050 Laptop's compute and
4x its memory bandwidth; not measured). Verification stays at 0.1-0.2 s (native).

Remaining levers, in order: (1) GPU (done: 20 times faster); (2) d2 (done in design + reference: halves the
Keccak trace); (3) measure and tune the hardened parameter set on GPU (log_blowup, stacked height,
query count; grinding contributes nothing under PQ mode and can go); (4) narrower Keccak
arithmetization (research); (5) Poseidon2 trees (plan 7.2b, not approved; would remove 224 more
permutations).

---

## 7. Fixed shape, ZK and PQ parameters

Each payment shape (n_in, n_out) is one AIR set with fixed heights (pads with non-exported
rows), so heights reveal only the shape, which is public anyway (number of nullifiers and
outputs). ZK and PQ128 come from the zk-backend fork (M1 salts done; M2 PQ params, M3/M4 masking);
the AIRs here are parameter-agnostic. Section 6 applies the plan's section 5.3 factors.

---

## 8. Effort estimate (one engineer, including differential tests; honest ranges)

| Sub-AIR | Status | Estimate |
|---|---|---|
| Keccak-f + sponge (SHA3-512/256, SHAKE128/256, squeeze rows) | **done**, tested, measured (CPU + GPU) | - |
| BLOCK / OUT / BYTE / BIT buses, blob/public/digest-bytes/eq AIRs, preprocessed assembler | **done** for hashing and Merkle | - |
| Merkle (membership + origin), index < count comparator | **done**, differential vs `MerklePath::root` / `check_inclusion` | - |
| GPU proving path (CUDA backend, Windows build) | **done** for all current AIRs | - |
| d2: native reference (`verify_d2`, `D2Key`, P2Commit), binding hash in AIR | **done** | - |
| d2: Poseidon2-24 commitment AIR (p3-poseidon2-air or OpenVM's `poseidon2-air`) over the POLY bus | next | 1 week |
| Codec field extraction (amounts, versions, policy, asset ids) from blob bytes; XOF readers on OUT | | 1-2 weeks |
| Range/bitwise/S-box tables (OpenVM primitives) | | 0.5 week |
| Conservation, versions, policy, maturity, commitment inequality | | 1-2 weeks |
| mod-q arithmetic + NTT/INTT AIR (shared by ML-DSA, ML-KEM) | | 3-4 weeks |
| ML-DSA-87 verify with d2 (decoders incl. hint strictness, SampleInBall, UseHint, norms; no ExpandA) | | 3-5 weeks |
| ML-KEM-1024 encaps (decode/modulus, SampleNTT, CBD, compress/encode) | | 3-4 weeks |
| AES-256-GCM (key schedule, rounds, GHASH, tag) | | 3-4 weeks |
| Integration, fixed shape, public-value interface, differential harness vs `check_transport_payment` (d2 variant) incl. all refusal fixtures | | 3-4 weeks |
| **Remaining total** | | **~19-28 engineer-weeks**; with 2-3 parallel tracks **8-13 weeks** |

**Next sub-AIR: the mod-q NTT/INTT AIR** (shared by ML-DSA-87 and ML-KEM-1024), together with
the Poseidon2-24 commitment AIR for d2 (they meet on the POLY bus: committed ``/`t^1'`
coefficients feed the pointwise products). Reason: it is the largest remaining correctness and
cost risk (mod 8,380,417 needs limb arithmetic in BabyBear) and every remaining heavy component
uses it; `verify_d2` already fixes the exact computation it must reproduce.

---

## 9. Reproduce

```
cargo test --release                       # 22 tests: sponge, Merkle, d2 (differential + negative)
cargo build --release --bin bench
bench/run.sh 20 1 64 1024 4096             # JSON lines: prove/verify s, proof bytes, peak RSS
bench/run_quiet.sh "sha3 903 20" ...       # same, each run waits for load average < 4
# GPU: see gpu/README.md (Windows build of the CUDA backend)
BENCH_TRACE=1 RUST_LOG=info target/release/bench sha3 1024 20   # per-phase breakdown
```

Permutation count script: see `bench/perm_count.py`.

---

## 10. d2 key binding (owner-approved 2026-11-29; cryptographer review = mainnet gate)

**Status:** designed here, native reference implemented and differentially tested
(`src/mldsa.rs`, `tests/mldsa_d2.rs`), binding hash proven through the AIR byte layer. The
Poseidon2-24 commitment AIR and the ML-DSA arithmetic AIRs that consume the committed values are
the next implementation steps. Only the payment-air v2 path changes: `z0-relation`, the v1
relation, the guest and all pins are untouched.

### 10.1 What changes

FIPS 204 verification uses the public key only through three derived values, which `ml-dsa
0.1.1` itself precomputes in `VerifyingKey` (`verifying.rs`, `precomputed_values`):

* ` = ExpandA(rho)` - 8 x 7 polynomials in NTT domain (56 SHAKE128 streams, 280 Keccak-f
  permutations, the single largest in-circuit cost);
* `t^1' = NTT(t1 * 2^13)` - 8 polynomials (8 NTTs);
* `tr = SHAKE256(pk, 64)` (20 permutations).

v1 binds the note to the owner by `owner_key_binding = SHA3-512(pk)` (37 permutations) and the
circuit recomputes all three. **d2** binds the note to those values instead:

```
C_A = P2Commit(tag 1,    coefficients, order [r][s][i], each in [0, q))     14,336 elems
C_T = P2Commit(tag 2, t^1' coefficients, order [r][i],    each in [0, q))     2,048 elems
owner_key_binding_d2 = hash_fields("z0.relation-v2.owner-key-binding.d2.v1", [tr, C_A, C_T])
                     = SHA3-512(u32be len || field ...)                        (4 permutations)
```

`P2Commit`: Poseidon2 over BabyBear, width 24 (Plonky3 `default_babybear_poseidon2_24`), sponge
with rate 8 / capacity 16, `state[8] = tag`, `state[9] = input length` before absorbing (fixed
lengths, multiples of 8, so no padding), output = 16 elements (two squeezes of 8), encoded as
64 bytes (u32 little-endian). This is the hash the plan already selects for the inner proof
layers (plan 4.3, question H); every coefficient is range-checked `< q` by the ML-DSA AIRs that
consume it, so the field encoding is injective.

In-circuit, P7 becomes "the note's `owner_key_binding` = `owner_key_binding_d2` computed from
witness (`tr`, ``, `t^1'`)" and P8 becomes `verify_d2` (FIPS 204 Verify from those values; the
signature decoding, `||z||inf`, hint strictness, SampleInBall, u, UseHint and the `c~` check are
unchanged). Cost: 903 -> **570** Keccak-f permutations (2^15 -> 2^14 Keccak rows, i.e. half the
dominant trace), 24 -> 16 NTTs, plus 2,048 Poseidon2-24 rows (~1 M cells).

### 10.2 What the capability / address binds

A new receiver capability version (proposed `RECIPIENT_CAPABILITY_VERSION = 3`) with the same
fields as v2 - chain id, owner key binding, nullifier-secret binding, ML-KEM recipient key - where
the owner key binding is `owner_key_binding_d2` (still 64 bytes). Notes created for a v3
capability use a new opening/commitment domain and encoding version (proposed
`note-opening.v3` / `note-commitment.v3`, encoding version 3); the 410-byte layout is unchanged,
so commitments, nullifiers, trees, envelopes and the statement format are unchanged in size. The
note's encoding version is inside the private opening; the v2 relation accepts only version-3
input notes (version-2 notes would need the v1 binding and ExpandA in-circuit).

### 10.3 Wallet computation

At key creation (and whenever a capability is exported) the wallet runs
`D2Key::from_pk(pk)` (pkDecode, ExpandA, NTT(t1*2^13), tr) and `binding()`: deterministic, a few
milliseconds, no secret involved. The wallet stores `(, t^1', tr)` or recomputes them before
proving a spend (the prover needs them as witness). A hardware signer only signs; any device that
holds `pk` can recompute and check the binding, so the binding is publicly verifiable from `pk`
exactly like `SHA3-512(pk)` is today.

### 10.4 Migration

* v1 dev notes (capability v2, `SHA3-512(pk)` binding) remain spendable **only through the v1
  relation** (OpenVM guest) under the existing `payments` pins; nothing about them changes.
* The v2 relation (dedicated AIRs) gets its own pin set (`zk_payments`, relation `v2-air`, plan
  7.4) and spends only version-3 notes.
* Wallets publish v3 capabilities from an activation height on; a holder of v1 notes migrates by
  one v1 spend to its own v3 capability (a normal payment; fees as usual). Both relations stay
  valid until an owner-chosen sunset height for v1 spends (if ever).
* Privacy note: during the migration window, which relation a spend uses reveals whether the
  spent note predates the switch (an anonymity-set split). Recommend a time-boxed window.

### 10.5 Security argument (for cryptographer review)

Claim: for an honestly derived binding, the v2 relation accepts a spend authorization iff
ML-DSA-87 `Verify(pk, M', sigma)` with z0's context string accepts, except with the probability of a
collision in SHA3-512 or in the Poseidon2-24 sponge commitment.

1. *Equivalence of the computation.* `verify_d2(D2Key::from_pk(pk), ctx, M', sigma)` is FIPS 204
   Verify with the derived values precomputed; `ml-dsa 0.1.1` does the same internally.
   Differential tests (`tests/mldsa_d2.rs`) agree with `z0_crypto::verify_authorization` on
   valid signatures and on every tampered message, context and signature byte tested (c~, z,
   hint indices and counts), and refuse perturbed ``, `t^1'`, `tr`.
2. *Binding.* The note (via its commitment, membership and the statement's nullifier) fixes
   `b = owner_key_binding_d2`. A spender must supply `(tr', ', t^1')` hashing to `b`. Unless it
   finds a SHA3-512 collision or a P2Commit collision (16-element output, 16-element capacity:
   ~2^248 classical generic sponge bound, ~2^165 quantum BHT; algebraic-hash assumption, plan
   question H), these equal the honest owner's values.
3. *Unforgeability.* With honest values the AIR checks exactly the FIPS 204 verification
   equations, so an accepted spend without the signing key is an ML-DSA-87 EUF-CMA forgery on
   `M'` (which binds the statement digest, as in v1). Requirement C (nullifier secret alone does
   not suffice) holds as in v1. The B1 extractor-cost caveat is unchanged.
4. *`tr` binding.* ML-DSA's `tr = H(pk)` ties signatures to the key (no key substitution); d2
   commits `tr` from the honest `pk`, so this is preserved.
5. *Malicious owners.* An owner can bind arbitrary values (e.g. a degenerate `` making
   signatures trivial). This only weakens notes paid to its own capability - equivalent to
   publishing its signing key, which v1 cannot prevent either. Third parties that hold `pk` can
   detect it by recomputing the binding (deterministic); wallets must check their own binding
   before publishing a capability.
6. *What is new versus v1:* reliance on Poseidon2-24 collision resistance for the ``/`t^1'`
   commitments (v1 relied on SHA3-512 only for the key binding). Alternative without a new hash
   assumption: commit `` with SHA3-512 - but hashing 41 KB costs ~570 permutations, more than
   ExpandA, so d2 only pays with an algebraic commitment. Questions for the cryptographer: (a)
   accept P2Commit (width 24, rate 8, capacity 16, 16-element output, tag + length IV) as a
   binding commitment at the PQ target; (b) confirm the reduction in 1-5, in particular that the
   proof's knowledge soundness lets the reduction extract `(tr, , t^1', sigma)`.

---

## 11. Third pass (2026-11-29): NTT, Poseidon2 commitment, ML-DSA-87 (d2) verify AIRs

All proven with the upstream 100-bit non-ZK parameters; GPU = RTX 4050 Laptop (warm runs), CPU
= the shared 20-thread box (load in brackets). `bench/results/gpu_run1.jsonl`, `run5.jsonl`.

| Component | Rows / cells | Tests | GPU prove | CPU prove |
|---|---|---|---|---|
| Shared NTT/INTT AIR (`ntt.rs`), ML-DSA d2 workload (8 NTT + 8 INTT) | 18,432 rows, 1.2 M cells | schedules = `mldsa::ntt`, negacyclic products for both moduli, non-canonical products/outputs and carries refused (6) | 0.08 s | 7.5 s (17) |
| same, ML-KEM x2 workload (8 NTT + 10 INTT) | 18,688 rows, 1.2 M cells | | 0.07-0.08 s | 7.8 s (18) |
| Poseidon2-24 commitment AIR + d2 binding (`p2commit.rs`, `d2air.rs`) | 4,096 x 523 + byte layer, 2.7 M cells | trace = native P2Commit; consistently wrong , consumer mismatch, wrong tr, tampered cell refused (6) | 0.25-0.30 s | 7.9 s (26) |
| **ML-DSA-87 verify, d2 (`mldsa_air.rs`), complete** incl. commitments, NTTs, mu, c~-prime, SampleInBall stream, binding | 20 AIRs, 5.0 M cells, 2.16 MB proof | 2 real signatures prove; wrong message, tampered z, norm violation, unsorted hint, wrong binding refused, each by the intended check (6) | **0.33-0.35 s** | 9.6 s (21) |

Refusal reasons were checked with the backend debugger (`debug_refusal_reasons`, ignored test):
wrong message and tampered z fail the c~-prime = c~ equality (EqAir on BYTE); the norm violation
fails the ZDecodeAir range check; the unsorted hint fails the HintAir order range check; the
wrong binding fails the binding equality.

ML-DSA design notes: z is unpacked 2 coefficients per 5 signature bytes with the norm check as
two 20-bit range checks; HintBitUnpack strictness is enforced with per-polynomial prefix masks
(`[k < end_i]`, monotone in k and i, sums equal the counts) plus a range-checked increase between
neighbours in the same polynomial, and the hint bits reach UseHint as a multiset on a HINT bus
(positions are distinct by the strict order); SampleInBall runs as a rejection loop over the
SHAKE256(c~) stream (2 squeeze blocks = 264 candidate bytes; needing more has negligible
probability and would make the prover fail: a completeness limit, not a soundness one) with
offline memory checking (timestamped MEM bus, range-checked timestamp order) for `c`;
Decompose/UseHint handle the `r - r0 = q - 1` case with an is-equal gadget.

Remaining for the full payment: ML-KEM-1024 encaps (sampling, base multiplication,
compress/encode), AES-256-GCM, codecs/conservation, and the integration harness against
`check_transport_payment`.

---

## 12. Complete 1 -> 2 payment in one proof (fourth pass, 2026-11-30)

New components: ML-KEM-1024 encapsulation check (`kem.rs`, `kem_air.rs`), AES-256-GCM
(`aes.rs`, `aes_air.rs`), codec / version / maturity / conservation checks (`checks.rs`, `ConstAir`),
the v1 key mode (`mldsa_v1key.rs`: SHA3-512(pk), tr, ExpandA rejection sampler, t1 decode + NTT),
the payment composition and its verifier entry point (`payment.rs`), and the PA-1 verifier
(`verifier.rs`).

### 12.1 What the payment proof contains

One proof, 49 AIRs (v1 key mode) / 48 AIRs (d2): Keccak-f + three sponge rates, assemblers,
digest bytes, blob / public / equality / constant bytes, Merkle levels (membership + origin) and
the index comparator, ML-DSA-87 (z decode, hint, SampleInBall with offline memory, pointwise,
UseHint;  from ExpandA (v1) or the Poseidon2 commitment (d2)), 2 x ML-KEM-1024 (ek decode with
the modulus check, SampleNTT, CBD, base multiplication, compress/encode), 2 x AES-256-GCM (S-box,
byte XOR table, key schedule, rounds, CTR, GHASH, tag), version / maturity / conservation, one NTT
AIR per modulus and the range table.

The prover takes the PRIVATE PROVER input bytes (`transport.rs` format) that
`check_transport_payment` decides. The verifier (`PaymentVerifier`) takes the canonical statement bytes
and the ledger-supplied `TransportContext`, checks natively the public parts of `check_transport_payment`
(statement framing and canonicity, context equality, accepted anchor, the 1 -> 2 shape, distinct
output commitments, envelope shapes, origin capacity), rebuilds every public value (including the
authorization M', both output encryption contexts and the maturity thresholds) and verifies the
proof against them (audit PA-1).

### 12.2 Differential results (`tests/payment_air.rs`)

Fixtures: real ML-DSA-87 / ML-KEM-1024 / AES-256-GCM via z0-relation and z0-crypto,
depth-32 membership and a real `OriginFrontier` origin tree; the oracle is
`evaluate_transport_payment` (= `check_transport_payment` after decoding). Every case: the proof is accepted
(prove + `PaymentVerifier::verify`) **iff** the oracle accepts.

| Case | Oracle | Circuit |
|---|---|---|
| valid, reward origin at exact maturity (age 10,080) | accept | accept |
| valid, ordinary origin, zero fee | accept | accept |
| nullifier secret byte | NullifierSecretMismatch | refused |
| signature z byte / c~ byte | SignatureFailed | refused |
| membership sibling / index | MembershipFailed | refused |
| owner public key | OwnerKeyMismatch | refused |
| input amount | NullifierMismatch | refused |
| input creation version | VersionMismatch | refused |
| output encryption randomness | AuthenticationFailed | refused |
| output recipient key | RecipientKeyMismatch | refused |
| output opening blinding | CommitmentMismatch | refused |
| origin record height / origin sibling | Origin(InvalidPath) | refused |
| origin index beyond count | Origin(InvalidPath) | refused |
| immature reward (parent - 1) | ImmatureReward | refused |
| carried context differs | ContextMismatch | refused (prover) |
| statement fee | SignatureFailed | refused |

Plus: a valid proof of payment A is refused for statement B and for A's statement with another
context (PA-1 at payment level); a d2 (v3-note) payment proves in d2 mode and is refused by the v1
kernel (owner key mismatch), as designed. Not yet covered: shapes other than 1 -> 2, membership
depths other than 32 (the fixed-depth deviation of section 1), and bond notes.

### 12.3 Measurements, full 1 -> 2 payment (100-bit, non-ZK upstream parameters)

| | cells | GPU prove | GPU e2e | CPU prove (load) | verify | proof | peak RSS (CPU) |
|---|---|---|---|---|---|---|---|
| v1 key mode (differential relation) | 95.1 M | **1.18-1.24 s** | 2.2-2.3 s | 29.4 s (15) | 0.6-1.1 s | 6.29 MB | 4.2 GB |
| d2 key mode | 51.9 M | **1.11-1.12 s** | 2.8-2.9 s | 28.4 s (17) | 0.6-0.9 s | 5.69 MB | 3.4 GB |

GPU: RTX 4050 Laptop (6 GB). End-to-end includes copying the proving key (preprocessed wiring of
48-49 AIRs) to the device each run; a resident prover pays that once. Keygen (one-time) is 57-64 s
on the CPU. Proof sizes are uncompressed (no recursion layer yet).

Observations: (1) with every component in one proof, d2 saves 45% of the cells but only ~5% of
GPU time: the GPU time is now dominated by the number of AIRs and interactions (LogUp-GKR),
not by Keccak; (2) the next speed-ups are therefore AIR consolidation (fewer, wider AIRs; merging
the per-output AIR instances), fewer lookup interactions (byte-limb packing in the BYTE bus, a
bigger XOR table width), and a smaller stacked height for the GPU path, before any parameter
hardening.

### 12.4 Projection

Measured today: ~1.2 s prove on a laptop GPU for the complete relation (ML-DSA-87 + 2 x ML-KEM +
2 x AES-GCM + SHA3-512 everywhere). With the plan's PQ/ZK hardening (x2.5-4.5, not measured) and a
compression layer (+30-60%), ~4-9 s on this laptop GPU; ~1-2 s on a desktop-class GPU (estimate).
The consolidation work above is the main lever left at fixed parameters.

## 13. Speed at fixed parameters (step 1 after M7)

### 13.1 Where the GPU time goes

Per-phase GPU trace of the v1 payment (`BENCH_TRACE=1`; RTX 4050 Laptop, power and thermal
capped, so single runs vary by +-10%; medians of 6-7 runs are reported below):

| phase | ms | scales with |
|---|---|---|
| main trace commit (RS encode + Merkle, 2^20 x 71-91 stacked columns) | 240-330 | cells |
| LogUp-GKR | ~58 | interactions |
| zerocheck round 0 | 300-340 | Keccak-f rows (~150 ms) + constraint count of the wide AIRs |
| zerocheck MLE rounds | 100-140 | monomials |
| stacked reduction | ~70 | stacked width |
| WHIR opening | 200-250 | stacked cells |

Timestamped per-AIR events (`BENCH_EVENTS=1`) inside round 0: Keccak-f ~150 ms; the three
sponge AIRs (2.8-6.3 k constraints each at heights 128-512) ~45 ms; GHASH (39 k DAG nodes) ~20 ms;
PublicBytes (4,765 interactions) ~15 ms; everything else a few ms each. Probe AIRs: the fixed
cost of an extra small AIR is ~1 ms (48 trivial AIRs prove in 0.10 s), and a 9,000-constraint
AIR at height 32 costs ~40 ms. **AIR count alone is not the bottleneck; Keccak-f (cells and
constraints) and a handful of constraint-heavy AIRs are.**

### 13.2 Changes

* **Keccak-f split** (`keccakf_split`): 926 permutations (v1) padded to 2^15 rows (32% padding);
  now one fully used 2^14 instance + one 2^13 instance (ids stay unique across instances, so the
  KECCAK_STATE multiset is unchanged). Cells 95.1 M -> 73.5 M.
- **One KEM instance per AIR kind for all outputs** (needed anyway for 8 outputs): POLY ids and
  objects moved to preprocessed columns, padding rows copy row 0 with `real = 0` and zero key
  multiplicities. AIRs 49 -> 44 (v1), 48 -> 42 (d2).
* **Resident proving key** (the wallet/prover-service case): the key is copied to the device
  once; per proof only the traces move, uploaded row-major and transposed on the device
  (`transport_matrix_h2d_row`): trace upload 0.18-0.26 s -> 0.06 s.
* Stacked height sweep (log 18-22): 19-20 best on this GPU; 20 kept (smaller proofs).
  `zerocheck_save_memory = false` and preallocated VPMM pages: within noise (<= 2%).

### 13.3 Results (full 1 -> 2 payment, 100-bit upstream parameters, `bench/results/gpu_run2.jsonl`, `run6.jsonl`)

| | cells | AIRs | GPU prove warm | GPU e2e warm | GPU e2e cold | CPU prove (load) | proof | peak RSS (CPU) |
|---|---|---|---|---|---|---|---|---|
| v1, before (M7) | 95.1 M | 49 | 1.18-1.24 s | - | 2.2-2.3 s | 29.4 s (15) | 6.29 MB | 4.2 GB |
| **v1, now** | 73.5 M | 44 | **1.04 s** (min 0.94) | **1.10 s** | 2.27 s | **22.5 s** (15) | 5.42 MB | 3.3 GB |
| d2, before | 51.9 M | 48 | 1.11-1.12 s | - | 2.8-2.9 s | 28.4 s (17) | 5.69 MB | 3.4 GB |
| **d2, now** | 51.9 M | 42 | **0.97 s** (min 0.94) | **1.01 s** | 2.80 s | **18.8 s** (21) | 4.97 MB | 3.1 GB |

Warm = proving key resident on the device, traces uploaded per proof (end-to-end includes the
upload); cold = new engine and key upload per proof (a one-shot CLI prover). Keygen is one-time
(42 s CPU). Soundness of the real verifying key (upstream `SoundnessCalculator::calculate_from_vk`):
100.09 bits (WHIR query/shift bound), LogUp 102.7, constraint batching 111.0 - unchanged by the
split and the merge. Note: the payment exceeds two of the *documented assumptions* of the app
parameter set (PublicBytes has 4,765 interactions > 1,000; two sponge AIRs have 5.1 k / 6.3 k
constraints > 5,000; 33 k columns > 30 k), but the calculator run on the actual key gives the
numbers above; the PQ128 fork parameters must be re-checked the same way.

Remaining levers (not done; estimated <= 10-15% each on this GPU): XOR via the 8-bit lookup
in the sponge instead of bit columns (-45 ms round 0), a narrower GHASH, packing PublicBytes, and
a Keccak-f AIR with fewer columns per round (the dominant term).

## 14. Shapes 1..8 -> 1..8 (step 2)

Every shape `n_in -> n_out` with 1 <= n <= 8 (`MAX_PAYMENT_ITEMS`) is a fixed program
(`payment_program(mode, Shape)`); the verifying key depends only on (shape, key mode), so a
deployment pins one key per shape. **The AIR count does not grow with the shape**: every
per-item component is one AIR instance for all items.

| component | multi-instance mechanism |
|---|---|
| ML-DSA-87 (ZDecode, Hint, Signs, Sib, CMem, Pointwise, UseHint) | instance `u` in preprocessed columns: POLY ids `+ 10,000 u`, HINT polys `+ 8 u`, SIGN indices and MEM addresses `+ 256 u`, objects per row; Hint/Signs one row per input; Sib `first`/`last` flags per instance (padding rows belong to the last one) |
| v1 key (RejNTT, T1Decode), d2 commitment (Poseidon2) | rows / specs of every key, POLY ids offset as above |
| ML-KEM-1024, AES-256-GCM | one instance per kind for all outputs (section 13) |
| origin index comparator | one row per input, BIT labels `32 u + level` |
| version, maturity | one row per input (objects preprocessed) |
| conservation | one row: pairwise asset-equality flags (`D = Sum(a_x - a_y)^2`, `e = [D = 0]`), per item `L_x = Sum_in e*amount`, `R_x = Sum_out e*amount + e*fee`, `L_x` normalised with no final carry (< 2^64), `L_x - R_x = 0` by a signed carry chain; for every item = the v1 per-asset map equality with zero amounts skipped and `checked_add` overflow refused |
| public bytes | 256 per row with a one-hot row selector (a single row would put 4.8 k (1 -> 2) to 17.5 k (8 -> 8) interactions in one AIR) |

Padding rows of the multi-instance AIRs copy a real row with `real = 0`; every interaction is
gated by `real` and every key multiplicity is forced to 0 off real rows. The verifier checks
natively (public data) the shape, distinct nullifiers and distinct output commitments.

### 14.1 Differential results

v1 key mode: oracle `evaluate_transport_payment` on the same bytes. d2 key mode (v3 notes, which
the kernel cannot decide): oracle = the kernel on the **v1 twin** (same owners, recipients,
amounts and randomness, the same mutation). Mutations per shape (`tests/common/cases.rs`):
inputs 0 and last (nullifier secret, signature z / c~, membership sibling / index, owner key,
amount, creation version, origin height / sibling), swapped signatures of inputs 0 and 1,
outputs 0 and last (encryption randomness, recipient key, blinding), outputs exceeding inputs by
one unit (conservation), origin index beyond count, immature reward, context, fee.

GPU-side suite (`z0-gpu-bench diff <n_in> <n_out> <v1|d2> all`, logs in `bench/results/diff/`;
each case = witness build + GPU proof + `PaymentVerifier` on the CPU with the pinned key):

| shape | key | cases | agree | valid cases | notes |
|---|---|---|---|---|---|
| 1 -> 2 | v1 | 22 | 22 | 1 | the M7 shape |
| 2 -> 2 | v1 | 33 | 33 | 1 | two assets (odd items in a second asset) |
| 1 -> 1 | d2 | 19 | 19 | 1 | |
| 2 -> 2 | d2 | 33 | 33 | 1 | two assets |
| 3 -> 5 | d2 | 33 | 33 | 1 | two assets, non-power-of-two counts (padding rows) |
| 4 -> 4 | d2 | 33 | 33 | 1 | two assets |
| **8 -> 8** | d2 | 33 | 33 | 1 | two assets, the maximum |

206 cases, all agree; every valid payment is accepted and every mutation is refused by both
(the conservation case is a consistent witness whose outputs exceed the inputs by one unit:
`ConservationFailed` in the kernel, refused by the conservation AIR). CPU suite
(`tests/payment_air.rs`): the 1 -> 2 v1 differential, v1 2 -> 2 with two assets and the
conservation case, d2 1 -> 1 / 2 -> 2 / 1 -> 3 twin differentials, PA-1 binding, and the backend
debugger on v1 1 -> 2, d2 1 -> 2, d2 2 -> 2 and v1 3 -> 2 (two assets). `tests/checks_air.rs`
adds 3-input / 3-output multi-asset conservation, per-input maturity and version, and a
per-asset input total reaching 2^64 (refused).

### 14.2 GPU measurements (RTX 4050 Laptop, key resident, median of 3 warm runs)

| shape | key | cells | AIRs | prove | e2e (with trace upload) | proof | verify (CPU) |
|---|---|---|---|---|---|---|---|
| 1 -> 2 | d2 | 51.9 M | 42 | 0.74 s | 0.79 s | 5.54 MB | 0.88 s |
| 2 -> 2 | d2 | 67.3 M | 42 | 0.87 s | 0.93 s | 5.81 MB | 0.91 s |
| 4 -> 4 | d2 | 133.3 M | 43 | 1.25 s | 1.36 s | 6.63 MB | 0.98 s |
| **8 -> 8** | d2 | 265.3 M | 43 | **2.03 s** | **2.30 s** | 8.27 MB | 1.11 s |
| 1 -> 2 | v1 | 73.5 M | 44 | 0.88 s | 0.94 s | 5.99 MB | 0.87 s |
| 2 -> 2 | v1 | 110.8 M | 44 | 1.11 s | 1.19 s | 6.42 MB | 0.94 s |
| 4 -> 4 | v1 | 220.2 M | 44 | 1.71 s | 1.88 s | 7.76 MB | 1.09 s |
| 8 -> 8 | v1 | 439.1 M | 44 | - (GPU out of memory, 6 GB) | | | |

(1 -> 2 is faster than in section 13 - 0.74 / 0.88 s vs 0.97 / 1.04 s - mostly from the
multi-row PublicBytes and the instance-merged ML-DSA AIRs; thermal state also differs.)
Soundness on the real keys (`SoundnessCalculator::calculate_from_vk`): 100.09 bits for 1 -> 2
and 8 -> 8 (LogUp 102.7, constraint batching 111.0). 8 -> 8 d2: max 1,056 interactions per AIR,
max 6,271 constraints per AIR (sponge, SHAKE128 rate), 25.9 k columns (now under the documented
30 k). v1 8 -> 8 (ExpandA in-circuit for 8 keys, 6,800 Keccak-f permutations) does not fit the
6 GB laptop GPU nor 15 GB of WSL RAM on the CPU; v1 is only needed for the dev profile's
1 -> 2 and 2 -> 2 (d2 is the release path).

## 15. Integration path into z0 (design only, step 3)

Nothing here is implemented; it is the plan for the node, ledger and wallet changes. It builds on
the audit proposal for AG-1.

### 15.1 Two suites, two phases

payment-air has two relations, and they enter z0 differently:

| suite | relation | notes it spends | what changes on chain |
|---|---|---|---|
| `PA2-V1` | v1 semantics exactly (owner binding `SHA3-512(pk)`, ExpandA in-circuit); differential against `check_transport_payment` | today's v2 notes (pool v2) | only the proof system: a new verifier for the same statements |
| `PA2-D2` | d2 owner binding (`hash(tr, C_A, C_T)`, Poseidon2-24 key commitments) | v3 notes in a new pool | the note format: new pool, trees and migration (cryptographer gate) |

* **Phase A, proof-system switch with unchanged notes.** Register `PA2-V1` next to the current
  OpenVM suite at height `H_A`. Statements, notes, trees, nullifiers and the context
  are unchanged, so no migration is needed. Keep the old suite until `H_A + payment_window`,
  so payments proven before `H_A` still land, then sunset it.
* **Phase B, v3 notes.** From `H_B`, wallets create v3 outputs (owner binding = d2) in a separate
  v3 note tree and origin tree, with versioned nullifier domains so v2 and v3 nullifier sets
  cannot collide. `PA2-D2` spends v3 notes against v3 anchors. A turnstile transaction spends
  v2 notes (`PA2-V1`) into v3 outputs, with public per-pool value counters (audit proposal,
  items 1-6). `PA2-D2` is about 15-25% faster than `PA2-V1` at 1 -> 2 and 2 -> 2, and the only
  one that fits 8 -> 8 on a 6 GB GPU.

### 15.2 Transaction and ledger

* `PaymentTx` gains `proof_suite: u16`, hashed into the block id with the other fields:
  `{statement, proof, reference_height, proof_suite}`. The proof bytes stay opaque to the ledger.
* The shape is not a separate field: it comes from the canonical statement
  (`input_nullifiers.len()`, `outputs.len()`), which the ledger already decodes. The verifier
  refuses a proof whose statement shape has no pinned key (`PaymentVerifier::verify` already
  refuses a shape different from its own).
* The ledger looks up the verifier by `(protocol_version, proof_suite)` in a registry the node
  builds once from `network.json`. A suite outside its activation window is refused like an
  unknown suite (`UnknownProofSuite`, consensus error). The context (`TransportContext`: chain id,
  protocol version, tag, accepted anchor, origin count and root, parent height) is unchanged and
  derived by the ledger for every suite: `PaymentProofVerifier::verify(statement, proof, ctx)` is
  exactly the `PaymentVerifier::verify` signature.
* Within a block, mixed suites are allowed while their windows overlap; nullifier uniqueness and
  anchor rules are suite-independent.

### 15.3 network.json pins

```json
"payment_suites": [
  {
    "suite": 2,
    "name": "PA2-V1",
    "protocol_version": 1,
    "activation_height": 120000,
    "sunset_height": null,
    "params_id": "app_params_with_100_bits_security(20), payment-air <commit>",
    "keys": "payment-suites/pa2-v1/",
    "manifest_sha3_512": "<128 hex>"
  }
]
```

* `keys` is a directory with one verifying key per shape (`vk_<n_in>x<n_out>.bin`, up to 64
  per suite). The manifest is the list `(shape, sha3_512(vk bytes))` in shape order, and
  `manifest_sha3_512` pins it; z0d refuses to start if any listed key is missing or mismatched,
  or if a suite is configured but the binary lacks its verifier feature (`payment-air`). Shapes
  that are not in the manifest are simply refused (an operator can ship 1 -> 1 .. 2 -> 2 first).
* The pins come from the operator's own reviewed build (keygen is deterministic: the keys are
  functions of the shape programs and the parameter set; two keygens give the same `pre_hash`,
  `examples/keygen_det.rs`), never from the network, a peer or a
  prover, like the current `payments` pins. The existing `payments` object becomes the suite-1
  entry (OpenVM) with the same fields.
* Key sizes: today's keys are built by `engine.keygen` of the shape's AIRs (preprocessed wiring
  included); keygen takes 40-70 s per shape on the CPU, once per release.
* When the fork's PQ128 + hiding + ZK parameters land (M3.4), they become a new suite id with
  its own keys and `params_id`, absorbed into the transcript right after `pre_hash` (audit item 3),
  so a node supporting two parameter sets cannot confuse them. The per-AIR profile and the
  `SoundnessCalculator` run on each real key are part of the release checklist (section 13 note).

### 15.4 Wallet prover

* **Library.** The wallet calls `payment_air::payment::build_payment(fields, ctx, mode)` with
  the same private prover input it builds today (`encode_private_transport_input` layout), then a
  prover backend. The proving key per shape is generated locally from the shape (deterministic,
  no download) and cached on disk; its verifying key digest is compared with the pinned manifest
  before the first proof, so a wallet never proves against a key the network does not accept.
* **GPU (CUDA, Windows and Linux).** `openvm-cuda-backend` built with CUDA 13 (MSVC compat shim on
  Windows, `VPMM_VA_SIZE` set under WDDM). A long-running prover keeps the proving key resident
  on the device (section 13): 0.8-1.2 s end to end for 1 -> 2 / 2 -> 2, 2.3 s for d2 8 -> 8 on a
  laptop RTX 4050. Detection at start: a CUDA device with >= 6 GB free and the shape's estimated
  peak (cells x ~16 B; v1 8 -> 8 does not fit 6 GB) or fall back to the CPU.
* **CPU fallback.** Same library, `BabyBearPoseidon2CpuEngine`: 19-23 s for 1 -> 2 on a busy
  20-thread machine, 3-4 GB RAM; larger shapes scale roughly with cells (8 -> 8 d2 about 5x).
* **Privacy of the witness.** The private input holds secrets: kept in `Zeroizing` buffers as
  today, never written to disk or logs; the GPU path copies traces to device memory, which is
  freed (not zeroed) by the CUDA allocator: a wallet should release the engine after use on
  shared machines (open item for the GPU memory pool).
* **Shape choice.** The wallet picks the smallest supported shape covering its inputs and
  outputs (adding a zero-value change output is always possible; zero-amount items are allowed
  by the relation and skipped by conservation).

### 15.5 Open items before consensus use

1. PQ128 + hiding + ZK parameters (the fork's `zk` feature, M3.4); then re-run the calculator on
   the real keys of every shape.
2. Membership depth and origin depth are fixed at 32 (section 1 deviation); a node with
   another `MAX_MERKLE_DEPTH` needs other programs.
3. Bond notes (stake) are not covered by these programs.
4. Compression / recursion layer (proofs are 5.5-8.3 MB uncompressed).
5. Independent review of the multi-instance offsets (POLY/HINT/SIGN/MEM/BIT label spaces) and
   the conservation AIR.

## 16. Audit follow-ups

### 16.1 PA-3: constraints per AIR (done)

The sponge AIR had up to 6,271 constraints (SHAKE128 rate), above the 5,000 per AIR the app
parameter set documents. Two per-bit constraint families are now per 16-bit limb: squeeze rows
absorb a zero block (`is_sq * limb = 0`) and the first block starts from a zero rate
(`is_first * in_limb = 0`); since the bits are boolean, a limb is zero iff its 16 bits are.
Sponge AIRs now have 2.0 k / 3.1 k / 3.8 k constraints (rates 9 / 17 / 21); the largest AIR has
3,751 (Keccak-f 3,183). Calculator on the real keys: 100.09 bits total, constraint batching
111.0 -> 111.75. Differential after the change (`bench/results/diff/pa3_*`): d2 1 -> 2 22/22,
2 -> 2 33/33, 8 -> 8 33/33; `tests/sponge_air.rs` 10/10. All documented assumptions now hold
for d2 8 -> 8: max 1,056 interactions per AIR (limit 1,000: the calculator on the real key is
the reference), 3,751 constraints, 25.9 k columns, 43 AIRs.

### 16.2 PA-4: witness data in freed GPU memory (done, z0 fork only)

The CUDA memory pool (`openvm-cuda-common` VPMM and the CUDA async allocator) hands freed
memory to the next allocation of the process unchanged. Check (`z0-gpu-bench zeroize`, a buffer
of 0xA5 freed and the same size allocated again at the same address): **all 64 MB / 8 MB / 1 KB
of the old bytes are readable** without the fix. Fix in the fork (zk-backend 6b2c455, feature
`zeroize-on-free` on `openvm-cuda-common` / `openvm-cuda-backend`, off by default, never
upstream): `d_free` memsets the buffer to zero on its allocating stream before it returns to the
pool; the pool records its reuse event after the memset. With the feature: 0 stale bytes.

Cost (payment GPU bench with the fork's cuda-common patched in, medians of 4,
`bench/results/pa4_zeroize.txt`): on / off / on again: d2 1 -> 2 0.68 / 0.67 / 0.78 s, d2 8 -> 8
1.87 / 1.87 / 2.09 s, v1 1 -> 2 0.87 / 0.81 / 0.75 s: within the run-to-run noise of the laptop GPU
(the memset runs at device bandwidth). Wallet builds should enable it. Not covered: memory of a
process that exits (returned to the driver) and host-side copies of the witness.

## 17. Wallet prover: design and implementation plan

Goal: the wallet proves its payments with payment-air (suite `PA2-V1` for today's v2 notes,
`PA2-D2` for v3 notes later) on a CUDA GPU when one is usable, on the CPU otherwise, with the
proving keys tied to the node's pinned manifest and no witness data left in device memory.

### 17.1 Process boundary (same contract as today's OpenVM prover)

The wallet already runs the prover as an external process (`z0-wallet/src/prover.rs`:
private input file 0600, zeroized and removed afterwards, progress from log lines, cancel =
kill). The payment-air prover keeps that contract, so the wallet never links CUDA or the proof
system:

`pa2-prover prove --suite <id> --keys <dir> --manifest <sha3> --input <file> --out <file> [--device auto|gpu|cpu]`

* **Input** = the private prover input bytes the wallet already builds
  (`encode_private_transport_input`, i.e. `PreparedSend::prover_input` without the OpenVM JSON
  wrapper); `payment::parse_transport_input` reads exactly these bytes. Output = encoded proof bytes.
* **Progress** = one JSON line per phase on stdout (`{"phase":"witness"|"keys"|"prove"|"verify",
  "elapsed_s":..}`), no secrets; the wallet maps them onto `ProveProgress`.
* **Self-check before output**: the prover verifies its own proof with `SuiteVerifier` (the
  node's code path, 0.5-1 s) and refuses to write a proof that would be rejected.
* **Daemon mode** (optional, later): `pa2-prover serve` keeps the engine and proving keys resident
  for wallets that send often (warm 0.8-2.3 s instead of cold 2.3-2.8 s on the laptop GPU).

### 17.2 Keys: manifest-bound, cached locally

* The wallet setting names the suite, the key directory (verifying keys + `manifest.txt`, the
  same directory the operator pins in `network.json`) and the manifest digest. Before proving it
  compares that digest with the node's (new RPC `getpaymentsuites`: suite, kind, window, manifest
  digest), so a wallet never proves against keys the node does not accept.
* **Proving keys** are not shipped: keygen is deterministic (DESIGN 15.3) but takes 40-70 s per
  shape, so the prover generates the proving key of a shape on first use, writes it to a cache
  (`pk_<n>x<m>.bin`, postcard), and **every load recomputes `pk.get_vk()` and compares its
  SHA3-512 with the manifest line**; a mismatch deletes the cache entry and regenerates. The
  first send of a new shape therefore costs one keygen; a wallet may pre-generate 1 -> 2 and
  2 -> 2 at install.
* Cache files are not secret (keys), but live in the wallet directory (0700).

### 17.3 Device choice

* `auto`: use CUDA if the GPU build is present, a device answers, and free device memory covers
  the shape's estimated peak; else CPU. Estimates from measured runs (laptop RTX 4050, 6 GB):
  d2 8 -> 8 (265 M cells) fits, v1 8 -> 8 (439 M) does not; the table is part of the prover
  (`cells x bytes-per-cell` with a margin, recalibrated per release).
* CPU fallback: same binary family, `BabyBearPoseidon2CpuEngine`: about 19-23 s for 1 -> 2 on a
  20-thread machine, 3-4 GB RAM; refuse shapes whose RAM estimate exceeds the machine.
* GPU build: Windows MSVC + CUDA 13 with the compat shim and `VPMM_VA_SIZE` (DESIGN 13), Linux
  with the toolkit; both link the **fork's** `openvm-cuda-common` with `zeroize-on-free`
  (PA-4). The binary reports its build features (`pa2-prover --version --json`) and the wallet
  refuses a GPU prover built without `zeroize-on-free`.

### 17.4 Witness hygiene

* Device: `zeroize-on-free` (PA-4); the engine is dropped after each one-shot proof.
* Host: traces are witness data. The prover zeroes every trace matrix after upload (GPU) or after
  proving (CPU) and keeps the parsed input in `Zeroizing` buffers; the input file stays the
  wallet's 0600 temp file, zeroized and removed by the wallet as today.
* Logs: the prover never logs witness-derived values (only phases, timings, shape).

### 17.5 Suite and shape selection

* Note version 2 (owner binding `SHA3-512(pk)`): `PA2-V1`; v3 notes (d2 binding): `PA2-D2`
  (phase B, after the cryptographer gate). The wallet takes the suite from the active ones the
  node reports for the next block and submits with `submitpayment {proof_suite}`.
* Shape: the smallest pinned shape covering the payment; a zero-value change output can always
  be added (zero amounts are allowed and skipped by conservation).

### 17.6 Implementation plan (each step with its tests)

1. **payment-air `prover` module**: `prove_dev_input(bytes, ctx, mode, engine) -> proof bytes`,
   proving-key cache with the vk-digest check, host trace zeroization, peak-memory estimate per
   shape. Tests: cache hit / tampered cache regenerated / wrong manifest refused; a proof from
   the cache verifies under `SuiteVerifier`.
2. **`pa2-prover` binary** (payment-air workspace): CPU build everywhere; GPU build in the Windows
   bench crate's setup (fork `openvm-cuda-common` patched in, `zeroize-on-free` on). Tests: CLI
   round trip on CPU; Windows GPU smoke (1 -> 2, 2 -> 2, 8 -> 8 d2) with the self-check.
3. **z0-node RPC `getpaymentsuites`**. Test: lists suite 1 and configured suites with digests.
4. **z0-wallet**: `ProverConfig` gains a backend (`openvm` as today, or `pa2 {exe, keys,
   manifest, suite, device}`), `prove()` dispatches, progress from JSON lines, `submit` passes
   `proof_suite`. Tests: config parsing (old settings unchanged), refusal when the wallet's
   manifest differs from the node's, mocked prover process.
5. **End to end**: dev node built with `payment-air`, suite `PA2-V1` active, wallet sends a
   1 -> 2 payment proven on the CPU, block mined, recipient scans it. GPU run of the same on
   Windows.
6. **Measurements** in this document: cold/warm GPU, CPU, first-use keygen time per shape.

Open: the PQ128 + hiding + ZK parameter set (after the fork's M4) becomes a new suite with new
keys; the prover design is unchanged (the engine type changes).

### 17.7 Status (steps 1-5 done, CPU)

* Steps 1-2: `prover::Prover` and `pa2-prover` (payment-air c13c2e9); step 3 `getpaymentsuites`
  and step 4 the wallet backend (project f4b685d). The GPU build of `pa2-prover` is not done:
  the prover is written against the CPU engine; a CUDA variant needs the engine type generic and
  the Windows build with the fork cuda-common (zeroize-on-free).
* Step 5, local node (no dev server), `crates/z0-node/tests/wallet_send_pa2.rs`: a dev node with
  only suite 2 = PA2-V1 (activation 0, keys from `export_keys v1 ... 1x2`); the miner note of
  block 1 matured over 10,080 blocks; wallet A pays B (1 -> 2 with change) through the wallet
  prover backend: manifest checked against `getpaymentsuites`, `pa2-prover` proof of 5.99 MB in
  101.7 s on the CPU including the first-use proving-key generation (cached afterwards),
  admission with verification 0.78 s, the block with the suite-2 payment connected in 0.96 s
  (the ledger verifies again); A sees its note spent and finds its change, B finds the payment,
  both spendable after finality.

### 17.8 Status after the GPU build, compact cache, serve and device choice (2026-11-30)

* CUDA build (`gpu/`, launcher `pa2-prover` + `pa2-prover-cuda`, fork cuda-common with
  zeroize-on-free and a runtime probe; Windows job object so killing the launcher kills the CUDA
  process): 1851562, e41d728.
* Compact proving-key cache (format 2, `pk2_<n>x<m>.bin`, no preprocessed prover data; rebuilt
  on load by the engine's committer and checked against the verifying key): 777 MB -> 1.6 MB per
  shape (c8f7b78).
* `pa2-prover serve` (stdin/stdout, wallet-owned, last shape's key resident): 99c0f54; wallet side
  in the project (32cc221).
* Device choice: `serve --device auto|gpu|cpu` (default auto). `auto` proves on the GPU when
  `payment_air::gpu_peak_bytes(shape)` fits the device's total memory, else on the CPU engine in
  the same process (phase `cpu_fallback`); a GPU panic (out of memory) is caught and retried on
  the CPU. `gpu` always tries the GPU and turns a failure into an error naming the memory the
  shape needs. Witness traces are held in a zero-on-drop guard (`WipeTraces`) until each is
  uploaded, so an unwinding panic leaves no host copy; device buffers are zeroed on free (also
  while unwinding: `pa2-prover-cuda oom-test`, see 18.5). The wallet passes
  `ProverConfig.device`.

## 18. Suite PA2-D2-PQZK: the fork's `zk` (pq128 + hiding + M3.4-M4)

Proof system: the z0 fork of stark-backend at M4 (snapshot of dbdef54: `git archive` into
`../zk-backend-m4`, plus a Windows copy for the GPU build), feature `zk`; configuration
`Pq128InnerConfig` (BabyBear^10, Poseidon2-BabyBear-24 with 16-element digests), parameters
`pq_app_params(20)` (M-QROM 128 preset, zero grinding), `params_id = "fork-pq128-zk-m4"`. Key
binding d2 (section 10). Uncompressed proofs (M5 compression is separate work).

### 18.1 Build

* `pqzk` cargo feature of payment-air (`src/lib.rs` `config`): SC, Engine, EF, `params`,
  `PARAMS_ID`, `gpu_peak_bytes` per configuration. The default build is unchanged (upstream
  v2.1.0, `upstream-100bit-ls20`).
* `pqzk/`: build workspace that patches the stark-backend git source (stark-backend, sdk,
  cpu-backend, codec-derive, cuda-*) to the snapshot and p3-baby-bear / p3-monty-31 to its
  vendored copies; payment-air's tests and `export_keys` are declared there (`gen_tests.py`).
  `openvm-circuit-primitives` follows the patch. Lockfile seeded from the fork's and
  payment-air's locks (offline).

      CARGO_TARGET_DIR=target-pqzk cargo test --offline --manifest-path pqzk/Cargo.toml --test pqzk_layout -- --nocapture
      CARGO_TARGET_DIR=target-pqzk cargo run --offline --release --manifest-path pqzk/Cargo.toml --example export_keys -- d2 <dir> 1x2 2x2 8x8

* GPU: `gpu/pqzk/` (Windows; sources `gpu/src`, cfg `pqzk` selects `Pq128GpuEngine`). Built from
  a Windows copy of the checkouts with the same environment as `gpu/` plus `RUSTUP_TOOLCHAIN=stable`;
  the Windows cargo git cache needs the `v2.1.0` tag ref (a local ref to a6b4761 was added).
* One z0d with both backends (dev transition): vendor the range checker under our own name
  (the design choice (b)); mainnet accepts only PQZK suites. Not done yet.

### 18.2 Layout and PQ estimate (`pqzk/tests/pqzk_layout.rs`, d2, real keys)

| shape | AIRs | cells | max trace | reserve rows | openings fully hidden |
|---|---|---|---|---|---|
| 1 -> 1 | 43 | 34.3 M | 2^16 | 6,160 | yes |
| 1 -> 2 | 42 | 51.9 M | 2^16 | 6,160 | yes |
| 2 -> 1 | 43 | 55.3 M | 2^16 | 6,160 | yes |
| 2 -> 2 | 43 | 67.3 M | 2^16 | 6,160 | yes |
| 3 -> 2 | 42 | 100.3 M | 2^16 | 6,160 | yes |
| 4 -> 2 | 43 | 108.9 M | 2^17 | 6,160 | yes |
| 8 -> 8 | 43 | 265.3 M | 2^18 | 6,160 | yes |

Stacked height 2^20, column capacity 1,042,416 rows. PQ estimator (`estimate_for_vk`, P24 hash
spec, M-QROM 128), identical for every shape (verifier-side bounds): rbr 260.38 bits (required
260.00), WHIR 260.38, logup 271.07, GKR 307.48, zk masking 302.58; **128.19 security bits**,
meets target (PA-3 under pq128). Margin 0.38 bits, set by the preset's WHIR queries: rerun the
test after any preset change.

### 18.3 GPU differential (206 cases, `z0-gpu-pqzk diff`)

| shape | key | cases | agree |
|---|---|---|---|
| 1 -> 2 | v1 | 22 | 22 |
| 2 -> 2 | v1 | 33 | 33 |
| 1 -> 1 | d2 | 19 | 19 |
| 2 -> 2 | d2 | 33 | 33 |
| 3 -> 5 | d2 | 33 | 32 |
| 4 -> 4 | d2 | 33 | 32 |
| 8 -> 8 | d2 | 33 | 32 |

203/206. The three misses are the valid case of 3 -> 5, 4 -> 4, 8 -> 8: the first GPU proof after
the tool's GPU keygen failed to allocate (out of memory; 8 -> 8 "device not ready"); later full
proofs in the same processes succeeded (3 -> 5 22.7 MB 12-14 s, 8 -> 8 26.4 MB 70-100 s). Every
mutation is refused (prover: zk "fractional sum of the leaves is not zero"; verifier: batch
constraint claims). Cause: keygen memory left in the pool; `serve` does keygen on the CPU and
shows no such failure (18.4). Fix in the tool: free the keygen engine's memory before proving
(open).

### 18.4 GPU serve (RTX 4050 6 GB, `--device gpu`, key resident; machine load ~25)

| shape | first proof | later proofs | proof | GPU peak | host RSS |
|---|---|---|---|---|---|
| 1 -> 2 | 480 s (CPU keygen for the cache) | 13.3-13.6 s | 20.57 MB | 3,361 MiB | 2.6 GB |
| 2 -> 2 | 487 s | 19.8 s | 21.15 MB | 4,513 MiB | 2.7 GB |
| 8 -> 8 | failed (GPU allocation, caught) | 111 s (prove 93 s with WDDM paging) | 26.36 MB | 5,913 MiB (device limit) | 8.2 GB |

A later 1 -> 2: witness 0.16 s, GPU prove ~3.6 s, CPU self-check ~9.5 s. The verify of a 20 MB
BabyBear^10 proof dominates and every node pays it: measure standalone (single / all threads,
Merkle vs field), re-measure once the fork's shared preprocessed commitment lands; the self-check
is a candidate for the GPU later.

### 18.5 Keys (measurement set, not a release)

`export_keys d2 target/pa2bench/keys-pqzk 1x2 2x2 8x8` (pqzk build): vk 1.39 / 1.68 / 2.06 MB,
manifest SHA3-512
`fac44446a70f767ce1dd9314cbd38064aee5f824b130fe6416c5893b734b552993eb9fa2740ca9a78e6b654560acaf0aeb11bff784fce59dddc239a0ca40906a`.

### 18.6 Open (in order)

1. Done: `GPU_PEAK` (pqzk) = 1,894 MiB + 1,178 MiB per input + 307 MiB per output (fit to 1 -> 2
   and 2 -> 2 plus margin): on 6 GiB, `auto` proves 1 -> 1 .. 3 -> 2 on the GPU and 3 -> 5,
   4 -> 2, 4 -> 4, 8 -> 8 on the CPU. 8 -> 8 does not fit 6 GiB under pqzk (memory-reduction
   work); the upstream constants (2 GiB + 256 + 128 MiB) are not calibrated.
2. Done (18.8): `oom-test ... --reserve-mib 4096` reports `panicked`, `nonzero_bytes: 0`.
3. Done (18.9): CPU serve 1 -> 2 / 2 -> 2; 8 -> 8 is not run on this host (RAM).
4. Done: the full CPU AIR suite under pqzk, one target at a time (`payment_air` with
   `--test-threads=1`; parallel tests were killed at 15.4 GB): every target passes. Long ones:
   `payment_air` 6 passed / 1 ignored (19,058 s, one thread), `prover` 1 (1,436 s), `mldsa_air`
   6 / 2 ignored, `kem_air` 5 / 1 ignored, `merkle_air` 9, `aes_air` 5 / 1 ignored, `field_binding` 3
   (zk GKR fields covered, ce3e0b2), plus `pqzk_layout`, `checks_air`, `d2_commit_air`,
   `kem_native`, `mldsa_d2`, `ntt_air`, `sponge_air`, `suite`, `verifier_statement`, `aes_native`.
5. Done (18.7): standalone verify time. Done (18.11): the differential retries a proof that ran out
   of device memory; 3 -> 5 and 4 -> 4 `valid` agree on the GPU.
6. Done (18.12): pa2-main key package (maturity 20,160) and v1 6 -> 2 / 8 -> 2 CPU memory.
7. Next: node wiring (18.1).

### 18.7 Standalone verify (`verify_bench d2`, keys 18.5, proofs from 18.4)

WSL, 20 threads, machine load 25-29 from other work (absolute numbers about 2.6x high, see the
quiet run below):

| shape | proof | 1 thread min / median | all threads min / median | key load (1 / all) |
|---|---|---|---|---|
| 1 -> 2 | 20.57 MB | 9.50 / 9.75 s | 7.94 / 8.70 s | 3.0 / 1.1 s |
| 2 -> 2 | 21.15 MB | 9.63 / 9.68 s | 8.79 / 9.57 s | 3.0 / 1.1 s |
| 8 -> 8 | 26.36 MB | 9.55 / 9.80 s | 7.82 / 10.62 s | 2.8 / 1.0 s |

Spans (`VERIFY_TRACE=1`, 1 -> 2, one thread, 10.13 s): batch constraints 0.29 s, stacked
reduction 1.12 s, **WHIR 8.63 s (85 %)**; all threads: WHIR 8.24 s of 9.57 s. WHIR is the Merkle
openings: 384 + 273 + 262 queries, each opening ~22 KB of BabyBear rows hashed with Poseidon2-24
(rate 8) plus the paths; the fork's WHIR verifier is serial, so rayon gains little.

Quiet machine (load 0.2, same binaries): **1 -> 2 3.59 s** single-threaded (3.46 s all threads),
**8 -> 8 5.24 s** (5.17 s); the CPU serve self-checks (18.9) agree: 3.5 s for 1 -> 2 and
2 -> 2. Stacked height and query counts are fixed by the preset, but the opened rows grow with the
shape's columns (proof 20.6 -> 26.4 MB), so verify grows mildly with shape. The serve self-check
that took 4.7 s for 8 -> 8 versus ~10 s for 1 -> 2 / 2 -> 2 (18.4) is a host-load difference
between those runs. Levers: shared preprocessed commitment (fork, re-measure when it lands;
the GPU side must mirror it), fewer/narrower opened rows, parallel query verification.

### 18.8 Forced out-of-memory unwind (`pa2-prover-cuda oom-test`, RTX 4050 6 GiB)

Under the fork's memory manager `VPMM_VA_SIZE` is the address space per chunk, not a limit (with
2 GiB the 1 -> 2 proof still succeeded: `"proved"`), so `oom-test` got `--reserve-mib <n>`: a
ballast held on the device while proving (256 MiB pieces; one allocation may not exceed a chunk),
freed after the unwind, and `--scan-mib` (default 8192): under WDDM the pool keeps handing out
host-backed memory past the device until a read-back or host allocation fails, and freeing such
chunks aborts, so the scan is capped and its buffers are not freed before exit.

    VPMM_VA_SIZE=2147483648 pa2-prover-cuda oom-test --kind pa2-d2 --keys keys-pqzk --manifest fac44446.. --cache .. --input d2_1x2.bin --reserve-mib 4096
    {"oom_test":"panicked","scanned_bytes":8589934592,"nonzero_bytes":0,"scan_end":"scan limit"}

The proof panicked (pool: `cudaErrorNotReady` on growth), the unwind freed the witness buffers
with zeroize-on-free, the resident proving key and the ballast were freed afterwards without
error (as `serve --device auto` does before its CPU fallback), and 8 GiB handed out afterwards
read back all zero. 31 s.

### 18.9 CPU serve (`pa2-prover serve --device cpu`, WSL, compact key cache present)

| shape | load | first proof | of it: preprocessed rebuild | later proof (prove / self-check) | peak RSS | RSS after |
|---|---|---|---|---|---|---|
| 1 -> 2 | 13-16 | 288.6 s | 225 s | 49.7 s (45.9 / 3.5 s) | 5.2 GB | 2.5 GB |
| 2 -> 2 | < 1 at start | 228.7 s | 175 s | 59.2 s (55.4 / 3.5 s) | 7.3 GB | 2.8 GB |

The first proof of a session is dominated by rebuilding the preprocessed prover data from the
compact cache (format 2) on the CPU; caching that data (memory/disk trade) or the shared
preprocessed commitment would cut it. 8 -> 8 on the CPU was not run (host RAM).

### 18.10 Reward maturity as a suite parameter

The maturity is the suite's, fixed when the keys are exported, and bound the same way as the stake
side's parameters: the circuit never contains it. `T_reward = parent_height + 1 - maturity` is the
public value `t1` (with `t1_valid`), rebuilt by the verifier, so a proof made for one maturity
fails under a verifier of the other (`PublicValuesMismatch`).

* `payment::DEV_MATURITY` = 10,080 (PA2-V1 / PA2-D2, one week at 60 s), `MAINNET_MATURITY` =
  20,160 (PA2-D2-PQZK, one week at 30 s); `public_payment_m` / `build_payment_m` /
  `PaymentVerifier::from_vk_m` take it, the plain functions are the value.
* Key directory: an optional first manifest line `maturity <blocks>` (canonical decimal, once,
  never 10,080); absent = 10,080, so every manifest and pin is byte-identical (checked:
  `export_keys v1` for 1x1 .. 4x2 reproduces `devnet/keys/pa2-v1/manifest.txt` byte for byte). The
  node's manifest pin therefore pins the maturity; `SuiteVerifier::maturity` exposes it so the node
  can refuse a key directory that disagrees with its chain profile. The wallet prover reads the same
  line. `export_keys --maturity <n>`; default `SUITE_MATURITY` (10,080 upstream build, 20,160 pqzk).
* Differential (`tests/payment_air.rs::maturity_is_a_suite_parameter`, oracle
  `z0_relation::evaluate_transport_payment_with`, project 2928b24), both maturities: reward origin
  exactly at maturity accepted; one block short refused (kernel `ImmatureReward`, circuit batch
  constraints); a reward 10,080 blocks old refused under 20,160 and accepted under 10,080; each
  suite's proof refused by the other suite's verifier. Default build: pass (456 s).

### 18.11 GPU differential first-proof misses (18.3)

Key generation is not the cause: `StarkEngine::keygen` builds the keys on the host (17 and 10 min of
CPU for 3 -> 5 / 4 -> 4) and holds no device memory. 3 -> 5 and 4 -> 4 need about 6.8 / 7.7 GiB by
the `GPU_PEAK` model, more than the 6 GiB device: the first full proof grows the memory pool and
fails there, later full proofs in the same process succeed (WDDM paging). The tool now retries a
proof once when the prover panicked, so an out-of-memory is never counted as a decision.

Rerun (`diff 3 5 d2 valid`, `diff 4 4 d2 valid`, RTX 4050, `VPMM_VA_SIZE` 32 GiB): in both the first
proof hit `cudaErrorMemoryAllocation`, the retry proved (22.7 / 22.8 MB, 20.0 / 15.4 s) and oracle and
circuit agree (`accept`). Keygen 593 s each on the host.

### 18.12 pa2-main key package and v1 CPU memory

`export_keys v1 <dir> --maturity 20160 1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2` (PA2-V1 circuits, upstream
backend): manifest digest (SHA3-512)
`1c7defcc03961b09c24d4b15953aecd927a94d5dc89311daa2f8e8e92bc1a65252a9a713829690f96d236200113870ea7228a77b9a2f905de40cc6027962b5eb`
(first line `maturity 20160`);
404 s, peak RSS 3.9 GB.

CPU prove + verify with these keys (`make_input ... 20160`, no key cache, `/usr/bin/time -v`):

| Shape | keygen | key to device | prove | self-verify | total | peak RSS | proof |
|---|---|---|---|---|---|---|---|
| 6 -> 2 | 71 s | 42 s | 49 s | 0.5 s | 164 s | 8.9 GB | 8.56 MB |
| 8 -> 2 | 49 s | 24 s | 67 s | 0.5 s | 141 s | 11.7 GB | 9.68 MB |

Both stay under the 12.5 GB watchdog (the 15 GB estimate from cell count was high); 8 -> 2 needs a
host with at least 12 GB free.

## 19. Note version 3: openings with a subaddress tag

Note version 3 (z0 `docs/short-addresses.md`) is the version 2 opening with one more framed
field at the end, the 4-byte subaddress tag: 13 fields, 418 bytes (410 + a 4-byte frame + 4
bytes; not 422). It has its own opening and commitment domains, `z0.relation.note-opening.v3` and
`z0.relation.note-commitment.v3`, of the same length as the version 2 ones, so every field up to
the policy byte sits at the version 2 offset.

The note version is a parameter of the program (`payment_program_v`, `NOTE_V2` / `NOTE_V3`).
Version 2 is the program of sections 12 to 18, unchanged: same AIRs, same constants, same
verifying keys, same manifests. A version 3 program differs in exactly these places:

| Part | Version 2 | Version 3 |
|---|---|---|
| Opening object | 410 bytes | 418 bytes |
| Opening constants (`ConstAir`) | 12 frame lengths, domain `...v2`, version field 2, policy 0 | the same with domain `...v3` and version field 3, and the frame length 4 of the tag |
| Tag bytes | none | 4 free bytes: no AIR constrains their value |
| Commitment preimage | `note-commitment.v2`, 410-byte opening | `note-commitment.v3`, 418-byte opening (the sponge absorbs 8 more bytes) |
| Origin record | note version field 2 | note version field 3 |
| Envelope ciphertext | 426 bytes, 26 AES blocks | 434 bytes, 27 AES blocks |
| Nullifier, nullifier secret binding, recipient key binding, d2 owner binding, Merkle and origin domains | as in section 1 | the same domains (`...v2`), unchanged |

The tag is not constrained on purpose. Any tag is a valid note and the zero tag means "no
subaddress"; the wallet that owns the capability gives the tag its meaning. It is still bound:
it is part of the opening, so the note commitment fixes it, and for an output the envelope
ciphertext carries it to the recipient. Both key modes (v1 and d2) use the same version 3
opening; the owner binding inside it is the value the suite proves (`pa2-prover binding`
prints it for a public key, so a wallet can put it into its version 3 capability).

A program is for one note version: all its inputs and outputs are of it, and the prover input
parser refuses openings of two versions in one input. There is no migration program that spends
version 2 notes into version 3 ones. A network either starts with note version 3 at genesis (the
mainnet and its test network) or stays on version 2 (the dev network). Because of that the
nullifier and binding domains did not need new versions: the two note versions never share a
nullifier set.

Suite manifest. A version 3 suite has the line `note 3` after the `maturity` line (if any) and
before the shapes (`export_keys ... --note 3`). A manifest without it is a version 2 suite, so
the manifests and pins of the existing suites do not change. `SuiteVerifier::load` reads the line
and exposes `note_version`; the node compares it with its chain's note version and refuses to
start on a mismatch, as it does for the maturity. The wallet prover reads the same line and
refuses an input whose openings have another version. The public statement of a version 3 suite
is rebuilt the same way; only the expected envelope length differs (434 bytes). The statement
bytes of a version 3 chain have the attachment field (`payment-statement.v3`), which the
authorization message commits to; the ledger, not the proof, decides which statement form a
chain takes.

Tests: `tests/payment_air.rs::note_version_3_differential` (v1 key mode against the kernel on the
same bytes, d2 key mode against the v1 twin, tag and constant mutations, cross-version refusals),
`tests/suite.rs::manifest_note_line` and `::pinned_suite_of_note_version_3` (manifest, prover and
verifier). Open: the key package of the mainnet suite must be exported again with `--note 3`
(new verifying keys, new manifest digest); the GPU prover binary takes the note version from
the same `Prover` code but its `binding` subcommand is still to be added.
