# z0 private staking as dedicated AIRs (stake proofs v2)

Status 2026-11-30. Engineering design, implementation and measurements; not a security claim.
Backend: upstream `openvm-stark-backend` v2.1.0
(`app_params_with_100_bits_security(20)`, 100-bit classical, **not zero-knowledge**), exactly
payment-air's pin. The switch to the fork's PQ128 + ZK parameters (`zk-backend-m5`) comes
after M4 and is designed for (section 9), not made.

Inputs (read-only): the relations of `project/crates/z0-stake` (P1: `attest.rs`, `bond.rs`,
`transport.rs`, the specification and differential oracle), payment-air (DESIGN 1-17: every
reused component), the P2
OpenVM verifier tests (`pipeline/verifier/tests/stake.rs`), and the payment proof-suite
commit `318346d` of the project.

Goal (owner priority): stake proofs in seconds instead of the P2 OpenVM guests' 26-47 minutes
and 56-94 MB, without weakening any check of the P1 relations.

---

## 1. The relations and what is new

| relation | runs | P1 checker | P2 (OpenVM, 20 threads, contended) | here |
|---|---|---|---|---|
| attestation + claim | once per bond per epoch (D6: one bond per proof) | `check_transport_attestation` | 84 segments, 25.8 min, 56.4 MB | 30 AIRs, 47.9 M cells, one proof |
| bond exit | once per bond | `check_transport_bond_exit` | 83 segments, 35.2 min, 55.5 MB | 43 AIRs, 50.2 M cells |
| bond creation (n inputs) | once per bond | `check_transport_bond_create` | 140 segments (2 inputs), 47.4 min, 94.4 MB | one program per n = 1..8 |

Everything is built from payment-air's components; three small AIRs are new (`src/airs.rs`):

* **`TagAir`** - the equivocation tag `t = (A + c*k) mod p`, p = 2^255 - 19, where `A` is the
  512-bit SHA3 mask digest. It is the only arithmetic over a non-native 255-bit field in z0's
  relations. One row, 337 columns (section 4).
* **`CmpAir`** - `a <= b` / `a < b` over big-endian n-byte integers (epochs, versions, `k < p`),
  one row per comparison, one AIR instance per byte width.
* **`NeqAir`** - two 64-byte digests differ (`D = Sum(a_i - b_i)^2`, `D*inv = 1`), one row per pair:
  the key-distinctness rules (voting != owner, session != voting/owner, claim recipient !=
  voting/owner). payment-air had no in-circuit digest inequality (its distinct-commitments rule
  is public and checked by the verifier).

Reused unchanged (payment-air by path, `src/` not modified): Keccak-f (split over two
instances), the three sponge rates, assemblers, digest bytes, blob / public / equality /
constant bytes, Merkle levels and the origin index comparator, ML-DSA-87 verify in v1 key
mode (`SHA3-512(pk)` binding, tr, ExpandA in-circuit), ML-KEM-1024 encapsulation check,
AES-256-GCM, the version / maturity / conservation checks, the NTT AIRs and the range table,
and `ShapeVerifier` (PA-1). Reused by copy (crate-private upstream, restated and tested against
the native code in `tests/layout.rs`): the bond opening layout and domain strings of
z0-stake, the field arithmetic mod 2^255 - 19 (`src/field.rs`), and payment-air's output
program (`exit::add_output`, the loop body of `payment_program`).

**v1 keys.** All three relations bind keys as z0-stake does today: `SHA3-512(pk)` (the v1
owner/voting binding), so ExpandA (280 SHAKE128 permutations) is in-circuit, as in payment-air's
`PA2-V1`. A d2-bound voting key (payment-air DESIGN 10) would remove ExpandA and t1's NTTs from
the attestation (about -40% cells, section 6), but it is a bond-format change (new bond note
version) and needs the same cryptographer gate as d2 payment notes.

---

## 2. Attestation + claim (`src/attest.rs`)

### 2.1 Check map

| # | P1 check (`check_attestation_before_signing` / `check_attestation`, decode) | where |
|---|---|---|
| A1 | statement decode, canonical bytes; context equality (chain, version, tag, snapshot anchor, epoch, checkpoint, B, W_elig) | verifier, native |
| A2 | `duty_id ==` the duty the caller expects: `checkpoint_duty_id()`, or `session_key_duty_id(q)` for a finality session-key registration (`check_transport_attestation_for_duty`) | verifier, native, against the ledger-derived duty; the duty is a **public input** of the program (32 bytes, feeding the vote nullifier and mask sponges), so one key proves both duties (section 2.4) |
| A3 | denomination in the menu; `r = floor(D*B/W) > 0`, `claim.amount == r` | verifier, native (all public) |
| A4 | session key length / binding; claim capability decodes; claim commitment computable | verifier, native; the session binding and the claim's owner binding become public values |
| A5 | bond opening decode: exact 502 bytes, 14 frame lengths, domain, version 1, native asset | ConstAir (`layout::bond::constants`) |
| A6 | `bond.chain == chain`, `bond.denomination == D` | EqAir against public chain / denomination |
| A7 | `bond.creation_version <= protocol_version` | CmpAir (4 bytes) |
| A8 | `activation <= epoch < unlock` (and decode's `activation < unlock`, implied) | CmpAir (8 bytes, the second strict) |
| A9 | bond commitment `H(bond-commitment, opening)`; depth-32 membership under the snapshot anchor | sponge + Merkle AIRs |
| A10 | `SHA3-512(voting pk) == bond.voting_binding` | v1 key program + EqAir |
| A11 | voting binding != owner binding (decode `check_shape` and A11 of the checker) | NeqAir |
| A12 | session binding != voting, != owner; claim recipient owner binding != voting, != owner | NeqAir (4 rows, the left side public) |
| A13 | `k` canonical (`StakeSecret::from_backup`): `k <= p - 1` | TagAir |
| A14 | `H(stake-secret-binding, chain, k) == bond.stake_binding` | sponge + EqAir |
| A15 | vote nullifier `H(vote-nullifier.v2, chain, k, epoch, duty)` = public | sponge + EqAir |
| A16 | `t = H_wide(mask, chain, k, epoch, duty) + c*k mod p` = public tag; `c` public | sponge + TagAir; `c` and `t < p` by the verifier |
| A17 | ML-DSA-87 `verify_authorization(voting pk, auth ctx, auth message, sig)` | ML-DSA AIRs over the public `M'` |

Public values (program order, 516 bytes + M' 196 bytes): chain 32, protocol version 4,
`M'` (authorization message prefix, computed by the verifier from the statement), snapshot
anchor 64, epoch 8, denomination 8, vote nullifier 64, challenge c 32, tag 32, session key
binding 64, claim recipient owner binding 64.

### 2.2 Equivocation tag and nullifier logic

* The vote nullifier is keyed by `k` only (not the bond commitment): one per (k, epoch, duty).
  Two attestations of one bond in one epoch share it; the ledger keeps the first (double vote
  refused) exactly as before.
* Equivocation evidence needs **no new circuit**: it is two attestation statements with the same
  vote nullifier and different checkpoints, each with a valid attestation proof (both verified
  with this verifier against the contexts their statements carry), then the native
  `extract_equivocation_key` (public data only) gives `k`, self-checked against the shared vote
  nullifier, and from `k` the exit tag and every future vote nullifier. The differential test
  proves both halves of an equivocation pair and extracts `k` from their statements.
* What the circuit must guarantee for this to work: (i) the vote nullifier is the function of
  the bond's committed `k` (A14 + A15), (ii) the tag uses the same `k` and the public challenge of
  the statement's own checkpoint (A16), and (iii) `k` is canonical (A13), so the extracted field
  element is the committed byte string and `H(exit-tag, chain, k)` matches the exit's tag. Without
  A13 a bond committed to `k + p` would produce valid tags (same value mod p) whose extraction
  gives `k`, not `k + p`: its exit tag `H(chain, k + p)` would escape the slash list. The
  differential case "non-canonical stake secret k = p + 3 (consistent)" is exactly this witness:
  the native decoder refuses it and so does the circuit.
* Claims: the claim note is the public `Staking` reward opening of the statement; its amount and
  commitment are public functions of the statement (A3, A4). No claim nullifier exists; the vote
  nullifier prevents a double claim (unchanged).

### 2.3 Cells (one attestation)

From `stake-bench attest --shape` (main trace cells, padded heights):

**attest: 30 AIRs, 47,883,071 main cells**

| AIR | height | width | cells | share |
|---|---:|---:|---:|---:|
| keccakf | 16,384 | 2,634 | 43,155,456 | 90.1% |
| sponge_r21 | 512 | 3,066 | 1,569,792 | 3.3% |
| extra13 | 32,768 | 30 | 983,040 | 2.1% |
| digest_bytes_r21 | 512 | 1,512 | 774,144 | 1.6% |
| sponge_r9 | 256 | 1,434 | 367,104 | 0.8% |
| extra0 | 16,384 | 13 | 212,992 | 0.4% |
| 24 others | | | 820,543 | 1.7% |

`extraN` are the relation's own AIRs in program order (ML-DSA, TagAir, CmpAir, NeqAir, range and byte tables); Keccak-f dominates every relation, so cost tracks the number of SHA3/SHAKE permutations (ML-DSA-87 verification and ExpandA above all).

### 2.4 Finality session-key registrations (S2a)

A registration (project `docs/finality.md`) is an attestation with duty
`session_key_duty_id(q)` instead of the checkpoint duty, no claim paid (a ledger rule: the
claim fields are throwaway values and are still checked by the relation, exactly as P1 does).
The P1 relation is the same for every duty: only the duty value differs, and the caller supplies
it (`check_transport_attestation_for_duty`). So the attestation program takes the duty as a **public
input** (one 32-byte public object, appended to the public values) instead of a constant: the
vote nullifier `H(vote-nullifier, chain, k, epoch, duty)` and the mask `H_wide(mask, chain, k,
epoch, duty)` read it, and the verifier computes the challenge `c` with it. One program and one
verifying key prove both duties; `AttestationVerifier::verify_for_duty` /
`StakeVerifier::verify_attestation_for_duty` (= the ledger's `verify_session_registration`) take
the expected duty from the ledger, and the plain `verify` uses the checkpoint duty.

`tests/register_air.rs` (differential against `check_transport_attestation_for_duty`): 15/15 cases
agree, 4 accepted (registrations for q and q + 1, a checkpoint attestation under the same key, a
second checkpoint for q whose pair extracts `k`), wrong duty refused by both sides in four ways
(statement q + 1 / ledger q; checkpoint statement / ledger q; registration q / ledger checkpoint;
registration q / ledger q - 1), and nullifier or tag of another duty, before activation, at
unlock, signature and session = voting key refused; plus 5 verifier-only refusals of valid
proofs under another duty or statement. `tests/attest_air.rs` still agrees 45/45 under the new
key.

Cost: identical to the checkpoint attestation (same program, 30 AIRs, 47.9 M cells). Proof
4,101,384 bytes (+128 bytes for the duty public values). CPU (20 threads, load 13-24, other
builds running): attestation 20.0-23.4 s, registration 28.1-38.7 s (the difference is load),
verify 0.5-1.2 s, keygen 54-55 s, peak 2.85 GB (`bench/results/register_bench.jsonl`).


---

## 3. Bond exit (`src/exit.rs`)

| # | P1 check (`check_bond_exit`, decode) | where |
|---|---|---|
| E1 | statement canonical; chain, version, tag, anchor equal the context; `exit_epoch == epoch(parent + 1)` | verifier |
| E2 | denomination in the menu; `amount = D - fee` (checked) `> 0`; envelope shape; output encryption context | verifier (public) |
| E3 | `exit_epoch >= unlock + 7` | verifier supplies `exit_epoch - 7` (refusing `exit_epoch < 7`, where no bond can exit since `unlock >= 1`); CmpAir `unlock <= exit_epoch - 7` (this also covers `unlock + 7` overflow, refused natively) |
| E4 | bond opening decode (A5), `check_shape` (`activation < unlock` CmpAir strict, voting != owner NeqAir), chain, denomination, `creation_version <= version` | ConstAir, EqAir, CmpAir, NeqAir |
| E5 | `H(bond-nf-secret-binding, chain, s) == bond.nf_binding`; nullifier `H(bond-nullifier, chain, s, commitment)` = public | sponge + EqAir |
| E6 | `k` canonical; stake binding; exit tag `H(exit-tag, chain, k)` = public | CmpAir (32 bytes against a constant `p - 1` object), sponge, EqAir |
| E7 | depth-32 membership of the bond commitment | Merkle |
| E8 | `SHA3-512(owner pk) == bond.owner_binding`; ML-DSA-87 owner signature over the statement | v1 key + ML-DSA AIRs |
| E9 | output note = `new_recipient(capability, D - fee, serial, blinding)`: commitment, chain, version, policy, native asset, amount, recipient key binding, ML-KEM-1024 encapsulation with the witness randomness, SHA3 KDF, AES-256-GCM ciphertext and tag equal to the public envelope | payment-air's output program (KEM, GCM AIRs), opening amount = public amount |

Public values: chain, version, M', anchor, bond nullifier, exit tag, denomination,
`exit_epoch - 7`, amount, and the output (commitment 64, encryption context 80, KEM ciphertext
1,568, nonce 12, ciphertext 434). Spentness of the bond nullifier and the slashed exit tag list
are ledger rules (as in P1/P2: the dev kernel passes empty sets).

### 3.1 Cells (one bond exit)

**exit: 43 AIRs, 50,206,768 main cells**

| AIR | height | width | cells | share |
|---|---:|---:|---:|---:|
| keccakf | 16,384 | 2,634 | 43,155,456 | 86.0% |
| sponge_r21 | 512 | 3,066 | 1,569,792 | 3.1% |
| extra20 | 65,536 | 18 | 1,179,648 | 2.3% |
| extra25 | 32,768 | 30 | 983,040 | 2.0% |
| digest_bytes_r21 | 512 | 1,512 | 774,144 | 1.5% |
| extra26 | 16,384 | 30 | 491,520 | 1.0% |
| 37 others | | | 2,053,168 | 4.1% |


---

## 4. Bond creation (`src/create.rs`)

One program per input count n = 1..8 (`MAX_BOND_INPUTS`), like payment-air's shapes; the AIR
count stays at 31-32 for every n (per-input components are multi-instance AIRs; see 4.1 for the
measured 32 at n = 3 and 5).

| # | P1 check (`check_bond_creation`, `check_transport_bond_create`, decode) | where |
|---|---|---|
| C1 | statement canonical; context equality; anchor; `creation_epoch == epoch(parent + 1)`; distinct nullifiers; denomination and term menus; `activation = creation + 2`, `unlock = activation + term` (checked); `D + fee` (checked); origin count <= 2^32 | verifier |
| C2 | every input: payment-air's input program in v1 key mode - opening codec (policy Payment), chain, nullifier secret binding, nullifier, membership, `SHA3-512(pk)` owner binding, ML-DSA-87 over the creation statement, `creation_version <= version`, origin record (chain, note, note version 2, creation protocol), depth-32 origin path with index < count, maturity (ordinary `h <= parent`, reward `parent + 1 - h >= 10080`) | payment-air AIRs (same `ChecksSpec`) |
| C3 | inputs are native asset (`NonNativeInput`) | ConstAir on each opening's asset |
| C4 | `Sum inputs = D + fee`, u64 `checked_add` | payment-air's ConservationAir with no outputs and the public `D + fee` as the fee item |
| C5 | bond: decode (A5), chain, `creation_version == version`, denomination, `activation == creation + 2`, `unlock == activation + term` (both public), voting != owner; commitment = public bond commitment | ConstAir, EqAir, NeqAir, sponge |
| C6 | transport: each input's capability re-opens its opening (`recover_recipient`, `ordinary_recipient_source`) | **prover-side**, not in-circuit (deviation 3, section 7) |

Public values: chain, version, M', anchor, n nullifiers, bond commitment, denomination,
activation, unlock, `D + fee`, origin root, the maturity thresholds `t0 = parent`,
`t1 = parent + 1 - 10080` and its validity flag, and the origin count (index comparator).

### 4.1 Cells

**create (1 input): 31 AIRs, 48,322,213 main cells**

| AIR | height | width | cells | share |
|---|---:|---:|---:|---:|
| keccakf | 16,384 | 2,634 | 43,155,456 | 89.3% |
| sponge_r21 | 512 | 3,066 | 1,569,792 | 3.2% |
| extra13 | 32,768 | 30 | 983,040 | 2.0% |
| digest_bytes_r21 | 512 | 1,512 | 774,144 | 1.6% |
| sponge_r9 | 512 | 1,434 | 734,208 | 1.5% |
| extra0 | 16,384 | 13 | 212,992 | 0.4% |
| 25 others | | | 892,581 | 1.8% |

**create (2 inputs): 31 AIRs, 96,510,635 main cells**

| AIR | height | width | cells | share |
|---|---:|---:|---:|---:|
| keccakf | 32,768 | 2,634 | 86,310,912 | 89.4% |
| sponge_r21 | 1,024 | 3,066 | 3,139,584 | 3.3% |
| extra13 | 65,536 | 30 | 1,966,080 | 2.0% |
| digest_bytes_r21 | 1,024 | 1,512 | 1,548,288 | 1.6% |
| sponge_r9 | 1,024 | 1,434 | 1,468,416 | 1.5% |
| extra0 | 32,768 | 13 | 425,984 | 0.4% |
| 25 others | | | 1,651,371 | 1.7% |

Wider programs (from `tests/create_air.rs` keygen, CPU):

| inputs | AIRs | main cells | proof | CPU prove (valid case) | peak RSS |
|---:|---:|---:|---:|---:|---:|
| 1 | 31 | 48.3 M | 4.23 MB | 13.5-14.4 s | 2.9 GB |
| 2 | 31 | 96.5 M | 4.80 MB | 19.5-22.1 s | 4.3 GB |
| 3 | 32 | 143.0 M | 5.44 MB | 32.4 s (load 17) | 5.9 GB |
| 4 | 31 | 192.9 M | 5.94 MB | 45.1 s (load 32) | 6.7 GB |
| 5 | 32 | 220.5 M | 6.38 MB | 49-60 s (load 26; first proof 521 s under memory pressure) | 8.5 GB |
| 6, 7 | - | not measured | - | passed under a 10 GB cap (2026-12-02, one case at a time) | < 10 GB |
| 8 | - | not measured | - | not run: killed at the 10 GB cap; 15 GB RSS uncapped | 15 GB |

Cells grow by about 48 M per input up to 4 inputs, then with the power-of-two padding of the
Keccak trace (4 to 5 inputs adds 27.6 M); proof size grows 0.4-0.6 MB per input. The AIR count is
31, or 32 at 3 and 5 inputs. That extra AIR is observed but not yet traced to its component. It
is harmless for soundness (the verifying key pins each program's AIR list), but it contradicts the
expectation that every per-input component is a single multi-instance AIR, so check it.


---

## 4a. Stake statement v3: open-ended bonds (note version 3 key sets, 2026-12-03)

Fixed terms were dropped: on a chain with note version 3 every bond is open-ended
(term 0, unlock `u64::MAX`, v3 menu from 100 Z0) and ends with an owner-signed unbond request.
Programs of a `--note 3` key set:

| Program | Change |
|---|---|
| `attest` | v3 variant (`attestation_program_v(true)`): public ended-set root; proves the bond's end tag `H(exit-tag, chain, k)` is not in the ended set (private adjacent pair `low < tag < high`, its commitment a depth-32 leaf under the root). The v2 program is unchanged. |
| `unbond` | new (`src/unbond.rs`): the exit program without nullifier and output; proves the bond is open (unlock `u64::MAX`), under the anchor, `activation <= leave_epoch`, its end tag, and the OWNER's ML-DSA-87 signature over the request. The verifier derives the request epoch from the parent height and checks `E + 1 <= leave <= E + 3`. |
| `create<n>`, `exit` | AIRs unchanged. Public values follow the chain kind: a v3 creation has term 0 and the public unlock `u64::MAX`; a v3 exit's unlock bound is `u64::MAX` (the ledger checks the exit epoch, `E + 8`, against the public request). |

Fixtures: `STAKE_NOTE=3` runs write `bench/fixtures/note3/{attest,register,exit,create1,create2,
d2-create1,d2-create2,unbond}.bin`; with `STAKE_PARAMS=main` their heights are the mainnet ones
(2880, 20,160), which `export_keys --params 2880,20160 --note 3` uses (`bench::workload_m` takes
the fixture's heights when they are those of `--params`, else the dev ones; no AIR contains them).
Differential: `tests/unbond_air.rs`; the attestation, registration, creation and exit suites run
their v3 cases under `STAKE_NOTE=3`.

## 5. The new AIRs in detail

### 5.1 `TagAir` (equivocation tag)

Columns (one row): `A` 64 bytes (BE, looked up from the mask digest object), `k` 32, `c` 32,
`t` 32 (public objects), `q` 33 little-endian byte limbs, 64 carries, `p - 1 - k` 32 bytes and
32 borrows. Constraints (degree 2):

* for every limb i = 0..63 (little-endian bytes):
  `a_i + Sum_{j+l=i} c_j*k_l - t_i + 19*q_i - 128*q_{i-31} + carry_{i-1} = 256*carry_i`,
  `carry_63 = 0`. This is `A + c*k = t + q*p` as integers, using
  `q*p = q*2^255 - 19q = 128*q*2^248 - 19q`, so `q*p` needs no convolution.
* `q_i` bytes (range 8), `carry_i + 256` in 14 bits: `carry  in  [-129, 8,183]` from
  `|e_i| <= 32*255^2 + 20*255 + 128*255`.
* `k <= p - 1` by a borrow chain against the constant `p - 1` (A13).
* The verifier refuses `t >= p` (non-canonical tag) natively; with `t < p` and `q >= 0` the
  identity fixes `t = (A + c*k) mod p` uniquely. `c` is the canonical reduction of the public
  challenge hash, computed by the verifier.

The honest witness takes `q = floor((A + c*k)/p)`; for a wrong `t` the carries cannot close and
the proof fails (tested: "double-sign tag: tag of another checkpoint", "tag + 1").

### 5.2 `CmpAir`, `NeqAir`

`CmpAir`: `b - a - strict` by a borrow chain from the least significant byte, bytes `d_i` range
checked, no final borrow; padding rows are all-zero with `strict = 0`. `NeqAir`:
`dsum = Sum(a_i - b_i)^2 < 64*255^2 < p`, `real*(dsum*inv - 1) = 0`. Both read their operands from
the BYTE bus at preprocessed `(object, offset)` pairs, so the verifying key pins what is compared.

---

## 6. Measurements

Backend `openvm-stark-backend` v2.1.0, 100-bit non-ZK parameters (section 0). Proof sizes are
the encoded proof; "verify" is the PA-1 verifier (statement and context rebuilt natively, then the
STARK check) on the CPU.

### 6.1 GPU (RTX 4050 Laptop, 6 GB, Windows, `gpu/`; proving key resident on the device)

`nvidia-smi` before the runs: no other GPU processes, 0 MiB used. Raw: `bench/results/gpu_run1.jsonl`.

| relation | AIRs | cells | prove (warm) | end to end (warm; cold) | proof | verify (CPU, PA-1) | keygen |
|---|---:|---:|---:|---:|---:|---:|---:|
| attestation + claim | 30 | 47.9 M | 0.68-0.74 s | 0.72-0.75 s; 1.34-1.63 s | 4.10 MB | 0.57-0.66 s | 21-33 s |
| bond exit | 43 | 50.2 M | 0.61-0.72 s | 0.65-0.77 s | 5.72 MB | 0.56-0.78 s | 21-33 s |
| bond creation, 1 input | 31 | 48.3 M | 0.71-1.02 s | 0.75-1.18 s | 4.23 MB | 0.67-0.84 s | 21-33 s |
| bond creation, 2 inputs | 31 | 96.5 M | 0.93-1.02 s | 1.01-1.21 s | 4.80 MB | 0.67-0.87 s | 21-33 s |

### 6.2 CPU (WSL2, 20 threads, `bench/run_cpu.sh 3`; one process per relation)

Not uncontended: another `cargo build -j 6` and an OpenVM benchmark ran at the same time;
1-minute load 6.5-13.2 during the proofs (recorded per proof in `bench/results/cpu_bench.jsonl`).
Treat the times as upper bounds.

| relation | prove | witness | verify | proof | keygen (once) | peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| attestation + claim | 17.1-19.5 s | 0.11-0.17 s | 0.39-0.55 s | 4.10 MB | 50.9 s | 2.8 GB |
| bond exit | 17.1-18.0 s | 0.10-0.29 s | 0.43-0.47 s | 5.72 MB | 59.5 s | 3.4 GB |
| bond creation, 1 input | 13.5-14.4 s | 0.09-0.13 s | 0.35 s | 4.23 MB | 31.2 s | 2.9 GB |
| bond creation, 2 inputs | 19.5-22.1 s | 0.18-0.28 s | 0.40-0.43 s | 4.80 MB | 28.5 s | 4.3 GB |

### 6.3 Against P2

| relation | P2 OpenVM (20 threads, contended) | here, GPU | here, CPU |
|---|---|---|---|
| attestation + claim | 25.8 min, 56.4 MB | 0.7 s, 4.1 MB | 17-20 s |
| bond exit | 35.2 min, 55.5 MB | 0.7 s, 5.7 MB | 17-18 s |
| bond creation, 2 inputs | 47.4 min, 94.4 MB | 1.0 s, 4.8 MB | 20-22 s |


---

## 7. Deviations from P1 (each to be signed off)

1. **Fixed membership depth 32** (as payment-air DESIGN 1): P1 accepts any path depth <= 32; the
   programs fix 32 (`FRONTIER_DEPTH`). Equivalent up to SHA3-512 cross-domain collisions; the
   ledger's note tree is depth 32. Fixtures use depth-32 paths.
2. **Context binding is by value, not by the dev output digest.** The P2 guests revealed the
   SHA3-512 of the transport public output (relation kind, statement digest, every context field). Here
   each context field enters either as a public value or through a native equality with the
   statement, which is the same binding for every field that affects validity. One field does
   not: for bond exit, a proof made against parent height p also verifies against another parent
   height in the **same epoch** (the relation only reads `epoch(p + 1)`). For bond creation the
   parent height is bound through the maturity thresholds (`t0 = p`), so any change is refused,
   as in P2. The relation kind is bound by the program itself (three different verifying keys and
   public layouts).
3. **Bond creation's capability check is prover-side.** `read_ordinary_input` re-opens each input
   with its capability. The capability is transport, not statement: the opening is bound by its
   commitment (a tree leaf), its owner binding by the in-circuit key binding, its nullifier binding
   by the in-circuit secret binding; a prover with a mismatched capability can always supply the
   right one. The prover runs the exact native check before witness generation, so differential
   verdicts agree; it is not a circuit guarantee. (Bond exit has no such gap: its output opening
   is rebuilt from the capability, and the recipient key binding and the encapsulation are
   in-circuit, as for payment outputs.)
4. **Statement-only work moves to the verifier** (as payment-air): authorization message M',
   claim amount and capability, session binding, challenge c, encryption contexts, maturity
   thresholds. Same functions on the same public bytes; no acceptance change.
5. **The duty is a public input** (since the S2a registrations; it was a program constant). The
   verifier never reads it from the statement: the caller (ledger) passes the duty it expects and
   the verifier refuses a statement with any other duty natively, then binds the proof to that
   exact 32-byte value. This matches P1 (`check_transport_attestation_for_duty`), where the relation is
   identical for every duty.

---

## 8. Differential tests (`tests/`)

Every case: prover (witness generation + proof under the pinned key, generated once per program)
and the PA-1 verifier against the expected context, compared with the P1 oracle
(`evaluate_transport_attestation`, `evaluate_transport_bond_exit`, `evaluate_transport_bond_create`) on the same
input bytes; the test fails on any disagreement. Fixtures are assembled byte by byte
(`tests/common`), checked equal to z0-stake's own encoders (`*_transport_matches_*`).

Results (logs: `bench/results/{attest,exit,create}_air_cpu.log`; every count is "circuit verdict
equals the P1 verdict"):

| suite | cases agreeing | accepted | extra verifier-only refusals (P2 set) |
|---|---:|---:|---:|
| `attest_air` (attestation + claim) | 45 / 45 | 6 | 15 |
| `exit_air` (bond exit) | 34 / 34 | 3 | 12 |
| `create_air::bond_create_differential` (1 and 2 inputs) | 36 / 36 | 5 | 8 |
| `create_air::bond_create_wide_{3,4}` | 8 / 8 | 2 | - |
| `create_air::bond_create_wide_5` | 4 / 4 | 1 | - |

Bond creation with 6 and 7 inputs passed (2026-12-02, one case per run under a 10 GB memory cap). **8 inputs is not run**: `bond_create_wide_8` needs more than 12 GB (killed at the 10 GB cap; it peaked at 15 GB RSS uncapped), and no machine here has that free (WSL is capped near 16 GB, server A has 7.9 GB). The differential and wide 3-7 cases exercise the same code path. See open item 6.
The wide suites run four cases per program (valid; last input immature by one block;
inputs exceed `D + fee` by one; last input signature byte). Each wide program is keyed by its own
setup; one test per input count, run one at a time (memory).

`tests/reasons.rs` (backend debugger, no proof) checks that witnesses consistent everywhere except
the one property a new AIR enforces fail in that AIR: non-canonical `k = p + 3` and the tag of
another checkpoint fail in `TagAir`; an epoch before activation and an epoch at unlock fail in
`CmpAir`; session key = voting key fails in `NeqAir`; the valid witness passes every constraint
and bus. Passes (1 test, 247 s).

`tests/layout.rs` cross-checks the byte layouts against z0-stake's encoders.


---

## 9. Integration: stake proofs v2 through a proof-suite id (built: stake suite 2, `SA2-V1`)

Mirrors payments (project `318346d`: `PaymentTx.proof_suite`, a `(protocol_version, suite)`
registry with activation and sunset heights, network.json `payment_suites`; payment-air
DESIGN 15). 9.0 records what was built; it wins where 9.1-9.4 (the design) differ.

### 9.0 As built (project 537e058, b5b67d5; stake-air 6fbff04)

* **Ledger** (`z0-ledger`): `StakeSuite { suite, protocol_version, activation_height,
  sunset_height, verifier }`, `Ledger::set_stake_suites` (before the first block; ids >= 2,
  unique, nonempty windows). `stage_stake_tx` takes each transaction's verifier from
  `stake_verifier_for(suite, height)`: suite 1 = the configured `stake_verifier` (OpenVM pins,
  dev-native or none) at every height, others registered and active. Vote batches (kind 5) are
  suite 1 only. Evidence (kind 4) and vote evidence (kind 6) verify their carried attestation /
  registration proofs under the **transaction's** suite, active at the evidence block (both halves
  of a kind-4 pair use one suite: the simpler rule; design 9.1 allowed mixed halves). Stake proof
  facts include the suite for suites >= 2 only. `stake_enabled()` is true with any suite.
  Encoding: `StakeTx.proof_suite` existed (`afa90e6`/`b943d1c`): suite 1 encoded nowhere.
* **Node** (`z0-node`): network.json `stake_suites` (`src/stake_suites.rs`, below), keys loaded
  and pinned at start (`stake_air::suite::load`), feature `stake-air` (off by default; a
  configured suite without it refuses to start). Suite 1 and suite 2 may coexist (e.g.
  `dev_stake_native` plus `SA2-V1`; or `SA2-V1` alone). P2P `NewStake`/`NewStemStake` carry
  `proof_suite` (absent for suite 1); `stake_id` includes it for suites >= 2. RPC
  `getstakesuites` (`{next_height, suites: [{suite, kind, manifest_sha3_512, params_id,
  active_next, ...}]}`) and an optional `proof_suite` on every stake submit.
* **stake-air**: `src/suite.rs` (manifest `<program> <sha3-512> <file>`, programs `attest`,
  `exit`, `create<n>`), `src/prover.rs` (proving keys generated locally, cached compact, checked
  against the manifest on every load, self-check before output), `sa2-prover` (the pa2-prover
  contract plus `--duty`), `examples/export_keys.rs`.
* **Wallet** (`z0-wallet`): `sa2_prover.rs` (runs `sa2-prover`, `check_stake_suite` against
  `getstakesuites`), `StakeProver::sa2`, `stake_proof_suite` (proof and suite); bond creation and
  exit, attestations and the registration release queue submit with their suite; registrations
  pass `session_key_duty_id(q)` to the prover.
* **Dev package**: `dev-suites/sa2-v1/` next to the checkouts (attest, exit, create1, create2), pin
  `d0f09283...3e95b313`; `README-sa2-v1.txt` there says how z0d is built.
* **Test**: `z0-node/tests/staking_sa2_e2e.rs` (create, attest + claim, register, vote and
  finalize, exit, replay; all suite-2 proofs, no suite-1 verifier on the chain).

### 9.0.1 Relation parameters per profile (epoch length, reward maturity)

The mainnet profile (emission v2) has a 2880-block staking epoch (24 h at 30 s) and a 20,160-block
reward maturity (one week); the dev keeps 1440 / 10,080. Both are now parameters
(`z0_stake::StakeParams`), fixed per key set and supplied by the ledger's profile:

* **Where they enter.** Only bond creation (creation epoch `(p + 1) / L`, reward maturity
  threshold `t1 = p + 1 - M`) and bond exit (exit epoch `(p + 1) / L`) read them; everything else
  is in epochs. In stake-air both are verifier-side public values (`public_create_with`,
  `public_exit_with`): **no AIR contains L or M**, so the verifying keys are identical for every
  parameter set (checked: the `sa2-main` export reproduces the `sa2-v1` key digests).
* **Fixed per key set.** The suite manifest's optional first line `params <L> <M>` fixes them
  (absent = dev). `suite::load` builds the verifiers with the manifest's values and the prover
  builds witnesses with them, so a key directory proves and verifies exactly one parameter set.
  The dev `sa2-v1` manifest has no such line: its text, pin and every dev proof are unchanged.
  `sa2-main` = the same key files plus `params 2880 20160`, hence its own pin.
* **Native relation.** `check_transport_bond_{create,exit}_with(..., &StakeParams)` (z0-stake); the
  plain functions are the dev parameters. Public outputs bind the parameters only when they are
  not the dev's (transports and outputs byte-identical).
* **Ledger.** `Ledger::stake_params()` = the emission profile's; the ledger's own stake and
  finality rules use the profile's epoch (`stake_epoch_of`, `FinalityParams::validate_for`,
  `registration_epochs_for`). A proof-carrying stake transaction is refused (`WrongEpoch`) when
  its verifier's `StakeProofVerifier::relation_params()` differ from the profile's (default
  `DEV`: the OpenVM guests stay dev-only). This replaces the blanket refusal of 5feb413.
* **Differential tests under both settings**: `STAKE_PARAMS=main cargo test --test create_air`
  / `--test exit_air` derive every fixture height from the run's parameters, with the oracle
  `evaluate_transport_bond_*_with` and a cross-profile refusal (a valid proof checked under the
  other profile's parameters). Attestation and registration do not depend on L or M.
* **Note version (payment-air DESIGN 19).** `StakeParams::note_version` (2 or 3) is the
  chain's note version. Bond creation takes inputs of exactly that version and bond exit pays a
  note of that version, as the payment relation does. Unlike L and M it is in the AIRs:
  `create_program_v(n, 3)` and `exit_program_v(3)` open a 418-byte `note-opening.v3` (the version 2
  fields at the same offsets, then the framed 4-byte subaddress tag), hash it under
  `note-commitment.v3`, require the origin record to name note version 3, and the exit envelope
  encrypts all 418 bytes (27 AES blocks). The tag is not constrained; the commitment and the
  ciphertext bind it. The nullifier, binding and bond domains are unchanged, and so is the
  attestation program (it opens no ordinary note), so a version 3 key set has new `exit` and
  `create<n>` keys and the same `attest` key (since stake statement v3, section 4a, a version 3
  key set also has the v3 `attest` program and the `unbond` program). The version 2 programs are byte for byte the old
  ones. The manifest names version 3 as a third number on the first line (`params 2880 20160 3`;
  `params 1440 10080 3` for the dev heights), and the prover and `suite::load` take the programs
  from it. Native relation: `check_transport_bond_{create,exit}_with` refuse a note of another
  version (`UnsupportedEncoding`) and bind the version into the public output when it is not 2.
  Export: `export_keys [--params E,M] --note 3 <out dir> ...` with the version 3 fixtures
  `bench/fixtures/note3/{exit,create1,create2}.bin`. Tests: `STAKE_NOTE=3 cargo test --test
  exit_air` and `--test create_air bond_create_differential` run the differential suites with
  version 3 notes (the other tests of `create_air` are for version 2 only: under `STAKE_NOTE=3`
  `write_bench_fixture` writes over the version 2 fixtures and
  `create_transport_matches_stake_dev_encoder` fails on its own version 2 commitment domain); `tests/note_version.rs` checks the manifest line. Open: the owner
  binding of a version 3 note is the one the chain's payment suite proves; these programs prove
  the v1 binding (`SHA3-512` of the key), so a chain whose payment suite is d2 needs creation
  and exit programs with the d2 key program before bonds can be made from its notes.

### 9.1 Transaction and ledger

* `StakeTx` (the stake section entry `kind | statement | proof | reference_height`) gains
  `proof_suite: u16`. Suite 1 = today's `staking_proofs` (the P2 OpenVM guests, or dev-native on
  dev networks) and is **encoded nowhere**: blocks, journals, `block_id_full`, `body_root_full`,
  stake-pool ids and p2p `NewStake`/`NewStemStake` messages of suite-1 stake transactions stay
  byte-identical (the same compatibility test as `z0-ledger/tests/suites.rs`, replaying a chain
  and journal written before the field). A stake transaction of another suite adds a trailing
  `stake-suites.v1` section to the block id (`(index, suite)` pairs, as `non_default_suites`) and a
  marker after the stake section in the body encoding, decoded canonically (sorted indices, no
  suite-1 entries).
* The statement, context derivation and every ledger rule are suite-independent (they are the P1
  statements and contexts; section 7.2). The ledger looks up the verifier by
  `(protocol_version, suite, kind)`; unknown, not-yet-active or sunset suites are refused
  (`StakeReject::UnknownProofSuite`), and a verified-proof fact of one suite is never reused for
  another (proof facts keyed `(suite, kind, statement digest, proof digest, context digest)`).
* **Evidence** carries two attestation proofs; each half names its own suite (a pair may mix
  suites while their windows overlap; the second half may come from another branch, so each half
  is checked against the suite window at the evidence block's height, not at its origin).
* `z0_ledger::StakeProofVerifier` keeps its three methods; the registry holds one
  `Box<dyn StakeProofVerifier>` per suite. `stake_air::verifier::StakeVerifier` already has
  exactly these method shapes (statement bytes, proof bytes, ledger context).

### 9.2 network.json

```json
"stake_suites": [
  {
    "suite": 2,
    "name": "SA2-V1",
    "kind": "sa2-v1",
    "protocol_version": 1,
    "activation_height": 140000,
    "sunset_height": null,
    "keys": "stake-suites/sa2-v1",
    "manifest_sha3_512": "<128 hex>",
    "params_id": "upstream-100bit-ls20"
  }
]
```

* `keys` holds `manifest.txt` with one line per program: `attest <sha3-512> vk_attest.bin`,
  `exit <sha3> vk_exit.bin`, `create <n> <sha3> vk_create_<n>.bin` (n = 1..8, an operator may ship
  1..2 first; other counts are then refused). `manifest_sha3_512` pins it; z0d refuses to start
  on a missing or mismatched key, a configured suite without the `stake-air` build feature, a
  suite id below 2, or both `stake_suites` and `dev_stake_native` set (as today for
  `staking_proofs`). Keys come from the operator's own reviewed build (keygen is deterministic).
* Suite ids are shared with nothing: `payment_suites` and `stake_suites` are separate id spaces,
  and a stake verifier can never be asked to verify a payment (different registries).
* `getstakinginfo.verifier` reports the suites active at the next block; the wallet takes the
  suite from it and submits with `submitattestation {proof_suite}` (and the bond RPCs).

### 9.3 Phases

* **Phase A (proof-system switch, bonds unchanged).** `SA2-V1` = these AIRs (v1 voting/owner key
  binding), registered next to suite 1 at `H_A`. Statements, bonds, trees, nullifiers, tags,
  contexts unchanged, so no migration. Keep suite 1 until `H_A + 2*EPOCH_BLOCKS` (an attestation
  proven in epoch E may still land until its window closes), then sunset it.
* **Phase B (PQ128 + ZK).** The fork's parameter set (M4) becomes a new suite id with its own keys
  and `params_id` (absorbed after `pre_hash`, payment-air DESIGN 15.3), the same programs. This is
  the first suite whose proofs are intended to hide the witness: until then a stake proof, like a
  payment proof, is "much better than a published witness" but not a privacy guarantee.
* **Phase C (optional, d2 voting keys).** A bond note version with a d2-bound voting key removes
  ExpandA from the attestation (section 6); new bonds only, old bonds keep `SA2-V1` until they exit.

### 9.4 Wallet / staking daemon

The daemon already builds the P1 transport and hands it to an external prover
(`z0-wallet/src/stake_prover.rs`). A `sa2-prover` binary with payment-air's `pa2-prover` contract
(DESIGN 17: input file in, proof out, JSON progress lines, self-check with the pinned keys before
output, proving keys generated locally and checked against the manifest) replaces
`z0-openvm-prover` per suite. With seconds instead of 25 minutes the daemon can prove inside the
`+60`-block attestation window start and the GUI no longer needs a worker thread for minutes.

---

## 10. ZK / PQ switch (designed for, not made)

* Nothing here depends on the parameter set except `engine()`; all AIRs keep max degree 3, and the
  new AIRs have small constraint counts (TagAir ~170 constraints, CmpAir/NeqAir < 200), so the
  calculator's per-AIR assumptions are dominated by the reused sponge and Keccak AIRs as in
  payment-air.
* Public values are bytes of public objects only (no witness-derived public values), so a hiding
  commitment scheme changes nothing in PA-1.
* Witness hygiene follows payment-air DESIGN 17.4 (zeroize-on-free on the GPU, host traces are
  witness data). The stake secret `k` appears in `TagAir`'s row and in the blob; the TagAir
  witness generator is not constant time (as `field.rs`), a review item already listed in
  z0-stake.
* Re-run `SoundnessCalculator::calculate_from_vk` on each real key at the new parameters.

---

## 11. Open items

1. Bond creation shapes 3..8 are implemented (one program per count) but only 1 and 2 are
   differential-tested here.
2. GPU numbers (section 6) are for the resident-key warm path on the laptop RTX 4050.
3. d2 voting keys (Phase C) would cut the attestation by ~40% of its cells.
4. Compression / recursion: proofs are 4-6 MB uncompressed (vs 56-94 MB for P2), still the
   chain-size gate for public staking (100 bonds ~ 0.4 GB/day at one attestation per bond per
   epoch).
5. Cryptographer review items unchanged from P1 (tag hiding, challenge collisions, shared-k fate,
   non-constant-time field code) plus deviations 2 and 3 above.
6. **Prover memory (before the mainnet shapes are fixed).** The 8-input bond creation peaked at
   15 GB RSS on CPU (`create_air::bond_create_wide_8`, 2026-12-02), so it cannot run on the 7.9 GB
   server or beside other work in a 16 GB VM, and it is not tested. Decide whether 8 inputs stays
   in the shape menu (or the cap drops to what a common machine proves), or cut the prover's peak
   (trace streaming, smaller Keccak padding), and then run the case.
