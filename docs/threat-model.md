# Threat model

This page names what z0 protects, who is assumed to attack it, and what each trusted or privileged party can and cannot do. It describes the main profile. Statements about code cite the file that implements them. Open weaknesses are listed one by one in `known-limitations.md`.

## 1. Assets

| Asset | Protected by |
|---|---|
| Supply integrity: no coins beyond the schedule, no double spend | soundness of the payment and stake proofs, nullifier set, issuance checks in `z0-ledger` |
| Ownership: only the holder of a note's keys spends it | ML-DSA-87 authorization checked inside the payment relation |
| Payment privacy: sender, recipient, amount | zero-knowledge property of the proofs, ML-KEM-1024 note encryption, P2P encryption and Dandelion++ |
| History: a confirmed payment stays confirmed | proof of work of three families, checkpoint votes of stakers once the stake floor is met |
| Liveness: blocks keep coming and payments get mined | three independent proof families, anchoring on three parent chains |
| Wallet secrets | Argon2id and AES-256-GCM wallet file, local proving |
| Released binaries | SHA-256 checksum files only |

## 2. Adversaries

| Adversary | Capability assumed |
|---|---|
| Chain observer | reads every block and proof, now and in the future, including with a quantum computer |
| Network observer | sees traffic of some links, records it for later decryption |
| Malicious peer or many peers | connects to nodes, relays or withholds blocks and payments, tries to link payments to origin nodes, tries to isolate a node |
| Miner with hashrate in one or more families | rents SHA256d or Scrypt hashrate, which is cheap relative to the z0 lanes, or holds QPoW GPUs |
| Staker or coalition of stakers | holds bonded weight, signs conflicting votes, withholds votes |
| Parent-chain actor | mines unusual but valid parent blocks, reorganises a parent chain |
| Public node operator | serves light wallets and sees their requests |
| Pool operator | builds templates, holds miner balances |
| Holder of a privileged key | governance keys, treasury keys, launch reserve, founder and development keys |
| Supplier | author of a dependency, builder or distributor of a release |

A cryptographically relevant quantum computer is in scope for signatures, key encapsulation and proofs. It is out of scope for the proof-of-work functions, the parent-chain treasury keys (ECDSA) and the TLS channel of light wallets.

## 3. Cryptographic assumptions

1. ML-DSA-87 (FIPS 204) is unforgeable and ML-KEM-1024 (FIPS 203) is IND-CCA secure. The implementations are the RustCrypto crates `ml-dsa` 0.1.1 and `ml-kem` 0.3.3 and the in-circuit re-implementations in payment-air and stake-air.
2. SHA3-512 and SHAKE256 are collision and preimage resistant.
3. Poseidon2 over BabyBear (width 24) behaves as a random oracle inside the proof system and is binding as the d2 owner commitment. This is a younger assumption than item 2.
4. The proof system (the project's fork of OpenVM stark-backend v2.1.0 with WHIR) is sound at the level its estimator reports, 128 bits in a quantum random oracle model with a margin of 0.38 bits, and the project's masking makes it zero-knowledge.
5. The dedicated circuits (AIRs) enforce exactly the payment and stake relations. This rests on differential tests against a native checker.
6. AES-256-GCM, Argon2id, X25519 (P2P handshake, in a hybrid with ML-KEM-1024) and the web PKI (light-wallet TLS) are used outside consensus.

A failure of item 3, 4 or 5 on the soundness side allows forged payments, which means undetectable inflation, because amounts are hidden. A failure on the zero-knowledge side exposes witness data of proofs already on chain, permanently.

## 4. Trust assumptions and privileged roles

For each party: what the code lets it do, and what it cannot do.

### 4.1 Launch reserve (genesis premine)

1. Holds 1,890,000 Z0 from genesis in one unlocked output: 3% of the cap, spendable and bondable at once.
2. Can: sell, pay or bond it. No other coin can be bonded before height 20,160, when the first rewards mature. Checkpoints start as soon as a tenth of the supply is eligible in at least 16 bonds, so reserve coins bonded in the first days can be most or all of the eligible weight and can reach the 2/3 quorum alone. A double or surround vote then removes the signing voting keys; no coins are taken. If it is not bonded, the eligible weight is small and cheap to acquire.
3. Cannot: mint, change rules, or spend other notes.

### 4.2 Founders and development recipient

1. Two founder capabilities receive 1,260,000 Z0 each over the first 3,153,600 blocks. The development capability receives 10% of every base subsidy. All are fixed at genesis.
2. Can: spend their matured outputs and bond them like any holder.
3. Cannot: change the amounts or the recipients. That needs a new release that nodes adopt.
4. Founder display names are constants in `crates/z0-node/src/profile.rs`.

### 4.3 Treasury key holders

1. Three addresses, one per parent chain, receive 100% of the parent-chain coinbase of every anchor used in a z0 seal (`crates/z0-node/src/anchoring.rs`), and from block 72,000 what the miner share leaves (`parent-chains.md`). They are single-key addresses. The DigiByte and Dogecoin keys are ECDSA keys.
2. Can: spend those parent-chain funds without any on-chain constraint from z0.
3. Cannot: affect z0 validity. A lost or stolen treasury key loses the funds and does not stop the chain. The addresses change only with a new release.

### 4.4 Governance key set

1. One to five ML-DSA-87 keys with a threshold, fixed at genesis (`governance.md`). A single-key set is accepted by the code. The number of keys and their holders for mainnet are not recorded in this repository.
2. Can, after a delay of 20,160 blocks and in public: add an anchor chain of an implemented header format, disable or enable an anchor chain, rotate the key set, cancel its own pending updates. Disabling the only chain of a family stops that family. Adding a chain with a low difficulty floor cheapens that family.
3. Cannot: change emission, supply, fees, proof suites, finality rules, treasury addresses or any note. The ledger has no code path from an update to those.

### 4.5 Seed nodes

1. A new node or desktop wallet starts from two project-run seeds compiled into the wallet (`SEED_NODES` in `crates/z0-wallet-gui/src/lib.rs`) or from peers its operator lists, then learns other peers from them (`GetAddr`, `Addr`). The compiled seeds are pinned to their identities; a seed that shows another identity is skipped.
2. Can: refuse service, or, together with control of a victim's network path, present a false view of the network to a new node (eclipse). An eclipsed node can be shown a private branch, and a branch deeper than the node's finality depth is not left again without manual action. Peer discovery raises the cost of an eclipse but does not remove it.
3. Cannot: forge blocks, proofs or work. A node checks everything it receives.

### 4.6 Default public nodes (light mode)

1. The desktop wallet starts in light mode against two project-run nodes (`DEFAULT_PUBLIC_NODES` in `crates/z0-wallet/src/light.rs`) until its built-in node has synced.
2. Can: see the client's IP address, see each spent note among decoys in a set of 8, narrow that set if the wallet retries with fresh decoys, withhold incoming payments, and show a chain state that does not exist. In light mode the wallet checks headers and proof of work, not block contents, anchors or finality, and takes the registration burn amount from the node. Showing notes that do not exist costs the node one block's work.
3. Cannot: spend, or learn keys or amounts. A payment built on a false view is refused by honest nodes.

### 4.7 Pool operator

1. The released miner uses the project-run pool by default and fetches the pool address, certificate pin and token from the pool website over HTTPS.
2. Can: withhold or misdirect payouts, since the pool holds miner balances in its own wallet until payout, censor payments in its templates, and, with a large share of a family's hashrate, attack that family's lane.
3. Cannot: change the block reward rules, and cannot redirect the treasury's part of the parent-chain coinbase in a valid z0 block.
4. Any pool can run the same open software. Block validation has no signer and no allowlist.

### 4.8 Parent chains and their registry

1. z0 nodes follow DigiByte, Dogecoin and Quantus headers from genesis checkpoints and require every seal to carry a fresh anchor (`parent-chains.md`).
2. A parent chain that stalls for longer than the freshness limits stops the z0 families anchored only on it. A parent block that z0's header parser refuses, although the parent chain accepts it, stops the relayed view of that chain. Quantus is a young chain, and the QPoW lane needs a patched Quantus node on the pool side.
3. A seal does not have to be a valid parent block. Parent-chain hashrate that is not merge-mining z0 can therefore be pointed at z0 at the cost of its parent revenue for that time only.

### 4.9 Miners

1. Majority hashrate across the families can reorganise blocks that are not yet final and can censor.
2. The treasury rule gives DigiByte and Dogecoin miners no parent-chain income while they seal z0 blocks, and only the miner share from block 72,000, so the two AuxPoW lanes are expected to have little hashrate compared with their parent chains.
3. Cannot: forge payments, steal notes, or exceed the issuance of a block.

### 4.10 Stakers

1. Once a tenth of the supply is eligible stake in at least 16 bonds, stakers holding at least 2/3 of the eligible weight finalize checkpoints.
2. A coalition with 2/3 of the eligible weight can finalize a branch of its choice. Two conflicting final checkpoints need a double or surround vote by at least 1/3 of the weight; once proven on chain, each signing session key is ejected. A double attestation removes the bond from staking and returns its coins through a normal exit. No coins are taken at launch: the cost to the coalition is losing its votes, not its stake. Bond forfeiture is built behind `bond_forfeit` and stays off until reviewed, because honest mistakes (one voting key on two machines) must not cost a bond. A surround across two key periods needs the same 1/3, is refused by honest wallets and is not provable while registrations are unlinkable.
3. Stakers holding more than 1/3 can stop checkpoints from finalizing by not voting. Being offline is not penalised.
4. Cannot: mint beyond the staking budget, spend others' notes, or change rules.

### 4.11 Release builder and dependencies

1. Users run binaries built by the project. Releases carry SHA-256 checksum files served from the same place as the binaries. There are no signatures and no second builder.
2. A compromised build host or dependency can ship arbitrary code to every user who installs that release.
3. Building from source needs the sibling circuit repositories and the `pqzk` feature. A z0d built without it refuses to start on main.

## 5. Out of scope

1. A compromised user machine. Malware with access to an unlocked wallet sees keys and can spend.
2. Traffic analysis by an adversary that observes all links, and message size and timing analysis.
3. Side channels of the ML-DSA and ML-KEM implementations and of the provers.
4. Loss of the recovery phrase.
5. Legal and custodial risk of the project-run pool, treasury and reserve.

## 6. Open questions

1. Whether the launch reserve will be bonded, and under what rule.
2. Who holds the governance, treasury, founder and reserve keys, on how many devices.
3. Whether seed hosts, default public nodes and the pool are run by one operator at one provider.
4. The safety of combining a local depth rule with checkpoint votes under a hashrate adversary.
5. Whether assumptions 3 to 5 of section 3 hold as stated.
