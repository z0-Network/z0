# Privacy in z0

This page states what a z0 payment hides, what is public and why, what each layer assumes, and what is still open. It describes the main profile. `threat-model.md` lists the adversaries and trust assumptions and `known-limitations.md` the open items.

## Proof system and its status

1. Main and test accept only zero-knowledge suites: `pa2-d2-pqzk` for payments and `sa2-pqzk` for stake transactions, parameter set `fork-pq128-zk-m5pre-k2-list4` (`crates/z0-node/src/profile.rs`). A z0d built without the `pqzk` feature refuses to start on such a network.
2. The proof is a STARK from the project's fork of the OpenVM stark-backend (v2.1.0) and Plonky3. Trace commitments are Merkle trees hashed with Poseidon2 over the BabyBear field (width 24, rate 8, capacity 16, 16-element digests) and the Fiat-Shamir transcript is a Poseidon2 sponge. Challenges are drawn from a degree-10 extension of BabyBear. The fork also contains a SHA3-512 and SHAKE256 configuration for a root proof layer. The pinned suites do not use it.
3. SHA3-512 and SHAKE256 are the hashes of the relation that the proof is about: note commitments, nullifiers, key derivation and the ML-DSA and ML-KEM computations checked inside the circuit. The d2 owner binding of a note is a Poseidon2 commitment.
4. Soundness therefore assumes Poseidon2 over BabyBear behaves as a random oracle, in addition to SHA3. Poseidon2 is an algebraic hash under active cryptanalysis and has a shorter record than SHA3.
5. Security level. The WHIR queries of the proof are taken in the list-decoding regime up to the Johnson radius (multiplicity 4, rate 1/4, no grinding). Under the bound for mutual correlated agreement of Ben-Sasson, Carmon, Haboeck, Kopparty and Saraf (BCHKS25), which is published but not yet refereed, the fork's estimator (`estimate_for_vk`) reports 261.47 round-by-round bits against a requirement of 260, which it maps to 128.74 bits in its quantum random oracle model. Under refereed bounds only (BCIKS20, Theorem 5.1) the same proofs have 238.7 to 241.6 round-by-round bits, 117.4 to 118.8 bits in that model, depending on the circuit. Both are engineering estimates, not proofs. `suite-params` prints the estimate for every key of the pinned packages; the node does not run the estimator when it loads a key package.
6. Zero knowledge. The proofs are masked (hiding Merkle commitments, masked sumcheck and WHIR openings, reserved random rows). The masking is the project's own addition to the backend. Parts of its argument are supported by numeric checks only or are conjectured.
7. A flaw in the masking would expose witness data of proofs already on chain.

## What a payment hides

| Item | How |
| --- | --- |
| Amounts of payment outputs | Inside the note opening, sealed to the recipient's ML-KEM-1024 key (SHA3-512 key derivation, AES-256-GCM envelope). The statement carries only commitments. |
| Recipient of a payment output | The output commitment and envelope name no address. Only the recipient finds it, by trial decryption. |
| Which note is spent | The statement publishes a nullifier, not the note commitment. The proof shows membership in the whole note tree. |
| Sender identity on chain | The authorization key is checked inside the relation. The statement carries no public key. |
| Payment traffic between nodes | The P2P transport is encrypted (below). |
| The originating node of a payment | Partly: Dandelion++ stem relay (below). |
| Exact-amount and change payments | Every wallet payment has exactly 2 outputs (below). |

## What is public, and why

| Public | Layer | Detail |
| --- | --- | --- |
| Reward outputs | consensus | Miner, development, founder and launch-reserve outputs publish role, amount and the recipient's full capability, so anyone can check issuance. Rewards paid to one address, or to several subaddresses of one wallet, are linkable. |
| Input count | statement | The number of nullifiers is public. The wallet builds payments with 1, 2, 3, 4, 6 or 8 inputs. |
| Output count | statement | Public. The wallet always builds 2 outputs. |
| Fee | statement | `native_fee` is public. A rare value fingerprints a wallet. The wallet offers fixed tiers. |
| Attachment | statement | Burn outputs and address registrations are public openings (`issuance.md`, "Burns"). |
| Reference and anchor heights | statement | The reference height (about when the payment was built) and the anchor are public. |
| Timing and size | network | Message sizes and timing are visible to anyone who sees the wire. Records are encrypted and not padded. A message of several MB is recognisable as a payment. |
| IP address of a node | network | Peers see each other's IP. Dandelion++ makes it harder to tie a payment to the node that sent it first. Tor (`--proxy`) hides the node's IP from its outbound peers. |
| Which notes a wallet spends | node RPC | `getspendwitness` and `isspent` tell the wallet's own node which note is spent. A public node in light mode sees each input among decoys in a set of 8, and a bond only as one of its group of up to 8. |
| When a wallet syncs | node RPC | Wallets fetch whole blocks and decrypt locally, so the node does not learn which outputs are received. A remote node sees when and from which address a wallet syncs. |
| Wallet file metadata | wallet | Network name and KDF parameters are plaintext in the file header (`wallet.md`). |

## Staking

Staking is less private than payments. A bond's owner and the notes that funded it stay hidden, but the following is published (`crates/z0-stake/src/attest.rs`, `crates/z0-ledger/src/finality.rs`):

1. The denomination of every bond action: 100, 1,000, 10,000 or 100,000 Z0.
2. Per attestation: a vote nullifier, an equivocation tag and the full opening of the reward claim, which is the recipient capability, amount, serial and blinding. Staking rewards are therefore public outputs to a public capability.
3. Rewards of one staker are unlinkable to each other only if the wallet uses a fresh capability for every claim. The wallet does this. Consensus does not enforce it.
4. Per key period of 360 blocks: one 2,592-byte ML-DSA-87 session public key per registered bond, with the bond's denomination as its public vote weight. Every vote of that key in the period is linkable to it.
5. A staker with an unusual set of denominations can be recognised across key periods by that set.
6. The eligible weight, the registered weight and the participation per checkpoint are public totals.
7. Session-key registrations stay unlinkable. Bond forfeiture for double and surround votes (`bond_forfeit`) is off; turned on, it would make one bond's registrations, its unbond request and its exit linkable.
8. A wallet that stakes through a public node shows that node more than the chain does. Before it submits anything it asks for the vote nullifiers of all its bonds and for its weekly registration nullifiers, and it names its voting key ids when it reads its participation. The node's operator can therefore tie one client address to the wallet's bonds, weekly keys and claims, epoch after epoch. None of this is on chain. A wallet with its own node, or one that reaches the public node through Tor, does not have this exposure.

## Public by design: supply, rewards, development share, staking totals

The explorer (`crates/z0-explorer`) and the z0d methods `getsupply`, `getissuance`, `getdevfund`, `getburns`, `getblockinfo`, `getblocksummary` and `gettxstatus` show the following and nothing more.

| Public | Detail |
| --- | --- |
| Supply | Cap, issued (premine, founders, miner, development and staking claims separately), reserved staking budget, burned, remaining capacity, fees. Computed from ledger state. |
| Block rewards | Every reward opening: role, amount and the recipient's full capability. |
| Staking | Bond registry entries (denomination, epochs), epoch budgets and claims, checkpoint tallies. |
| Per payment | Existence, block, fee, statement and proof size, reference height, nullifiers and output commitments. Never amounts, senders or recipients. |

Opt-in disclosure: a payment proof (`z0pay1...`, `wallet.md`) reveals one note's amount, recipient, serial and blinding to whoever receives it. It does not reveal the note's nullifier, so it cannot show when the note is spent. A view key reveals a wallet's incoming payments (incoming level) or also its spends (full level) to its holder. Subaddresses are linkable only by someone who sees both address strings.

## Assumptions per layer

**Proof system.** Soundness: a forged payment needs a forged STARK for the pinned verifying keys, whose manifest hashes are fixed in `profile.rs` and in the genesis parameters. Privacy: the zero-knowledge property as described under "Proof system and its status". Adversary: anyone who downloads blocks or relays payments.

**Peer discovery.** Nodes learn addresses from each other (`GetAddr`, `Addr`; `crates/z0-node/src/p2p.rs`). A node advertises its own address only after a peer has dialed it back on request, never while it uses a proxy such as Tor, and never when advertising is off (the desktop wallet's "Help the network" setting off, or `--advertise off`). A node behind a proxy still learns and dials addresses, through the proxy. `GetAddr` is answered once per connection and only to inbound peers, from a sample kept for half an hour, so a peer cannot map a node's whole address book or tell which peers it dialed. Payment stems still go to one outbound peer per epoch; inbound peers are never stem relays.

**Network (P2P).** Adversaries: (a) a passive observer on the path, including one who records traffic for a future quantum computer, (b) an active man in the middle, (c) one or many malicious peers trying to find which node first sent a payment, (d) a malicious relay that drops payments. (a) sees only encrypted records whose keys need both X25519 and ML-KEM-1024 broken. (b) can only present its own identity, which a pinned peer refuses and an unpinned connection logs. (c) sees a payment arrive along a random stem of expected length 10 and cannot tell the origin from a stem node by first-seen time alone, unless it controls the origin's stem relay. (d) is countered by the embargo timer. Not covered: traffic analysis by size and timing, an adversary that sees all links, an adversary that holds addresses in many network groups and fills a node's address book over time (eclipse: outbound peers are one per IPv4 /16 or IPv6 /32 group, the book caps entries per group and per source group and keeps the peers that worked, and seeds stay a fallback, which raises the cost but does not remove it), and inbound IP exposure (run an onion service).

**Metadata (chain).** The statement shows input count, output count, fee, anchor and reference height, permanently.

**Wallet.** Keys and scan data are encrypted at rest (Argon2id and AES-256-GCM, `wallet.md`). Proving is local. The private prover input lives in a directory of mode 0700 and is removed afterwards. A compromised machine sees everything.

**Node RPC.** The wallet's own node learns which notes are spent and when the wallet syncs. The RPC is bearer-token authenticated plain HTTP and binds to 127.0.0.1 by default. Use an SSH tunnel for a remote node you control.

**Light mode.** A wallet in light mode talks to a public node (`z0d --public-rpc`) over HTTPS with ordinary TLS, which is not post-quantum. The desktop wallet starts in this mode against two project-run nodes (`DEFAULT_PUBLIC_NODES` in `crates/z0-wallet/src/light.rs`) until its built-in node has synced. The public node:

1. sees the client's IP address unless the wallet uses Tor,
2. sees each spent note among decoys in a set of 8, and the payment at submission,
3. is trusted for the chain view: the wallet does not check headers, work or finality of what the node returns.

## Mechanisms

### 1. Encrypted, authenticated P2P transport (`crates/z0-node/src/transport.rs`)

* **Handshake** (protocol version 2). The dialer sends `MAGIC || version || X25519 ephemeral
  public key || ML-KEM-1024 ephemeral encapsulation key || 32 random bytes`; the listener answers
  with its X25519 ephemeral key, the ML-KEM ciphertext and 32 random bytes (or, on a version
  mismatch, `MAGIC || its version || status 1` and closes: a clean refusal). Each direction key is
  `SHA3-256(label || transcript hash || X25519 secret || ML-KEM secret)` (length-framed), where
  the transcript hash is SHA3-512 over both hellos: hybrid, so the session stays confidential
  unless BOTH X25519 and ML-KEM-1024 are broken. Non-contributory X25519 results are refused.
  x25519-dalek 2.0.1 (vetted dalek implementation, released Feb 2024, pinned `=2.0.1`); ML-KEM,
  ML-DSA and AES-GCM are the same pinned crates as `z0-crypto`.
* **Identities.** Each node has a long-term ML-DSA-87 key in `<datadir>/p2p-identity` (32-byte
  seed, file mode 0600, created on first start). Inside the encrypted channel the listener sends
  its public key and a signature over the transcript (role "responder"); the dialer verifies it
  and checks its pin, and only then sends its own (role "initiator"). Identities are therefore
  never visible to a passive observer, and a dialer with a wrong pin never reveals its own. The
  FIPS 204 signing context is `z0 p2p handshake v1`. Fingerprint: SHA3-256 of the framed public
  key, 64 hex characters, printed by z0d at start.
* **Records.** `len || AES-256-GCM(flag || data)` with `len` as associated data, at most 1 MiB of
  data per record; flag 1 ends a message. Nonce = per-direction 64-bit counter. Each direction is
  rekeyed (`key = SHA3-256("z0.p2p.rekey.v1" || key)`, counter reset) after 2^20 records or 1 GiB,
  identically on both sides, with no extra message. A tampered, replayed, reordered or truncated
  record fails authentication and the connection is dropped. Messages keep their caps (the block
  limit plus 16 MiB on main and test; 64 MiB, or 1.5 GiB with payments, on dev networks) and are
  authenticated record by record as they arrive.
* **Messages.** Binary: a tag byte and big-endian fields, every length and count checked
  before allocation, nothing left over (`crates/z0-node/src/wire.rs`). Version 1 carried the
  same messages as JSON; the two versions refuse each other at the handshake. `NewStemPayment`
  is the Dandelion stem (below).
* **Pinning is optional, permissionless by default.** Any identity may connect; identities are
  logged on first use per address (TOFU) and a change is warned about. An operator MAY pin their
  own outbound peers (`z0d ... 203.0.113.7:9931#<fingerprint>` or `z0d.json`), and only those
  connections must match. Pinning is never an allowlist: inbound peers are never checked, and
  nothing requires any node to be known in advance.

### 2. Dandelion++-style payment relay (`crates/z0-node/src/dandelion.rs`)

| Parameter | Default | Meaning |
| --- | --- | --- |
| epoch | 600 s | Each node re-picks its stem relay (one random OUTBOUND peer) and its mode every epoch; a relay that disconnects is replaced at once. |
| fluff probability | 0.1 | Per node per epoch: a fluff node broadcasts the stem payments it receives. Expected stem length 1/0.1 = 10 hops. |
| embargo | 15 s + Exp(mean 3 s), extra capped at 12 s | A node that sent a payment along the stem fluffs it itself if it has not seen it fluffed by then. |
| own payments | always stem | The origin never fluffs first (fluff only if it has no outbound peer). |

* Stem messages are `NewStemPayment` (a new variant, so `NewPayment` keeps its fields and meaning:
  fluff). Every hop runs full admission, including proof verification, before forwarding, so
  stems cannot carry junk. A stem payment is never sent back to the peer it came from.
* While embargoed, a payment is in the node's mempool (its nullifiers are pending, so it cannot
  be double-spent through this node) but NOT in its block templates: a stem node mining it would
  reveal itself. Seeing the payment fluffed (or fluffing it) releases it.
* Configure in `z0d.json` (`dandelion.enabled`, `epoch_secs`, `fluff_probability`,
  `embargo_base_secs`, `embargo_mean_extra_secs`). `enabled: false` restores plain broadcast.
* A stem is only as long as the network allows: with few nodes the stem is short, and
  Dandelion++ adds little until many independent nodes exist.

### 3. Tor / SOCKS5 for outbound peers (`crates/z0-node/src/socks.rs`)

`z0d --proxy 127.0.0.1:9050 ...` (or `"proxy"` in `z0d.json`) sends every outbound peer
connection through a SOCKS5 proxy, no authentication. Host names, including `.onion`, are passed
to the proxy unresolved, so the node makes no DNS query for a peer. Without a proxy, `.onion`
peers are refused with a message. The encrypted transport runs inside the Tor stream (Tor's own
encryption is not relied on for authentication).

**Inbound onion service (documented only).** In `torrc`:

```
HiddenServiceDir /var/lib/tor/z0d/
HiddenServicePort 9931 127.0.0.1:9931
```

Run z0d with its P2P listener on `127.0.0.1:9931`, reload Tor, and give peers
`<hostname from /var/lib/tor/z0d/hostname>:9931#<this node's fingerprint>`. A node that should be
reachable only over Tor must not also listen on a public address, and should use `--proxy` for its
outbound peers too.

### 4. Wallet transaction shape (`crates/z0-wallet/src/send.rs`)

* **Always 2 outputs.** Recipient + change; when the selected note covers amount + fee exactly,
  the change is a ZERO-VALUE note to the wallet itself. The relation allows zero amounts (its
  conservation check skips them; `z0-relation` `payment.rs`, `add_amount`), the pinned
  relation accepts the padded witness natively before proving, and the ledger connects it
  (`crates/z0-node/tests/wallet_send.rs`). Output order is random. The wallet does not track
  zero-value notes it receives (nothing to spend).
* **Standard fee tiers.** `zero` 0, `low` 0.00001 Z0, `normal` 0.0001 Z0, `high` 0.001 Z0
  (`FEE_TIERS`). `z0-wallet send --fee low` etc.; the default is `zero`; any other amount is
  accepted but warned about.
* **Input count is visible.** The wallet selects 1, 2, 3, 4, 6 or 8 input notes (`INPUT_SHAPES`),
  the shapes of the pinned key package. Proving cost and proof size rise with the input count
  (`why-z0.md`, section 6). A payment with many inputs stands out from the common 1-input and
  2-input payments.

## Open questions

* The zero-knowledge argument of the masking and the soundness estimate under refereed bounds.
* Traffic padding (fixed-size payment messages, cover traffic). The address book has tried and
  new tables with keyed bucket placement (`crates/z0-node/src/addrbook.rs`); a long-running
  eclipse by an adversary in many network groups is still possible.
* Light-wallet privacy against a third-party node beyond decoys (today 1 of 8 per input; a
  private information retrieval scheme would hide the inputs completely), and verification of
  block contents and finality in light mode (headers and work are checked).
* Enforcement of fresh claim capabilities for staking rewards.
* A durable known-identities file (trust on first use is per run today).
