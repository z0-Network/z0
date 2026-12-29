# Short addresses: a capability registry

The main and test profiles run note version 3 with the registry open from genesis: a
registration burns 0.01 Z0 and a block holds at most 32 registrations
(`crates/z0-node/src/profile.rs`, `REGISTRY`). The text codec is in
`crates/z0-address/src/short.rs`, the registry state in `crates/z0-ledger/src/registry.rs`, and
the wallet registers, resolves and pays short addresses (`wallet.md`, `exchanges.md`).

## Summary

* A long z0 address is about **2,880 characters** because it carries the receiver's
  ML-KEM-1024 public key (1,568 bytes). A sender must encrypt the payment to that key, so an
  address cannot simply be a hash the way a transparent chain's can.
* A wallet registers its full receive identity (the "capability") on chain once, and a 32-byte
  hash of it is the short address: **62 characters** on mainnet (`z01` + 59), with a Bech32m
  checksum. A sender's wallet looks the hash up in chain data and checks that the capability it
  gets hashes to the address, so no node can substitute a key.
* **Subaddresses** are the registered base plus a 4-byte tag (69 characters), with no extra
  registration: an exchange registers once and gives every customer a different short deposit
  address.
* **Privacy:** the address already reveals the capability to whoever holds it, so publishing it
  in the registry links nothing new. The risk is the **lookup**: a node asked "what is address
  X?" learns whom you are about to pay. Wallets resolve through their own node.
* **Block size:** block reward openings name the miner's registered capability by its 32-byte
  handle, and the fixed recipients (development fund, founders) are implied by the network.
* **Cost:** a registration rides on an ordinary payment as a public attachment and burns
  0.01 Z0, at most 32 registrations per block. A miner's first block registers its payout
  capability for free. Anyone may register anyone's capability (the result is the same entry),
  so a sender can register a new user's address with the first payment.
* **Long addresses keep working** and need no registration. Short and long addresses produce
  identical payments on chain.

## 1. What is in an address

`RecipientCapability::to_bytes()` (`crates/z0-relation/src/capability.rs`) is a sequence of
frames, each a 4-byte big-endian length followed by the bytes:

| Field | Bytes | With frame | What it is |
|---|---|---|---|
| Domain string | 35 | 39 | says "this is a capability" |
| Capability version | 2 | 6 | 3 on main and test (d2 owner binding) |
| Chain id | 32 | 36 | network name, zero padded |
| Owner key binding | 64 | 68 | on main the d2 binding; the note commits to it and only the owner's signature can spend |
| Nullifier secret binding | 64 | 68 | `H(chain, nf)`; ties the note to the receiver's nullifier secret |
| ML-KEM-1024 encapsulation key | 1,568 | 1,572 | `t` (1,536 bytes) and the seed `rho` (32 bytes); the envelope is encrypted to it |
| **Total** | 1,765 | **1,789** | |

The long address (`crates/z0-address`) is `version byte 0x01 || capability` = 1,790 bytes,
jumbled with F4Jumble (so every character depends on every byte) and written in Bech32m: 2,873
characters on mainnet (`z0`), 2,876 on the dev network (`z0dev`).

The address does not contain the ML-DSA-87 public key (2,592 bytes), only its binding. Almost
the entire address is the KEM key, and post-quantum KEMs at the ML-KEM-1024 level all have keys
of a kilobyte or more. The only way to a short string is to not carry the key in the address.

## 2. The registry

### 2.1 Handles

A wallet publishes its full capability on chain once. The chain keeps a table:

```
handle (32 bytes)  ->  capability (about 1.7 KB), height of first registration
handle = SHA3-256(frame("z0.registry.handle.v1") || chain_id || capability)
frame(x) = 4-byte big-endian length || x
chain_id = the 32-byte chain id; capability = the canonical `RecipientCapability::to_bytes()`
```

The short address is the handle. To pay it, a wallet finds the capability in the table and
**checks that it hashes to the handle**. Whoever served the data cannot cheat: a different
capability has a different hash. The registry only has to be available, not trusted.

The handle is computed from the capability, so a wallet knows its own short address before
registering, and the same capability always has the same short address.

### 2.2 Short address format

```
short address = hrp "1" data checksum                       (Bech32m, BIP-350)
hrp           = "z0" | "z0t" | "z0dev"                    (as for long addresses)
data          = 5-bit groups of (version || handle [|| tag])
version       = 0x10  registered handle
                0x11  registered handle + 4-byte subaddress tag (section 2.5)
```

| Form | Payload | Characters (mainnet) | Example shape |
|---|---|---|---|
| Short address | 1 + 32 bytes | 62 | `z01` + 53 data + 6 checksum |
| Short subaddress | 1 + 32 + 4 bytes | 69 | |
| Long address | 1 + 1,789 bytes | 2,873 | version `0x01` |

* **Checksum.** Below 90 characters BIP-350's full guarantee applies: any error in up to 4
  characters is detected (the long address only gets the weaker 1-to-2-character guarantee,
  `crates/z0-address` docs). After decoding, a wallet also requires the handle to be registered
  on its chain, so a typo that survives the checksum almost surely names no registered handle.
* **No F4Jumble** is needed: the handle is already a hash, so every character depends on the
  whole capability.
* **Distinguishing forms.** The version byte tells long from short; a wallet accepts both
  wherever it accepts an address.
* **Display.** The whole short address fits on one line, so wallets show all of it; the
  `short_form` fingerprint (`z01abcdefgh...stuvwxyz`) is used in lists.

**Handle length.** The attack that matters is a second preimage: making a capability whose
handle equals someone else's handle. Registration is first come, and a registered handle can
never be replaced, so the attacker would have to win before the victim registers, against a
256-bit hash (2^256 classically, about 2^128 with Grover's algorithm). A collision between two
capabilities of the attacker's own only lets attackers confuse themselves: the chain stores
whichever was registered first. 32 bytes meets the 128-bit post-quantum target of the rest of z0.

### 2.3 Registration

**Format.** A registration is a public **attachment to a payment statement** (statement
version 3):

```
attachment   = version u8 (1) | count u8 (1..=32) | count x entry
entry        = length u16 | canonical v3 capability bytes (for this chain)
```

The attachment is part of the public statement, so the statement digest that the spender's
ML-DSA signature covers (`authorization_context`, computed by the verifier from public bytes)
binds it. The proof does not look inside the attachment. A miner or
relay cannot strip or swap it without invalidating the signature.

**Validity (consensus).** Each entry must decode with `RecipientCapability::from_bytes` for this
chain (including the ML-KEM public key check), be capability version 3, and have a handle that
is not yet registered and not repeated in the block. The payment's public fee must be at least
the normal fee plus `count x REGISTRATION_BURN`; the burn part is destroyed (`issuance.md`
"Burns"), not paid to the miner.

**Who may register.** Anyone may register any valid capability. Registering is not ownership:
the entry is the same no matter who submits it, and a handle can only ever point to the
capability it is the hash of. A new user with no coins gives the first sender their long
address, and the sender's wallet can register it as part of the payment. Exchanges, pools and
merchants can register for their users.

**Cost and limits.** Every node keeps every entry forever (about 1.74 KB each).

* A fixed **burn** of **0.01 Z0** per entry. One million junk entries (1.7 GB on every node)
  would cost 10,000 Z0. Burning instead of paying the miner stops a miner from filling its own
  blocks with free registrations.
* At most **32 entries per block**: at most 56 KB a block. Entries also count against the
  block byte limit.
* No deposit, no expiry, no renewal (section 5.3).

**Miners: free implicit registration.** On a chain with note version 3 and an open registry,
the first miner reward opening of a block in full form registers its capability after the
block's payments, with no burn. It is skipped when the handle is registered already, when a
payment of the same block registers it (that payment pays its burn as usual), and when the
block's paid registrations already reach the limit of 32. It counts against that limit, enters
the registry tree and the state digest like any entry, and leaves with the block in a reorg.
A block with several miner notes names every miner by handle, so it registers nobody.

**Free registration (proof of work).** From block 60,480 on main and test a capability can
also be registered with no payment and no burn: kind 9 of the stake section
(`z0_ledger::freereg`, `submitfreeregistration`) carries the capability, an anchor height and a
nonce. Nodes accept it when:

* the capability is a canonical version 3 capability of the chain and its handle is new;
* the anchor is one of the last 2,880 blocks (one day) of the branch;
* Argon2id with 16 MiB, one pass and one lane over the capability and the nonce, salted with
  the chain id and the anchor block id, gives a value below the target (about 3,000 evaluations
  on average: under a minute on a computer, a few minutes on a phone);
* the block holds at most 8 free registrations. They do not count against the 32 paid ones,
  and a free entry for a handle a payment of the same block registers is skipped.

The entries join the same registry map and tree as paid ones and leave with their block in a
reorganisation. Eight entries a block bound the registry to about 40 MB a day even if every slot
is filled all day; the work prices a slot and the cap bounds the chain. `getfreeregistration`
reports the rule and the anchor to use, six blocks below the tip. Nodes hold at most 64 free registrations in their pool.
The desktop wallet registers this way once a session while auto registration is on and it holds
no spendable notes; the CLI does it with `z0-wallet register-free`.

**Showing a short address.** A wallet shows both forms from the start, the short one marked
not usable until its registration is final. The CLI prints both at `create` and `address`, the
wallet server returns both with `short_usable`, and the desktop wallet shows a "Not usable yet"
mark on the receive screen. A sender whose wallet cannot find a handle gets a clear error ("this
address is not registered yet; ask for the long address") and nothing is sent: an unregistered
short address cannot lose funds. If a reorganisation removes a registration, anyone can register
the same capability again and the handle comes back unchanged.

**Automatic registration (wallets).** A version 3 wallet can register itself with an
outgoing payment: when its address is not registered, no payment of the wallet is waiting to be
mined, the payment is not a burn, and the spendable notes cover amount + fee + burn, the payment
carries the registration and the burn is added to its fee (`z0_wallet::auto_register`; the CLI
`z0-wallet send` does it only with `--auto-register` and prints the burn first). On main and
test the wallet pays the burn of its own network profile and refuses a node that reports
another amount. No extra payment, no extra proof, and nothing more is revealed than by a
separate registration (3.1, item 3).

**Registration with the first funds** (`z0_wallet::auto_register_when_funded`). A wallet that
only receives registers with a payment to itself once one note covers the fee floor and the
burn. The desktop wallet does it at sign in, on by default (Settings, Short address, off
turns it off). The CLI does it with `z0-wallet receive --auto-register` and the wallet server
with `--auto-register`. Otherwise it is explicit: `z0-wallet send --to self --amount 0
--register`, or `register_address` on `z0-wallet-rpc` (2.8). Exchange withdrawals never
register on their own. The desktop wallet holds no spending keys after sign in, so it registers
then and not after each scan, and its sends do not register.

### 2.4 Collisions

* **Between honest wallets:** 32-byte hashes of different capabilities do not collide in
  practice (birthday bound 2^128).
* **On purpose:** see 2.2. A second registration of an existing handle is refused, so the first
  entry wins and stays.
* **Across networks:** the chain id is inside the hash and the prefix differs, so a test-network
  short address never resolves on mainnet.
* **Across forms:** long addresses (version `0x01`) and short addresses (`0x10`, `0x11`) cannot
  be confused, and the checksum covers the version.

### 2.5 Subaddresses

A short subaddress is the wallet's registered handle plus a 4-byte tag:

* the sender resolves the handle to the wallet's primary capability, as for a short address;
* the payment note carries the tag inside its private opening, so only the receiver sees it,
  after trial decryption, and the wallet credits the payment to that subaddress;
* the tag is `PRP_k(index)`, a 32-bit keyed permutation (a Feistel network keyed from the
  wallet's view secret, `crates/z0-wallet/src/subaddress.rs`), so tags reveal nothing about how
  many subaddresses exist and the wallet recovers the index by inverting it. A restored wallet
  needs no list of issued tags;
* all subaddresses spend with the primary nullifier secret. The nullifier includes the note
  commitment, so notes stay distinct.

The tag is a 4-byte field in the version 3 note opening (the 13th framed field, after the
policy), so the ordinary opening is 418 bytes. The proof does not constrain the tag beyond
committing and encrypting it with the rest of the opening; zero means "no subaddress".

Properties: one registration for any number of subaddresses; scan cost unchanged (one
decapsulation per output); two subaddress strings of one wallet are linkable by anyone who sees
both (they share the handle); payments to them are not linkable on chain. Anyone holding the
short address could form a subaddress with any tag; a payment to a tag the wallet never issued
is credited to that index. That is harmless.

**Unlinkable addresses** (for people who hand addresses to parties that must not be able to
link them) need separate capabilities with separate KEM keys, each registered on its own. Each
extra KEM key costs one more decapsulation per output when scanning.

Version 2 subaddresses (different nullifier secret per index, dev networks) keep working as
long addresses.

### 2.6 View keys

Scanning does not change: a wallet still finds its payments by trial decryption with its KEM
key, and the registry plays no part in it.

* An incoming-only view key also carries the tag key `k` (it is not spend-sensitive), so a
  watch-only wallet attributes tagged payments to subaddresses and can form new tagged
  subaddresses.
* A watch-only wallet can check its registration status, and can register the capability itself
  (the capability is public).

### 2.7 QR codes

An address-only QR code of a short address (`Z0:Z01QQSP...`, 65 characters) is version 3 or 4
(29 x 29 or 33 x 33 modules) in alphanumeric mode. A long address needs a QR code above version
30 (more than 137 x 137 modules), which many phone cameras struggle with.

### 2.8 Exchanges

* **Deposits:** one registration, then a tagged subaddress per customer (2.5): millions of
  deposit addresses, no extra registrations, attribution by tag after decryption.
* **Withdrawals:** the exchange's own node resolves customers' short addresses; nothing leaks.
* **Batch registration** (up to 32 capabilities per attachment, one burn each):
  `register_addresses` on the wallet server, for separate deposit capabilities or for
  registering on behalf of customers. A pool registers its miners this way
  (z0-poold `payouts.register_miners`), since a block pays only registered miners.
* See `docs/exchanges.md`: accept long and short addresses on withdrawal, show short deposit
  addresses, run `resolveaddress` on your own node.

## 3. Privacy

### 3.1 What registering reveals

A registration publishes the capability, and the address (long or short) already gives it to
everyone the receiver shares it with. In addition:

1. **Everyone can list all registered capabilities.** Payment outputs on chain carry a
   commitment and an ML-KEM ciphertext; neither names the key. With the registry, an observer
   has the full list of keys to test ciphertexts against, so z0 relies on ML-KEM ciphertexts
   not revealing which public key they were made for (key anonymity) for every registered user
   (`privacy.md`).
2. **Registration time:** when a capability was registered, which roughly says when a wallet
   started receiving. Wallets can register early or let a sender register with a payment.
3. **The funding payment:** the payment that carries the registration is visible as "the owner
   (or a sponsor) of this capability spent a note now". Its inputs are hidden behind the
   nullifier and the proof, so this is a timing hint, not a link to past payments. Registrations
   are relayed over Dandelion++ like payments.
4. **Subaddresses:** with tags (2.5) the registry holds one entry per wallet, so nothing beyond
   what one address string reveals. Registering many subaddresses of one KEM key would link them
   publicly; wallets refuse to do that.
5. **Reward openings** are public already (`privacy.md`); naming them by handle changes nothing.

### 3.2 The lookup leak

To pay a short address the sender's wallet must fetch the capability. **A node asked for one
handle learns that this wallet is about to pay that receiver.**

| Method | Leak | Use |
|---|---|---|
| **Own node** (the desktop wallet's built-in node) | none: the registry is part of the node's state | default |
| **Remote node you control** | none beyond your own server | advanced users |
| **Bucket download** (`getregistrybucket`): every entry whose handle starts with the same 12 bits (4,096 buckets), over Tor | the node learns one bucket, hiding the receiver among all entries in it | light clients |
| **Remote single lookup** (`resolveaddress` on someone else's node) | **the node learns the receiver** | not by default |

Node RPC (also on the public RPC):

* `resolveaddress {address (short or long) | handle}` -> `{found, handle, tag, capability,
  address, height, index, final}` or `{found: false, handle, tag}`. The caller checks that the
  capability hashes to the handle (`z0_relation::registry_handle`) and waits for `final` before
  paying.
* `getregistrybucket {bucket (0..4096)}` -> `{bucket, registered, root, entries: [{handle,
  capability, height, index, final}]}`: every registered capability whose handle starts with
  these 12 bits, ascending by handle.

Size (about 1.74 KB per entry: handle, compact capability, height; plus tree overhead):

| Registrations | Registry size |
|---|---|
| 10,000 | 17 MB |
| 100,000 | 174 MB |
| 1,000,000 | 1.74 GB |
| maximum per year (32 per block at 30 s) | 58 GB, costing 336,000 Z0 in burns |

Rules for wallets:

* cache resolved capabilities in the address book (the long form is stored; the short form is
  its label);
* never send a handle in a URL query or to a block explorer. The explorer shows registry
  entries, but wallets do not use it to resolve.

### 3.3 Mixing short and long addresses

* A payment to the short address and one to the long address of the same capability are
  **byte-for-byte the same kind of payment**. The chain cannot tell which form the sender used.
* A wallet that receives a long address computes its handle locally and can show the short form
  when it is registered.
* The receiver cannot tell either; the only difference is in the sender's lookup (3.2).
* Reward openings are the only on-chain place where the form shows (full on first use, handle
  afterwards), and they are public anyway.

## 4. Reward openings by handle

A full reward opening repeats the whole capability: `version 1 | role 1 | length 2 | capability
1,789 | amount 8 | serial 32 | blinding 32` = 1,873 bytes plus a 4-byte frame
(`crates/z0-ledger/src/issuance.rs`).

Reward openings on a chain with note version 3 (`z0-ledger` `issuance::CompactRewardOpening`):

```
implied   = 2 | role u8 | slot u8 | amount u64 | serial 32 | blinding 32        75 bytes
by handle = 3 | role 0 (miner) | handle 32 | amount u64 | serial 32 | blinding 32   106 bytes
full      = 1 | role u8 | length u16 | capability | amount u64 | serial 32 | blinding 32   (miner only)
```

- **Implied.** The development capability (slot 0), founder 1 and founder 2 (slots 1 and 2) and the launch reserve of the genesis premine (slot 0) are fixed by the network parameters, so the block does not repeat them. On a version 3 chain these roles must use this form; a full opening for them is refused.
- **By handle.** The miner's capability is the one registered under the handle in an earlier block. The ledger resolves it against the parent's registry.
- **Full.** A miner whose address is not registered keeps the full opening, so mining needs no registration. The block registers the capability for free (section 2.3).

The openings are committed in the header's body root (`z0.mining.body.v2`) in the form the block carries them. Two encodings of one note (full and by handle) give two different body roots, so a sealed header fits exactly one of them and a relayer cannot re-encode a block into a second valid one.

The ledger expands a compact opening to the full one and runs the same reward checks on it (amounts, order, recipients, fees), so the note and every rule are the same in each form. RPC (`getblocks`) and the explorer serve the expanded, full openings: a wallet scans reward notes the same way on every network. A chain with note version 2 accepts only the full form.

| Reward openings of one block | Bytes |
|---|---|
| Four full openings (miner, development, two founders) | 7,476 |
| Version 3 chain, registered miner: 106 + 3 x 75 | 331 |
| Version 3 chain, miner not registered: about 1,873 + 3 x 75 | about 2,100 |

Each opening has a 4-byte frame in the block besides.

**What miners and pools do:** `getblocktemplate` with `payout` set to a short or long address
works. If the capability is registered, the template uses its handle; if not, the template uses
the full form and that block registers it. Registration is never a step a pool must take:
`payouts` entries whose address is not registered are left out of the block and listed in
`skipped` (docs/POOL-OPERATORS.md section 10), and an unregistered long `payout` takes the whole
block, which registers it. A pool that pays long addresses works unchanged. Registering its
miners (`register_addresses`) is optional and only lets more of them be paid in the block. A
miner who wants separate payout addresses per rig uses separate capabilities (each registered
once), not tagged subaddresses: reward openings are public, so tags would not hide anything
there.

Validator cost: one registry lookup per block. Reorgs: an opening "by handle" is valid only if
the registration is in the same branch, earlier; a reorg that removes the registration makes the
block invalid on that branch, as with any other dependency.

## 5. Consensus

### 5.1 State

* **Registry:** handle -> (capability, first height), in the node's indexed state, reverted on
  reorg like the nullifier set.
* **Commitment:** an append-only tree of `H(handle, capability)` in registration order (the same
  depth-32 SHA3-512 frontier as the note tree), its root and count in `state_digest` (v6).
  Finality votes sign `state_digest`, so a checkpoint snapshot carries a registry whose
  integrity is proven. Lookups need no Merkle proof (the handle is self-certifying); the root is
  for snapshots and fast sync.
* **Limits:** `MAX_REGISTRATIONS_PER_BLOCK = 32`, `REGISTRATION_BURN` (both profile parameters,
  changed only by activation height).

### 5.2 Versions

* Only version 3 capabilities can be registered. Statement version 3 is version 2 plus one
  framed attachment field (`payment-statement.v3`); note version 3 adds the tag
  (`note-opening.v3`, `note-commitment.v3`, 418 bytes).
* The bond programs follow the chain's note version: bond creation takes inputs of that version
  and bond exit pays a note of that version. A node refuses stake keys of another note version.
* Main and test run the registry and version 3 reward openings from genesis. Dev networks keep
  version 2 capabilities, long addresses and full reward openings unless configured otherwise.

### 5.3 Pruning

* The registry is not prunable: an address may be paid years after registration. No expiry, no
  renewal: an address that silently stops working would be worse than the disk it costs.
* Registration attachments in old blocks are prunable below finality, like proofs: the state
  snapshot holds the registry.
* Bucket and full-registry answers are served from state, not from blocks.
