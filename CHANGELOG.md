# Changelog

All notable changes are recorded here. Versions follow semantic versioning; consensus changes
are listed with the height or genesis at which they take effect.

## [Unreleased]

## [3.0.3] - 2027-01-02

Staking and sync fixes for the wallets. No consensus change: 3.0.0 to 3.0.3 follow the same chain.

### Changed

- Wallets that check the chain through public nodes ask for the next blocks while they check the
  last ones, and download the payments of a block once instead of twice.

### Fixed

- Wallets that check the chain through public nodes stopped at the first block with a free
  registration, the earliest at height 60,481.
- Staking: a stake made after the first day of a week has no weekly voting key for the next week,
  and the wallet tried to register one again and again. It now registers per-period keys and the
  key of a later week meanwhile, and one registration that fails no longer holds up the others.

## [3.0.2] - 2026-12-31

Desktop wallet update. No consensus change: 3.0.0, 3.0.1 and 3.0.2 follow the same chain.

### Changed

- P2P: a node stays connected to one of its seeds and goes on to the next when it is let go.
- P2P: a node that is far behind and gains too little, not only one whose tip stands still, drops
  the peers that gave it no blocks and holds a second seed until it has caught up.
- Node: the ids of main chain blocks 1 to 56,400 ship as checkpoints. A node below that height
  takes the blocks without their payment proofs from peers on 3.0.2, about a fortieth of the size.
- Desktop wallet: the chain snapshot of a new wallet reaches block 56,400.
- P2P: `--outbound-settled N` lets a node in step with the chain keep fewer outbound peers. The
  built-in node of the desktop wallet keeps 4 and a seed, 8 while it catches up.
- Desktop wallet: the share synced has a decimal and the number of blocks left.
- P2P: address book peers without a free slot are logged once in ten minutes.
- Node: a checkpoint written by 3.0.1 is read, so the update replays no blocks.
- Desktop wallet: a built-in node that is behind and gets no blocks for five minutes is shown as
  such, and the wallet uses the public nodes until it has caught up, also when it was in use.
- Desktop wallet: the balance page says "Node offline" when the node cannot be reached.

### Fixed

- Desktop wallet: on Windows the wallet could close by itself after its window was hidden. Screen
  reader support is off on Windows.
- Desktop wallet: recovering stakes from the 24 words is faster, and stakes are listed once their
  keys are written. A search that failed is logged and repeated, and "Sync now" searches all
  stakes again.
- Desktop wallet: staking files left by another wallet file of the same name are renamed and made
  again. Staking stopped there with "staking file does not open with this wallet's keystore key".
  A wallet with stakes scans the chain again once after that.

## [3.0.1] - 2026-12-30

Faster sync. No consensus change: 3.0.0 and 3.0.1 follow the same chain. Recommended for pools
and exchanges.

### Changed

- P2P: a node that is behind downloads different blocks from several peers at once and connects
  them in order. The block the chain waits for is asked of a second peer after 15 s, and a peer
  that sends nothing for 120 s is left out. Blocks come from peers of any release; the list of
  block ids comes from a peer on 3.0.1.
- Node: the payment proofs of downloaded blocks are checked on several threads before the blocks
  are connected.
- Node: the ids of main chain blocks 1 to 53,000 ship as checkpoints.
- Node: updated header check for the parent chain relay.
- Desktop wallet: the chain snapshot of a new wallet reaches block 53,000.

## [3.0.0] - 2026-12-30

The 3.0.0 Hard Fork: a network upgrade in three steps, for the node and the desktop wallet
alike. Nodes, wallets and pools older than 3.0.0 stop following main at block 60,480.

- Block 60,480 (2 January 2027): payment suite 5, free address registration, a claim window of
  seven epochs, weekly voting keys.
- Block 63,360 (3 January 2027): staking claims are paid for the votes behind them.
- Block 72,000 (6 January 2027): emission reset and parent reward split.

The first start after the upgrade replays the stored blocks once, because restart checkpoints
are bound to the release.

### Changed

- Emission: from block 72,000 the base subsidy starts over at 8.92 Z0 a block and falls by 1/75
  every 87,600 blocks. Until then every block pays 13.37671661 Z0. The 63,000,000 Z0 cap stays;
  the last block reward moves to block 26,787,033.
- Mining: from block 72,000 miners keep a share of the parent rewards: 5% until block 247,200,
  then 10%, rising by 5% every 262,800 blocks to 45%, then 60%, 75% and 90%. From block 3,153,601
  they keep 100%. Quantus pays a block to one account, so there the share is given by block.
  `getanchorstate` shows the split height, the share per chain and whether the next Quantus
  block is the miner's, also on a node without anchoring.
- Payments: suite 5 (package `PA2-MAIN-D2W`, kind `pa2-d2w-pqzk`) from block 60,480 with the
  shapes of suite 4 and smaller proofs: 987 KB instead of 1,373 KB for a payment to one
  recipient with change, 1,072 KB instead of 1,431 KB for two inputs, 1,433 KB instead of
  1,607 KB for eight. The circuit hashes the wider sponge rates in one sponge and lays the
  ML-DSA and ML-KEM products out down the rows; the proofs use rate 1/16 with folding factor 3.
  The security target, keys, addresses and notes are unchanged, and proving takes no longer
  than with suite 4. Suite 4 payments stay accepted for seven days, until block 80,640.
- Address registry: free registration from block 60,480. A wallet with no coins registers its
  short address with a memory-hard proof of work (Argon2id, 16 MiB, about 3,000 evaluations on
  average: under a minute on a computer, a few minutes on a phone) instead of a payment and
  burn. The work names a block of the last day. At most 8 a block besides the 32 paid ones. The
  desktop wallet does it on its own while auto registration is on; the CLI has `register-free`;
  nodes add `getfreeregistration` and `submitfreeregistration`.
- Staking: claims for an epoch stay open for seven epochs from block 60,480, so a wallet
  opened once a week can still claim every day of it.
- Staking: from block 63,360 (epoch 22) a claim is paid for the finality votes behind it,
  counted from block 60,480. The attestation names one voting key, and the
  votes that key cast for a bond of the claiming bond's denomination are the ones counted; a vote
  for a bond of another denomination does not back the claim.
  The reward is at most the full share times the fraction of the epoch's key periods in which
  that key voted: all of them for the whole reward, none for nothing. A bond whose keys cast no
  vote in an epoch has nothing to claim for it. Stakers that stay online, by wallet or voter,
  collect the whole reward; a wallet opened once a day collects a small part. Because a weekly
  key votes for the whole week, a bond's votes are grouped under one key for the week, and how
  many periods each registered key voted in can be read from any node (`getparticipation`).
- Finality: a weekly key registered during its own week votes from the next epoch.
- Fork choice: from block 60,480 an equal score between two QPoW tips goes to the one on the
  newer Quantus parent. Score, parent height and block id form one order.
- Node: z0d keeps the proofs of the last day (2,880 blocks) by default and drops older ones;
  `--prune-depth N` keeps more (20160 for seven days), `--archive` keeps every block whole. A
  node follows a reorganization only as deep as the proofs it keeps. Disk space is given back
  on Windows and macOS too. The desktop wallet's built-in node prunes the same way.
- Node: z0d writes a checkpoint when it stops, so the next start replays nothing, and prints
  its progress while it loads the block store; the wallet shows it as "Loading chain N%".
- Node: the ids of main chain blocks 1 to 46,500 ship as checkpoints.
- Node: the public light-wallet RPC takes stake transactions, votes and free registrations and
  answers the reads a staking wallet needs, so a wallet without a node of its own can stake. A
  submission with a proof costs a client the same 30 tokens as a payment.
- Public RPC: 8 requests with a large body run at a time, and an IPv6 /48 holds one of these
  slots. An answer has one deadline for the whole write. A `submitvote` carries at most 8 votes
  and pays for each.
- P2P: a peer has 30 s to begin the handshake and 60 s to finish it, for slow links.
- Exchange wallet server: `--pa2-next-keys` takes the key directory of a later payment suite.
  Each proof is made for the newest configured suite the node accepts, so the server crosses
  a suite fork without a restart. Without `--pa2-suite` the suite is the one the node pins for
  the keys of `--pa2-keys`.
- Desktop wallet: a new wallet starts near the tip instead of reading the chain from genesis.
- Desktop wallet: the search for incoming payments after a long absence runs in steps, saves
  how far it got and shows the blocks left; other commands run between the steps.
- Desktop wallet: the built-in node stops with the wallet, at quit, at sign-out or after a
  crash. It keeps running over a sign-out while bonds attest. When another program holds the
  RPC port, the status names the port.

### Fixed

- Node: a finality vote for the last possible slot is refused like any other invalid vote.
- Node: a proof that names more empty vectors than a proof can hold, or trace heights above the
  bound of its key, is refused when it is decoded. A proof check that panics counts as failed.
- Node: `getparticipation` refuses an epoch number out of range instead of failing.
- Node: a restart after block 60,480 starts from the checkpoint again; the checkpoint keeps the
  staking budgets of the seven open epochs.
- Node: announced transactions that nobody sends no longer fill the request table. One peer
  holds a bounded number of places, and the oldest unanswered announcement makes room.
- Node: a transaction still on its private relay hop (Dandelion stem) is not sent to a peer
  that asks for it by id, and transaction requests are answered only after the handshake.
- Node: free registration work is evaluated outside the node lock. A registration that fails
  against an anchor two branches may still disagree on costs the relaying peer little, and
  `getfreeregistration` hands out an anchor six blocks below the tip.
- Node: an interrupted pruning pass is finished by the next pass.
- Node: `getblocksummary`, `getpoolshare` and the explorer's block records read the header, seal
  and statements of a block instead of the whole record with its proofs. A node whose block
  store is not in memory, as after a restart, spent most of a minute per hundred blocks on
  those calls with the node locked, and every other RPC call and peer waited.
- Node: `getheaders` reads the statements index and returns the full 200 headers an answer; it
  returned about 25.
- Node: `getblocktemplate` keeps the transactions it selected, with their digests from
  admission, while the tip and the pools are unchanged. A pool that asks for a template per
  miner on every block had each call select the payments again, encode them to measure
  them and hash every proof for the body root, all with the node locked.
- Node: `gettxstatus` by payment id finds mined payments again. The block records it reads
  come from the statements index, which has no proofs, and the id binds the proof by digest.
- Node: a payment or stake transaction is no longer sent back to the peers it came from, nor
  to a peer twice; the peers each recent transaction was seen with are kept for ten minutes. A
  seed with a hundred peers sent most transactions to every peer that had just sent them.
- Node: the address of a peer that follows other consensus rules is turned away for half an
  hour instead of being served a handshake and dropped again on every reconnect.
- Node: between nodes of this release a transaction is announced by id (`HaveTx`) and sent
  only to the peers that ask for it (`GetTx`); a peer asks the first announcer and the next
  one if the answer does not come. Earlier releases still get every transaction in full. A
  seed with a hundred peers sent each one every transaction. A peer is asked for at most
  32 transactions at a time. Requests for single votes are answered too.
- Node: at start, a node that drops proofs gives the file system back the bytes of every
  block already kept in digest form. A block store copied with `cp` or restored from a backup
  holds those bytes again until then. `getblockinfo` reports the stored size of such a block
  and `proofs_dropped`.
- Staking wallet: through a public node the wallet votes and signs only up to the chain it has
  checked itself, which needs the network's rules (`--network-dir` on the command line).
- RPC: `getblockinfo` gives the right payment ids for a block kept in digest form; the id
  binds the proof, which it took from the record instead of the stored digests.
- Staking wallet: a claim that is built again, after a restart or a resubmission, is the same
  claim; its voting key signature is kept in the staking log.
- Staking wallet: a journal that cannot be read because of a file error stays in place, and
  auto attest fails that start instead of beginning a new journal. After a restore the current
  epoch is no longer skipped outright: it is signed late in its window unless a vote of the
  bond is already on chain.
- Staking wallet: a bond whose weekly key starts with the next epoch registers per-period keys
  for the rest of this one.
- GPU prover: suite 5 payments prove on the GPU; the engine is built at the size of the keys.

### Added

- Node: `getblocktemplate` with `split: true` answers with the header, the reward parts of
  the body and the id of its transactions instead of the whole body. `gettemplatetxs` gives
  the transactions once per id and `submitblock` takes the id in place of them, so a pool
  with a template per miner no longer moves the same payments for each one.
- Node: `Z0D_LOCK_TRACE=<milliseconds>` reports every hold of the node lock longer than that
  with the stack that released it.
- Node: `getpeerinfo` reports `relay`, the block relay messages and transactions sent since
  start with their bytes.
- RPC: `getstakepool` lists the pooled stake transactions with kind, size and stem state, and
  the number of pooled votes.
- Wallet: `z0-wallet header-start` writes the checked header state a new wallet starts from.
- Wallet: auto attest turns itself on for a wallet with an active stake, at sign-in and after
  a stake, with a notice shown once: "Auto attest is on. Don't run this wallet on two computers
  at the same time." Turned off in the wallet, it stays off. The skipped epoch after a restore
  or a move to another folder stays. With the built-in node it starts once the node
  has synced. It does not start by itself where the chain shows another computer attesting
  for the wallet; the Stake page says so.
- Wallet: the built-in node ends with the wallet, however the wallet ends.

## [2.1.0] - 2026-12-25

Desktop wallet only. The node, the provers, the key packages and the chain rules are those of
2.0.0; no network upgrade.

### Changed

- Desktop wallet: a sent payment shows its payment id in the Balance activity list. Every row
  with an id has a copy button for the full id, and the short id opens the payment on the block
  explorer. The Send result links the short payment id the same way.
- Desktop wallet: the explorer address is a setting (Settings, Preferences), by default
  https://explorer.z0.network.

## [2.0.0] - 2026-12-23

The Featherweight release: a network upgrade at block 40,320 (26 December 2026). Nodes,
wallets and pools older than 2.0.0 stop following main at that height. Rewards are unchanged.

The first start after the upgrade replays the stored blocks once (restart checkpoints are
bound to the release) and rebuilds the statements index.

### Changed

- Payments: suite 4 (package `PA2-MAIN-D2G8`, suite 3 circuit) from block 40,320 with batch
  shapes: one payment pays up to 7 recipients, about 210 KB per recipient at 1x8 instead of
  1.4 MB. Suite 3 payments are refused from block 40,800.
- Finality: weekly session keys. Registrations open at block 40,320 and weekly keys vote from
  block 60,480. A bond registers one voting key a week instead of one every 3 hours;
  per-period keys stay valid and take over for the rest of a week whose weekly key was ejected.
- Finality: from block 60,480 a bond removed from staking loses its own voting places, weekly
  ones included, and no key is ejected for it; a key that bonds of two sizes registered votes
  for both.
- Ledger: from block 40,320 every header commits to the chain state and block history.
  `getstateproof` returns the state after a recent block, `gethistoryproof` the path of any
  block to a later history root. A light wallet takes anchor and final heights from its nodes
  below 40,320 and from the committed state from there on.
- Staking daemon: an unstaked bond keeps voting with the keys it registered until they expire.
- Voter: `z0-voter` holds voting keys only and votes for a paired wallet; `z0d --voter` runs it
  beside the node. Pairing from the desktop wallet Stake page or `z0-wallet voter-pair`.
  Requests are authenticated with the pairing secret. A voter at a public address answers on
  every interface, a local one on 127.0.0.1; `--voter-listen` picks another address.
- Node: the ids of main chain blocks 1 to 28,700 ship as checkpoints.
- Node: old proofs are dropped from the block store below the compiled checkpoint by default;
  `--prune-depth` prunes deeper, `--archive` keeps everything. Seeds run `--archive`.
  `z0d snapshot export --digest-form` writes the checkpointed chain without its proofs.
- Node: block statements are indexed without their proofs for `getblocks` and `getstatements`.
- Node: restart checkpoints are written after the node lock is released and are bound to the
  state commitment and weekly key heights. A node that synced blocks in digest form keeps
  writing them.
- Node: z0d stops cleanly on SIGINT and SIGTERM.
- Node: a panicked thread no longer takes shared state down; a node that cannot go on exits
  so its service manager restarts it.
- Node: the open file limit is raised at start and inbound peers are capped to it. Descriptors
  kept for the RPC are never given to peers, and listeners survive running out of them.
- P2P: blocks below the checkpoint sync in digest form, without their proofs, served from the
  statements index. Digest answers are bounded by what they cost to read. 1.1 peers still get
  whole blocks.
- P2P: seeds are a fallback. A node leaves them once it has other peers and returns when its
  peers drop or its tip stalls; seeds rotate long-held inbound peers and answer address
  requests with reachable nodes first.
- P2P: the router mapping of a node that accepts inbound peers is removed on stop and never
  made behind a VPN or a proxy.
- Relay: pooled proofs are capped near their real size; stake proofs get a wider margin.
- Ledger: a failed archive write no longer changes the committed nullifier count; a trial
  connection that cannot return to the previous tip stops the node instead of continuing.
- Prover: less work per payment proof, and the wallet's memory budget falls from 2.0 to
  0.8 GB for one input and from 6.05 to 2.4 GB for eight.
- Wallet: received payments are merged in the background while the wallet is idle, so the
  whole balance stays payable in one payment; merges of one round are proved side by side and
  the Balance page says how long they take. One payment spends up to 8 notes.
- Wallet: one payment to several recipients.
- Wallet: queued payments show in the Balance activity list; the idle lock waits for them, and
  a sign-out keeps the queued payment being proved.
- Wallet: bonds made from another wallet file of the same phrase are found, and a new bond
  never takes an index already used on chain.
- Wallet: a failed search for incoming payments is shown instead of dropped. A new or restored
  wallet keeps its keys as a sign-in does and finds its payments at once.
- Wallet: the full address under Advanced is shown in one line and has its own copy button.
- Wallet: a light wallet does not call a node false after an ordinary reorg.
- Wallet: `stake` from the CLI binds the owner key with the payment prover.
- Wallet: the prover is never taken from the working directory or a relative PATH entry.
- Wallet RPC: `safe` means final while finality runs, 40 confirmations while it does not;
  background sync, reads from memory, a withdrawal journal with `list_jobs`, enough notes kept
  for steady withdrawals, withdrawals wait for incoming notes instead of failing,
  `transfer_many`.
- Packaging: 65536 open files for z0d and the wallet RPC; the seeds are listed as seeds.
- Docs: exchange guide for crediting, the withdrawal journal and notes.

## [1.1.3] - 2026-12-19

Node, explorer and desktop wallet update. No consensus change; 1.1.0 nodes keep following main.

### Changed

- Node: the ids of main chain blocks 1 to 21,800 ship as checkpoints. A block that matches its
  checkpoint skips the proof checks on catch-up; every other rule still applies.
- Node: `z0d snapshot export` writes the checkpointed main chain as one store file, and
  `z0d snapshot verify` accepts a file only when every block matches its checkpoint.
- P2P: catch-up from one peer with one request open, another peer after 15 s of silence; a
  request for the next blocks waits for the answer in flight; an unanswered request is asked
  again after 8 s while behind.
- P2P: smaller block batches; a slow peer is skipped instead of dropped.
- P2P: old blocks are no longer announced. A catch-up passes on only its last batch, and an
  announced block 32 or more below the tip is dropped unchecked.
- P2P: a peer that keeps announcing blocks the node already has is ignored for a while, and
  dropped if it goes on.
- P2P: an old side block relayed by a peer no longer stops syncing from that peer.
- RPC: requests are answered by several threads. Answers slower than 2 s are logged with their
  method.
- Explorer: node call timeout; pool names are resolved without holding the cache lock.
- Desktop wallet: a new built-in node starts from the chain snapshot, checked against the
  checkpoints, and syncs only the blocks after it.
- Desktop wallet: bonds of a restored or copied wallet are found again; bonds whose creation can
  no longer be mined are dropped, and stale bond keys leave the keystore.
- Desktop wallet: a vote the node already holds counts as voted.
- Desktop wallet: own-node check by port owner, partial sync steps, short-address contacts,
  seed3.z0.network as a third main seed.

## [1.1.0] - 2026-12-17

Network upgrade at block 18,750. Nodes, wallets and pools older than 1.1.0 stop following
main at that height.

### Changed

- Payments: suite 3 (`pa2-d2g-pqzk`, Keccak GKR circuit) from block 18,750, proofs of 1.4 to
  1.6 MB. Suite 2 payments are refused from block 19,230.
- Mining: aux lock from block 18,750. Every anchor chain a seal mines, Dogecoin as a co-child
  included, pays its treasury.
- P2P: peer discovery (`GetAddr`, `Addr`) with an address book in `peers.txt`, keyed tried and
  new tables, about eight outbound peers in distinct network groups. A full node answers a
  newcomer with other peers. Peers on other rules are dropped, not banned.
- Seeds: the compiled seeds are pinned to their identities.
- Node: a stored block from the fork height that this release refuses is dropped at start,
  with the blocks after it.
- Mining: `getblocktemplate` returns no template while the family's earliest block time is
  more than the future limit ahead of the clock, and says when it can mine again.
- Desktop wallet: "Help the network" setting, on by default: the built-in node accepts
  inbound peers and asks the router for its port.
- Desktop wallet: idle auto-lock setting, node diagnostics in `wallet.log`, larger QR code.
- Desktop wallet: a payment proves on the CPU when the CUDA prover fails.
- Desktop wallet: queued payments keep the confirmed address; queues confirmed more than two
  days before sign-in wait for the passphrase.
- Docs: known limitations for 1.1.0.

## [1.0.0] - 2026-12-12

Mainnet release.

### Changed

- Relay: a payment leaves the stem after 15 s plus an exponential delay with a mean of 3 s
  (capped at 12 s), instead of 30 s plus a mean of 15 s.
- RPC: `getmempool` lists in `ready` the payments that are off the stem and may enter a block
  template.
- Wallet RPC: `get_balance` reports `confirming` and `confirming_at` for received payments and
  change that are not final yet.
- Desktop wallet: faster send, receive and sync; the Send page shows the steps beside the
  description.
- Payment prover: proofs on an NVIDIA GPU in 4 to 5 s, an AVX2 build for CPUs, lower memory.
- Explorer: new layout.
- Docs: emission curve, measured prover time and memory, finality from the stake floor.

## [0.1.0-premainnet.3] - 2026-12-08

### Changed

- Difficulty: an algorithm mining alone keeps a gap of half its spacing, so its target
  rises with its hashrate.
- Difficulty: a silence eases an algorithm to the easiest target and no further.
- Both rules apply from `WorkParams::rules_v2_height`: block 1,200 on the one-day
  pre-mainnet chain, the genesis on the public mainnet.

## [0.1.0-premainnet.2] - 2026-12-08

### Fixed

- Wallet: a wallet file scanned on an earlier chain is scanned again from the genesis of the
  running network. The wallet records the genesis time it was scanned under and compares it
  with the node at every sync.

## [0.1.0] - initial release

First public release of the z0 node, wallet and explorer. Node `z0d`, consensus and ledger crates, wallet CLI and RPC server, desktop wallet and block explorer
for the main, test and dev network profiles.
