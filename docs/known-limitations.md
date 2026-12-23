# Known limitations

What z0 2.0.0 does not do yet, and what works this way by design. Trust assumptions are in
`threat-model.md` and `trust.md`.

## Proofs

- Payment proofs are 1.4 to 1.6 MB. Further proof compression is planned in later phases.
- The proofs target 128-bit post-quantum security under the list-decoding bound of BCHKS25. Under
  the bounds most widely used today the figure is about 117 bits.
- Hashes, transcripts and the owner binding use Poseidon2 over BabyBear.
- Not every layer is post-quantum: the light-wallet channel is TLS, the node RPC is plain HTTP for
  local use, proof of work is classical and the parent-chain treasury keys are ECDSA. The P2P
  handshake combines X25519 with ML-KEM-1024.

## Consensus and mining

- 1.1.0 is a network upgrade at block 18,750. Older nodes stop following the chain at that height.
  Payments of the previous format are refused from block 19,230.
- Parent-chain coinbases pay the parent treasury in full, and from block 18,750 so does Dogecoin
  merge-mined next to z0.
- Stake finality starts once a tenth of the supply is bonded in at least 16 bonds.
- A new node validates every block from genesis. Main chain blocks up to the checkpoint at
  28,700 skip the proof checks. The desktop wallet starts its built-in node from a chain snapshot
  checked against the same checkpoints; z0d has no snapshot sync over the network.

## Privacy

- Input and output counts, fee and timing of a payment are public. Amounts and addresses are not.
- A light wallet trusts the node it uses for block contents. The desktop wallet uses its own node
  once that node has synced.
- With "Help the network" on, other nodes see the address of the computer. Turn it off, or use
  Tor through a SOCKS5 proxy.

## Services and keys

- The seeds, the default wallet nodes, the default pool and the explorer are run by the project.
- The parent-chain treasury addresses are single-key. The launch reserve moves to the Safe wallet
  once it ships.
- Releases are verified with the `SHA256SUMS` file next to the archives. They are not signed yet.
