# z0-explorer

A block explorer over one z0d node: server-rendered pages and a read-only JSON API built from a
fixed list of public z0d methods.

## Structure

1. `model`: the JSON model of every page (`/api/page/<name>`).
2. `html`: page rendering from the model.
3. `history`: the local store behind the charts.
4. `addr`, `pools`: parent-chain treasury addresses and pool share pages.

## Place in the system

Shows only public chain data: blocks, reward notes, supply, mining, staking and, for a payment,
its block, fee, sizes, nullifiers and output commitments. The node's RPC token stays in this
process; bind to localhost (the default) or run it behind a reverse proxy.

## Settings

`--config <file>` (default `explorer.toml`) sets the site name, the website, documentation and pool
links, the social preview (image, description, alt text, X handle), the parent chain transaction
links, the labels of the two founder reward profiles (`core1`, `core2`; default "Core 1" and
"Core 2") and the sync interval and history limits. Every key is optional and a missing file keeps
the defaults. `explorer.toml.example` lists all keys with placeholder values.

## Tests

`cargo test -p z0-explorer`. Documentation: `docs/explorer.md`.
