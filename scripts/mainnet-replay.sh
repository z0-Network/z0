#!/bin/bash
# Replay a copy of the mainnet block store under the release the network runs and under this
# checkout, and compare the state digests.
#
#   scripts/mainnet-replay.sh <snapshot dir> <checkout of the running release>
#
# The snapshot dir holds blocks-snap.z0 (a copy of a main node's blocks.z0), genesis-snap.json
# (the main genesis) and the payment-suites and stake-suites directories of the bundle. Both
# checkouts replay it with tests/mainnet_replay.rs (copied into the other checkout for the
# run): the state digest every Z0_REPLAY_STEP heights (default 500), at the heights in
# Z0_REPLAY_AT (comma separated) and at the tip. Offline, no node is started. Exit 0 when
# every digest is the same.
set -euo pipefail
SNAP=$(cd "${1:?snapshot dir}" && pwd)
BASE=$(cd "${2:?checkout of the running release}" && pwd)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
J=${JOBS:-3}
OUT=${OUT:-$ROOT/target/mainnet-replay}
TEST=crates/z0-node/tests/mainnet_replay.rs
mkdir -p "$OUT"
copied=
if [ ! -e "$BASE/$TEST" ]; then
    cp "$ROOT/$TEST" "$BASE/$TEST"
    copied=1
fi
cleanup() { [ -z "$copied" ] || rm -f "$BASE/$TEST"; }
trap cleanup EXIT
run() {
    (cd "$1" && Z0_MAINNET_SNAPSHOT=$SNAP Z0_REPLAY_OUT=$2 CARGO_INCREMENTAL=0 \
        nice -n 10 cargo test --release -j "$J" -p z0-node --features pqzk --test mainnet_replay -- --ignored --nocapture)
}
run "$BASE" "$OUT/base.txt"
run "$ROOT" "$OUT/this.txt"
if diff "$OUT/base.txt" "$OUT/this.txt"; then
    echo "same state digests at $(wc -l < "$OUT/this.txt") heights, tip $(tail -1 "$OUT/this.txt" | cut -d' ' -f1)"
else
    echo "state digests differ" >&2
    exit 1
fi
