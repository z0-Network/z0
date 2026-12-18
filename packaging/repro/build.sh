#!/usr/bin/env bash
# Reproducible-build check for the z0 CPU binaries.
#
# Builds the selected binaries twice from the committed tree (git archive, so uncommitted
# edits never leak into a release) in two separate, clean source trees at different absolute
# paths with separate target directories, then compares their SHA-256 hashes. A mismatch is a
# reproducibility bug: the script exits 1 and prints both hash lists.
#
#   packaging/repro/build.sh                        # z0d z0-wallet z0-wallet-rpc
#   packaging/repro/build.sh --bins z0-wallet       # one binary (fast check)
#   packaging/repro/build.sh --bins "z0d z0-explorer" --work /var/tmp/z0-repro --keep
#
# Options:
#   --bins "<list>"  binaries to build (z0d, z0-wallet, z0-wallet-rpc, z0-explorer)
#   --rev <rev>      git revision of `project` to build (default HEAD)
#   --work <dir>     scratch directory (default: $TMPDIR or /tmp, z0-repro.<pid>); must not exist
#   --keep           keep the scratch directory (source trees and binaries; targets are always
#                    removed after their binaries are copied out, to bound disk use)
#
# Environment:
#   Z0_TOOLCHAIN       rustup toolchain to use when the project has no rust-toolchain file
#   SOURCE_DATE_EPOCH  defaults to the commit time of --rev
#
# Layout expected (as on the build hosts): <root>/project (this repository), and next to it the
# siblings named by path dependencies: vendor/quantus-chain (compiled: qpow-math), and
# payment-air, stake-air, zk-backend-m5, openvm (manifests only: they back optional features
# that the default CPU binaries do not enable). quantus-chain is exported from its own git HEAD; the manifest-only
# siblings are symlinked read-only.
#
# Reproducibility measures: --locked --offline (the committed Cargo.lock, no network), a fixed
# toolchain, SOURCE_DATE_EPOCH, TZ=UTC, LC_ALL=C, umask 022, CARGO_INCREMENTAL=0, no rustc
# wrapper, and --remap-path-prefix for the source tree, CARGO_HOME and the host root so no
# absolute build path ends up in a binary. Two builders on two machines run the same script on
# the same revision with the same toolchain and must publish identical SHA-256 lists.

set -euo pipefail

BINS="z0d z0-wallet z0-wallet-rpc"
REV=HEAD
WORK=""
KEEP=0
while [ $# -gt 0 ]; do
    case "$1" in
        --bins) BINS="$2"; shift 2 ;;
        --rev) REV="$2"; shift 2 ;;
        --work) WORK="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

PROJECT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ROOT="$(dirname "$PROJECT")"
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
WORK="${WORK:-${TMPDIR:-/tmp}/z0-repro.$$}"

package_of() {
    case "$1" in
        z0d) echo z0-node ;;
        z0-wallet|z0-wallet-rpc|z0-voter) echo z0-wallet ;;
        z0-explorer) echo z0-explorer ;;
        *) echo "build.sh: unknown binary $1" >&2; exit 2 ;;
    esac
}
for b in $BINS; do package_of "$b" >/dev/null; done

# Toolchain: the project's rust-toolchain file if there is one, else Z0_TOOLCHAIN, else the
# rustup default (printed, so a second builder can match it).
TOOLCHAIN=""
if [ -f "$PROJECT/rust-toolchain.toml" ]; then
    TOOLCHAIN="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$PROJECT/rust-toolchain.toml" | head -1)"
elif [ -f "$PROJECT/rust-toolchain" ]; then
    TOOLCHAIN="$(head -1 "$PROJECT/rust-toolchain" | tr -d '[:space:]')"
fi
TOOLCHAIN="${TOOLCHAIN:-${Z0_TOOLCHAIN:-}}"
if [ -n "$TOOLCHAIN" ]; then
    export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
fi

COMMIT="$(git -C "$PROJECT" rev-parse "$REV^{commit}")"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$PROJECT" log -1 --format=%ct "$COMMIT")}"
export TZ=UTC LC_ALL=C CARGO_INCREMENTAL=0
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_ENCODED_RUSTFLAGS || true
umask 022

if [ -e "$WORK" ]; then
    echo "build.sh: $WORK exists; pass a fresh --work directory" >&2
    exit 2
fi
mkdir -p "$WORK"
cleanup() {
    if [ "$KEEP" = 0 ]; then rm -rf "$WORK"; fi
}
trap cleanup EXIT

{
    echo "commit $COMMIT"
    echo "SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH"
    echo "toolchain ${RUSTUP_TOOLCHAIN:-<rustup default>}"
    rustc -vV
    cargo -V
    echo "bins $BINS"
} | tee "$WORK/BUILDINFO"

prepare_tree() {
    local dir="$1"
    mkdir -p "$dir/project" "$dir/vendor/quantus-chain"
    git -C "$PROJECT" archive "$COMMIT" | tar -x -C "$dir/project"
    git -C "$ROOT/vendor/quantus-chain" archive HEAD | tar -x -C "$dir/vendor/quantus-chain"
    local s
    for s in payment-air stake-air zk-backend-m5 openvm; do
        if [ -e "$ROOT/$s" ]; then ln -s "$ROOT/$s" "$dir/$s"; fi
    done
}

build_tree() {
    local dir="$1" out="$1/out"
    mkdir -p "$out"
    # rustc lets the LAST matching remap win, so the most specific prefix (the tree) goes last:
    # a --work directory inside $ROOT must still map to /z0.
    export RUSTFLAGS="--remap-path-prefix=$ROOT=/z0-host --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$dir=/z0"
    local b pkg
    for b in $BINS; do
        pkg="$(package_of "$b")"
        (cd "$dir/project" && cargo build --release --locked --offline \
            --target-dir "$dir/target" -p "$pkg" --bin "$b")
        cp "$dir/target/release/$b" "$out/$b"
    done
    # Bound disk use: the target dir is several GB and is not needed for the comparison.
    rm -rf "$dir/target"
    (cd "$out" && sha256sum $BINS) > "$dir/SHA256SUMS"
}

for side in a b; do
    echo "== build $side in $WORK/$side"
    prepare_tree "$WORK/$side"
    build_tree "$WORK/$side"
done

echo "== build a"; cat "$WORK/a/SHA256SUMS"
echo "== build b"; cat "$WORK/b/SHA256SUMS"
if cmp -s "$WORK/a/SHA256SUMS" "$WORK/b/SHA256SUMS"; then
    echo "REPRODUCIBLE: both builds match ($COMMIT)"
    cp "$WORK/a/SHA256SUMS" "$WORK/SHA256SUMS"
    exit 0
else
    echo "NOT REPRODUCIBLE: the hashes differ (keep the trees with --keep and diff the binaries)" >&2
    exit 1
fi
