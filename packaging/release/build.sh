#!/usr/bin/env bash
# Release archives for node operators, exchanges, pools and miners.
#
#   packaging/release/build.sh                                  # linux and windows
#   packaging/release/build.sh --targets linux --out /opt/z0/release/2026-12-03
#   packaging/release/build.sh --network /var/lib/z0d-bundle    # ship a network bundle too
#
# One archive per target, plus SHA256SUMS over the archives in the output directory:
#
#   z0-<version>-x86_64-linux-gnu.tar.gz     z0d z0-wallet z0-wallet-rpc z0-voter z0-explorer pa2-prover
#                                            sa2-prover z0-poold z0-pool z0-sha-pool z0-miner
#                                            z0-stratum-cpu
#   z0-<version>-x86_64-windows-gnu.zip      z0d z0-wallet z0-wallet-rpc z0-voter z0-explorer pa2-prover
#                                            sa2-prover z0-miner z0-stratum-cpu (.exe)
#
# The pool and miner binaries are included when the pool source sits next to this repository, and
# z0-verify-release when release-tools does. pa2-prover and sa2-prover come with -avx2 and
# -avx512 builds beside them.
#
# Inside each archive: bin/, README.md (quickstart: node, exchange wallet RPC, mining),
# network/README.txt (the main profile: ports, the genesis bundle every node needs), examples/,
# systemd/ (Linux), LICENSE, THIRD_PARTY_NOTICES.md, BUILDINFO and SHA256SUMS over every file.
#
# Everything but the pool builds from this repository (crates/, circuits/, stark-backend/), best
# from a `git archive` export so uncommitted work never ships. The pool is a repository of its
# own: <root>/pool, which reads this one as <root>/project and needs <root>/vendor/quantus-miner.
#
# Options:
#   --targets "<list>"   linux, windows (default: both)
#   --out <dir>          output directory (default <root>/release-out)
#   --root <dir>         directory holding pool/ and release-tools/ (default: parent of this
#                        repository)
#   --target-dir <dir>   cargo target directory shared by the workspaces
#                        (default <root>/target-release)
#   --network <dir>      a network bundle to ship in network/: genesis.json, payment-suites/,
#                        stake-suites/ (from the genesis ceremony). Before the ceremony the
#                        suite keys alone may be shipped (no genesis.json). Without it network/
#                        only explains where the bundle comes from. Key packages of both
#                        networks (pa2-main, pa2-test, sa2-main, sa2-test) ship together; the
#                        test network's genesis.json goes in test/. Of an epoch root package in
#                        epoch-roots/ only the verifier part ships (manifest, values, root keys).
#   --no-pool            skip the pool and miner binaries
#   --no-prover          skip pa2-prover and sa2-prover (exchanges need pa2-prover for
#                        withdrawals, stakers sa2-prover)
#   --no-build           package binaries already in the target directory
#   --fetch              run `cargo fetch --locked` first; the builds themselves are offline
#   --one-day            main with the one-day reward maturity and its key packages (feature
#                        one-day); never for the real launch. The archives are named -one-day.
#
# Every build is --locked --offline with the toolchain of rust-toolchain.toml. A lock file that
# is not current stops the build: update and commit it, there is no unlocked build.
#
# Environment:
#   CARGO_BUILD_JOBS     parallel jobs (cargo reads it)
#   SOURCE_DATE_EPOCH    archive timestamps (default: the commit time of project; without a
#                        git checkout it must be set)
#   Z0_SOURCES           a file naming the source commits (default <root>/SOURCES); copied into
#                        BUILDINFO. When project is a git checkout its HEAD is used as well.
#
# Features: z0d is built with pqzk alone (the verifiers main requires). Never dev-stake-native
# or test-hooks. The built z0d is asked
# (`z0d capabilities`) and a build without proof checking is not packaged.
# The Windows build is a cross build with mingw-w64 (x86_64-w64-mingw32-gcc and the
# x86_64-pc-windows-gnu rustup target).

set -euo pipefail

TARGETS="linux windows"
OUT=""
ROOT=""
TARGET_DIR=""
NETWORK=""
POOL=1
PROVER=1
BUILD=1
FETCH=0
ONE_DAY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --targets) TARGETS="$2"; shift 2 ;;
        --out) OUT="$2"; shift 2 ;;
        --root) ROOT="$2"; shift 2 ;;
        --target-dir) TARGET_DIR="$2"; shift 2 ;;
        --network) NETWORK="$2"; shift 2 ;;
        --no-pool) POOL=0; shift ;;
        --no-prover) PROVER=0; shift ;;
        --no-build) BUILD=0; shift ;;
        --fetch) FETCH=1; shift ;;
        --one-day) ONE_DAY=1; shift ;;
        -h|--help) sed -n '2,64p' "$0"; exit 0 ;;
        *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$(cd "$HERE/../.." && pwd)"
ROOT="${ROOT:-$(dirname "$PROJECT")}"
OUT="${OUT:-$ROOT/release-out}"
TARGET_DIR="${TARGET_DIR:-$ROOT/target-release}"
SOURCES="${Z0_SOURCES:-$ROOT/SOURCES}"
export TZ=UTC LC_ALL=C CARGO_INCREMENTAL=0
unset RUSTC_WRAPPER CARGO_BUILD_RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_ENCODED_RUSTFLAGS RUSTFLAGS || true
umask 022

# One toolchain for every workspace of the release, the one this repository pins. rustup must
# not install another behind the build's back.
TOOLCHAIN="$(sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$PROJECT/rust-toolchain.toml" | head -1)"
[ -n "$TOOLCHAIN" ] || { echo "build.sh: no channel in $PROJECT/rust-toolchain.toml" >&2; exit 2; }
export RUSTUP_TOOLCHAIN="$TOOLCHAIN" RUSTUP_AUTO_INSTALL=0
[ "$(rustc -V | cut -d' ' -f2)" = "$TOOLCHAIN" ] || { echo "build.sh: rustc is not $TOOLCHAIN (rustup toolchain install $TOOLCHAIN)" >&2; exit 2; }

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -C "$PROJECT" log -1 --format=%ct 2>/dev/null)" ||
        { echo "build.sh: set SOURCE_DATE_EPOCH (project is not a git checkout)" >&2; exit 2; }
fi
export SOURCE_DATE_EPOCH

need() { [ -e "$1" ] || { echo "build.sh: missing $1 (see the layout in the header)" >&2; exit 2; }; }
need "$PROJECT/crates/z0-node"
need "$PROJECT/circuits/payment-air/pqzk/Cargo.toml"
need "$PROJECT/circuits/stake-air/pqzk/Cargo.toml"
need "$PROJECT/stark-backend/Cargo.toml"
if [ "$POOL" = 1 ] && [ ! -f "$ROOT/pool/Cargo.toml" ]; then
    echo "build.sh: no $ROOT/pool, packaging without the pool and miner binaries" >&2
    POOL=0
fi
if [ "$POOL" = 1 ]; then
    need "$ROOT/vendor/quantus-miner"
    [ "$ROOT/project" -ef "$PROJECT" ] || { echo "build.sh: the pool builds against $ROOT/project, which is not $PROJECT" >&2; exit 2; }
fi
if [ -n "$NETWORK" ]; then
    [ -s "$NETWORK/genesis.json" ] || [ -d "$NETWORK/payment-suites" ] || [ -d "$NETWORK/stake-suites" ] ||
        { echo "build.sh: $NETWORK has no genesis.json and no suite keys" >&2; exit 2; }
fi
VERIFY=0
[ -f "$ROOT/release-tools/z0-verify-release/Cargo.toml" ] && VERIFY=1

# Version: the workspace version plus the project commit when known.
VERSION="$(awk '/^\[workspace.package\]/{s=1;next} /^\[/{s=0} s && /^version/{gsub(/[" ]/,"",$0); sub(/version=/,"",$0); print; exit}' "$PROJECT/Cargo.toml")"
COMMIT=""
if git -C "$PROJECT" rev-parse --git-dir >/dev/null 2>&1; then
    COMMIT="$(git -C "$PROJECT" rev-parse HEAD)"
elif [ -f "$SOURCES" ]; then
    COMMIT="$(awk '$1=="project"{print $2; exit}' "$SOURCES")"
fi
[ -n "$COMMIT" ] && VERSION="$VERSION-g${COMMIT:0:7}"
# The pool and the miners are built for one network; a release is the main network. Its chain
# id is the network name zero-padded to 32 bytes, as z0d's getinfo prints it.
ZFEAT=pqzk WFEAT=() PFEAT=(--features network-main)
Z0_POOL_CHAIN_ID="$(printf z0-main | od -An -tx1 | tr -d ' \n')"
export Z0_POOL_CHAIN_ID="$Z0_POOL_CHAIN_ID$(printf '%0*d' $((64 - ${#Z0_POOL_CHAIN_ID})) 0)"
if [ "$ONE_DAY" = 1 ]; then
    VERSION="$VERSION-one-day" ZFEAT=pqzk,one-day WFEAT=(--features z0-wallet/one-day) PFEAT=(--features one-day,network-main)
fi

triple_of() {
    case "$1" in
        linux) echo x86_64-unknown-linux-gnu ;;
        windows) echo x86_64-pc-windows-gnu ;;
        *) echo "build.sh: unknown target $1 (linux, windows)" >&2; exit 2 ;;
    esac
}
label_of() {
    case "$1" in
        linux) echo x86_64-linux-gnu ;;
        windows) echo x86_64-windows-gnu ;;
    esac
}
project_bins() { echo "z0d z0-wallet z0-wallet-rpc z0-voter z0-explorer"; }
pool_bins() {
    case "$1" in
        linux) echo "z0-poold z0-pool z0-sha-pool z0-miner z0-stratum-cpu" ;;
        # z0-poold and the pool lanes are Linux services; Windows gets the miners.
        windows) echo "z0-miner z0-stratum-cpu" ;;
    esac
}
for t in $TARGETS; do triple_of "$t" >/dev/null; done

mkdir -p "$OUT"
LOG="$OUT/build.log"
echo "== z0 release $VERSION, targets: $TARGETS, out: $OUT" | tee -a "$LOG"

# Path remapping keeps build-host paths out of the binaries. rustc lets the last matching
# prefix win, so the widest goes first. A sibling that is a link is remapped under both names.
CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$RUSTUP_HOME=/rustup --remap-path-prefix=$CARGO_HOME=/cargo"
for s in "$ROOT"/* "$ROOT"/vendor/*; do
    [ -d "$s" ] || continue
    real="$(realpath "$s")"
    [ "$real" = "$s" ] || RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$real=/z0/${s#$ROOT/}"
done
export RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$ROOT=/z0 --remap-path-prefix=$PROJECT=/z0/project"

cargo_build() { # <manifest dir> <triple> <cargo args...>
    local dir="$1" triple="$2"; shift 2
    echo "== $(date -u +%FT%TZ) cargo build ($dir, $triple): $*" | tee -a "$LOG"
    local rc=0 mark
    mark="$(wc -l < "$LOG")"
    if [ "$FETCH" = 1 ]; then (cd "$dir" && cargo fetch --locked --target "$triple") >> "$LOG" 2>&1 || rc=$?; fi
    [ "$rc" != 0 ] ||
        (cd "$dir" && cargo build --release --locked --offline --target "$triple" --target-dir "$TARGET_DIR" "$@") >> "$LOG" 2>&1 || rc=$?
    tail -n +"$((mark + 1))" "$LOG" | grep -E "^error|Finished" | head -20 || true
    if [ "$rc" != 0 ]; then
        echo "build.sh: cargo build failed in $dir for $triple (exit $rc, see $LOG)" >&2
        exit 1
    fi
}

if [ "$BUILD" = 1 ]; then
    for t in $TARGETS; do
        triple="$(triple_of "$t")"
        # z0d on its own: built together with the other packages it loses the pqzk feature.
        cargo_build "$PROJECT" "$triple" -p z0-node --features "$ZFEAT" --bin z0d
        bargs=(); for b in $(project_bins); do [ "$b" = z0d ] || bargs+=(--bin "$b"); done
        cargo_build "$PROJECT" "$triple" -p z0-wallet -p z0-explorer "${WFEAT[@]}" "${bargs[@]}"
        if [ "$POOL" = 1 ]; then
            bargs=(); for b in $(pool_bins "$t"); do bargs+=(--bin "$b"); done
            cargo_build "$ROOT/pool" "$triple" "${PFEAT[@]}" "${bargs[@]}"
        fi
        if [ "$PROVER" = 1 ]; then
            cargo_build "$PROJECT/circuits/payment-air/pqzk" "$triple" -p payment-air --bin pa2-prover
            cargo_build "$PROJECT/circuits/stake-air/pqzk" "$triple" --bin sa2-prover
            # The same provers with AVX2, and for x86-64-v4 (AVX-512); the fastest the CPU has proves.
            for v in "avx2:-C target-feature=+avx2" "avx512:-C target-cpu=x86-64-v4"; do
                TARGET_DIR="$TARGET_DIR/${v%%:*}" RUSTFLAGS="$RUSTFLAGS ${v#*:}" \
                    cargo_build "$PROJECT/circuits/payment-air/pqzk" "$triple" -p payment-air --bin pa2-prover
                TARGET_DIR="$TARGET_DIR/${v%%:*}" RUSTFLAGS="$RUSTFLAGS ${v#*:}" \
                    cargo_build "$PROJECT/circuits/stake-air/pqzk" "$triple" --bin sa2-prover
            done
        fi
        if [ "$VERIFY" = 1 ]; then
            cargo_build "$ROOT/release-tools/z0-verify-release" "$triple" --bin z0-verify-release
        fi
    done
fi

# Every key package shipped in network/ must hash to its manifest and meet the security target.
if [ "$BUILD" = 1 ] && [ -n "$NETWORK" ]; then
    pkgs=()
    for s in payment-suites stake-suites; do
        for p in "$NETWORK/$s"/*/; do [ -f "$p/manifest.txt" ] && pkgs+=("$p"); done
    done
    if [ "${#pkgs[@]}" -gt 0 ]; then
        host="$(triple_of linux)"
        cargo_build "$PROJECT/packaging/tools/suite-params" "$host" --bin suite-params
        echo "== suite-params: ${#pkgs[@]} key packages" | tee -a "$LOG"
        "$TARGET_DIR/$host/release/suite-params" "${pkgs[@]}" >> "$LOG" 2>&1 ||
            { echo "build.sh: a shipped key misses the security target or its manifest (see $LOG)" >&2; exit 1; }
    fi
fi

sha_list() { (cd "$1" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$1/SHA256SUMS"; }

for t in $TARGETS; do
    triple="$(triple_of "$t")"
    name="z0-$VERSION-$(label_of "$t")"
    d="$OUT/$name"
    exe=""; [ "$t" = windows ] && exe=.exe
    rm -rf "$d"; mkdir -p "$d/bin" "$d/network" "$d/examples"
    bins="$(project_bins)"
    [ "$POOL" = 1 ] && bins="$bins $(pool_bins "$t")"
    [ "$PROVER" = 1 ] && bins="$bins pa2-prover sa2-prover"
    [ "$VERIFY" = 1 ] && bins="$bins z0-verify-release"
    for b in $bins; do
        install -m 0755 "$TARGET_DIR/$triple/release/$b$exe" "$d/bin/$b$exe"
    done
    if [ "$PROVER" = 1 ]; then
        for v in avx2 avx512; do
            for b in pa2-prover sa2-prover; do
                install -m 0755 "$TARGET_DIR/$v/$triple/release/$b$exe" "$d/bin/$b-$v$exe"
            done
        done
    fi
    sed -e "s/@VERSION@/$VERSION/g" -e "s/@TARGET@/$(label_of "$t")/g" "$HERE/QUICKSTART.md" > "$d/README.md"
    install -m 0644 "$HERE/network-main.txt" "$d/network/README.txt"
    if [ -n "$NETWORK" ]; then
        for s in payment-suites stake-suites; do
            [ -d "$NETWORK/$s" ] && cp -rL "$NETWORK/$s" "$d/network/"
        done
        for p in "$NETWORK"/epoch-roots/*/; do
            [ -f "$p/manifest.txt" ] || continue
            mkdir -p "$d/network/epoch-roots/$(basename "$p")"
            cp -L "$p"/manifest.txt "$p"/values_*.bin "$p"/root_*.bin "$d/network/epoch-roots/$(basename "$p")/"
        done
        if [ -s "$NETWORK/genesis.json" ]; then
            cp -a "$NETWORK/genesis.json" "$d/network/"
            (cd "$d/network" && sha256sum genesis.json > genesis.json.sha256)
        fi
        if [ -s "$NETWORK/test/genesis.json" ]; then
            mkdir -p "$d/network/test"
            cp -a "$NETWORK/test/genesis.json" "$d/network/test/"
            (cd "$d/network/test" && sha256sum genesis.json > genesis.json.sha256)
        fi
    fi
    install -m 0644 "$HERE/network-test.txt" "$d/network/README-test.txt"
    install -m 0644 "$PROJECT/packaging/systemd/env/main.env" "$d/examples/main.env"
    install -m 0644 "$PROJECT/packaging/systemd/env/test.env" "$d/examples/test.env"
    if [ "$t" = linux ]; then
        mkdir -p "$d/systemd"
        cp -a "$PROJECT/packaging/systemd/." "$d/systemd/"
        if [ "$POOL" = 1 ]; then
            install -m 0644 "$ROOT/pool/deploy/z0-poold.service" "$d/systemd/z0-poold.service"
            install -m 0644 "$ROOT/pool/deploy/poold.example.json" "$d/examples/poold.example.json"
        fi
    fi
    install -m 0644 "$PROJECT/LICENSE" "$PROJECT/THIRD_PARTY_NOTICES.md" "$d/"
    {
        echo "version $VERSION"
        [ "$ONE_DAY" = 1 ] && echo "build one-day: main with a reward maturity of 2,880 blocks, not the launch build"
        echo "target $triple"
        echo "built $(date -u -d "@$SOURCE_DATE_EPOCH" +%FT%TZ)"
        [ -n "$COMMIT" ] && echo "project $COMMIT"
        [ -f "$SOURCES" ] && grep -v '^project ' "$SOURCES" || true
        # What the binary says of itself, when this host can run it; never a literal.
        if [ "$t" = linux ]; then
            caps="$("$d/bin/z0d" capabilities)" || { echo "build.sh: the built z0d does not answer capabilities" >&2; exit 1; }
            [ "$ONE_DAY" = 1 ] && want='"features":["pqzk","one-day"]' || want='"features":["pqzk"]'
            case "$caps" in
                *"$want"*'"main_proof_checking":true'*) echo "z0d $caps" ;;
                *) echo "build.sh: the built z0d does not check main-network proofs: $caps" >&2; exit 1 ;;
            esac
        elif grep -q -a 'built without the `pqzk` feature and verifies no' "$d/bin/z0d$exe"; then
            echo "build.sh: the built z0d.exe does not check main-network proofs" >&2; exit 1
        else
            echo "z0d built with pqzk (cross build, not run here)"
        fi
        for m in "$d"/network/*-suites/*/manifest.txt; do
            [ -f "$m" ] && echo "manifest ${m#$d/} sha3-512 $(openssl dgst -sha3-512 -r "$m" | cut -d' ' -f1)"
        done
        rustc -vV
        cargo -V
    } > "$d/BUILDINFO"
    find "$d" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    sha_list "$d"
    touch -d "@$SOURCE_DATE_EPOCH" "$d/SHA256SUMS"
    if [ "$t" = windows ]; then
        rm -f "$d.zip"
        python3 - "$OUT" "$name" "$SOURCE_DATE_EPOCH" <<'PY'
import os, sys, time, zipfile
out, name, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
stamp = time.gmtime(max(epoch, 315532800))[:6]
with zipfile.ZipFile(os.path.join(out, name + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for top, dirs, files in os.walk(os.path.join(out, name)):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(top, f)
            info = zipfile.ZipInfo(os.path.relpath(p, out), stamp)
            info.external_attr = (os.stat(p).st_mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(p, "rb") as fh:
                z.writestr(info, fh.read())
PY
        echo "$d.zip" | tee -a "$LOG"
    else
        tar -C "$OUT" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
            -cf - "$name" | gzip -9n > "$d.tar.gz"
        echo "$d.tar.gz" | tee -a "$LOG"
    fi
done

(cd "$OUT" && find . -maxdepth 1 -type f \( -name 'z0-*.tar.gz' -o -name 'z0-*.zip' \) -printf '%P\n' | sort | xargs -d '\n' sha256sum) > "$OUT/SHA256SUMS"
echo "== archives ($OUT/SHA256SUMS)" | tee -a "$LOG"
cat "$OUT/SHA256SUMS" | tee -a "$LOG"
