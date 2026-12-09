#!/usr/bin/env bash
# Profile-guided build of zword and zword-mcp.
#
#   scripts/pgo-build.sh                    # dist profile for the host target
#   PGO_PROFILE=release scripts/pgo-build.sh
#   PGO_TARGET=x86_64-unknown-linux-gnu scripts/pgo-build.sh
#
# Steps:
#   1. build zword instrumented (-Cprofile-generate) with the chosen profile;
#   2. train it: whole-binary sweeps (import, sweep-prepare, sweep-run --all --workers 1) of the
#      training set below, every input from this checkout, nothing downloaded;
#   3. merge the raw profiles with the toolchain's llvm-profdata (rustup component llvm-tools);
#   4. build zword and zword-mcp with -Cprofile-use.
#
# Training set, recorded in <work>/training.txt with each input's SHA-256:
#   - the instrumented zword executable itself: a large native binary of this platform's format
#     (ELF on Linux, PE on Windows, Mach-O on macOS), built from this checkout, so the profile is
#     trained on code that is ours to redistribute. Its sweep is bounded by PGO_CANDIDATES;
#   - the committed fixtures under tests/fixtures/relocatable and tests/fixtures/macho_fixups,
#     built from the C sources next to them: ELF, Mach-O and COFF objects for x86-64 and AArch64.
# No corpus binary (system DLLs, distribution executables, firmware) is used, and no profile is
# committed: the profile is regenerated from the code it optimises on every build.
#
# PGO changes code layout and inlining only; analysis output is the same as a plain build's. The
# script checks this on the fixtures: it sweeps them with the plain and the PGO build and compares
# every result row (rows pin the content digest of every stored graph and decompilation).
#
# Environment:
#   PGO_PROFILE     cargo profile of the final build (default dist)
#   PGO_TARGET      target triple (default: the host's)
#   PGO_WORK        scratch directory (default target/pgo)
#   PGO_CANDIDATES  candidates of the zword self-sweep (default 4000)
#   PGO_JOBS        cargo -j (default: cargo's)
#   PGO_CHECK       1 (default) compares plain and PGO rows on the fixtures; 0 skips it
#   PGO_FEATURES    cargo features of every build, for example mimalloc (default none)
#   PGO_REMAP_PATHS 1 remaps build-directory sources in every build (default 0)
#   PGO_PYTHON      Python 3 executable for PGO_REMAP_PATHS=1 (default python3)
#   PGO_PACK_RELOCS 1 (default) links Linux GNU targets with -z pack-relative-relocs (RELR): the
#                   loader reads about 0.5 MiB less relocation table at every start
#                   (benchmarks/results/speed-batch11-floor). Needs binutils 2.38 or lld 15 to link
#                   and glibc 2.36 to run; 0 leaves it out. Other targets are not affected
#   PGO_INSTALL_DIR when set, zword and zword-mcp are copied there with build-info.json (profile,
#                   PGO, features, commit, training set), the layout the benchmark harnesses read
#                   through ZWORD_BIN_DIR (peer and mainstream comparisons) or ZWORD_BIN and
#                   ZWORD_MCP_BIN (Borer gate, Ghidra comparison)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
profile=${PGO_PROFILE:-dist}
host=$(rustc -vV | sed -n 's/^host: //p')
target=${PGO_TARGET:-$host}
work=${PGO_WORK:-$root/target/pgo}
candidates=${PGO_CANDIDATES:-4000}
check=${PGO_CHECK:-1}
jobs=()
[ -n "${PGO_JOBS:-}" ] && jobs=(-j "$PGO_JOBS")
features=${PGO_FEATURES:-}
linkflags=""
case "$target" in
  *-linux-gnu*) [ "${PGO_PACK_RELOCS:-1}" = 1 ] && linkflags="-Clink-arg=-Wl,-z,pack-relative-relocs" ;;
esac
[ -n "$features" ] && jobs+=(--features "$features")
exe=""
case "$target" in *windows*) exe=".exe" ;; esac
# Encode each argument independently so spaces in PGO and source paths survive.
flag_separator=$'\x1f'
base_flags=${CARGO_ENCODED_RUSTFLAGS:-}
if [ -z "${CARGO_ENCODED_RUSTFLAGS+x}" ]; then
  IFS=$' \t\n' read -r -d '' -a inherited_flags <<< "${RUSTFLAGS:-}" || true
  for flag in "${inherited_flags[@]+"${inherited_flags[@]}"}"; do
    base_flags="${base_flags:+$base_flags$flag_separator}$flag"
  done
fi
if [ -n "$linkflags" ]; then
  base_flags="${base_flags:+$base_flags$flag_separator}$linkflags"
fi
if [ "${PGO_REMAP_PATHS:-0}" = 1 ]; then
  path_flags=$("${PGO_PYTHON:-python3}" scripts/release-build-paths.py flags)
  base_flags="${base_flags:+$base_flags$flag_separator}$path_flags"
fi
if [ "$exe" = .exe ] && [ "${MSYS2_ENV_CONV_EXCL:-}" != '*' ]; then
  # The encoded string already contains native PGO paths and Rust remap arguments.
  export MSYS2_ENV_CONV_EXCL="${MSYS2_ENV_CONV_EXCL:+$MSYS2_ENV_CONV_EXCL;}CARGO_ENCODED_RUSTFLAGS"
fi

cargo_build() {
  local phase_flag=$1 flags=$base_flags
  shift
  if [ -n "$phase_flag" ]; then
    flags="${flags:+$flags$flag_separator}$phase_flag"
  fi
  # --target keeps rustflags off build scripts and proc macros.
  CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --locked --profile "$profile" --target "$target" \
    "${jobs[@]+"${jobs[@]}"}" "$@"
}

# Cargo puts the dev profile in target/<triple>/debug.
outdir=$profile
[ "$profile" = dev ] && outdir=debug

sysroot=$(rustc --print sysroot)
profdata=$(ls "$sysroot"/lib/rustlib/*/bin/llvm-profdata"$exe" 2>/dev/null | head -n1 || true)
if [ -z "$profdata" ]; then
  echo "llvm-profdata not found under $sysroot; install it with: rustup component add llvm-tools" >&2
  exit 2
fi

case "$work" in /*|[A-Za-z]:*) ;; *) work="$root/$work" ;; esac
rm -rf "$work/raw" "$work/train" "$work/check"
mkdir -p "$work/raw" "$work/train"

echo "== instrumented build ($profile, $target)"
cargo_build "-Cprofile-generate=$work/raw" --target-dir "$work/gen" --bin zword
gen="$work/gen/$target/$outdir/zword$exe"
# zword writes a store only under directories owned by the user, SYSTEM or
# Administrators. A CI workspace drive (GitHub's D:) may have another owner, so
# on Windows the training and check stores go under the user's temporary folder.
stores=$work
if [ "$exe" = .exe ]; then
  stores=$(cygpath -am "$(mktemp -d)")
  trap 'rm -rf "$stores"' EXIT
fi

inputs=("$gen")
for f in tests/fixtures/relocatable/*.o tests/fixtures/relocatable/*.obj tests/fixtures/macho_fixups/*.dylib; do
  [ -f "$f" ] && inputs+=("$root/$f")
done

sweep() { # zword, input, store, extra prepare args...
  local z=$1 input=$2 store=$3; shift 3
  local id sweep_id out
  # zword reports errors as JSON on stdout, so show it when a step fails.
  out=$("$z" import "$input" --store "$store") || { echo "import of $input failed: $out" >&2; return 1; }
  id=$(printf '%s\n' "$out" | sed -n 's/.*"binary_id": *"\([0-9a-f]*\)".*/\1/p' | head -n1)
  [ -n "$id" ] || { echo "import of $input printed no binary_id: $out" >&2; return 1; }
  out=$("$z" sweep-prepare "$id" --store "$store" "$@") ||
    { echo "sweep-prepare of $input failed: $out" >&2; return 1; }
  sweep_id=$(printf '%s\n' "$out" | sed -n 's/.*"sweep_id": *"\([^"]*\)".*/\1/p' | head -n1)
  if [ -z "$sweep_id" ]; then
    # Inputs without native code to sweep train import and discovery only.
    echo "  $(basename "$input"): no sweep"
    return 0
  fi
  "$z" sweep-run "$id" "$sweep_id" --store "$store" --all --workers 1 > "$store.run.json" 2> "$store.run.err" ||
    { echo "sweep-run of $input failed:" >&2; cat "$store.run.json" "$store.run.err" >&2; return 1; }
  "$z" sweep-page "$id" "$sweep_id" --store "$store" --limit 128 > /dev/null
  echo "  $(basename "$input"): $(sed -n 's/.*"complete": *\([0-9]*\).*/complete \1/p' "$store.run.json" | head -n1)"
}

echo "== training"
: > "$work/training.txt"
n=0
for input in "${inputs[@]}"; do
  n=$((n + 1))
  sum=$( (sha256sum "$input" 2>/dev/null || shasum -a 256 "$input") | cut -d' ' -f1)
  if [ "$input" = "$gen" ]; then
    echo "$sum zword$exe (the instrumented build itself, sweep-prepare --max-candidates $candidates)" >> "$work/training.txt"
    sweep "$gen" "$input" "$stores/train/s$n" --max-candidates "$candidates"
  else
    echo "$sum ${input#"$root"/}" >> "$work/training.txt"
    sweep "$gen" "$input" "$stores/train/s$n"
  fi
done

echo "== merge"
"$profdata" merge -o "$work/zword.profdata" "$work/raw"
ls -l "$work/zword.profdata"

echo "== optimized build ($profile, $target)"
cargo_build "-Cprofile-use=$work/zword.profdata" --bin zword --bin zword-mcp
out="$root/target/$target/$outdir"
echo "built $out/zword$exe and $out/zword-mcp$exe"


if [ "$check" = 1 ]; then
  echo "== plain build for the output check"
  cargo_build "" --target-dir "$work/plain" --bin zword
  plain="$work/plain/$target/$outdir/zword$exe"
  mkdir -p "$stores/check"
  status=0
  for input in "${inputs[@]}"; do
    [ "$input" = "$gen" ] && continue
    name=$(basename "$input")
    for build in plain pgo; do
      z=$plain; [ $build = pgo ] && z="$out/zword$exe"
      store="$stores/check/$build-$name"
      id=$("$z" import "$input" --store "$store" | sed -n 's/.*"binary_id": *"\([0-9a-f]*\)".*/\1/p' | head -n1)
      sweep_id=$("$z" sweep-prepare "$id" --store "$store" | sed -n 's/.*"sweep_id": *"\([^"]*\)".*/\1/p' | head -n1)
      if [ -n "$sweep_id" ]; then
        "$z" sweep-run "$id" "$sweep_id" --store "$store" --all --workers 1 > /dev/null 2>&1
        "$z" sweep-page "$id" "$sweep_id" --store "$store" --limit 128 > "$store.rows.json"
      else
        : > "$store.rows.json"
      fi
    done
    if cmp -s "$stores/check/plain-$name.rows.json" "$stores/check/pgo-$name.rows.json"; then
      echo "  $name: rows identical"
    else
      echo "  $name: ROWS DIFFER" >&2
      status=1
    fi
  done
  [ $status = 0 ] || exit $status
fi

if [ -n "${PGO_INSTALL_DIR:-}" ]; then
  mkdir -p "$PGO_INSTALL_DIR"
  cp "$out/zword$exe" "$out/zword-mcp$exe" "$PGO_INSTALL_DIR/"
  cp "$work/training.txt" "$PGO_INSTALL_DIR/pgo-training.txt"
  version=$("$out/zword$exe" --version | head -n1)
  training=$( (sha256sum "$work/training.txt" 2>/dev/null || shasum -a 256 "$work/training.txt") | cut -d' ' -f1)
  cat > "$PGO_INSTALL_DIR/build-info.json" <<JSON
{"schema": "zword-build-info-v1", "version": "$version", "profile": "$profile", "pgo": true,
 "features": "$features", "target": "$target", "link_flags": "$linkflags", "rustc": "$(rustc -V)",
 "training_record_sha256": "$training", "built_by": "scripts/pgo-build.sh"}
JSON
  echo "installed into $PGO_INSTALL_DIR"
fi
