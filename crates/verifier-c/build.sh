#!/bin/sh
set -eu

# The callers use target/c-api. Only the independent builds pass a different directory.
export CARGO_TARGET_DIR="${1:-$PWD/target}"
unset RUSTFLAGS
# rustc uses the last matching prefix. Put the home directory fallback first.
separator=$(printf '\037')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home${separator}\
--remap-path-prefix=$PWD=workspace${separator}\
--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo${separator}\
--remap-path-prefix=$CARGO_TARGET_DIR=target"
cargo build --locked --release -p verifier-c

source="$CARGO_TARGET_DIR/release/libverifier_c.a"
archive="$CARGO_TARGET_DIR/c-api/libverifier_c.a"
mkdir -p "$CARGO_TARGET_DIR/c-api"
tmp=$(mktemp "$CARGO_TARGET_DIR/libverifier_c.XXXXXX")
trap 'rm -f "$tmp"' EXIT
case "$(uname -s)" in
    Darwin) cp "$source" "$tmp" ;;
    Linux)
        # Go 1.27.4 rejects the LTO metadata in the precompiled Rust standard library.
        objcopy --remove-section=.llvmbc --remove-section=.llvmcmd "$source" "$tmp"
        ;;
    *) echo "Unsupported system" >&2; exit 1 ;;
esac
if LC_ALL=C grep -aFq "$HOME/" "$tmp"; then
    echo "Home directory found in archive" >&2
    exit 1
fi
mv "$tmp" "$archive"
