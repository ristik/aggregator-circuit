#!/bin/sh
set -eu

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
unset RUSTFLAGS
# rustc uses the last matching prefix. Keep the specific paths ahead of the
# home directory fallback when matching registry and build paths.
separator=$(printf '\037')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=home${separator}--remap-path-prefix=$PWD=workspace${separator}--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo${separator}--remap-path-prefix=$CARGO_TARGET_DIR=target"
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
