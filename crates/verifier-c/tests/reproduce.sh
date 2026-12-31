#!/bin/sh
set -eu

# Distinct target directories force independent builds. Remap the source,
# registry and output directories so the archive does not encode their paths.
mkdir -p target
base=$(mktemp -d "$PWD/target/repro.XXXXXX")
trap 'rm -rf "$base"' EXIT
for build in first second; do
    export CARGO_TARGET_DIR="$base/$build"
    export RUSTFLAGS="--remap-path-prefix=$PWD=workspace --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=$CARGO_TARGET_DIR=target"
    cargo build --locked --release -p verifier-c
    cp "$CARGO_TARGET_DIR/release/libverifier_c.a" "$base/$build.a"
done
cmp "$base/first.a" "$base/second.a"
if command -v sha256sum >/dev/null; then
    sha256sum "$base/first.a" "$base/second.a" crates/verifier-c/include/rsmt.h
else
    shasum -a 256 "$base/first.a" "$base/second.a" crates/verifier-c/include/rsmt.h
fi
