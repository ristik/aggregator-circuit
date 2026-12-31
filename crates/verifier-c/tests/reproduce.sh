#!/bin/sh
set -eu

# Compare two independent builds with the archive linked by the callers.
mkdir -p target
base=$(mktemp -d "$PWD/target/repro.XXXXXX")
trap 'rm -rf "$base"' EXIT
for build in first second; do
    CARGO_TARGET_DIR="$base/$build" sh crates/verifier-c/build.sh
    cmp target/c-api/libverifier_c.a "$base/$build/c-api/libverifier_c.a"
done
if command -v sha256sum >/dev/null; then
    sha256sum target/c-api/libverifier_c.a crates/verifier-c/include/rsmt.h
else
    shasum -a 256 target/c-api/libverifier_c.a crates/verifier-c/include/rsmt.h
fi
