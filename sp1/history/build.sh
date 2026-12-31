#!/bin/sh
# Build the guest in SP1's pinned linux/amd64 container. The program key in
# program.hex belongs to this build. Run from the repository root.
# Usage: sh sp1/history/build.sh [ELF_NAME [EXTRA_RUSTFLAG]]
set -eu
root=$(pwd)
mkdir -p target/study
# SP1 6.10.0 build image.
export SP1_DOCKER_IMAGE=ghcr.io/succinctlabs/sp1@sha256:9363a70004271de441e863612c7aefbbc5c36f371f111cd8abb1672fa5ea99f1
flags=--remap-path-prefix=/root/program=workspace,--remap-path-prefix=/root/.cargo=cargo,-Cstrip=symbols
cd sp1/history/guest
cargo prove build --docker --no-docker-cache --workspace-directory "$root" \
    --locked --output-directory "$root/target/study" --elf-name "${1:-history.elf}" \
    --rustflags="$flags${2:+,$2}"
