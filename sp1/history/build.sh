#!/bin/sh
set -eu
root=$(pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}
mkdir -p target/study
cd sp1/history/guest
cargo prove build --locked --output-directory "$root/target/study" --elf-name history.elf \
    --rustflags="--remap-path-prefix=$root=workspace,--remap-path-prefix=$cargo_home=cargo,-Cstrip=symbols"
