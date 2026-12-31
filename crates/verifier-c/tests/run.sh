#!/bin/sh
set -eu
mkdir -p target/c-check
python3 -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(sys.stdin)["proof"]))' \
    < testdata/integration.json > target/c-check/proof.bin
case "$(uname -s)" in
    Darwin) libs="-liconv" ;;
    Linux) libs="-ldl" ;;
    *) echo "Unsupported system" >&2; exit 1 ;;
esac
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -Icrates/verifier-c/include \
    crates/verifier-c/tests/c/check.c target/c-api/libverifier_c.a -lm $libs -o target/c-check/check
target/c-check/check target/c-check/proof.bin
target/c-check/check target/c-check/proof.bin 524288
# Go's cache does not track changes to the external archive.
CGO_ENABLED=1 go run -a crates/verifier-c/tests/go/main.go testdata/integration.json
