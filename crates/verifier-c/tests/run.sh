#!/bin/sh
set -eu
mkdir -p target/c-api
python3 -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(sys.stdin)["proof"]))' \
    < testdata/integration.json > target/c-api/proof.bin
case "$(uname -s)" in
    Darwin)
        libs="-liconv"
        cp target/release/libverifier_c.a target/c-api/libverifier_c.a
        ;;
    Linux)
        libs="-ldl"
        # cgo rejects LTO sections even for a native static link. Keep the
        # original archive for the C caller and remove only LLVM metadata
        # from the link copy.
        objcopy --remove-section=.llvmbc --remove-section=.llvmcmd \
            target/release/libverifier_c.a target/c-api/libverifier_c.a
        ;;
    *) echo "Unsupported system" >&2; exit 1 ;;
esac
cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -Icrates/verifier-c/include \
    crates/verifier-c/tests/c/check.c target/release/libverifier_c.a -lm $libs -o target/c-api/check
target/c-api/check target/c-api/proof.bin
target/c-api/check target/c-api/proof.bin 524288
CGO_ENABLED=1 go run crates/verifier-c/tests/go/main.go testdata/integration.json
