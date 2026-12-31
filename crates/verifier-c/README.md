# Revision 1 C verifier

Build the static archive from the workspace root with `cargo build --locked --release -p verifier-c`. Link `target/release/libverifier_c.a` and include [rsmt.h](include/rsmt.h). The release profile uses unwinding and the target's default CPU baseline. The [C and cgo checks](tests/run.sh) show the platform link flags.

On Linux, the test script uses `objcopy` to remove the LLVM bitcode and command sections from a separate link copy for cgo. The C program links the original archive.

Check `rsmt_abi_version()` against `RSMT_ABI_V1` and call `rsmt_warm_v1()` at startup. Warm-up prepares 56 quarter-rate setups and checks a stored valid proof and a changed commitment. Call `rsmt_verify_v1` with the authenticated roots, time and signed count. Validate the signed count before converting it to an unsigned integer. Revision 1 accepts at most 2 MiB. Both root pointers must address 32 readable bytes. Use an all-zero old root and absence flag 1 for an absent root. A present all-zero digest uses flag 0.

The caller owns the buffers and keeps them alive through the synchronous call. The adapter retains no caller pointers. Concurrent callers share the immutable setups. A successful answer is status 0. Statuses 1 through 4 distinguish statement, profile, encoding and proof errors. Status 5 indicates an internal failure. Unwinding is caught, and a later call may retry. A process abort cannot return a status.

## Local checks

```sh
cargo build --locked --release -p verifier-c
sh crates/verifier-c/tests/run.sh
python3 crates/verifier-c/tests/stack.py target/c-api/check target/c-api/proof.bin
sh crates/verifier-c/tests/reproduce.sh
```

The stack probe calls warm-up and verifies the stored proof on a fresh pthread in each child process. It searches whole pages up to 512 KiB. On the M5 Pro, macOS arm64 with Rust 1.101.0, 32 KiB passed and 16 KiB failed. This is a measurement for that binary and input. The smoke tests use 512 KiB. The reproducibility check compares two independent release builds with path remapping and prints the archive and header hashes.

The [exercise](examples/exercise.rs) prepares proofs for three shapes before timing any calls. Use one Rayon thread for comparable measurements. The optional argument runs the deterministic input loop for the specified number of seconds after seed preparation.

```sh
cargo build --locked --release -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise 1200
```

See [measurements](../../docs/measurements.md) for the offline prover and timings.
