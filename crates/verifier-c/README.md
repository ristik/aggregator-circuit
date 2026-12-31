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

The stack probe calls warm-up and verifies the stored proof on a fresh pthread in each child process. It searches whole pages up to 512 KiB. The results only cover the measured binary and vector. The smoke tests use 512 KiB. The reproducibility check compares two independent release builds with path remapping. These results use Rust 1.101.0 and the release configuration at `6ba1184`.

| Platform | Page bytes | Smallest passing stack | Previous failed size | SHA-256 of both clean archives |
|---|---:|---:|---:|---|
| macOS arm64 | 16,384 | 32,768 | 16,384 | `a63f337477c57ba2e4ddf26d96db79926f4a15c2fcf146ed2fa0e9fb7c27b75a` |
| Ubuntu amd64 | 4,096 | 36,864 | 32,768 | `ebc454f2cb2505133c645fd1bc9a4f32af70bb106ab172df5da4defd74c5530a` |
| Ubuntu arm64 | 4,096 | 131,072 | 126,976 | `8a461f89cfd162c91b48ea7bb0517d145427090ab7cad15c7f7305a2aea100db` |

The header SHA-256 is `a475a5b35596e67a3c6a7751060f427e38d97ced50b13f0f99d0185a58b35342` on all three platforms.

The [exercise](examples/exercise.rs) prepares proofs for three shapes before timing any calls. Use one Rayon thread for comparable measurements. The optional argument runs the deterministic input loop for the specified number of seconds after seed preparation.

```sh
cargo build --locked --release -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise 1200
```

See [measurements](../../docs/measurements.md) for the offline prover and timings.
