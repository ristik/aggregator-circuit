# Revision 1 C verifier

Before deploying the archive, [confirm the release security report covers your integration](../../docs/design.md#integration-and-release-checks). The C interface accepts only the 56 quarter-rate, equal-height configurations. The release calculation covers them together. `rsmt_warm_v1()` prepares the verifier and runs known-answer checks. It does not calculate the security budget.

Build the static archive from the workspace root with `sh crates/verifier-c/build.sh`. Link `target/c-api/libverifier_c.a` and include [rsmt.h](include/rsmt.h). The release profile uses unwinding and the target's default CPU baseline. The [C and cgo checks](tests/run.sh) show the platform link flags.

The build script remaps source, Cargo and output paths and checks the archive for home directory paths. On Linux, Go 1.27.4 rejects the `.llvmbc` and `.llvmcmd` sections that the precompiled Rust standard library supplies for link-time optimization. The script uses `objcopy` to remove those two sections from the link copy. Both callers link that copy. Keep the archive in its own directory because cgo searches the entire library directory.

Check `rsmt_abi_version()` against `RSMT_ABI_V1` and call `rsmt_warm_v1()` at startup. Warm-up prepares 56 quarter-rate setups and checks a stored valid proof and a changed commitment. Call `rsmt_verify_v1` with the authenticated roots, time and signed count. Validate the signed count before converting it to an unsigned integer. Revision 1 accepts at most 2 MiB. Both root pointers must address 32 readable bytes. Use an all-zero old root and absence flag 1 for an absent root. A present all-zero digest uses flag 0.

The caller owns the buffers and keeps them alive through the synchronous call. The adapter retains no caller pointers. Concurrent callers share the immutable setups. A successful answer is status 0. Statuses 1 through 4 distinguish statement, profile, encoding and proof errors. Status 5 indicates an internal failure. Unwinding is caught, and a later call may retry. A process abort cannot return a status.

## Local checks

```sh
sh crates/verifier-c/build.sh
sh crates/verifier-c/tests/run.sh
python3 crates/verifier-c/tests/stack.py target/c-check/check target/c-check/proof.bin
sh crates/verifier-c/tests/reproduce.sh
```

The stack probe calls warm-up and verifies the stored proof on a fresh pthread in each child process. It searches whole pages up to 512 KiB. The results cover the measured binary and vector. The smoke tests use 512 KiB. The reproducibility check compares the tested archive byte for byte with two independent builds. The digests depend on the target and the Rust version, pinned here to 1.101.0.

| Platform | Page bytes | Stack for this test | Next smaller page | SHA-256 of the tested archive |
|---|---:|---:|---:|---|
| macOS arm64 | 16,384 | 32,768 bytes | Worker terminated at 16,384 | `a63f337477c57ba2e4ddf26d96db79926f4a15c2fcf146ed2fa0e9fb7c27b75a` |
| Ubuntu amd64 | 4,096 | 36,864 bytes | Worker terminated at 32,768 | `e8756d4cea5269cc353c0a4da9736fcbd15ffc309524bb6d1125ce45e7149210` |
| Ubuntu arm64 | 4,096 | At most 128 KiB, the system minimum | pthread rejected 126,976 | `7d0b5784a5ab0f802d83043d00b7321e12d3e4ba2e9f9339289979632315cb8c` |

The header SHA-256 is `a475a5b35596e67a3c6a7751060f427e38d97ced50b13f0f99d0185a58b35342` on all three platforms.

The [exercise](examples/exercise.rs) times three large shapes when called without arguments. With a duration in seconds it prepares four 512-row proofs with one to four Hash tables and the 250 / 1 M proof. The deterministic loop uses seed 42. It records the current case in a temporary file before each call and removes the file after success. Use one Rayon thread for comparable measurements.

The example calls the C export from Rust with the prover's parallel feature enabled. The C and Go callers test the linked archive separately. The mutations exercise decoding, transcript checks, Merkle paths and FRI. A change to the transcript usually fails the 12-bit proof of work. The prover's `mismatched_witnesses_are_refused` test covers constraint and bus checks through the Rust verifier.

```sh
cargo build --locked --release -p verifier-c --example exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise
RAYON_NUM_THREADS=1 target/release/examples/exercise 1200
```

See [measurements](../../docs/measurements.md) for the offline prover and timings.
