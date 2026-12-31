# SP1 history checkpoint

The guest processes a span of plain consistency envelopes for the complete initial shard scheme. It uses [history](../../crates/history/README.md) with replay disabled. The host runs the checker over the export, rebuilds the envelopes for changed rounds and compares the resulting commitment. The program supports one sequential predecessor, including the case where a shard stays idle.

## Build and run

Use SP1 6.10.0, the workspace Rust toolchain, and `protoc`. Run from the repository root. The [build script](build.sh) remaps checkout and Cargo paths and strips symbols. The host derives the key from the ELF and compares it with [the pinned key](program.hex). CI repeats the build and comparison on Linux.

```sh
sh sp1/history/build.sh
cargo build --locked --release -p history
cargo build --locked --release --manifest-path sp1/history/host/Cargo.toml
host=sp1/history/host/target/release/sp1-history
"$host" key
target/release/generate idle --seed 42 --shards 4 --rounds 100 > target/study/idle.jsonl
"$host" prove --synthetic target/study/idle.jsonl target/study/idle.bin
"$host" check --synthetic target/study/idle.jsonl target/study/idle.bin
```

For a standalone export use the same commands without `--synthetic`. Supply the complete, stable JSON lines file from the beginning. For continuation, pass a longer export and the earlier checkpoint. The host verifies the checkpoint, checks that the saved states and peaks equal the corresponding replay prefixes, and submits the remaining changes. A continuation requires at least one change.

```sh
"$host" prove prefix.jsonl target/study/first.bin
"$host" prove --previous target/study/first.bin full.jsonl target/study/second.bin
"$host" check full.jsonl target/study/second.bin
"$host" verify "$GENESIS_DIGEST" target/study/second.bin
```

The last command takes the independently pinned 32-byte genesis digest in hex. The reference host uses the checker's zero network, partition and trust-base identifiers, initial time zero and the complete scheme from the replay. To derive the expected digest use the prescribed genesis values and the authenticated initial scheme. Use `execute` with the same input arguments as `prove` and omit the output path to measure guest work.

## Statement and storage

The 104 public bytes are the program key as eight little-endian words, the 32-byte genesis digest and the 40-byte network state. The first call checks every starting state against genesis. A continuation authenticates all peaks, builds the previous network state and requests verification of the compressed predecessor under the carried key and SHA-256 of all 104 previous bytes. The guest checks every change in input order and commits the complete final network state. The host verifies the compressed proof under the pinned program key and compares all public bytes, including the carried key and genesis digest. Only completed compressed proving enforces the deferred request against the attached proof. Execution counts the request.

The checkpoint uses bincode 1.3 with fixed-width integers. It stores the SP1 proof with public bytes, genesis inputs and ordered encoded shard states with their peaks. The host writes a temporary file in the destination directory, syncs it and renames it after verification. A separate inventory and certificate authentication are required for an audit. The proof covers transitions and the list commitments. It gives no assurance of freshness, completeness of the export or common timing across shards.

## CPU trial

The following individual runs used an M5 Pro, eight Rayon threads and the [memory settings](../../benchmarks/sp1/README.md#cpu-memory-settings) with the thread count reduced to eight. A process-tree guard stopped runs at 12,000 MiB or 540 seconds. The export had 85,625 records and 12 one-leaf changes. The first checkpoint stopped after change six. The second started in a fresh process. The single proof and the two-step run produced the same network state.

| Input | Changes | Instructions | SP1 gas | Prove s | Verify s | Peak MiB | Wall s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standalone from genesis | 12 | 552,033 | 606,419 | 40.535 | 0.025 | 7,128 | 51.88 |
| First six | 6 | 249,541 | 276,103 | 38.560 | 0.026 | 10,496 | 49.45 |
| Next six with predecessor | 6 | 1,593,169 | 1,490,943 | 50.679 | 0.027 | 9,746 | 63.19 |
| Synthetic idle, four shards | 16 | 618,997 | 677,398 | 40.429 | 0.026 | 10,063 | 50.98 |

Each compressed proof body occupied 1,272,542 bytes. The predecessor call used 1,242,920 guest instructions. Checking the saved proof on the host took another 0.025 s. The wall time includes replay, setup, execution, proving, verification and writing. The two compressed steps took 89.239 s in total. The spans and background load differed, so the difference in wall times does not isolate the cost of recursion.

## Refusals

The host tests exercise the guest directly with invalid inputs. The separate CPU trial uses a real six-change checkpoint and the full export at the paths below. The alternate guest is built with a different optimization level to give it a different key. It proves the same public bytes under that other key. The test only passes when the attempted successor fails to produce a compressed proof.

```sh
test_bin=$(cargo test --locked --release --manifest-path sp1/history/host/Cargo.toml --no-run --message-format=json | jq -r 'select(.profile.test and .executable != null) | .executable')
"$test_bin" --ignored --exact tests::guest_refusals
# Use target/study/cut.bin and target/study/full.jsonl from the six-change cut.
root=$PWD
(
  cd sp1/history/guest
  cargo prove build --locked --output-directory "$root/target/study" --elf-name other.elf \
    --rustflags="--remap-path-prefix=$root=workspace,--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo,-Cstrip=symbols,-Copt-level=2"
)
for case in missing genesis key; do
  HISTORY_CASE="$case" "$test_bin" --ignored --exact tests::deferred_refusal --nocapture
done
```
