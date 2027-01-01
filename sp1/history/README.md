# SP1 history checkpoint

The guest processes a span of plain consistency envelopes for the complete initial shard scheme. It uses [history](../../crates/history/README.md) with replay disabled. The host uses the checker’s replay to reconstruct envelopes for changed rounds and compare the resulting commitment. The program supports one sequential predecessor, including the case where a shard stays idle.

## Verify a checkpoint

You need the Rust toolchain and `protoc`. Verification requires no SP1 tools or Docker. From the repository root, run

```sh
cargo build --locked --release --manifest-path sp1/history/host/Cargo.toml
sp1/history/host/target/release/sp1-history verify \
  33aad3c0dcb70ccc065be7e0a251adb32d64e66491a102588887b7d5fbcb3c08 checkpoint.bin
```

The digest belongs to [networks/regen13.json](../../networks/regen13.json). The [genesis file guide](../../crates/history/README.md#genesis-file) explains how to reproduce its trust-base hash from the public endpoint. No checkpoint file has been published yet. The export used by `check` is private.

## Build and run

Use SP1 6.10.0, the workspace Rust toolchain, `protoc` and Docker. Run from the repository root.

### Program key

The key in [program.hex](program.hex) belongs to the guest built by the [build script](build.sh) in SP1's `linux/amd64` container image, pinned by digest, with fixed source paths and stripped symbols. CI repeats this build and compares the key. The host reads `target/study/history.elf` and refuses any other key.

A native `cargo prove build` is for development only. It gives a different key on macOS and on Linux: the SP1 toolchain ships a standard library built separately for each host, and crates with build scripts also get host-dependent identifiers, which changes the order of functions and constants in the program.

The build needs a Docker host that can run `linux/amd64` images. On an x86-64 Linux machine nothing else is needed. On Apple silicon it needs amd64 emulation, which we have not tried: the program used for the measurements below was built on an x86-64 Linux server and copied to the Mac.

For a server build of the host, set `RUSTFLAGS="-Ctarget-cpu=native"` on the host build command only.

```sh
sh sp1/history/build.sh
cargo build --locked --release -p history
cargo build --locked --release --manifest-path sp1/history/host/Cargo.toml
host=sp1/history/host/target/release/sp1-history
"$host" key
"$host" write-key
target/release/generate idle --seed 42 --shards 4 --rounds 100 > target/study/idle.jsonl
"$host" prove --synthetic target/study/idle.jsonl target/study/idle.bin
"$host" check --synthetic target/study/idle.jsonl target/study/idle.bin
```

For certificate exports use `--genesis FILE` and supply one complete JSON lines file per shard, starting from the beginning. The [genesis file](../../crates/history/README.md#genesis-file) fixes the network, partition, trust-base entry, time and shard scheme. For continuation, pass a longer export and the earlier checkpoint. The host verifies the checkpoint, checks that the saved states and peaks equal the corresponding replay prefixes, and submits the remaining changes. A continuation requires at least one change.

```sh
genesis=networks/regen13.json
"$host" genesis "$genesis"
"$host" prove --genesis "$genesis" prefix.jsonl target/study/first.bin
"$host" prove --genesis "$genesis" --previous target/study/first.bin full.jsonl target/study/second.bin
"$host" check --genesis "$genesis" full.jsonl target/study/second.bin
"$host" verify "$GENESIS_DIGEST" target/study/second.bin
```

The last command takes the independently pinned 32-byte genesis digest in hex. The reference host uses zero identifiers for synthetic inputs unless given a genesis file. Use `execute` with the same input arguments as `prove` and omit the output path to measure guest work.

The host embeds [the serialized verifying key](program.vk) and compares its eight words with the pin. You can run `verify` from any directory. The `write-key` command regenerates that file from the built guest after checking its identity. The key is bincode 1.3 with fixed-width integers.

## Statement and storage

The 104 public bytes are the program key as eight little-endian words, the 32-byte genesis digest and the 40-byte network state. The first call checks every starting state against genesis. A continuation authenticates all peaks, builds the previous network state and requests verification of the compressed predecessor under the carried key and SHA-256 of all 104 previous bytes. The guest checks every change in input order and commits the complete final network state. The host verifies the compressed proof under the pinned program key and compares all public bytes, including the carried key and genesis digest. Only completed compressed proving enforces the deferred request against the attached proof. Execution counts the guest’s `previous` label. The pinned key identifies the program that issues the request. The deferred match relies on SP1’s recursion circuits.

A checkpoint starts with the ASCII bytes `SP1-HISTORY` and a single version byte `01`. The remainder uses bincode 1.3 with fixed-width integers. It stores the SP1 proof with public bytes, genesis inputs and ordered encoded shard states with their peaks. The host writes a temporary file in the destination directory, sets mode 0644, syncs it and renames it after verification. A checkpoint alone cannot verify a wallet’s certificate. That requires certificate authentication and the corresponding membership paths. The proof covers transitions and the list commitments. It gives no assurance of freshness, completeness of the export or common timing across shards.

## Check a certificate

The wallet’s SDK authenticates the certificate and checks the token, its proof and shard route separately. A checkpoint alone cannot verify a wallet’s certificate. Use the same verified checkpoint for the session. The path provider needs the export. The wallet needs only the certificate, the path and the verified public values.

Build the history CLI with `cargo build --locked --release -p history`. The following example uses the standalone scheme and IR round 430. The provider runs the first command with the complete export for the checkpoint. For several shards, pass one export per shard and the certificate’s exact shard ID in hex, including its end marker.

```sh
history=target/release/history
genesis=networks/regen13.json
"$history" path "$genesis" 80 430 path.json rounds.jsonl
```

The wallet uses the independently pinned genesis digest and the network state printed by `verify`. The certificate file contains the raw CBOR bytes, such as the decoded hex from the export’s `certificate` field. The round is the input-record round, not the seal round.

```sh
host=sp1/history/host/target/release/sp1-history
digest=33aad3c0dcb70ccc065be7e0a251adb32d64e66491a102588887b7d5fbcb3c08
verified=$("$host" verify "$digest" checkpoint.bin) || exit 1
network=$(printf '%s\n' "$verified" | sed -n 's/^network=//p')
"$history" certificate certificate.cbor path.json "$digest" "$network"
```

The version-1 JSON path contains the genesis inputs, encoded shard state, network siblings and list witnesses. A changed round uses one entry. An unchanged round uses the adjacent entries, with the genesis root before the first change. The verifier checks the genesis digest, certificate network and partition, shard membership and the history paths. It prints `matched`, `unchanged interval`, `pending` or `conflict`. A newer IR is pending even if the root is unchanged. `conflict` has exit code 2: the path is valid and the history says something else about this round. An invalid path or a certificate that does not belong to the network, partition or shard is refused with exit code 1. See [what an outcome means](../../aggregation/verifier/README.md#what-an-outcome-means).

The history commits only changes. It cannot establish whether an earlier empty record preceded the first change. The wallet must validate the original certificate encoding and signatures. The `--synthetic` option on both history commands is for tests with a marked JSON record instead of raw CBOR.

## CPU trial

The original trials used the offline genesis with zero identifiers. The following individual runs used an M5 Pro, eight Rayon threads and the [memory settings](../../benchmarks/sp1/README.md#cpu-memory-settings) with the thread count reduced to eight. A process-tree guard stopped runs at 12,000 MiB or 540 seconds. The export had 85,625 records and 12 one-leaf changes. The first checkpoint stopped after change six. The second started in a fresh process. The single proof and the two-step run produced the same network state.

| Input | Changes | Instructions | SP1 gas | Prove s | Verify s | Peak MiB | Wall s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Standalone from genesis | 12 | 552,033 | 606,419 | 41.937 | 0.027 | 7,882 | 53.14 |
| First six | 6 | 249,541 | 276,103 | 38.155 | 0.025 | 9,930 | 49.16 |
| Next six with predecessor | 6 | 1,593,169 | 1,490,943 | 60.176 | 0.025 | 7,511 | 71.69 |
| Synthetic idle, four shards | 16 | 618,997 | 677,398 | 55.699 | 0.029 | 7,163 | 68.00 |

Each compressed proof body occupied 1,272,542 bytes. The predecessor call used 1,242,920 guest instructions. Checking the saved proof on the host took another 0.026 s. The wall time includes replay, setup, execution, proving, verification and writing. The two compressed steps took 98.331 s in total. Other work kept the load average between about 6 and 19 during these runs. The spans and background load differed, so the difference in wall times does not isolate the cost of recursion.

## Refusals

The host tests first compare the public bytes for genesis, a complete span and a three-plus-one continuation. They then exercise invalid guest inputs. The CPU trial uses two real compressed proofs of a synthetic history, at six and twelve changes. The alternate guest is built with a different optimization level to give it a different key. It proves the same public bytes under that other key. The test only passes when the attempted successor fails to produce a compressed proof.

```sh
test_bin=$(cargo test --locked --release --manifest-path sp1/history/host/Cargo.toml --no-run --message-format=json | jq -r 'select(.profile.test and .executable != null) | .executable')
"$test_bin" --ignored --exact tests::guest_refusals
target/release/generate idle --shards 1 --rounds 12 --empty 0 --repeat 0 --jump 0 > target/study/trial.jsonl
head -n 6 target/study/trial.jsonl > target/study/cut.jsonl
"$host" prove --synthetic target/study/cut.jsonl target/study/cut.bin
"$host" prove --synthetic target/study/trial.jsonl target/study/trial.bin
sh sp1/history/build.sh other.elf -Copt-level=2
for case in control states missing genesis key; do
  RUST_LOG=info HISTORY_CASE="$case" "$test_bin" --ignored --exact tests::deferred_refusal --nocapture > "target/study/$case.log" 2>&1 || exit 1
done
grep 'control=verified' target/study/control.log || exit 1
grep 'task failed with fatal error: attempted to perform base field division' target/study/states.log || exit 1
grep 'Controller: task failed: Fatal(Reduction task' target/study/states.log || exit 1
```

In the additional trial, the successor verified with the six-change predecessor. With the twelve-change proof attached to the same request, the SDK logged a division by zero and a failed reduction task (`RecursionReduce`). The final `artifact not found` message alone does not identify the cause.
