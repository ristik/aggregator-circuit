# SP1 recursion benchmark

This experiment follows one changed RSMT shard across one or more rounds. See [measurements and choice of shape](../../docs/measurements.md#sp1-aggregation) and [the batching comparison](../../docs/measurements.md#batching-rounds). Run it on the machine intended to sustain one round every 1–2 seconds.

The shard prover still runs natively. The guest runs this repository's revision-1 verifier, with SHA-256 [precompiles](https://docs.succinct.xyz/docs/sp1/optimizing-programs/precompiles). It also uses [SP1 proof aggregation](https://docs.succinct.xyz/docs/sp1/writing-programs/proof-aggregation) to verify a compressed proof of the previous checkpoint. The separate Rust workspaces isolate the guest SHA patches and the host SDK from normal builds. Local runs require no remote proving account.

## Build and run

Use the [SP1 toolchain](https://docs.succinct.xyz/docs/sp1/getting-started/install) matching the pinned SDK (6.10.0), the workspace Rust toolchain and a working `protoc`. Set `PROTOC` to the compiler's full path if needed. Start at the repository root. Keep the CPU-specific flags on the native build.

```sh
root=$PWD
mkdir -p target/study
RUSTFLAGS="-Ctarget-cpu=native" cargo build --locked --release -p prover --example study
RAYON_NUM_THREADS=18 target/release/examples/study 250 1 1/4 1 target/study/quarter.bin
RAYON_NUM_THREADS=18 target/release/examples/study 250 1 1/8 1 target/study/eighth.bin
(
  cd benchmarks/sp1/guest
  cargo prove build --locked --output-directory "$root/target/study" --elf-name rsmt.elf
)
cargo build --locked --release --manifest-path benchmarks/sp1/host/Cargo.toml
bench=benchmarks/sp1/host/target/release/rsmt-sp1-bench
"$bench" execute target/study/rsmt.elf target/study/quarter.bin target/study/eighth.bin
"$bench" recurse target/study/rsmt.elf target/study/eighth.bin
```

The example arguments are new leaves (250 or 1000), old leaves in millions (1 or 100), rate (1/2, 1/4 or 1/8), maximum Hash table count (1–4), and output path. Use 4 for the default shape selector. Each process emits one JSON timing record and a native proof after self-verification. Larger combinations can use tens of GB.

* `execute` checks each input independently by default. With `--batch B` it checks up to B consecutive proofs per guest call, starting a fresh history for each group. It reports emulator time, guest instructions, setup and verification counters, SHA compression calls and SDK gas. It creates no SP1 proofs.
* `recurse` uses the real local CPU prover. It proves and verifies an initial checkpoint under this ELF, then supplies that compressed proof and verifying key to the next invocation. It checks the guest output, times compressed proving, verifies the result, and checks its public bytes. Only a completed `verified=step` measures compressed proving. The timed interval excludes ELF setup, the initial checkpoint, diagnostic execution and final host verification. Add the separate host verification time if it is on the critical path. A long run can require substantial CPU time and RAM.
* For several consecutive steps, pass files in chain order after the ELF. The root and presence flag must match across each boundary. Separate invocations of `study` create independent alternatives. Pass several output paths to one invocation to get linked inputs. This embeds each workload in a different subtree and adds the ancestor operations to each envelope. The old-tree setting selects the sibling counts for each subtree.
* `cuda` uses the same logic with the SDK's local CUDA prover. See [Succinct's hardware requirements](https://docs.succinct.xyz/docs/sp1/generating-proofs/hardware-acceleration) for the Linux x86-64 host, NVIDIA driver, CUDA runtime and automatic GPU server download. Build and run there with the same ELF and inputs.

```sh
cargo build --locked --release --manifest-path benchmarks/sp1/host/Cargo.toml --features cuda
target/release/examples/study 250 1 1/4 1 target/study/a.bin target/study/b.bin target/study/c.bin
benchmarks/sp1/host/target/release/rsmt-sp1-bench cuda target/study/rsmt.elf \
  target/study/a.bin target/study/b.bin target/study/c.bin
```

Compare steady-state `prove_s` and `verify_s` for several consecutive steps on the target hardware. Record GPU model, device count, peak memory and software versions. The harness does one diagnostic execution before each history or combined step. Exclude that diagnostic pass when assessing a deployment that would omit it.

SP1 6.10.0 checks attached proofs individually during `execute`. The `deferred` counter counts guest requests. Before execution the host checks the number, order, program keys and SHA-256 public-value digests of the attachments against the expected predecessor and any one-round aggregates. Only a completed compressed proof enforces the match between the guest's requests and the attached proofs.

## Batching and separate aggregation

The following commands use the same four linked files. `prefixes` proves and verifies a starting checkpoint on the CPU, then reuses that proof for four diagnostic executions over prefixes of length 1–4. This isolates growth of guest work and input bytes without generating successor proofs. For complete compressed proofs, use the CUDA commands on the GPU machine or replace `cuda` with `recurse` on a CPU machine.

```sh
set -- target/study/r1.bin target/study/r2.bin target/study/r3.bin target/study/r4.bin
target/release/examples/study 250 1 1/4 1 "$@"
"$bench" prefixes target/study/rsmt.elf "$@"
"$bench" cuda target/study/rsmt.elf --batch 4 "$@"
"$bench" cuda target/study/rsmt.elf --batch 4 --split "$@"
```

* With `--batch 4`, one successor verifies the predecessor once, processes four full shard proofs in order and commits the same final state as four individual steps. The guest reuses its layout while the shape is unchanged. The last batch can be shorter.
* With `--split`, the host first produces one independent compressed SP1 aggregate per round. Each uses the same ELF and a zero-count initial state with its own old root. The history call takes one predecessor, the ordered headers and one deferred SP1 proof per header. It reconstructs the exact public state expected for each independent proof and checks it against the pinned program key. It also checks continuity and updates the history for every header. The benchmark times `aggregate` jobs serially and reports `history` separately. Independent jobs can run concurrently in a deployment.
* `raw_bytes` totals the original Plonky3 proofs. `guest_bytes` counts the bytes read from the guest input buffers. `stdin_bytes` measures the full bincode 1.3 serialization of SP1Stdin, including buffer lengths, deferred proofs and keys. Actual network protocols can have different framing and key reuse.

For an endpoint-only comparison, regenerate the four inputs at rate 1/2, then issue one proof of the same disjoint updates at the same timestamp. This comparison intentionally loses the intermediate statements and cannot replace a history proof.

```sh
target/release/examples/study 250 1 1/2 1 "$@"
target/release/examples/study 250 1 1/2 1 --endpoints 4 target/study/joint.bin
"$bench" execute target/study/rsmt.elf --batch 4 "$@" target/study/joint.bin
```

## Checking the plain transcript in the guest

The [direct guest](direct/src/main.rs) reads the plain envelope and a 77-byte statement for each round. The statement contains the old-root absence flag, both roots, the big-endian time and leaf count. The guest checks each envelope with the native verifier, checks continuity and commits the ordered statements. The host compares these bytes against the inputs. The [generator](../../crates/prover/examples/plain.rs) uses the same synthetic workloads as `study` and checks each encoded envelope before writing it.

```sh
cargo build --locked --release -p prover --example plain
target/release/examples/plain 250 1 target/study/plain.bin
target/release/examples/plain 250 1 target/study/c1.bin target/study/c2.bin target/study/c3.bin target/study/c4.bin
(
  cd benchmarks/sp1/direct
  cargo prove build --locked --output-directory "$root/target/study" --elf-name direct.elf
)
"$bench" direct target/study/direct.elf target/study/plain.bin
"$bench" direct target/study/direct.elf target/study/c1.bin target/study/c2.bin target/study/c3.bin target/study/c4.bin
```

The `direct` command runs all supplied rounds in one execution. It reports the envelope bytes, instruction counts, SHA calls, gas and elapsed time. See the [plain transcript measurements](../../docs/measurements.md#checking-the-plain-transcript-in-the-guest).

## CPU memory settings

The [local CPU trial](../../docs/measurements.md#recursive-cpu-trial) set the following environment before `recurse` to limit parallel work. The memory guard ran outside the harness. Even these settings can use over 12 GB.

```sh
export RAYON_NUM_THREADS=16 TRACE_CHUNK_SLOTS=2
export ELEMENT_THRESHOLD=134217728 HEIGHT_THRESHOLD=2097152
export SP1_WORKER_NUM_CORE_WORKERS=1 SP1_WORKER_NUM_SETUP_WORKERS=1
export SP1_WORKER_NUM_RECURSION_PROVER_WORKERS=1 SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS=1
export SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS=1 SP1_WORKER_NUM_DEFERRED_WORKERS=1
export SP1_WORKER_NUM_SPLICING_WORKERS=1 SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE=1
export SP1_WORKER_CORE_BUFFER_SIZE=1 SP1_WORKER_SPLICING_BUFFER_SIZE=1
export SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE=1 SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE=1
export SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE=1
```

## What the proof binds

The 138 public bytes bind the program key, the initial and current root, the number of verified transitions, and the complete ordered sequence of statement headers. The first 32 bytes are eight little-endian verification-key words. Each root occupies one absence flag and 32 bytes. The counter is big-endian u64. The final 32 bytes hold a domain-separated initial SHA-256 digest or SHA-256 of the previous digest followed by the new 85-byte wire header. The previous proof must match its public-value digest and key. Each accepted header binds the shape, rate, both roots, time and leaf count.

An empty input is permitted only to create a zero-transition checkpoint. A consumer must verify the SP1 proof under the pinned program key and compare the first 32 public bytes with the same key encoded as eight little-endian `hash_u32()` words. The prover supplies the initial state's key, which determines the key used for recursive checks. The consumer must also check the expected starting root, count, final root and history digest derived from authenticated headers. The benchmark host derives expectations from local files for timing. The guest accepts the three existing rates and checks their identity in the header. An integration must enforce the permitted rate and signed round data.

The guest build checks all 168 admitted equal-height shapes using `Setup::new`. It compares transcript prefixes and serialized lookup expressions to a pair of Tree and Hash templates. The program embeds those templates. Never supply them through guest input. Runtime verification still checks the shape, multiplicity bound, canonical encoding, public values and full Plonky3 batch proof. The embedded setup has a separate lifetime and cannot replace entries in the native cache.

This is a performance harness for one shard. It omits shard-set completeness, split witnesses, global-root reconstruction, round authentication, MMR updates and final SNARK wrapping. It accepts no experimental mixed-height proof. A deployable recursive protocol requires a separate integration review and security calculation as described in the [design](../../docs/design.md#integration-and-release-checks).
