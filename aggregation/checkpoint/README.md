# Checkpoint program

Makes one network checkpoint from exported rounds, extends it later with the new rounds, and checks it. It does the job of the [SP1 history program](../../sp1/history/README.md) with the [span proofs](../README.md) and the [join](../join/README.md) of this workspace. It runs on the CPU.

**Experimental. No external audit.** The security calculation for the whole construction is outstanding. What an accepted checkpoint means, and what it does not show, is in [meaning and limits](../../docs/join.md#13-meaning-and-limits).

## Use

From the repository root:

```sh
cargo build --locked --release --manifest-path aggregation/Cargo.toml -p checkpoint
checkpoint=aggregation/target/release/checkpoint
"$checkpoint" prove --genesis networks/regen13.json --work work rounds.jsonl network.bin
"$checkpoint" check --genesis networks/regen13.json network.bin
"$checkpoint" certificate --genesis networks/regen13.json network.bin certificate.cbor path.json
```

On x86-64 processors set `RUSTFLAGS="-Ctarget-cpu=native"` for the build. Without it the program uses no AVX2 and proves several times slower, with the same results. A program built this way runs only on processors with the same features. Arm builds need no setting.

`prove` takes the [genesis file](../../crates/history/README.md#genesis-file), a working directory and one complete [export](../../crates/history/README.md#database-export) for each shard, in any order, also for idle shards. The last argument is the object to write. It must not lie in the working directory, whatever its name; the program refuses that before it proves anything. For a later checkpoint run the same command with the longer exports and the same working directory. Exports always start at the first round: the tree proofs of new changes need the earlier leaves. Replaying is fast, and only changes after the kept ones are proven. `--synthetic` takes one file of the checker's generator instead, as in the [history checker](../../crates/history/README.md#synthetic-workloads).

`check` needs the genesis file and the object. The release is part of the program: the manifest `unicity-join-v2` with the pin `abc49706158e9ddacbc6b1d7f461c4053d6a21168f653a855ffff57f7cb89829`. Obtain the genesis file independently, or compare the printed genesis digest with one you trust.

`certificate` checks the object in the same way and then one raw certificate with its path. The [verifier](../verifier/README.md) has the outcomes, the exit codes and the same two checks as WebAssembly.

`prove` and `check` print the end state of every shard, the genesis digest and the network state, in the same lines as the history checker (`state=`, `genesis=`, `network=`). A refusal goes to standard error with exit code 1. `certificate` ends with exit code 2 if the certificate conflicts with the checkpoint.

## How it works

1. The history checker's replay checks the exports and rebuilds the tree proof of every change.
2. The changes of a shard after its kept state are cut into spans. A binary search finds a long span that fits one span proof, so there are few proofs to wrap and join. It can miss a still longer one, which would only cost some time. A single change that fits no layout is refused.
3. Each span is proven and wrapped, and joined to the right of the shard's history.
4. Each changed shard gets a merge leaf, joined to the right of the list of changed shards. Idle shards need no proof, and a network without a change gives an object without one.
5. The object passes the same check as in `check` and must have the end states and the network state of the replay. Only then it is written.

**Order of the joins.** Always from left to right, one new piece at a time. An extension has to do this anyway, because it adds to a proof of everything before. With the same order in the first run, a first run is an extension of nothing, and going on after a stop is an extension too. There is one file for each shard, and it is always a complete history up to some change. A balanced tree would need as many joins, and the pieces of an unfinished one would have to be kept and matched with their places.

The list of changed shards is made again for every new checkpoint, because its entries contain the end states: a merge leaf for each shard that ever changed and a join for each but the first.

## Working directory

| File | Content |
|---|---|
| `<shard>.history` | The history of a changed shard so far: end state, weight and proof, as the [history object](../../docs/join.md#7-final-objects) `UJH` |
| `network.part` | The list of changed shards so far, as the network object `UJN` of a network in which the other shards are still at the genesis |

Every file is written under a temporary name and renamed. After a stop the same command goes on from these files. Lost are at most the spans in work, or one merge leaf with its join. The peaks of a shard's list are not stored, since the replay yields them.

The files are input and not trusted:

- Each file must pass the final check for its object, under this genesis and release. Otherwise the program names the file and stops.
- The state of a history must be the state of the replay after the same number of changes. Otherwise the program names the shard and stops.
- A valid list is used only if it is the beginning of the list to make: the first changed shards with their present end states and the weight of their kept histories, one more for each merge leaf. Any other valid list is replaced without a message, for example that of an earlier checkpoint.

The program repairs nothing: remove a refused file to prove its content again. A lock on the directory keeps a second run out.

## Limits

- One segment from the genesis, with at most 2^29 wraps and merge leaves. The program refuses a checkpoint beyond that before it proves anything, and it makes no second segment.
- All changes and their tree proofs are held in memory.
- `--jobs N` proves up to `N` spans at the same time, 1 if not given. One span proof already spreads over the cores, and each needs several GB. On the machine below more than one brought little or nothing.

## Measurements

Apple M5 Pro with 18 cores and 24 GB, in use by others, one run each. Wall and CPU time of the whole command, from reading the exports to the written object. Peak memory is the larger of resident size and footprint as macOS reports them. Building the circuits takes 3.5 to 4 s of each run.

| Input | Changes | Leaves | Spans | Wall | CPU | Peak memory |
|---|---:|---:|---:|---:|---:|---:|
| Public testnet, 85,625 rounds | 12 | 12 | 1 | 5.1 s | 49 s | 5.4 GB |
| The same, up to change 6 | 6 | 6 | 1 | 4.3 s | 49 s | 5.4 GB |
| Extension to all 12 | 6 | 6 | 1 | 5.3 s | 54 s | 5.4 GB |
| Synthetic, four shards, one leaf per change | 4,000 | 4,000 | 12 | 32.8 s | 441 s | 9.3 GB |
| The same with `--jobs 2` | 4,000 | 4,000 | 12 | 31.6 s | 451 s | 10.2 GB |
| The same with `--jobs 3` | 4,000 | 4,000 | 12 | 38.8 s | 510 s | 13.8 GB |
| Synthetic, four shards, batches of 1, 250 and 1,000 leaves | 10 | 4,753 | 5 | 13.6 s | 178 s | 9.3 GB |

AMD Ryzen 5 3600, six cores with twelve threads and 62 GB, beside a small test network, one run each, built for the processor. Building the circuits takes about 13 s of each run.

| Input | Changes | Spans | Wall | CPU | Peak memory |
|---|---:|---:|---:|---:|---:|
| Public testnet, 85,625 rounds | 12 | 1 | 16.5 s | 96 s | 4.4 GB |
| Synthetic, four shards | 4,000 | 12 | 107 s | 826 s | 5.7 GB |
| Synthetic, one shard, 250 leaves in each change | 80 | 37 | 284 s | 2,282 s | 5.7 GB |
| The same with `--jobs 2` | 80 | 37 | 268 s | 2,282 s | 9.3 GB |

The run with 20,000 leaves makes about 70 insertions per second, 75 with two jobs. The synthetic histories start from an empty tree, and a large tree costs more for each insertion. Built without the processor setting, the testnet history took 49 s. The file for the 80 changes is from `generate load --seed 7 --rounds 80 --repeat 0`.

An object with one or four shards has about 0.52 MB, and `check` takes about 10 ms. For the testnet history, the single run, the run in two parts and the history checker give the same network state. The stored file of an earlier checkpoint of the SP1 program contains the same state bytes; its proof was not checked again. The synthetic files are from `generate idle --shards 4 --rounds 1000 --empty 0 --repeat 0` and `generate mixed --shards 4 --rounds 3 --seed 5`.

## Tests

`cargo test --release -p checkpoint -- --test-threads=1` runs the program beside the history checker on generated files and needs about 10 GB: four shards of which one is idle, a kill after the first history and another within the list, an extension, lists that do not fit, a network without changes, and refusals. A refused case must give the expected reason with exit code 1, which a panic does not have.
