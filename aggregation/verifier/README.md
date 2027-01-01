# Checkpoint verifier

The checking side of a [network checkpoint](../checkpoint/README.md), as one small crate with two functions:

1. `verify_checkpoint`: genesis and object to a verified checkpoint, or a refusal.
2. `check_certificate`: a verified checkpoint, a raw certificate and its path file to `matched`, `unchanged interval` or `pending`, or a refusal. It takes the checkpoint that the first function returned, not a digest.

It is an audit tool for people who want to check the history themselves. No wallet needs it to accept a token, and a checkpoint is no trust reference for ordinary transactions.

**Experimental. No external audit.** The security calculation for the whole construction is outstanding. What an accepted checkpoint means, and what it does not show, is in [meaning and limits](../../docs/join.md#13-meaning-and-limits).

The checks are those of [`join`](../join/README.md) and of the [history library](../../crates/history/README.md). This crate only brings them together.

## Command line

The two functions are commands of the [checkpoint program](../checkpoint/README.md#use):

```sh
checkpoint=aggregation/target/release/checkpoint
"$checkpoint" check --genesis networks/regen13.json network.bin
"$checkpoint" certificate --genesis networks/regen13.json network.bin certificate.cbor path.json
```

The certificate file holds the raw CBOR bytes. The path file comes from someone who has the export, see [Check a certificate](../../sp1/history/README.md#check-a-certificate). `certificate` checks the object first and then prints the outcome. A refusal goes to standard error with exit code 1.

## WebAssembly

```sh
rustup target add wasm32-unknown-unknown
cd aggregation
cargo rustc --locked --profile wasm -p checkpoint-verifier --crate-type cdylib --target wasm32-unknown-unknown
```

The file is `aggregation/target/wasm32-unknown-unknown/wasm/checkpoint_verifier.wasm`. It imports nothing and uses one thread. [`verifier.js`](verifier.js) is the interface for browsers and Node:

```js
const module = await WebAssembly.compileStreaming(fetch("checkpoint_verifier.wasm"));
const checkpoint = await verifyCheckpoint(module, genesis, object); // the bytes of both files
checkpoint.checkCertificate(certificate, path); // "matched", "unchanged interval" or "pending"
```

A refusal is a `Refused` error with the reason. Any other error, such as a WebAssembly trap, is a failure of the verifier and no result.

On an Apple M5 Pro with Node 26 the file has 2.0 MB, 0.46 MB with gzip, and `verifyCheckpoint` takes about 18 ms for the public testnet object of 0.52 MB, 34 ms the first time. The program takes about 10 ms for the same check.

## What an outcome means

- `matched`: the certificate's round, previous root, root and time are a change in the checkpoint's history of its shard.
- `unchanged interval`: the certificate left the root unchanged, and the history has this root between two neighbouring changes around the round, or the empty root before the first change. The history has no entry for such a round, so nothing is said about the time in the certificate.
- `pending`: the round is after the last change in the checkpoint. Only a later checkpoint can cover it.
- A refusal says that these inputs do not fit together. A damaged path gives the same refusal as a contradiction, so get a valid path before concluding anything.

The certificate's network, partition and shard must be those of the path and the checkpoint. Its other fields (epoch, summary value, block hash, fees, hash of executed transactions, everything outside the input record) are not in the history and **not compared**. The verifier does not check signatures either. Authenticate the certificate first, as the SDK does when it verifies a token.

Only checkpoints of the first segment are supported, which are the ones the program makes.

## Tests

```sh
cargo build --locked --release -p history
cargo build --locked --release --manifest-path aggregation/Cargo.toml -p checkpoint
node --test aggregation/verifier/tests/compare.test.mjs
```

The test needs the WebAssembly file too. It makes a history of 19 changes with unsigned certificates, proves its checkpoint, and gives the same inputs to the program and to the WebAssembly file. Both must give the expected outcome or refuse for the expected reason. `HISTORY=DIRECTORY` runs it on another history of one shard, given as `genesis.json`, `rounds.jsonl` and `network.bin`. The shard schemes of the test have one shard; paths in a network of four are covered by the tests of the history checker.
