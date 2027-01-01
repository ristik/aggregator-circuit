# Checkpoint verifier

The checking side of a [network checkpoint](../checkpoint/README.md), as one small crate with two functions:

1. `verify_checkpoint`: genesis and object to a verified checkpoint, or a refusal.
2. `check_certificate`: a verified checkpoint, a raw certificate and its path file to `matched`, `unchanged interval`, `pending` or `conflict`, or a refusal. It takes the checkpoint that the first function returned, not a digest.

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

The certificate file holds the raw CBOR bytes. The path file comes from someone who has the export, see [Check a certificate](../../sp1/history/README.md#check-a-certificate). `certificate` checks the object first and then prints the outcome. The exit codes:

- 0: `matched`, `unchanged interval` or `pending`.
- 1: a refusal, with the reason on standard error.
- 2: `conflict`.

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
checkpoint.checkCertificate(certificate, path); // "matched", "unchanged interval", "pending" or "conflict"
```

A refusal is a `Refused` error with the reason. `conflict` is a result and no error. An input that is not a `Uint8Array` (Node's `Buffer` is one) is a `TypeError`. Any other error, such as a WebAssembly trap, is a failure of the verifier and no result; after it the checkpoint object refuses every call, so verify the checkpoint again. Every input is copied into the memory of the module as a whole, so bound the size of files from others before the call.

On an Apple M5 Pro with Node 26 the file has 2.0 MB, 0.46 MB with gzip, and `verifyCheckpoint` takes about 18 ms for the public testnet object of 0.52 MB, 34 ms the first time. The program takes about 10 ms for the same check.

## What an outcome means

The path is checked first, without the certificate: its genesis, its shard state against the checkpoint, and its entries against the list of that state. What a valid path shows about a round is then compared with the certificate.

- `matched`: the certificate's round, previous root, root and time are a change in the checkpoint's history of its shard.
- `unchanged interval`: the certificate left the root unchanged, and the history has this root between two neighbouring changes around the round, or the empty root before the first change. The history has no entry for such a round, so nothing is said about the time in the certificate.
- `pending`: the round is after the last change in the checkpoint. Only a later checkpoint can cover it. Any valid path of the shard shows this, whatever entries it has.
- `conflict`: the path is valid, and the history says something else about this round: another change, a change where the certificate has none, none where it has one, or another root.
- A refusal says nothing about the certificate's place in the history. If the reason begins with `invalid path: `, the path is damaged, belongs to another shard, or, for a round up to the last change, is not about that round. Another path is needed. Other reasons are a malformed certificate, such as a null or empty root after the first change, one of another network, partition or shard, and round 0, after which the history starts.

**What a conflict shows, and what not.** The verified history and this certificate cannot both be the history of the shard. It means nothing until the certificate's signatures are checked, because anybody can write a certificate that differs. It does not say which side is right: a checkpoint carries no signatures, and anybody can prove some valid history from the genesis. So it is no proof of misconduct. Compare the certificate with the certified record of the same round from the export.

The certificate's network, partition and shard must be those of the path and the checkpoint. Its other fields (epoch, summary value, block hash, fees, hash of executed transactions, everything outside the input record) are not in the history and **not compared**. The verifier does not check signatures either. Authenticate the certificate first, as the SDK does when it verifies a token.

Only checkpoints of the first segment are supported, which are the ones the program makes.

## Tests

```sh
cargo build --locked --release -p history
cargo build --locked --release --manifest-path aggregation/Cargo.toml -p checkpoint
node --test aggregation/verifier/tests/compare.test.mjs
```

The test needs the WebAssembly file too. It makes a history of 19 changes with unsigned certificates, proves its checkpoint, and gives the same inputs to the program and to the WebAssembly file. Both must give the expected outcome or refuse for the expected reason. It also covers inputs of a wrong type, a trap, and two checkpoints used in turn. `HISTORY=DIRECTORY` runs it on another history of one shard, given as `genesis.json`, `rounds.jsonl` and `network.bin`. The shard schemes of the test have one shard; paths in a network of four are covered by the tests of the history checker.
