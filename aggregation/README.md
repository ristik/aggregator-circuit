# Span circuit

One proof for a whole run of consecutive changes of one shard. It replaces the plain tree proofs of these changes, and [adjacent proofs join](#public-values) by comparing public values. It is the base layer for aggregation over time and over shards. The wrapping circuit is not part of this directory.

The [one-round proof](../README.md) is separate. A root node checks it for every round and needs no history for that. The span circuit needs the history state, so it is meant for provers of checkpoints. It has its own workspace because it uses a later Plonky3 (0.9.0-rc.2), KoalaBear with its quintic extension, and Poseidon2 for commitments and transcript. The application hashes remain SHA-256, exactly as in the [history checker](../crates/history/README.md).

## Statement

`verify(proof, start, end)` accepts two [states](../crates/history/src/lib.rs) of one shard if at least one change leads from `start` to `end`, and every change follows the checker's rules:

- rounds increase, times do not decrease and lie in 2^16..2^32, and every change links to the previous root and has a new, nonzero one,
- a tree proof shows that 1 or more leaves were inserted at time `time`, all with keys under the shard, and that nothing else changed,
- the entry is appended to the shard's list, and the counts of changes and leaves grow accordingly.

`prove` takes the start state, the peaks of its list, and the entries with their plain tree proofs. It derives the leaf counts and the end state, and returns an error for a span that is invalid or does not fit. It checks its own proof before returning it.

### What the proof does not show

- **That the start is genuine.** A start with count 0 is fixed to round 0, no root, no leaves and the empty list, but its time is free. For count 0 the parent compares elements 0..43 with the encoded genesis state, including its time. A start with count above 0 must be the end of an accepted earlier span. The proof does not compare its time with the genesis time and does not show that such a state was ever reached.
- That the changes were certified, that the span is complete up to some round, or anything about empty rounds. There is no proof for an empty span.

**The security budget of this profile is under review.** The parameters are in [`proof.rs`](src/proof.rs). Do not derive a security level from this README.

## Public values

75 field elements. Take the 129-byte encodings A and B of the two states, split `A || B[33..129]` into big-endian triples, and make each triple one element below 2^24.

|Elements|Meaning|
|---|---|
|0..11|Shard ID, 33 bytes with end bit and zero padding|
|11..43|Start state: count, round, time, root, leaves, list digest|
|43..75|End state, the same fields|

Two proofs join if elements 0..11 are equal and 43..75 of the left one equal 11..43 of the right one. The Tree table has no public values. Hash table `j` has the constant `j * 2^24`. A wrapping circuit has to fix these constants and the admitted layouts.

## Tables

|Table|Columns|Rows used|
|---|---:|---|
|[History](src/air.rs)|293|65 for each change, plus 130|
|[Tree](src/tree_air/mod.rs)|267|One for each tree operation|
|[Hash](src/hash_air/air.rs)|498|17 for each SHA-256 block, plus one or two for each message|

History opens the list of peaks, takes one pass of 65 rows for each change and closes the list. Tree holds the tapes of all changes one after the other, with the rules of the one-round proof within each. Hash also has those rules, extended by messages of any length for the list. All tables have the same height, and the prover takes the first layout that fits:

|Height|Hash tables|For example|
|---|---:|---|
|2^12|1|12 changes with one leaf each|
|2^14|4|100 changes with one leaf each, or 250 leaves in one change|
|2^16|4|1,000 leaves in one change|

Split a longer span at any change.

## Measurements

Apple M5 Pro (24 GB), Rust 1.101.0, median of five runs from an empty tree on a machine in use. Proving includes filling the tables and the final check. Reproduce with `cargo test --release -- --ignored --nocapture measure`.

|Changes x leaves|Layout|Prove, six threads|Prove, one thread|Verify|Proof|
|---|---|---:|---:|---:|---:|
|1 x 1|2^12, 1 Hash|0.13 s|0.59 s|16 ms|0.58 MB|
|12 x 1|2^12, 1 Hash|0.13 s|0.59 s|16 ms|0.58 MB|
|100 x 1|2^14, 4 Hash|0.98 s|4.8 s|32 ms|1.23 MB|
|1 x 250|2^14, 4 Hash|0.95 s|4.9 s|32 ms|1.24 MB|
|1 x 1,000|2^16, 4 Hash|4.0 s|19.6 s|35 ms|1.28 MB|

## Tests

`cargo test` takes about one minute with four threads on the same machine. The tests submit wrong witnesses to the prover and let the verifier decide:

- [`spans`](src/tests/spans.rs): the checker's vectors, small profiles, 12 real changes, resumed spans, limits, all layouts and their encoding,
- [`refusals`](src/tests/refusals.rs): wrong entries, sequences, starts and messages,
- [`deletion`](src/tests/deletion.rs): cases that are refused, and accepted once the named rules are left out by [a wrapper around the builder](src/tests/omit.rs). Some only damage a cell of a valid span: they show that a rule acts, not that a wrong span would pass without it,
- [`recombine`](src/tests/recombine.rs): wrong histories made of valid parts. The checker is the judge,
- [`control`](src/tests/control.rs): exhaustive listings of the row sequences that the control rules allow,
- [`model`](src/tests/model.rs): History and Tree tables equal to those of a [separate model](model/spans.py) in Python. It does not cover the Hash tables,
- [`revision1`](tests/revision1.rs): the rules shared with the one-round proof are the same.
