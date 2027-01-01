# Span circuit

One proof for a whole run of consecutive changes of one shard. It replaces the plain tree proofs of these changes, and [adjacent proofs join](#public-values) by comparing public values. It is the base layer for aggregation over time and over shards. The [join](join/README.md) wraps it and combines the spans of one segment, at most 2^29 over at most 2^16 shards, into one proof. The [checkpoint program](checkpoint/README.md) runs all steps from exported rounds to a network checkpoint.

The [one-round proof](../README.md) is separate. A root node can check it for every round without any history. The span circuit needs the history state, so it is meant for provers of checkpoints. It has its own workspace because it uses a later Plonky3 (0.9.0-rc.2), KoalaBear with its quintic extension, and Poseidon2 for commitments and transcript. The application hashes remain SHA-256, exactly as in the [history checker](../crates/history/README.md).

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

A longer span can be split between any two changes that fit on their own. `fitting` searches for a large number of changes that fit the next span. One change that does not fit cannot be split here. The upper limits are 1,006 changes, 65,536 tree operations, and four Hash tables of 65,536 rows, into which whole messages are packed.

`prove` measures each tree proof against the rows that are left before it decodes it, and returns `Capacity` for too many operations. `verify` returns a panic as an error only if the final binary is built with `panic = "unwind"`. Aborts and exhausted memory are not caught.

## Measurements

On x86-64 build everything in this workspace with `RUSTFLAGS="-Ctarget-cpu=native"`, otherwise the provers use no AVX2.

Apple M5 Pro (24 GB), Rust 1.101.0, median of five runs from an empty tree on a machine in use. Proving includes filling the tables and the final check. The two columns are separate runs:

```
RAYON_NUM_THREADS=6 cargo test --release -- --ignored --nocapture measure
RAYON_NUM_THREADS=1 cargo test --release -- --ignored --nocapture measure
```

|Changes x leaves|Layout|Prove, six threads|Prove, one thread|Verify|Proof|
|---|---|---:|---:|---:|---:|
|1 x 1|2^12, 1 Hash|0.13 s|0.59 s|16 ms|0.58 MB|
|12 x 1|2^12, 1 Hash|0.13 s|0.59 s|16 ms|0.58 MB|
|100 x 1|2^14, 4 Hash|0.98 s|4.8 s|32 ms|1.23 MB|
|1 x 250|2^14, 4 Hash|0.95 s|4.9 s|32 ms|1.24 MB|
|1 x 1,000|2^16, 4 Hash|4.0 s|19.6 s|35 ms|1.28 MB|

## Tests

`cargo test` takes about one minute with four threads on the same machine.

These tests make proofs and let the verifier decide, also about wrong witnesses:

- [`spans`](src/tests/spans.rs): the checker's vectors, small profiles, changes of different sizes, 12 real changes, resumed spans, limits, all layouts and their encoding,
- [`refusals`](src/tests/refusals.rs): wrong entries, sequences, starts and messages, and inputs that `prove` returns with an error,
- [`deletion`](src/tests/deletion.rs): witnesses that are refused, and in most cases accepted once the named rules are left out by [a wrapper around the builder](src/tests/omit.rs). Some only damage a cell of a valid span: they show that a rule acts, not that a wrong span would pass without it. Three cases only check the refusal and the rule that fails.

These check rows, lookups or tables without a proof:

- [`recombine`](src/tests/recombine.rs): 600 histories made of valid parts, many of them wrong. The circuit's rows and lookups must refuse what the checker refuses,
- [`control`](src/tests/control.rs): listings of selected control columns. History has 196 kinds of rows, Hash covers row types and block flags, and Tree has 148 tapes of up to nine rows. The listing supplies the adjacency and stack behavior itself,
- [`model`](src/tests/model.rs): end states, public values and the used History and Tree rows of 16 spans equal those of a [separate model](model/spans.py) in Python. Hash tables and padding are not compared,
- [`revision1`](tests/revision1.rs): regression test for the rules shared with the one-round proof. Values agree at four pairs of rows. Bus names, weights and grouping of the lookups are not compared.
