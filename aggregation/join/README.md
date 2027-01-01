# Join

One proof of about 0.52 MB for one segment of a history: at most 2^29 wraps for one shard, and for a network the changes of up to 2^16 shards. A wrap checks one [span proof](../README.md), a join checks two proofs for adjacent spans, and a merge leaf enters the history of one shard into the list of changed shards. The result is a final object for the history of one shard, or for a checkpoint of all shards with 96 bytes per shard beside the proof. Later segments start from the verified closing checkpoint of the one before. The [specification](../../docs/join.md) defines statements, formats and checks.

**Experimental. No external audit.** The circuits use [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), which is not audited either, at the revision of [our fork](https://github.com/ristik/Plonky3-recursion/tree/unicity/join-v2) pinned in [`Cargo.toml`](Cargo.toml). The fork adds [a few corrections](../../docs/join.md#12-what-is-relied-on-in-the-library). The numerical security calculation for the whole construction is outstanding: do not derive a security level from the parameters.

## Use

`Prover` builds the five circuits and makes proofs: `wrap`, `join`, `merge_leaf` and the final objects. `resume_history` and `resume_network` check a finished object and return its proof, so that a prover can go on from it. The [checkpoint program](../checkpoint/README.md) runs all steps.

A verifier needs none of this. It loads a `Release` from the manifest and its pin, and brings the genesis and the `Anchors`, the states in which the segment starts:

- `check_history` takes the history object of one shard and returns its end `State`.
- `check_network` takes a network object and returns a `Checkpoint` with the end states of all shards. Only a successful check makes one.
- `check_chain_history` and `check_chain` do the same in the last segment of a `Schedule`. They take the closing checkpoints of the earlier segments and derive the anchors. Only `check_chain` compares the last network state with a closing state that the schedule pins. For the state of a shard at that closing, take its slot from the verified checkpoint.

An accepted object shows that every end state follows from the genesis by valid changes. It does not show that the changes were certified, that none is missing, or that the end states belong to one moment. See [meaning and limits](../../docs/join.md#13-meaning-and-limits).

## Release

[`release/unicity-join-v2.json`](release/unicity-join-v2.json) describes the five circuits. Its SHA-256 is the pin:

```
abc49706158e9ddacbc6b1d7f461c4053d6a21168f653a855ffff57f7cb89829
```

`cargo run --release -p join --bin release` builds the circuits from this source and compares them with the manifest byte for byte. With `candidate <file>` it writes the manifest of changed circuits. Any such change is a new release with a new specification ID.

## Limits

- A release accepts the three layouts of the span circuit. A change that fits none of them cannot be proven.
- The history of a shard has at most 2^29 wraps per segment. A checkpoint with `n` changed shards has at most 2^29 − `n` wraps in all, and a scheme at most 2^16 shards.
- A network object has 17 bytes, 96 for every shard of the scheme, and the proof. The prover makes one merge leaf for each changed shard. An object without a change has no proof.
- From the genesis, a verifier needs the closing checkpoint of every earlier segment, or anchors that it verified itself before.
- Proofs differ from run to run.

## Measurements

Apple M5 Pro. Medians of five runs, nine for the final check.

| Step | 8 threads | 1 thread |
| --- | ---: | ---: |
| wrap, by layout 2^12, 2^14, 2^16 | 0.49, 0.54, 0.54 s | 3.1, 3.1, 3.1 s |
| join | 0.56 s | 3.1 s |
| merge leaf | 0.52 s | 3.1 s |
| final check of a history | 11 ms | 10 ms |

A history object has about 0.52 MB. A rebuild of the release takes 5.5 seconds with eight threads and 5.3 GB. The span proofs under the wraps are not included; the span README has their cost.

## Tests

The tests need up to 10 GB, so run one at a time. With eight threads they take about three minutes after the build, which takes several minutes itself:

```
cargo test -p join -- --test-threads=1
```

- [`chain`](src/tests/chain.rs): 12 real changes of one shard, and four shards of which one is idle, from span proofs to the final checks,
- [`wrap`](src/tests/wrap.rs), [`join`](src/tests/join.rs), [`network`](src/tests/network.rs): what the prover and the final checks must refuse, beside what they must accept, and two finished proofs of one history that pass only with their own weight,
- [`segments`](src/tests/segments.rs): two segments under one release, and the transition to another release,
- [`objects`](src/tests/objects.rs): strict decoding of objects and manifest, the limits, and the rebuild of the release,
- [`operands`](src/tests/operands.rs): the fixed columns of the arithmetic tables, recomputed to the keys of the five circuits: an operand without a lookup is in no bit check and its value occurs nowhere else, and every public input is read,
- [`vectors`](src/tests/vectors.rs): all values in [`testdata/vectors`](testdata/vectors) are computed again from the objects.

The cases against a wrap stop at different stages, and each test names its stage:

- 20 changed span proofs stop when the prover replays the span proof on the host, before the circuit. Given to the circuit past that replay, each ends in a witness conflict, which does not say which rule caused it.
- Three work values that need no work (batch, opening point, lookup) are no inputs of the circuit. They stop in the replay only.
- Proofs made with one bit of query work or with 89 queries stop in the replay too. Past it, the first ends in a witness conflict, and the second has the wrong number of private inputs.
- A proof for other constraints and one whose lookup sums do not balance pass the replay and end in a witness conflict.
- Proofs of another layout are refused by their layout. Past that check they have the wrong number of public inputs.

These cases and the witness conflicts of join and merge leaf show where this prover stops, not that a finished proof would be refused. The pass over the operands checks the property named above and no other rule of a table.

[`verify_outer.py`](model/verify_outer.py) computes the outer values of the same vectors and the statement each proof must have with separate code. It checks header, lengths and place of the key of the verifier descriptions. Decoding the bodies of descriptions and proofs and verifying the proofs is left to Rust:

```
python3 model/verify_outer.py testdata/vectors
```

For a new release, `cargo test -p join write_vectors -- --ignored` writes new vectors.
