# Join

One proof of about 0.52 MB for a history of any length. A wrap checks one [span proof](../README.md), a join checks two proofs for adjacent spans, and a merge leaf enters the history of one shard into the list of changed shards. The result is a final object for the history of one shard or for a checkpoint of the whole network. The [specification](../../docs/join.md) defines statements, formats and checks.

**Experimental. No external audit.** The circuits use [Plonky3-recursion](https://github.com/Plonky3/Plonky3-recursion), which is not audited either, at the revision of [our fork](https://github.com/ristik/Plonky3-recursion/tree/unicity/join-v2) pinned in [`Cargo.toml`](Cargo.toml). The fork adds [a few corrections](../../docs/join.md#12-what-is-relied-on-in-the-library). The numerical security calculation for the whole construction is outstanding: do not derive a security level from the parameters.

## Use

`Prover` builds the five circuits and makes proofs: `wrap`, `join`, `merge_leaf` and the final objects. A verifier needs none of this. It loads a `Release` from the manifest and its pin and calls `check_history` or `check_network`, or `check_chain` for several segments. It brings the genesis and, for several segments, the schedule. An object names only end states, and a verified `Checkpoint` can be made only by a successful check.

An accepted object shows that every end state follows from the genesis by valid changes. It does not show that the changes were certified, that none is missing, or that the end states belong to one moment. See [meaning and limits](../../docs/join.md#13-meaning-and-limits).

## Release

[`release/unicity-join-v2.json`](release/unicity-join-v2.json) describes the five circuits. Its SHA-256 is the pin:

```
abc49706158e9ddacbc6b1d7f461c4053d6a21168f653a855ffff57f7cb89829
```

`cargo run --release -p join --bin release` builds the circuits from this source and compares them with the manifest byte for byte. With `candidate <file>` it writes the manifest of changed circuits. Any such change is a new release with a new specification ID.

## Limits

- A release accepts the three layouts of the span circuit. A change that fits none of them cannot be proven.
- One object covers at most 2^29 wraps in a segment and a scheme of at most 2^16 shards.
- All shards of a checkpoint have to be in the object, with 96 bytes each. The prover makes one merge leaf for each changed shard.
- Proofs differ from run to run.

## Measurements

Apple M5 Pro with other jobs running, so the times are upper estimates. Medians of five runs, nine for the final check.

| Step | 8 threads | 1 thread |
| --- | ---: | ---: |
| wrap, by layout 2^12, 2^14, 2^16 | 0.66, 0.77, 0.76 s | 4.8, 5.9, 4.9 s |
| join | 0.81 s | 4.8 s |
| merge leaf | 0.75 s | 4.5 s |
| final check of a history | 15 ms | 14 ms |

A history object has about 0.52 MB. A rebuild of the release takes 9 seconds with eight threads and 4.5 GB. The span proofs under the wraps are not included; the span README has their cost.

## Tests

The tests need up to 10 GB, so run one at a time. With eight threads they take about four minutes after the build, which takes several minutes itself:

```
cargo test -p join -- --test-threads=1
```

- [`chain`](src/tests/chain.rs): 12 real changes of one shard, and four shards of which one is idle, from span proofs to the final checks,
- [`wrap`](src/tests/wrap.rs), [`join`](src/tests/join.rs), [`network`](src/tests/network.rs): what the circuits and the final checks must refuse, beside what they must accept,
- [`segments`](src/tests/segments.rs): two segments under one release, and the transition to another release,
- [`objects`](src/tests/objects.rs): strict decoding of objects and manifest, the limits, and the rebuild of the release,
- [`operands`](src/tests/operands.rs): every operand in the arithmetic table of the five circuits is tied to its value,
- [`vectors`](src/tests/vectors.rs): all values in [`testdata/vectors`](testdata/vectors) are computed again from the objects.

Most refusals inside a circuit stop the prover before there is a proof. They show that the circuit has the rule, and not separately that a finished proof would be refused.

[`verify_outer.py`](model/verify_outer.py) checks the same vectors with separate code, everything except the proofs themselves:

```
python3 model/verify_outer.py testdata/vectors
```

For a new release, `cargo test -p join write_vectors -- --ignored` writes new vectors.
