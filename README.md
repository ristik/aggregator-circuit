# aggregator-circuit

A custom Plonky3 circuit that compresses the consistency proof of the Unicity aggregator.

Each round the aggregator inserts a batch of new leaves into its sparse Merkle tree and proves to the root chain that nothing already recorded was changed or removed. Today that proof lists the affected tree nodes and grows with the batch. This circuit proves that the same check was carried out, with a proof whose size hardly depends on the batch.

The circuit follows the production proof format exactly (`aggregator_rsmt_v1`, RSMT v6a) and uses SHA-256 throughout. An earlier prototype with a simplified format and the Poseidon2 hash is at [ristik/rsmt-air](https://github.com/ristik/rsmt-air).

Status: the Rust workspace includes the native checker, Tree and Hash AIRs, revision-1 equal-height prover and verifier, a [C interface](crates/verifier-c/README.md), and offline proving and benchmark tools. See the [design](docs/design.md), [reference model](model/README.md) and [Mac and Ryzen measurements](docs/measurements.md).

Before deployment, [check the security report for your integration](docs/design.md#integration-and-release-checks). The circuit release can supply one calculation covering all supported revision-1 shapes. Integrators confirm that their build and accepted profiles match the reviewed release. No calculation runs per proof.

The [SP1 benchmark](benchmarks/sp1/README.md) measures one native shard proof and a recursive checkpoint. See [the trade-off between native proving and guest verification](docs/measurements.md#sp1-aggregation) before choosing the Hash table limit. These experiments leave the default prover and the deployed tree format unchanged.

For [local unequal-height benchmarks](docs/measurements.md#unequal-height-benchmarks), build the prover with `--features mixed-height` and pass `--mixed` to `bench` or `prove-file`. This mode proves and self-verifies in memory. The Rust and C verification interfaces still accept only revision 1. The pinned parameter calculation covers equal heights only.

The [history checker](crates/history/README.md) replays shard histories, checks plain consistency proofs and builds a compact network checkpoint for audits. It includes a synthetic workload generator and a read-only MongoDB exporter.

The [SP1 history program](sp1/history/README.md) proves one network checkpoint across the complete initial shard scheme. A later checkpoint can resume from the saved shard states and peaks.

The [span circuit](aggregation/README.md) proves a run of consecutive changes of one shard against the history state. It has its own workspace and leaves the one-round proof unchanged. The [join](aggregation/join/README.md) combines the span proofs of one segment, at most 2^29, into one proof for the history of a shard or a checkpoint of all shards. The [checkpoint program](aggregation/checkpoint/README.md) makes such a checkpoint from exported rounds, extends it later and checks it. The [checkpoint verifier](aggregation/verifier/README.md) is its checking side as a small crate, also for WebAssembly: it checks a checkpoint and single certificates against it. The [token audit](examples/token-audit/README.md) is an example that uses it with the published SDK. All of this is experimental and not audited.
