# aggregator-circuit

A custom Plonky3 circuit that compresses the consistency proof of the Unicity aggregator.

Each round the aggregator inserts a batch of new leaves into its sparse Merkle tree and proves to the root chain that nothing already recorded was changed or removed. Today that proof lists the affected tree nodes and grows with the batch. This circuit proves that the same check was carried out, with a proof whose size hardly depends on the batch.

The circuit follows the production proof format exactly (`aggregator_rsmt_v1`, RSMT v6a) and uses SHA-256 throughout. An earlier prototype with a simplified format and the Poseidon2 hash is at [ristik/rsmt-air](https://github.com/ristik/rsmt-air).

Status: design finished, implementation started. The design is in [docs/design.md](docs/design.md), an executable reference model in [model/](model/README.md).
