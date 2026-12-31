# History checker

This is an offline audit. It reconstructs the tree from empty, regenerates each plain consistency envelope and checks it with `native`. The output is a list commitment per shard and, for a complete shard scheme, a network checkpoint. A caller must authenticate the certificates and checkpoint separately. The checker reads the certified fields but does not validate signatures or produce a recursive proof.

## Synthetic workloads

From the repository root:

```sh
cargo build --locked --release -p history
target/release/generate mixed --seed 42 --shards 4 --rounds 100 --start 1000 > synthetic.jsonl
target/release/history --synthetic synthetic.jsonl
```

The profiles are `idle` (95% empty, one leaf otherwise), `load` (250 leaves), `burst` (1,000 leaves) and `mixed` (25% empty, otherwise one of 1, 250 or 1,000). Each works with one or four shards. The generator uses equal-length prefixes for powers of two up to 256 shards. The seed defaults to 1. Each shard gets 100 rounds by default. Override the changed batch size with `--leaves` and the percentages with `--empty`, `--repeat` and `--jump`. Repeats default to 5% and jumps to 10%. A jump advances the round by 2 to 8. Repeated records keep the round, time and batch. `--start N` builds N initial leaves per shard in additional rounds of up to 10,000 leaves so the file still replays from empty. Setup rounds count in the totals.

Both sources use JSON lines with a zero-based `position`, block `index`, `time`, hex `previous` and `root`, hex CBOR `certificate`, and `leaves` as pairs of hex state IDs and transaction hashes. Synthetic records carry `synthetic: true`, an empty certificate, the hex shard ID and total shard count. The explicit flag lets the checker use the recorded values. It rejects mixed inputs. Records must be in round order per shard. The generator writes one shard at a time.

## Database export

Use a read-only MongoDB account with `find` on `blocks` and `aggregator_records` in the selected database. The database-level `read` role suffices. No writes, index creation or extra collections are required. Set `MONGODB_URI` in the environment. From the repository root:

```sh
(cd tools/export && go run . DATABASE /path/to/rounds.jsonl)
target/release/history /path/to/rounds.jsonl
```

Use a complete, unpruned database for one standalone or BFT shard. The exporter streams finalized blocks by index with majority reads. It takes only the records for the finalized proposal, checks contiguous leaf indices and reference times, and writes one line per block. Run the same command with the same output path to resume. The exporter drops an incomplete final line and compares the last complete line with the database before appending. Use a single writer and a dedicated output file. For a fixed cut, export from a stable snapshot.

The checker compares each block index, root and reference time with its CBOR input record. It uses the shard certificate for the exact prefix. For local testing only, `--stub` allows the unsigned stub's missing previous hash and uses the stored previous block root instead. The ordinary reader requires the input record's previous hash. The checker catches missing or reordered positions and broken root links. Gaps in round numbers are legal. An omitted trailing block or an idle round omitted before export needs an independent inventory to detect.

## Encodings and checks

All integers are unsigned big-endian. A shard ID is the certificate's MSB-first bit string with its end marker, zero-padded on the right to 33 bytes. The empty prefix is `80` followed by zeros. Roots and digests are 32 bytes. A zero root represents the empty tree.

- Entry, 113 bytes: shard, round (8), previous root, root, time (8).
- Chain state, 121 bytes: shard, change count (8), last change round (8), root, cumulative leaves (8), list digest. The initial state has zero counters and root and the empty list digest.
- Network state, 40 bytes: shard count (8), network digest.
- Genesis digest: SHA-256 of `aggregator-history-v1` followed by a zero byte, network ID (2), partition ID (4), first trust-base hash, shard count (8) and the ordered initial shard IDs. The caller pins the generation and initial scheme.

In the following rules H is SHA-256 over concatenated fields. Each numeric tag is a single byte. The list stores `H(0, entry)` and joins equal-sized trees with `H(1, left, right)`. Its digest is `H(2, count, peaks)` with the count in eight bytes and peaks from left to right. Paths use a zero-based index, bottom-up siblings and the remaining peaks in order. The count determines all lengths and directions. The compact transition retains only peaks. The full list stores completed subtrees to supply paths.

The network tree commits to `H(3, chain state)` at each open prefix and `H(4, left, right)` at each branch. The network digest is `H(5, shard count, tree root)`. Construction requires a complete prefix-free set including idle shards. A network path uses bottom-up siblings and the shard bits. `NetworkPath::check_certificate` checks both layers.

A change requires exact membership. For an empty round, the preceding root must match and its round must be strictly earlier. If another change exists, its index must be consecutive and its round strictly later. Before the first change the root is zero. At the tip, this only checks compatibility with the last known root. A later round needs a subsequent checkpoint for coverage. Repeated input records add no entry. Time binds the leaf values, with no additional monotonicity rule.

The library builds with `--no-default-features` using only `alloc`. Regenerate the independent list and network vectors with `python3 model/history.py`. Run `cargo test --locked -p history` for the checker, negative cases and synthetic profiles.
