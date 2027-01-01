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
target/release/history genesis networks/regen13.json
target/release/history --genesis networks/regen13.json /path/to/rounds.jsonl
```

Use a complete, unpruned database for one standalone or BFT shard. The exporter reads the latest finalized index at startup and streams finalized blocks up to that index with majority reads. It selects records for the finalized proposal, checks leaf indices and reference times, and refuses a changed root without leaves. Use a single writer and a dedicated output file. Run the same command with the same path to resume. A nonempty file must start with the exact header `{"format":"aggregator-history-v2"}` and a newline. Only then can the exporter discard an incomplete final line. It compares the last complete block with the database before appending. Use a stable snapshot for a fixed cut across runs.

The checker compares each block index, previous root, root and reference time with its CBOR input record. With `--genesis FILE` it checks the seal network and Unicity Tree certificate partition on every record. Pass one complete export per shard, in any file order. Each file starts at position zero and must contain exactly one shard. The checker requires the entire ordered scheme, including idle shards. For a local partial replay, `--scheme 40,c0` supplies the two prefixes. The legacy offline mode uses zero network, partition and trust-base identifiers. Use an explicit genesis for a network checkpoint.

### Genesis file

The JSON fields are `network` (u16), `partition` (u32), `trust_base` (32 bytes in hex), `time` (initial u64) and `shards` (ordered hex IDs with end markers). The initial round and root are zero. The [public testnet file](../../networks/regen13.json) uses network 3, partition 7, time zero and shard `80`. Its digest is `33aad3c0dcb70ccc065be7e0a251adb32d64e66491a102588887b7d5fbcb3c08`.

The first trust-base hash is the version-2 genesis entry's `EntryID`, the value pinned as `GenesisEntryID` in bft-core. It is SHA-256 of the deterministic, tagged CBOR returned by `RootTrustBaseV2.SigBytes()`, with the signature field encoded as null. The signatures themselves are excluded. To reproduce it, fetch [epoch one](https://pos.staging.unicity.network/api/v1/trustbases?from=1&to=1), decode the page with bft-go-base's `types.DecodeTrustBaseResponse(data, types.TrustBasePageLimits)`, and call `EntryID()` on the first entry. Check that the network is 3, the page starts and ends at epoch 1 and the result matches `EndEntryID`. Compare the network and partition with the seal and Unicity Tree certificate of the export. Independently authenticate the trust-base pin before relying on it.

The public `certificate_root` function maps a 32-byte zero digest to the empty tree. CBOR null and empty byte strings are allowed only on the initial record and its repeats. For local tests, `--stub` also permits the unsigned stub's missing previous hash and uses the stored previous block root instead. The checker reports each shard's first and last rounds and skipped round numbers. Gaps are legal. Detecting a missing trailing block or an idle round omitted before export requires an independent inventory.

## Encodings and checks

All integers are unsigned big-endian. A shard ID is the certificate's MSB-first bit string with its end marker, zero-padded on the right to 33 bytes. The empty prefix is `80` followed by zeros. Roots and digests are 32 bytes. A zero root represents the empty tree.

- Entry, 113 bytes: shard, round (8), previous root, root, time (8).
- Chain state, 129 bytes: shard, change count (8), last change round (8), last change time (8), root, cumulative leaves (8), list digest. `Genesis::start` derives the initial state with zero counters and the empty list digest.
- Network state, 40 bytes: shard count (8), network digest.
- Genesis digest: SHA-256 of `aggregator-history-v2` followed by a zero byte, network ID (2), partition ID (4), first trust-base hash, shard count (8), ordered initial shard IDs, initial round (8), initial time (8) and initial root. `Genesis::new` requires round zero, a common empty root and the complete, ordered, prefix-free set.

In the following rules H is SHA-256 over concatenated fields. Each numeric tag is a single byte. The list stores `H(0, entry)` and joins equal-sized trees with `H(1, left, right)`. Its digest is `H(2, count, peaks)` with the count in eight bytes and peaks from left to right. Paths use a zero-based index, bottom-up siblings and the remaining peaks in order. The count determines all lengths and directions. The compact transition retains only peaks. The full list stores completed subtrees to supply paths.

Call `advance` for each change. It requires strictly increasing rounds, nondecreasing change times, a continuous root and a nonempty native envelope within the common profile. Every key must belong to the shard. The profile uses 32-byte transaction hashes and opened values, 1 to 2²⁰ leaves and times from 2¹⁶ through 2³²−1. The total is checked for overflow. `Chain::state` computes the digest on demand. Save the encoded state and `Chain::peaks` in order. `Chain::resume` checks the saved count and digest against those peaks. An empty list requires the exact genesis state.

The network tree commits to `H(3, chain state)` at each open prefix and `H(4, left, right)` at each branch. The network digest is `H(5, shard count, tree root)`. `Network::new` requires exactly the genesis shards, each once, including idle shards. A network path uses bottom-up siblings and the shard bits. `input::Proof::verify` checks both layers of a path file.

## What a verifier must compare

See [Check a certificate](../../sp1/history/README.md#check-a-certificate) for the `history path` and `history certificate` commands and the network state printed by the checkpoint verifier.

Authenticate the certificate, trust base, configuration, token proof and key route separately. Pin the program identity, genesis digest and one verified checkpoint for the session. Compare the complete shard set with genesis. Verify extension from the saved endpoint before accepting a newer checkpoint. An older checkpoint can be valid but stale. Compare the certificate's input record, including the shard and all four entry fields, with the appropriate chain and its path to the network state. The seal's round and time are separate.

Check the shard first. Every certificate for that shard with an input-record round above the chain's last change round is `Pending`, whatever 32-byte root it has and whatever a valid path shows. For an idle shard this applies to every round above zero. Only the initial record and its repeats may have a null or empty root, so a certificate with one is refused as malformed after the first change, also beyond the last one.

Otherwise the path must show the round: one entry with this round, or two entries with consecutive indices around it, or for a round before the first change the entry with index zero. `Matched` requires that the certificate equals the entry of its round. `Unchanged` requires that its two roots are the root of the earlier entry, or the genesis root before the first change. A repeated input record adds no entry, even under a newer seal.

`Conflict` means that a valid path shows something else about the round. A damaged path is refused before the comparison with a reason that begins with `invalid path: `, and so is one that does not show the round, unless the round is after the last change. [What a conflict shows](../../aggregation/verifier/README.md#what-an-outcome-means) depends on the signatures of the certificate, which the caller checks.

The checkpoint says nothing about certification, omitted certificates, the order between shards or whether their tips coexisted. It authenticates neither consensus time nor each user request. A mismatch alone establishes no validator misconduct.

The library builds with `--no-default-features` using only `alloc`. Regenerate the independent list and network vectors with `python3 model/history.py`. The certificate vectors in `testdata/history-certificates.json` were generated with the Go input record and certificate types from bft-go-base `v1.1.1-0.20261109140746-dbf94198f25e` and `v1.2.0`. Both versions produced identical bytes. Run `cargo test --locked -p history` for the checker, negative cases and synthetic profiles.
