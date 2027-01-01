# Audit of a token

An example in TypeScript: read a token, let the SDK verify it as usual, and check every certificate it relies on against one [network checkpoint](../../aggregation/checkpoint/README.md) with the [checkpoint verifier](../../aggregation/verifier/README.md). It uses the published `@unicitylabs/state-transition-sdk@4.0.0-rc.4152485` as it is.

This is an audit for people who want to check the history themselves. Accepting a token needs only the SDK's verification.

**Experimental. No external audit.** The security calculation for the checkpoint proof is outstanding. See [meaning and limits](../../docs/join.md#13-meaning-and-limits).

## Use

Node 24.2 or later. Build the [WebAssembly file](../../aggregation/verifier/README.md#webassembly) first.

```sh
npm ci --ignore-scripts
node audit.ts TOKEN TRUST_BASE GENESIS OBJECT WASM PATHS_DIRECTORY
```

- `TOKEN`: the token as the SDK writes it, `token.toCBOR()`.
- `TRUST_BASE`: the trust-base history as an SDK bundle, `toBundle()`.
- `GENESIS`: the [genesis file](../../crates/history/README.md#genesis-file) of the checkpoint. Obtain it independently. Its `trust_base` is also the pin of the trust-base history, so the SDK and the checkpoint start from the same genesis. A trust base of another network is refused.
- `OBJECT`: the checkpoint.
- `PATHS_DIRECTORY`: one path file per certificate, named `<shard>-<round>.json` with the shard ID in lower-case hex. Somebody with the export makes them, for example `history path networks/regen13.json 80 430 paths/80-430.json rounds.jsonl`. The program prints shard and round of every certificate, also of those without a path.

Each certificate gets one line. The certificates are those of the mint and of every transfer and, if the token comes from a split, those of the token it was split from.

| Outcome | Meaning |
|---|---|
| `matched` | The certificate is a change in the checkpoint's history. |
| `unchanged interval` | It left the root unchanged, and the history has that root there. |
| `pending` | Its round is after the last change in the checkpoint. Only a later checkpoint can cover it. |
| `conflict` | The path is valid, and the history says something else about this round. |
| `invalid path` | The path file is damaged, of another shard, or does not show this round although the checkpoint covers it, with the verifier's reason. Nothing is known about the certificate. Get another path. |
| `missing path` | There is no path file. Nothing was checked. |
| `outside` | The certificate names another network, partition or shard than the checkpoint. |

The last line counts them. The exit codes are those of the checkpoint program, and one more:

- 0: every certificate is `matched` or `unchanged interval`.
- 1: the SDK refuses the token, the verifier refuses the object or a certificate, or a file cannot be read.
- 2: at least one certificate is in `conflict`.
- 3: no conflict, but not every certificate is covered.

Here the SDK has checked the signatures of the certificate, so a `conflict` shows that a quorum of the trust base signed a record that is not in the checkpoint's history. It does not show which side is right: the checkpoint itself carries no signatures. See [what an outcome means](../../aggregation/verifier/README.md#what-an-outcome-means).

The example accepts every token type, since who may issue a token is a question for the application. It reads payment data that is the SDK's list of assets and nothing else. An application passes its own decoder and issuance verifiers in `verificationContext`.

## Certificate bytes

The SDK does not keep the bytes of a certificate it has read, and has no function that lists all certificates of a token. The example goes through the token's transactions and takes `toCBOR()` of each certificate. That gives the original bytes, because the SDK accepts only the one canonical encoding of each item. It held for all 85,625 certificates of a stored testnet export.

## Test

`npm run check` checks the types. `npm test` needs the two release programs and the WebAssembly file, as in the [verifier's tests](../../aggregation/verifier/README.md#tests). It makes a network with a root key of its own, mints, moves and splits tokens with the SDK, proves the checkpoint and runs the program: tokens that are covered after one split and after two, a transfer after the checkpoint, a second transfer of the same token state signed by the same root, a certificate of another shard, a genesis file with two shards and an ID in capitals, a missing path, a wrong path, a changed token, a wrong object, and trust bases of another network and with another first entry. It uses no public network.
