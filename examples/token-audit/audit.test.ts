// Makes tokens in a network of its own, proves the checkpoint of its history and audits the
// tokens with the program.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { before, test } from "node:test";
import { ShardId } from "@unicitylabs/state-transition-sdk/lib/api/bft/ShardId.js";
import { CertificationData } from "@unicitylabs/state-transition-sdk/lib/api/CertificationData.js";
import { NetworkId } from "@unicitylabs/state-transition-sdk/lib/api/NetworkId.js";
import { StateId } from "@unicitylabs/state-transition-sdk/lib/api/StateId.js";
import { SigningService } from "@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/SigningService.js";
import { Asset } from "@unicitylabs/state-transition-sdk/lib/payment/asset/Asset.js";
import { AssetId } from "@unicitylabs/state-transition-sdk/lib/payment/asset/AssetId.js";
import { PaymentAssetCollection } from "@unicitylabs/state-transition-sdk/lib/payment/asset/PaymentAssetCollection.js";
import { SplitMintJustification } from "@unicitylabs/state-transition-sdk/lib/payment/SplitMintJustification.js";
import { SplitTokenRequest } from "@unicitylabs/state-transition-sdk/lib/payment/SplitTokenRequest.js";
import { TokenSplit } from "@unicitylabs/state-transition-sdk/lib/payment/TokenSplit.js";
import { SignaturePredicate } from "@unicitylabs/state-transition-sdk/lib/predicate/builtin/SignaturePredicate.js";
import { SignaturePredicateUnlockScript } from "@unicitylabs/state-transition-sdk/lib/predicate/builtin/SignaturePredicateUnlockScript.js";
import { MintTransaction } from "@unicitylabs/state-transition-sdk/lib/transaction/MintTransaction.js";
import { StateMask } from "@unicitylabs/state-transition-sdk/lib/transaction/StateMask.js";
import { Token } from "@unicitylabs/state-transition-sdk/lib/transaction/Token.js";
import { TransferTransaction } from "@unicitylabs/state-transition-sdk/lib/transaction/TransferTransaction.js";
import { files, path, prove, WASM } from "../../aggregation/verifier/tests/history.mjs";
import { decodePaymentData, verificationContext } from "./audit.ts";
import { Network, trustBaseOf } from "./network.ts";

const owner = SigningService.generate();
const predicate = SignaturePredicate.fromSigningService(owner);
const coins = (value: bigint) => PaymentAssetCollection.create(new Asset(new AssetId(Uint8Array.of(1)), value));
const payment = (value: bigint) => decodePaymentData(coins(value).toCBOR());

let directory: string;
let sharded: string;
const tokens: Record<string, Token> = {};

async function request(transaction: TransferTransaction): Promise<CertificationData> {
  return CertificationData.fromTransaction(transaction, await SignaturePredicateUnlockScript.create(transaction, owner));
}

/** A transfer that leaves the token with its owner. */
async function transfer(token: Token): Promise<[TransferTransaction, CertificationData]> {
  const transaction = await TransferTransaction.create(token, predicate, StateMask.generate());
  return [transaction, await request(transaction)];
}

before(async () => {
  const network = await Network.create();
  const { trustBase } = network;
  const context = verificationContext(trustBase);
  const { predicateVerifier, unicityCertificateVerifier } = context;
  type Certified = Awaited<ReturnType<Network["round"]>>;
  const mint = async (from: Network, transaction: MintTransaction, data: CertificationData, round: Certified) => {
    const proof = await from.proof(data, round);
    return Token.mint(
      await transaction.toCertifiedTransaction(trustBase, predicateVerifier, unicityCertificateVerifier, proof),
      context,
    );
  };
  const move = async (from: Network, token: Token, [transaction, data]: [TransferTransaction, CertificationData], round: Certified) => {
    const proof = await from.proof(data, round);
    return token.transfer(
      await transaction.toCertifiedTransaction(trustBase, predicateVerifier, unicityCertificateVerifier, proof),
      context,
    );
  };

  const upper = network.fork();
  const lower = network.fork();
  await network.round();
  // Round 2: the first change. Round 4 leaves the root of round 3 unchanged.
  const first = await MintTransaction.create(NetworkId.LOCAL, predicate, { data: coins(10n).toCBOR() });
  const firstData = await CertificationData.fromMintTransaction(first);
  let source = await mint(network, first, firstData, await network.round([firstData]));
  const moved = await transfer(source);
  await network.round([moved[1]]);
  source = await move(network, source, moved, await network.round());
  // Round 5: the token is burned. Round 6: two tokens are minted from it.
  const split = async (token: Token, values: bigint[]) => {
    const requests = values.map(async (value) => SplitTokenRequest.create(predicate, await payment(value)));
    const { burn, tokens } = await TokenSplit.split(token, decodePaymentData, await Promise.all(requests));
    return { tokens, burn: [burn.transaction, await request(burn.transaction)] as [TransferTransaction, CertificationData] };
  };
  const parts = (source: Token, tokens: Awaited<ReturnType<typeof split>>["tokens"]) =>
    Promise.all(
      tokens.map(async ({ paymentData, proofs, recipient, salt, tokenType }) => {
        const justification = SplitMintJustification.create(source, proofs).toCBOR();
        const data = await paymentData.encode();
        const transaction = await MintTransaction.create(NetworkId.LOCAL, recipient, { data, justification, salt, tokenType });
        return [transaction, await CertificationData.fromMintTransaction(transaction)] as const;
      }),
    );
  const halves = await split(source, [4n, 6n]);
  source = await move(network, source, halves.burn, await network.round([halves.burn[1]]));
  const [one, two] = await parts(source, halves.tokens);
  const minted = await network.round([one[1], two[1]]);
  const part = await mint(network, ...one, minted);
  // Round 7, three times: the root signs one for this history, one for another history with
  // another transfer of the same token, and one for a shard that the checkpoint does not have.
  const fork = network.fork();
  const other = network.fork();
  const conflict = await transfer(part);
  tokens.conflict = await move(fork, part, conflict, await fork.round([conflict[1]]));
  const elsewhere = await transfer(part);
  const shard = ShardId.fromBits(String((await StateId.fromCertificationData(elsewhere[1])).data[0] >> 7));
  tokens.outside = await move(other, part, elsewhere, await other.round([elsewhere[1]], shard));
  // The other half is burned in round 7 too. Round 8: a token is minted from it.
  let second = await mint(network, ...two, minted);
  const again = await split(second, [6n]);
  const last = await transfer(part);
  const seventh = await network.round([last[1], again.burn[1]]);
  tokens.covered = await move(network, part, last, seventh);
  second = await move(network, second, again.burn, seventh);
  const [whole] = await parts(second, again.tokens);
  tokens.twice = await mint(network, ...whole, await network.round([whole[1]]));
  directory = prove("token-audit", network.genesis, network.blocks);

  // Round 9 comes after the checkpoint.
  const later = await transfer(tokens.covered);
  tokens.pending = await move(network, tokens.covered, later, await network.round([later[1]]));
  // Two more shards under the same root, and a token minted in the shard c0.
  for (let data: CertificationData | undefined; !data; ) {
    const transaction = await MintTransaction.create(NetworkId.LOCAL, predicate);
    const request = await CertificationData.fromMintTransaction(transaction);
    if ((await StateId.fromCertificationData(request)).data[0] < 0x80) continue;
    data = request;
    tokens.sharded = await mint(upper, transaction, data, await upper.round([data], ShardId.fromBits("1")));
  }
  await lower.round([], ShardId.fromBits("0"));
  const genesis = { ...network.genesis, shards: ["40", "C0"] };
  sharded = prove("token-audit-shards", genesis, upper.blocks, lower.blocks);
  mkdirSync(join(sharded, "paths"));
  writeFileSync(join(sharded, "paths/c0-1.json"), path(sharded, 1, "C0"));

  writeFileSync(join(directory, "trust-base.cbor"), await trustBase.toBundle());
  for (const [name, token] of Object.entries(tokens)) writeFileSync(join(directory, name), token.toCBOR());
  mkdirSync(join(directory, "paths"));
  for (const round of [2, 4, 5, 6, 7, 8, 9]) {
    path(directory, round);
    copyFileSync(join(directory, `path-${round}.json`), join(directory, `paths/80-${round}.json`));
  }
});

/** Run the program on a token. Without other files it gets those of the network with one shard. */
function audit(token: string, { status = 3, trustBase = "trust-base.cbor", at = directory, paths = "paths", object = "network.bin" } = {}): string[] {
  const inputs = [token, trustBase].map((name) => join(directory, name));
  inputs.push(files(at).genesis, join(at, object), WASM, join(at, paths));
  const run = spawnSync(process.execPath, [join(import.meta.dirname, "audit.ts"), ...inputs], { encoding: "utf8" });
  assert.equal(run.status, status, run.stderr);
  return (status === 1 ? run.stderr : run.stdout).trimEnd().split("\n");
}

const summary = (matched: number, unchanged: number, pending: number, conflict: number, invalid: number, missing: number, outside: number) =>
  `matched: ${matched}, unchanged interval: ${unchanged}, pending: ${pending}, conflict: ${conflict}, ` +
  `invalid path: ${invalid}, missing path: ${missing}, outside: ${outside}`;

test("a token whose certificates are all in the checkpoint", () => {
  const lines = audit("covered", { status: 0 });
  assert.deepEqual(lines.slice(-6), [
    "source of token: mint: shard=80 round=2 matched",
    "source of token: transfer 1: shard=80 round=4 unchanged interval",
    "source of token: transfer 2: shard=80 round=5 matched",
    "token: mint: shard=80 round=6 matched",
    "token: transfer 1: shard=80 round=7 matched",
    summary(4, 1, 0, 0, 0, 0, 0),
  ]);
});

test("a certificate after the checkpoint is pending", () => {
  const lines = audit("pending");
  assert.equal(lines.at(-2), "token: transfer 2: shard=80 round=9 pending");
  assert.equal(lines.at(-1), summary(4, 1, 1, 0, 0, 0, 0));
});

test("a token after two splits", () => {
  const lines = audit("twice", { status: 0 });
  assert.deepEqual(lines.slice(-7), [
    "source of source of token: mint: shard=80 round=2 matched",
    "source of source of token: transfer 1: shard=80 round=4 unchanged interval",
    "source of source of token: transfer 2: shard=80 round=5 matched",
    "source of token: mint: shard=80 round=6 matched",
    "source of token: transfer 1: shard=80 round=7 matched",
    "token: mint: shard=80 round=8 matched",
    summary(5, 1, 0, 0, 0, 0, 0),
  ]);
});

test("shard IDs in capitals in the genesis file", () => {
  const lines = audit("sharded", { at: sharded, status: 0 });
  assert.deepEqual(lines.slice(-2), ["token: mint: shard=c0 round=1 matched", summary(1, 0, 0, 0, 0, 0, 0)]);
});

test("a trust base of another network or with another first entry", async () => {
  const key = SigningService.generate();
  for (const [network, reason] of [
    [NetworkId.TESTNET2, `the trust base is for network ${NetworkId.TESTNET2.id}, the checkpoint for ${NetworkId.LOCAL.id}`],
    [NetworkId.LOCAL, "The genesis is not the pinned identity."],
  ] as const) {
    writeFileSync(join(directory, "trust-base-other.cbor"), await (await trustBaseOf(key, network)).toBundle());
    assert.deepEqual(audit("covered", { trustBase: "trust-base-other.cbor", status: 1 }), [`refused: ${reason}`]);
  }
});

test("another transfer of the same token state, signed by the same root, is a conflict", () => {
  const lines = audit("conflict", { status: 2 });
  assert.equal(lines.at(-2), "token: transfer 1: shard=80 round=7 conflict");
  assert.equal(lines.at(-1), summary(3, 1, 0, 1, 0, 0, 0));
});

test("a certificate of another shard is not skipped", () => {
  const lines = audit("outside");
  assert.match(lines.at(-2)!, /^token: transfer 1: shard=(40|c0) round=7 outside \(/);
  assert.equal(lines.at(-1), summary(3, 1, 0, 0, 0, 0, 1));
});

test("a missing path and a wrong path stay apart", () => {
  const paths = join(directory, "paths-changed");
  cpSync(join(directory, "paths"), paths, { recursive: true });
  rmSync(join(paths, "80-4.json"));
  copyFileSync(join(paths, "80-5.json"), join(paths, "80-6.json"));
  const lines = audit("covered", { paths: "paths-changed" });
  assert.equal(lines.at(-5), "source of token: transfer 1: shard=80 round=4 missing path");
  assert.equal(
    lines.at(-3),
    "token: mint: shard=80 round=6 invalid path (nothing about the round of the certificate)",
  );
  assert.equal(lines.at(-1), summary(3, 0, 0, 0, 1, 1, 0));
});

test("nothing is audited for a token or an object that is refused", async () => {
  const bytes = Buffer.from(tokens.covered.toCBOR());
  bytes[bytes.length - 1] ^= 1;
  writeFileSync(join(directory, "changed"), bytes);
  // The last byte belongs to the signature of the last seal.
  const reasons = audit("changed", { status: 1 }).map((line) => line.trim());
  assert.equal(reasons[0], "refused: the SDK refuses the token: VerificationResult[TokenVerification]:");
  const at = reasons.indexOf("VerificationResult[SignatureVerificationRule[root]]:");
  assert.equal(reasons[at + 2], "Message: Signature verification failed");
  const object = "genesis.json";
  assert.deepEqual(audit("covered", { object, status: 1 }), ["refused: object: another kind or version"]);
});
