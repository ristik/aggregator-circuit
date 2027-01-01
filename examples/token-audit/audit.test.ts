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
import { Network } from "./network.ts";

const owner = SigningService.generate();
const predicate = SignaturePredicate.fromSigningService(owner);
const coins = (value: bigint) => PaymentAssetCollection.create(new Asset(new AssetId(Uint8Array.of(1)), value));
const payment = (value: bigint) => decodePaymentData(coins(value).toCBOR());

let directory: string;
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

  await network.round();
  // Round 2: the first change. Round 4 leaves the root of round 3 unchanged.
  const first = await MintTransaction.create(NetworkId.LOCAL, predicate, { data: coins(10n).toCBOR() });
  const firstData = await CertificationData.fromMintTransaction(first);
  let source = await mint(network, first, firstData, await network.round([firstData]));
  const moved = await transfer(source);
  await network.round([moved[1]]);
  source = await move(network, source, moved, await network.round());
  // Round 5: the token is burned. Round 6: two tokens are minted from it.
  const requests = [4n, 6n].map(async (value) => SplitTokenRequest.create(predicate, await payment(value)));
  const split = await TokenSplit.split(source, decodePaymentData, await Promise.all(requests));
  const burn = await request(split.burn.transaction);
  source = await move(network, source, [split.burn.transaction, burn], await network.round([burn]));
  const parts = await Promise.all(
    split.tokens.map(async ({ paymentData, proofs, recipient, salt, tokenType }) => {
      const justification = SplitMintJustification.create(source, proofs).toCBOR();
      const data = await paymentData.encode();
      const transaction = await MintTransaction.create(NetworkId.LOCAL, recipient, { data, justification, salt, tokenType });
      return [transaction, await CertificationData.fromMintTransaction(transaction)] as const;
    }),
  );
  const minted = await network.round(parts.map(([, data]) => data));
  const part = await mint(network, ...parts[0], minted);
  // Round 7, three times: the root signs one for this history, one for another history with
  // another transfer of the same token, and one for a shard that the checkpoint does not have.
  const fork = network.fork();
  const other = network.fork();
  const conflict = await transfer(part);
  tokens.conflict = await move(fork, part, conflict, await fork.round([conflict[1]]));
  const elsewhere = await transfer(part);
  const shard = ShardId.fromBits(String((await StateId.fromCertificationData(elsewhere[1])).data[0] >> 7));
  tokens.outside = await move(other, part, elsewhere, await other.round([elsewhere[1]], shard));
  const last = await transfer(part);
  tokens.covered = await move(network, part, last, await network.round([last[1]]));
  directory = prove("token-audit", network.genesis, network.blocks);

  // Round 8 comes after the checkpoint.
  const later = await transfer(tokens.covered);
  tokens.pending = await move(network, tokens.covered, later, await network.round([later[1]]));
  writeFileSync(join(directory, "trust-base.cbor"), await trustBase.toBundle());
  for (const [name, token] of Object.entries(tokens)) writeFileSync(join(directory, name), token.toCBOR());
  mkdirSync(join(directory, "paths"));
  for (const round of [2, 4, 5, 6, 7, 8]) {
    path(directory, round);
    copyFileSync(join(directory, `path-${round}.json`), join(directory, `paths/80-${round}.json`));
  }
});

function audit(token: string, { paths = "paths", object = files(directory).object, status = 3 } = {}): string[] {
  const at = (name: string) => join(directory, name);
  const { genesis } = files(directory);
  const inputs = [at(token), at("trust-base.cbor"), genesis, object, WASM, at(paths)];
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
  assert.equal(lines.at(-2), "token: transfer 2: shard=80 round=8 pending");
  assert.equal(lines.at(-1), summary(4, 1, 1, 0, 0, 0, 0));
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
  assert.match(audit("changed", { status: 1 })[0], /^refused: the SDK refuses the token: /);
  const object = files(directory).genesis;
  assert.deepEqual(audit("covered", { object, status: 1 }), ["refused: object: another kind or version"]);
});
