// Checks every certificate that a token relies on against one network checkpoint. The README
// describes the files and the outcomes.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { TrustBaseBundle } from "@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseBundle.js";
import { TrustBaseHistory } from "@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseHistory.js";
import type { UnicityCertificate } from "@unicitylabs/state-transition-sdk/lib/api/bft/UnicityCertificate.js";
import { UnicitySealQuorumSignaturesVerificationRule } from "@unicitylabs/state-transition-sdk/lib/api/bft/verification/rule/UnicitySealQuorumSignaturesVerificationRule.js";
import { UnicityCertificateVerifier } from "@unicitylabs/state-transition-sdk/lib/api/bft/verification/UnicityCertificateVerifier.js";
import { Secp256k1SignatureVerifier } from "@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/Secp256k1SignatureVerifier.js";
import { PaymentAssetCollection } from "@unicitylabs/state-transition-sdk/lib/payment/asset/PaymentAssetCollection.js";
import type { IPaymentData } from "@unicitylabs/state-transition-sdk/lib/payment/IPaymentData.js";
import { SplitMintJustification } from "@unicitylabs/state-transition-sdk/lib/payment/SplitMintJustification.js";
import { SplitMintJustificationVerifier } from "@unicitylabs/state-transition-sdk/lib/payment/SplitMintJustificationVerifier.js";
import { PredicateVerifierService } from "@unicitylabs/state-transition-sdk/lib/predicate/verification/PredicateVerifierService.js";
import { Token } from "@unicitylabs/state-transition-sdk/lib/transaction/Token.js";
import { MintJustificationVerifierService } from "@unicitylabs/state-transition-sdk/lib/transaction/verification/MintJustificationVerifierService.js";
import { TokenIssuanceVerifierService } from "@unicitylabs/state-transition-sdk/lib/transaction/verification/TokenIssuanceVerifierService.js";
import { VerificationContext } from "@unicitylabs/state-transition-sdk/lib/transaction/verification/VerificationContext.js";
import { VerificationStatus } from "@unicitylabs/state-transition-sdk/lib/verification/VerificationStatus.js";
import { Refused, verifyCheckpoint } from "../../aggregation/verifier/verifier.js";

const OUTCOMES = ["matched", "unchanged interval", "pending", "conflict", "invalid path", "missing path", "outside"] as const;
type Outcome = (typeof OUTCOMES)[number];

/** The parts of the genesis file that say which certificates belong to the checkpoint. */
type Genesis = { network: number; partition: number; shards: string[]; trust_base: string };

/** Payment data that is the list of assets and nothing else. An application has its own. */
export async function decodePaymentData(bytes: Uint8Array): Promise<IPaymentData> {
  const assets = PaymentAssetCollection.fromCBOR(bytes);
  return { assets, encode: async () => assets.toCBOR() };
}

/** The SDK's verification. It accepts every token type: who may issue one is no question here. */
export function verificationContext(trustBase: TrustBaseHistory): VerificationContext {
  const signatures = new UnicitySealQuorumSignaturesVerificationRule(new Secp256k1SignatureVerifier());
  return new VerificationContext(
    trustBase,
    PredicateVerifierService.create(),
    new UnicityCertificateVerifier(signatures),
    new MintJustificationVerifierService().register(new SplitMintJustificationVerifier(decodePaymentData)),
    new TokenIssuanceVerifierService(false),
  );
}

/** The certificates of the mint, of every transfer, and of the tokens this one was split from. */
async function certificates(token: Token): Promise<[string, UnicityCertificate][]> {
  const chain = [token];
  // The SDK has verified the token, so a justification is that of a split.
  for (let split = token.genesis.justification; split; split = chain.at(-1)!.genesis.justification) {
    chain.push((await SplitMintJustification.fromCBOR(split)).token);
  }
  const list: [string, UnicityCertificate][] = [];
  for (let depth = chain.length - 1; depth >= 0; depth--) {
    const name = "source of ".repeat(depth) + "token";
    const { genesis, transactions } = chain[depth];
    list.push([`${name}: mint`, genesis.inclusionProof.unicityCertificate]);
    transactions.forEach(({ inclusionProof }, i) => {
      list.push([`${name}: transfer ${i + 1}`, inclusionProof.unicityCertificate]);
    });
  }
  return list;
}

function readPath(directory: string, name: string): Uint8Array | null {
  try {
    return readFileSync(join(directory, name));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/** Returns the exit code. */
async function audit(files: string[]): Promise<number> {
  const [tokenFile, trustBaseFile, genesisFile, objectFile, wasmFile] = files.slice(0, 5).map((f) => readFileSync(f));
  const paths = files[5];

  const module = await WebAssembly.compile(wasmFile);
  const checkpoint = await verifyCheckpoint(module, genesisFile, objectFile);
  console.log(checkpoint.text);

  // The genesis of the checkpoint names the first trust base. The SDK starts from the same one.
  const genesis: Genesis = JSON.parse(genesisFile.toString());
  const shards = genesis.shards.map((shard) => shard.toLowerCase());
  const bundle = await TrustBaseBundle.decode(trustBaseFile, { maxBytes: 1 << 26, maxEntries: 1 << 16 });
  if (bundle.networkId.id !== genesis.network) {
    throw new Error(`the trust base is for network ${bundle.networkId.id}, the checkpoint for ${genesis.network}`);
  }
  const trustBase = await TrustBaseHistory.fromBundle(bundle, Buffer.from(genesis.trust_base, "hex"));
  const token = await Token.fromCBOR(tokenFile);
  const verified = await token.verify(verificationContext(trustBase));
  if (verified.status !== VerificationStatus.OK) throw new Error(`the SDK refuses the token: ${verified}`);

  const counts = new Map<Outcome, number>(OUTCOMES.map((outcome) => [outcome, 0]));
  for (const [name, certificate] of await certificates(token)) {
    const shard = Buffer.from(certificate.shardTreeCertificate.shard.encode()).toString("hex");
    const round = certificate.inputRecord.roundNumber;
    const check = (): [Outcome, string?] => {
      if (
        certificate.unicitySeal.networkId.id !== genesis.network ||
        certificate.unicityTreeCertificate.partitionIdentifier !== BigInt(genesis.partition) ||
        !shards.includes(shard)
      ) {
        return ["outside", "another network, partition or shard than the checkpoint"];
      }
      const path = readPath(paths, `${shard}-${round}.json`);
      if (path === null) return ["missing path"];
      try {
        return [checkpoint.checkCertificate(certificate.toCBOR(), path)];
      } catch (error) {
        const invalid = "invalid path: ";
        if (!(error instanceof Refused)) throw error;
        if (error.message.startsWith(invalid)) return ["invalid path", error.message.slice(invalid.length)];
        throw new Error(`${name}: ${error.message}`);
      }
    };
    const [outcome, reason] = check();
    counts.set(outcome, counts.get(outcome)! + 1);
    console.log(`${name}: shard=${shard} round=${round} ${outcome}${reason ? ` (${reason})` : ""}`);
  }
  console.log([...counts].map(([outcome, count]) => `${outcome}: ${count}`).join(", "));
  if (counts.get("conflict")! > 0) return 2;
  const covered = counts.get("matched")! + counts.get("unchanged interval")!;
  return covered === [...counts.values()].reduce((a, b) => a + b) ? 0 : 3;
}

if (import.meta.main) {
  const files = process.argv.slice(2);
  if (files.length !== 6) {
    console.error("usage: node audit.ts TOKEN TRUST_BASE GENESIS OBJECT WASM PATHS_DIRECTORY");
    process.exit(1);
  }
  try {
    process.exitCode = await audit(files);
  } catch (error) {
    console.error(`refused: ${error instanceof Error ? error.message : error}`);
    process.exitCode = 1;
  }
}
