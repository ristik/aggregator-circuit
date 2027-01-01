// A network for the test: one root key and one shard, made with the public classes of the SDK.
import { InputRecord } from "@unicitylabs/state-transition-sdk/lib/api/bft/InputRecord.js";
import { ShardId } from "@unicitylabs/state-transition-sdk/lib/api/bft/ShardId.js";
import { ShardTreeCertificate } from "@unicitylabs/state-transition-sdk/lib/api/bft/ShardTreeCertificate.js";
import { RootTrustBaseV2 } from "@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/RootTrustBaseV2.js";
import { TrustBaseHistory } from "@unicitylabs/state-transition-sdk/lib/api/bft/trustbase/TrustBaseHistory.js";
import { UnicityCertificate } from "@unicitylabs/state-transition-sdk/lib/api/bft/UnicityCertificate.js";
import { UnicitySeal } from "@unicitylabs/state-transition-sdk/lib/api/bft/UnicitySeal.js";
import { UnicityTreeCertificate } from "@unicitylabs/state-transition-sdk/lib/api/bft/UnicityTreeCertificate.js";
import type { CertificationData } from "@unicitylabs/state-transition-sdk/lib/api/CertificationData.js";
import { InclusionCertificate } from "@unicitylabs/state-transition-sdk/lib/api/InclusionCertificate.js";
import { InclusionProof } from "@unicitylabs/state-transition-sdk/lib/api/InclusionProof.js";
import { calculateLeafValue } from "@unicitylabs/state-transition-sdk/lib/api/LeafValue.js";
import { NetworkId } from "@unicitylabs/state-transition-sdk/lib/api/NetworkId.js";
import { StateId } from "@unicitylabs/state-transition-sdk/lib/api/StateId.js";
import { DataHasher } from "@unicitylabs/state-transition-sdk/lib/crypto/hash/DataHasher.js";
import { DataHasherFactory } from "@unicitylabs/state-transition-sdk/lib/crypto/hash/DataHasherFactory.js";
import { HashAlgorithm } from "@unicitylabs/state-transition-sdk/lib/crypto/hash/HashAlgorithm.js";
import { SigningService } from "@unicitylabs/state-transition-sdk/lib/crypto/secp256k1/SigningService.js";
import { CborSerializer } from "@unicitylabs/state-transition-sdk/lib/serialization/cbor/CborSerializer.js";
import { SparseMerkleTree } from "@unicitylabs/state-transition-sdk/lib/smt/radix/SparseMerkleTree.js";
import type { SparseMerkleTreeRootNode } from "@unicitylabs/state-transition-sdk/lib/smt/radix/SparseMerkleTreeRootNode.js";
import { encode } from "../../aggregation/verifier/tests/cbor.mjs";

const PARTITION = 7n;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

function sha256(...items: Uint8Array[]): Promise<Uint8Array> {
  const hasher = new DataHasher(HashAlgorithm.SHA256);
  for (const item of items) hasher.update(CborSerializer.encodeByteString(item));
  return hasher.digest().then((hash) => hash.data);
}

/** A leaf of the tree: what was certified, and the time of its round. */
type Leaf = { data: CertificationData; time: bigint };
type Round = { time: bigint; certificate: UnicityCertificate; tree: SparseMerkleTreeRootNode | null };

/** A trust base of one entry, with this key as the only member. */
export async function trustBaseOf(key: SigningService, network = NetworkId.LOCAL): Promise<TrustBaseHistory> {
  const member = ["root", key.publicKey, 1];
  const entry = RootTrustBaseV2.decode(
    encode({ tag: 39000, value: [2, network.id, 1, 1, [member], 1, null, null, Buffer.alloc(32), null] }),
  );
  const trustBase = TrustBaseHistory.create(await entry.entryId());
  await trustBase.append(entry);
  return trustBase;
}

export class Network {
  readonly genesis: object;
  readonly trustBase: TrustBaseHistory;
  /** The records of the export, as the history checker reads them. */
  readonly blocks: object[] = [];
  private readonly key: SigningService;
  private leaves: Leaf[] = [];
  private rounds: Round[] = [];

  private constructor(key: SigningService, trustBase: TrustBaseHistory) {
    this.key = key;
    this.trustBase = trustBase;
    this.genesis = {
      network: NetworkId.LOCAL.id,
      partition: Number(PARTITION),
      trust_base: hex(trustBase.genesisPin),
      time: 0,
      shards: [hex(ShardId.ROOT.encode())],
    };
  }

  static async create(): Promise<Network> {
    const key = SigningService.generate();
    return new Network(key, await trustBaseOf(key));
  }

  /** Another network with the same key and the same past, which may go on differently. */
  fork(): Network {
    const other = new Network(this.key, this.trustBase);
    other.leaves = [...this.leaves];
    other.rounds = [...this.rounds];
    return other;
  }

  /** Certify the next round of a shard, without a change if there are no leaves. */
  async round(data: CertificationData[] = [], shard = ShardId.ROOT): Promise<Round> {
    const number = BigInt(this.rounds.length + 1);
    const time = 1_800_000_000n + number;
    const added = data.map((data) => ({ data, time }));
    this.leaves.push(...added);
    const last = this.rounds.at(-1);
    let tree = last?.tree ?? null;
    if (added.length > 0) {
      const all = new SparseMerkleTree(new DataHasherFactory(HashAlgorithm.SHA256, DataHasher));
      for (const { data, time } of this.leaves) {
        const id = await StateId.fromCertificationData(data);
        await all.addLeaf(id.data, (await calculateLeafValue(data.transactionHash, time)).data);
      }
      tree = await all.calculateRoot();
    }
    const previous = last?.tree?.hash.data ?? new Uint8Array(32);
    const root = tree?.hash.data ?? new Uint8Array(32);
    const certificate = await this.certify(number, time, previous, root, shard);
    this.blocks.push({
      index: Number(number),
      time: Number(time),
      previous: hex(previous),
      root: hex(root),
      certificate: hex(certificate.toCBOR()),
      leaves: await Promise.all(
        data.map(async (d) => [hex((await StateId.fromCertificationData(d)).data), hex(d.transactionHash.data)]),
      ),
    });
    const round = { time, certificate, tree };
    this.rounds.push(round);
    return round;
  }

  private async certify(number: bigint, time: bigint, previous: Uint8Array, root: Uint8Array, shard: ShardId) {
    const some = new Uint8Array(32).fill(1);
    const block = hex(previous) === hex(root) ? null : some;
    const record = new InputRecord(number, 0n, previous, root, new Uint8Array(), time, block, 0n, null);
    const siblings = Array.from({ length: shard.length }, () => some);
    const path = new ShardTreeCertificate(shard, siblings);
    const shards = await UnicityCertificate.calculateShardTreeCertificateRootHash(record, some, some, path);
    const partition = Buffer.alloc(4);
    partition.writeUInt32BE(Number(PARTITION));
    const hash = await sha256(Uint8Array.of(1), partition, await sha256(shards.data));
    const signers = new Map([["root", this.key]]);
    const seal = await UnicitySeal.create(NetworkId.LOCAL, number, 1n, time, null, hash, signers);
    return new UnicityCertificate(record, some, some, path, new UnicityTreeCertificate(PARTITION, []), seal);
  }

  /** The inclusion proof of a certified request under the certificate of this or a later round. */
  async proof(data: CertificationData, { certificate, tree }: Round): Promise<InclusionProof> {
    const leaf = this.leaves.find((leaf) => leaf.data === data)!;
    const id = await StateId.fromCertificationData(data);
    return new InclusionProof(data, leaf.time, InclusionCertificate.create(tree!, id.data), certificate);
  }
}
