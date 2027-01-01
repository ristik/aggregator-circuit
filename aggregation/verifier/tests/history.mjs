// Makes the files of a test: a history with certificates, its checkpoint and paths.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { encode } from "./cbor.mjs";

const root = join(import.meta.dirname, "../../..");
export const PROGRAM = join(root, "aggregation/target/release/checkpoint");
const HISTORY = join(root, "target/release/history");
export const WASM = join(root, "aggregation/target/wasm32-unknown-unknown/wasm/checkpoint_verifier.wasm");

export const files = (directory) => ({
  genesis: join(directory, "genesis.json"),
  rounds: join(directory, "rounds.jsonl"),
  object: join(directory, "network.bin"),
});

/** All exports of a history: `rounds.jsonl`, and one more file for each further shard. */
const exported = (directory) =>
  readdirSync(directory).filter((name) => /^rounds.*\.jsonl$/.test(name)).map((name) => join(directory, name));

/** Write the files of a history and prove its checkpoint. `shards` has the blocks of each shard. */
export function prove(name, genesis, ...shards) {
  const directory = join(root, "aggregation/target/tmp", name);
  rmSync(directory, { recursive: true, force: true });
  mkdirSync(directory, { recursive: true });
  const { genesis: file, object } = files(directory);
  writeFileSync(file, JSON.stringify(genesis));
  shards.forEach((blocks, i) => {
    const lines = blocks.map((b, position) => JSON.stringify({ position, ...b }) + "\n");
    writeFileSync(join(directory, i === 0 ? "rounds.jsonl" : `rounds-${i}.jsonl`), lines.join(""));
  });
  execFileSync(PROGRAM, ["prove", "--genesis", file, "--work", join(directory, "work"), ...exported(directory), object]);
  return directory;
}

/** The path file for a round, made from the export as a provider does it. */
export function path(directory, round, shard = JSON.parse(readFileSync(files(directory).genesis)).shards[0]) {
  const output = join(directory, `path-${shard}-${round}.json`);
  const inputs = [files(directory).genesis, shard, String(round), output, ...exported(directory)];
  if (!existsSync(output)) execFileSync(HISTORY, ["path", ...inputs]);
  return readFileSync(output);
}

/**
 * The 19 changes and the empty rounds between them of `testdata/history.json`, with an empty
 * round before the first change, under certificates that name a network and a partition. Nobody
 * signed the certificates: the verifier leaves that check to its caller.
 */
export function synthetic(name, partition = 7) {
  const genesis = { network: 3, partition, trust_base: "11".repeat(32), time: 0, shards: ["80"] };
  const { blocks } = JSON.parse(readFileSync(join(root, "testdata/history.json")));
  const zero = "00".repeat(32);
  const first = { ...blocks[0], index: 1, previous: zero, root: zero, leaves: [] };
  const certified = [first, ...blocks].map(({ position, ...b }) => {
    const hash = (text) => Buffer.from(text, "hex");
    const record = [1, b.index, 0, hash(b.previous), hash(b.root), Buffer.alloc(0), b.time, null, 0, null];
    const certificate = encode({
      tag: 39001,
      value: [1, { tag: 39002, value: record }, null, Buffer.alloc(32),
        { tag: 39003, value: [1, Buffer.from([0x80]), []] },
        { tag: 39004, value: [1, genesis.partition, []] },
        { tag: 39005, value: [1, genesis.network, b.index, 0, b.time, null, Buffer.alloc(32), new Map()] }],
    });
    return { ...b, certificate: certificate.toString("hex") };
  });
  return prove(name, genesis, certified);
}
