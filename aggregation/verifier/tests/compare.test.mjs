// The same inputs for the program and for the WebAssembly file. Both must give the expected
// outcome or refuse for the expected reason, in the same words. A panic or a trap fails.
//
// HISTORY=DIRECTORY tests another history of one shard, with the files named in history.mjs.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { Refused, verifyCheckpoint } from "../verifier.js";
import { decode, encode } from "./cbor.mjs";
import { PROGRAM, WASM, files, path, synthetic } from "./history.mjs";

const MISMATCH = /^certificate or path does not match the checkpoint$/;
const PROOF = /^proof: /;

let directory, place, module, genesis, object, checkpoint, changes, empty;

before(async () => {
  directory = process.env.HISTORY ?? synthetic("compare");
  place = mkdtempSync(join(tmpdir(), "compare-"));
  module = await WebAssembly.compile(readFileSync(WASM));
  genesis = readFileSync(files(directory).genesis);
  object = readFileSync(files(directory).object);
  checkpoint = await verifyCheckpoint(module, genesis, object);
  changes = [];
  empty = [];
  for (const line of readFileSync(files(directory).rounds, "utf8").trimEnd().split("\n")) {
    const { index, previous, root, certificate } = JSON.parse(line);
    if (index === undefined || [changes, empty].some((list) => list.at(-1)?.round === index)) continue;
    const zero = (hash) => /^0*$/.test(hash);
    const same = previous === root || (zero(previous) && zero(root));
    (same ? empty : changes).push({ round: index, certificate: Buffer.from(certificate, "hex") });
  }
});
after(() => rmSync(place, { recursive: true }));

/** Run the program on the contents of files. */
function program(command, ...contents) {
  const names = contents.map((bytes, i) => join(place, String(i)));
  names.forEach((name, i) => writeFileSync(name, contents[i]));
  const { status, stdout, stderr } = spawnSync(PROGRAM, [command, "--genesis", ...names], { encoding: "utf8" });
  if (status === 0) return stdout;
  assert.equal(status, 1, stderr);
  assert.match(stderr, /^refused: /);
  return new Refused(stderr.slice("refused: ".length, -1));
}

/** The result of the WebAssembly call, or its refusal. A trap is another error. */
async function called(call) {
  try {
    return await call();
  } catch (e) {
    if (e instanceof Refused) return e;
    throw e;
  }
}

function compare(native, wasm, expected, what) {
  what = String(what);
  if (expected instanceof RegExp) {
    assert(native instanceof Refused && wasm instanceof Refused, `${what}: ${native} / ${wasm}`);
    assert.match(native.message, expected, what);
    assert.equal(wasm.message, native.message, what);
  } else {
    assert.equal(native, expected, what);
    assert.equal(wasm, expected, what);
  }
}

async function check(genesis, object, expected, what) {
  const wasm = await called(async () => (await verifyCheckpoint(module, genesis, object)).text);
  compare(program("check", genesis, object), wasm, expected, what);
}

async function certificate(certificate, path, expected, what) {
  const native = program("certificate", genesis, object, certificate, path);
  const wasm = await called(() => checkpoint.checkCertificate(certificate, path));
  compare(native instanceof Refused ? native : native.trimEnd(), wasm, expected, what);
}

/** A copy of a certificate after `edit`, which gets the seven fields of the certificate. */
function edited(certificate, edit) {
  const value = decode(certificate);
  assert.deepEqual(encode(value), certificate);
  edit(value.value);
  return encode(value);
}
const record = (certificate) => decode(certificate).value[1].value;
/** A copy of a certificate with other fields of the input record. */
const withRecord = (certificate, fields) => edited(certificate, (uc) => Object.assign(uc[1].value, fields));

const flipped = (bytes, at) => {
  const copy = Buffer.from(bytes);
  copy[at] ^= 1;
  return copy;
};
const json = (bytes, edit) => {
  const value = JSON.parse(bytes);
  edit(value);
  return Buffer.from(JSON.stringify(value));
};

test("every change and the rounds around it", async () => {
  for (const { round, certificate: bytes } of changes) {
    await certificate(bytes, path(directory, round), "matched", round);
  }
  const last = changes.at(-1).round;
  const near = changes.flatMap(({ round }) => [
    empty.findLast((e) => e.round < round),
    empty.find((e) => e.round > round),
  ]);
  for (const { round, certificate: bytes } of new Set(near.filter(Boolean))) {
    const expected = round > last ? "pending" : "unchanged interval";
    await certificate(bytes, path(directory, round), expected, round);
  }
  assert(empty.some((e) => e.round < changes[0].round), "no round before the first change");
  assert(empty.some((e) => e.round > last), "no round after the last change");
});

test("fields of the input record", async () => {
  const other = Buffer.alloc(32, 7);
  const change = changes[1];
  const paths = path(directory, change.round);
  const [, , , previous, root, , time] = record(change.certificate);
  for (const [field, value, expected] of [
    [0, 2n, /^invalid certificate tag 39002$/],
    [1, BigInt(change.round) + 1n, MISMATCH],
    [1, BigInt(change.round) - 1n, MISMATCH],
    [3, other, MISMATCH],
    [4, other, MISMATCH],
    [6, time + 1n, MISMATCH],
    [3, other.subarray(1), /^invalid certificate root$/],
    [4, null, /^invalid certificate root$/],
    // The history has no such fields. The signatures cover them, and the caller checks those.
    [2, 9n, "matched"],
    [5, other, "matched"],
    [7, other, "matched"],
    [8, 9n, "matched"],
    [9, other, "matched"],
  ]) {
    await certificate(withRecord(change.certificate, { [field]: value }), paths, expected, `change, field ${field}`);
  }
  // Without a change.
  const swapped = { 3: root, 4: previous };
  await certificate(withRecord(change.certificate, swapped), paths, MISMATCH, "roots exchanged");

  const idle = empty.find((e) => e.round > changes[0].round);
  const around = path(directory, idle.round);
  const next = changes.find((c) => c.round > idle.round).round;
  for (const [fields, expected] of [
    [{ 1: BigInt(next) }, MISMATCH],
    [{ 1: BigInt(changes.findLast((c) => c.round < idle.round).round) }, MISMATCH],
    [{ 1: BigInt(changes.at(-1).round) + 1n }, "pending"],
    [{ 3: other }, MISMATCH],
    [{ 4: other }, MISMATCH],
    [{ 3: other, 4: other }, MISMATCH],
    // The history has no time for a round without a change.
    [{ 6: 1n }, "unchanged interval"],
  ]) {
    await certificate(withRecord(idle.certificate, fields), around, expected, `no change, ${Object.keys(fields)}`);
  }
});

test("another network, partition or shard", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  for (const [edit, expected] of [
    [(uc) => (uc[6].value[1] += 1n), /^wrong certificate network$/],
    [(uc) => (uc[5].value[1] += 1n), /^wrong certificate partition$/],
    [(uc) => (uc[4].value[1] = Buffer.from([0x40])), /^wrong certificate shard$/],
    [(uc) => (uc[4].value[1] = Buffer.alloc(0)), /^invalid shard$/],
  ]) {
    await certificate(edited(bytes, edit), paths, expected, expected);
  }
});

test("malformed certificates", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  for (const [changed, expected] of [
    [Buffer.alloc(0), /Io/],
    [bytes.subarray(0, -1), /Io/],
    [Buffer.concat([bytes, Buffer.from([0])]), /^trailing certificate data$/],
    [Buffer.alloc(100_000, 0x81), /[Rr]ecursion/],
  ]) {
    await certificate(changed, paths, expected, expected);
  }
  // An array of 2^64 - 1 items. Both refuse it, but the length has no place in 32 bits.
  const long = Buffer.from("9bffffffffffffffff", "hex");
  assert.match(program("certificate", genesis, object, long, paths).message, /^Io/);
  assert.throws(() => checkpoint.checkCertificate(long, paths), new Refused("Syntax(0)"));
});

test("wrong paths", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  await certificate(bytes, path(directory, changes[2].round), MISMATCH, "of another change");
  await certificate(bytes, path(directory, empty.at(-1).round), MISMATCH, "of a pending round");
  const zero = "00".repeat(32);
  for (const [edit, expected] of [
    [(p) => (p.version = 2), /^unsupported path version$/],
    [(p) => (p.genesis[0] += 1), /^wrong genesis digest$/],
    [(p) => (p.state = p.state.slice(2)), /^invalid shard state$/],
    [(p) => (p.state = p.state.slice(0, -1) + (p.state.endsWith("0") ? "1" : "0")), MISMATCH],
    [(p) => p.network.push(zero), MISMATCH],
    [(p) => (p.preceding.index += 1), MISMATCH],
    [(p) => (p.preceding.siblings[0] = zero), MISMATCH],
    [(p) => (p.preceding.siblings[0] = "00"), /^Invalid string length$/],
    [(p) => p.preceding.siblings.push(zero), MISMATCH],
    [(p) => (p.preceding.entry = ""), /^invalid entry$/],
    [(p) => (p.preceding = null), MISMATCH],
    [(p) => (p.next = p.preceding), MISMATCH],
    [(p) => (p.more = 1), /^invalid path: unknown field `more`/],
  ]) {
    await certificate(bytes, json(paths, edit), expected, String(edit));
  }
  await certificate(bytes, Buffer.from("[".repeat(100_000)), /^invalid path: /, "nested");
});

test("another genesis", async () => {
  await check(genesis, object, checkpoint.text, "unchanged");
  const other = "22".repeat(32);
  for (const [edit, expected] of [
    [(g) => (g.network += 1), /^proof: VerificationRejected$/],
    [(g) => (g.partition += 1), /^proof: VerificationRejected$/],
    [(g) => (g.trust_base = other), /^proof: VerificationRejected$/],
    [(g) => (g.time += 1), /^proof: VerificationRejected$/],
    [(g) => (g.shards = ["40", "c0"]), /^object: not one end state per shard of the scheme$/],
    [(g) => (g.shards = ["40"]), /^invalid genesis shard scheme$/],
    [(g) => delete g.time, /^genesis: missing field `time`/],
  ]) {
    await check(json(genesis, edit), object, expected, String(edit));
  }
});

test("changed objects", async () => {
  // Header (9 bytes), one end state (96), weight, proof length, proof.
  const proof = 9 + 96 + 8;
  for (const [bytes, expected] of [
    [flipped(object, 0), /^object: another kind or version$/],
    [flipped(object, 4), /^object: a proof is present exactly|^object: weight out of range$/],
    [flipped(object, 5), /^object: not one end state per shard/],
    [flipped(object, 9 + 7), /^proof: VerificationRejected$/],
    [flipped(object, 9 + 95), /^proof: VerificationRejected$/],
    [flipped(object, proof - 8), /^proof: VerificationRejected$|^the weight is below two/],
    [flipped(object, proof - 4), /^object: proof length/],
    [object.subarray(0, -1), /^object: proof length/],
    [object.subarray(0, 50), /^object: truncated$/],
    [Buffer.alloc(0), /^object: truncated$/],
    [Buffer.concat([object, Buffer.alloc(1)]), /^object: proof length/],
  ]) {
    await check(genesis, bytes, expected, expected);
  }
  const step = Math.floor((object.length - proof) / 100);
  for (let at = proof; at < object.length; at += step) {
    await check(genesis, flipped(object, at), PROOF, `byte ${at}`);
  }
});
