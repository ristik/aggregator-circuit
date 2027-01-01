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

const CONFLICT = "conflict";
const ROUND = /^invalid path: nothing about the round of the certificate$/;
const ENTRY = /^invalid path: an entry is not in the history$/;
const INTERVAL = /^invalid path: the entries do not enclose an interval$/;
const STATE = /^invalid path: the shard state is not in the checkpoint$/;
const END = /^Io\(Error \{ kind: UnexpectedEof, message: "failed to fill whole buffer" \}\)$/;
const LENGTH = /^object: proof length does not match the bytes that follow$/;
// Proofs differ from run to run, so a changed byte can be a value, a tag or a length.
const PROOF =
  /^proof: (VerificationRejected|Truncated|TrailingBytes|LengthOverflow|NonCanonicalField|NonCanonicalMetadata|(DecodeLimitExceeded|InvalidTag|MalformedProof) \{ component: "[^"]+"[^}]*\})$/;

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
  // A conflict is a result, but the exit code is not that of a covered certificate.
  assert.equal(status === 2, stdout === `${CONFLICT}\n`, stderr);
  if (status === 0 || status === 2) return stdout;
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
    // The path shows one round. What the history says about another one takes another path.
    [1, BigInt(change.round) + 1n, ROUND],
    [1, BigInt(change.round) - 1n, ROUND],
    [1, 0n, /^the history starts after round 0$/],
    [3, other, CONFLICT],
    [4, other, CONFLICT],
    [6, time + 1n, CONFLICT],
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
  // No change, where the history has one.
  for (const same of [previous, root]) {
    await certificate(withRecord(change.certificate, { 3: same, 4: same }), paths, CONFLICT, "no change");
  }

  const idle = empty.find((e) => e.round > changes[0].round);
  const around = path(directory, idle.round);
  const next = changes.find((c) => c.round > idle.round).round;
  for (const [fields, expected] of [
    [{ 1: BigInt(next) }, ROUND],
    [{ 1: BigInt(changes.findLast((c) => c.round < idle.round).round) }, ROUND],
    [{ 1: BigInt(changes.at(-1).round) + 1n }, "pending"],
    // A change, where the history has none, and another root.
    [{ 3: other }, CONFLICT],
    [{ 4: other }, CONFLICT],
    [{ 3: other, 4: other }, CONFLICT],
    [{ 4: null }, /^invalid certificate root$/],
    // The history has no time for a round without a change.
    [{ 6: 1n }, "unchanged interval"],
  ]) {
    await certificate(withRecord(idle.certificate, fields), around, expected, `no change, ${Object.keys(fields)}`);
  }
});

test("the null and empty root of an initial record", async () => {
  const none = Buffer.alloc(0);
  const before = empty.find((e) => e.round < changes[0].round);
  const early = path(directory, before.round);
  for (const fields of [{ 3: null, 4: null }, { 3: none, 4: none }, { 3: null }, { 4: none }]) {
    await certificate(withRecord(before.certificate, fields), early, "unchanged interval", "before the first change");
  }
  const [first] = changes;
  for (const previous of [null, none]) {
    const bytes = withRecord(first.certificate, { 3: previous });
    await certificate(bytes, path(directory, first.round), "matched", "first change");
  }
  const bytes = withRecord(first.certificate, { 4: null });
  await certificate(bytes, path(directory, first.round), CONFLICT, "first change without a root");
  // After the last change they are malformed, whatever entries the path has.
  const last = changes.at(-1);
  const later = { 1: BigInt(last.round) + 1n };
  const zero = Buffer.alloc(32);
  for (const round of [last.round + 1, last.round, changes[1].round, first.round, before.round]) {
    for (const root of [null, none]) {
      const bytes = withRecord(last.certificate, { ...later, 3: root, 4: root });
      await certificate(bytes, path(directory, round), /^invalid certificate root$/, `path of round ${round}`);
    }
    const zeros = withRecord(last.certificate, { ...later, 3: zero, 4: zero });
    await certificate(zeros, path(directory, round), "pending", `path of round ${round}`);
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
    [Buffer.alloc(0), END],
    [bytes.subarray(0, -1), END],
    [Buffer.concat([bytes, Buffer.from([0])]), /^trailing certificate data$/],
    [Buffer.alloc(100_000, 0x81), /^RecursionLimitExceeded$/],
  ]) {
    await certificate(changed, paths, expected, expected);
  }
  // An array of 2^64 - 1 items. Both refuse it, but the length has no place in 32 bits.
  const long = Buffer.from("9bffffffffffffffff", "hex");
  assert.match(program("certificate", genesis, object, long, paths).message, END);
  assert.throws(() => checkpoint.checkCertificate(long, paths), new Refused("Syntax(0)"));
});

test("wrong paths", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  await certificate(bytes, path(directory, changes[2].round), ROUND, "of another change");
  await certificate(bytes, path(directory, empty.at(-1).round), ROUND, "of a pending round");
  const zero = "00".repeat(32);
  for (const [edit, expected] of [
    [(p) => (p.version = 2), /^invalid path: unsupported version$/],
    [(p) => (p.genesis[0] += 1), /^invalid path: another genesis$/],
    [(p) => (p.state = p.state.slice(2)), /^invalid path: not a shard state$/],
    [(p) => (p.state = p.state.slice(0, -1) + (p.state.endsWith("0") ? "1" : "0")), STATE],
    [(p) => p.network.push(zero), STATE],
    [(p) => (p.preceding.index += 1), ENTRY],
    [(p) => (p.preceding.siblings[0] = zero), ENTRY],
    [(p) => (p.preceding.siblings[0] = "00"), /^invalid path: Invalid string length$/],
    [(p) => p.preceding.siblings.push(zero), ENTRY],
    [(p) => (p.preceding.entry = ""), /^invalid path: invalid entry$/],
    [(p) => (p.preceding = null), ROUND],
    [(p) => (p.next = p.preceding), INTERVAL],
    [(p) => (p.more = 1), /^invalid path: unknown field `more`, expected one of `version`, .* at line 1 column \d+$/],
  ]) {
    await certificate(bytes, json(paths, edit), expected, String(edit));
  }
  // The entries of an interval, and a wrong one even where the round would be pending.
  const idle = empty.find((e) => e.round > changes[0].round);
  const around = path(directory, idle.round);
  const later = withRecord(idle.certificate, { 1: BigInt(changes.at(-1).round) + 1n });
  for (const certified of [idle.certificate, later]) {
    for (const [edit, expected] of [
      [(p) => ([p.preceding, p.next] = [p.next, p.preceding]), INTERVAL],
      [(p) => (p.next = JSON.parse(path(directory, changes.at(-1).round)).preceding), INTERVAL],
      [(p) => (p.preceding = null), INTERVAL],
      [(p) => (p.next.siblings[0] = zero), ENTRY],
    ]) {
      await certificate(certified, json(around, edit), expected, String(edit));
    }
  }
  await certificate(idle.certificate, json(around, (p) => (p.next = null)), ROUND, "half an interval");
  await certificate(bytes, Buffer.from("[".repeat(100_000)), /^invalid path: invalid type: sequence, expected u8 at line 1 column 1$/, "nested");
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
    [(g) => delete g.time, /^genesis: missing field `time` at line 1 column \d+$/],
  ]) {
    await check(json(genesis, edit), object, expected, String(edit));
  }
});

test("changed objects", async () => {
  // Header (9 bytes), one end state (96), weight, proof length, proof.
  const proof = 9 + 96 + 8;
  for (const [bytes, expected] of [
    [flipped(object, 0), /^object: another kind or version$/],
    [flipped(object, 4), /^object: weight out of range$/],
    [flipped(object, 5), /^object: not one end state per shard of the scheme$/],
    [flipped(object, 9 + 7), /^proof: VerificationRejected$/],
    [flipped(object, 9 + 95), /^proof: VerificationRejected$/],
    [flipped(object, proof - 8), /^proof: VerificationRejected$/],
    [flipped(object, proof - 4), LENGTH],
    [flipped(object, proof), /^proof: BadMagic$/],
    [object.subarray(0, -1), LENGTH],
    [object.subarray(0, 50), /^object: truncated$/],
    [Buffer.alloc(0), /^object: truncated$/],
    [Buffer.concat([object, Buffer.alloc(1)]), LENGTH],
  ]) {
    await check(genesis, bytes, expected, expected);
  }
  const step = Math.floor((object.length - proof) / 100);
  for (let at = proof + step; at < object.length; at += step) {
    await check(genesis, flipped(object, at), PROOF, `byte ${at}`);
  }
});

test("inputs of another type", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  const { buffer } = new Uint8Array(bytes);
  const views = [new DataView(buffer), new Int8Array(buffer), new Uint8ClampedArray(buffer)];
  for (const wrong of [[...bytes], buffer, ...views, bytes.toString("hex"), undefined]) {
    assert.throws(() => checkpoint.checkCertificate(wrong, paths), TypeError);
    assert.throws(() => checkpoint.checkCertificate(bytes, wrong), TypeError);
    await assert.rejects(verifyCheckpoint(module, wrong, object), TypeError);
    await assert.rejects(verifyCheckpoint(module, genesis, wrong), TypeError);
  }
  assert.equal(checkpoint.checkCertificate(new Uint8Array(bytes), new Uint8Array(paths)), "matched");
});

test("a refusal leaves the checkpoint usable, a trap does not", async () => {
  const { round, certificate: bytes } = changes[1];
  const paths = path(directory, round);
  const own = await verifyCheckpoint(module, genesis, object);
  assert.throws(() => own.checkCertificate(bytes, Buffer.alloc(0)), Refused);
  assert.equal(own.checkCertificate(bytes, paths), "matched");
  // More than the instance can allocate.
  assert.throws(() => own.checkCertificate(new Uint8Array(2 ** 31), paths), WebAssembly.RuntimeError);
  for (let i = 0; i < 2; i++) {
    assert.throws(() => own.checkCertificate(bytes, paths), /^Error: the verifier failed in an earlier call/);
  }
  assert.equal(checkpoint.checkCertificate(bytes, paths), "matched");
});

test("two checkpoints used in turn", async () => {
  const place = synthetic("compare-other", 8);
  const { genesis, object, rounds } = files(place);
  const other = await verifyCheckpoint(module, readFileSync(genesis), readFileSync(object));
  assert.notEqual(other.text, checkpoint.text);
  const line = JSON.parse(readFileSync(rounds, "utf8").split("\n")[1]);
  const theirs = [Buffer.from(line.certificate, "hex"), path(place, line.index)];
  const ours = [changes[0].certificate, path(directory, changes[0].round)];
  for (let i = 0; i < 3; i++) {
    assert.equal(checkpoint.checkCertificate(...ours), "matched");
    assert.equal(other.checkCertificate(...theirs), "matched");
    assert.throws(() => checkpoint.checkCertificate(...theirs), new Refused("invalid path: another genesis"));
    assert.throws(() => other.checkCertificate(...ours), new Refused("invalid path: another genesis"));
  }
});
