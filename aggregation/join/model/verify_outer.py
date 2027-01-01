#!/usr/bin/env python3
"""Second verifier of the final objects. It shares no code with the Rust one.

Computes the outer values and the statement that the proof must have: framing, states,
genesis, schedule, context, list digests and network state. Of a verifier description it
checks header, lengths and the place of the key. The bodies of descriptions and proofs and
the verification of proofs are left to the Rust verifier. Section numbers refer to
docs/join.md.

Usage: python3 model/verify_outer.py testdata/vectors
"""

import hashlib
import json
import os
import sys

P = 0x7F000001
MAX_SLOTS = 1 << 16
MAX_STEPS = 1 << 24
MAX_WEIGHT = 1 << 29
MAX_PROOF = 1 << 20
# Section 14: the specification IDs this verifier of the vectors supports (one profile each).
SUPPORTED = ("unicity-join-v2", "unicity-join-t2")


class Refused(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(data):
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------- section 3: field and hashes

def inv(x):
    return pow(x % P, P - 2, P)


V = [x % P for x in (
    -2, 1, 2, inv(2), 3, 4, -inv(2), -3, -4, inv(1 << 8), inv(8), inv(1 << 24),
    -inv(1 << 8), -inv(8), -inv(16), -inv(1 << 24))]
M4 = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
RC = {}


def linear(s):
    t = []
    for j in range(0, 16, 4):
        group = s[j:j + 4]
        t += [sum(m * x for m, x in zip(row, group)) for row in M4]
    sums = [t[k] + t[4 + k] + t[8 + k] + t[12 + k] for k in range(4)]
    return [(t[i] + sums[i % 4]) % P for i in range(16)]


def permute(s):
    s = linear(s)
    for row in RC["a"]:
        s = linear([pow(x + c, 3, P) for x, c in zip(s, row)])
    for c in RC["b"]:
        s[0] = pow(s[0] + c, 3, P)
        total = sum(s)
        s = [(v * x + total) % P for v, x in zip(V, s)]
    for row in RC["c"]:
        s = linear([pow(x + c, 3, P) for x, c in zip(s, row)])
    return s


def sponge(elements):
    assert len(elements) % 8 == 0
    s = [0] * 16
    for i in range(0, len(elements), 8):
        s[:8] = elements[i:i + 8]
        s = permute(s)
    return s[:8]


def elems(data):
    assert len(data) % 3 == 0
    return [int.from_bytes(data[i:i + 3], "big") for i in range(0, len(data), 3)]


def numbers(text):
    return [int(x) for x in text.split()]


def load_constants(vectors):
    assert vectors["modulus"] == P
    RC["a"] = [numbers(r) for r in vectors["external_initial"]]
    RC["b"] = numbers(vectors["internal"])
    RC["c"] = [numbers(r) for r in vectors["external_final"]]
    assert len(RC["a"]) == 4 and len(RC["b"]) == 20 and len(RC["c"]) == 4
    assert RC["a"][0][0] == 0x7EE56A48 and RC["b"][0] == 0x54DFEB5D and RC["c"][3][15] == 0x3466C7CA
    good = sum(permute(numbers(t["input"])) == numbers(t["output"]) for t in vectors["permutation"])
    good += sum(sponge(numbers(t["input"])) == numbers(t["digest"]) for t in vectors["sponge"])
    return good, len(vectors["permutation"]) + len(vectors["sponge"])


# ---------------------------------------------------------------- section 2: shards, genesis, states

def shard_depth(shard):
    need(len(shard) == 33, "shard: not 33 bytes")
    value = int.from_bytes(shard, "big")
    need(value != 0, "shard: all zero")
    need(shard[32] in (0x00, 0x80), "shard: bad last byte")
    trailing = (value & -value).bit_length() - 1
    return 264 - trailing - 1


def bit(shard, i):
    return (shard[i // 8] >> (7 - i % 8)) & 1


def complete(shards, level):
    if len(shards) == 1:
        return shard_depth(shards[0]) == level
    if not all(shard_depth(s) > level for s in shards):
        return False
    left = [s for s in shards if not bit(s, level)]
    right = [s for s in shards if bit(s, level)]
    return bool(left and right) and complete(left, level + 1) and complete(right, level + 1)


class Genesis:
    def __init__(self, g):
        self.shards = [bytes.fromhex(s) for s in g["shards"]]
        entry, root = bytes.fromhex(g["entry_id"]), bytes.fromhex(g["root"])
        need(len(entry) == 32 and root == bytes(32) and g["round"] == 0, "genesis: bad field")
        need(1 <= len(self.shards) <= MAX_SLOTS, "genesis: slot count")
        need(all(a < b for a, b in zip(self.shards, self.shards[1:])), "genesis: scheme not ascending")
        for s in self.shards:
            shard_depth(s)
        need(complete(self.shards, 0), "genesis: scheme not complete")
        times = g["round"].to_bytes(8, "big") + g["time"].to_bytes(8, "big")
        self.bytes = (b"aggregator-history-v2\x00" + g["network"].to_bytes(2, "big")
                      + g["partition"].to_bytes(4, "big") + entry
                      + len(self.shards).to_bytes(8, "big") + b"".join(self.shards) + times + root)
        self.digest = sha(self.bytes)
        # Genesis suffix: count 0, round, time, root, leaves 0, digest of the empty list.
        suffix = bytes(8) + times + root + bytes(8) + sha(b"\x02" + bytes(8))
        self.states = [s + suffix for s in self.shards]


def count(state):
    return int.from_bytes(state[33:41], "big")


def network_tree(states, genesis):
    """Section 2: leaves, tree root and the 40-byte network state."""
    for state, first in zip(states, genesis.states):
        need(count(state) != 0 or state == first, "a state with count 0 is not the genesis state")
    leaves = [sha(b"\x03" + s) for s in states]

    def tree(items, level):
        if len(items) == 1 and shard_depth(items[0][0]) == level:
            return items[0][1]
        left = [x for x in items if not bit(x[0], level)]
        right = [x for x in items if bit(x[0], level)]
        return sha(b"\x04" + tree(left, level + 1) + tree(right, level + 1))

    root = tree(list(zip(genesis.shards, leaves)), 0)
    n = len(states).to_bytes(8, "big")
    return leaves, root, n + sha(b"\x05" + n + root)


# ---------------------------------------------------------------- section 6: releases

def description_key(hexed):
    """Header of the library artifact and the key at bytes [246, 278)."""
    need(hexed == hexed.lower(), "manifest: hex not lower case")
    d = bytes.fromhex(hexed)
    need(d.hex() == hexed, "manifest: bad hex")
    header = b"P3RCART\x00" + (2).to_bytes(2, "little") + b"\x01" + (0x0107).to_bytes(2, "little")
    need(len(d) >= 17 and d[:13] == header, "manifest: bad description header")
    need(int.from_bytes(d[13:17], "little") == len(d) - 17, "manifest: bad body length")
    need(len(d) == 388, "manifest: description length")
    key = [int.from_bytes(d[i:i + 4], "little") for i in range(246, 278, 4)]
    need(all(x < P for x in key), "manifest: key element not in the field")
    return key


def encode_manifest(m):
    def q(text):
        return json.dumps(text, ensure_ascii=False)

    wraps = ",\n".join("    " + q(w) for w in m["wraps"])
    return ('{\n  "format": %s,\n  "version": %d,\n  "specification": %s,\n'
            '  "wraps": [\n%s\n  ],\n  "merge_leaf": %s,\n  "join": %s\n}\n'
            % (q(m["format"]), m["version"], q(m["specification"]), wraps,
               q(m["merge_leaf"]), q(m["join"]))).encode()


def unique_members(pairs):
    keys = [k for k, _ in pairs]
    need(len(set(keys)) == len(keys), "manifest: repeated member")
    return dict(pairs)


def load_release(data, pin, specification):
    """The loader, given the pin a release must have and the ID of one supported profile.

    Of step (7) only what an outer verifier can do: header, body length, place of the key.
    """
    need(specification.isascii() and len(specification) == 15, "manifest: profile specification")
    need(sha(data) == pin, "manifest: pin mismatch")
    m = json.loads(data.decode("utf-8"), object_pairs_hook=unique_members)
    names = ["format", "version", "specification", "wraps", "merge_leaf", "join"]
    need(isinstance(m, dict) and sorted(m) == sorted(names), "manifest: members")
    need(m["format"] == "unicity-join-release" and type(m["version"]) is int and m["version"] == 2,
         "manifest: format or version")
    spec = m["specification"]
    need(spec == specification, "manifest: specification differs from the profile")
    need(isinstance(m["wraps"], list) and len(m["wraps"]) == 3, "manifest: three wraps")
    need(all(isinstance(x, str) for x in m["wraps"] + [m["merge_leaf"], m["join"]]), "manifest: types")
    need(encode_manifest(m) == data, "manifest: not the canonical bytes")
    keys = [description_key(x) for x in m["wraps"] + [m["merge_leaf"], m["join"]]]
    need(len({tuple(k) for k in keys}) == 5, "manifest: equal keys")
    return {"specification": spec, "pin": pin, "join_key": keys[4]}


# ---------------------------------------------------------------- section 7: object decoding

def decode(data, network, slots):
    """Returns role, end suffixes, weight, proof."""
    pos = 0

    def take(n):
        nonlocal pos
        need(len(data) - pos >= n, "object: truncated")
        out = data[pos:pos + n]
        pos += n
        return out

    def u32():
        return int.from_bytes(take(4), "little")

    need(take(4) == (b"UJN\x02" if network else b"UJH\x02"), "object: another kind or version")
    role = take(1)[0]
    need(role <= (2 if network else 4), "object: no such role")
    if network:
        need(u32() == slots, "object: not one end state per shard of the scheme")
    suffixes = [take(96) for _ in range(slots if network else 1)]
    weight, length = u32(), u32()
    if role == 0:
        need(weight == 0, "object: weight out of range")
        need(length == 0, "object: proof without a role")
    else:
        need(1 <= weight <= MAX_WEIGHT, "object: weight out of range")
        need(length > 0, "object: empty proof")
    need(length <= MAX_PROOF, "object: proof too long")
    need(length == len(data) - pos, "object: proof length does not match the bytes that follow")
    return role, suffixes, weight, data[pos:]


# ---------------------------------------------------------------- sections 4 and 8: verification

def context(release, genesis, segment):
    spec = release["specification"].encode("ascii")
    block = [3] + elems(spec) + elems(genesis.digest + b"\x00") + [segment] + [0] * 6
    return block, sponge(block)


def listed(start, end):
    return elems(start + end[33:]) + [1]


def proof_record(circuit, statement, proof):
    assert len(statement) == 93
    block = [1] + statement + [0, 0]
    digest = sponge(block)
    return {"circuit": circuit, "statement": statement, "input": block, "digest": digest,
            "artifact_statement": b"".join(x.to_bytes(4, "little") for x in digest),
            "proof_bytes": len(proof), "proof_sha256": sha(proof)}


def common(release, genesis, segment, data):
    block, ctx = context(release, genesis, segment)
    return {"segment": segment, "specification": release["specification"], "pin": release["pin"],
            "join_key": release["join_key"], "context_input": block, "context": ctx,
            "object_bytes": len(data), "object_sha256": sha(data)}


def verify_history(genesis, release, segment, anchors, shard, data):
    out = common(release, genesis, segment, data)
    need(shard in genesis.shards, "the shard is not in the scheme")
    start = anchors[genesis.shards.index(shard)]
    role, suffixes, weight, proof = decode(data, False, 1)
    end = shard + suffixes[0]
    out.update(role=role, weight=weight, shard=shard, start=start, end=end, proof=None)
    if role == 0:
        need(end == start, "no proof, but the end state is not the start state")
        return out
    need(count(end) > count(start), "the end state is not after the start state")
    need(weight == 1 if role <= 3 else weight >= 2, "the weight does not fit the role")
    statement = listed(start, end) + out["context"] + release["join_key"] + [weight]
    circuit = "join" if role == 4 else "wraps[%d]" % (role - 1)
    out["proof"] = proof_record(circuit, statement, proof)
    return out


def verify_network(genesis, release, segment, anchors, data):
    out = common(release, genesis, segment, data)
    role, suffixes, weight, proof = decode(data, True, len(genesis.shards))
    ends = [shard + suffix for shard, suffix in zip(genesis.shards, suffixes)]
    digest, changed = [0] * 8, []
    for slot, (start, end) in enumerate(zip(anchors, ends)):
        if end == start:
            continue
        need(count(end) > count(start), "an end state differs from its anchor without being after it")
        entry = listed(start, end)
        block = [2] + digest + entry + [0, 0, 0]
        digest = sponge(block)
        changed.append({"slot": slot, "position": len(changed), "listed": entry,
                        "input": block, "digest": digest})
    n = len(changed)
    need(role == min(n, 2), "the role does not fit the number of changed shards")
    out.update(role=role, slots=len(ends), weight=weight, anchors=anchors, ends=ends,
               changed=changed, proof=None)
    if n:
        need(weight >= 2 * n, "the weight is below two per changed shard")
        statement = ([0] * 11 + [0] + [0] * 8 + [0] * 23 + [n] + digest + [0] * 23 + [2]
                     + out["context"] + release["join_key"] + [weight])
        out["proof"] = proof_record("merge_leaf" if role == 1 else "join", statement, proof)
    out["tree_leaves"], out["tree_root"], out["network_state"] = network_tree(ends, genesis)
    return out


def check_schedule(schedule, releases):
    """Section 8: numbering, and the release of every step, before any proof is read."""
    need(len(schedule) >= 1, "schedule: no segment")
    need(len(schedule) <= MAX_STEPS, "schedule: too many segments")
    steps = []
    for i, step in enumerate(schedule):
        need(step["segment"] == i, "schedule: segments must be numbered 0, 1, 2, ... in order")
        release = releases.get(bytes.fromhex(step["pin"]))
        need(release is not None, "schedule: no loaded release has the pin of a segment")
        need(release["specification"] == step["specification"],
             "schedule: the pinned release has another specification")
        closing = None if step.get("closing") is None else bytes.fromhex(step["closing"])
        need(closing is None or len(closing) == 40, "schedule: closing state is not 40 bytes")
        steps.append((release, closing))
    return steps


def verify_chain(genesis, steps, objects, history=None):
    """Network objects of consecutive segments, optionally followed by a history.

    history is (shard, data). Returns the records of the network objects and of the history.
    """
    anchors, records = genesis.states, []
    total = len(objects) + (history is not None)
    need(total == len(steps), "schedule: one closing checkpoint per closed segment is needed")
    for i, data in enumerate(objects):
        release, closing = steps[i]
        record = verify_network(genesis, release, i, anchors, data)
        # Every step's "closing" applies to its network object, the last step included.
        # A history has no network object, so the last step's "closing" is then not used.
        need(closing is None or record["network_state"] == closing,
             "schedule: the segment is not closed with the pinned network state")
        records.append(record)
        anchors = record["ends"]
    last = None
    if history is not None:
        i = len(steps) - 1
        last = verify_history(genesis, steps[i][0], i, anchors, *history)
    return records, last


# ---------------------------------------------------------------- comparison with the vectors

class Tally:
    def __init__(self):
        self.compared = self.matched = 0
        self.mismatches = []

    def check(self, name, ours, recorded):
        self.compared += 1
        if ours == recorded:
            self.matched += 1
        else:
            self.mismatches.append("%s: computed %.120r recorded %.120r" % (name, ours, recorded))


def as_recorded(key, value):
    """Puts a computed value into the notation of the vector files."""
    if value is None:
        return None
    if key in ("join_key", "context_input", "context", "listed", "input", "digest", "statement"):
        return " ".join(map(str, value))
    if key in ("anchors", "ends", "tree_leaves"):
        return [x.hex() for x in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def compare(tally, where, ours, recorded):
    """Compares every computed field; a recorded field that was not computed is a mismatch."""
    for key in sorted(set(recorded) - set(ours) - {"object"}):
        tally.check(where + key, "(not computed)", recorded[key])
    for key, value in ours.items():
        theirs = recorded.get(key)
        if key == "proof" and value is not None and theirs is not None:
            compare(tally, where + "proof.", value, theirs)
        elif key == "changed":
            tally.check(where + "changed.length", len(value), len(theirs))
            for i, (a, b) in enumerate(zip(value, theirs)):
                compare(tally, "%schanged[%d]." % (where, i), a, b)
        else:
            tally.check(where + key, as_recorded(key, value), theirs)


class Folder:
    def __init__(self, path):
        self.path = path

    def read(self, name):
        with open(os.path.join(self.path, os.path.basename(name)), "rb") as f:
            return f.read()

    def json(self, name):
        return json.loads(self.read(name))

    def releases(self, schedule):
        """A release is loaded under the ID in its manifest's file name, never the step's."""
        out = {}
        for step in schedule:
            name = step.get("manifest")
            if name:
                ids = [i for i in SUPPORTED if name == "manifest-%s.json" % i]
                need(ids, "manifest: no supported specification ID")
                release = load_release(self.read(name), bytes.fromhex(step["pin"]), ids[0])
                out[release["pin"]] = release
        return out


def case_inputs(folder, case):
    """The trusted genesis, the object files and the requested shard of a case."""
    genesis = Genesis(case["genesis"])
    objects = [folder.read(s["object"]) for s in case["segments"]]
    history = case.get("history")
    if history:
        history = (bytes.fromhex(history["shard"]), folder.read(history["object"]))
    return genesis, objects, history


def run_case(folder, case):
    tally = Tally()
    genesis, objects, history = case_inputs(folder, case)
    tally.check("genesis.bytes", genesis.bytes.hex(), case["genesis"]["bytes"])
    tally.check("genesis.digest", genesis.digest.hex(), case["genesis"]["digest"])
    steps = check_schedule(case["schedule"], folder.releases(case["schedule"]))
    records, last = verify_chain(genesis, steps, objects, history)
    for i, (ours, recorded) in enumerate(zip(records, case["segments"])):
        compare(tally, "segments[%d]." % i, ours, recorded)
    result = {"accepted": True, "segment": len(steps) - 1}
    if last:
        compare(tally, "history.", last, case["history"])
        result["end"] = last["end"].hex()
    else:
        result["ends"] = [x.hex() for x in records[-1]["ends"]]
        result["network_state"] = records[-1]["network_state"].hex()
    tally.check("result", result, case["result"])
    proofs = ["%s:%s" % (r["proof"]["circuit"], r["proof"]["artifact_statement"].hex()[:16])
              if r["proof"] else "none" for r in records + ([last] if last else [])]
    return tally, proofs


def run_refused(folder, entry):
    """Returns the reason of the refusal, or None if the outer checks accept."""
    case = folder.json(entry["case"] + ".json")
    genesis, objects, history = case_inputs(folder, case)
    schedule = case["schedule"]
    if "schedule" in entry:
        schedule = entry["schedule"]
        objects = objects[:entry["objects"]]
        assert len(objects) == entry["objects"]
        history = None
    else:
        data = bytearray(history[1] if history else objects[-1])
        for offset, hexed in entry["edits"]:
            patch = bytes.fromhex(hexed)
            assert offset + len(patch) <= len(data)
            data[offset:offset + len(patch)] = patch
        if entry.get("truncate") is not None:
            del data[entry["truncate"]:]
        data = bytes(data) + bytes.fromhex(entry["append"])
        if history:
            history = (history[0], data)
        else:
            objects[-1] = data
    try:
        steps = check_schedule(schedule, folder.releases(schedule))
        verify_chain(genesis, steps, objects, history)
    except Refused as e:
        return str(e)
    return None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: verify_outer.py <vectors folder>")
    folder = Folder(sys.argv[1])
    failures = 0

    good, total = load_constants(folder.json("poseidon2.json"))
    print("poseidon2 known answers: %d/%d" % (good, total))
    failures += total - good

    listed_files, sums_good = set(), 0
    lines = folder.read("SHA256SUMS").decode().splitlines()
    for line in lines:
        digest, name = line.split(None, 1)
        listed_files.add(name)
        sums_good += sha(folder.read(name)).hex() == digest
    unlisted = set(os.listdir(folder.path)) - listed_files - {"SHA256SUMS"}
    print("SHA256SUMS: %d/%d lines match, %d files not listed" % (sums_good, len(lines), len(unlisted)))
    failures += len(lines) - sums_good + len(unlisted)

    cases = sorted(n for n in listed_files
                   if n.endswith(".json") and not n.startswith("manifest-")
                   and n not in ("poseidon2.json", "refused.json"))
    compared = matched = 0
    for name in cases:
        try:
            tally, proofs = run_case(folder, folder.json(name))
        except Refused as e:
            print("case %-22s REFUSED: %s" % (name[:-5], e))
            failures += 1
            continue
        compared += tally.compared
        matched += tally.matched
        failures += len(tally.mismatches)
        print("case %-22s %3d/%-3d matched; proof %s"
              % (name[:-5], tally.matched, tally.compared, ", ".join(proofs)))
        for m in tally.mismatches:
            print("  MISMATCH " + m)

    entries = folder.json("refused.json")
    refused = same_reason = 0
    for i, entry in enumerate(entries):
        reason = run_refused(folder, entry)
        if reason is None:
            failures += 1
            print("refused[%2d] ACCEPTED (wrong): %s, %s" % (i, entry["case"], entry["what"]))
            continue
        refused += 1
        same = reason == entry["reason"]
        same_reason += same
        note = "" if same else " (reference: %s)" % entry["reason"]
        print("refused[%2d] %s: %s%s" % (i, entry["case"], reason, note))

    print("summary: %d cases, %d/%d values matched; %d/%d refused entries refused (%d with the "
          "reference reason); %d failures"
          % (len(cases), matched, compared, refused, len(entries), same_reason, failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
