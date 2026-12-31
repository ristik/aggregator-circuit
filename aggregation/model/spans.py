"""Separate model of the span statement and its History and Tree tables.

Writes testdata/spans.json: random valid spans with the public values and the
SHA-256 of the used rows of both tables. It is a short form of
the model written for the review of the circuit and shares no code with the prover.
Message numbers are replaced by their order of appearance in the rows.
"""
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent / "model"))
import treemodel as tm  # noqa: E402

P = 2**31 - 2**24 + 1
NONE = bytes(32)


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u64(x):
    return x.to_bytes(8, "big")


def inverse(x):
    return pow(x % P, P - 2, P)


def limbs(b):
    return [b[i] << 8 | b[i + 1] for i in range(0, len(b), 2)]


def low_bits(x):
    return [x >> i & 1 for i in range(8)]


# The statement.

def shard_id(bits):
    text = "".join(map(str, bits + [1])).ljust(264, "0")
    return int(text, 2).to_bytes(33, "big")


def encode(state):
    peaks = b"".join(state["peaks"])
    return (state["shard"] + u64(state["count"]) + u64(state["round"]) + u64(state["time"]) + state["root"]
            + u64(state["leaves"]) + sha(b"\2", u64(state["count"]), peaks))


def encode_entry(e):
    return e["shard"] + u64(e["round"]) + e["previous"] + e["root"] + u64(e["time"])


def append(count, peaks, leaf):
    peaks = list(peaks)
    while count & 1:
        leaf = sha(b"\1", peaks.pop(), leaf)
        count >>= 1
    return peaks + [leaf]


def step(state, e, n):
    assert e["round"] > state["round"] and e["time"] >= state["time"]
    assert e["previous"] == state["root"] != e["root"] != NONE
    leaf = sha(b"\0", encode_entry(e))
    return dict(shard=state["shard"], count=state["count"] + 1, round=e["round"], time=e["time"], root=e["root"],
                leaves=state["leaves"] + n, peaks=append(state["count"], state["peaks"], leaf))


# Random spans.

def encode_proof(batch, ops):
    out = struct.pack(">I", len(batch))
    for key, tx in batch:
        out += key + struct.pack(">H", len(tx)) + tx
    for op in ops:
        kind, args = op[0], op[1:]
        out += bytes(["SLNO".index(kind) if kind != "OL" else 4])
        if kind == "OL":
            out += args[0] + struct.pack(">H", len(args[1])) + args[1]
        else:
            out += b"".join(x if isinstance(x, bytes) else bytes([x]) for x in args)
    return out


def random_span(rng, depth):
    """A few changes after a random start. Returns the start and (entry, batch, ops, state) for each."""
    bits = [rng.randrange(2) for _ in range(depth)]
    shard = shard_id(bits)
    room = 256 - depth
    start = int("0" + "".join(map(str, bits)), 2) << room

    def keys(n, taken):
        """New keys under the shard, some close to an earlier one."""
        out = set()
        for _ in range(4 * n):
            key = start | (rng.getrandbits(room) if room else 0)
            if taken and room and rng.random() < .4:
                key = int.from_bytes(rng.choice(sorted(taken)), "big") ^ 1 << rng.randrange(min(room, 40))
            key = key.to_bytes(32, "big")
            if len(out) < n and key not in taken:
                out.add(key)
        return sorted(out)

    old = {}
    state = dict(shard=shard, count=0, round=0, time=rng.choice([0, 65535, 70000, 2**31]), root=NONE, leaves=0, peaks=[])
    if room > 3 and rng.random() < .7:
        old = {key: tm.leaf_value(rng.randbytes(32), 70000) for key in keys(rng.randrange(1, 20), {})}
        count = rng.choice([1, 2, 3, 2**rng.randrange(1, 63) - 1, rng.getrandbits(63) | 1, 2**64 - 40])
        root = tm.build(sorted((k, v, False) for k, v in old.items())).h
        extra = rng.choice([0, 1, 2**24 - 1, rng.getrandbits(40)])
        state.update(count=count, round=rng.choice([1, 2**24 - 1, 2**48 - 1, rng.getrandbits(62) + 1]), root=root,
                     leaves=min(2**64 - 500, count + extra), peaks=[rng.randbytes(32) for _ in range(count.bit_count())])
        state["leaves"] = max(state["leaves"], count)
    first, changes = state, []
    for _ in range(rng.choice([1, 2, 3, 5])):
        new = {key: rng.randbytes(32) for key in keys(rng.choice([1, 1, 2, 3, 8]), old)}
        if not new:
            break
        time = max(65536, state["time"] + rng.choice([0, 0, 1, 255, 256, 2**16, 2**24]))
        ops, batch, _, root = tm.make_round(old, new, time, open_all=rng.random() < .3)
        gap = rng.choice([1, 1, 2, 2**24 - 1, 2**24, 2**48, rng.getrandbits(50) + 1])
        e = dict(shard=shard, round=state["round"] + gap, previous=state["root"], root=root, time=time)
        state = step(state, e, len(batch))
        changes.append((e, batch, ops, state))
        old.update({key: tm.leaf_value(tx, time) for key, tx in new.items()})
    return first, changes


# The History table.

SCALARS = """open change close seq head finish n n_inv present root_inv diff_inv count_inv time_inv round_inv level bit
partial live take closing_take low_left low_right mid id pop parity odd_end odd_length""".split()
ARRAYS = dict(pos=65, data=64, shard=33, aux=32, xbits=8, ybits=8, carries=8, gap=8, gap_carry=2, slot=16, acc=16, tail=5)


def carries(x, y, extra=0):
    return [(x % 2**m + y % 2**m + extra) >> m for m in (24, 48)]


def row(state, seq, p, descending, aux):
    """The cells common to all passes."""
    r = {name: 0 for name in SCALARS} | {name: [0] * n for name, n in ARRAYS.items()}
    data = encode(state)[33:97]
    r.update(seq=seq, data=list(data), shard=list(state["shard"]), aux=aux, present=int(state["root"] != NONE),
             root_inv=inverse(sum(state["root"])), count_inv=inverse(sum(data[:8])), round_inv=inverse(sum(data[8:16])))
    r["pos"][p] = 1
    r["ybits"] = low_bits((r["shard"] + aux)[p])
    if p < 64:
        level = 63 - p if descending else p
        byte = state["count"] >> level // 8 * 8 & 255
        seen = range(level % 8 + 1, 8) if descending else range(level % 8)
        r.update(level=level, bit=state["count"] >> level & 1, xbits=low_bits(data[p]),
                 partial=sum(byte & 1 << i for i in seen))
    return r


def boundary(state, seq, opening, number):
    message = b"\2" + u64(state["count"]) + b"".join(state["peaks"])
    gap = state["leaves"] - state["count"]
    tail, taken = message[:9], 0
    for p in range(65):
        r = row(state, seq, p, True, list(sha(message)))
        r["open" if opening else "close"] = 1
        r.update(id=number, gap=list(u64(gap)), gap_carry=carries(state["count"], gap), pop=taken, parity=taken % 2,
                 tail=[tail[0]] + limbs(tail[1:]))
        if opening and p < 8:
            r["carries"] = low_bits(r["gap"][p])
        if p == 64:
            r.update(finish=1, odd_end=taken % 2, odd_length=taken * (taken % 2))
        elif r["bit"]:
            peak = state["peaks"][taken]
            taken += 1
            r.update(take=1, closing_take=int(not opening), slot=limbs(peak), low_left=peak[23])
            tail = peak[23:]
        yield r


def change(old, new, entry, n, seq, numbers):
    rounds, elapsed = new["round"] - old["round"] - 1, new["time"] - old["time"]
    acc, merging = sha(b"\0", encode_entry(entry)), True
    levels = [i for i in range(63, -1, -1) if old["count"] >> i & 1]
    peaks = dict(zip(levels, old["peaks"]))
    for p in range(65):
        r = row(new, seq, p, False, list(u64(rounds) + u64(elapsed) + bytes(16)))
        r["change"] = 1
        if p == 0:
            square = sum((a - b)**2 for a, b in zip(old["root"], new["root"]))
            r.update(head=1, id=next(numbers), n=n, n_inv=inverse(n), diff_inv=inverse(square),
                     time_inv=inverse(sum(u64(new["time"])[4:6])),
                     carries=carries(old["count"], 0, 1) + carries(old["round"], rounds, 1)
                     + carries(old["time"], elapsed) + carries(old["leaves"], n))
        if merging:
            r.update(live=1, acc=limbs(acc))
            if r["bit"]:
                peaks[p], merging = acc, False
            else:
                left = peaks.pop(p)
                r.update(slot=limbs(left), low_left=left[31], low_right=acc[31], mid=next(numbers))
                acc = sha(b"\1", left, acc)
        if r["bit"]:
            r["slot"] = limbs(peaks[p])
        yield r


def history(first, changes, numbers):
    rows, old = list(boundary(first, 0, True, next(numbers))), first
    for seq, (entry, batch, _, new) in enumerate(changes, 1):
        rows += change(old, new, entry, len(batch), seq, numbers)
        old = new
    rows += boundary(old, len(changes), False, next(numbers))
    return [[r[name] for name in SCALARS] + sum((r[name] for name in ARRAYS), []) for r in rows]


# The Tree table.

def tree(first, changes, numbers):
    out = []
    shard = first["shard"]
    end = int.from_bytes(shard, "big")
    depth = 263 - (end & -end).bit_length() + 1
    marks = [int(i == depth // 16) for i in range(17)] + [int(depth < 256 and i == depth % 16) for i in range(16)]
    for seq, (entry, batch, ops, _) in enumerate(changes):
        time, base, known = entry["time"], len(out), {0: 0}  # known: numbers of this tape
        rows = [r for r in tm.fill_rows(ops, batch, time) if tm.real(r)]
        for r in rows:
            r["idx"] += base
            r["ss"] += base
            if r["kN"]:
                r["lss"] += base
            if r["kL"] and depth < 256:
                r["lb"] = tm.bits_msb(r["reg"][depth // 16])
            for name in ("midn", "mido"):
                if r[name] not in known:
                    known[r[name]] = next(numbers)
                r[name] = known[r[name]]
            cells = [r[name] for name in tm.SCALAR] + sum((r[name] for name in tm.VEC), [])
            cells += [int(r is rows[-1]), seq, time >> 24, time >> 8 & 0xffff, time & 255] + limbs(shard[:32]) + marks
            out.append(cells)
    return out


def digest(rows, columns, seen):
    for cells in rows:
        for i in columns:
            cells[i] = seen.setdefault(cells[i], len(seen))
    return sha(*(struct.pack("<I", x) for cells in rows for x in cells)).hex()


def main():
    rng = random.Random(1)
    out = []
    for depth in [0, 0, 1, 2, 7, 8, 9, 15, 16, 17, 33, 127, 200, 255, 256, 256]:
        first, changes = random_span(rng, depth)
        numbers, seen = iter(range(1, 2**24)), {0: 0}
        ends = encode(first) + encode(changes[-1][3])[33:]
        out.append(dict(
            start=encode(first).hex(), peaks=[p.hex() for p in first["peaks"]],
            changes=[[encode_entry(e).hex(), encode_proof(batch, ops).hex()] for e, batch, ops, _ in changes],
            public=[int.from_bytes(ends[i:i + 3], "big") for i in range(0, len(ends), 3)],
            history=digest(history(first, changes, numbers), [22, 23], seen),
            tree=digest(tree(first, changes, numbers), [16, 17], seen)))
    text = ",\n".join(json.dumps(span) for span in out)
    (ROOT / "testdata/spans.json").write_text(f"[\n{text}\n]\n")


if __name__ == "__main__":
    main()
