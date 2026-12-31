#!/usr/bin/env python3
"""The 33 constraint parts of `Tree` without a test in section 10.7: a forged or harmless witness for 14 of them.

FALSE      all other constraints and both buses hold, and the public statement is false (reference verifier rejects the
           stream read from the rows and, by collision resistance, no other stream exists for these roots)
HARMLESS   all other constraints and both buses hold, the rows differ from every honest witness, the statement is true
The 19 other parts are implied; the reasons are in IMPLIED, those about the topology are searched in topology.py.

Every witness is checked twice: rejected with all constraints, by exactly the named part; accepted when it is left out.
The model is taken from the module named in the environment variable TREEMODEL (default: treemodel), so that a changed
layout with the same cell names and constraint names can be tested with the same file.
usage: python3 tree_forgeries.py [seed]
"""
import importlib
import os
import random
import sys

tm = importlib.import_module(os.environ.get("TREEMODEL", "treemodel"))
P, TAU = tm.P, 1893456000


def by(v):
    return b"".join(x.to_bytes(2, "big") for x in v)


def bitkey(rng, prefix, tail_zero=False):
    """32-byte key whose first bits are `prefix` (string of 0/1), the rest random."""
    n = int(prefix, 2) << (256 - len(prefix)) | rng.getrandbits(256 - len(prefix))
    return ((n >> 1 << 1) if tail_zero else n).to_bytes(32, "big")


def blocks(msg):
    m = msg + b"\x80" + bytes((55 - len(msg)) % 64) + (8 * len(msg)).to_bytes(8, "big")
    return [m[i:i + 64] for i in range(0, len(m), 64)]


def node_blocks(r, left, right):
    return blocks(bytes([1, tm.dep(r)]) + by(r["reg"]) + by(left) + by(right))


def read_stream(rows):
    ops, batch = [], []
    for r in rows:
        if tm.real(r) != 1:
            continue
        if r["kN"]:
            ops.append(("N", tm.dep(r)))
        elif r["kL"]:
            ops.append(("L",))
            batch.append((by(r["reg"]), by(r["lh1"][:14]) + bytes(r["lh1"][14:16]) + r["ldep"].to_bytes(2, "big")))
        elif r["kO"]:
            ops.append(("O", tm.dep(r), by(r["reg"]), by(r["lh1"]), by(r["rh1"])))
        elif r["kV"]:
            ops.append(("OL", by(r["reg"]), by(r["lh0"][:15]) + bytes([r["lh0"][15], r["lss"]])))
        else:
            ops.append(("S", by(r["h1"])))
    return ops, batch


def pv_of(rows, n=None):
    root = rows[-1]
    old = by(root["h0"]) if root["ho"] else None
    ops, batch = read_stream(rows)
    n = len(batch) if n is None else n
    return tm.public_values(old, by(root["h1"]), TAU, n), old, by(root["h1"]), ops, batch, n


def counters(rows):
    cnt = 0
    for i, r in enumerate(rows):
        cnt += r["kL"]
        r["cnt"] = cnt


def old_leaf(rng, k):
    return ("OL", k, tm.leaf_value(rng.randbytes(32), TAU - 1))


# ------------------------------------------------------------------------- false statements

def f_kO(rng):
    """Root junction of depth 0 over (new part, S): flags N + S - O. The new digest is requested by nobody."""
    old = {bitkey(rng, p): rng.randbytes(32) for p in ("00", "01", "10", "11")}
    ops, batch, _, _ = tm.make_round(old, {bitkey(rng, "00"): rng.randbytes(32)}, TAU)
    rows = tm.fill_rows(ops, batch, TAU, False)
    r = rows[-1]
    assert r["kN"] and rows[-2]["kS"] and tm.dep(r) == 0
    r["kO"], r["kS"] = P - 1, 1
    r["oj"], r["oi"], r["lb"], r["rb"] = [0] * 16, [0] * 16, [0] * 16, [0] * 16
    r["h1"] = tm.limbs(rng.randbytes(32))
    return rows


def f_kV(rng):
    """A padding row with flags O - V cancels the leaf pieces of a new leaf and asks for another message instead."""
    key = bitkey(rng, "0", tail_zero=True)
    old = {bitkey(rng, p): rng.randbytes(32) for p in ("10", "11")}
    ops, batch, _, _ = tm.make_round(old, {key: rng.randbytes(32)}, TAU)
    left, right = rng.randbytes(32), rng.randbytes(32)

    def cheat(i, r, rows):
        if r["kL"]:
            r["h1"] = tm.limbs(tm.sha256(b"\x00\xff" + key + left + right))
    rows = tm.fill_rows(ops, batch, TAU, True, log_height=4, cheat=cheat)
    leaf = next(r for r in rows if r["kL"])
    p = rows[2]
    p["kO"], p["kV"] = 1, P - 1
    p["oj"][15] = p["oi"][15] = 1
    p["reg"], p["kb"], p["lh0"], p["lss"], p["midn"] = list(leaf["reg"]), leaf["kb"], list(leaf["lh0"]), leaf["lss"], leaf["midn"]
    p["lb"] = tm.bits_msb(p["reg"][15])
    p["lh1"], p["rh1"] = tm.limbs(left), tm.limbs(right)
    return rows


def with_bad_O(rng, change):
    """An opened junction O at depth 9 becomes the child of a new junction; `change` spoils its region."""
    pre = "101100110"
    old = {bitkey(rng, pre + "0"): rng.randbytes(32), bitkey(rng, pre + "1"): rng.randbytes(32)}
    ops, batch, _, _ = tm.make_round(old, {bitkey(rng, "1011000"): rng.randbytes(32)}, TAU)
    assert any(o[0] == "O" and o[1] == 9 for o in ops)

    def cheat(i, r, rows):
        if r["kO"]:
            change(r)
            h = tm.limbs(tm.hash_node(by(r["lh1"]), by(r["rh1"]), 9, by(r["reg"])))
            r["h0"], r["h1"] = list(h), list(h)
    return tm.fill_rows(ops, batch, TAU, True, cheat=cheat)


def f_oj(rng):
    def change(r):
        r["oj"] = [1, P - 1, 0, 3, P - 2] + [0] * 11          # sum 1, weighted sum 0, prefix sums 1 0 0 3 1 1 ...
        r["reg"][2] = rng.randrange(1, 1 << 16)
    return with_bad_O(rng, change)


def f_oi(rng):
    def change(r):
        r["oi"] = [0] * 16
        r["oi"][11], r["oi"][12] = 3, P - 2                    # sum 1, weighted sum 9; bits up to 10 count as "before d"
        r["reg"][0] |= 1 << (15 - 10)
        r["lb"] = tm.bits_msb(r["reg"][0])
    return with_bad_O(rng, change)


def f_T2lc(rng):
    """A padding row is taken as the left child of a junction: an opaque old node with a freely chosen new digest."""
    B = bitkey(rng, "00010011")
    ops = [("L",), ("S", rng.randbytes(32)), old_leaf(rng, B), ("N", 7), ("N", 3)]
    batch = [(bitkey(rng, "0000"), rng.randbytes(32))]
    fake = tm.limbs(rng.randbytes(32))

    def cheat(i, r, rows):
        if r["kS"]:
            r["h1"] = fake
    rows = tm.fill_rows(ops, batch, TAU, True, cheat=cheat)
    pad = len(rows) - 5
    s = rows.pop(pad + 1)
    rows.insert(0, s)                                           # now a padding row
    s["kS"], s["lc"], s["idx"], s["ss"] = 0, 1, 0, 1
    L, V, N7, N3 = rows[-4:]
    for i, r in enumerate((L, V, N7, N3)):
        r["idx"] = i
    V["ss"], N7["ss"], N7["lss"], N3["ss"], N3["lss"] = 1, 1, 1, 0, 0
    rows[1:] = [tm.zero_row() for _ in range(3)] + [L, V, N7, N3]
    counters(rows)
    return rows


def f_T13ob(rng):
    """share = 1 without ob: the count ob - share = -1 cancels the first block of the junction's own new-side hash; the
    second block then continues from the value-hash block of the new leaf."""
    a, b = bitkey(rng, "00"), bitkey(rng, "01")
    ops = [old_leaf(rng, a), ("L",), ("N", 1)]

    def cheat(i, r, rows):
        if r["kN"]:
            leaf = rows[-1]
            r["share"], r["mido"], r["midn"] = 1, leaf["mido"], leaf["mido"]
            vb = blocks(b"\x82\x58\x20" + batch[0][1] + b"\x1a" + TAU.to_bytes(4, "big"))[0]
            r["h1"] = tm.state_limbs(tm.compress(tm.compress(tm.IV256, vb), node_blocks(r, r["lh1"], r["rh1"])[1]))
    batch = [(b, rng.randbytes(32))]
    return tm.fill_rows(ops, batch, TAU, False, cheat=cheat)


def f_T13mid(rng):
    """The shared old-side hash continues from the first block of another junction."""
    old = {bitkey(rng, p): rng.randbytes(32) for p in ("00", "010", "011", "1")}
    ops, batch, _, _ = tm.make_round(old, {bitkey(rng, "011"): rng.randbytes(32)}, TAU)

    def cheat(i, r, rows):
        if r["kN"] and r["ob"] and r["lh0"] == r["lh1"]:
            other = next((q for q in rows if q["kN"] and not q["share"]), None)
            if other is None or any(q["share"] for q in rows):
                return
            r["share"], r["mido"] = 1, other["midn"]
            first = node_blocks(other, other["lh1"], other["rh1"])[0]
            r["h0"] = tm.state_limbs(tm.compress(tm.compress(tm.IV256, first), node_blocks(r, r["lh0"], rows[-1]["h0"])[1]))
    rows = tm.fill_rows(ops, batch, TAU, False, cheat=cheat)
    assert any(r["share"] for r in rows)
    return rows


def f_cnt(rng):
    rows = honest(rng)
    for r in rows:
        r["cnt"] += 5
    return rows


def honest(rng, log_height=5):
    old = {rng.randbytes(32): rng.randbytes(32) for _ in range(6)}
    new = {rng.randbytes(32): rng.randbytes(32) for _ in range(3)}
    ops, batch, _, _ = tm.make_round(old, new, TAU)
    return tm.fill_rows(ops, batch, TAU, True, log_height=log_height)


# ------------------------------------------------------------------------- harmless witnesses

def h_kS(rng):
    """A padding row with flags O - S that only asks for one more (true) hash."""
    rows = honest(rng)
    p = rows[1]
    p["kO"], p["kS"], p["midn"] = 1, P - 1, 1 << 20
    p["oj"][0] = p["oi"][0] = 1
    p["h1"] = tm.limbs(tm.hash_node(bytes(32), bytes(32), 0, bytes(32)))
    return rows


def h_ho(rng):
    rows = honest(rng)
    rows[1]["ho"] = 5
    return rows


def h_rdb(rng):
    rows = honest(rng)
    r = next(r for r in rows if r["radv"])
    r["rdb"] = [sum(x << t for t, x in enumerate(r["rdb"]))] + [0] * 7
    return rows


def h_ladv(rng):
    rows = honest(rng)
    rows[1]["ladv"] = rows[1]["ldep"] = 1
    return rows


def permuted(rng, part):
    """Rows A, B exchanged against the post-order; wrong subtree starts make every junction find its true child."""
    kB, kA, kC, kD = (bitkey(rng, p) for p in ("0", "10", "110", "111"))
    if part == "T4.term":
        ops = [old_leaf(rng, kB), old_leaf(rng, kA), ("L",), ("N", 1), ("N", 0)]
        batch = [(kC, rng.randbytes(32))]
        rows = tm.fill_rows(ops, batch, TAU, False)
        ss = [2, 0, 1, 2, 0]
    else:
        ops = [old_leaf(rng, kB), old_leaf(rng, kA), old_leaf(rng, kC), ("L",), ("N", 2), ("N", 1), ("N", 0)]
        batch = [(kD, rng.randbytes(32))]
        rows = tm.fill_rows(ops, batch, TAU, False)
        ss = [0, 1, 2, 3, 1, 2, 0]
    n = len(ops)
    R = rows[-n:]
    R[0], R[1] = R[1], R[0]
    rows[-n:] = R
    for i, r in enumerate(R):
        r["idx"], r["ss"] = i, ss[i]
    where = {tuple(r["h1"]): r for r in R}
    for r in R:
        if r["kN"]:
            r["lss"] = where[tuple(r["lh1"])]["ss"]
    counters(rows)
    tm.SKIP = set()
    assert tm.verify_consistency(ops, by(R[-1]["h0"]), by(R[-1]["h1"]), batch, TAU)     # the statement is true
    return rows


FALSE = {"T1.kO": f_kO, "T1.kV": f_kV, "T1.oj": f_oj, "T1.oi": f_oi, "T2.lc": f_T2lc, "T13.ob": f_T13ob,
         "T13.mid": f_T13mid, "T14.cnt": f_cnt}
HARMLESS = {"T1.kS": h_kS, "T1.ho": h_ho, "T1.rdb": h_rdb, "T2.ladv": h_ladv,
            "T4.term": lambda rng: permuted(rng, "T4.term"), "T4.junc": lambda rng: permuted(rng, "T4.junc")}
IMPLIED = {
    "T1.kN": "kN outside {0,1}: T2 makes ladv = radv = 0, then T12 (one advised child) reads kN = 0",
    "T1.kL": "a value outside {0,1} needs S, O, O_L or N on the same row (T1 real). With S, O, O_L: T6 gives ho = 1 and kL*ho = 0. "
             "With N alone: kL = -1, real = 0, but N needs a real row before it (T18, T14) and T16 then demands real = 1",
    "T1.lc": "T18: lc = 1 - next.kN on real rows; T15: 0 on the last row; T2: 0 on padding",
    "T1.lho": "N: equals ho of a sent record (bus TREE); other rows: T2",
    "T1.rho": "N: T19 copies ho of the previous real row; other rows: T2",
    "T1.ladv": "N: equals adv of a sent record; other rows: T2",
    "T1.radv": "N: T19 copies adv; other rows: T2",
    "T1.ob": "T7: ob = lho*rho with both Boolean",
    "T1.share": "share = f with ob = 1: the digest tuple has idx 5+3f, the second block 3+3f, 4+3f, all with count 1 and midn (T13); "
                "only pieces 0, 1 can have a count other than 1, so f in {-1, 0, 1}; f = -1 gives tuple 0 the count 2-f = 3",
    "T1.real": "two kinds on one row: real = 2 forces a padding row before, lc = 0 (T2), so a junction after it (T18), whose left "
               "child would have idx -1; topology.py",
    "T6.ho": "ho = 0 gives h0 = 0 (T5) = h1 (T6): for O, O_L SHA-256 would output zero; an S has no advice, so its parent has "
             "ob = 0 and one opaque child (T12)",
    "T7.ob": "ob = 0 with two old children: ho = 2; ob = 1 with one: ho = 0, h0 = 0 and the old-side hash would be zero; with none: "
             "ho = -1. Other rows: T8 and T20 force h0 = lh0 = previous h0, a fixed point of the hash",
    "T14.kN": "the pair (last, first) receives a left child with idx ss - 1 = -1 (T15 ss), which no row sends; topology.py",
    "T15.real": "last row padding: all rows are padding (T16), cnt = 0, but the wrapper demands n >= 1. NOT implied without "
                "the wrapper check: then any two roots are accepted (shown below)",
    "T15.lc": "nobody can receive the last row: a junction needs a right subtree that starts after it; topology.py",
    "T15.ss": "the root of the rows before ss has lc = 1 (T18) and no receiver; topology.py",
    "T16": "every record spans idx - ss + 1 rows = size of its subtree; the root spans its own segment only, but all real rows are "
           "below it; topology.py",
    "T18.lc": "T4 and T15 (ss) make the root span all rows, so each row is a child exactly once and lc is fixed by the bus; topology.py",
    "T18.kN": "a first real row N has no terminal with idx 0 below the root, so the root cannot have ss = 0; topology.py",
}


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    rng = random.Random(seed)
    for table, label in ((FALSE, "FALSE"), (HARMLESS, "HARMLESS")):
        for name, make in table.items():
            k = 0
            for _ in range(20):
                rows = make(rng)
                pv, old, new, ops, batch, n = pv_of(rows, None if name != "T14.cnt" else rows[-1]["cnt"])
                ref = tm.verify_consistency(ops, old, new, batch, TAU) and n == len(batch)
                tm.SKIP = set()
                bad = {b[0] for b in tm.check_tree(rows, pv, first_only=False)}
                assert bad == {name}, (name, bad)
                tm.SKIP = {name}
                why = []
                assert tm.wrapper_ok(old, new, TAU, n) and tm.circuit_accepts(rows, pv, why=why), (name, why)
                tm.SKIP = set()
                assert not ref or label == "HARMLESS"
                k += 1
            print("%-8s %-8s %d witnesses: rejected by this part only, accepted without it%s"
                  % (name, label, k, "; " + (make.__doc__ or "").split("\n")[0].strip() if make.__doc__ else ""))
    for name, why in IMPLIED.items():
        print("%-8s IMPLIED  %s" % (name, why))
    assert len(FALSE) + len(HARMLESS) + len(IMPLIED) == 33
    # T15.real without the wrapper check n >= 1
    rows = [tm.zero_row() for _ in range(8)]
    rows[-1]["ho"], rows[-1]["h0"], rows[-1]["h1"] = 1, tm.limbs(rng.randbytes(32)), tm.limbs(rng.randbytes(32))
    pv = tm.public_values(by(rows[-1]["h0"]), by(rows[-1]["h1"]), TAU, 0)
    assert {b[0] for b in tm.check_tree(rows, pv, first_only=False)} == {"T15.real"}
    tm.SKIP = {"T15.real"}
    assert tm.circuit_accepts(rows, pv)
    tm.SKIP = set()
    print("T15.real with n = 0: a table of padding rows proves any pair of roots if T15.real is missing")


if __name__ == "__main__":
    main()
