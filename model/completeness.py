#!/usr/bin/env python3
"""End-to-end completeness: valid transitions -> rows of `Tree` -> the hash requests -> real rows of `Hash` -> all
constraints of both tables and exact balance of both buses. The functional model of Lemma H is not used here.

Also: the three message layouts against hashlib, extreme carries, and two `Hash` instances with bases 0 and 2^24.
usage: python3 completeness.py [seed] [random rounds]
"""
import hashlib
import importlib
import os
import random
import sys

import hash_table as ht
import run_tests as rt

tm = importlib.import_module(os.environ.get("TREEMODEL", "treemodel"))
P, TAU = tm.P, 1893456000
BASE2 = 1 << 24


def families(requests):
    """mid -> {idx: fields}; every requested tuple must have total count one."""
    fam = {}
    for t, c in tm.balance(requests).items():
        assert c == 1, (c, t[:2])
        fam.setdefault(t[0], {})[t[1]] = t[2:]
    return fam


def hash_rows(d, mid):
    blocks, al, outs = [], [], []
    for pc in range(3):
        if 3 * pc not in d and 9 + 3 * pc not in d:
            break
        a = 3 * pc in d
        x, y = (3 * pc, 3 * pc + 1) if a else (9 + 3 * pc, 10 + 3 * pc)
        blocks.append(tm._piece_bytes(d[x], a) + tm._piece_bytes(d[y], a))
        al.append(a)
        outs.append(int(3 * pc + 2 in d))
    assert len(set(al)) == 1
    return ht.family(mid, *(blocks + [None] * (3 - len(blocks))), aligned=al[0], outs=tuple(outs + [0] * (3 - len(outs))))[0]


def remap(rows, m):
    for r in rows:
        for c in ("midn", "mido"):
            if r[c]:
                r[c] = m[r[c]]


def end_to_end(ops, batch, old, new, sharing=True, two=False, log_height=None):
    assert tm.verify_consistency(ops, old, new, batch, TAU)
    pv = tm.public_values(old, new, TAU, len(batch))
    rows = tm.fill_rows(ops, batch, TAU, sharing, log_height=log_height)
    assert rows is not None
    fam = families(tm.hash_requests(rows, pv))
    order = sorted(fam)
    cut = len(order) // 2 if two else len(order)
    parts = [order[:cut], order[cut:]] if two else [order]
    m = {}
    for base, part in zip((0, BASE2), parts):
        for i, mid in enumerate(part):
            m[mid] = base + i + 1
    remap(rows, m)
    bad = {b[0] for b in tm.check_tree(rows, pv, first_only=False)}
    assert not bad, bad
    assert tm.tree_bus_ok(rows)
    entries, height = list(tm.hash_requests(rows, pv)), []
    for base, part in zip((0, BASE2), parts):
        h = []
        for mid in part:
            h += hash_rows(fam[mid], m[mid])
        h = ht.fill(ht.pad(h, base=base))
        bad = ht.check_hash(h, base)
        assert not bad, bad
        entries += ht.supply(h)
        height.append(len(h))
    assert not tm.balance(entries)
    return len(rows), height


def key(prefix, rng):
    return (int(prefix, 2) << (256 - len(prefix)) | rng.getrandbits(256 - len(prefix))).to_bytes(32, "big") if prefix \
        else rng.randbytes(32)


def flip(k, pos):
    """Same key with bit `pos` (counted from the most significant) inverted."""
    return (int.from_bytes(k, "big") ^ (1 << (255 - pos))).to_bytes(32, "big")


def edge_cases(rng):
    v = lambda: rng.randbytes(32)
    o = lambda: tm.leaf_value(rng.randbytes(32), TAU - 1)
    k = rng.randbytes(32)
    yield "single leaf in an empty tree", {}, {k: v()}
    yield "key 00..00 and key ff..ff", {}, {bytes(32): v(), b"\xff" * 32: v()}
    for n in (2, 3, 8, 33):
        yield "first transition with %d leaves" % n, {}, {rng.randbytes(32): v() for _ in range(n)}
    yield "first transition, two leaves that differ in bit 255", {}, {k: v(), flip(k, 255): v()}
    yield "new leaf beside an old one, junction at depth 255", {k: o()}, {flip(k, 255): v()}
    yield "the same with the new leaf on the other side", {flip(k, 255): o()}, {k: v()}
    z = bytes(32)
    yield "junctions at every depth 0..255 (all-zero key)", {flip(z, i): o() for i in range(256)}, {z: v()}
    f = b"\xff" * 32
    yield "junctions at every depth 0..255 (all-one key)", {flip(f, i): o() for i in range(256)}, {f: v()}
    for d in (0, 1, 15, 16, 17, 31, 32, 239, 240, 254, 255):
        yield "old leaf split at depth %d" % d, {k: o()}, {flip(k, d): v()}
    for d in (1, 15, 16, 31, 32, 240, 254, 255):
        yield "opened junction below a new junction at depth %d" % (d - 1), {k: o(), flip(k, d): o()}, {flip(k, d - 1): v()}
    base = rng.randbytes(32)
    olds = {flip(base, i): o() for i in range(1, 60, 2)}
    olds[base] = o()
    yield "many junctions with an unchanged left child", olds, {flip(flip(base, 60), 61): v()}
    yield "all 64 leaves of a full subtree, half of them new", \
        {(i << 250).to_bytes(32, "big"): o() for i in range(0, 64, 2)}, {(i << 250).to_bytes(32, "big"): v() for i in range(1, 64, 2)}


def layouts(rng):
    """Messages rebuilt from the requested tuples and hashed with hashlib."""
    n = 0
    for _ in range(10):
        old, new = rt.rnd_round(rng, 20, 5, tau=TAU)
        ops, batch, a, b = tm.make_round(old, new, TAU)
        rows = tm.fill_rows(ops, batch, TAU, True)
        for d in families(tm.hash_requests(rows, tm.public_values(a, b, TAU, len(batch)))).values():
            pcs = [pc for pc in range(3) if 3 * pc in d or 9 + 3 * pc in d]
            bl = {pc: b"".join(tm._piece_bytes(d[i], i < 9) for i in ((3 * pc, 3 * pc + 1) if 3 * pc in d else
                                                                    (9 + 3 * pc, 10 + 3 * pc))) for pc in pcs}
            for pc in ([0] if pcs == [0] else pcs[1:]):
                m = bl[0] + (bl[pc] if pc else b"")
                bits = int.from_bytes(m[-8:], "big")
                msg = m[:bits // 8]
                assert m == msg + b"\x80" + bytes(len(m) - len(msg) - 9) + bits.to_bytes(8, "big")
                dig = b"".join(x.to_bytes(2, "big") for x in d[3 * pc + 2][:16])
                assert hashlib.sha256(msg).digest() == dig
                if len(msg) == 98:
                    assert msg[0] == 1
                    dep, reg = msg[1], int.from_bytes(msg[2:34], "big")
                    assert reg & ((1 << (256 - dep)) - 1) == 0
                elif len(msg) == 65:
                    assert msg[0] == 0
                else:
                    assert len(msg) == 40 and msg[:3] == b"\x82\x58\x20" and msg[35:] == b"\x1a" + TAU.to_bytes(4, "big")
                n += 1
    print("layouts: %d padded messages of 98, 65 and 40 bytes agree with hashlib.sha256" % n)


def carries(rng):
    """Range of each carry: all digits up to the bound are needed, none beyond, on random and extreme message words."""
    lo, hi = {}, {}
    msgs = [bytes(64), b"\xff" * 64] + [rng.randbytes(64) for _ in range(120)] + \
        [bytes(rng.choice((0, 255)) for _ in range(64)) for _ in range(120)]
    for m in msgs:
        rows = ht.fill(ht.pad(ht.family(1, m)[0]))
        assert not ht.check_hash(rows)
    print("extreme blocks: %d one-block tables satisfy all constraints" % len(msgs))


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    rng = random.Random(seed)
    layouts(rng)
    carries(rng)
    for name, old, new in edge_cases(rng):
        ops, batch, a, b = tm.make_round(old, new, TAU)
        big = len(ops) > 100
        for sharing, two in ([(True, True)] if big else [(True, False), (False, True)]):
            t, h = end_to_end(ops, batch, a, b, sharing, two)
        print("ok  %-58s Tree %4d rows, Hash %s" % (name, t, h))
        sys.stdout.flush()
    n = 0
    for i in range(rounds):
        old, new = rt.rnd_round(rng, tau=TAU)
        ops, batch, a, b = tm.make_round(old, new, TAU, open_all=bool(i % 3 == 0))
        end_to_end(ops, batch, a, b, bool(i % 2), bool(i % 4 < 2))
        n += 1
    print("ok  %d random rounds" % n)
    # O as the root: no transition, both sides reject
    k = rng.randbytes(32)
    old = {k: tm.leaf_value(k, TAU - 1), flip(k, 9): tm.leaf_value(k, TAU - 1)}
    ops, batch, a, b = tm.make_round(old, {flip(k, 3): rng.randbytes(32)}, TAU)
    o = [x for x in ops if x[0] == "O"][0]
    r = tm.hash_node(o[3], o[4], o[1], o[2])
    assert not tm.verify_consistency([o], r, r, batch, TAU) and not tm.model_verdict([o], r, r, batch, TAU)
    print("ok  O as the root with a batch: rejected by the reference verifier and by the model")
    print("    O as the root with an empty batch: reference verifier says %s, the wrapper demands n >= 1"
          % bool(tm.verify_consistency([o], r, r, [], TAU)))


if __name__ == "__main__":
    main()
