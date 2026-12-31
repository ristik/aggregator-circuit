#!/usr/bin/env python3
"""Exhaustive search over the flag part of table `Hash` (H1 for flags, H2, H5, H8, H9, H10; data cells ignored).

For each part left out: all flag rows reachable from an allowed first row, restricted to those from which an allowed last
row can be reached. Lists the transitions that section 6.4 does not allow ("illegal"). No illegal transition means the
part is implied at the level of flags, for tables of any height, since the search is over states, not over tables.

A flag whose Boolean constraint is left out ranges over all values that H2 permits (the kind flags) or over -3..3 and one
generic value (the position flags). usage: python3 flag_automaton.py [part ...]
"""
import sys
from itertools import product
import hash_table as ht

P = ht.P
PCV = [-3, -2, -1, 0, 1, 2, 3, 1000003]
CAP = 400000


def row(st):
    s, iv, ic, f, p1, p2 = st
    return {"s": list(s), "fIv": iv, "fIc": ic, "fF": f, "pc1": p1, "pc2": p2, "pa": 0, "out": 0, "mid": 0}


class Bad(Exception):
    pass


def ok(fn, args, skip):
    def z(name, v):
        if name not in skip and v % P:
            raise Bad
    try:
        fn(*args, z)
        return True
    except Bad:
        return False


def kind_values(name, skip, others):
    """Values a kind flag may take; `others`: sum of the kind flags already fixed is unknown here, so take a range."""
    return range(-18, 19) if ("H1." + name) in skip else (0, 1)


def successors(st, skip):
    s, iv, ic, f, p1, p2 = st
    shift = "H10.shift" in skip
    tails = [tuple(s[:15])]
    if shift:       # one shift constraint of the fifteen is left out at a time: next.s[r+1] free for one r
        r = skip["H10.shift"]
        t = list(s[:15])
        tails = []
        for v in (0, 1):
            t2 = list(t)
            t2[r] = v
            tails.append(tuple(t2))
    fs = (0, 1) if "H10.F" in skip else (s[15],)
    p1v = PCV if "H1.pc1" in skip else (0, 1)
    p2v = PCV if "H1.pc2" in skip else (0, 1)
    c = row(st)
    for tail in tails:
        for nf in fs:
            for s0 in kind_values("s", skip, 0):
                for niv in kind_values("fIv", skip, 0):
                    for nic in kind_values("fIc", skip, 0):
                        tot = s0 + sum(tail) + niv + nic + nf
                        if "H2" not in skip and tot not in (0, 1):
                            continue
                        for np1, np2 in product(p1v, p2v):
                            n = ((s0,) + tail, niv, nic, nf, np1, np2)
                            nr = row(n)
                            if ok(lambda a, z: ht.flags_local(a, z), (nr,), skip) and \
                                    ok(lambda a, b, z: ht.flags_pair(a, b, z_mid(z)), (c, nr), skip):
                                yield n


def z_mid(z):
    return lambda name, v: None if name == "H10.mid" else z(name, v)


def kind(st):
    s, iv, ic, f, p1, p2 = st
    fl = [("R%d" % r, x) for r, x in enumerate(s)] + [("Iv", iv), ("Ic", ic), ("F", f)]
    on = [(k, x) for k, x in fl if x]
    pc = p1 + 2 * p2
    if not on:
        return "P"
    if len(on) == 1 and on[0][1] == 1:
        k = on[0][0]
        return k if k in ("Iv", "Ic") else "%s/%d" % (k, pc)
    return "+".join("%s*%d" % k for k in on) + "/%d" % pc


def legal(a, b):
    if a == "P":
        return b in ("P", "Iv")
    if a == "Iv":
        return b == "R0/0"
    if a == "Ic":
        return b == "R0/2"
    if "/" not in a or "*" in a or "+" in a:
        return False
    k, pc = a.split("/")
    if pc not in ("0", "1", "2"):
        return False
    if k == "F":
        return b in {"0": ("R0/1", "Iv", "P"), "1": ("Ic", "Iv", "P"), "2": ("Iv", "P")}[pc]
    r = int(k[1:])
    return b == ("R%d/%s" % (r + 1, pc) if r < 15 else "F/" + pc)


def first_rows(skip):
    unit = [tuple(int(i == r) for i in range(16)) for r in range(16)]
    ss = [(0,) * 16] + (unit if "H8.s" in skip else [])
    p1v = PCV if "H1.pc1" in skip else (0, 1)
    p2v = PCV if "H1.pc2" in skip else (0, 1)
    for s in ss:
        for iv in kind_values("fIv", skip, 0):
            for ic in kind_values("fIc", skip, 0):
                for f in ((0, 1) if "H1.fF" not in skip else range(-18, 19)):
                    for p1, p2 in product(p1v, p2v):
                        st = (s, iv, ic, f, p1, p2)
                        r = row(st)
                        if ok(lambda a, z: ht.flags_local(a, z), (r,), skip) and \
                                ok(lambda a, z: ht.flags_first(a, lambda n, v: None if n == "H8.mid" else z(n, v), 0), (r,), skip):
                            yield st


def explore(skip):
    start = list(first_rows(skip))
    pred, order, edges = {s: None for s in start}, list(start), {}
    i = 0
    while i < len(order):
        st = order[i]
        i += 1
        edges[st] = list(successors(st, skip))
        for n in edges[st]:
            if n not in pred:
                pred[n] = st
                order.append(n)
        if len(order) > CAP:
            return None
    good = {s for s in order if ok(lambda a, z: ht.flags_last(a, z), (row(s),), skip)}
    back = {}
    for a, ns in edges.items():
        for b in ns:
            back.setdefault(b, []).append(a)
    todo = list(good)
    while todo:
        for a in back.get(todo.pop(), []):
            if a not in good:
                good.add(a)
                todo.append(a)
    ill, example = set(), None
    for s in start:
        if s in good and kind(s) not in ("P", "Iv"):
            ill.add(("first row", kind(s)))
    for a in order:
        if a not in good:
            continue
        for b in edges[a]:
            if b in good and not legal(kind(a), kind(b)):
                ill.add((kind(a), kind(b)))
        if ok(lambda r, z: ht.flags_last(r, z), (row(a),), skip) and kind(a) != "P" and not kind(a).startswith("F/"):
            ill.add((kind(a), "last row"))
    return len(order), ill


PARTSF = [p for p in ["H1.s", "H1.fIv", "H1.fIc", "H1.fF", "H1.pc1", "H1.pc2", "H2", "H5.pc", "H8.s", "H8.fF", "H8.fIc",
                      "H9"] + ht.AUTOMATON if p != "H10.mid"]


def run(names):
    res = {}
    n, ill = explore({})
    assert not ill, ill
    print("%-16s %6d states, no illegal transition" % ("all constraints", n))
    for name in names:
        variants = [{name: r} for r in range(15)] if name == "H10.shift" else [{name: True}]
        tot, allill, big = 0, set(), False
        for skip in variants:
            out = explore(skip)
            if out is None:
                big = True
                break
            tot = max(tot, out[0])
            allill |= out[1]
        if big:
            print("%-16s more than %d states" % (name, CAP))
            res[name] = None
            continue
        res[name] = allill
        ex = sorted(allill, key=lambda e: (len(e[0]) + len(e[1]), e))[:4]
        print("%-16s %6d states, %s" % (name, tot, "IMPLIED (no illegal transition)" if not allill else
                                        "%d illegal transitions, e.g. %s" % (len(allill), "; ".join("%s -> %s" % e for e in ex))))
        sys.stdout.flush()
    return res


if __name__ == "__main__":
    run(sys.argv[1:] or PARTSF)
