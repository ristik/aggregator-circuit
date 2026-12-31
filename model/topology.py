#!/usr/bin/env python3
"""Exhaustive search over the topology part of `Tree` for tables of up to H rows (default 8).

Rows: P (padding), T (terminal), N (junction), and, only when T1.real is left out, M and Y (two or three terminal kinds on
one row, real = 2 or 3) and X (junction and terminal, real = 2). Cells: idx, ss, lc and the match of every left-child tuple with a sent record. Digests, regions and advice are
abstracted away; of the region rules only one consequence is kept: along every edge the depth strictly increases, so no
junction is below itself.

For each part left out: all assignments that satisfy the other parts, compared with the tables that satisfy everything.
Last test: the whole index bookkeeping (idx, ss, T4, T14 idx, T15 ss, T16, T17 idx and the two index fields of the bus
tuple) is left out, and every remaining assignment is checked to be one tree over all real rows.
"""
import sys
from itertools import product

FREE = None


def solve(kinds, skip, noindex=False):
    """Yield (lc, left) for all satisfying assignments; left maps a junction row to its left-child row."""
    h = len(kinds)
    real = [{"P": 0, "T": 1, "N": 1, "M": 2, "X": 2, "Y": 3}[k] for k in kinds]
    kn = [int(k in "NX") for k in kinds]
    if "T15.real" not in skip and real[-1] != 1:
        return
    if "T14.kN" not in skip and kn[0]:
        return
    for i in range(h - 1):
        if "T16" not in skip and real[i] * (1 - real[i + 1]):
            return
        if "T18.kN" not in skip and kn[i + 1] * (1 - real[i]):
            return
    # lc
    choices = []
    for i in range(h):
        opts = (0, 1)
        if "T2.lc" not in skip:
            opts = [x for x in opts if (1 - real[i]) * x == 0]
        if i == h - 1:
            if "T15.lc" not in skip:
                opts = [x for x in opts if x == 0]
        elif "T18.lc" not in skip:
            opts = [x for x in opts if real[i] * (x + kn[i + 1] - 1) == 0]
        choices.append(list(opts))
    idx = [0] * h
    for i in range(1, h):
        idx[i] = real[i - 1] * (idx[i - 1] + 1)
    N = [i for i in range(h) if kn[i]]
    for lc in product(*choices):
        senders = [i for i in range(h) if lc[i]]
        if len(senders) != len(N):
            continue
        # ss is a free cell on padding; it matters if the row is used as a right child or sent as a left child
        padss = [i for i in range(h) if kinds[i] == "P" and (kn[(i + 1) % h] or lc[i])]
        for pss in product(range(h + 2), repeat=len(padss)):
            fixed = dict(zip(padss, pss))
            for left in assign(N, senders):
                if cyclic(left, N, h):
                    continue
                if noindex:
                    yield lc, left
                    continue

                def ss(i):
                    if kn[i]:
                        return ss(left[i])
                    return idx[i] if real[i] else fixed.get(i, 0)
                if all(idx[left[i]] == ss((i - 1) % h) - 1 for i in N) and ("T15.ss" in skip or ss(h - 1) == 0):
                    yield lc, left


def assign(N, senders):
    if not N:
        yield {}
        return
    for k, s in enumerate(senders):
        for rest in assign(N[1:], senders[:k] + senders[k + 1:]):
            rest[N[0]] = s
            yield rest


def cyclic(left, N, h):
    ns = set(N)
    for start in N:
        seen, todo = set(), [start]
        while todo:
            i = todo.pop()
            for c in ([left[i]] + ([i - 1] if i else [])):      # the first row has no constrained right child
                if c == start:
                    return True
                if c in ns and c not in seen:
                    seen.add(c)
                    todo.append(c)
    return False


def proper(kinds, left):
    """One tree over all real rows, rooted at the last row; returns also whether it is in post-order."""
    h = len(kinds)
    if kinds[-1] == "P" or kinds[0] == "N" or any(kinds[i] == "N" and kinds[i - 1] == "P" for i in range(h)) or \
            any(kinds[i] == "P" for i in left.values()):
        return False
    seen = []

    def walk(i):
        if kinds[i] == "N":
            walk(left[i])
            walk(i - 1)
        seen.append(i)
    walk(h - 1)
    want = [i for i in range(h) if kinds[i] != "P"]
    return sorted(seen) == want and (seen == want or "order")


def main():
    H = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    for part in [None, "T14.kN", "T15.lc", "T15.ss", "T16", "T18.lc", "T18.kN", "T1.real", "T2.lc"]:
        skip = {part} if part else set()
        n = bad = 0
        ex = None
        for h in range(1, H + 1):
            for kinds in product("PTNMXY" if part == "T1.real" else "PTN", repeat=h):
                for lc, left in solve(kinds, skip):
                    n += 1
                    full = not set(kinds) & set("MXY") and any(a == lc and b == left for a, b in solve(kinds, set()))
                    if not full or proper(kinds, left) is not True:
                        bad += 1
                        ex = ex or ("".join(kinds), lc, left)
        print("%-16s %6d assignments up to height %d, %s" % (part or "all parts", n, H, "none new: IMPLIED" if not bad and part
              else "all in post-order" if not bad else "%d new, first %s" % (bad, ex)))
        # control: T2.lc has a forged witness of five rows (tree_forgeries.py), so the search must find new assignments
        assert (bad > 0) == (part == "T2.lc"), part
        sys.stdout.flush()
    for part in [None, "T14.kN", "T15.real", "T15.lc", "T18.lc", "T18.kN", "T2.lc"]:
        n = order = bad = 0
        ex = None
        for h in range(1, H + 1):
            for kinds in product("PTN", repeat=h):
                if kinds[-1] == "P" and part != "T15.real" or "T" not in kinds and part == "T15.real":
                    continue            # cnt = n >= 1 needs a terminal
                for lc, left in solve(kinds, {"T16", "T15.ss", part}, noindex=True):
                    n += 1
                    p = proper(kinds, left)
                    order += p == "order"
                    if not p:
                        bad += 1
                        ex = ex or ("".join(kinds), lc, left)
        print("no idx, ss, T16 and T15.ss%-11s %6d assignments, %s" % ("" if part is None else ", " + part, n,
              "each one tree over all real rows (%d not in post-order)" % order if not bad else "%d wrong, first %s" % (bad, ex)))
        assert part or not bad

if __name__ == "__main__":
    main()
