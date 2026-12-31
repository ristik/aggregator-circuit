#!/usr/bin/env python3
"""Leave out one constraint part of table `Hash` at a time (H1..H14) and exhibit a table that satisfies all others.

For every part one of
  FORGERY   a table that violates only this part, whose tuples no table of Lemma H can supply, and whose tuples are
            exactly those that requests of section 7.2 ask for: a request would receive a wrong digest;
  LEMMA H   as above, but no combination of requests of section 7.2 asks for the tuples (so the bus still rejects);
  FREE      a table that violates only this part and is still one of Lemma H (the part is not needed);
  IMPLIED   no such table exists; reason given (flag parts: exhaustive search in flag_automaton.py).

usage: python3 hash_necessity.py [seed]
"""
import copy
import random
import sys
from collections import Counter

import hash_table as ht
import treemodel as tm
from hash_table import P, IV, bits, block_rows, state_row, hin_of, pad, fill, blank

REQUESTS = [Counter([0, 1, 3, 4, 5]), Counter([0, 1, 3, 4, 5, 6, 7, 8]), Counter([9, 10, 12, 13, 5]), Counter([9, 10, 2])]


def partition(c):
    if not c:
        return True
    for q in REQUESTS:
        if all(c[i] >= n for i, n in q.items()):
            d = c - q
            if partition(d):
                return True
    return False


def usable(tuples):
    """Do the indices of every family add up to complete requests of section 7.2?"""
    per = {}
    for c, t in tuples:
        if c != P - 1 or max(t[2:]) >= 1 << 16 or (t[1] < 9 and t[18]):     # no request has such fields
            return False
        per.setdefault(t[0], Counter())[t[1]] += 1
    return all(partition(c) for c in per.values())


class Forge:
    def __init__(self, seed):
        self.rng = random.Random(seed)

    # -- messages in the production format
    def node(self):
        m = bytes([1, 7, self.rng.randrange(256) & 0xfe]) + bytes(31) + self.rng.randbytes(64)
        return self.padded(m)

    def leaf(self):
        return self.padded(b"\x00" + self.rng.randbytes(64))

    def value(self):
        return self.padded(b"\x82\x58\x20" + self.rng.randbytes(32) + b"\x1a" + (1893456000).to_bytes(4, "big"))[0]

    @staticmethod
    def padded(m):
        m = m + b"\x80" + bytes((55 - len(m)) % 64) + (8 * len(m)).to_bytes(8, "big")
        return [m[i:i + 64] for i in range(0, len(m), 64)]

    def rnd_state(self):
        return tuple(self.rng.getrandbits(32) for _ in range(8))

    # -- building blocks
    def iv(self, mid=1):
        return [state_row("fIv", IV, mid)]

    def free_row(self, st, mid, pc1=0, pc2=0, hin=None):
        """A padding row with chosen state bits."""
        r = state_row("fF", st, mid)
        r["fF"], r["pc1"], r["pc2"] = 0, pc1, pc2
        if hin is not None:
            r["hin"] = hin_of(hin)
        return r

    def done(self, rows, relax=()):
        return fill(pad(rows), relax)

    def value_family(self, hooks=None, prev=None, msg=None, mid=1):
        m = msg or self.value()
        rows, st = block_rows(IV, m, mid, 0, False, 1, hooks, prev)
        return self.iv(mid) + rows, st

    def node_family(self, mid=1, third=None):
        b = self.node()
        return ht.family(mid, b[0], b[1], third)


def nonbit(cells, b=20):
    """Same value of the half word, two cells outside {0,1}."""
    c = list(cells)
    c[b] += 2
    c[b + 1] -= 1
    return c


def cases(seed):
    F = Forge(seed)
    out = {}

    def add(name, f, relax=(), base=0):
        out[name] = (f, relax, base)

    # H1, data bits: two neighbouring cells outside {0, 1} with the same half word; the sigma functions change
    def bad_state_bits(which):
        def f():
            a = [bits(IV[3 - k]) for k in range(4)]
            e = [bits(IV[7 - k]) for k in range(4)]
            (a if which == "a" else e)[3] = nonbit((a if which == "a" else e)[3], F.rng.randrange(0, 15) + 16 * F.rng.randrange(2))
            rows, _ = F.value_family(prev=(a, e))
            rows[0]["a"], rows[0]["e"] = a, e
            return rows
        return f

    def bad_message_bits():
        m = F.value()
        w = [bits(int.from_bytes(m[4 * t:4 * t + 4], "big")) for t in range(16)]
        w[1] = nonbit(w[1], 8 * F.rng.randrange(4) + F.rng.randrange(7))        # inside one byte: all pieces unchanged
        rows, _ = F.value_family(msg=w)
        return rows
    add("H1.a", bad_state_bits("a"))
    add("H1.e", bad_state_bits("e"))
    add("H1.w", bad_message_bits)

    def pc_neg(which):
        def f():
            rows, st = F.node_family(third=F.node()[1])
            for r in (rows[36:] if which == "pc1" else rows[18:35]):
                if sum(r["s"]) or r["fF"]:
                    r["pc1"], r["pc2"] = (P - 1, 0) if which == "pc1" else (0, P - 1)
            if which == "pc2":
                rows = rows[:35]
            return rows
        return f
    add("H1.pc1", pc_neg("pc1"))
    add("H1.pc2", pc_neg("pc2"))

    def pa_frac():
        rows, _ = F.value_family()
        rows[1]["pa"] = 5
        return rows
    add("H1.pa", pa_frac)

    def out_frac():
        rows, _ = F.value_family()
        rows[17]["out"] = 5
        return rows
    add("H1.out", out_frac)

    # H3, H4: a wrong word, the carry takes the difference as a field element
    def wrong(eq, t):
        def f():
            hook = {(eq, t): lambda v: v ^ (1 << F.rng.randrange(32))}
            return F.value_family(hooks=hook)[0]
        return f
    for name, eq, cell, t in (("H3.ye", "e", "ye", 9), ("H3.ya", "a", "ya", 9), ("H3.yw", "w", "yw", 30),
                              ("H4.ve", "e", "ve", 9), ("H4.va", "a", "va", 9), ("H4.vw", "w", "vw", 30)):
        add(name, wrong(eq, t), (cell,))

    # H5
    def pa_wrong():
        rows, _ = F.value_family()
        rows[17]["pa"] = 1            # on the F row, together with out = 1
        return rows
    add("H5.pa", pa_wrong)

    def out_on_padding():
        b = F.node()
        rows, _ = ht.family(1, b[0], b[1], outs=(0, 0, 0))
        p = F.free_row(F.rnd_state(), 1, pc1=1)
        p["out"] = 1
        return rows + [p]
    add("H5.out", out_on_padding)

    # H6, H7: other start states
    def start(sel):
        def f():
            st = list(IV)
            st[1 if sel == "a" else 6] ^= 1 << F.rng.randrange(32)
            rows, _ = block_rows(tuple(st), F.value(), 1, 0, False, 1)
            return [state_row("fIv", st, 1)] + rows
        return f
    add("H6.a", start("a"))
    add("H6.e", start("e"))

    def copy_state(sel):
        def f():
            rows, st = F.node_family()
            s2 = list(st[0])
            s2[1 if sel == "a" else 6] ^= 1 << F.rng.randrange(32)
            c = state_row("fIc", s2, 1)
            c["hin"] = hin_of(st[0])
            return rows + [c] + block_rows(tuple(s2), F.node()[1], 1, 2, True, 1)[0]
        return f
    add("H7.a", copy_state("a"))
    add("H7.e", copy_state("e"))

    # H8: first row
    def first_round():
        # R0..R15 F with a freely chosen input state; the first row R0 has no predecessor. Family number = base.
        rows, _ = block_rows(F.rnd_state(), F.value(), 7, 0, False, 1)
        return rows
    add("H8.s", first_round, (), 7)

    def first_F():
        st = F.rnd_state()
        r = F.free_row(st, 7)
        r["fF"] = 1
        return [r] + block_rows(st, F.node()[1], 7, 1, True, 1)[0]
    add("H8.fF", first_F, (), 7)

    def first_Ic():
        st = F.rnd_state()
        c = state_row("fIc", st, 7)
        c["hin"] = hin_of(st)
        return [c] + block_rows(st, F.node()[1], 7, 2, True, 1)[0]
    add("H8.fIc", first_Ic, (), 7)
    out["H8.mid"] = None                                   # two instances, below

    # H9: the table ends inside the second block
    def ends_early():
        b = F.node()
        rows, _ = ht.family(1, b[0], b[1], outs=(1, 1, 1))
        n = 18 + F.rng.randrange(1, 3)        # last row R0 or R1 of the second block; from R2 on the table is one of Lemma H
        return [dict(blank(), mid=0) for _ in range(32 - n)] + rows[:n]
    add("H9", ends_early)

    # H10
    out["H10.shift"] = None
    out["H10.F"] = None

    def r0_from():
        rows, _ = F.value_family()
        rows[-1]["out"] = 1
        st = F.rnd_state()
        rows2, _ = block_rows(st, F.value(), 1, 0, False, 1)
        return rows + [F.free_row(st, 1)] + rows2          # two value requests with the same identifier
    add("H10.R0_from", r0_from)

    def i_then_p():
        rows, _ = F.value_family()
        return rows + [state_row("fIv", IV, 2)]            # followed by padding
    add("H10.I_then_R0", i_then_p)

    def ic_after_p():
        rows, st = F.node_family()
        s2 = F.rnd_state()
        c = state_row("fIc", s2, 1)
        c["hin"] = hin_of(s2)
        return rows + [F.free_row((0,) * 8, 1, pc1=1, hin=s2), c] + block_rows(s2, F.node()[1], 1, 2, True, 1)[0]
    add("H10.Ic_afterF", ic_after_p)

    def ic_after_first():
        b = F.node()
        rows, _ = ht.family(1, b[0], outs=(0, 0, 0))
        c = state_row("fIc", IV, 1)
        c["hin"] = hin_of(IV)
        return rows + [c] + block_rows(IV, b[1], 1, 2, True, 1)[0]
    add("H10.Ic_pc1", ic_after_first)

    def third_chained():
        rows, st = F.node_family()
        return rows + block_rows(st[1], F.node()[1], 1, 1, True, 1)[0]
    add("H10.chain_pc", third_chained)

    def swap_pc(col):
        def f():
            if col == "pc1":            # pieces 9 | 13 in block 0 and 12 | 10 in block 1: message halves exchanged
                m = F.leaf()
                rows, _ = ht.family(1, m[0][:32] + m[1][32:], m[1][:32] + m[0][32:], aligned=False)
                b0, b1 = rows[1:18], rows[18:35]
                for r in b0[2:16]:
                    r["pc1"] = 1
                for r in b1[2:16]:
                    r["pc1"] = 0
                b0[16]["pc1"] = 0       # F of block 0 stays at position 0, F of block 1 at position 1
                b1[16]["pc1"] = 1
                return rows
            m, x = F.node(), F.node()[1]    # pieces 0 | 7 in block 0, 6 | 1 in block 2
            rows, _ = ht.family(1, m[0][:32] + x[32:], m[1], x[:32] + m[0][32:])
            for r in rows[3:17]:
                r["pc2"] = 1
            for r in rows[38:52]:
                r["pc2"] = 0
            return rows
        return f
    add("H10.pc1_const", swap_pc("pc1"))
    add("H10.pc2_const", swap_pc("pc2"))

    def chain_same_pos():
        rows, st = F.value_family()
        return rows + block_rows(st, F.value(), 1, 0, False, 1)[0]
    add("H10.pc_chain", chain_same_pos)

    def copy_pos0():
        rows, st = F.node_family()
        c = state_row("fIc", st[0], 1)
        c["hin"] = hin_of(st[0])
        return rows + [c] + block_rows(st[0], F.value(), 1, 0, False, 1)[0]
    add("H10.pc_copy", copy_pos0)

    def iv_pos1():
        return F.iv() + block_rows(IV, F.node()[1], 1, 1, True, 1)[0]
    add("H10.pc_iv", iv_pos1)

    def same_mid():
        return F.value_family()[0] + F.value_family()[0]
    add("H10.mid", same_mid)

    # H11
    def load():
        st = F.rnd_state()
        rows, _ = F.value_family()
        for r in rows[1:]:
            r["hin"] = hin_of(st)
        f = rows[-1]
        last = rows[-2]
        cw, res = ht.carries_ff(st, ([ht.word(last["a"][k]) for k in range(4)], [ht.word(last["e"][k]) for k in range(4)]))
        f["w"][0] = cw
        for k in range(4):
            f["a"][k], f["e"][k] = bits(res[3 - k]), bits(res[7 - k])
        return rows
    add("H11.load", load)

    def carry():
        rows = load()
        for r in rows[1:6]:
            r["hin"] = hin_of(IV)
        return rows
    add("H11.carry", carry)

    def ff(half):
        def f():
            rows, _ = F.value_family()
            rows[-1]["a"][2][F.rng.randrange(16) + 16 * half] ^= 1
            return rows
        return f
    add("H11.ff_lo", ff(0))
    add("H11.ff_hi", ff(1))

    # H12, H13, sum lines of H14
    def half_wrong(eq, t, half):
        def f():
            bit = 1 << (F.rng.randrange(16) + 16 * half)
            return F.value_family(hooks={(eq, t): lambda v: v ^ bit})[0]
        return f
    for h, eq, t in (("H12", "e", 9), ("H13", "a", 9), ("H14", "w", 30)):
        add(h + ".lo", half_wrong(eq, t, 0))
        add(h + ".hi", half_wrong(eq, t, 1))
    for d in ("d1", "d2", "d3"):
        out["H14." + d] = None
    return F, out


# -- cases that need the filled table

def judge(rows, part, base=0, others=()):
    bad = ht.check_hash(rows, base)
    sup = ht.supply(rows)
    for r2, b2 in others:
        bad |= ht.check_hash(r2, b2)
        sup += ht.supply(r2)
    assert bad == {part}, (part, bad)
    if ht.lemma_h(sup):
        return "FREE"
    return "FORGERY" if usable(sup) else "LEMMA H"


def special(name, F, seed):
    rng = F.rng
    if name == "H8.mid":
        a = F.done(F.value_family(mid=8)[0])
        b = F.done(F.value_family(mid=8)[0])                # second instance: base 100, but its counter starts at 7
        return judge(a, name, 7, [(b, 100)])
    if name in ("H14.d1", "H14.d2", "H14.d3"):
        # one delay cell is changed; the schedule word it feeds takes the changed value and all later words follow
        cell = name[-2:]
        m = F.value()
        t = 28 + rng.randrange(4)                          # word W[t], row R7, slot t - 28
        rows, _ = block_rows(IV, m, 1, 0, False, 1, {("w", t): lambda v: (v & 0xffff0000) | ((v + 1) & 0xffff)})
        rows = F.iv() + rows
        F.done(rows)
        i, k = 1 + 7, t - 28
        # W[t] uses d1 of row R6, which comes from d2 of R5 and d3 of R4
        order = {"d1": ["d1"], "d2": ["d2", "d1"], "d3": ["d3", "d2", "d1"]}[cell]
        for back, c in enumerate(reversed(order)):
            rows[i - 1 - back][c][k][0] += 1
        # carries of W[t] again
        return judge(refill(rows, i), name)
    if name == "H10.shift":
        k = rng.randrange(1, 15)
        return judge(F.done(gap(F, k)), name)
    if name == "H10.F":
        return judge(F.done(gap(F, 16)), name)
    raise KeyError(name)


def refill(rows, i):
    """Recompute the carries of row i only."""
    pair = [copy.deepcopy(rows[i - 1]), rows[i]]
    keep = {d: [list(x) for x in rows[i][d]] for d in ("d1", "d2", "d3")}
    fill(pair)
    for d, v in keep.items():
        rows[i][d] = v
    return rows


def gap(F, k):
    """Iv R0..R(k-1), a padding row with free state bits, then R(k)..R15 F (k = 16: only F)."""
    m = F.value()
    base, _ = F.value_family(msg=m)
    p = F.free_row(F.rnd_state(), 1, hin=IV)
    if k == 16:
        last = p
        cw, res = ht.carries_ff(IV, ([ht.word(p["a"][x]) for x in range(4)], [ht.word(p["e"][x]) for x in range(4)]))
        f = base[-1]
        f["w"][0] = cw
        for x in range(4):
            f["a"][x], f["e"][x] = bits(res[3 - x]), bits(res[7 - x])
        return base[:-1] + [p, f]
    rows = base[:k + 1] + [p]
    for r in range(k, 16):
        rows.append(next_round(rows, r))
    # F
    last = rows[-1]
    cw, res = ht.carries_ff(IV, ([ht.word(last["a"][x]) for x in range(4)], [ht.word(last["e"][x]) for x in range(4)]))
    f = base[-1]
    f["w"][0] = cw
    for x in range(4):
        f["a"][x], f["e"][x] = bits(res[3 - x]), bits(res[7 - x])
    if k <= 3:                      # the message pieces of R2, R3 must stay those of the message
        for r in range(k, 4):
            assert rows[1 + r + 1]["w"] == base[1 + r]["w"]
    return rows + [f]


def next_round(rows, r):
    """Compute row Rr from the last row of `rows` (delay cells recomputed along the way)."""
    fill_delay(rows)
    c, n = rows[-1], blank()
    n["s"][r] = 1
    n["mid"], n["hin"] = 1, copy.deepcopy(rows[-1]["hin"])
    n["pa"] = 0
    M = 0xffff
    for k in range(4):
        if r < 4:
            n["w"][k] = list(MSG[0][4 * r + k])
        else:
            g = ht.halves(ht.sg1(ht.back(c, n, "w", k, 2)))
            lo = g[0] + c["d1"][k][0]
            hi = g[1] + c["d1"][k][1] + (lo >> 16)
            n["w"][k] = bits((lo & M) | ((hi & M) << 16))
        te, _, _ = ht.round_sums(c, n, k)               # e cells of slot k are still zero
        hi = te[1] + (te[0] >> 16)
        n["e"][k] = bits((te[0] & M) | ((hi & M) << 16))
        _, ta, _ = ht.round_sums(c, n, k)
        hi = ta[1] + (ta[0] >> 16)
        n["a"][k] = bits((ta[0] & M) | ((hi & M) << 16))
    return n


MSG = [None]


def fill_delay(rows):
    for i in range(1, len(rows)):
        for k in range(4):
            d3, d2, d1 = ht.delay_targets(rows[i - 1], rows[i], k)
            rows[i]["d3"][k], rows[i]["d2"][k], rows[i]["d1"][k] = list(d3), list(d2), list(d1)


IMPLIED = {
    "H1.fF": "next.fF = cur.s[15] (H10) and fF = 0 on the first row (H8); flag search: no illegal transition",
    "H1.s": "flag search: the only new row is a last row with fIv = 1, s[0] = -1 after a first block; it supplies one tuple with "
            "idx 12 (last field shifted by 2) under a fresh identifier, which no request asks for alone",
    "H1.fIv": "flag search: (a) fIc = 1, fIv = -1 after a second block: H6 and H7 together force the copied input state to be the "
              "IV (256-bit preimage); (b) last row s[0] = 1, fIv = -1 after a first block: one tuple with idx 3 or 12, which no "
              "request asks for alone",
    "H1.fIc": "flag search: only fIv = 1, fIc = -1 after a second block, excluded as (a) of H1.fIv",
    "H2": "two kinds on one row need two different positions pc for the R0 row that must follow (H10); flag search: none",
    "H5.pc": "H10 fixes (pc1, pc2) on every R0 row to one of (0,0), (1,0), (0,1) and keeps it to the F row; flag search: none",
    "H10.Iv_after": "after a round or I row the next row already carries another kind flag (H10), so H2 excludes fIv; flag search: none",
}


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    tries = 6
    summary = {}
    for name in ht.PARTS:
        if name in IMPLIED:
            print("%-14s IMPLIED  %s" % (name, IMPLIED[name]))
            summary[name] = "IMPLIED"
            continue
        verdicts = []
        attempts = 0
        while len(verdicts) < tries and attempts < 200:
            attempts += 1
            F, c = cases(seed * 1000 + attempts)
            m = F.value()
            MSG[0] = [bits(int.from_bytes(m[4 * t:4 * t + 4], "big")) for t in range(16)]
            if name in ("H10.shift", "H10.F"):
                F.value = lambda m=m: m
            try:
                if c[name] is None:
                    v = special(name, F, seed)
                else:
                    f, relax, base = c[name]
                    v = judge(F.done(f(), relax), name, base)
            except AssertionError as e:
                last = e
                if name in ("H1.a", "H1.e", "H1.w", "H11.carry", "H14.lo"):   # needs a carry in range: try another position
                    continue
                raise
            if v is None:
                break
            verdicts.append(v)
        if not verdicts:
            print("%-14s ?  %s" % (name, attempts))
            summary[name] = "?"
            continue
        # a cell outside {0,1} can by chance leave the digest unchanged; one forged digest is enough
        best = min(verdicts, key=["FORGERY", "LEMMA H", "FREE"].index)
        assert len(set(verdicts)) == 1 or name in ("H1.a", "H1.e", "H1.w"), (name, verdicts)
        summary[name] = best
        print("%-14s %-8s %d witnesses (%d tried)" % (name, best, verdicts.count(best), attempts))
    print(Counter(summary.values()))
    return summary


if __name__ == "__main__":
    main()
