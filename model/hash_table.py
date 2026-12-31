#!/usr/bin/env python3
"""Table `Hash` of the design (section 6) as an executable constraint checker, with real cells.

Cells are addressed by NAME, never by column number, so a layout that only moves columns needs no change here.
A layout that changes the row structure (slots per row, row kinds) needs changes in `check_hash`, `build_*`
and `supply`; the necessity test and the end-to-end test use only these functions and `PARTS`.

  row            dict: name -> cell or list of cells (integers, taken modulo P)
  check_hash     evaluates H1..H14; returns the set of violated constraint parts
  supply         the tuples the table puts on bus HASH, computed with the fraction formula of the library's
                 exclusive interaction, also for flags that are not Boolean (logup.rs 257-289 in v0.8.0)
  lemma_h        oracle: can this multiset of tuples come from a table as Lemma H describes it?
"""
import treemodel as tm

P = tm.P
K = tm.K256
IV = tm.IV256
M32 = 0xffffffff
INV16 = pow(1 << 16, P - 2, P)


def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


# ------------------------------------------------------------------------------- rows

def blank():
    return {"s": [0] * 16, "fIv": 0, "fIc": 0, "fF": 0,
            "a": [[0] * 32 for _ in range(4)], "e": [[0] * 32 for _ in range(4)], "w": [[0] * 32 for _ in range(4)],
            # carry cells [slot][half]
            "ye": [[0, 0] for _ in range(4)], "ve": [[0, 0] for _ in range(4)],
            "ya": [[0, 0] for _ in range(4)], "va": [[0, 0] for _ in range(4)],
            "yw": [[0, 0] for _ in range(4)], "vw": [[0, 0] for _ in range(4)],
            "d1": [[0, 0] for _ in range(4)], "d2": [[0, 0] for _ in range(4)], "d3": [[0, 0] for _ in range(4)],
            "hin": [[[0, 0], [0, 0]] for _ in range(4)],
            "mid": 0, "pc1": 0, "pc2": 0, "pa": 0, "out": 0}


WIDTH = 16 + 3 + 3 * 128 + 48 + 24 + 16 + 5
assert WIDTH == 496


def bits(x):
    return [(x >> b) & 1 for b in range(32)]


def halves(b):
    return (sum(b[i] << i for i in range(16)), sum(b[16 + i] << i for i in range(16)))


def is_word(b):
    return all(x in (0, 1) for x in b)


def word(b):
    return sum(x << i for i, x in enumerate(b))


def xor3(x, y, z):
    u = x + y - 2 * x * y
    return u + z - 2 * u * z


def sig(x, r1, r2, r3, shift):
    return [xor3(x[(b + r1) % 32], x[(b + r2) % 32], 0 if shift and b + r3 >= 32 else x[(b + r3) % 32]) for b in range(32)]


def Sig0(x): return sig(x, 2, 13, 22, False)
def Sig1(x): return sig(x, 6, 11, 25, False)
def sg0(x): return sig(x, 7, 18, 3, True)
def sg1(x): return sig(x, 17, 19, 10, True)
def Ch(e, f, g): return [g[i] + e[i] * (f[i] - g[i]) for i in range(32)]
def Maj(a, b, c): return [a[i] * b[i] + c[i] * (a[i] + b[i] - 2 * a[i] * b[i]) for i in range(32)]


def back(c, n, name, k, j):
    return n[name][k - j] if k >= j else c[name][4 + k - j]


def round_sums(c, n, k):
    """Left sides of H12, H13 and of the sum lines of H14 without carries: ((E lo, hi), (A lo, hi), (W lo, hi))."""
    A = [None] + [back(c, n, "a", k, j) for j in (1, 2, 3, 4)]
    E = [None] + [back(c, n, "e", k, j) for j in (1, 2, 3, 4)]
    a4, e4 = halves(A[4]), halves(E[4])
    s1, ch = halves(Sig1(E[1])), halves(Ch(E[1], E[2], E[3]))
    s0, mj = halves(Sig0(A[1])), halves(Maj(A[1], A[2], A[3]))
    en, an, wn = halves(n["e"][k]), halves(n["a"][k]), halves(n["w"][k])
    kk = [sum(n["s"][r] * ((K[4 * r + k] >> (16 * l)) & 0xffff) for r in range(16)) for l in (0, 1)]
    g1 = halves(sg1(back(c, n, "w", k, 2)))
    te = [a4[l] + e4[l] + s1[l] + ch[l] + kk[l] + wn[l] - en[l] for l in (0, 1)]
    ta = [en[l] - a4[l] + s0[l] + mj[l] - an[l] for l in (0, 1)]
    tw = [g1[l] + c["d1"][k][l] - wn[l] for l in (0, 1)]
    return te, ta, tw


def delay_targets(c, n, k):
    """Values H14 demands for next.d3[k], next.d2[k], next.d1[k]."""
    x = c["w"][k + 1] if k < 3 else n["w"][0]
    w, g = halves(c["w"][k]), halves(sg0(x))
    d3 = [w[l] + g[l] for l in (0, 1)]
    if k < 3:
        m = halves(n["w"][k + 1])
        d2 = [c["d3"][k][l] + m[l] for l in (0, 1)]
        d1 = list(c["d2"][k])
    else:
        m = halves(n["w"][0])
        d2 = list(c["d3"][k])
        d1 = [c["d2"][k][l] + m[l] for l in (0, 1)]
    return d3, d2, d1


# ------------------------------------------------------------------------------- constraints H1..H14

FLAGS = ["fIv", "fIc", "fF", "pc1", "pc2", "pa", "out"]
AUTOMATON = ["H10.shift", "H10.F", "H10.I_then_R0", "H10.R0_from", "H10.Iv_after", "H10.Ic_afterF", "H10.Ic_pc1",
             "H10.chain_pc", "H10.pc1_const", "H10.pc2_const", "H10.pc_chain", "H10.pc_copy", "H10.pc_iv", "H10.mid"]
PARTS = (["H1." + x for x in ["a", "e", "w", "s"] + FLAGS] + ["H2", "H3.ye", "H3.ya", "H3.yw", "H4.ve", "H4.va", "H4.vw",
         "H5.pa", "H5.out", "H5.pc", "H6.a", "H6.e", "H7.a", "H7.e", "H8.s", "H8.fF", "H8.fIc", "H8.mid", "H9"] + AUTOMATON
         + ["H11.load", "H11.carry", "H11.ff_lo", "H11.ff_hi", "H12.lo", "H12.hi", "H13.lo", "H13.hi",
            "H14.d3", "H14.d2", "H14.d1", "H14.lo", "H14.hi"])


def flags_local(r, z):
    """H1 (flags), H2, H5 on one row."""
    for x in r["s"]:
        z("H1.s", x * (x - 1))
    for name in FLAGS:
        z("H1." + name, r[name] * (r[name] - 1))
    tot = sum(r["s"]) + r["fIv"] + r["fIc"] + r["fF"]
    z("H2", tot * (tot - 1))
    z("H5.pa", r["pa"] * (1 - r["s"][0] - r["s"][2]))
    z("H5.out", r["out"] * (1 - r["fF"]))
    z("H5.pc", r["pc1"] * r["pc2"])


def flags_first(r, z, base):
    for x in r["s"]:
        z("H8.s", x)
    z("H8.fF", r["fF"])
    z("H8.fIc", r["fIc"])
    z("H8.mid", r["mid"] - base - r["fIv"])


def flags_last(r, z):
    z("H9", sum(r["s"]) + r["fIv"] + r["fIc"])


def flags_pair(c, n, z):
    """H10 on a pair of rows."""
    cen, nen, n0 = sum(c["s"]), sum(n["s"]), n["s"][0]
    for r in range(15):
        z("H10.shift", n["s"][r + 1] - c["s"][r])
    z("H10.F", n["fF"] - c["s"][15])
    z("H10.I_then_R0", (c["fIv"] + c["fIc"]) * (1 - n0))
    z("H10.R0_from", n0 * (1 - c["fIv"] - c["fIc"] - c["fF"]))
    z("H10.Iv_after", n["fIv"] * (cen + c["fIv"] + c["fIc"]))
    z("H10.Ic_afterF", n["fIc"] * (1 - c["fF"]))
    z("H10.Ic_pc1", n["fIc"] * (1 - c["pc1"]))
    z("H10.chain_pc", n0 * c["fF"] * (c["pc1"] + c["pc2"]))
    inside = nen - n0 + n["fF"]
    z("H10.pc1_const", inside * (n["pc1"] - c["pc1"]))
    z("H10.pc2_const", inside * (n["pc2"] - c["pc2"]))
    z("H10.pc_chain", n0 * c["fF"] * (1 - n["pc1"] + n["pc2"]))
    z("H10.pc_copy", n0 * c["fIc"] * (1 - n["pc2"] + n["pc1"]))
    z("H10.pc_iv", n0 * c["fIv"] * (n["pc1"] + n["pc2"]))
    z("H10.mid", n["mid"] - c["mid"] - n["fIv"])


def check_hash(rows, base=0, detail=False):
    bad = {}

    def at(i):
        def z(name, value):
            if value % P:
                bad.setdefault(name, []).append(i)
        return z

    for i, r in enumerate(rows):
        z = at(i)
        for name in ("a", "e", "w"):
            for b in r[name]:
                for x in b:
                    z("H1." + name, x * (x - 1))
        flags_local(r, z)
        en, ens = sum(r["s"]), sum(r["s"][4:])
        for k in range(4):
            for l in (0, 1):
                y = r["ye"][k][l]
                z("H3.ye", y * (y - 1) * (y - 2))
                z("H3.ya", r["ya"][k][l] * (r["ya"][k][l] - 1))
                z("H3.yw", r["yw"][k][l] * (r["yw"][k][l] - 1))
                z("H4.ve", en * r["ve"][k][l] * (r["ve"][k][l] - 1))
                z("H4.va", en * r["va"][k][l] * (r["va"][k][l] - 1))
                z("H4.vw", ens * r["vw"][k][l] * (r["vw"][k][l] - 1))
            for x, name in ((0, "a"), (1, "e")):
                h = halves(r[name][k])
                iv = IV[(3 if x == 0 else 7) - k]
                for l in (0, 1):
                    z("H6." + name, r["fIv"] * (h[l] - ((iv >> (16 * l)) & 0xffff)))
                    z("H7." + name, r["fIc"] * (h[l] - r["hin"][k][x][l]))
        if i == 0:
            flags_first(r, z, base)
        if i == len(rows) - 1:
            flags_last(r, z)
            continue
        c, n = r, rows[i + 1]
        flags_pair(c, n, z)
        n0 = n["s"][0]
        carry = sum(n["s"]) - n0 + n["fF"] + n["fIc"]
        for k in range(4):
            for x, name in ((0, "a"), (1, "e")):
                hc, hn = halves(c[name][k]), halves(n[name][k])
                cl, ch = n["w"][0][4 * k + 2 * x], n["w"][0][4 * k + 2 * x + 1]
                for l in (0, 1):
                    z("H11.load", n0 * (n["hin"][k][x][l] - hc[l]))
                    z("H11.carry", carry * (n["hin"][k][x][l] - c["hin"][k][x][l]))
                z("H11.ff_lo", n["fF"] * (hn[0] - n["hin"][k][x][0] - hc[0] + (cl << 16)))
                z("H11.ff_hi", n["fF"] * (hn[1] - n["hin"][k][x][1] - hc[1] - cl + (ch << 16)))
            te, ta, tw = round_sums(c, n, k)
            qe = [2 * n["ye"][k][l] + n["ve"][k][l] for l in (0, 1)]
            qa = [2 * n["ya"][k][l] + n["va"][k][l] - 1 for l in (0, 1)]
            qw = [2 * n["yw"][k][l] + n["vw"][k][l] for l in (0, 1)]
            for name, t, q in (("H12", te, qe), ("H13", ta, qa), ("H14", tw, qw)):
                z(name + ".lo", t[0] - (q[0] << 16))
                z(name + ".hi", t[1] + q[0] - (q[1] << 16))
            d3, d2, d1 = delay_targets(c, n, k)
            for l in (0, 1):
                z("H14.d3", n["d3"][k][l] - d3[l])
                z("H14.d2", n["d2"][k][l] - d2[l])
                z("H14.d1", n["d1"][k][l] - d1[l])
    return bad if detail else set(bad)


# ------------------------------------------------------------------------------- bus side of Hash

def _bytes_of(c, n):
    """B_0..B_31 of section 7.1 as linear expressions of the w cells of two rows."""
    out = []
    for r in (c, n):
        for q in range(4):
            w = r["w"][q]
            for j in range(4):
                lo = 24 - 8 * j
                out.append(sum(w[lo + b] << b for b in range(8)))
    return out


def supply(rows):
    """List of (count, tuple) the table contributes to bus HASH, including the pair (last row, first row)."""
    out = []
    for i, r in enumerate(rows):
        n = rows[(i + 1) % len(rows)]
        f = [r["pa"], r["s"][0] + r["s"][2] - r["pa"], r["out"]]
        if not any(x % P for x in f):
            continue
        pc = r["pc1"] + 2 * r["pc2"]
        B = _bytes_of(r, n)
        aligned = [r["mid"], 3 * pc + r["s"][2]] + [256 * B[2 * j] + B[2 * j + 1] for j in range(16)] + [0]
        shifted = ([r["mid"], 9 + 3 * pc + r["s"][2], B[0]] + [256 * B[2 * j - 1] + B[2 * j] for j in range(1, 16)] + [B[31]])
        dig = []
        for h in range(8):
            v = halves(r["a"][3 - h] if h < 4 else r["e"][7 - h])
            dig += [v[1], v[0]]
        digest = [r["mid"], 3 * pc + 2] + dig + [0]
        # fraction N / D with N = -sum f, D = sum f_k (alpha - c_k) + 1 - sum f; c_k linear in the fields and the
        # last field has weight one, so N / D = -1 / (alpha - c') with c' = (sum f_k c_k - (1 - F)) / F
        F = sum(f) % P
        if F == 0:
            continue
        Fi = pow(F, P - 2, P)
        t = [sum(fk * tk[x] for fk, tk in zip(f, (aligned, shifted, digest))) * Fi % P for x in range(19)]
        t[18] = (t[18] - (1 - F) * Fi) % P
        out.append((P - 1, tuple(t)))
    return out


def lemma_h(tuples):
    """True if the supplied tuples (count -1 each) are those of a table as Lemma H describes it."""
    fam = {}
    for c, t in tuples:
        if c != P - 1 or t[1] in fam.setdefault(t[0], {}):
            return False
        fam[t[0]][t[1]] = t[2:]
    for d in fam.values():
        blocks = []
        for pc in range(3):
            first = [x for x in (3 * pc, 9 + 3 * pc) if x in d]
            second = [x for x in (3 * pc + 1, 10 + 3 * pc) if x in d]
            if len(first) != len(second) or len(first) > 1:
                return False
            if not first:
                blocks.append(None)
                continue
            b0 = tm._piece_bytes(d[first[0]], first[0] == 3 * pc)
            b1 = tm._piece_bytes(d[second[0]], second[0] == 3 * pc + 1)
            if b0 is None or b1 is None:
                return False
            blocks.append(b0 + b1)
        if set(d) - {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 15, 16}:
            return False
        if blocks[0] is None or (blocks[1] is None and blocks[2] is not None):
            return False
        st0 = tm.compress(IV, blocks[0])
        want = {2: st0}
        for pc in (1, 2):
            if blocks[pc] is not None:
                want[3 * pc + 2] = tm.compress(st0, blocks[pc])
        for idx in (2, 5, 8):
            if idx in d and (idx not in want or tuple(tm.state_limbs(want[idx])) + (0,) != tuple(d[idx])):
                return False
    return True


# ------------------------------------------------------------------------------- honest rows

def state_row(kind, st, mid):
    r = blank()
    r[kind] = 1
    for k in range(4):
        r["a"][k], r["e"][k] = bits(st[3 - k]), bits(st[7 - k])
    r["mid"] = mid
    return r


def hin_of(st):
    return [[[st[3 - k] & 0xffff, st[3 - k] >> 16], [st[7 - k] & 0xffff, st[7 - k] >> 16]] for k in range(4)]


def carries_ff(st, res):
    """Carry bits of the F row and the output words, for the last four words of both chains."""
    w, out = [0] * 32, [0] * 8
    for k in range(4):
        for x, (h, v) in enumerate(((st[3 - k], res[0][k]), (st[7 - k], res[1][k]))):
            cl = ((h & 0xffff) + (v & 0xffff)) >> 16
            w[4 * k + 2 * x] = cl
            w[4 * k + 2 * x + 1] = ((h >> 16) + (v >> 16) + cl) >> 16
            out[(3 if x == 0 else 7) - k] = (h + v) & M32
    return w, out


def block_rows(st, msg, mid, pc=0, aligned=False, out=0, hooks=None, prev=None):
    """R0..R15 and F of one compression from state words `st`. hooks: {("e"|"a"|"w", t): f(word) -> word} replaces a
    computed word and lets the rest of the compression continue from the replaced one.
    prev: (a cells, e cells) of the four slots before R0 if they are not plain words."""
    hooks = hooks or {}
    A = [bits(st[3 - k]) for k in range(4)] if prev is None else [list(x) for x in prev[0]]
    E = [bits(st[7 - k]) for k in range(4)] if prev is None else [list(x) for x in prev[1]]
    W = [bits(int.from_bytes(msg[4 * t:4 * t + 4], "big")) if isinstance(msg, bytes) else list(msg[t]) for t in range(16)]

    def add(*cells):        # the sum of cell words modulo 2^32, both halves exact integers, low carry propagated
        lo = sum(halves(c)[0] for c in cells)
        hi = sum(halves(c)[1] for c in cells) + (lo >> 16)
        return lo, hi

    for t in range(16, 64):
        lo, hi = add(sg1(W[t - 2]), W[t - 7], sg0(W[t - 15]), W[t - 16])
        v = (lo & 0xffff) | ((hi & 0xffff) << 16)
        if ("w", t) in hooks:
            v = hooks[("w", t)](v)
        W.append(bits(v))
    for t in range(64):
        lo, hi = add(A[t], E[t], Sig1(E[t + 3]), Ch(E[t + 3], E[t + 2], E[t + 1]), bits(K[t]), W[t])
        e = (lo & 0xffff) | ((hi & 0xffff) << 16)
        if ("e", t) in hooks:
            e = hooks[("e", t)](e)
        E.append(bits(e))
        s0, mj, hA, hE = halves(Sig0(A[t + 3])), halves(Maj(A[t + 3], A[t + 2], A[t + 1])), halves(A[t]), halves(E[t + 4])
        lo = hE[0] - hA[0] + s0[0] + mj[0]
        hi = hE[1] - hA[1] + s0[1] + mj[1] + (lo >> 16)
        a = (lo & 0xffff) | ((hi & 0xffff) << 16)
        if ("a", t) in hooks:
            a = hooks[("a", t)](a)
        A.append(bits(a))
    rows = []
    hin = hin_of(st)
    for r in range(16):
        x = blank()
        x["s"][r] = 1
        for k in range(4):
            x["a"][k], x["e"][k], x["w"][k] = list(A[4 + 4 * r + k]), list(E[4 + 4 * r + k]), list(W[4 * r + k])
        x["pa"] = 1 if aligned and r in (0, 2) else 0
        rows.append(x)
    f = blank()
    f["fF"], f["out"] = 1, out
    cw, res = carries_ff(st, ([word(A[64 + k]) for k in range(4)], [word(E[64 + k]) for k in range(4)]))
    f["w"][0] = cw
    for k in range(4):
        f["a"][k], f["e"][k] = bits(res[3 - k]), bits(res[7 - k])
    rows.append(f)
    for x in rows:
        x["hin"] = [[list(p) for p in q] for q in hin]
        x["mid"], x["pc1"], x["pc2"] = mid, int(pc == 1), int(pc == 2)
    return rows, tuple(res)


def family(mid, b0, b1=None, b2=None, aligned=True, outs=(0, 1, 1), hooks=None):
    """Honest family. Returns rows and the states after each block."""
    rows = [state_row("fIv", IV, mid)]
    r0, s0 = block_rows(IV, b0, mid, 0, aligned, outs[0], hooks)
    rows += r0
    states = [s0]
    if b1 is not None:
        r1, s1 = block_rows(s0, b1, mid, 1, aligned, outs[1])
        rows += r1
        states.append(s1)
    if b2 is not None:
        c = state_row("fIc", s0, mid)
        c["hin"] = hin_of(s0)
        r2, s2 = block_rows(s0, b2, mid, 2, aligned, outs[2])
        rows += [c] + r2
        states.append(s2)
    return rows, states


def pad(rows, height=None, base=0):
    h = 1
    while h < len(rows):
        h *= 2
    h = max(h, height or 1)
    mid = rows[-1]["mid"] if rows else base
    while len(rows) < h:
        p = blank()
        p["mid"] = mid
        rows.append(p)
    return rows


def fill(rows, relax=(), keep_d=False):
    """Compute the delay cells and the carries of all rows after the first from the neighbouring cells.
    relax: names among "ye", "ya", "yw", "ve", "va", "vw": this cell takes the whole carry as a field element where the
    carry is outside its range (used to exploit a left-out range constraint)."""
    for i in range(1, len(rows)):
        c, n = rows[i - 1], rows[i]
        for k in range(4):
            if not keep_d or not n.get("fixed_d"):
                d3, d2, d1 = delay_targets(c, n, k)
                n["d3"][k], n["d2"][k], n["d1"][k] = [x % P for x in d3], [x % P for x in d2], [x % P for x in d1]
        en, ens = sum(n["s"]) % P, sum(n["s"][4:]) % P
        for k in range(4):
            te, ta, tw = round_sums(c, n, k)
            for (y, v), t, gate, off, top in ((("ye", "ve"), te, en, 0, 5), (("ya", "va"), ta, en, 1, 3),
                                              (("yw", "vw"), tw, ens, 0, 3)):
                q = None
                for l in (0, 1):
                    s = t[l] + (0 if l == 0 else q)
                    full = s * INV16 % P                    # carry as a field element
                    d = (full + off) % P                    # value of 2y + v
                    if gate == 0:
                        n[y][k][l], n[v][k][l] = 0, d
                        q = full
                    elif d <= top:
                        yy = min(d // 2, 2 if y == "ye" else 1)
                        n[y][k][l], n[v][k][l] = yy, d - 2 * yy
                        q = full
                    elif y in relax:
                        n[y][k][l], n[v][k][l] = d * pow(2, P - 2, P) % P, 0
                        q = full
                    elif v in relax:
                        n[y][k][l], n[v][k][l] = 0, d
                        q = full
                    else:                                   # not satisfiable: the honest digits, equation violated
                        sm = s % P
                        sm = sm - P if sm > P // 2 else sm
                        d = min(max((sm >> 16) + off, 0), top)
                        if l == 0 and ((t[1] + d - off) * INV16 + off) % P > top and d < top and \
                                ((t[1] + d + 1 - off) * INV16 + off) % P <= top:
                            d += 1                          # the digit that keeps the equation of the high half
                        yy = min(d // 2, 2 if y == "ye" else 1)
                        n[y][k][l], n[v][k][l] = yy, d - 2 * yy
                        q = d - off
    return rows
