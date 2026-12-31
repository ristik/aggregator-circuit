#!/usr/bin/env python3
"""Tests of the Tree/bus model: fixtures, random rounds, cell mutations, differential stream mutations.

usage: python3 run_tests.py [seed] [rounds] [cell-mutation rounds] [stream mutations per round]
"""
import copy
import json
import os
import random
import sys

import treemodel as tm

HERE = os.path.dirname(os.path.abspath(__file__))
TAU = 1_755_000_000


def rnd_key(rng, style):
    if style == 0:
        return rng.randbytes(32)
    if style == 1:      # long common prefix, differences in the last bytes
        return bytes([0xa5] * 29) + rng.randbytes(3)
    if style == 2:      # differences at limb and byte boundaries
        b = bytearray(32)
        for _ in range(rng.randint(1, 4)):
            pos = rng.choice([0, 1, 7, 8, 15, 16, 17, 31, 32, 127, 128, 239, 240, 247, 248, 254, 255])
            b[pos // 8] |= 1 << (7 - pos % 8)
        return bytes(b)
    return bytes([rng.randrange(4)]) + bytes(30) + bytes([rng.randrange(4)])


def rnd_round(rng, n_old=None, n_new=None, style=None, tau=TAU):
    style = rng.randrange(4) if style is None else style
    n_old = rng.choice([0, 0, 1, 2, 3, 5, 8, 20, 60]) if n_old is None else n_old
    n_new = rng.choice([1, 1, 2, 3, 5, 9, 17]) if n_new is None else n_new
    keys = set()
    tries = 0
    while len(keys) < n_old + n_new and tries < 10000:
        keys.add(rnd_key(rng, style))
        tries += 1
    keys = sorted(keys)          # a set of bytes has no fixed order between runs
    rng.shuffle(keys)
    n_new = max(1, min(n_new, len(keys)))
    new = {k: rng.randbytes(32) for k in keys[:n_new]}
    old = {k: tm.leaf_value(rng.randbytes(32), tau - 1) for k in keys[n_new:n_new + n_old]}
    return old, new


def test_fixtures():
    data = json.load(open(os.path.join(HERE, "fixtures.json")))
    tau = data["reference_time"]
    used = 0
    for f in data["fixtures"]:
        batch, ops = tm.decode_envelope(bytes.fromhex(f["envelope"]))
        old = bytes.fromhex(f["prev_root"]) or None
        new = bytes.fromhex(f["new_root"]) or None
        assert tm.verify_consistency(ops, old, new, batch, tau), f["name"]
        assert tm.envelope_len(batch, ops) == len(f["envelope"]) // 2
        in_profile = all(len(v) == 32 for _, v in batch) and all(op[0] != "OL" or len(op[2]) == 32 for op in ops)
        if batch and in_profile:
            for sharing in (True, False):
                assert tm.model_verdict(ops, old, new, batch, tau, sharing), f["name"]
            used += 1
        elif batch:
            assert not tm.model_verdict(ops, old, new, batch, tau), f["name"]
    print("fixtures: 12 accepted by the ported verifier, %d with a non-empty batch inside the profile accepted by the model" % used)


def test_random(rng, rounds):
    tot = {"S": 0, "O": 0, "OL": 0, "L": 0, "N": 0}
    shared = 0
    stats = {}
    for it in range(rounds):
        old, new = rnd_round(rng)
        for open_all in (False, True):
            ops, batch, old_root, new_root = tm.make_round(old, new, TAU, open_all)
            assert tm.verify_consistency(ops, old_root, new_root, batch, TAU), "generator"
            for sharing in (True, False):
                rows = tm.fill_rows(ops, batch, TAU, sharing, log_height=rng.choice([None, 3, 6]))
                pv = tm.public_values(old_root, new_root, TAU, len(batch))
                bad = tm.check_tree(rows, pv)
                assert not bad, bad[:5]
                assert tm.tree_bus_ok(rows)
                st = {}
                assert tm.hash_side_ok(tm.hash_requests(rows, pv), st)
                if not open_all and sharing:
                    for op in ops:
                        tot[op[0]] += 1
                    shared += sum(r["share"] for r in rows)
                    for k, v in st.items():
                        stats[k] = stats.get(k, 0) + v
    S, O, V, L, J = tot["S"], tot["O"], tot["OL"], tot["L"], tot["N"]
    K = S + O + V
    print("random rounds: %d (each canonical and fully opened, with and without sharing) all accepted" % rounds)
    print("  opcodes S/O/O_L/L/N = %d/%d/%d/%d/%d, shared junctions %d" % (S, O, V, L, J, shared))
    print("  Hash families %d, compressions %d, rows %d" % (stats["families"], stats["compressions"], stats["rows"]))
    return tot, shared, stats


def test_counts(rng):
    """Formulas of sections 4.1 and 4.6 against the model for single rounds."""
    for n_old, n_new in ((0, 1), (0, 7), (50, 5), (300, 20), (1000, 30)):
        old, new = rnd_round(rng, n_old, n_new, style=0)
        ops, batch, old_root, new_root = tm.make_round(old, new, TAU)
        rows = tm.fill_rows(ops, batch, TAU, True)
        pv = tm.public_values(old_root, new_root, TAU, len(batch))
        st = {}
        assert tm.circuit_accepts(rows, pv, st)
        c = {k: sum(1 for op in ops if op[0] == k) for k in ("S", "O", "OL", "L", "N")}
        S, O, V, L, J = c["S"], c["O"], c["OL"], c["L"], c["N"]
        K = S + O + V
        B = sum(r["ob"] for r in rows)
        X = sum(r["share"] for r in rows)
        assert J == L + K - 1
        assert B == max(K - 1, 0), (B, K)
        C = L + 2 * (J + B + O + L + V)
        assert st["compressions"] == C - X, (st, C, X)
        assert st["rows"] == 18 * L + 35 * (J + B + O + L + V) - 17 * X, (st["rows"], L, J, B, O, V, X)
        assert len(ops) == 2 * J + 1
        env = 4 + 67 * L + 33 * S + 98 * O + 67 * V + 2 * J
        assert env == tm.envelope_len(batch, ops)
        print("  %4d old, %3d new: S/O/O_L %d/%d/%d, J %d, B %d, X %d (S/2 = %.0f), compressions %d, Hash rows %d, envelope %d B"
              % (n_old, L, S, O, V, J, B, X, S / 2, C - X, st["rows"], env))
    print("count formulas of sections 4.1, 4.6 and the envelope formula hold")


def row_kind(r):
    for k in ("kN", "kS", "kO", "kV", "kL"):
        if r[k]:
            return k[1:]
    return "pad"


def test_cells(rng, rounds):
    """Change one cell of a valid witness. Either the circuit rejects, or the cell is reported as free."""
    free = {}
    tested = 0
    rejected = 0
    for it in range(rounds):
        old, new = rnd_round(rng, n_old=[0, 3, 12, 30][it % 4], n_new=rng.choice([1, 2, 4]), style=[0, 0, 1, 2][it % 4])
        ops, batch, old_root, new_root = tm.make_round(old, new, TAU, open_all=bool(it % 4 >= 2))
        rows = tm.fill_rows(ops, batch, TAU, True, log_height=3)
        pv = tm.public_values(old_root, new_root, TAU, len(batch))
        assert tm.circuit_accepts(rows, pv)
        for i in range(len(rows)):
            kind = row_kind(rows[i])
            names = tm.SCALAR + list(tm.VEC)
            for name in names:
                size = tm.VEC.get(name, 1)
                for pos in rng.sample(range(size), min(size, 3)):
                    old_val = rows[i][name][pos] if name in tm.VEC else rows[i][name]
                    for new_val in {(old_val + 1) % tm.P, (old_val ^ 1), 0, 1, rng.randrange(tm.P)}:
                        if new_val == old_val:
                            continue
                        if name in tm.VEC:
                            rows[i][name][pos] = new_val
                        else:
                            rows[i][name] = new_val
                        ok = tm.circuit_accepts(rows, pv)
                        if name in tm.VEC:
                            rows[i][name][pos] = old_val
                        else:
                            rows[i][name] = old_val
                        tested += 1
                        if ok:
                            free.setdefault((kind, name), set()).add(pos if name in tm.VEC else 0)
                        else:
                            rejected += 1
        # public values
        for name in ("old_absent", "tau0", "tau12", "tau3", "n"):
            pv2 = copy.deepcopy(pv)
            pv2[name] = (pv2[name] + 1) % tm.P
            assert not tm.circuit_accepts(rows, pv2), name
        for name in ("old_root", "new_root"):
            pv2 = copy.deepcopy(pv)
            pv2[name][rng.randrange(16)] ^= 1
            assert not tm.circuit_accepts(rows, pv2), name
    print("cell mutations: %d tested, %d rejected, %d accepted (free cells below)" % (tested, rejected, tested - rejected))
    by_kind = {}
    for (kind, name), _ in sorted(free.items()):
        by_kind.setdefault(kind, []).append(name)
    for kind, names in by_kind.items():
        print("  free on %-3s rows: %s" % (kind, " ".join(names)))
    return free


def flip_bit(b, pos):
    x = bytearray(b)
    x[pos // 8] ^= 1 << (7 - pos % 8)
    return bytes(x)


def mutate_stream(rng, ops, batch, old_root, new_root, tau):
    """One random change of the public data, the batch or the opcode stream."""
    ops = list(ops)
    batch = list(batch)
    if not ops or not batch:
        return None
    what = rng.randrange(22)
    i = rng.randrange(len(ops))
    op = ops[i]
    if what == 0 and op[0] == "N":
        ops[i] = ("N", (op[1] + rng.choice([1, 255, 16, 240, rng.randrange(256)])) % 256)
    elif what == 1 and op[0] == "S":
        ops[i] = ("S", flip_bit(op[1], rng.randrange(256)))
    elif what == 2 and op[0] == "O":
        ops[i] = ("O", (op[1] + rng.choice([1, 255])) % 256, op[2], op[3], op[4])
    elif what == 3 and op[0] == "O":
        ops[i] = ("O", op[1], flip_bit(op[2], rng.randrange(256)), op[3], op[4])
    elif what == 4 and op[0] == "O":
        ops[i] = ("O", op[1], op[2], flip_bit(op[3], rng.randrange(256)), op[4])
    elif what == 5 and op[0] == "OL":
        ops[i] = ("OL", flip_bit(op[1], rng.randrange(256)), op[2])
    elif what == 6 and op[0] == "OL":
        ops[i] = ("OL", op[1], flip_bit(op[2], rng.randrange(256)))
    elif what == 7 and op[0] in ("O", "OL"):
        # replace an opened node by an opaque one with the same digest
        h = tm.hash_node(op[3], op[4], op[1], op[2]) if op[0] == "O" else tm.hash_leaf(op[1], op[2])
        ops[i] = ("S", h)
    elif what == 8:
        del ops[i]
    elif what == 9:
        ops.insert(i, op)
    elif what == 10 and len(ops) > 1:
        j = rng.randrange(len(ops))
        ops[i], ops[j] = ops[j], ops[i]
    elif what == 11:
        k = rng.randrange(len(batch))
        batch[k] = (flip_bit(batch[k][0], rng.randrange(256)), batch[k][1])
    elif what == 12:
        k = rng.randrange(len(batch))
        batch[k] = (batch[k][0], flip_bit(batch[k][1], rng.randrange(256)))
    elif what == 13 and len(batch) > 1:
        k = rng.randrange(len(batch) - 1)
        batch[k], batch[k + 1] = batch[k + 1], batch[k]
    elif what == 14 and len(batch) > 1:
        k = rng.randrange(len(batch) - 1)
        batch[k], batch[k + 1] = (batch[k][0], batch[k + 1][1]), (batch[k + 1][0], batch[k][1])
    elif what == 15:
        del batch[rng.randrange(len(batch))]
    elif what == 16:
        batch.append((rng.randbytes(32), rng.randbytes(32)))
        batch.sort()
    elif what == 17:
        old_root = flip_bit(old_root, rng.randrange(256)) if old_root else rng.randbytes(32)
    elif what == 18:
        new_root = flip_bit(new_root, rng.randrange(256))
    elif what == 19:
        tau = tau + rng.choice([1, -1, 256, 65536, 1 << 24])
    elif what == 20:
        old_root = None if old_root else bytes(32)
    elif what == 21 and op[0] == "N":
        # exchange the two subtrees of a junction (wrong sides)
        def start(e):
            need, s = 1, e
            while s >= 0:
                need += 1 if ops[s][0] == "N" else -1
                if need == 0:
                    return s
                s -= 1
            return None
        rs = start(i - 1)
        ls = start(rs - 1) if rs else None
        if rs is None or ls is None:
            return None
        ops[ls:i] = ops[rs:i] + ops[ls:rs]
        # the L opcodes now meet the batch in another order, which the verifier must also reject
    else:
        return None
    return ops, batch, old_root, new_root, tau


def note(table, ref_reason, model_reason):
    table.setdefault(ref_reason, {})
    table[ref_reason][model_reason] = table[ref_reason].get(model_reason, 0) + 1


def show(table):
    for ref_reason, d in sorted(table.items(), key=lambda kv: -sum(kv[1].values())):
        parts = ", ".join("%s %d" % (k, v) for k, v in sorted(d.items(), key=lambda kv: -kv[1]))
        print("  %5d  %-34s <- %s" % (sum(d.values()), ref_reason, parts))


def test_streams(rng, rounds, per_round):
    agree_reject = agree_accept = 0
    table = {}
    for it in range(rounds):
        old, new = rnd_round(rng, n_old=rng.choice([0, 2, 6, 25]), n_new=rng.choice([1, 2, 3, 6]))
        base = tm.make_round(old, new, TAU, open_all=bool(it % 4 == 3))
        for _ in range(per_round):
            m = mutate_stream(rng, *base, TAU)
            if m is None:
                continue
            ops, batch, old_root, new_root, tau = m
            if not batch or not ops:
                continue
            if not all(len(v) == 32 for _, v in batch):
                continue
            why, mwhy = [], []
            ref = tm.verify_consistency(ops, old_root, new_root, batch, tau, why)
            mod = tm.model_verdict(ops, old_root, new_root, batch, tau, why=mwhy)
            if ref and not tm.wrapper_ok(old_root, new_root, tau, len(batch)):
                continue        # outside the profile (tau range)
            assert ref == mod, ("DIFFERENCE", ref, mod, why, mwhy, ops, batch)
            if ref:
                agree_accept += 1
            else:
                agree_reject += 1
                note(table, why[0], mwhy[0])
    print("stream mutations: %d rejected by both, %d accepted by both, no difference" % (agree_reject, agree_accept))
    print("  verifier's reason <- first failing part of the model")
    show(table)


def lenient_roots(ops, batch, tau, prefer_right=False):
    """Roots that the stream would have if no rule were checked (same choices as the witness generator).
    With these roots the reference verifier rejects only because of a rule, never because of a root."""
    stack = []
    bi = 0
    for op in ops:
        k = op[0]
        if k == "S":
            stack.append((op[1], op[1], None))
        elif k == "O":
            h = tm.hash_node(op[3], op[4], op[1], op[2])
            stack.append((h, h, (op[1], op[2])))
        elif k == "OL":
            h = tm.hash_leaf(op[1], op[2])
            stack.append((h, h, (256, op[1])))
        elif k == "L":
            if bi >= len(batch):
                return None
            key, tx = batch[bi]
            bi += 1
            stack.append((None, tm.hash_leaf(key, tm.leaf_value(tx, tau)), (256, key)))
        else:
            if len(stack) < 2:
                return None
            r0, r1, ra = stack.pop()
            l0, l1, la = stack.pop()
            d = op[1]
            src = la if la is not None else ra
            if prefer_right and ra is not None:
                src = ra
            p = tm.prefix_region(src[1], d) if src is not None else bytes(32)
            if l0 is not None and r0 is not None:
                h0 = tm.hash_node(l0, r0, d, p)
            else:
                h0 = l0 if l0 is not None else r0
            stack.append((h0, tm.hash_node(l1, r1, d, p), (d, p)))
    if len(stack) != 1 or bi != len(batch):
        return None
    return stack[0][0], stack[0][1]


def test_rules(rng, rounds, per_round, prefer_right=False):
    """Mutate the stream or the batch, then recompute both roots, so that only the rules decide.
    prefer_right: witness generator and roots take the region of a junction from its right child."""
    rej = acc = 0
    reasons = {}
    for it in range(rounds):
        old, new = rnd_round(rng, n_old=rng.choice([0, 2, 6, 25, 80]), n_new=rng.choice([1, 2, 3, 6, 12]))
        base = tm.make_round(old, new, TAU, open_all=bool(it % 4 == 3))
        for _ in range(per_round):
            m = None
            for _ in range(50):
                m = mutate_stream(rng, *base, TAU)
                if m is not None:
                    break
            if m is None:
                continue
            ops, batch, _, _, tau = m
            for _ in range(rng.choice([0, 0, 1])):      # sometimes a second change
                m2 = mutate_stream(rng, ops, batch, None, bytes(32), tau)
                if m2 is not None:
                    ops, batch, _, _, tau = m2
            if not batch or not ops or not all(len(v) == 32 for _, v in batch):
                continue
            roots = lenient_roots(ops, batch, tau, prefer_right)
            if roots is None:
                continue
            old_root, new_root = roots
            if not tm.wrapper_ok(old_root, new_root, tau, len(batch)):
                continue
            why, mwhy = [], []
            ref = tm.verify_consistency(ops, old_root, new_root, batch, tau, why)
            mod = tm.model_verdict(ops, old_root, new_root, batch, tau, why=mwhy, prefer_right=prefer_right)
            assert ref == mod, ("DIFFERENCE", ref, mod, why, mwhy, ops, batch)
            if ref:
                acc += 1
            else:
                rej += 1
                note(reasons, why[0], mwhy[0])
    print("rule mutations with recomputed roots%s: %d rejected by both, %d accepted by both, no difference"
          % (" (regions from the right child)" if prefer_right else "", rej, acc))
    show(reasons)


# ----------------------------------------------------------------------------- attacks

def lb2b(v):
    return b"".join(x.to_bytes(2, "big") for x in v)


def extract(rows):
    """Opcode stream and batch as section 10.1 reads them from the rows."""
    ops, batch = [], []
    for r in rows:
        if r["kS"]:
            ops.append(("S", lb2b(r["h1"])))
        elif r["kO"]:
            ops.append(("O", tm.dep(r), lb2b(r["reg"]), lb2b(r["lh1"]), lb2b(r["rh1"])))
        elif r["kV"]:
            ops.append(("OL", lb2b(r["reg"]), lb2b(r["lh0"][0:15]) + bytes([r["lh0"][15], r["lss"]])))
        elif r["kL"]:
            ops.append(("L",))
            batch.append((lb2b(r["reg"]), lb2b(r["lh1"][0:14]) + bytes([r["lh1"][14], r["lh1"][15]])
                          + r["ldep"].to_bytes(2, "big")))
        elif r["kN"]:
            ops.append(("N", tm.dep(r)))
    return ops, batch


def pad_blocks(msg):
    m = msg + b"\x80" + bytes((55 - len(msg)) % 64) + (8 * len(msg)).to_bytes(8, "big")
    return [m[i:i + 64] for i in range(0, len(m), 64)]


def cheats(rng):
    """Cheating witness generators: (constraint that should stop it, row filter, change of the row)."""
    rl = lambda: tm.limbs(rng.randbytes(32))

    def c_s(r, rows):
        r["h1"] = rl()

    def c_l(r, rows):
        r["ho"], r["h0"] = 1, rl()

    def c_fake_old(r, rows):
        r["ho"], r["h0"] = 1, rl()

    def c_h0(r, rows):
        r["h0"] = rl()

    def c_rh1(r, rows):
        r["rh1"] = rl()
        r["h1"] = tm.limbs(tm.hash_node(lb2b(r["lh1"]), lb2b(r["rh1"]), tm.dep(r), lb2b(r["reg"])))

    def c_rho(r, rows):
        r["rho"] = r["ob"] = r["share"] = r["mido"] = 0
        r["ho"] = r["lho"]
        r["h0"] = list(r["lh0"]) if r["lho"] else [0] * 16

    def c_share(r, rows):
        d, reg = tm.dep(r), lb2b(r["reg"])
        new = pad_blocks(bytes([1, d]) + reg + lb2b(r["lh1"]) + lb2b(r["rh1"]))
        old = pad_blocks(bytes([1, d]) + reg + lb2b(r["lh0"]) + lb2b(rows[-1]["h0"]))
        r["share"], r["mido"] = 1, r["midn"]
        r["h0"] = tm.state_limbs(tm.compress(tm.compress(tm.IV256, new[0]), old[1]))

    return [
        ("T6.h", lambda r: r["kS"], c_s, "S with a new digest different from the old one"),
        ("T6.L", lambda r: r["kL"], c_l, "new leaf with an old state"),
        ("T7.ho", lambda r: r["kN"] and not r["lho"] and not r["rho"], c_fake_old, "old state from nowhere"),
        ("T8", lambda r: r["kN"] and r["lho"] and not r["rho"], c_h0, "old digest not passed through from the left"),
        ("T20", lambda r: r["kN"] and r["rho"] and not r["lho"], c_h0, "old digest not passed through from the right"),
        ("T19.rh1", lambda r: r["kN"], c_rh1, "new digest of the right child replaced"),
        ("T19.rho", lambda r: r["kN"] and r["rho"] and r["ladv"] and r["radv"], c_rho, "old state of the right child dropped"),
        ("T13.l", lambda r: r["kN"] and r["ob"] and not r["share"], c_share, "first block shared although the left child changed"),
    ]


def run_attack(rows, pv, target, ops, batch, old_root, new_root, tau, result):
    """Rejected with all constraints, accepted without `target`, and the statement is false."""
    assert not tm.verify_consistency(ops, old_root, new_root, batch, tau), "attack proves a true statement"
    why = []
    tm.SKIP = set()
    assert not tm.circuit_accepts(rows, pv, why=why), ("attack accepted", target)
    tm.SKIP = {target}
    ok = tm.circuit_accepts(rows, pv)
    tm.SKIP = set()
    e = result.setdefault(target, [0, 0, {}])
    e[0] += 1
    e[1] += 1 if ok else 0
    e[2][why[0]] = e[2].get(why[0], 0) + 1


def test_attacks(rng, rounds):
    """Witnesses that no honest prover produces. Each is built to satisfy everything except one constraint
    and to prove a false statement; the model must reject it, and must accept it when that constraint is
    left out (which shows that the constraint is needed)."""
    result = {}
    for it in range(rounds):
        old, new = rnd_round(rng, n_old=rng.choice([2, 6, 25]), n_new=rng.choice([1, 2, 3, 6]))
        ops, batch, old_root, new_root = tm.make_round(old, new, TAU, open_all=bool(it % 3 == 2))
        honest = tm.fill_rows(ops, batch, TAU, True)
        # 1. cheating witness generator
        for target, applies, change, _ in cheats(rng):
            cands = [r["idx"] for r in honest if tm.real(r) and applies(r)]
            if not cands:
                continue
            at = rng.choice(cands)
            rows = tm.fill_rows(ops, batch, TAU, True,
                                cheat=lambda i, r, rs: change(r, rs) if i == at else None)
            root = rows[-1]
            o = lb2b(root["h0"]) if root["ho"] else None
            n = lb2b(root["h1"])
            pv = tm.public_values(o, n, TAU, len(batch))
            eops, ebatch = extract(rows)
            run_attack(rows, pv, target, eops, ebatch, o, n, TAU, result)
        # 1b. an opened node O is replaced by a junction over two opaque children, with a region that has
        #     a bit set after its depth (no accepted proof can contain the hash of such a node)
        for c in [k for k, op in enumerate(ops) if op[0] == "O" and op[1] % 16 < 15][:2]:
            _, d, region, left, right = ops[c]
            mops = ops[:c] + [("S", left), ("S", right), ("N", d)] + ops[c + 1:]
            bad_region = region[:2 * (d // 16) + 1] + bytes([region[2 * (d // 16) + 1] | 1]) + region[2 * (d // 16) + 2:]

            def c_region(r, rs):
                r["reg"] = tm.limbs(bad_region)
                h = tm.limbs(tm.hash_node(left, right, d, bad_region))
                r["h0"], r["h1"] = list(h), list(h)

            rows = tm.fill_rows(mops, batch, TAU, True, lenient=True,
                                cheat=lambda i, r, rs: c_region(r, rs) if i == c + 2 else None)
            root = rows[-1]
            o = lb2b(root["h0"]) if root["ho"] else None
            n = lb2b(root["h1"])
            pv = tm.public_values(o, n, TAU, len(batch))
            eops, ebatch = extract(rows)
            run_attack(rows, pv, "T12.one", eops, ebatch, o, n, TAU, result)
        # 2. a leaf directly below a junction gets the wrong side bit; the bit cells are then "repaired"
        pad = len(honest) - len(ops)
        cases = []
        for q in range(pad, len(honest)):
            r = honest[q]
            if not r["kN"]:
                continue
            right = honest[q - 1]
            left = honest[pad + right["ss"] - 1]
            for child, cells, good in ((left, "lb", 0), (right, "rb", 1)):
                if child["kL"] or child["kV"]:
                    cases.append((child["idx"], r["idx"], tm.dep(r), cells, good))
        for ci, qi, d, cells, good in rng.sample(cases, min(len(cases), 4)):
            mops, mbatch = list(ops), list(batch)
            if ops[ci][0] == "L":
                bi = sum(1 for op in ops[:ci] if op[0] == "L")
                mbatch[bi] = (flip_bit(batch[bi][0], d), batch[bi][1])
            else:
                mops[ci] = ("OL", flip_bit(ops[ci][1], d), ops[ci][2])
            roots = lenient_roots(mops, mbatch, TAU)
            assert not tm.verify_consistency(mops, roots[0], roots[1], mbatch, TAU)
            pv = tm.public_values(roots[0], roots[1], TAU, len(mbatch))
            for variant in ("dec", "bits"):
                rows = tm.fill_rows(mops, mbatch, TAU, True, lenient=True)
                q = rows[len(rows) - len(mops) + qi]
                ib = d % 16
                q[cells][ib] = good                    # the side bit as the rule wants it
                if variant == "bits":
                    if ib == 15:
                        continue
                    # same limb value, but the cells are no longer bits
                    q[cells][ib + 1] = (q[cells][ib + 1] + (2 if good == 0 else -2)) % tm.P
                    target = "T1." + cells
                else:
                    target = "T11.dec" if cells == "lb" else "T21.dec"
                run_attack(rows, pv, target, mops, mbatch, roots[0], roots[1], TAU, result)
        # 3. a child that is not deeper than its junction; the depth bits are "repaired" with a field element
        for _ in range(40):
            m = mutate_stream(rng, ops, batch, old_root, new_root, TAU)
            if m is None:
                continue
            mops, mbatch, _, _, tau = m
            if not mbatch or not mops or not all(len(v) == 32 for _, v in mbatch):
                continue
            roots = lenient_roots(mops, mbatch, tau)
            if roots is None or not tm.wrapper_ok(roots[0], roots[1], tau, len(mbatch)):
                continue
            if tm.verify_consistency(mops, roots[0], roots[1], mbatch, tau):
                continue
            rows = tm.fill_rows(mops, mbatch, tau, True, lenient=True)
            if rows is None:
                continue
            pv = tm.public_values(roots[0], roots[1], tau, len(mbatch))
            bad = tm.check_tree(rows, pv)
            if bad and bad[0][0] == "T11.depth":
                q = rows[bad[0][1]]
                q["ldb"] = [(q["ldep"] - tm.dep(q) - 1) % tm.P] + [0] * 7
                run_attack(rows, pv, "T1.ldb", mops, mbatch, roots[0], roots[1], tau, result)
    print("attacks (rejected with all constraints; accepted when the named constraint is left out):")
    for target in sorted(result):
        tried, ok, first = result[target]
        print("  %-8s %4d witnesses, %4d accepted without it; stopped by: %s"
              % (target, tried, ok, " ".join("%s (%d)" % kv for kv in sorted(first.items()))))
    return result


ALL = ["T1.kN", "T1.kS", "T1.kO", "T1.kV", "T1.kL", "T1.lc", "T1.ho", "T1.lho", "T1.rho", "T1.ladv", "T1.radv",
       "T1.ob", "T1.share", "T1.oj", "T1.oi", "T1.lb", "T1.rb", "T1.ldb", "T1.rdb", "T1.real",
       "T2.lc", "T2.lho", "T2.rho", "T2.ladv", "T2.radv", "T3.oj", "T3.oi", "T4.term", "T4.junc", "T5",
       "T6.ho", "T6.h", "T6.L", "T7.ob", "T7.ho", "T8", "T9", "T10.dec", "T10.zero",
       "T11.pre", "T11.dec", "T11.limb", "T11.side", "T11.depth", "T12.one", "T12.newl", "T12.newr",
       "T13.ob", "T13.mid", "T13.l", "T14.kN", "T14.idx", "T14.cnt",
       "T15.real", "T15.lc", "T15.ss", "T15.cnt", "T15.ho", "T15.h0", "T15.h1",
       "T16", "T17.idx", "T17.cnt", "T18.lc", "T18.kN", "T19.rho", "T19.radv", "T19.rh1", "T20",
       "T21.pre", "T21.dec", "T21.limb", "T21.side", "T21.depth"]


def quiet(fn, *args):
    out = sys.stdout
    sys.stdout = open(os.devnull, "w")
    try:
        return fn(*args)
    finally:
        sys.stdout.close()
        sys.stdout = out


def test_necessity(seed, names=None):
    """Leave out one constraint at a time. The tests must notice: either the differential tests find a
    difference from the reference verifier, or a cell that was bound becomes free."""
    base_free = quiet(test_cells, random.Random(seed), 8)
    base = {(k, n) for (k, n) in base_free}
    attacked = quiet(test_attacks, random.Random(seed), 60)
    unseen = []
    for name in (names or ALL):
        tm.SKIP = {name}
        found = None
        try:
            quiet(test_rules, random.Random(seed), 80, 40)
            quiet(test_rules, random.Random(seed), 80, 40, True)
            quiet(test_streams, random.Random(seed), 40, 20)
        except AssertionError:
            found = "differential test"
        if found is None:
            try:
                free = quiet(test_cells, random.Random(seed), 8)
                extra = sorted({"%s.%s" % kn for kn in free if kn not in base})
                if extra:
                    found = "cells become free: " + " ".join(extra[:6])
            except AssertionError:
                found = "public value test"
        tm.SKIP = set()
        if found is None and name in attacked and attacked[name][1] > 0:
            found = "attack test (%d of %d witnesses accepted without it)" % (attacked[name][1], attacked[name][0])
        if found is None:
            unseen.append(name)
        print("  without %-10s %s" % (name, found or "NOT NOTICED"))
        sys.stdout.flush()
    print("constraints whose removal the tests do not notice: %s" % (" ".join(unseen) or "none"))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "necessity":
        test_necessity(int(sys.argv[2]) if len(sys.argv) > 2 else 1, sys.argv[3:] or None)
        return
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 300
    cell_rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    per_round = int(sys.argv[4]) if len(sys.argv) > 4 else 40
    rng = random.Random(seed)
    test_fixtures()
    test_random(rng, rounds)
    test_counts(rng)
    test_cells(rng, cell_rounds)
    test_streams(rng, rounds, per_round)
    test_rules(rng, rounds, per_round)
    test_rules(rng, rounds, per_round, True)
    test_attacks(rng, rounds)


if __name__ == "__main__":
    main()
