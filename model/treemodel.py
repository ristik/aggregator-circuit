#!/usr/bin/env python3
"""Executable model of table `Tree` and the buses `HASH` and `TREE` (design v1, sections 7 to 10).

It contains
  * the production hash rules and a port of the reference verifier,
  * a small tree and proof generator in the production format,
  * the witness generator for `Tree` (one row per opcode, 213 columns),
  * every constraint T1..T21 evaluated in the BabyBear field,
  * the bus tuples of sections 7.3, 8.5 and 8.6 and a functional model of what
    table `Hash` can supply (Lemma H): families of one, two or three compressions.

Nothing here proves anything; it checks that the specification is complete
(accepted proofs satisfy it) and that mutations are rejected.
"""
import hashlib
import struct

P = 2**31 - 2**27 + 1
INV256 = pow(256, P - 2, P)

# ----------------------------------------------------------------------------- SHA-256

K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]
IV256 = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
M32 = 0xffffffff


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & M32


_CACHE = {}


def compress(state, block):
    """One SHA-256 compression: state is a tuple of 8 words, block is 64 bytes."""
    key = (state, block)
    hit = _CACHE.get(key)
    if hit is not None:
        return hit
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + ((e & f) ^ (~e & g & M32)) + K256[t] + w[t]) & M32
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    out = tuple((x + y) & M32 for x, y in zip(state, (a, b, c, d, e, f, g, h)))
    _CACHE[key] = out
    return out


def state_limbs(state):
    """Digest as 16 big-endian 16-bit limbs."""
    out = []
    for word in state:
        out += [word >> 16, word & 0xffff]
    return out


# ----------------------------------------------------------------------------- production format

KEY_BITS = 256


def sha256(data):
    return hashlib.sha256(data).digest()


def hash_leaf(key, value):
    return sha256(b"\x00" + key + value)


def hash_node(left, right, depth, region):
    return sha256(bytes([1, depth]) + region + left + right)


def cbor_head(major, n):
    m = major << 5
    if n <= 23:
        return bytes([m | n])
    if n <= 0xff:
        return bytes([m | 24, n])
    if n <= 0xffff:
        return bytes([m | 25]) + n.to_bytes(2, "big")
    if n <= 0xffffffff:
        return bytes([m | 26]) + n.to_bytes(4, "big")
    return bytes([m | 27]) + n.to_bytes(8, "big")


def leaf_value(tx, tau):
    return sha256(b"\x82" + cbor_head(2, len(tx)) + tx + cbor_head(0, tau))


def key_bit_at(key, pos):
    return (key[pos // 8] >> (7 - pos % 8)) & 1


def prefix_region(key, depth):
    region = bytearray(32)
    full, part = divmod(depth, 8)
    region[:full] = key[:full]
    if part:
        region[full] = key[full] & ((0xff << (8 - part)) & 0xff)
    return bytes(region)


# opcodes: ("S", h) ("L",) ("N", d) ("O", d, region, left, right) ("OL", key, value)

def verify_consistency(ops, old_root, new_root, batch, tau, why=None):
    """Port of verify_consistency_with of the reference verifier. Roots are bytes or None.
    `why`, if given, is a list that receives the name of the rule that rejected."""
    ok = _verify(ops, old_root, new_root, batch, tau)
    if why is not None and ok is not True:
        why.append(ok)
    return ok is True


def _verify(ops, old_root, new_root, batch, tau):
    if not batch:
        return (old_root == new_root and not ops) or "empty batch"
    for a, b in zip(batch, batch[1:]):
        if a[0] >= b[0]:
            return "batch order"
    stack = []
    bi = 0
    for op in ops:
        kind = op[0]
        if kind == "S":
            stack.append((op[1], op[1], None))
        elif kind == "O":
            _, d, region, left, right = op
            if prefix_region(region, d) != region:
                return "O region not well formed"
            h = hash_node(left, right, d, region)
            stack.append((h, h, (d, region)))
        elif kind == "OL":
            h = hash_leaf(op[1], op[2])
            stack.append((h, h, (KEY_BITS, op[1])))
        elif kind == "L":
            if bi >= len(batch):
                return "L without batch entry"
            k, v = batch[bi]
            bi += 1
            stack.append((None, hash_leaf(k, leaf_value(v, tau)), (KEY_BITS, k)))
        elif kind == "N":
            d = op[1]
            if len(stack) < 2:
                return "N without two operands"
            rh0, rh1, radv = stack.pop()
            lh0, lh1, ladv = stack.pop()
            p = None
            for adv, side in ((ladv, 0), (radv, 1)):
                if adv is not None:
                    delta, rho = adv
                    if delta <= d:
                        return "child depth not below junction"
                    if key_bit_at(rho, d) != side:
                        return "side bit"
                    cand = prefix_region(rho, d)
                    if p is None:
                        p = cand
                    elif p != cand:
                        return "children disagree on the region"
            if p is None:
                return "no advised child"
            is_new = lh0 is None or rh0 is None
            if is_new and (ladv is None or radv is None):
                return "opaque child on a new junction"
            if lh0 is None and rh0 is None:
                h0 = None
            elif lh0 is None:
                h0 = rh0
            elif rh0 is None:
                h0 = lh0
            else:
                h0 = hash_node(lh0, rh0, d, p)
            h1 = hash_node(lh1, rh1, d, p)
            stack.append((h0, h1, (d, p)))
        else:
            raise ValueError(kind)
    if bi != len(batch):
        return "batch not consumed"
    if len(stack) != 1:
        return "stack not one element"
    h0, h1, _ = stack[0]
    if h0 != old_root:
        return "old root"
    if h1 != new_root:
        return "new root"
    return True


def decode_envelope(data):
    count = int.from_bytes(data[0:4], "big")
    pos = 4
    leaves = []
    for _ in range(count):
        k = data[pos:pos + 32]
        pos += 32
        n = int.from_bytes(data[pos:pos + 2], "big")
        pos += 2
        leaves.append((k, data[pos:pos + n]))
        pos += n
    ops = []
    while pos < len(data):
        c = data[pos]
        if c == 0:
            ops.append(("S", data[pos + 1:pos + 33]))
            pos += 33
        elif c == 1:
            ops.append(("L",))
            pos += 1
        elif c == 2:
            ops.append(("N", data[pos + 1]))
            pos += 2
        elif c == 3:
            ops.append(("O", data[pos + 1], data[pos + 2:pos + 34], data[pos + 34:pos + 66], data[pos + 66:pos + 98]))
            pos += 98
        elif c == 4:
            k = data[pos + 1:pos + 33]
            n = int.from_bytes(data[pos + 33:pos + 35], "big")
            ops.append(("OL", k, data[pos + 35:pos + 35 + n]))
            pos += 35 + n
        else:
            raise ValueError("bad opcode")
    return leaves, ops


def envelope_len(batch, ops):
    n = 4 + sum(34 + len(v) for _, v in batch)
    for op in ops:
        n += {"S": 33, "L": 1, "N": 2, "O": 98}.get(op[0], 0)
        if op[0] == "OL":
            n += 35 + len(op[2])
    return n


# ----------------------------------------------------------------------------- tree and proof generator

class Node:
    __slots__ = ("leaf", "key", "value", "new", "d", "region", "left", "right", "h", "h_old", "has_old", "has_new")


def build(items):
    """items: sorted list of (key, stored_value, is_new). Returns the compressed tree."""
    n = Node()
    if len(items) == 1:
        key, value, new = items[0]
        n.leaf, n.key, n.value, n.new = True, key, value, new
        n.h = hash_leaf(key, value)
        n.has_old, n.has_new = (not new), new
        n.h_old = None if new else n.h
        return n
    first, last = items[0][0], items[-1][0]
    d = 0
    while key_bit_at(first, d) == key_bit_at(last, d):
        d += 1
    split = next(i for i, it in enumerate(items) if key_bit_at(it[0], d) == 1)
    n.leaf = False
    n.d, n.region = d, prefix_region(first, d)
    n.left, n.right = build(items[:split]), build(items[split:])
    n.h = hash_node(n.left.h, n.right.h, d, n.region)
    n.has_old = n.left.has_old or n.right.has_old
    n.has_new = n.left.has_new or n.right.has_new
    if n.left.has_old and n.right.has_old:
        n.h_old = hash_node(n.left.h_old, n.right.h_old, d, n.region)
    else:
        n.h_old = n.left.h_old if n.left.has_old else n.right.h_old
    return n


def emit(node, parent_old, ops, open_all=False):
    if not node.has_new:
        if parent_old and not open_all:
            ops.append(("S", node.h))
        elif node.leaf:
            ops.append(("OL", node.key, node.value))
        else:
            ops.append(("O", node.d, node.region, node.left.h, node.right.h))
    elif node.leaf:
        ops.append(("L",))
    else:
        both_old = node.left.has_old and node.right.has_old
        emit(node.left, both_old, ops, open_all)
        emit(node.right, both_old, ops, open_all)
        ops.append(("N", node.d))


def make_round(old, new, tau, open_all=False):
    """old: dict key -> stored value; new: dict key -> transaction hash (keys not in old)."""
    items = sorted([(k, v, False) for k, v in old.items()] + [(k, leaf_value(x, tau), True) for k, x in new.items()])
    root = build(items)
    ops = []
    emit(root, False, ops, open_all)
    batch = sorted(new.items())
    return ops, batch, root.h_old, root.h


# ----------------------------------------------------------------------------- table Tree: rows

VEC = {"h0": 16, "h1": 16, "reg": 16, "lh0": 16, "lh1": 16, "lreg": 16, "rh1": 16, "oj": 16, "oi": 16,
       "lb": 16, "rb": 16, "ldb": 8, "rdb": 8}
SCALAR = ["kN", "kS", "kO", "kV", "kL", "idx", "ss", "cnt", "lc", "ho", "lss", "lho", "ladv", "ldep",
          "rho", "radv", "midn", "mido", "ob", "share", "kb"]
WIDTH = len(SCALAR) + sum(VEC.values())
assert WIDTH == 213, WIDTH


def zero_row():
    r = {name: 0 for name in SCALAR}
    for name, n in VEC.items():
        r[name] = [0] * n
    return r


def limbs(b):
    return [(b[2 * i] << 8) | b[2 * i + 1] for i in range(16)]


def bits_msb(x, n=16):
    return [(x >> (n - 1 - b)) & 1 for b in range(n)]


def bits_lsb(x, n=8):
    return [(x >> t) & 1 for t in range(n)]


def real(r):
    return (r["kN"] + r["kS"] + r["kO"] + r["kV"] + r["kL"]) % P


def adv(r):
    return (real(r) - r["kS"]) % P


def dep(r):
    return (sum(16 * j * r["oj"][j] for j in range(16)) + sum(i * r["oi"][i] for i in range(16))
            + 256 * (r["kL"] + r["kV"])) % P


def fill_rows(ops, batch, tau, sharing=True, log_height=None, lenient=False, cheat=None, prefer_right=False):
    """Honest witness: the rows of table Tree, padding first. Returns None if the stream is outside the
    profile. With lenient=True a stream that breaks the stack discipline or the batch count is still laid
    out (missing operands and batch entries are filled with zeros), so that the constraints decide.
    prefer_right: the region of a junction is derived from the right child when both children are advised.
    cheat(i, row, earlier_rows): hook of the attack tests; it may change the row before its record is used
    by the rows above it."""
    rows = []
    stack = []
    bi = 0
    mid = 0
    for i, op in enumerate(ops):
        r = zero_row()
        r["idx"] = i
        kind = op[0]
        if kind == "S":
            r["kS"] = 1
            r["ho"] = 1
            r["h0"] = limbs(op[1])
            r["h1"] = limbs(op[1])
            r["ss"] = i
        elif kind == "O":
            _, d, region, left, right = op
            r["kO"] = 1
            r["oj"][d // 16] = 1
            r["oi"][d % 16] = 1
            r["reg"] = limbs(region)
            r["lb"] = bits_msb(r["reg"][d // 16])
            r["lh1"] = limbs(left)
            r["rh1"] = limbs(right)
            h = hash_node(left, right, d, region)
            r["ho"] = 1
            r["h0"] = limbs(h)
            r["h1"] = limbs(h)
            r["ss"] = i
            mid += 1
            r["midn"] = mid
        elif kind in ("OL", "L"):
            if kind == "OL":
                key, value = op[1], op[2]
                if len(value) != 32:
                    return None
                r["kV"] = 1
                r["ho"] = 1
            else:
                if bi >= len(batch):
                    if not lenient:
                        return None
                    key, tx = bytes(32), bytes(32)
                else:
                    key, tx = batch[bi]
                bi += 1
                if len(tx) != 32:
                    return None
                r["kL"] = 1
                value = leaf_value(tx, tau)
                t = limbs(tx)
                r["lh1"] = t[0:14] + [tx[28], tx[29]]
                r["ldep"] = t[15]
                mid += 1
                r["mido"] = mid
            r["reg"] = limbs(key)
            r["kb"] = key[31]
            v = limbs(value)
            r["lh0"] = v[0:15] + [value[30]]
            r["lss"] = value[31]
            h = hash_leaf(key, value)
            r["h1"] = limbs(h)
            if kind == "OL":
                r["h0"] = limbs(h)
            r["ss"] = i
            mid += 1
            r["midn"] = mid
        elif kind == "N":
            d = op[1]
            if len(stack) < 2 and not lenient:
                return None
            right = rows[stack.pop()] if stack else zero_row()
            left = rows[stack.pop()] if stack else zero_row()
            j, ib = d // 16, d % 16
            r["kN"] = 1
            r["oj"][j] = 1
            r["oi"][ib] = 1
            r["lss"], r["lho"], r["lh0"], r["lh1"] = left["ss"], left["ho"], list(left["h0"]), list(left["h1"])
            r["ladv"], r["ldep"], r["lreg"] = adv(left), dep(left), list(left["reg"])
            r["rho"], r["radv"], r["rh1"] = right["ho"], adv(right), list(right["h1"])
            if r["ladv"]:
                r["lb"] = bits_msb(left["reg"][j])
                r["ldb"] = bits_lsb((r["ldep"] - d - 1) % 256)
            if r["radv"]:
                r["rb"] = bits_msb(right["reg"][j])
                r["rdb"] = bits_lsb((dep(right) - d - 1) % 256)
            src = left if r["ladv"] else (right if r["radv"] else None)
            if prefer_right and r["radv"]:
                src = right
            if src is not None:
                reg = list(src["reg"][:j]) + [src["reg"][j] & ((0xffff << (16 - ib)) & 0xffff)] + [0] * (15 - j)
            else:
                reg = [0] * 16
            r["reg"] = reg
            region = b"".join(x.to_bytes(2, "big") for x in reg)
            l0 = b"".join(x.to_bytes(2, "big") for x in left["h0"])
            r0 = b"".join(x.to_bytes(2, "big") for x in right["h0"])
            l1 = b"".join(x.to_bytes(2, "big") for x in left["h1"])
            r1 = b"".join(x.to_bytes(2, "big") for x in right["h1"])
            r["ob"] = r["lho"] * r["rho"]
            r["ho"] = r["lho"] | r["rho"]
            if r["ob"]:
                r["h0"] = limbs(hash_node(l0, r0, d, region))
            elif r["lho"]:
                r["h0"] = list(left["h0"])
            elif r["rho"]:
                r["h0"] = list(right["h0"])
            r["h1"] = limbs(hash_node(l1, r1, d, region))
            r["ss"] = r["lss"]
            mid += 1
            r["midn"] = mid
            if r["ob"]:
                if sharing and left["h0"] == left["h1"]:
                    r["share"] = 1
                    r["mido"] = r["midn"]
                else:
                    mid += 1
                    r["mido"] = mid
        else:
            raise ValueError(kind)
        if cheat is not None:
            cheat(i, r, rows)
        rows.append(r)
        stack.append(i)
    if not rows:
        return None
    cnt = 0
    for i, r in enumerate(rows):
        cnt += r["kL"]
        r["cnt"] = cnt
        r["lc"] = 0 if (i + 1 == len(rows) or rows[i + 1]["kN"]) else 1
    height = 1
    while height < len(rows):
        height *= 2
    if log_height is not None:
        height = max(height, 1 << log_height)
    rows = [zero_row() for _ in range(height - len(rows))] + rows
    return rows


def public_values(old_root, new_root, tau, n):
    return {
        "old_root": limbs(old_root) if old_root is not None else [0] * 16,
        "old_absent": 1 if old_root is None else 0,
        "new_root": limbs(new_root),
        "tau0": (tau >> 24) & 0xff,
        "tau12": (tau >> 8) & 0xffff,
        "tau3": tau & 0xff,
        "n": n,
    }


def wrapper_ok(old_root, new_root, tau, n):
    """Checks of the verifier wrapper outside the proof (section 2.3)."""
    return 1 <= n <= 2**20 and 2**16 <= tau < 2**32 and new_root is not None and len(new_root) == 32


# ----------------------------------------------------------------------------- table Tree: constraints

SKIP = set()        # names of constraints left out (used only by the necessity test)

def check_tree(rows, pv, first_only=True):
    """Evaluate T1..T21 in the field. Returns the list of violated constraints (ids with row numbers)."""
    bad = []

    def z(name, i, value):
        if value % P != 0 and name not in SKIP:
            bad.append((name, i))

    h = len(rows)
    for i, r in enumerate(rows):
        kN, kS, kO, kV, kL = r["kN"], r["kS"], r["kO"], r["kV"], r["kL"]
        re = real(r)
        oj, oi = r["oj"], r["oi"]
        lt = [sum(oj[j] for j in range(k + 1, 16)) for k in range(16)]
        gt = [sum(oj[j] for j in range(0, k)) for k in range(16)]
        m = [sum(oi[x] for x in range(b + 1, 16)) for b in range(16)]
        w = [1 << (15 - b) for b in range(16)]
        DEP = dep(r)

        def sel(v):
            return sum(oj[k] * v[k] for k in range(16))

        # T1
        for name in ("kN", "kS", "kO", "kV", "kL", "lc", "ho", "lho", "rho", "ladv", "radv", "ob", "share"):
            z("T1." + name, i, r[name] * (r[name] - 1))
        for name in ("oj", "oi", "lb", "rb", "ldb", "rdb"):
            for x in r[name]:
                z("T1." + name, i, x * (x - 1))
        z("T1.real", i, re * (re - 1))
        # T2
        z("T2.lc", i, (1 - re) * r["lc"])
        for name in ("lho", "rho", "ladv", "radv"):
            z("T2." + name, i, (1 - kN) * r[name])
        # T3
        z("T3.oj", i, sum(oj) - kN - kO)
        z("T3.oi", i, sum(oi) - kN - kO)
        # T4
        z("T4.term", i, (re - kN) * (r["ss"] - r["idx"]))
        z("T4.junc", i, kN * (r["ss"] - r["lss"]))
        # T5
        for k in range(16):
            z("T5", i, (1 - r["ho"]) * r["h0"][k])
        # T6
        z("T6.ho", i, (kS + kO + kV) * (1 - r["ho"]))
        for k in range(16):
            z("T6.h", i, (kS + kO + kV) * (r["h0"][k] - r["h1"][k]))
        z("T6.L", i, kL * r["ho"])
        # T7
        z("T7.ob", i, r["ob"] - r["lho"] * r["rho"])
        z("T7.ho", i, kN * (r["ho"] - r["lho"] - r["rho"] + r["ob"]))
        # T8
        for k in range(16):
            z("T8", i, (r["lho"] - r["ob"]) * (r["h0"][k] - r["lh0"][k]))
        # T9
        for k in range(16):
            z("T9", i, gt[k] * r["reg"][k])
        # T10
        z("T10.dec", i, kO * (sel(r["reg"]) - sum(w[b] * r["lb"][b] for b in range(16))))
        z("T10.zero", i, kO * sum((1 - m[b]) * w[b] * r["lb"][b] for b in range(16)))
        # T11
        la = r["ladv"]
        for k in range(16):
            z("T11.pre", i, la * lt[k] * (r["lreg"][k] - r["reg"][k]))
        z("T11.dec", i, la * (sel(r["lreg"]) - sum(w[b] * r["lb"][b] for b in range(16))))
        z("T11.limb", i, la * (sel(r["reg"]) - sum(m[b] * w[b] * r["lb"][b] for b in range(16))))
        z("T11.side", i, la * sum(oi[b] * r["lb"][b] for b in range(16)))
        z("T11.depth", i, la * (r["ldep"] - DEP - 1 - sum((1 << t) * r["ldb"][t] for t in range(8))))
        # T12
        z("T12.one", i, kN * (1 - la) * (1 - r["radv"]))
        z("T12.newl", i, kN * (1 - r["ob"]) * (1 - la))
        z("T12.newr", i, kN * (1 - r["ob"]) * (1 - r["radv"]))
        # T13
        z("T13.ob", i, r["share"] * (1 - r["ob"]))
        z("T13.mid", i, r["share"] * (r["mido"] - r["midn"]))
        for k in range(15):
            z("T13.l", i, r["share"] * (r["lh0"][k] - r["lh1"][k]))
        # T14, T15
        if i == 0:
            z("T14.kN", i, kN)
            z("T14.idx", i, r["idx"])
            z("T14.cnt", i, r["cnt"] - kL)
        if i == h - 1:
            z("T15.real", i, re - 1)
            z("T15.lc", i, r["lc"])
            z("T15.ss", i, r["ss"])
            z("T15.cnt", i, r["cnt"] - pv["n"])
            z("T15.ho", i, r["ho"] - (1 - pv["old_absent"]))
            for k in range(16):
                z("T15.h0", i, r["h0"][k] - pv["old_root"][k])
                z("T15.h1", i, r["h1"][k] - pv["new_root"][k])
        if i == h - 1:
            continue
        c, nx = r, rows[i + 1]
        nre = real(nx)
        noj, noi = nx["oj"], nx["oi"]
        nlt = [sum(noj[j] for j in range(k + 1, 16)) for k in range(16)]
        nm = [sum(noi[x] for x in range(b + 1, 16)) for b in range(16)]
        # T16
        z("T16", i, re * (1 - nre))
        # T17
        z("T17.idx", i, nx["idx"] - re * (c["idx"] + 1))
        z("T17.cnt", i, nx["cnt"] - c["cnt"] - nx["kL"])
        # T18
        z("T18.lc", i, re * (c["lc"] + nx["kN"] - 1))
        z("T18.kN", i, nx["kN"] * (1 - re))
        # T19
        z("T19.rho", i, nx["kN"] * (nx["rho"] - c["ho"]))
        z("T19.radv", i, nx["kN"] * (nx["radv"] - adv(c)))
        for k in range(16):
            z("T19.rh1", i, nx["kN"] * (nx["rh1"][k] - c["h1"][k]))
        # T20
        for k in range(16):
            z("T20", i, (nx["rho"] - nx["ob"]) * (nx["h0"][k] - c["h0"][k]))
        # T21
        ra = nx["radv"]
        for k in range(16):
            z("T21.pre", i, ra * nlt[k] * (c["reg"][k] - nx["reg"][k]))
        z("T21.dec", i, ra * (sum(noj[k] * c["reg"][k] for k in range(16)) - sum(w[b] * nx["rb"][b] for b in range(16))))
        z("T21.limb", i, ra * (sum(noj[k] * nx["reg"][k] for k in range(16)) - sum(nm[b] * w[b] * nx["rb"][b] for b in range(16))))
        z("T21.side", i, ra * (sum(noi[b] * nx["rb"][b] for b in range(16)) - 1))
        z("T21.depth", i, ra * (dep(c) - dep(nx) - 1 - sum((1 << t) * nx["rdb"][t] for t in range(8))))
        if first_only and bad:
            return bad
    return bad


# ----------------------------------------------------------------------------- buses

def tree_bus(rows):
    """Bus TREE: list of (count, tuple)."""
    out = []
    h = len(rows)
    for i, r in enumerate(rows):
        out.append((r["lc"], (r["idx"], r["ss"], r["ho"], *r["h0"], *r["h1"], adv(r), dep(r), *r["reg"])))
        nx = rows[(i + 1) % h]
        out.append((-nx["kN"], ((r["ss"] - 1) % P, nx["lss"], nx["lho"], *nx["lh0"], *nx["lh1"], nx["ladv"], nx["ldep"], *nx["lreg"])))
    return out


def hash_requests(rows, pv):
    """Bus HASH, requester side: list of (count, tuple) exactly as in sections 7.3 and 8.6."""
    out = []
    h = len(rows)
    Z13 = (0,) * 13
    for i, r in enumerate(rows):
        kN, kS, kO, kV, kL = r["kN"], r["kS"], r["kO"], r["kV"], r["kL"]
        hdr = (256 + dep(r)) % P
        reg, lh0, lh1, rh1 = r["reg"], r["lh0"], r["lh1"], r["rh1"]
        # node hash, new side
        c = (kN + kO) % P
        out.append((c, (r["midn"], 0, hdr, *reg[0:15], 0)))
        out.append((c, (r["midn"], 1, reg[15], *lh1[0:15], 0)))
        out.append((c, (r["midn"], 3, lh1[15], *rh1[0:15], 0)))
        out.append((c, (r["midn"], 4, rh1[15], 0x8000, *Z13, 0x0310, 0)))
        # leaf hash
        c = (kL + kV) % P
        k30 = (reg[15] - r["kb"]) * INV256 % P
        out.append((c, (r["midn"], 9, 0, *reg[0:15], k30)))
        out.append((c, (r["midn"], 10, r["kb"], *lh0[0:15], lh0[15])))
        out.append((c, (r["midn"], 12, r["lss"], 0x8000, *((0,) * 15))))
        out.append((c, (r["midn"], 13, *((0,) * 15), 0x0002, 0x08)))
        # digest of either
        out.append(((real(r) - kS) % P, (r["midn"], 5, *r["h1"], 0)))
        # node hash, old side, first block
        c = (r["ob"] - r["share"]) % P
        out.append((c, (r["mido"], 0, hdr, *reg[0:15], 0)))
        out.append((c, (r["mido"], 1, reg[15], *lh0[0:15], 0)))
        # old side digest
        beta = (3 + 3 * r["share"]) % P
        out.append((r["ob"], (r["mido"], (beta + 2) % P, *r["h0"], 0)))
        # value hash
        out.append((kL, (r["mido"], 9, 0x82, 0x5820, *lh1[0:14], lh1[14])))
        out.append((kL, (r["mido"], 10, lh1[15], r["ldep"], 0x1a00 + pv["tau0"], pv["tau12"], 256 * pv["tau3"] + 0x80,
                         *((0,) * 10), 0x0001, 0x40)))
        out.append((kL, (r["mido"], 2, *lh0[0:15], (256 * lh0[15] + r["lss"]) % P, 0)))
        # old side, second block: attached to the pair (right child, junction)
        nx = rows[(i + 1) % h]
        nbeta = (3 + 3 * nx["share"]) % P
        out.append((nx["ob"], (nx["mido"], nbeta, nx["lh0"][15], *r["h0"][0:15], 0)))
        out.append((nx["ob"], (nx["mido"], (nbeta + 1) % P, r["h0"][15], 0x8000, *Z13, 0x0310, 0)))
    return out


def balance(entries):
    acc = {}
    for c, t in entries:
        c %= P
        if c:
            t = tuple(x % P for x in t)
            acc[t] = (acc.get(t, 0) + c) % P
    return {t: c for t, c in acc.items() if c}


def tree_bus_ok(rows):
    return not balance(tree_bus(rows))


def _piece_bytes(fields, aligned):
    """Invert the packing of section 7.1. Returns 32 bytes or None if a field is out of range."""
    if aligned:
        if fields[16] != 0 or any(x >= 1 << 16 for x in fields[:16]):
            return None
        return b"".join(x.to_bytes(2, "big") for x in fields[:16])
    if fields[0] >= 256 or fields[16] >= 256 or any(x >= 1 << 16 for x in fields[1:16]):
        return None
    return bytes([fields[0]]) + b"".join(x.to_bytes(2, "big") for x in fields[1:16]) + bytes([fields[16]])


def hash_side_ok(requests, stats=None):
    """Can table Hash balance these requests? Functional model of Lemma H: each identifier is one family of
    one, two or three compressions; every block supplies exactly two pieces (aligned or shifted each) and
    optionally its chaining state as a digest; the third block starts from the state after the first."""
    agg = balance(requests)
    fam = {}
    for t, c in agg.items():
        if c != 1:
            return False
        if (t[0], t[1]) in fam:
            return False
        fam[(t[0], t[1])] = t[2:]
    mids = {}
    for (mid, idx), fields in fam.items():
        mids.setdefault(mid, {})[idx] = fields
    for mid, d in mids.items():
        if mid == 0 or mid >= 1 << 26:
            return False
        if any(idx > 16 or idx in (11, 14) for idx in d):
            return False
        blocks = []
        for pc in range(3):
            first = [x for x in (3 * pc, 9 + 3 * pc) if x in d]
            second = [x for x in (3 * pc + 1, 10 + 3 * pc) if x in d]
            if len(first) > 1 or len(second) > 1 or len(first) != len(second):
                return False
            if not first:
                blocks.append(None)
                continue
            b0 = _piece_bytes(d[first[0]], first[0] == 3 * pc)
            b1 = _piece_bytes(d[second[0]], second[0] == 3 * pc + 1)
            if b0 is None or b1 is None:
                return False
            blocks.append(b0 + b1)
        if blocks[0] is None or (blocks[1] is None and blocks[2] is not None):
            return False
        st0 = compress(IV256, blocks[0])
        states = {2: st0}
        if blocks[1] is not None:
            states[5] = compress(st0, blocks[1])
        if blocks[2] is not None:
            states[8] = compress(st0, blocks[2])
        for idx in (2, 5, 8):
            if idx in d:
                if idx not in states or tuple(state_limbs(states[idx])) + (0,) != tuple(d[idx]):
                    return False
        if stats is not None:
            stats["families"] = stats.get("families", 0) + 1
            stats["compressions"] = stats.get("compressions", 0) + sum(b is not None for b in blocks)
            stats["rows"] = stats.get("rows", 0) + 1 + 17 * sum(b is not None for b in blocks) + (blocks[2] is not None)
    return True


def circuit_accepts(rows, pv, stats=None, why=None):
    """All of: table constraints, bus TREE balanced, bus HASH can be balanced by a valid Hash table."""
    if rows is None:
        return False
    bad = check_tree(rows, pv)
    if bad:
        if why is not None:
            why.append(bad[0][0])
        return False
    if not tree_bus_ok(rows):
        if why is not None:
            why.append("bus TREE")
        return False
    if not hash_side_ok(hash_requests(rows, pv), stats):
        if why is not None:
            why.append("bus HASH")
        return False
    return True


def model_verdict(ops, old_root, new_root, batch, tau, sharing=True, why=None, prefer_right=False):
    """Wrapper plus circuit with the witness generator; the constraints decide."""
    if not wrapper_ok(old_root, new_root, tau, len(batch)):
        if why is not None:
            why.append("wrapper")
        return False
    rows = fill_rows(ops, batch, tau, sharing, lenient=True, prefer_right=prefer_right)
    if rows is None:
        if why is not None:
            why.append("outside profile")
        return False
    pv = public_values(old_root, new_root, tau, len(batch))
    return circuit_accepts(rows, pv, why=why)
