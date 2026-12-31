#!/usr/bin/env python3
"""Test vectors for implementers: rows of table `Tree` and the tuples of both buses for small rounds.

usage: python3 dump_vectors.py > vectors.json

Each vector has the public data, the opcode stream, the 213 cells of every row (by column name),
the tuples that `Tree` sends on bus HASH (count, mid, idx, 17 fields) and the bus TREE entries.
"""
import json
import os
import random
import sys

import treemodel as tm

HERE = os.path.dirname(os.path.abspath(__file__))


def op_json(op):
    return [op[0]] + [x.hex() if isinstance(x, (bytes, bytearray)) else x for x in op[1:]]


def vector(name, ops, batch, old_root, new_root, tau, sharing=True):
    rows = tm.fill_rows(ops, batch, tau, sharing, log_height=3)
    pv = tm.public_values(old_root, new_root, tau, len(batch))
    stats = {}
    assert tm.verify_consistency(ops, old_root, new_root, batch, tau)
    assert tm.circuit_accepts(rows, pv, stats)
    return {
        "name": name,
        "tau": tau,
        "old_root": old_root.hex() if old_root else "",
        "new_root": new_root.hex(),
        "batch": [[k.hex(), v.hex()] for k, v in batch],
        "ops": [op_json(op) for op in ops],
        "public_values": pv,
        "tree_rows": rows,
        "hash_requests": [[c] + list(t) for c, t in tm.hash_requests(rows, pv) if c % tm.P],
        "tree_bus": [[c % tm.P if c >= 0 else c] + list(t) for c, t in tm.tree_bus(rows) if c % tm.P],
        "hash_table": stats,
    }


def main():
    out = []
    data = json.load(open(os.path.join(HERE, "fixtures.json")))
    tau = data["reference_time"]
    for f in data["fixtures"]:
        batch, ops = tm.decode_envelope(bytes.fromhex(f["envelope"]))
        if not batch or any(len(v) != 32 for _, v in batch):
            continue
        old = bytes.fromhex(f["prev_root"]) or None
        new = bytes.fromhex(f["new_root"])
        out.append(vector("fixture " + f["name"], ops, batch, old, new, tau))
    rng = random.Random(7)
    keys = [rng.randbytes(32) for _ in range(9)]
    old = {k: tm.leaf_value(rng.randbytes(32), tau - 1) for k in keys[:6]}
    new = {k: rng.randbytes(32) for k in keys[6:]}
    for sharing in (True, False):
        ops, batch, old_root, new_root = tm.make_round(old, new, tau)
        out.append(vector("six old, three new, sharing %s" % sharing, ops, batch, old_root, new_root, tau, sharing))
    ops, batch, old_root, new_root = tm.make_round(old, new, tau, open_all=True)
    out.append(vector("six old, three new, every preserved subtree opened", ops, batch, old_root, new_root, tau))
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
