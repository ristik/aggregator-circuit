"""Record the model's raw constraint and interaction values for three rows."""
import json
from pathlib import Path
import random
import sys

import hash_table as ht


def random_row(rng):
    def sample(shape):
        if isinstance(shape, list):
            return [sample(item) for item in shape]
        return rng.randrange(ht.P)

    row = {name: sample(shape) for name, shape in ht.blank().items()}
    cells = [*row["s"], row["fIv"], row["fIc"], row["fF"]]
    for name in "aew":
        for slot in row[name]:
            cells.extend(slot)
    for k in range(4):
        for eq in "eaw":
            for limb in range(2):
                cells.extend(row[prefix + eq][k][limb] for prefix in "yv")
    for name in ("d1", "d2", "d3"):
        for slot in row[name]:
            cells.extend(slot)
    for slot in row["hin"]:
        for word in slot:
            cells.extend(word)
    cells.extend(row[name] for name in ("mid", "pc1", "pc2", "pa", "out"))
    assert len(cells) == ht.WIDTH
    return row, cells


def constraints(rows, base):
    # check_hash calls z for every equation before reducing it to a pass/fail.
    # Record that callback's inputs without changing the model or its equations.
    parts = [{name: [] for name in ht.PARTS} for _ in rows]

    def record(frame, event, _):
        if event == "call" and frame.f_code.co_qualname == "check_hash.<locals>.at.<locals>.z":
            args = frame.f_locals
            parts[args["i"]][args["name"]].append(args["value"] % ht.P)

    sys.setprofile(record)
    try:
        ht.check_hash(rows, base)
    finally:
        sys.setprofile(None)
    for i, values in enumerate(parts):
        for name, entries in values.items():
            if (name.startswith("H8.") and i != 0 or
                name == "H9" and i != len(rows)-1 or
                name.startswith(("H10.", "H11.", "H12.", "H13.", "H14.")) and i == len(rows)-1):
                entries.extend([0] * len(parts[0 if name != "H9" else -1][name]))
        assert sum(map(len, values.values())) == 635
    return parts


def branches(row, following):
    flags = [row["pa"], row["s"][0] + row["s"][2] - row["pa"], row["out"]]
    result = []
    for i, flag in enumerate(flags):
        # Isolate each branch while retaining s[2] and both position cells.
        probe = dict(row, pa=int(i == 0), out=int(i == 2), s=row["s"].copy())
        probe["s"][0] = int(i != 2) - probe["s"][2]
        count, fields = ht.supply([probe, following])[0]
        result.append([flag % ht.P, count, fields])
    return result


def export():
    rng = random.Random(42)
    base = rng.randrange(ht.P)
    rows, cells = zip(*(random_row(rng) for _ in range(3)))
    bus = [branches(row, rows[(i+1) % len(rows)]) for i, row in enumerate(rows)]
    vector = [base, cells, constraints(rows, base), bus]
    path = Path(__file__).resolve().parents[1] / "testdata" / "hash_eval.json"
    path.write_text(json.dumps(vector, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    export()
