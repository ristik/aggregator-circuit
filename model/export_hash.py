"""Export one concrete table per non-implied Hash part. Run with Python 3."""
import json
from pathlib import Path
from unittest.mock import patch

import hash_necessity as hn
import hash_table as ht


def encode(row):
    cells = [*row["s"], row["fIv"], row["fIc"], row["fF"]]
    for name in ("a", "e", "w"):
        for slot in row[name]:
            cells.extend(slot)
    # Store the bits in column order and retain non-Boolean values explicitly.
    mask = sum(1 << i for i, x in enumerate(cells) if x == 1)
    exceptions = [[i, x % ht.P] for i, x in enumerate(cells) if x not in (0, 1)]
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
    return [format(mask, "x"), exceptions, [x % ht.P for x in cells[403:]]]


def export():
    vectors = {}
    judge = hn.judge

    def capture(rows, part, base=0, others=()):
        verdict = judge(rows, part, base, others)
        for table, start in [(rows, base), *others]:
            if ht.check_hash(table, start):
                vectors[part] = [start, [encode(row) for row in table]]
        return verdict

    with patch.object(hn, "judge", capture):
        for name in ht.PARTS:
            if name in hn.IMPLIED:
                continue
            for seed in range(1001, 1201):
                fixture, cases = hn.cases(seed)
                msg = fixture.value()
                hn.MSG[0] = [ht.bits(int.from_bytes(msg[i:i+4], "big")) for i in range(0, 64, 4)]
                if name in ("H10.shift", "H10.F"):
                    fixture.value = lambda: msg
                try:
                    if cases[name] is None:
                        verdict = hn.special(name, fixture, seed)
                    else:
                        make, relax, base = cases[name]
                        verdict = capture(fixture.done(make(), relax), name, base)
                except AssertionError:
                    if name not in ("H1.a", "H1.e", "H1.w", "H11.carry", "H14.lo"):
                        raise
                    continue
                if verdict == "FORGERY" or name not in ("H1.a", "H1.e", "H1.w"):
                    break
            assert name in vectors, name
    assert len(vectors) == 50
    path = Path(__file__).resolve().parents[1] / "testdata" / "hash.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(vectors, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    export()
