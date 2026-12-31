"""Regenerate compact Tree vectors with python3 testdata/generate.py."""
import contextlib
import io
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "model"))
import dump_vectors
import run_tests as rt
import tree_forgeries as tf
import treemodel as tm


def envelope(ops, batch):
    def value(v):
        return len(v).to_bytes(2, "big") + v

    out = bytearray(len(batch).to_bytes(4, "big"))
    for key, tx in batch:
        out.extend(key + value(tx))
    for op in ops:
        out.append(("S", "L", "N", "O", "OL").index(op[0]))
        if op[0] == "OL":
            out.extend(op[1] + value(op[2]))
        else:
            for field in op[1:]:
                out.extend(bytes([field]) if isinstance(field, int) else field)
    return out.hex()


def statement(ops, batch, old, new, tau):
    return dict(envelope=envelope(ops, batch), old=old.hex() if old else "",
                new=new.hex() if new else "", tau=tau)


def flatten(row):
    return [row[k] for k in tm.SCALAR] + [x for k in tm.VEC for x in row[k]]


def public(pv):
    return (pv["old_root"] + [pv["old_absent"]] + pv["new_root"]
            + [pv[k] for k in ("tau0", "tau12", "tau3", "n")])


def vector(samples, name, args, sharing=True):
    v = dump_vectors.vector(name, *args, sharing)
    samples.append(dict(name=name, **statement(*args), sharing=sharing,
                        rows=list(map(flatten, v["tree_rows"])),
                        public=public(v["public_values"]), tree=v["tree_bus"],
                        hash=v["hash_requests"]))


def positives(rng):
    samples = []
    with contextlib.redirect_stdout(io.StringIO()) as out:
        dump_vectors.main()
    for v in json.loads(out.getvalue()):
        ops = [tuple(x if isinstance(x, int) else bytes.fromhex(x) for x in op[1:]) for op in v["ops"]]
        ops = [(op[0], *args) for op, args in zip(v["ops"], ops)]
        batch = [(bytes.fromhex(k), bytes.fromhex(t)) for k, t in v["batch"]]
        args = ops, batch, bytes.fromhex(v["old_root"]) or None, bytes.fromhex(v["new_root"]), v["tau"]
        vector(samples, v["name"], args, not v["name"].endswith("False"))
    for i in range(24):
        tau = (65536, 2**32-1, rt.TAU)[i % 3]
        old, new = rt.rnd_round(rng, i % 6, 1 + i % 4, i % 4, tau)
        args = (*tm.make_round(old, new, tau, open_all=i % 2 == 0), tau)
        vector(samples, f"round {i}", args, i % 3 != 0)
    return samples


def reference(rng):
    samples = []
    for i in range(200):
        old, new = rt.rnd_round(rng, i % 8, 1 + i % 5)
        args = (*tm.make_round(old, new, rt.TAU, open_all=i % 2 == 0), rt.TAU)
        samples.append(statement(*args))
        for _ in range(12):
            changed = rt.mutate_stream(rng, *args)
            if changed is not None:
                samples.append(statement(*changed))
    return samples


def negatives(rng):
    cases = {}
    def record(rows, pv, target, *_):
        if target not in cases:
            assert tm.check_tree(rows, pv)[0][0] == target
            cases[target] = dict(rows=list(map(flatten, rows)), public=public(pv))

    for name, make in tf.FALSE.items():
        rows = make(rng)
        pv, *_ = tf.pv_of(rows, rows[-1]["cnt"] if name == "T14.cnt" else None)
        record(rows, pv, name)
    # Export the model's existing regression cases, one per named constraint.
    rt.run_attack = record
    rt.test_attacks(rng, 20)
    assert len(cases) == 22, list(cases)
    return cases


def edits(samples):
    """Section 14. Store only changed cells relative to a valid vector."""
    cases = {}

    def case(name, base, change, only=None):
        source = samples[base]
        rows = []
        for cells in source["rows"]:
            row = dict(zip(tm.SCALAR, cells))
            offset = len(tm.SCALAR)
            for key, width in tm.VEC.items():
                row[key] = cells[offset:offset+width]
                offset += width
            rows.append(row)
        p = source["public"]
        pv = dict(old_root=p[:16], old_absent=p[16], new_root=p[17:33],
                  tau0=p[33], tau12=p[34], tau3=p[35], n=p[36])
        change(rows, pv)
        if only is not None:
            failures = {part for part, *_ in tm.check_tree(rows, pv, first_only=False)}
            assert failures == {only}, (name, failures)
        why = []
        assert not tm.circuit_accepts(rows, pv, why=why), name
        before = source["rows"] + [p]
        after = list(map(flatten, rows)) + [public(pv)]
        delta = [[i,j,x] for i, row in enumerate(after) for j,x in enumerate(row)
                 if x != before[i][j]]
        cases[name] = dict(base=base, delta=delta, expected=why[0])

    def set_cell(i, key, value):
        return lambda rows, pv: rows[i].update({key:value})

    def flip(i, key, j):
        def change(rows, pv):
            rows[i][key][j] ^= 1
        return change

    case("first junction", 1, lambda rows,pv: rows[0].update(kN=1,oj=[1]+[0]*15,oi=[1]+[0]*15,ladv=1,radv=1,ldep=1,rb=[1]+[0]*15))
    case("left index", 1, set_cell(-2,"ss",2))
    case("second consumption", 1, set_cell(-2,"lc",1))
    case("missing consumption", 1, set_cell(-3,"lc",0))
    case("root start", 1, lambda rows,pv: rows[-1].update(ss=1,lss=1))
    case("interior padding", 1, lambda rows, pv: rows.__setitem__(-2,tm.zero_row()))
    def opening_tail(rows, pv):
        rows[-4]["lb"][15] = 1
        rows[-4]["reg"][1] |= 1
    case("opening tail", 8, opening_tail)
    case("opening depth 256", 8, lambda rows, pv: rows[-4].update(oj=[0]*16,oi=[0]*16))
    case("equal child depth", 1, set_cell(-1,"ldep",255))
    def side(rows, pv, left):
        rows[-1]["lb" if left else "rb"][15] ^= 1
        rows[-1 if left else -2]["lreg" if left else "reg"][15] ^= 1
    case("left side", 1, lambda rows,pv:side(rows,pv,True))
    case("right side", 1, lambda rows,pv:side(rows,pv,False))
    case("earlier limb", 1, flip(-1,"lreg",0))
    case("selected limb", 1, flip(-1,"lreg",15))
    case("earlier bit", 1, lambda rows,pv:rows[-1]["reg"].__setitem__(15,rows[-1]["reg"][15]^2))
    case("region tail", 3, flip(-1,"reg",15))
    def opaque(rows,pv):
        rows[-1].update(ladv=0,radv=0)
        rows[-3]["lc"] = 1
        rows[-2].update(kS=1,kN=0,ss=rows[-2]["idx"],oj=[0]*16,oi=[0]*15+[0],lho=0,rho=0,ladv=0,radv=0,ob=0,h1=rows[-2]["h0"])
        rows[-1]["rh1"] = rows[-2]["h1"]
    case("two opaque children", 3, opaque)
    case("opaque and new", 1, set_cell(-1,"ladv",0))
    for pair in range(3):
        i = next(i for i,r in enumerate(samples[2]["rows"]) if r[0] and 2*r[11]+r[14]==pair)
        case(f"old digest {pair}",2,flip(i,"h0",0))
    def old_root(rows,pv):
        rows[-1]["h0"][0] ^= 1
        pv["old_root"][0] ^= 1
    case("old digest 3",3,old_root)
    case("leaf with old state",1,set_cell(-2,"ho",1))
    case("opaque digest",3,flip(1,"h1",0))
    case("leaf count",1,lambda rows,pv:pv.update(n=2))
    for key in ["tau0","tau12","tau3"]:
        case(key,1,lambda rows,pv:pv.update({key:pv[key]^1}))
    case("absent with opaque",3,lambda rows,pv:pv.update(old_absent=1,old_root=[0]*16))
    case("present with new leaves",12,lambda rows,pv:pv.update(old_absent=0))
    case("absent with old digest",12,lambda rows,pv:pv["old_root"].__setitem__(0,1))
    case("key low byte",1,lambda rows,pv:rows[-2].update(kb=rows[-2]["kb"]^1))
    def keys(rows,pv):
        a,b = [r for r in rows if r["kL"]][:2]
        for key in ("reg","kb"):
            a[key],b[key] = b[key],a[key]
    case("swapped keys",12,keys)
    case("shared left digest",3,flip(5,"lh0",0))
    case("shared identifier",3,set_cell(5,"mido",999))
    case("old request without both children",1,set_cell(-1,"ob",1))

    # Isolate each constraint even when several checks normally reject the same edit.
    def new_root(rows, pv):
        pv["new_root"][0] ^= 1

    def leaf_counter(rows, pv):
        for row in rows:
            if tm.real(row):
                row["cnt"] += 1
        pv["n"] += 1

    def clear_advice(rows, pv):
        rows[42].update(radv=0, rb=[0]*16, rdb=[0]*8)

    def opaque_right(rows, pv):
        rows[33].update(kV=0, kS=1)
        rows[34].update(radv=0, rb=[0]*16, rdb=[0]*8)

    def own_limb(rows, pv):
        rows[60]["reg"][0] ^= 1 << 15

    case("new root", 0, new_root, "T15.h1")
    case("first index", 0, set_cell(0, "idx", 5), "T14.idx")
    case("index on padding", 0, set_cell(1, "idx", 5), "T17.idx")
    case("leaf counter", 0, leaf_counter, "T17.cnt")
    case("advice of the right child", 2, clear_advice, "T19.radv")
    case("opaque right and new", 2, opaque_right, "T12.newr")
    case("earlier limb on the right", 1, flip(-2, "reg", 0), "T21.pre")
    case("own limb with one advised child", 2, own_limb, "T11.limb")
    case("opening bits", 5, flip(13, "lb", 0), "T10.dec")
    case("bit index on padding", 0, flip(1, "oi", 0), "T3.oi")
    case("left flag on padding", 0, set_cell(1, "lho", 1), "T2.lho")
    case("right flag on padding", 0, set_cell(1, "rho", 1), "T2.rho")
    case("right advice on padding", 0, set_cell(0, "radv", 1), "T2.radv")
    return cases


def save(name, value):
    (HERE / name).write_text(json.dumps(value, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    samples = positives(random.Random(7))
    save("tree.json", samples)
    save("edits.json", edits(samples))
    save("reference.json", reference(random.Random(19)))
    save("negative.json", negatives(random.Random(1)))
