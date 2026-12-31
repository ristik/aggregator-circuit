"""Generate testdata/history.json using the tree model and a recursive list."""
import hashlib
import json
from pathlib import Path
import struct

import treemodel as tm


def hash_bytes(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def u64(n):
    return struct.pack(">Q", n)


def mountain(nodes, paths):
    if len(nodes) == 1:
        return nodes[0]
    middle = len(nodes) // 2
    left = mountain(nodes[:middle], paths[:middle])
    right = mountain(nodes[middle:], paths[middle:])
    for path in paths[:middle]:
        path.append(right.hex())
    for path in paths[middle:]:
        path.append(left.hex())
    return hash_bytes(b"\1", left, right)


def history(nodes):
    paths = [[] for _ in nodes]
    peaks = []
    offset = 0
    while offset < len(nodes):
        size = 1 << ((len(nodes) - offset).bit_length() - 1)
        end = offset + size
        peaks.append(mountain(nodes[offset:end], paths[offset:end]))
        offset = end
    return hash_bytes(b"\2", u64(len(nodes)), *peaks), paths, peaks


def certificate(round_number, previous, root, time):
    def array(*items):
        return tm.cbor_head(4, len(items)) + b"".join(items)

    def tag(n, value):
        return tm.cbor_head(6, n) + value

    def raw(b):
        return tm.cbor_head(2, len(b)) + b

    null = b"\xf6"
    ir = tag(39002, array(b"\1", tm.cbor_head(0, round_number), b"\0",
                        null if previous is None else raw(previous), raw(root), raw(b""), tm.cbor_head(0, time),
                        null, b"\0", null))
    shard = tag(39003, array(b"\1", raw(b"\x80"), null))
    return tag(39001, array(b"\1", ir, null, null, shard, null, null)).hex()


def main():
    shard = b"\x80" + bytes(32)
    genesis = hash_bytes(b"aggregator-history-v2\0", struct.pack(">HI", 3, 5),
                         bytes(range(32)), u64(1), shard, u64(0), u64(0), bytes(32))
    nodes, entries, blocks = [], [], []
    old = {}
    root = bytes(32)
    for i in range(19):
        round_number = 2 + i * 3
        time = 1755000000 + i // 2
        previous = root
        new = {hash_bytes(u64(i), u64(j)): hash_bytes(b"tx", u64(i), u64(j))
               for j in range(1 + i % 3)}
        _, _, before, root = tm.make_round(old, new, time)
        assert (before or bytes(32)) == previous
        old.update({k: tm.leaf_value(v, time) for k,v in new.items()})
        data = shard + u64(round_number) + previous + root + u64(time)
        nodes.append(hash_bytes(b"\0", data))
        digest, paths, peaks = history(nodes)
        state = shard + u64(i+1) + u64(round_number) + u64(time) + root + u64(len(old)) + digest
        entries.append(dict(entry=data.hex(), state=state.hex(), paths=paths,
                            peaks=[p.hex() for p in peaks]))
        block = dict(position=len(blocks), index=round_number, previous=previous.hex(),
                     root=root.hex(), time=time, certificate=certificate(round_number, previous if i else None, root, time),
                     leaves=[[k.hex(),v.hex()] for k,v in new.items()])
        blocks.append(block)
        if i == 0:
            blocks.append(dict(block,position=len(blocks)))
        blocks.append(dict(position=len(blocks), index=round_number+1, previous=root.hex(),
                           root=root.hex(), time=time, certificate=certificate(round_number+1,root,root,time),
                           leaves=[]))
    empty = history([])[0]
    key = bytes.fromhex(blocks[0]["leaves"][0][0])
    states = []
    for i in range(4):
        prefix = bytes([i * 64 + 32]) + bytes(32)
        if i == key[0] >> 6:
            data = prefix + bytes.fromhex(entries[0]["entry"])[33:]
            digest = history([hash_bytes(b"\0", data)])[0]
            state = prefix + bytes.fromhex(entries[0]["state"])[33:-32] + digest
        else:
            state = prefix + bytes(64) + empty
        states.append(state)
    leaves = [hash_bytes(b"\3", state) for state in states]
    left = hash_bytes(b"\4", *leaves[:2])
    right = hash_bytes(b"\4", *leaves[2:])
    network = u64(4) + hash_bytes(b"\5", u64(4), hash_bytes(b"\4", left, right))
    out = dict(genesis=genesis.hex(), empty=empty.hex(), entries=entries, blocks=blocks,
               network=network.hex(), states=[s.hex() for s in states])
    path = Path(__file__).resolve().parents[1] / "testdata/history.json"
    path.write_text(json.dumps(out, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()
