use native::{Digest, Envelope, Op, Statement};
use sha2::{Digest as _, Sha256};

const TAU: u64 = 1_800_000_000;

fn hash(parts: &[&[u8]]) -> Digest {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

fn data(i: usize, tag: u8) -> Digest {
    hash(&[&[tag], &(i as u64).to_be_bytes()])
}

fn right(mut key: Digest, depth: u8) -> Digest {
    key[usize::from(depth / 8)] |= 128 >> (depth % 8);
    key
}

fn node(depth: u8, key: &Digest, left: Digest, right: Digest) -> Digest {
    hash(&[&[1, depth], key, &left, &right])
}

struct Builder {
    leaves: usize,
    siblings: usize,
    opened: usize,
    envelope: Envelope,
}

impl Builder {
    fn build(&mut self, lo: usize, hi: usize, depth: u8, prefix: Digest) -> (Digest, Digest) {
        if hi - lo > 1 {
            let mid = (lo + hi) / 2;
            let (a, b) = self.build(lo, mid, depth + 1, prefix);
            let (c, d) = self.build(mid, hi, depth + 1, right(prefix, depth));
            self.envelope.ops.push(Op::N(depth));
            return (node(depth, &prefix, a, c), node(depth, &prefix, b, d));
        }
        let start = lo * self.siblings / self.leaves;
        let end = hi * self.siblings / self.leaves;
        let mut key = prefix;
        let mut chain = Vec::new();
        for ordinal in start..end {
            let d = depth + (ordinal - start) as u8;
            let sibling = data(ordinal, 0);
            let on_left = ordinal % 2 == 0;
            chain.push((d, key, sibling, on_left));
            if on_left {
                self.envelope.ops.push(Op::S(sibling));
                key = right(key, d);
            }
        }
        let d = depth + (end - start) as u8;
        let tx = data(lo, 1);
        let value = hash(&[
            &[0x82, 0x58, 0x20],
            &tx,
            &[0x1a],
            &(TAU as u32).to_be_bytes(),
        ]);
        let leaf = hash(&[&[0], &key, &value]);
        self.envelope.batch.push((key, tx.to_vec()));
        self.envelope.ops.push(Op::L);
        let region = right(key, d);
        let mut old = if lo < self.opened {
            let left = data(lo, 2);
            let right = data(lo, 3);
            self.envelope.ops.push(Op::O {
                depth: d + 1,
                region,
                left,
                right,
            });
            node(d + 1, &region, left, right)
        } else {
            let value = data(lo, 4);
            self.envelope.ops.push(Op::OL {
                key: region,
                value: value.to_vec(),
            });
            hash(&[&[0], &region, &value])
        };
        let mut new = node(d, &key, leaf, old);
        self.envelope.ops.push(Op::N(d));
        for (d, region, sibling, on_left) in chain.into_iter().rev() {
            if on_left {
                old = node(d, &region, sibling, old);
                new = node(d, &region, sibling, new);
            } else {
                self.envelope.ops.push(Op::S(sibling));
                old = node(d, &region, old, sibling);
                new = node(d, &region, new, sibling);
            }
            self.envelope.ops.push(Op::N(d));
        }
        (old, new)
    }
}

/// Construct the balanced synthetic workloads of design section 16.
pub fn workload(leaves: usize, old_millions: usize) -> Result<(Envelope, Statement), String> {
    let (siblings, opened) = match (leaves, old_millions) {
        (250, 1) => (2600, 70),
        (250, 100) => (4260, 70),
        (1000, 1) => (8400, 280),
        (1000, 100) => (15050, 280),
        _ => return Err("unknown workload".into()),
    };
    let mut builder = Builder {
        leaves,
        siblings,
        opened,
        envelope: Envelope {
            batch: vec![],
            ops: vec![],
        },
    };
    let (old, new) = builder.build(0, leaves, 0, [0; 32]);
    let statement = Statement {
        old: Some(old),
        new: Some(new),
        tau: TAU,
        n: leaves as u32,
    };
    Ok((builder.envelope, statement))
}
