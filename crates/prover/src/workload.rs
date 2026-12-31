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
    subtree(leaves, old_millions, 0, [0; 32])
}

fn subtree(
    leaves: usize,
    old_millions: usize,
    depth: u8,
    prefix: Digest,
) -> Result<(Envelope, Statement), String> {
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
    let (old, new) = builder.build(0, leaves, depth, prefix);
    let statement = Statement {
        old: Some(old),
        new: Some(new),
        tau: TAU,
        n: leaves as u32,
    };
    Ok((builder.envelope, statement))
}

/// Consecutive synthetic inputs for a recursion benchmark. Each round modifies
/// a different subtree with the single-workload sibling and opening counts.
/// The extra ancestors bind those subtrees to one evolving root.
pub fn workload_chain(
    leaves: usize,
    old_millions: usize,
    rounds: usize,
) -> Result<Vec<(Envelope, Statement)>, String> {
    build_span(leaves, old_millions, rounds, false)
}

/// Endpoint-only comparison for the synthetic, disjoint, same-time updates.
/// This proves the total change and drops the intermediate round claims.
pub fn workload_endpoints(
    leaves: usize,
    old_millions: usize,
    rounds: usize,
) -> Result<(Envelope, Statement), String> {
    let mut span = build_span(leaves, old_millions, rounds, true)?;
    Ok(span.pop().unwrap())
}

fn build_span(
    leaves: usize,
    old_millions: usize,
    rounds: usize,
    combine: bool,
) -> Result<Vec<(Envelope, Statement)>, String> {
    fn build(
        leaves: usize,
        old: usize,
        rounds: usize,
        depth: u8,
        prefix: Digest,
        combine: bool,
    ) -> Result<Vec<(Envelope, Statement)>, String> {
        if rounds == 1 {
            return Ok(vec![subtree(leaves, old, depth, prefix)?]);
        }
        let mid = rounds / 2;
        let mut left = build(leaves, old, mid, depth + 1, prefix, combine)?;
        let mut right = build(
            leaves,
            old,
            rounds - mid,
            depth + 1,
            right(prefix, depth),
            combine,
        )?;
        if combine {
            let (mut env, mut s) = left.pop().unwrap();
            let (other, t) = right.pop().unwrap();
            env.batch.extend(other.batch);
            env.ops.extend(other.ops);
            env.ops.push(Op::N(depth));
            s.old = Some(node(depth, &prefix, s.old.unwrap(), t.old.unwrap()));
            s.new = Some(node(depth, &prefix, s.new.unwrap(), t.new.unwrap()));
            s.n += t.n;
            return Ok(vec![(env, s)]);
        }
        // All left updates see the initial right root. All right updates
        // see the final left root. Sibling order follows the postorder tape.
        let a = left.last().unwrap().1.new.unwrap();
        let b = right[0].1.old.unwrap();
        for (envelope, s) in &mut left {
            envelope.ops.extend([Op::S(b), Op::N(depth)]);
            s.old = s.old.map(|v| node(depth, &prefix, v, b));
            s.new = s.new.map(|v| node(depth, &prefix, v, b));
        }
        for (envelope, s) in &mut right {
            envelope.ops.insert(0, Op::S(a));
            envelope.ops.push(Op::N(depth));
            s.old = s.old.map(|v| node(depth, &prefix, a, v));
            s.new = s.new.map(|v| node(depth, &prefix, a, v));
        }
        left.extend(right);
        Ok(left)
    }

    if rounds == 0 {
        return Err("need at least one transition".into());
    }
    if combine && leaves.saturating_mul(rounds) > (1 << 20) {
        return Err("combined count outside the profile".into());
    }
    build(leaves, old_millions, rounds, 0, [0; 32], combine)
}

#[test]
fn consecutive_synthetic_transitions() {
    let chain = workload_chain(250, 1, 3).unwrap();
    assert_eq!(chain.len(), 3);
    for (envelope, statement) in &chain {
        assert!(envelope.verify(*statement));
    }
    for pair in chain.windows(2) {
        assert_eq!(pair[0].1.new, pair[1].1.old);
    }
    let (env, combined) = workload_endpoints(250, 1, 3).unwrap();
    assert!(env.verify(combined));
    assert_eq!(combined.n, 750);
    assert_eq!(combined.old, chain[0].1.old);
    assert_eq!(combined.new, chain[2].1.new);
    assert!(
        env.batch
            .iter()
            .eq(chain.iter().flat_map(|(env, _)| &env.batch))
    );
    assert!(workload_chain(250, 1, 0).is_err());
}
