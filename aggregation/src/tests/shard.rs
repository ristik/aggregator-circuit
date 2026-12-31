//! A plain shard for the tests. It keeps all leaves, writes the proof of every
//! change by recursion and leaves the judgement to the checker.
use crate::trace::Input;
use history::{Chain, Digest, Entry, Genesis, Shard, State, advance};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// One change with the state and peaks before it and the state after it.
#[derive(Clone)]
pub struct Step {
    pub start: State,
    pub peaks: Vec<Digest>,
    pub entry: Entry,
    pub proof: Vec<u8>,
    pub end: State,
}

#[derive(Clone)]
pub struct Builder {
    pub state: State,
    peaks: Vec<Digest>,
    leaves: BTreeMap<Digest, Digest>,
}

type Item = (Digest, Digest, bool); // key, stored value, inserted now

pub fn sha(parts: &[&[u8]]) -> Digest {
    Sha256::digest(parts.concat()).into()
}

fn value(tx: &Digest, time: u64) -> Digest {
    sha(&[
        &[0x82, 0x58, 0x20],
        tx,
        &[0x1a],
        &(time as u32).to_be_bytes(),
    ])
}

fn leaf((key, value, _): &Item) -> Digest {
    sha(&[&[0], key, value])
}

fn split(items: &[Item]) -> (u8, Digest, &[Item], &[Item]) {
    let (a, b) = (&items[0].0, &items[items.len() - 1].0);
    let i = (0..32).find(|&i| a[i] != b[i]).unwrap();
    let bit = (a[i] ^ b[i]).leading_zeros() as usize;
    let mut region = *a;
    region[i] &= !(255 >> bit);
    region[i + 1..].fill(0);
    let middle = items.partition_point(|x| x.0[i] & (128 >> bit) == 0);
    let (left, right) = items.split_at(middle);
    ((8 * i + bit) as u8, region, left, right)
}

fn root(items: &[Item]) -> Digest {
    if let [item] = items {
        return leaf(item);
    }
    let (depth, region, left, right) = split(items);
    sha(&[&[1, depth], &region, &root(left), &root(right)])
}

/// Append the operations of one subtree. An unchanged subtree is opened when its
/// sibling is new, because the node above it then has no old counterpart.
fn operations(items: &[Item], open: bool, out: &mut Vec<u8>) {
    let changed = items.iter().any(|x| x.2);
    match items {
        _ if !changed && !open => out.extend([&[0], &root(items)[..]].concat()),
        [(_, _, true)] => out.push(1),
        [(key, value, _)] => out.extend([&[4], &key[..], &[0, 32], value].concat()),
        _ => {
            let (depth, region, left, right) = split(items);
            if !changed {
                let parts = [&[3, depth], &region[..], &root(left), &root(right)];
                return out.extend(parts.concat());
            }
            let old = |x: &[Item]| x.iter().any(|x| !x.2);
            operations(left, !old(right), out);
            operations(right, !old(left), out);
            out.extend([2, depth]);
        }
    }
}

/// The shard and the siblings that complete it to a partition.
fn genesis(state: &State) -> Genesis {
    let id = state.shard.as_bytes();
    let depth = 8 * id.len() - 1 - id[id.len() - 1].trailing_zeros() as usize;
    let mut key = [0; 32];
    let len = id.len().min(32);
    key[..len].copy_from_slice(&id[..len]);
    let mut shards = vec![state.shard];
    for d in 1..=depth {
        key[(d - 1) / 8] ^= 128 >> ((d - 1) % 8);
        shards.push(prefix(&key, d));
        key[(d - 1) / 8] ^= 128 >> ((d - 1) % 8);
    }
    shards.sort();
    let time = if state.count == 0 { state.time } else { 0 };
    Genesis::new(1, 1, [0; 32], &shards, 0, time, [0; 32]).unwrap()
}

/// The shard of the first `depth` bits of `key`.
pub fn prefix(key: &Digest, depth: usize) -> Shard {
    let mut id = key.to_vec();
    id.push(0);
    id.truncate(depth / 8 + 1);
    let end = 128 >> (depth % 8);
    id[depth / 8] = id[depth / 8] & !(2 * end as u16 - 1) as u8 | end;
    Shard::from_bytes(&id).unwrap()
}

/// Replay with the checker. This is the only judge of a history in the tests.
pub fn replay<'a>(
    start: State,
    peaks: &[Digest],
    changes: impl IntoIterator<Item = (Entry, &'a [u8])>,
) -> Result<Vec<Step>, history::Error> {
    let mut chain = Chain::resume(&genesis(&start), start, peaks)?;
    let step = |(entry, proof): (Entry, &[u8])| {
        let (start, peaks) = (chain.state(), chain.peaks().to_vec());
        advance(&mut chain, &entry, proof)?;
        Ok(Step {
            start,
            peaks,
            entry,
            proof: proof.to_vec(),
            end: chain.state(),
        })
    };
    changes.into_iter().map(step).collect()
}

pub fn input(steps: &[Step]) -> Input {
    let changes: Vec<_> = steps.iter().map(|s| (s.entry, &s.proof[..])).collect();
    Input::new(steps[0].start, &steps[0].peaks, &changes).unwrap()
}

impl Builder {
    pub fn new(shard: Shard) -> Self {
        Self {
            state: State {
                shard,
                count: 0,
                round: 0,
                time: 0,
                root: [0; 32],
                leaves: 0,
                digest: sha(&[&[2], &[0; 8]]),
            },
            peaks: vec![],
            leaves: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, batch: &[(Digest, Digest)], round: u64, time: u64) -> Step {
        let new: BTreeMap<_, _> = batch.iter().copied().collect();
        let mut items: Vec<Item> = self.leaves.iter().map(|(&k, &v)| (k, v, false)).collect();
        items.extend(new.iter().map(|(&k, tx)| (k, value(tx, time), true)));
        items.sort();
        let mut proof = (new.len() as u32).to_be_bytes().to_vec();
        for (key, tx) in &new {
            proof.extend([&key[..], &[0, 32], tx].concat());
        }
        operations(&items, false, &mut proof);
        let entry = Entry {
            shard: self.state.shard,
            round,
            previous: self.state.root,
            root: root(&items),
            time,
        };
        let mut chain = Chain::resume(&genesis(&self.state), self.state, &self.peaks).unwrap();
        advance(&mut chain, &entry, &proof).unwrap();
        let step = Step {
            start: self.state,
            peaks: std::mem::replace(&mut self.peaks, chain.peaks().to_vec()),
            entry,
            proof,
            end: chain.state(),
        };
        self.state = step.end;
        self.leaves = items.into_iter().map(|(k, v, _)| (k, v)).collect();
        step
    }

    /// Insert `n` pseudorandom leaves under the shard.
    pub fn grow(&mut self, n: usize, round: u64, time: u64) -> Step {
        let id = self.state.shard;
        let depth =
            8 * id.as_bytes().len() - 1 - id.as_bytes().last().unwrap().trailing_zeros() as usize;
        let batch: Vec<_> = (0..n as u64)
            .map(|i| {
                let seed = [round.to_be_bytes(), i.to_be_bytes()].concat();
                let mut key = sha(&[b"key", &seed]);
                for (d, byte) in id.as_bytes()[..depth.div_ceil(8)].iter().enumerate() {
                    let mask = !(255u16 >> (depth - 8 * d).min(8)) as u8;
                    key[d] = byte & mask | key[d] & !mask;
                }
                (key, sha(&[b"transaction", &seed]))
            })
            .collect();
        self.insert(&batch, round, time)
    }
}

/// `count` changes with `n` leaves each, one per round.
pub fn steps(shard: Shard, count: u64, n: usize) -> Vec<Step> {
    let mut builder = Builder::new(shard);
    (1..=count)
        .map(|round| builder.grow(n, round, 1_755_000_000 + round))
        .collect()
}
