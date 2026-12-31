use crate::encoding::{network_digest, shard_leaf, shard_node};
use crate::{Coverage, Digest, Entry, Error, Genesis, Path, Shard, State, check_certificate};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkState {
    pub shards: u64,
    pub digest: Digest,
}

pub struct Network {
    state: NetworkState,
    paths: Vec<(Shard, NetworkPath)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NetworkPath {
    pub siblings: Vec<Digest>,
}

impl Network {
    /// Each internal prefix must have both children. A leaf must end exactly
    /// at its prefix, including for a single shard with the empty prefix.
    pub fn new(genesis: &Genesis, states: &[State]) -> Result<Self, Error> {
        let mut states = states.to_vec();
        states.sort_unstable_by_key(|s| s.shard);
        if !states
            .iter()
            .map(|s| s.shard)
            .eq(genesis.shards().iter().copied())
        {
            return Err(Error::Shard);
        }
        for state in &states {
            if state.count == 0 && *state != genesis.start(state.shard)? {
                return Err(Error::Root);
            }
        }
        let mut paths: Vec<_> = states
            .iter()
            .map(|s| (s.shard, NetworkPath::default()))
            .collect();
        let root = build(&states, &mut paths, 0)?;
        let shards = states.len() as u64;
        Ok(Self {
            state: NetworkState {
                shards,
                digest: network_digest(shards, root),
            },
            paths,
        })
    }

    pub fn state(&self) -> NetworkState {
        self.state
    }

    pub fn path(&self, shard: Shard) -> Option<&NetworkPath> {
        let i = self.paths.binary_search_by_key(&shard, |(s, _)| *s).ok()?;
        Some(&self.paths[i].1)
    }
}

pub(crate) fn complete(shards: &[Shard], depth: usize) -> bool {
    if let [shard] = shards {
        return shard.depth() == depth;
    }
    if shards.is_empty() || shards.iter().any(|s| s.depth() <= depth) {
        return false;
    }
    let split = shards.partition_point(|s| !s.bit(depth));
    complete(&shards[..split], depth + 1) && complete(&shards[split..], depth + 1)
}

fn build(
    states: &[State],
    paths: &mut [(Shard, NetworkPath)],
    depth: usize,
) -> Result<Digest, Error> {
    if let [state] = states
        && state.shard.depth() == depth
    {
        return Ok(shard_leaf(state));
    }
    let split = states.partition_point(|s| !s.shard.bit(depth));
    let (a, b) = paths.split_at_mut(split);
    let left = build(&states[..split], a, depth + 1)?;
    let right = build(&states[split..], b, depth + 1)?;
    for (_, path) in a {
        path.siblings.push(right);
    }
    for (_, path) in b {
        path.siblings.push(left);
    }
    Ok(shard_node(&left, &right))
}

impl NetworkPath {
    pub fn check(&self, state: &State, network: &NetworkState) -> bool {
        let depth = state.shard.depth();
        if self.siblings.len() != depth || network.shards == 0 {
            return false;
        }
        let mut node = shard_leaf(state);
        for (i, sibling) in self.siblings.iter().enumerate() {
            node = if state.shard.bit(depth - i - 1) {
                shard_node(sibling, &node)
            } else {
                shard_node(&node, sibling)
            };
        }
        network_digest(network.shards, node) == network.digest
    }

    pub fn check_certificate(
        &self,
        network: &NetworkState,
        state: &State,
        certificate: &Entry,
        preceding: Option<(&Entry, &Path)>,
        next: Option<(&Entry, &Path)>,
    ) -> Coverage {
        if !self.check(state, network) {
            return Coverage::NotOnChain;
        }
        check_certificate(state, certificate, preceding, next)
    }
}
