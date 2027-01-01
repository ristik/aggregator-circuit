#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod encoding;
mod mmr;
mod network;
use alloc::vec::Vec;
pub use encoding::{ENTRY_BYTES, NETWORK_BYTES, STATE_BYTES, Shard, certificate_root};
pub use mmr::{Mmr, Path};
pub use native::Digest;
use native::{Envelope, Statement};
pub use network::{Network, NetworkPath, NetworkState};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub shard: Shard,
    pub round: u64,
    pub previous: Digest,
    pub root: Digest,
    pub time: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct State {
    pub shard: Shard,
    pub count: u64,
    pub round: u64,
    pub time: u64,
    pub root: Digest,
    pub leaves: u64,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Shard,
    Round,
    Time,
    Root,
    Proof,
    Profile,
    Overflow,
    Path,
}

/// All initial shards share the prescribed empty-tree start.
pub struct Genesis {
    network: u16,
    partition: u32,
    trust_base: Digest,
    shards: Vec<Shard>,
    round: u64,
    time: u64,
    root: Digest,
}

impl Genesis {
    /// The current history starts at round zero with an empty root.
    pub fn new(
        network: u16,
        partition: u32,
        trust_base: Digest,
        shards: &[Shard],
        round: u64,
        time: u64,
        root: Digest,
    ) -> Result<Self, Error> {
        if round != 0 {
            return Err(Error::Round);
        }
        if root != [0; 32] {
            return Err(Error::Root);
        }
        if !shards.windows(2).all(|p| p[0] < p[1]) || !network::complete(shards, 0) {
            return Err(Error::Shard);
        }
        Ok(Self {
            network,
            partition,
            trust_base,
            shards: shards.to_vec(),
            round,
            time,
            root,
        })
    }

    pub fn shards(&self) -> &[Shard] {
        &self.shards
    }

    pub fn start(&self, shard: Shard) -> Result<State, Error> {
        if self.shards.binary_search(&shard).is_err() {
            return Err(Error::Shard);
        }
        Ok(State {
            shard,
            count: 0,
            round: self.round,
            time: self.time,
            root: self.root,
            leaves: 0,
            digest: encoding::commitment(0, &[]),
        })
    }
}

/// The current transition state. Hash the peaks only at a checkpoint boundary.
pub struct Chain {
    shard: Shard,
    round: u64,
    time: u64,
    root: Digest,
    leaves: u64,
    frontier: mmr::Frontier,
}

impl Chain {
    pub fn new(genesis: &Genesis, shard: Shard) -> Result<Self, Error> {
        let start = genesis.start(shard)?;
        Ok(Self::from_parts(start, mmr::Frontier::default()))
    }

    /// The caller authenticates the saved state. The peaks must open its exact
    /// size-bound list digest, and a zero-length list must be the genesis state.
    pub fn resume(genesis: &Genesis, state: State, peaks: &[Digest]) -> Result<Self, Error> {
        let start = genesis.start(state.shard)?;
        if state.count == 0 && state != start {
            return Err(Error::Root);
        }
        if state.count != 0
            && (state.root == [0; 32]
                || state.round <= start.round
                || state.time < start.time
                || state.leaves < state.count)
        {
            return Err(Error::Root);
        }
        let frontier = mmr::Frontier::resume(state.count, state.digest, peaks)?;
        Ok(Self::from_parts(state, frontier))
    }

    fn from_parts(state: State, frontier: mmr::Frontier) -> Self {
        Self {
            shard: state.shard,
            round: state.round,
            time: state.time,
            root: state.root,
            leaves: state.leaves,
            frontier,
        }
    }

    pub fn peaks(&self) -> &[Digest] {
        self.frontier.peaks()
    }
    pub fn root(&self) -> Digest {
        self.root
    }

    pub fn state(&self) -> State {
        State {
            shard: self.shard,
            count: self.frontier.count(),
            round: self.round,
            time: self.time,
            root: self.root,
            leaves: self.leaves,
            digest: self.frontier.digest(),
        }
    }
}

/// Check and commit one change. Empty rounds do not call this function.
pub fn advance(chain: &mut Chain, entry: &Entry, proof: &[u8]) -> Result<(), Error> {
    if entry.shard != chain.shard {
        return Err(Error::Shard);
    }
    if entry.round <= chain.round {
        return Err(Error::Round);
    }
    if entry.time < chain.time {
        return Err(Error::Time);
    }
    if entry.previous != chain.root || entry.root == chain.root || entry.root == [0; 32] {
        return Err(Error::Root);
    }
    let env = Envelope::decode(proof).map_err(|_| Error::Proof)?;
    if env.batch.iter().any(|(key, _)| !entry.shard.contains(key)) {
        return Err(Error::Shard);
    }
    let n = env.batch.len() as u32;
    let statement = Statement {
        old: (chain.root != [0; 32]).then_some(chain.root),
        new: Some(entry.root),
        tau: entry.time,
        n,
    };
    if !env.in_profile(statement) {
        return Err(Error::Profile);
    }
    if !env.verify(statement) {
        return Err(Error::Proof);
    }
    let leaves = chain
        .leaves
        .checked_add(u64::from(n))
        .ok_or(Error::Overflow)?;
    chain.frontier.append(entry.digest(), |_, _| {})?;
    chain.round = entry.round;
    chain.time = entry.time;
    chain.root = entry.root;
    chain.leaves = leaves;
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    Changed,
    Empty,
    Pending,
    /// The supplied paths do not establish coverage. They may be missing or
    /// damaged. Obtain valid paths before treating this as evidence of a conflict.
    NotOnChain,
}

/// Authenticate the certificate and checkpoint separately. For a change,
/// supply its own membership as `preceding`. For an empty round supply the
/// adjacent changes, omitting the first at genesis. After checking the shard,
/// every round beyond the tip is pending regardless of the root or supplied paths.
pub fn check_certificate(
    state: &State,
    certificate: &Entry,
    preceding: Option<(&Entry, &Path)>,
    next: Option<(&Entry, &Path)>,
) -> Coverage {
    use Coverage::*;
    if certificate.shard != state.shard {
        return NotOnChain;
    }
    if certificate.round > state.round {
        return Pending;
    }
    let valid = |entry: &Entry, path: &Path| {
        entry.shard == state.shard && path.check(entry, state.count, state.digest)
    };
    if certificate.previous != certificate.root {
        return if preceding.is_some_and(|(entry, path)| entry == certificate && valid(entry, path))
            && next.is_none()
        {
            Changed
        } else {
            NotOnChain
        };
    }
    let index = match preceding {
        Some((entry, path)) => {
            if !valid(entry, path)
                || entry.root != certificate.root
                || entry.round >= certificate.round
            {
                return NotOnChain;
            }
            path.index + 1
        }
        None if certificate.root == [0; 32] && certificate.round > 0 => 0,
        None => return NotOnChain,
    };
    match next {
        Some((entry, path))
            if path.index == index && valid(entry, path) && entry.round > certificate.round =>
        {
            Empty
        }
        _ => NotOnChain,
    }
}

// At the end of the file, so that the lines above keep their numbers in the SP1 program.
#[cfg(feature = "input")]
pub mod input;
