#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod encoding;
mod mmr;
mod network;
pub use encoding::{ENTRY_BYTES, NETWORK_BYTES, STATE_BYTES, Shard, genesis};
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
    pub root: Digest,
    pub leaves: u64,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    Shard,
    Round,
    Root,
    Proof,
    Overflow,
    Path,
}

/// The public state and the private peaks needed to continue it.
pub struct Chain {
    state: State,
    frontier: mmr::Frontier,
}

impl Chain {
    pub fn new(shard: Shard) -> Self {
        let frontier = mmr::Frontier::default();
        Self {
            state: State {
                shard,
                count: 0,
                round: 0,
                root: [0; 32],
                leaves: 0,
                digest: frontier.digest(),
            },
            frontier,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
}

/// Check and commit one change. Empty rounds do not call this function.
pub fn advance(chain: &mut Chain, entry: &Entry, proof: &[u8]) -> Result<State, Error> {
    let old = chain.state;
    if entry.shard != old.shard {
        return Err(Error::Shard);
    }
    if entry.round <= old.round {
        return Err(Error::Round);
    }
    if entry.previous != old.root || entry.root == old.root || entry.root == [0; 32] {
        return Err(Error::Root);
    }
    let env = Envelope::decode(proof).map_err(|_| Error::Proof)?;
    if env.batch.iter().any(|(key, _)| !entry.shard.contains(key)) {
        return Err(Error::Shard);
    }
    let n = env.batch.len() as u32;
    if n == 0
        || !env.verify(Statement {
            old: (old.count != 0).then_some(old.root),
            new: Some(entry.root),
            tau: entry.time,
            n,
        })
    {
        return Err(Error::Proof);
    }
    let leaves = old
        .leaves
        .checked_add(u64::from(n))
        .ok_or(Error::Overflow)?;
    chain.frontier.append(entry.digest(), |_, _| {})?;
    chain.state = State {
        shard: old.shard,
        count: old.count + 1,
        round: entry.round,
        root: entry.root,
        leaves,
        digest: chain.frontier.digest(),
    };
    Ok(chain.state)
}

/// The caller verifies the certificate and checkpoint first. For an empty
/// round, use its preceding change and the very next change, if present.
pub fn check_certificate(
    state: &State,
    certificate: &Entry,
    preceding: Option<(&Entry, &Path)>,
    next: Option<(&Entry, &Path)>,
) -> bool {
    if certificate.shard != state.shard {
        return false;
    }
    let valid = |entry: &Entry, path: &Path| {
        entry.shard == state.shard && path.check(entry, state.count, state.digest)
    };
    if certificate.previous != certificate.root {
        return preceding.is_some_and(|(entry, path)| entry == certificate && valid(entry, path))
            && next.is_none();
    }
    let index = match preceding {
        Some((entry, path)) => {
            if !valid(entry, path)
                || entry.root != certificate.root
                || entry.round >= certificate.round
            {
                return false;
            }
            path.index + 1
        }
        None if certificate.root == [0; 32] && certificate.round > 0 => 0,
        None => return false,
    };
    match next {
        None => index == state.count,
        Some((entry, path)) => {
            path.index == index && valid(entry, path) && entry.round > certificate.round
        }
    }
}
