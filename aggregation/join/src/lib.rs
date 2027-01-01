//! One proof for a bounded segment of a history, of one shard or of the changed shards of a
//! network: three wraps of the span proof, a join of two proofs and a merge leaf for the list
//! of changed shards, each with its own key, all carrying the key of the join; the release
//! that pins their circuits; the final checks. `docs/join.md` is the specification.
#![forbid(unsafe_code)]

mod circuit;
mod node;
mod profile;
mod prover;
mod release;
mod wrap;

#[cfg(test)]
mod tests;

pub use p3_koala_bear::KoalaBear as F;
pub use profile::{
    Fri, Key, Layout, MAX_PROOF_BYTES, MAX_SEGMENT, MAX_SHARDS, MAX_WEIGHT, Profile, Statement,
    context,
};
pub use prover::{Proof, Prover, Role};
pub use release::{
    Anchors, Checkpoint, HistoryObject, HistoryRole, Manifest, NetworkObject, NetworkRole, Pinned,
    Release, Schedule, Step, V2_MANIFEST, V2_PIN, check_chain, check_chain_history, check_history,
    check_network, check_span, resume_history, resume_network,
};

/// The field of the circuits: the challenge field of the span proof.
type Challenge = span::adapter::EF;
/// Elements of a digest, a commitment and a key.
const DIGEST: usize = 8;
