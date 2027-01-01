//! The checking side of a network checkpoint, for the command line and as WebAssembly: check
//! an object, then check certificates against the result. The checks themselves are those of
//! `join` and `history`. The README says what the outcomes mean.
#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
mod wasm;

pub use history::input::Outcome;
use history::input::Proof;
use history::{Digest, Genesis, NetworkState, State};
use join::{Anchors, Release, check_network};
use std::fmt;

/// A network checkpoint that passed its final check. Only `verify_checkpoint` makes one.
pub struct Checkpoint {
    genesis: Digest,
    verified: join::Checkpoint,
}

impl Checkpoint {
    /// The end state of every shard, in scheme order.
    pub fn ends(&self) -> &[State] {
        self.verified.ends()
    }

    pub fn network(&self) -> NetworkState {
        self.verified.network()
    }
}

/// The lines in which the history checker prints the same values.
impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for state in self.ends() {
            writeln!(f, "state={}", hex::encode(state.encode()))?;
        }
        writeln!(f, "genesis={}", hex::encode(self.genesis))?;
        writeln!(f, "network={}", hex::encode(self.network().encode()))
    }
}

/// Check a network object of the first segment under the release that `join` pins.
pub fn verify_checkpoint(genesis: &Genesis, object: &[u8]) -> Result<Checkpoint, String> {
    let anchors = Anchors::genesis(genesis)?;
    Ok(Checkpoint {
        genesis: genesis.digest(),
        verified: check_network(&Release::v2()?, genesis, &anchors, object)?,
    })
}

/// Check a raw certificate with its path file against a checkpoint. A reason that begins with
/// `invalid path: ` is about the path alone. The caller authenticates the certificate itself.
pub fn check_certificate(
    checkpoint: &Checkpoint,
    certificate: &[u8],
    path: &[u8],
) -> Result<Outcome, String> {
    let path: Proof = serde_json::from_slice(path).map_err(|e| format!("invalid path: {e}"))?;
    path.verify(checkpoint.genesis, checkpoint.network())?
        .check_certificate(certificate)
}
