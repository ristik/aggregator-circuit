//! One proof for consecutive changes of one shard. The README gives the statement.
#![forbid(unsafe_code)]

pub mod adapter;
mod air;
mod columns;
mod hash_air;
mod proof;
mod trace;
mod tree_air;
mod wire;

/// A synthetic shard, for the tests here and in `join`.
#[cfg(any(test, feature = "fixtures"))]
#[path = "tests/shard.rs"]
pub mod shard;
#[cfg(test)]
mod tests;

pub use history::{Digest, Entry, State};
pub use p3_koala_bear::KoalaBear as F;
pub use proof::{prove, verify};
pub use trace::{longest, public_values};
pub use wire::MAX_PROOF_BYTES;

/// Base-2 logarithm of the height shared by all tables, and the number of Hash tables.
type Shape = (usize, usize);
const SHAPES: [Shape; 3] = [(12, 1), (14, 4), (16, 4)];
const PUBLIC_WIDTH: usize = 75;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The states and entries are not a valid span.
    Statement,
    /// A tree proof is malformed, outside the profile or does not match its entry.
    Envelope,
    Overflow,
    /// The span does not fit the largest layout. Split it.
    Capacity,
    Encoding,
    Layout,
    InvalidProof,
    Internal,
}
