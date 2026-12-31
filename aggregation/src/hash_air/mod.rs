//! SHA-256 compressions, four rounds per row. Revision 1's table extended by messages of any length.
mod air;
pub mod columns;
// Constants and native functions only, without any dependency on a Plonky3 version.
#[path = "../../../crates/hash-air/src/sha.rs"]
mod sha;
mod trace;

pub use air::HashAir;
pub use columns::WIDTH;
pub use trace::fill;

pub const HASH: &str = "HASH";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packing {
    Aligned,
    Shifted,
}

/// One already padded message block in wire byte order.
#[derive(Clone, Copy, Debug)]
pub struct Block {
    pub bytes: [u8; 64],
    pub packing: Packing,
    pub out: bool,
}

/// Blocks that share one message number.
#[derive(Clone, Debug)]
pub enum Family {
    One(Block),
    Two(Block, Block),
    /// Two messages with the same first block.
    Shared(Block, Block, Block),
    List(Vec<Block>),
}

impl Family {
    pub fn rows(&self) -> usize {
        match self {
            Self::One(_) => 18,
            Self::Two(..) => 35,
            Self::Shared(..) => 53,
            Self::List(blocks) => 1 + 17 * blocks.len(),
        }
    }
}

/// The public base of the message numbers in one Hash table.
pub fn base(index: usize) -> u32 {
    (index as u32) << 24
}

/// One Hash table with the indices of its families, in trace order.
pub struct Instance {
    index: usize,
    height: usize,
    families: Vec<usize>,
}

/// Place whole families, first fit in stream order. Also returns the message
/// number of every family, or `None` if one fits nowhere.
pub fn pack(families: &[Family], height: usize, count: usize) -> Option<(Vec<Instance>, Vec<u32>)> {
    let mut instances: Vec<_> = (0..count)
        .map(|index| Instance {
            index,
            height,
            families: Vec::new(),
        })
        .collect();
    let mut room = vec![height; count];
    let mut mids = Vec::with_capacity(families.len());
    for (i, family) in families.iter().enumerate() {
        let bin = room.iter().position(|&n| n >= family.rows())?;
        room[bin] -= family.rows();
        instances[bin].families.push(i);
        mids.push(base(bin) + instances[bin].families.len() as u32);
    }
    Some((instances, mids))
}
