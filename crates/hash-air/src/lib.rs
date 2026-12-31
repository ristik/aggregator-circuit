#![forbid(unsafe_code)]

mod air;
mod columns;
mod pack;
mod sha;
mod trace;

pub use air::HashAir;
pub use columns::WIDTH;
pub use pack::{Instance, Plan, pack, valid_bases};
pub use trace::fill;

pub const HASH: &str = "HASH";
pub const TUPLE_WIDTH: usize = 19;

#[cfg(test)]
mod tests;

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

#[derive(Clone, Copy, Debug)]
pub enum Family {
    One(Block),
    Two(Block, Block),
    Shared(Block, Block, Block),
}

impl Family {
    pub fn rows(&self) -> usize {
        match self {
            Self::One(_) => 18,
            Self::Two(..) => 35,
            Self::Shared(..) => 53,
        }
    }
}
