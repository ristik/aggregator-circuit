#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{vec, vec::Vec};
mod columns;
mod trace;
pub use columns::{Row, WIDTH};
pub use trace::{Family, Message, Trace};

use sha2::{Digest as _, Sha256};

pub type Digest = [u8; 32];
pub const MAX_LEAVES: usize = 1 << 20;
pub const PUBLIC_WIDTH: usize = 37;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    S(Digest),
    L,
    N(u8),
    O {
        depth: u8,
        region: Digest,
        left: Digest,
        right: Digest,
    },
    OL {
        key: Digest,
        value: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub batch: Vec<(Digest, Vec<u8>)>,
    pub ops: Vec<Op>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Statement {
    pub old: Option<Digest>,
    pub new: Option<Digest>,
    pub tau: u64,
    pub n: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TooManyLeaves,
    UnknownTag(u8),
    OutsideProfile,
    InvalidProof,
    InvalidHeight,
    Allocation,
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (bytes, rest) = input.split_at_checked(len).ok_or(Error::Truncated)?;
    *input = rest;
    Ok(bytes)
}

fn read<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    take(input, N)?.try_into().map_err(|_| Error::Truncated)
}

fn value(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::from_be_bytes(read(input)?);
    Ok(take(input, usize::from(len))?.to_vec())
}

impl Envelope {
    pub fn decode(mut input: &[u8]) -> Result<Self, Error> {
        let n = u32::from_be_bytes(read(&mut input)?) as usize;
        if n > MAX_LEAVES {
            return Err(Error::TooManyLeaves);
        }
        if input.len() < n * 34 {
            return Err(Error::Truncated);
        }
        let mut batch = Vec::with_capacity(n);
        for _ in 0..n {
            batch.push((read(&mut input)?, value(&mut input)?));
        }
        let mut ops = Vec::new();
        while let Some((&tag, rest)) = input.split_first() {
            input = rest;
            ops.push(match tag {
                0 => Op::S(read(&mut input)?),
                1 => Op::L,
                2 => Op::N(read::<1>(&mut input)?[0]),
                3 => Op::O {
                    depth: read::<1>(&mut input)?[0],
                    region: read(&mut input)?,
                    left: read(&mut input)?,
                    right: read(&mut input)?,
                },
                4 => Op::OL {
                    key: read(&mut input)?,
                    value: value(&mut input)?,
                },
                tag => return Err(Error::UnknownTag(tag)),
            });
        }
        Ok(Self { batch, ops })
    }

    /// Shape and bin feasibility are checked when the families are packed.
    pub fn in_profile(&self, statement: Statement) -> bool {
        statement.n as usize == self.batch.len()
            && (1..=MAX_LEAVES).contains(&self.batch.len())
            && (1 << 16..=u32::MAX as u64).contains(&statement.tau)
            && statement.new.is_some()
            && self.batch.iter().all(|(_, tx)| tx.len() == 32)
            && self
                .ops
                .iter()
                .all(|op| !matches!(op, Op::OL { value, .. } if value.len() != 32))
    }

    pub fn verify(&self, statement: Statement) -> bool {
        self.check(statement, |_, _| Ok(())).is_ok()
    }

    fn check(
        &self,
        statement: Statement,
        mut visit: impl FnMut(&Op, Record) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.batch.len() != statement.n as usize || self.batch.len() > MAX_LEAVES {
            return Err(Error::InvalidProof);
        }
        if self.batch.is_empty() {
            return if self.ops.is_empty() && statement.old == statement.new {
                Ok(())
            } else {
                Err(Error::InvalidProof)
            };
        }
        let mut stack = Vec::<Record>::new();
        let mut batch = self.batch.iter();
        for op in &self.ops {
            let record = match op {
                Op::S(h) => Record::old(*h, None),
                Op::O {
                    depth,
                    region,
                    left,
                    right,
                } => {
                    if prefix(*region, *depth) != *region {
                        return Err(Error::InvalidProof);
                    }
                    Record::old(
                        node(*depth, region, left, right),
                        Some(((*depth).into(), *region)),
                    )
                }
                Op::OL { key, value } => Record::old(leaf(key, value), Some((256, *key))),
                Op::L => {
                    let (key, tx) = batch.next().ok_or(Error::InvalidProof)?;
                    let value = leaf_value(tx, statement.tau);
                    Record {
                        old: None,
                        new: leaf(key, &value),
                        advice: Some((256, *key)),
                    }
                }
                Op::N(depth) => {
                    let right = stack.pop().ok_or(Error::InvalidProof)?;
                    let left = stack.pop().ok_or(Error::InvalidProof)?;
                    join(*depth, left, right)?
                }
            };
            visit(op, record)?;
            stack.push(record);
        }
        if let [root] = stack.as_slice()
            && batch.next().is_none()
            && root.old == statement.old
            && Some(root.new) == statement.new
        {
            return Ok(());
        }
        Err(Error::InvalidProof)
    }
}

pub fn limbs(bytes: Digest) -> [u32; 16] {
    core::array::from_fn(|i| u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]) as u32)
}

impl Statement {
    pub fn public_values(self) -> Result<[u32; PUBLIC_WIDTH], Error> {
        let new = self.new.ok_or(Error::OutsideProfile)?;
        if !(1..=MAX_LEAVES).contains(&(self.n as usize))
            || !(1 << 16..=u32::MAX as u64).contains(&self.tau)
        {
            return Err(Error::OutsideProfile);
        }
        let mut values = [0; PUBLIC_WIDTH];
        values[..16].copy_from_slice(&limbs(self.old.unwrap_or_default()));
        values[16] = self.old.is_none() as u32;
        values[17..33].copy_from_slice(&limbs(new));
        let tau = self.tau as u32;
        values[33..].copy_from_slice(&[tau >> 24, (tau >> 8) & 0xffff, tau & 255, self.n]);
        Ok(values)
    }
}

#[derive(Clone, Copy)]
struct Record {
    old: Option<Digest>,
    new: Digest,
    advice: Option<(u16, Digest)>,
}

impl Record {
    fn old(h: Digest, advice: Option<(u16, Digest)>) -> Self {
        Self {
            old: Some(h),
            new: h,
            advice,
        }
    }
}

fn prefix(mut key: Digest, depth: u8) -> Digest {
    let i = usize::from(depth / 8);
    key[i] &= !(255 >> (depth % 8));
    key[i + 1..].fill(0);
    key
}

fn join(depth: u8, left: Record, right: Record) -> Result<Record, Error> {
    let mut region = None;
    for (side, child) in [(0, left), (1, right)] {
        let Some((delta, key)) = child.advice else {
            if left.old.is_none() || right.old.is_none() {
                return Err(Error::InvalidProof);
            }
            continue;
        };
        let bit = (key[usize::from(depth / 8)] >> (7 - depth % 8)) & 1;
        let candidate = prefix(key, depth);
        if delta <= u16::from(depth) || bit != side || region.is_some_and(|p| p != candidate) {
            return Err(Error::InvalidProof);
        }
        region = Some(candidate);
    }
    let region = region.ok_or(Error::InvalidProof)?;
    let old = match (left.old, right.old) {
        (Some(l), Some(r)) => Some(node(depth, &region, &l, &r)),
        (l, r) => l.or(r),
    };
    Ok(Record {
        old,
        new: node(depth, &region, &left.new, &right.new),
        advice: Some((depth.into(), region)),
    })
}

fn hash(parts: &[&[u8]]) -> Digest {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn leaf(key: &Digest, value: &[u8]) -> Digest {
    hash(&[&[0], key, value])
}

fn node(depth: u8, region: &Digest, left: &Digest, right: &Digest) -> Digest {
    hash(&[&[1, depth], region, left, right])
}

fn head(major: u8, n: u64) -> Vec<u8> {
    if n < 24 {
        return vec![major | n as u8];
    }
    let (tag, len) = match n {
        0..=255 => (24, 1),
        256..=65535 => (25, 2),
        65536..=4294967295 => (26, 4),
        _ => (27, 8),
    };
    let mut bytes = vec![major | tag];
    bytes.extend_from_slice(&n.to_be_bytes()[8 - len..]);
    bytes
}

fn leaf_value(tx: &[u8], tau: u64) -> Digest {
    hash(&[&[0x82], &head(0x40, tx.len() as u64), tx, &head(0, tau)])
}
