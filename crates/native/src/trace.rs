use crate::{Digest, Envelope, Error, Op, Record, Row, Statement, leaf_value, limbs};
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Value([u8; 40]),
    Leaf([u8; 65]),
    Node([u8; 98]),
    Shared {
        new: [u8; 98],
        old_right: Digest,
        old_digest: Digest,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Family {
    pub id: u32,
    pub message: Message,
    pub digest: Digest,
}

#[derive(Debug)]
pub struct Trace {
    pub rows: Vec<Row<u32>>,
    pub families: Vec<Family>,
}

fn node_message(depth: u8, region: Digest, left: Digest, right: Digest) -> [u8; 98] {
    let mut m = [0; 98];
    m[..2].copy_from_slice(&[1, depth]);
    m[2..34].copy_from_slice(&region);
    m[34..66].copy_from_slice(&left);
    m[66..].copy_from_slice(&right);
    m
}

fn bits(limb: u32) -> [u32; 16] {
    core::array::from_fn(|i| (limb >> (15 - i)) & 1)
}

fn advice(child: Record, depth: u8) -> ([u32; 16], [u32; 8]) {
    let Some((delta, region)) = child.advice else {
        return ([0; 16], [0; 8]);
    };
    let diff = u32::from(delta) - u32::from(depth) - 1;
    (
        bits(limbs(region)[usize::from(depth / 16)]),
        core::array::from_fn(|i| (diff >> i) & 1),
    )
}

impl Trace {
    fn request(&mut self, message: Message, digest: Digest) -> u32 {
        let id = self.families.len() as u32 + 1;
        self.families.push(Family {
            id,
            message,
            digest,
        });
        id
    }

    fn leaf(&mut self, row: &mut Row<u32>, key: Digest, value: Digest, digest: Digest) {
        row.kb = key[31].into();
        row.lh0 = limbs(value);
        row.lh0[15] = value[30].into();
        row.lss = value[31].into();
        let mut msg = [0; 65];
        msg[1..33].copy_from_slice(&key);
        msg[33..].copy_from_slice(&value);
        row.midn = self.request(Message::Leaf(msg), digest);
    }

    fn junction(
        &mut self,
        row: &mut Row<u32>,
        depth: u8,
        parent: Record,
        left: Record,
        right: Record,
        sharing: bool,
    ) -> Result<(), Error> {
        let (_, region) = parent.advice.ok_or(Error::InvalidProof)?;
        row.kn = 1;
        row.lho = left.old.is_some() as u32;
        row.rho = right.old.is_some() as u32;
        row.lh0 = limbs(left.old.unwrap_or_default());
        row.lh1 = limbs(left.new);
        row.rh1 = limbs(right.new);
        row.ladv = left.advice.is_some() as u32;
        row.radv = right.advice.is_some() as u32;
        if let Some((delta, key)) = left.advice {
            row.ldep = delta.into();
            row.lreg = limbs(key);
        }
        (row.lb, row.ldb) = advice(left, depth);
        (row.rb, row.rdb) = advice(right, depth);
        let new = node_message(depth, region, left.new, right.new);
        if let (Some(l), Some(r), Some(old_digest)) = (left.old, right.old, parent.old) {
            row.ob = 1;
            if sharing && l == left.new {
                row.share = 1;
                row.midn = self.request(
                    Message::Shared {
                        new,
                        old_right: r,
                        old_digest,
                    },
                    parent.new,
                );
                row.mido = row.midn;
                return Ok(());
            }
            row.midn = self.request(Message::Node(new), parent.new);
            row.mido = self.request(Message::Node(node_message(depth, region, l, r)), old_digest);
        } else {
            row.midn = self.request(Message::Node(new), parent.new);
        }
        Ok(())
    }
}

impl Envelope {
    /// The caller selects the Tree height and can renumber family IDs after packing.
    pub fn trace(
        &self,
        statement: Statement,
        height: usize,
        sharing: bool,
    ) -> Result<Trace, Error> {
        if !self.in_profile(statement) {
            return Err(Error::OutsideProfile);
        }
        if !height.is_power_of_two() || height < self.ops.len() || height > 1 << 22 {
            return Err(Error::InvalidHeight);
        }
        let mut trace = Trace {
            rows: Vec::new(),
            families: Vec::new(),
        };
        trace
            .rows
            .try_reserve_exact(height)
            .map_err(|_| Error::Allocation)?;
        let padding = height - self.ops.len();
        trace.rows.resize(padding, Row::default());
        let mut stack = Vec::new();
        let mut count = 0;
        self.check(statement, |op, record| {
            let idx = (trace.rows.len() - padding) as u32;
            let mut row = Row {
                idx,
                ss: idx,
                ho: record.old.is_some() as u32,
                h0: limbs(record.old.unwrap_or_default()),
                h1: limbs(record.new),
                ..Row::default()
            };
            if let Some((depth, region)) = record.advice {
                row.reg = limbs(region);
                if depth < 256 {
                    row.oj[usize::from(depth / 16)] = 1;
                    row.oi[usize::from(depth % 16)] = 1;
                }
            }
            match op {
                Op::S(_) => row.ks = 1,
                Op::O {
                    depth,
                    region,
                    left,
                    right,
                } => {
                    row.ko = 1;
                    row.lb = bits(row.reg[usize::from(*depth / 16)]);
                    row.lh1 = limbs(*left);
                    row.rh1 = limbs(*right);
                    row.midn = trace.request(
                        Message::Node(node_message(*depth, *region, *left, *right)),
                        record.new,
                    );
                }
                Op::OL { key, value } => {
                    row.kv = 1;
                    trace.leaf(
                        &mut row,
                        *key,
                        value
                            .as_slice()
                            .try_into()
                            .map_err(|_| Error::OutsideProfile)?,
                        record.new,
                    );
                }
                Op::L => {
                    let (key, tx) = self.batch.get(count).ok_or(Error::InvalidProof)?;
                    count += 1;
                    row.kl = 1;
                    let tx: Digest = tx
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::OutsideProfile)?;
                    let value = leaf_value(&tx, statement.tau);
                    row.lh1 = limbs(tx);
                    row.ldep = row.lh1[15];
                    row.lh1[14] = tx[28].into();
                    row.lh1[15] = tx[29].into();
                    let mut msg = [0; 40];
                    msg[..3].copy_from_slice(&[0x82, 0x58, 0x20]);
                    msg[3..35].copy_from_slice(&tx);
                    msg[35] = 0x1a;
                    msg[36..].copy_from_slice(&(statement.tau as u32).to_be_bytes());
                    row.mido = trace.request(Message::Value(msg), value);
                    trace.leaf(&mut row, *key, value, record.new);
                }
                Op::N(depth) => {
                    let (right, _) = stack.pop().ok_or(Error::InvalidProof)?;
                    let (left, ss) = stack.pop().ok_or(Error::InvalidProof)?;
                    row.ss = ss;
                    row.lss = ss;
                    trace.junction(&mut row, *depth, record, left, right, sharing)?;
                }
            }
            row.cnt = count as u32;
            row.lc = matches!(self.ops.get(idx as usize+1), Some(next) if !matches!(next,Op::N(_)))
                as u32;
            stack.push((record, row.ss));
            trace.rows.push(row);
            Ok(())
        })?;
        Ok(trace)
    }
}
