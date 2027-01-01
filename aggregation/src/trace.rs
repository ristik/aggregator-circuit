use crate::columns::{Row, WIDTH};
use crate::hash_air::{self, Block, Family, Instance, Packing};
use crate::tree_air::{self, END, I, J, SEQ, TAG, TIME};
use crate::{Error, F, PUBLIC_WIDTH, SHAPES, Shape};
use history::{Digest, Entry, Shard, State};
use native::{Envelope, Message, Statement};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use rayon::prelude::*;
use sha2::{Digest as _, Sha256};

#[derive(Clone)]
pub(crate) struct Change {
    pub entry: Entry,
    pub env: Envelope,
    pub statement: Statement,
}

#[derive(Clone)]
pub(crate) struct Input {
    pub start: State,
    pub peaks: Vec<Digest>,
    pub changes: Vec<Change>,
}

pub(crate) struct Filled {
    pub public: Vec<Vec<F>>,
    pub tables: Vec<RowMajorMatrix<F>>,
    pub shape: Shape,
}

/// The shard and both states as big-endian triples of their encodings.
pub fn public_values(start: State, end: State) -> Result<[F; PUBLIC_WIDTH], Error> {
    if start.shard != end.shard {
        return Err(Error::Statement);
    }
    let mut bytes = start.encode().to_vec();
    bytes.extend(&end.encode()[33..]);
    let triples = bytes.as_chunks::<3>().0;
    Ok(std::array::from_fn(|i| {
        let [a, b, c] = triples[i];
        F::from_u32(u32::from_be_bytes([0, a, b, c]))
    }))
}

impl Input {
    /// Apply the rules that do not need the tree proofs, and derive every
    /// tree statement from the running state. The circuit decides in the end.
    pub fn new(start: State, peaks: &[Digest], changes: &[(Entry, &[u8])]) -> Result<Self, Error> {
        let empty = start.count == 0;
        if changes.is_empty()
            || peaks.len() != start.count.count_ones() as usize
            || start.digest != sha(&list(start.count, peaks))
            || start.leaves < start.count
            || empty != (start.round == 0)
            || empty != (start.root == [0; 32])
            || empty && start.leaves != 0
        {
            return Err(Error::Statement);
        }
        let limit = 1 << SHAPES[SHAPES.len() - 1].0;
        if changes.len() > limit / 65 - 2 {
            return Err(Error::Capacity);
        }
        let mut input = Self {
            start,
            peaks: peaks.to_vec(),
            changes: Vec::with_capacity(changes.len()),
        };
        let (mut round, mut time, mut root) = (start.round, start.time, start.root);
        let (mut leaves, mut rows) = (start.leaves, 0);
        for &(entry, proof) in changes {
            if entry.shard != start.shard
                || entry.round <= round
                || entry.time < time
                || entry.previous != root
                || entry.root == root
                || entry.root == [0; 32]
            {
                return Err(Error::Statement);
            }
            rows += operations(proof, limit - rows)?;
            let env = Envelope::decode(proof).map_err(|_| Error::Envelope)?;
            if env.batch.iter().any(|(key, _)| !start.shard.contains(key)) {
                return Err(Error::Statement);
            }
            let statement = Statement {
                old: (root != [0; 32]).then_some(root),
                new: Some(entry.root),
                tau: entry.time,
                n: env.batch.len() as u32,
            };
            if !env.in_profile(statement) {
                return Err(Error::Envelope);
            }
            leaves = u64::checked_add(leaves, statement.n.into()).ok_or(Error::Overflow)?;
            (round, time, root) = (entry.round, entry.time, entry.root);
            input.changes.push(Change {
                entry,
                env,
                statement,
            });
        }
        start
            .count
            .checked_add(changes.len() as u64)
            .ok_or(Error::Overflow)?;
        Ok(input)
    }

    pub fn fill(&self) -> Result<(State, Filled), Error> {
        self.fill_in(&SHAPES)
    }

    pub fn fill_in(&self, shapes: &[Shape]) -> Result<(State, Filled), Error> {
        let mut witness = Witness::default();
        let end = witness.history(self);
        witness.trees(self)?;
        Ok((end, witness.assemble_in(shapes, self.start, end)?))
    }
}

/// A number of changes after `start`, from the first on, that fit one proof, found by binary
/// search. It counts rows and places messages as `prove` does, and makes no proof. Messages
/// are placed first fit, so a longer span might fit where a shorter one does not. The search
/// does not look for such a case. `Capacity` if the first change alone fits no layout.
pub fn fitting(start: State, peaks: &[Digest], changes: &[(Entry, &[u8])]) -> Result<usize, Error> {
    let fits = |n| {
        let input = Input::new(start, peaks, &changes[..n])?;
        let mut witness = Witness::default();
        witness.history(&input);
        witness.trees(&input)?;
        witness.place(&SHAPES).map(|_| ())
    };
    fits(changes.len().min(1))?;
    // `low` changes fit. `high` do not, or are more than there are.
    let (mut low, mut high) = (1, changes.len() + 1);
    while low + 1 < high {
        let middle = (2 * low).min(low.midpoint(high));
        match fits(middle) {
            Ok(()) => low = middle,
            Err(Error::Capacity) => high = middle,
            Err(e) => return Err(e),
        }
    }
    Ok(low)
}

/// Count the operations of a tree proof before it is decoded into memory. At most
/// `budget` operations are read, and there cannot be more leaves than operations.
pub(crate) fn operations(mut proof: &[u8], budget: usize) -> Result<usize, Error> {
    let mut take = |n| proof.split_off(..n).ok_or(Error::Envelope);
    let leaves = take(4)?.iter().fold(0, |n, &b| n << 8 | usize::from(b));
    if leaves > budget {
        return Err(Error::Capacity);
    }
    // Keys and values have 32 bytes, and a value has its length in front.
    let leaf = |item: &[u8]| item[32..34] == [0, 32];
    for _ in 0..leaves {
        if !leaf(take(66)?) {
            return Err(Error::Envelope);
        }
    }
    let mut count = 0;
    while let Ok(tag) = take(1) {
        count += 1;
        if count > budget {
            return Err(Error::Capacity);
        }
        let valid = match tag[0] {
            0 => take(32).is_ok(),
            1 => true,
            2 => take(1).is_ok(),
            3 => take(97).is_ok(),
            4 => leaf(take(66)?),
            _ => false,
        };
        if !valid {
            return Err(Error::Envelope);
        }
    }
    if leaves > count {
        return Err(Error::Envelope);
    }
    Ok(count)
}

pub(crate) fn sha(message: &[u8]) -> Digest {
    Sha256::digest(message).into()
}

pub(crate) fn list(count: u64, peaks: &[Digest]) -> Vec<u8> {
    let mut message = vec![2];
    message.extend(count.to_be_bytes());
    message.extend(peaks.as_flattened());
    message
}

fn padded(message: &[u8], packing: Packing) -> Vec<Block> {
    let mut bytes = message.to_vec();
    bytes.push(0x80);
    let len = (bytes.len() + 8).next_multiple_of(64);
    bytes.resize(len - 8, 0);
    bytes.extend((message.len() as u64 * 8).to_be_bytes());
    let blocks = bytes.as_chunks::<64>().0;
    let last = blocks.len() - 1;
    let block = |(i, &bytes)| Block {
        bytes,
        packing,
        out: i == last,
    };
    blocks.iter().enumerate().map(block).collect()
}

fn two(message: &[u8], packing: Packing) -> Family {
    let blocks = padded(message, packing);
    Family::Two(blocks[0], blocks[1])
}

fn family(message: &Message) -> Family {
    match message {
        Message::Value(m) => Family::One(padded(m, Packing::Shifted)[0]),
        Message::Leaf(m) => two(m, Packing::Shifted),
        Message::Node(m) => two(m, Packing::Aligned),
        Message::Shared { new, old_right, .. } => {
            let blocks = padded(new, Packing::Aligned);
            let mut third = blocks[1];
            third.bytes[2..34].copy_from_slice(old_right);
            Family::Shared(blocks[0], blocks[1], third)
        }
    }
}

fn limbs(digest: Digest) -> [F; 16] {
    native::limbs(digest).map(F::from_u32)
}
fn bytes<const N: usize>(x: &[u8]) -> [F; N] {
    std::array::from_fn(|i| F::from_u8(x[i]))
}
fn bits(x: F) -> [F; 8] {
    std::array::from_fn(|i| F::from_u32(x.as_canonical_u32() >> i & 1))
}
fn inverse(x: F) -> F {
    x.try_inverse().unwrap_or(F::ZERO)
}
fn sum(x: &[F]) -> F {
    x.iter().copied().sum()
}
fn carries(x: u64, y: u64, extra: u64) -> [F; 2] {
    [24, 48].map(|b| {
        let mask = (1u64 << b) - 1;
        F::from_u64(((x & mask) + (y & mask) + extra) >> b)
    })
}

/// The cells that stay the same on all 65 rows of a pass.
fn pass(state: State, seq: usize) -> Row<F> {
    let mut r = Row::read(&[F::ZERO; WIDTH]);
    let raw = state.encode();
    r.seq = F::from_usize(seq);
    r.data = bytes(&raw[33..]);
    r.shard = bytes(&raw);
    r.present = F::from_bool(state.root != [0; 32]);
    r.root_inv = inverse(sum(&r.data[24..56]));
    r.round_inv = inverse(sum(&r.data[8..16]));
    r.count_inv = inverse(sum(&r.data[..8]));
    r
}

/// Position, range lanes and count bit of row `p`. A change visits the levels
/// upwards, the opening and the closing downwards.
fn position(mut r: Row<F>, p: usize, count: u64) -> Row<F> {
    r.pos[p] = F::ONE;
    if p < 64 {
        r.xbits = bits(r.data[p]);
        let up = r.change == F::ONE;
        let level = if up { p } else { 63 - p };
        r.level = F::from_usize(level);
        r.bit = F::from_u64(count >> level & 1);
        let byte = count >> (level / 8 * 8) & 255;
        let seen = if up {
            (1 << (p % 8)) - 1
        } else {
            255 << (8 - p % 8)
        };
        r.partial = F::from_u64(byte & seen);
    }
    r.ybits = bits(if p < 33 { r.shard[p] } else { r.aux[p - 33] });
    r
}

/// Rows and messages before they are placed in the tables. Message numbers are
/// indices into `families`, counted from one. Inputs that break a rule are laid
/// out as well as possible, so that the tests can submit them to the circuit.
#[derive(Default)]
pub(crate) struct Witness {
    pub rows: Vec<Row<F>>,
    pub tree: Vec<[u32; tree_air::WIDTH]>,
    pub families: Vec<Family>,
}

impl Witness {
    fn request(&mut self, family: Family) -> F {
        self.families.push(family);
        F::from_usize(self.families.len())
    }

    pub fn history(&mut self, input: &Input) -> State {
        let mut peaks = input.peaks.clone();
        let mut state = input.start;
        self.boundary(state, 0, &peaks, true);
        for (i, change) in input.changes.iter().enumerate() {
            state = self.change(state, i + 1, &mut peaks, change);
        }
        self.boundary(state, input.changes.len(), &peaks, false);
        state
    }

    pub fn trees(&mut self, input: &Input) -> Result<(), Error> {
        for (i, change) in input.changes.iter().enumerate() {
            self.segment(input.start.shard, i, change)?;
        }
        Ok(())
    }

    /// Opening or closing pass: hash the list of peaks.
    pub fn boundary(&mut self, state: State, seq: usize, peaks: &[Digest], opening: bool) {
        let mut row = pass(state, seq);
        row.open = F::from_bool(opening);
        row.close = F::from_bool(!opening);
        row.aux = state.digest.map(F::from_u8);
        let gap = state.leaves.wrapping_sub(state.count);
        row.gap = gap.to_be_bytes().map(F::from_u8);
        row.gap_carry = carries(state.count, gap, 0);
        let message = list(state.count, peaks);
        row.id = self.request(Family::List(padded(&message, Packing::Shifted)));
        row.tail[0] = F::TWO;
        for i in 0..4 {
            row.tail[1 + i] = row.data[2 * i] * F::from_u32(256) + row.data[2 * i + 1];
        }
        let mut pop = 0;
        for p in 0..=64 {
            let mut r = position(row, p, state.count);
            r.pop = F::from_usize(pop);
            r.parity = F::from_usize(pop % 2);
            if opening && p < 8 {
                r.carries = bits(r.gap[p]);
            }
            if p == 64 {
                r.finish = F::ONE;
                r.odd_end = r.parity;
                r.odd_length = r.pop * r.parity;
            } else if r.bit == F::ONE {
                r.take = F::ONE;
                r.closing_take = r.close;
                let peak = peaks.get(pop).copied().unwrap_or_default();
                pop += 1;
                r.slot = limbs(peak);
                r.low_left = F::from_u8(peak[23]);
                row.tail[0] = r.low_left;
                row.tail[1..].copy_from_slice(&r.slot[12..]);
            }
            self.rows.push(r);
        }
    }

    /// One pass for a change: hash the entry and add it to the peaks.
    pub fn change(
        &mut self,
        old: State,
        seq: usize,
        peaks: &mut Vec<Digest>,
        change: &Change,
    ) -> State {
        let (e, n) = (change.entry, change.statement.n);
        let mut state = State {
            shard: e.shard,
            count: old.count.wrapping_add(1),
            round: e.round,
            time: e.time,
            root: e.root,
            leaves: old.leaves.wrapping_add(n.into()),
            digest: [0; 32],
        };
        let mut row = pass(state, seq);
        row.change = F::ONE;
        let rounds = e.round.wrapping_sub(old.round).wrapping_sub(1);
        let elapsed = e.time.wrapping_sub(old.time);
        row.aux[..8].copy_from_slice(&rounds.to_be_bytes().map(F::from_u8));
        row.aux[8..16].copy_from_slice(&elapsed.to_be_bytes().map(F::from_u8));

        let mut message = vec![0];
        message.extend(e.encode());
        let mut acc = sha(&message);
        let mut head = position(row, 0, state.count);
        head.head = F::ONE;
        head.id = self.request(two(&message, Packing::Aligned));
        head.n = F::from_u32(n);
        head.n_inv = inverse(head.n);
        head.time_inv = inverse(sum(&row.data[20..22]));
        let difference = |(&a, b)| (F::from_u8(a) - F::from_u8(b)).square();
        head.diff_inv = inverse(old.root.iter().zip(e.root).map(difference).sum());
        let sums = [
            carries(old.count, 0, 1),
            carries(old.round, rounds, 1),
            carries(old.time, elapsed, 0),
            carries(old.leaves, 0, n.into()),
        ];
        head.carries.copy_from_slice(sums.as_flattened());

        let mut live = true;
        let mut unchanged = peaks.len();
        for p in 0..=64 {
            let mut r = if p == 0 {
                head
            } else {
                position(row, p, state.count)
            };
            r.live = F::from_bool(live);
            if live && p < 64 {
                r.acc = limbs(acc);
                if r.bit == F::ZERO {
                    let left = peaks.pop().unwrap_or_default();
                    r.slot = limbs(left);
                    r.low_left = F::from_u8(left[31]);
                    r.low_right = F::from_u8(acc[31]);
                    let message = [&[1], &left[..], &acc].concat();
                    r.mid = self.request(two(&message, Packing::Shifted));
                    acc = sha(&message);
                } else {
                    live = false;
                    r.slot = r.acc;
                    unchanged = peaks.len();
                    peaks.push(acc);
                }
            } else if r.bit == F::ONE {
                unchanged = unchanged.saturating_sub(1);
                r.slot = limbs(peaks.get(unchanged).copied().unwrap_or_default());
            }
            self.rows.push(r);
        }
        state.digest = sha(&list(state.count, peaks));
        state
    }

    /// The tree tape of one change.
    pub fn segment(&mut self, shard: Shard, seq: usize, change: &Change) -> Result<(), Error> {
        let len = change.env.ops.len();
        let height = len.next_power_of_two();
        let tape = change
            .env
            .trace(change.statement, height, true)
            .map_err(|e| match e {
                native::Error::Allocation => Error::Internal,
                _ => Error::Envelope,
            })?;
        let offset = self.families.len() as u32;
        let families = tape.families.iter().map(|f| family(&f.message));
        self.families.extend(families);

        let id = shard.as_bytes();
        let depth = 8 * id.len() - 1 - id[id.len() - 1].trailing_zeros() as usize;
        let mut tag = [0; 32];
        let take = id.len().min(32);
        tag[..take].copy_from_slice(&id[..take]);
        let tau = change.statement.tau as u32;
        let mut cells = [0; tree_air::WIDTH];
        cells[SEQ] = seq as u32;
        cells[TIME..TAG].copy_from_slice(&[tau >> 24, tau >> 8 & 0xffff, tau & 255]);
        cells[TAG..J].copy_from_slice(&native::limbs(tag));
        cells[J + depth / 16] = 1;
        if depth < 256 {
            cells[I + depth % 16] = 1;
        }

        let base = self.tree.len() as u32;
        for (i, mut row) in tape.rows.into_iter().skip(height - len).enumerate() {
            row.idx += base;
            row.ss += base;
            if row.kn == 1 {
                row.lss += base;
            }
            if row.kl == 1 && depth < 256 {
                row.lb = std::array::from_fn(|i| row.reg[depth / 16] >> (15 - i) & 1);
            }
            for id in [&mut row.mido, &mut row.midn] {
                if *id != 0 {
                    *id += offset;
                }
            }
            for (cell, value) in cells.iter_mut().zip(row.cells()) {
                *cell = value;
            }
            cells[END] = u32::from(i + 1 == len);
            self.tree.push(cells);
        }
        Ok(())
    }

    /// The first of `shapes` that fits, with the place of every message.
    fn place(&self, shapes: &[Shape]) -> Result<(Shape, Vec<Instance>, Vec<u32>), Error> {
        let used = self.rows.len().max(self.tree.len());
        shapes
            .iter()
            .filter(|shape| used <= 1 << shape.0)
            .find_map(|&shape| {
                let (instances, mids) = hash_air::pack(&self.families, 1 << shape.0, shape.1)?;
                Some((shape, instances, mids))
            })
            .ok_or(Error::Capacity)
    }

    #[cfg(test)]
    pub fn assemble(self, start: State, end: State) -> Result<Filled, Error> {
        self.assemble_in(&SHAPES, start, end)
    }

    /// Choose the first of `shapes` that fits, number the messages and pad.
    pub fn assemble_in(self, shapes: &[Shape], start: State, end: State) -> Result<Filled, Error> {
        let public = public_values(start, end)?.to_vec();
        let (shape, instances, mids) = self.place(shapes)?;
        let height = 1 << shape.0;
        let number = |id: u32| {
            if id == 0 { 0 } else { mids[id as usize - 1] }
        };

        let mut history = Vec::with_capacity(WIDTH * height);
        for mut r in self.rows {
            for id in [&mut r.mid, &mut r.id] {
                *id = F::from_u32(number(id.as_canonical_u32()));
            }
            r.append(&mut history);
        }
        history.resize(WIDTH * height, F::ZERO);

        // The tapes end at the last row. Time and shard also fill the rows above.
        let mut tree = Vec::with_capacity(tree_air::WIDTH * height);
        let mut blank = [0; tree_air::WIDTH];
        if let Some(first) = self.tree.first() {
            blank[TIME..].copy_from_slice(&first[TIME..]);
        }
        for _ in self.tree.len()..height {
            tree.extend(blank.map(F::from_u32));
        }
        for mut cells in self.tree {
            for id in [tree_air::MIDN, tree_air::MIDO] {
                cells[id] = number(cells[id]);
            }
            tree.extend(cells.map(F::from_u32));
        }

        let mut tables = vec![
            RowMajorMatrix::new(history, WIDTH),
            RowMajorMatrix::new(tree, tree_air::WIDTH),
        ];
        tables.par_extend(
            instances
                .par_iter()
                .map(|instance| hash_air::fill(instance, &self.families)),
        );
        let mut all = vec![public, vec![]];
        all.extend((0..shape.1).map(|i| vec![F::from_u32(hash_air::base(i))]));
        Ok(Filled {
            public: all,
            tables,
            shape,
        })
    }
}
