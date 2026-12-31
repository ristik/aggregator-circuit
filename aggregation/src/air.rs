use crate::columns::*;
use crate::hash_air::HASH;
use crate::tree_air::CHANGE;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};

pub struct History;
impl<F> BaseAir<F> for History {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        crate::PUBLIC_WIDTH
    }
}
impl<B: InteractionBuilder> Air<B> for History {
    fn eval(&self, b: &mut B) {
        evaluate(b);
    }
}

fn sum<B: AirBuilder>(x: &[B::Var]) -> B::Expr {
    x.iter().map(|&v| v.into()).sum()
}
fn be<B: AirBuilder>(x: &[B::Var]) -> B::Expr {
    x.iter()
        .fold(B::Expr::ZERO, |a, &v| a * B::F::from_u32(256) + v)
}
fn bits<B: AirBuilder>(x: &[B::Var]) -> B::Expr {
    x.iter()
        .enumerate()
        .map(|(i, &v)| v * B::F::from_u32(1 << i))
        .sum()
}
fn words<B: AirBuilder>(x: &[B::Var]) -> Vec<B::Expr> {
    x.as_chunks::<2>().0.iter().map(|p| be::<B>(p)).collect()
}
fn add<B: AirBuilder>(
    b: &mut B,
    gate: B::Expr,
    x: &[B::Var],
    y: Option<&[B::Var]>,
    z: &[B::Var],
    extra: B::Expr,
    carry: &[B::Var],
) {
    // 24 + 24 + 16 bits. Largest side is below 2^26 even with n.
    let mut c = extra;
    for (i, (a, e)) in [(5, 8), (2, 5), (0, 2)].into_iter().enumerate() {
        let next = if i < 2 {
            carry[i].into()
        } else {
            B::Expr::ZERO
        };
        let mut eq = be::<B>(&x[a..e]) + c - be::<B>(&z[a..e]);
        if let Some(y) = y {
            eq += be::<B>(&y[a..e]);
        }
        b.assert_zero(gate.clone() * (eq - next.clone() * B::F::from_u32(1 << 24)));
        c = next;
    }
}

fn evaluate<B: InteractionBuilder>(b: &mut B) {
    let w = b.main();
    let r = Row::read(w.current_slice());
    let s = Row::read(w.next_slice());
    let one = B::Expr::ONE;
    let active = r.open + r.change + r.close;
    let next = s.open + s.change + s.close;
    let terminal = r.pos[64];
    let border = r.open + r.close;
    b.assert_bools([r.open, r.change, r.close]);
    b.assert_bool(active.clone());
    b.assert_bools(r.pos);
    b.assert_eq(sum::<B>(&r.pos), active.clone());
    b.assert_eq(r.head, r.change * r.pos[0]);
    b.assert_eq(r.finish, terminal * border.clone());
    let mut first = b.when_first_row();
    first.assert_one(r.open);
    first.assert_one(r.pos[0]);
    first.assert_zero(r.seq);
    first.assert_zero(r.partial);
    first.assert_zero(r.live);
    b.when_last_row()
        .assert_eq(active.clone(), terminal * r.close);
    let mut t = b.when_transition();
    for i in 0..64 {
        t.assert_eq(s.pos[i + 1], r.pos[i]);
    }
    t.assert_eq(s.pos[0], terminal * (one.clone() - r.close));
    t.assert_eq(s.open, r.open * (one.clone() - terminal));
    t.assert_zero((one.clone() - terminal) * (s.change - r.change));
    t.assert_zero(r.open * terminal * (one.clone() - s.change));
    t.assert_eq(s.seq, next.clone() * r.seq + s.head);
    for i in 0..33 {
        t.assert_zero(next.clone() * (r.shard[i] - s.shard[i]));
    }
    for i in 0..64 {
        t.assert_zero((next.clone() - s.head) * (s.data[i] - r.data[i]));
    }
    let inside = active.clone() - terminal;
    for i in 0..32 {
        t.assert_zero(inside.clone() * (s.aux[i] - r.aux[i]));
    }
    for i in 0..8 {
        t.assert_zero(inside.clone() * (s.gap[i] - r.gap[i]));
    }
    let public = b.public_values().to_vec();
    let mut bytes = r.shard.to_vec();
    bytes.extend(r.data);
    bytes.extend(r.aux);
    for (i, chunk) in bytes.as_chunks::<3>().0.iter().enumerate() {
        b.when_first_row().assert_eq(be::<B>(chunk), public[i]);
    }
    for (i, chunk) in bytes[33..].as_chunks::<3>().0.iter().enumerate() {
        b.assert_zero(r.close * terminal * (be::<B>(chunk) - public[43 + i].into()));
    }

    // One byte in each of two lanes per row (including y on the terminal).
    b.assert_bools(r.xbits);
    b.assert_bools(r.ybits);
    b.assert_bools(r.carries);
    b.assert_bools(r.gap_carry);
    let x = (0..64).map(|i| r.pos[i] * r.data[i]).sum::<B::Expr>();
    let y = r
        .shard
        .iter()
        .chain(&r.aux)
        .enumerate()
        .map(|(i, &v)| r.pos[i] * v)
        .sum::<B::Expr>();
    b.assert_eq(x, bits::<B>(&r.xbits));
    b.assert_eq(y, bits::<B>(&r.ybits));
    let g = (0..8).map(|i| r.pos[i] * r.gap[i]).sum::<B::Expr>();
    b.assert_zero(r.open * (g - bits::<B>(&r.carries)));

    // State canonicality and the initial checkpoint. The parent pins the
    // authorized genesis (including its initial timestamp) or the prior span.
    let root = sum::<B>(&r.data[24..56]);
    let count = sum::<B>(&r.data[..8]);
    let round = sum::<B>(&r.data[8..16]);
    b.assert_bool(r.present);
    b.assert_eq(root.clone() * r.root_inv, r.present);
    b.assert_zero((one.clone() - r.present) * root);
    b.assert_eq(count.clone() * r.count_inv, r.present);
    b.assert_zero((one.clone() - r.present) * count);
    b.assert_eq(round.clone() * r.round_inv, r.present);
    b.assert_zero((one.clone() - r.present) * (round + sum::<B>(&r.data[56..])));
    add::<B>(
        b,
        r.open * r.pos[0],
        &r.data,
        Some(&r.gap),
        &r.data[56..],
        B::Expr::ZERO,
        &r.gap_carry,
    );
    b.assert_zero(r.head * (r.n * r.n_inv - one.clone()));
    b.assert_zero(r.head * sum::<B>(&r.data[16..20]));
    b.assert_zero(r.head * (sum::<B>(&r.data[20..22]) * r.time_inv - one.clone()));
    let diff = (24..56)
        .map(|i| (r.data[i] - s.data[i]).square())
        .sum::<B::Expr>();
    b.assert_eq(diff * s.diff_inv, s.head);
    add::<B>(
        b,
        s.head.into(),
        &r.data,
        None,
        &s.data,
        one.clone(),
        &s.carries,
    );
    add::<B>(
        b,
        s.head.into(),
        &r.data[8..],
        Some(&s.aux),
        &s.data[8..],
        one.clone(),
        &s.carries[2..],
    );
    add::<B>(
        b,
        s.head.into(),
        &r.data[16..],
        Some(&s.aux[8..]),
        &s.data[16..],
        B::Expr::ZERO,
        &s.carries[4..],
    );
    add::<B>(
        b,
        s.head.into(),
        &r.data[56..],
        None,
        &s.data[56..],
        s.n.into(),
        &s.carries[6..],
    );

    let mut link = vec![r.seq.into(), s.n.into(), r.present.into()];
    link.extend(words::<B>(&r.data[24..56]));
    link.extend(words::<B>(&s.data[24..56]));
    link.extend([
        s.data[20].into(),
        be::<B>(&s.data[21..23]),
        s.data[23].into(),
    ]);
    link.extend(words::<B>(&s.shard));
    link.push(s.shard[32].into());
    b.push_interaction(CHANGE, link, Count::bounded(-B::Expr::from(s.head), 1));
    entry(b, &r, &s);
    peaks(b, &r, &s);
    commitment(b, &r, &s);
}

fn hash<B: InteractionBuilder>(
    b: &mut B,
    weight: B::Expr,
    mid: B::Var,
    index: B::Expr,
    fields: Vec<B::Expr>,
) {
    assert_eq!(fields.len(), 17);
    b.push_interaction(
        HASH,
        [mid.into(), index].into_iter().chain(fields),
        Count::bounded(weight, 1),
    );
}
fn digest<B: InteractionBuilder>(
    b: &mut B,
    weight: B::Expr,
    id: B::Var,
    index: B::Expr,
    mut fields: Vec<B::Expr>,
) {
    fields.push(B::Expr::ZERO);
    hash(b, weight, id, index, fields);
}
fn entry<B: InteractionBuilder>(b: &mut B, r: &Row<B::Var>, s: &Row<B::Var>) {
    // 00 || shard || round || previous || root || time
    let mut bytes = vec![B::Expr::ZERO];
    for x in [
        &s.shard[..],
        &s.data[8..16],
        &r.data[24..56],
        &s.data[24..56],
        &s.data[16..24],
    ] {
        bytes.extend(x.iter().copied().map(Into::into));
    }
    bytes.push(B::Expr::from_u32(128));
    bytes.resize(126, B::Expr::ZERO);
    bytes.extend([B::Expr::from_u32(3), B::Expr::from_u32(0x90)]);
    for (i, chunk) in bytes.as_chunks::<32>().0.iter().enumerate() {
        let fields = chunk
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| pair[0].clone() * B::F::from_u32(256) + pair[1].clone())
            .collect();
        digest(
            b,
            s.head.into(),
            s.id,
            B::Expr::from_usize([0, 1, 3, 4][i]),
            fields,
        );
    }
    digest(
        b,
        s.head.into(),
        s.id,
        B::Expr::from_u32(5),
        s.acc.map(Into::into).to_vec(),
    );
}

fn peaks<B: InteractionBuilder>(b: &mut B, r: &Row<B::Var>, s: &Row<B::Var>) {
    let one = B::Expr::ONE;
    b.assert_bools([r.bit, r.live]);
    b.assert_eq(r.take, r.bit * (r.open + r.close));
    b.assert_eq(r.closing_take, r.bit * r.close);
    b.assert_zero(r.bit * (one.clone() - sum::<B>(&r.pos[..64])));
    let power = |reverse: bool| {
        (0..64)
            .map(|i| r.pos[i] * B::F::from_u32(1 << if reverse { 7 - i % 8 } else { i % 8 }))
            .sum::<B::Expr>()
    };
    let part = r.partial + r.take * power(true) + (r.bit - r.take) * power(false);
    let mut end = B::Expr::ZERO;
    for i in 0..8 {
        let p = r.pos[i * 8 + 7];
        end += p.into();
        let byte = r.data[i] + r.change * (r.data[7 - i] - r.data[i]);
        b.assert_zero(p * (part.clone() - byte));
    }
    b.when_transition()
        .assert_eq(s.partial, (one.clone() - end) * part);
    b.assert_zero(r.live * r.pos[64]);
    // On the cyclic edge the first row is an opening with live=head=0.
    // The following live column already encodes the current merge flag.
    let merge = s.live - s.head;
    b.assert_eq(merge.clone(), r.live * (one.clone() - r.bit));
    for i in 0..16 {
        b.assert_zero((r.live - merge.clone()) * (r.slot[i] - r.acc[i]));
    }
    let level = (0..64)
        .map(|i| r.pos[i] * B::F::from_usize(i))
        .sum::<B::Expr>();
    let descending = B::Expr::from_u32(63) * sum::<B>(&r.pos[..64]) - level.clone();
    b.assert_eq(r.level, level * r.change + descending * (r.open + r.close));
    let tuple = |seq: B::Expr, l: B::Expr| {
        let mut v = vec![seq, l];
        v.extend(r.slot.map(Into::into));
        v
    };
    let post = r.bit - r.take;
    let pre = post.clone() + merge.double() - r.live;
    b.push_local_interaction([
        (
            tuple(r.seq.into(), r.level.into()),
            Count::bounded(r.bit - r.closing_take - r.closing_take, 1),
        ),
        (
            tuple(r.seq - B::F::ONE, r.level.into()),
            Count::bounded(-pre, 1),
        ),
    ]);

    // 01 || left || right, shifted SHA packing.
    let mut first = vec![one];
    first.extend(r.slot[..15].iter().copied().map(Into::into));
    first.push((r.slot[15] - r.low_left) * B::F::ONE.div_2exp_u64(8));
    let mut second = vec![r.low_left.into()];
    second.extend(r.acc[..15].iter().copied().map(Into::into));
    second.push((r.acc[15] - r.low_right) * B::F::ONE.div_2exp_u64(8));
    let mut third = vec![B::Expr::ZERO; 17];
    third[0] = r.low_right.into();
    third[1] = B::Expr::from_u32(0x8000);
    let mut fourth = vec![B::Expr::ZERO; 17];
    fourth[15] = B::Expr::TWO;
    fourth[16] = B::Expr::from_u32(8);
    for (i, v) in [(9, first), (10, second), (12, third), (13, fourth)] {
        hash(b, merge.clone(), r.mid, B::Expr::from_u32(i), v);
    }
    digest(
        b,
        merge.clone(),
        r.mid,
        B::Expr::from_u32(5),
        s.acc.map(Into::into).to_vec(),
    );
}

fn commitment<B: InteractionBuilder>(b: &mut B, r: &Row<B::Var>, s: &Row<B::Var>) {
    let start = r.pos[0] * (r.open + r.close);
    let keep = r.open + r.close - r.finish;
    let start_words = std::iter::once(B::Expr::TWO).chain(words::<B>(&r.data[..8]));
    for (i, word) in start_words.enumerate() {
        b.assert_zero(start.clone() * (r.tail[i] - word));
    }
    b.assert_zero(start.clone() * r.pop);
    b.assert_zero(start * r.parity);
    b.assert_bool(r.parity);
    let mut t = b.when_transition();
    t.assert_zero(keep.clone() * (r.id - s.id));
    t.assert_zero(keep.clone() * (s.pop - r.pop - r.take));
    t.assert_zero(keep.clone() * (s.parity - r.parity - r.take + (r.parity * r.take).double()));
    for (i, v) in [r.low_left, r.slot[12], r.slot[13], r.slot[14], r.slot[15]]
        .into_iter()
        .enumerate()
    {
        t.assert_zero(keep.clone() * (s.tail[i] - r.tail[i]) - r.take * (v - r.tail[i]));
    }
    b.assert_eq(r.odd_end, r.parity * r.finish);
    b.assert_eq(r.odd_length, r.odd_end * r.pop);
    let block = (r.pop - r.parity) * B::F::ONE.div_2exp_u64(1) * B::F::from_u32(3);
    let idx = block.clone() + B::Expr::from_u32(29) + r.parity;
    let mut half = r.tail.map(Into::into).to_vec();
    half.extend(r.slot[..11].iter().copied().map(Into::into));
    half.push((r.slot[11] - r.low_left) * B::F::ONE.div_2exp_u64(8));
    hash(b, r.take.into(), r.id, idx.clone(), half);
    // The length bytes of (9+32*pop)*8 are pop,72.
    let mut pad = r.tail.map(Into::into).to_vec();
    pad.push(B::Expr::from_u32(0x8000));
    pad.resize(15, B::Expr::ZERO);
    pad.extend([r.odd_length.into(), r.odd_end * B::F::from_u32(72)]);
    hash(b, r.finish.into(), r.id, idx.clone(), pad);
    let mut last = vec![B::Expr::ZERO; 15];
    last.extend([r.pop.into(), B::Expr::from_u32(72)]);
    hash(b, r.finish - r.odd_end, r.id, idx + B::Expr::ONE, last);
    digest(
        b,
        r.finish.into(),
        r.id,
        block + B::Expr::from_u32(22),
        words::<B>(&r.aux),
    );
}
