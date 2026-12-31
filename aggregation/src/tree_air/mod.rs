//! Tree tapes of all changes, one segment per change. T1-T14 and T19-T21 are the
//! rules of revision 1. `segment` replaces its rules for the single tape.
mod bus;

use native::{Row, WIDTH as TAPE};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};

fn real<B: AirBuilder>(r: &Row<B::Var>) -> B::Expr {
    r.kn + r.ks + r.ko + r.kv + r.kl
}

fn depth<B: AirBuilder>(r: &Row<B::Var>) -> B::Expr {
    let mut d = (r.kl + r.kv) * B::F::from_u32(256);
    for i in 0..16 {
        d += r.oj[i] * B::F::from_usize(16 * i) + r.oi[i] * B::F::from_usize(i);
    }
    d
}

fn sum<B: AirBuilder>(cells: &[B::Var]) -> B::Expr {
    cells.iter().copied().map(Into::into).sum()
}

fn select<B: AirBuilder>(flags: &[B::Var; 16], limbs: &[B::Var; 16]) -> B::Expr {
    (0..16).map(|i| flags[i] * limbs[i]).sum()
}

fn limb<B: AirBuilder>(bits: &[B::Var; 16]) -> B::Expr {
    (0..16)
        .map(|i| bits[i] * B::F::from_u32(1 << (15 - i)))
        .sum()
}

fn prefix<B: AirBuilder>(oi: &[B::Var; 16], bits: &[B::Var; 16]) -> B::Expr {
    (0..16)
        .map(|i| sum::<B>(&oi[i + 1..]) * bits[i] * B::F::from_u32(1 << (15 - i)))
        .sum()
}

fn delta<B: AirBuilder>(bits: &[B::Var; 8]) -> B::Expr {
    (0..8).map(|i| bits[i] * B::F::from_u32(1 << i)).sum()
}

pub const CHANGE: &str = "CHANGE";
/// Columns after the tape: last row of a segment, change number, reference time,
/// shard bytes 0..32 as limbs, and the limb and bit where the shard ID ends.
pub const END: usize = TAPE;
pub const SEQ: usize = END + 1;
pub const TIME: usize = SEQ + 1;
pub const TAG: usize = TIME + 3;
pub const J: usize = TAG + 16;
pub const I: usize = J + 17;
pub const WIDTH: usize = I + 16;
/// Message numbers within the tape.
pub const MIDN: usize = 16;
pub const MIDO: usize = 17;

pub struct TreeAir;

impl<F> BaseAir<F> for TreeAir {
    fn width(&self) -> usize {
        WIDTH
    }
}

impl<B: InteractionBuilder> Air<B> for TreeAir {
    fn eval(&self, b: &mut B) {
        let window = b.main();
        let r = Row::from_slice(&window.current_slice()[..TAPE]).expect("Tree width");
        let s = Row::from_slice(&window.next_slice()[..TAPE]).expect("Tree width");
        let one = B::Expr::ONE;
        let re = real::<B>(&r);
        let old = r.ks + r.ko + r.kv;
        let d = depth::<B>(&r);
        let reg = select::<B>(&r.oj, &r.reg);

        // T1
        b.assert_bools([
            r.kn, r.ks, r.ko, r.kv, r.kl, r.lc, r.ho, r.lho, r.rho, r.ladv, r.radv, r.ob, r.share,
        ]);
        for bits in [r.oj, r.oi, r.lb, r.rb] {
            b.assert_bools(bits);
        }
        b.assert_bools(r.ldb);
        b.assert_bools(r.rdb);
        b.assert_bool(re.clone());
        // T2
        b.assert_zero((one.clone() - re.clone()) * r.lc);
        for f in [r.lho, r.rho, r.ladv, r.radv] {
            b.assert_zero((one.clone() - r.kn) * f);
        }
        // T3
        b.assert_eq(sum::<B>(&r.oj), r.kn + r.ko);
        b.assert_eq(sum::<B>(&r.oi), r.kn + r.ko);
        // T4
        b.assert_zero((re.clone() - r.kn) * (r.ss - r.idx));
        b.assert_zero(r.kn * (r.ss - r.lss));
        // T5
        for h in r.h0 {
            b.assert_zero((one.clone() - r.ho) * h);
        }
        // T6
        b.assert_zero(old.clone() * (one.clone() - r.ho));
        for i in 0..16 {
            b.assert_zero(old.clone() * (r.h0[i] - r.h1[i]));
        }
        b.assert_zero(r.kl * r.ho);
        // T7
        b.assert_eq(r.ob, r.lho * r.rho);
        b.assert_zero(r.kn * (r.ho - r.lho - r.rho + r.ob));
        // T8
        for i in 0..16 {
            b.assert_zero((r.lho - r.ob) * (r.h0[i] - r.lh0[i]));
        }
        // T9
        for i in 0..16 {
            b.assert_zero(sum::<B>(&r.oj[..i]) * r.reg[i]);
        }
        // T10
        let left = limb::<B>(&r.lb);
        let left_prefix = prefix::<B>(&r.oi, &r.lb);
        b.assert_zero(r.ko * (reg.clone() - left.clone()));
        b.assert_zero(r.ko * (left.clone() - left_prefix.clone()));
        // T11
        for i in 0..16 {
            b.assert_zero(r.ladv * sum::<B>(&r.oj[i + 1..]) * (r.lreg[i] - r.reg[i]));
        }
        b.assert_zero(r.ladv * (select::<B>(&r.oj, &r.lreg) - left));
        b.assert_zero(r.ladv * (reg - left_prefix));
        b.assert_zero(r.ladv * select::<B>(&r.oi, &r.lb));
        b.assert_zero(r.ladv * (r.ldep - d.clone() - one.clone() - delta::<B>(&r.ldb)));
        // T12
        b.assert_zero(r.kn * (one.clone() - r.ladv) * (one.clone() - r.radv));
        b.assert_zero(r.kn * (one.clone() - r.ob) * (one.clone() - r.ladv));
        b.assert_zero(r.kn * (one.clone() - r.ob) * (one.clone() - r.radv));
        // T13
        b.assert_zero(r.share * (one.clone() - r.ob));
        b.assert_zero(r.share * (r.mido - r.midn));
        for i in 0..15 {
            b.assert_zero(r.share * (r.lh0[i] - r.lh1[i]));
        }
        // T14
        let mut first = b.when_first_row();
        first.assert_zero(r.kn);
        first.assert_zero(r.idx);
        first.assert_eq(r.cnt, r.kl);
        let time = segment::<B>(b, &r, &s, window.current_slice(), window.next_slice());
        let mut pair = b.when_transition();
        // T19
        pair.assert_zero(s.kn * (s.rho - r.ho));
        pair.assert_zero(s.kn * (s.radv - (re.clone() - r.ks)));
        for i in 0..16 {
            pair.assert_zero(s.kn * (s.rh1[i] - r.h1[i]));
        }
        // T20
        for i in 0..16 {
            pair.assert_zero((s.rho - s.ob) * (s.h0[i] - r.h0[i]));
        }
        // T21
        for i in 0..16 {
            pair.assert_zero(s.radv * sum::<B>(&s.oj[i + 1..]) * (r.reg[i] - s.reg[i]));
        }
        pair.assert_zero(s.radv * (select::<B>(&s.oj, &r.reg) - limb::<B>(&s.rb)));
        pair.assert_zero(s.radv * (select::<B>(&s.oj, &s.reg) - prefix::<B>(&s.oi, &s.rb)));
        pair.assert_zero(s.radv * (select::<B>(&s.oi, &s.rb) - one.clone()));
        pair.assert_zero(s.radv * (d.clone() - depth::<B>(&s) - one - delta::<B>(&s.rdb)));

        bus::send(b, &r, &s, time, re - r.ks, d);
    }
}

/// Every segment is one complete tree in its own rows. Its last row is never
/// offered to the stack lookup, and a later row whose operands crossed the
/// boundary would have to look for exactly that row.
fn segment<B: InteractionBuilder>(
    b: &mut B,
    r: &Row<B::Var>,
    s: &Row<B::Var>,
    x: &[B::Var],
    y: &[B::Var],
) -> [B::Expr; 3] {
    let end = x[END];
    let one = B::Expr::ONE;
    let re = real::<B>(r);
    b.assert_bool(end);
    b.assert_zero(end * (one.clone() - re.clone()));
    b.assert_zero(end * r.lc);
    b.when_first_row().assert_zero(x[SEQ]);
    b.when_last_row().assert_one(end);
    let mut t = b.when_transition();
    t.assert_zero(re.clone() * (one.clone() - real::<B>(s)));
    t.assert_eq(s.idx, re.clone() * (r.idx + one.clone()));
    t.assert_eq(s.cnt, (one.clone() - end) * r.cnt + s.kl);
    t.assert_eq(y[SEQ], x[SEQ] + end);
    t.assert_eq(r.lc + s.kn, re - end);
    for i in TIME..TAG {
        t.assert_zero((one.clone() - end) * (x[i] - y[i]));
    }
    for i in TAG..WIDTH {
        t.assert_eq(x[i], y[i]);
    }
    // Every inserted key lies under the shard: equal limbs before the end bit's
    // limb, equal bits before it in that limb, and zeros after it in the tag.
    let j = &x[J..I];
    let bits: [B::Var; 16] = x[I..].try_into().unwrap();
    let tag = &x[TAG..J];
    b.assert_bools(bits);
    for &flag in j {
        b.assert_bool(flag);
    }
    b.assert_one(sum::<B>(j));
    b.assert_eq(sum::<B>(&bits) + j[16], one);
    for i in 0..16 {
        if i > 0 {
            b.assert_zero(sum::<B>(&j[..i]) * tag[i]);
        }
        b.assert_zero(r.kl * sum::<B>(&j[i + 1..]) * (r.reg[i] - tag[i]));
    }
    let chosen = |words: &[B::Var]| (0..16).map(|i| j[i] * words[i]).sum::<B::Expr>();
    b.assert_zero(r.kl * (chosen(&r.reg) - limb::<B>(&r.lb)));
    b.assert_zero(r.kl * (chosen(tag) - prefix::<B>(&bits, &r.lb) - limb::<B>(&bits)));
    let time: [B::Expr; 3] = std::array::from_fn(|i| x[TIME + i].into());
    let mut tuple = vec![x[SEQ].into(), r.cnt.into(), r.ho.into()];
    tuple.extend(r.h0.map(Into::into));
    tuple.extend(r.h1.map(Into::into));
    tuple.extend(time.clone());
    tuple.extend(tag.iter().copied().map(Into::into));
    tuple.push(j[16] * B::F::from_u32(128));
    b.push_interaction(CHANGE, tuple, Count::bounded(end.into(), 1));
    time
}
