#![forbid(unsafe_code)]

mod bus;
pub use bus::{HASH, TREE};

use native::{Error, PUBLIC_WIDTH, Row, Statement, Trace, WIDTH};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;

pub struct TreeAir;

pub fn public_values(statement: Statement) -> Result<[BabyBear; PUBLIC_WIDTH], Error> {
    Ok(statement.public_values()?.map(BabyBear::from_u32))
}

pub fn matrix(trace: &Trace) -> RowMajorMatrix<BabyBear> {
    padded_matrix(trace.rows.iter().cloned(), trace.rows.len())
}

/// Keep the root at the last row. Allocate the zero prefix in the destination
/// so we only have to convert the original trace to field elements.
pub fn padded_matrix(
    rows: impl ExactSizeIterator<Item = Row<u32>>,
    height: usize,
) -> RowMajorMatrix<BabyBear> {
    assert!(height >= rows.len());
    let mut values = BabyBear::zero_vec(height * WIDTH);
    let offset = (height - rows.len()) * WIDTH;
    let dest = values[offset..].as_chunks_mut::<WIDTH>().0;
    for (dst, src) in dest.iter_mut().zip(rows) {
        for (cell, value) in dst.iter_mut().zip(src.cells()) {
            *cell = BabyBear::from_u32(value);
        }
    }
    RowMajorMatrix::new(values, WIDTH)
}

impl<F> BaseAir<F> for TreeAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        PUBLIC_WIDTH
    }
}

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

impl<B: InteractionBuilder> Air<B> for TreeAir {
    fn eval(&self, b: &mut B) {
        let window = b.main();
        let r = Row::from_slice(window.current_slice()).expect("Tree width");
        let s = Row::from_slice(window.next_slice()).expect("Tree width");
        let pv: [B::PublicVar; PUBLIC_WIDTH] =
            b.public_values().try_into().expect("Tree public width");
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
        // T15
        let mut last = b.when_last_row();
        last.assert_one(re.clone());
        last.assert_zero(r.lc);
        last.assert_zero(r.ss);
        last.assert_eq(r.cnt, pv[36]);
        last.assert_eq(r.ho, one.clone() - pv[16].into());
        for i in 0..16 {
            last.assert_eq(r.h0[i], pv[i]);
        }
        for i in 0..16 {
            last.assert_eq(r.h1[i], pv[17 + i]);
        }

        let mut pair = b.when_transition();
        // T16
        pair.assert_zero(re.clone() * (one.clone() - real::<B>(&s)));
        // T17
        pair.assert_eq(s.idx, re.clone() * (r.idx + one.clone()));
        pair.assert_eq(s.cnt, r.cnt + s.kl);
        // T18
        pair.assert_zero(re.clone() * (r.lc + s.kn - one.clone()));
        pair.assert_zero(s.kn * (one.clone() - re.clone()));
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

        bus::send(b, &r, &s, &pv, re - r.ks, d);
    }
}
