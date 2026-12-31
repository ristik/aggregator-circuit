use super::HASH;
use super::columns::*;
use super::sha::{IV, K};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};

#[derive(Clone, Copy, Debug)]
pub struct HashAir;

impl<F> BaseAir<F> for HashAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        1
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

type Bits<V> = [V; 32];

fn word<V: Copy>(row: &[V], base: usize, k: usize) -> Bits<V> {
    core::array::from_fn(|b| row[base + 32 * k + b])
}

/// Word `back` slots before slot `k` of the next row.
fn back<V: Copy>(l: &[V], n: &[V], base: usize, k: usize, back: usize) -> Bits<V> {
    if k >= back {
        word(n, base, k - back)
    } else {
        word(l, base, 4 + k - back)
    }
}

/// Low and high 16-bit halves of a word given as bit expressions.
fn halves<AB: AirBuilder, X: Clone + Into<AB::Expr>>(bits: &[X; 32]) -> (AB::Expr, AB::Expr) {
    let mut lo = AB::Expr::ZERO;
    let mut hi = AB::Expr::ZERO;
    for b in 0..16 {
        // Keep weights in the base field even at an extension-field opening.
        let weight = AB::F::from_u32(1 << b);
        lo += bits[b].clone().into() * weight.clone();
        hi += bits[16 + b].clone().into() * weight;
    }
    (lo, hi)
}

/// XOR of three rotations (or two rotations and a shift) of a word, bit by bit.
fn sigma<AB: AirBuilder>(
    x: &Bits<AB::Var>,
    r1: usize,
    r2: usize,
    r3: usize,
    shift: bool,
) -> [AB::Expr; 32] {
    core::array::from_fn(|j| {
        let p = x[(j + r1) % 32];
        let q = x[(j + r2) % 32];
        let u: AB::Expr = p + q - (p * q).double();
        if shift && j + r3 >= 32 {
            u
        } else {
            let z = x[(j + r3) % 32];
            u.clone() + z - (u * z).double()
        }
    })
}

fn ch<AB: AirBuilder>(e: &Bits<AB::Var>, f: &Bits<AB::Var>, g: &Bits<AB::Var>) -> [AB::Expr; 32] {
    core::array::from_fn(|j| e[j] * (f[j] - g[j]) + g[j])
}

fn maj<AB: AirBuilder>(a: &Bits<AB::Var>, b: &Bits<AB::Var>, c: &Bits<AB::Var>) -> [AB::Expr; 32] {
    core::array::from_fn(|j| {
        let ab: AB::Expr = a[j] * b[j];
        ab.clone() + c[j] * (a[j] + b[j] - ab.double())
    })
}

impl<AB: InteractionBuilder> Air<AB> for HashAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let l = main.current_slice();
        let n = main.next_slice();
        let e = |x: AB::Var| -> AB::Expr { x.into() };
        let base: AB::Expr = builder.public_values()[0].into();
        let c16 = AB::F::from_u32(1 << 16);

        // H1
        const { assert!((C - A).is_multiple_of(32)) };
        for &bits in l[A..C].as_chunks::<32>().0 {
            builder.assert_bools(bits);
        }
        for i in [FIV, FIC, FF, PC1, PC2, PA, OUT] {
            builder.assert_bool(l[i]);
        }
        let mut en = AB::Expr::ZERO; // round row
        let mut ens = AB::Expr::ZERO; // schedule row (r >= 4)
        for r in 0..16 {
            builder.assert_bool(l[S + r]);
            en += e(l[S + r]);
            if r >= 4 {
                ens += e(l[S + r]);
            }
        }
        // H2
        let tot = en.clone() + l[FIV] + l[FIC] + l[FF];
        builder.assert_zero(tot.clone() * (tot - AB::Expr::ONE));
        for k in 0..4 {
            for limb in 0..2 {
                // H3
                let ye = e(l[cc(k, 0, limb, 0)]);
                builder
                    .assert_zero(ye.clone() * (ye.clone() - AB::Expr::ONE) * (ye - AB::Expr::TWO));
                builder.assert_bool(l[cc(k, 1, limb, 0)]);
                builder.assert_bool(l[cc(k, 2, limb, 0)]);
                // H4
                for (eq, gate) in [(0, &en), (1, &en), (2, &ens)] {
                    let v = e(l[cc(k, eq, limb, 1)]);
                    builder.assert_zero(gate.clone() * v.clone() * (v - AB::Expr::ONE));
                }
            }
        }
        // The list uses consecutive, unbranched shifted blocks starting at IV.
        builder.assert_bool(l[LONG]);
        builder.assert_zero(e(l[LONG]) * (e(l[PC1]) + l[PC2] + l[PA]));
        builder.assert_zero((AB::Expr::ONE - l[LONG]) * l[STEP]);
        builder.assert_zero(e(l[LONG]) * (AB::Expr::ONE - en.clone() - l[FF]));
        // H5
        builder.assert_zero(e(l[PA]) * (AB::Expr::ONE - l[S] - l[S + 2]));
        builder.assert_zero(e(l[OUT]) * (AB::Expr::ONE - l[FF]));
        builder.assert_zero(e(l[PC1]) * l[PC2]);
        // Pack each A/E word once. Four slots back from the target is
        // the same slot of the current row. These expressions also feed
        // the IV, carry, feed-forward and digest constraints.
        let limbs = |row: &[AB::Var]| {
            [A, E].map(|base| {
                core::array::from_fn::<_, 4, _>(|k| halves::<AB, _>(&word(row, base, k)))
            })
        };
        let cur = limbs(l);
        let next = limbs(n);
        // H6
        for k in 0..4 {
            for (x, slots) in cur.iter().enumerate() {
                let (lo, hi) = slots[k].clone();
                let iv = IV[if x == 0 { 3 - k } else { 7 - k }];
                builder.assert_zero(e(l[FIV]) * (lo.clone() - AB::Expr::from_u32(iv & 0xffff)));
                builder.assert_zero(e(l[FIV]) * (hi.clone() - AB::Expr::from_u32(iv >> 16)));
                // H7
                builder.assert_zero(e(l[FIC]) * (lo - l[hc(k, x, 0)]));
                builder.assert_zero(e(l[FIC]) * (hi - l[hc(k, x, 1)]));
            }
        }

        // H8
        {
            let mut b = builder.when_first_row();
            for &flag in &l[S..S + 16] {
                b.assert_zero(flag);
            }
            b.assert_zero(l[FF]);
            b.assert_zero(l[FIC]);
            b.assert_eq(l[MID], base + l[FIV]);
        }
        // H9
        builder
            .when_last_row()
            .assert_zero(en.clone() + l[FIV] + l[FIC]);

        receive::<AB>(builder, l, n, &cur);
        // H10
        let mut b = builder.when_transition();

        let mut nrest = AB::Expr::ZERO; // next is a round row r >= 1
        for r in 0..16 {
            if r >= 1 {
                nrest += e(n[S + r]);
            }
            if r < 15 {
                b.assert_eq(n[S + r + 1], l[S + r]);
            }
        }
        b.assert_eq(n[FF], l[S + 15]);
        let n0 = e(n[S]);
        b.assert_zero((e(l[FIV]) + l[FIC]) * (AB::Expr::ONE - n0.clone()));
        b.assert_zero(n0.clone() * (AB::Expr::ONE - l[FIV] - l[FIC] - l[FF]));
        b.assert_zero(e(n[FIV]) * (en + l[FIV] + l[FIC]));
        b.assert_zero(e(n[FIC]) * (AB::Expr::ONE - l[FF]));
        b.assert_zero(e(n[FIC]) * (AB::Expr::ONE - l[PC1]));
        b.assert_zero(n0.clone() * l[FF] * (e(l[PC1]) + l[PC2]));
        let inside = nrest + n[FF];
        b.assert_zero(inside.clone() * (n[PC1] - l[PC1]));
        b.assert_zero(inside.clone() * (n[PC2] - l[PC2]));
        b.assert_zero(n0.clone() * l[FF] * (AB::Expr::ONE - n[PC1] + n[PC2] - n[LONG]));
        b.assert_zero(inside.clone() * (n[LONG] - l[LONG]));
        b.assert_zero(inside.clone() * (n[STEP] - l[STEP]));
        b.assert_zero(n0.clone() * l[FF] * (n[LONG] - l[LONG]));
        b.assert_zero(n0.clone() * l[FF] * (n[STEP] - l[STEP] - n[LONG]));
        b.assert_zero(n0.clone() * l[FIV] * n[STEP]);
        // FIC forces PC2 below, which already excludes LONG.
        b.assert_zero(n0.clone() * l[FIC] * (AB::Expr::ONE - n[PC2] + n[PC1]));
        b.assert_zero(n0.clone() * l[FIV] * (e(n[PC1]) + n[PC2]));
        b.assert_eq(e(n[MID]), e(l[MID]) + n[FIV]);

        // H11
        let carry = inside + n[FIC];
        for k in 0..4 {
            for x in 0..2 {
                let (lo, hi) = cur[x][k].clone();
                let (nlo, nhi) = next[x][k].clone();
                b.assert_zero(n0.clone() * (n[hc(k, x, 0)] - lo.clone()));
                b.assert_zero(n0.clone() * (n[hc(k, x, 1)] - hi.clone()));
                b.assert_zero(carry.clone() * (n[hc(k, x, 0)] - l[hc(k, x, 0)]));
                b.assert_zero(carry.clone() * (n[hc(k, x, 1)] - l[hc(k, x, 1)]));
                // feed-forward: carries are bits 4k+2x+limb of w[0] of the F row
                let cl = e(n[W + 4 * k + 2 * x]);
                let chh = e(n[W + 4 * k + 2 * x + 1]);
                b.assert_zero(e(n[FF]) * (nlo - n[hc(k, x, 0)] - lo + cl.clone() * c16.clone()));
                b.assert_zero(e(n[FF]) * (nhi - n[hc(k, x, 1)] - hi - cl + chh * c16.clone()));
            }
        }

        // rounds and schedule; the target words are in the next row
        for k in 0..4 {
            let a1 = back(l, n, A, k, 1);
            let a2 = back(l, n, A, k, 2);
            let a3 = back(l, n, A, k, 3);
            let e1 = back(l, n, E, k, 1);
            let e2 = back(l, n, E, k, 2);
            let e3 = back(l, n, E, k, 3);
            let (anl, anh) = next[0][k].clone();
            let (enl, enh) = next[1][k].clone();
            let (wnl, wnh) = halves::<AB, _>(&word(n, W, k));
            let (a4l, a4h) = cur[0][k].clone();
            let (e4l, e4h) = cur[1][k].clone();
            let (s1l, s1h) = halves::<AB, _>(&sigma::<AB>(&e1, 6, 11, 25, false));
            let (chl, chh) = halves::<AB, _>(&ch::<AB>(&e1, &e2, &e3));
            let (s0l, s0h) = halves::<AB, _>(&sigma::<AB>(&a1, 2, 13, 22, false));
            let (mjl, mjh) = halves::<AB, _>(&maj::<AB>(&a1, &a2, &a3));
            let mut kl = AB::Expr::ZERO;
            let mut kh = AB::Expr::ZERO;
            for r in 0..16 {
                let kv = K[4 * r + k];
                kl += n[S + r] * AB::F::from_u32(kv & 0xffff);
                kh += n[S + r] * AB::F::from_u32(kv >> 16);
            }
            let q = |eq: usize, limb: usize| -> AB::Expr {
                let v = e(n[cc(k, eq, limb, 0)]).double() + n[cc(k, eq, limb, 1)];
                if eq == 1 { v - AB::Expr::ONE } else { v }
            };
            // H12: new e = d + h + Sigma1(e) + Ch(e,f,g) + K + W
            b.assert_zero(
                a4l.clone() + e4l + s1l + chl + kl + wnl.clone()
                    - enl.clone()
                    - q(0, 0) * c16.clone(),
            );
            b.assert_zero(
                a4h.clone() + e4h + s1h + chh + kh + wnh.clone() + q(0, 0)
                    - enh.clone()
                    - q(0, 1) * c16.clone(),
            );
            // H13: new a = new e - d + Sigma0(a) + Maj(a,b,c)
            b.assert_zero(enl - a4l + s0l + mjl - anl - q(1, 0) * c16.clone());
            b.assert_zero(enh - a4h + s0h + mjh + q(1, 0) - anh - q(1, 1) * c16.clone());

            // H14: schedule delay line
            let wl = word(l, W, k);
            let (wll, wlh) = halves::<AB, _>(&wl);
            let x = if k < 3 {
                word(l, W, k + 1)
            } else {
                word(n, W, 0)
            };
            let (g0l, g0h) = halves::<AB, _>(&sigma::<AB>(&x, 7, 18, 3, true));
            b.assert_eq(n[D3 + 2 * k], wll + g0l);
            b.assert_eq(n[D3 + 2 * k + 1], wlh + g0h);
            if k < 3 {
                let (ml, mh) = halves::<AB, _>(&word(n, W, k + 1));
                b.assert_eq(n[D2 + 2 * k], ml + l[D3 + 2 * k]);
                b.assert_eq(n[D2 + 2 * k + 1], mh + l[D3 + 2 * k + 1]);
                b.assert_eq(n[D1 + 2 * k], l[D2 + 2 * k]);
                b.assert_eq(n[D1 + 2 * k + 1], l[D2 + 2 * k + 1]);
            } else {
                let (ml, mh) = halves::<AB, _>(&word(n, W, 0));
                b.assert_eq(n[D2 + 2 * k], l[D3 + 2 * k]);
                b.assert_eq(n[D2 + 2 * k + 1], l[D3 + 2 * k + 1]);
                b.assert_eq(n[D1 + 2 * k], ml + l[D2 + 2 * k]);
                b.assert_eq(n[D1 + 2 * k + 1], mh + l[D2 + 2 * k + 1]);
            }
            // W[t] = sigma1(W[t-2]) + (W[t-7] + sigma0(W[t-15]) + W[t-16])
            let w2 = if k >= 2 {
                word(n, W, k - 2)
            } else {
                word(l, W, k + 2)
            };
            let (g1l, g1h) = halves::<AB, _>(&sigma::<AB>(&w2, 17, 19, 10, true));
            b.assert_zero(g1l + l[D1 + 2 * k] - wnl - q(2, 0) * c16.clone());
            b.assert_zero(g1h + l[D1 + 2 * k + 1] + q(2, 0) - wnh - q(2, 1) * c16.clone());
        }
    }
}

type Limbs<E> = [[(E, E); 4]; 2];

fn receive<AB: InteractionBuilder>(
    builder: &mut AB,
    cur: &[AB::Var],
    next: &[AB::Var],
    limbs: &Limbs<AB::Expr>,
) {
    let pc = cur[PC1] + cur[PC2] * AB::Expr::TWO;
    let idx = (pc + cur[STEP]) * AB::Expr::from_u32(3) + cur[LONG] * AB::F::from_u32(20);
    let piece_idx = idx.clone() + cur[S + 2];
    let mut aligned = vec![cur[MID].into(), piece_idx.clone()];
    let mut shifted = vec![cur[MID].into(), piece_idx + AB::Expr::from_u32(9)];
    let mut digest = vec![cur[MID].into(), idx + AB::Expr::TWO];
    let byte = |row: &[AB::Var], i: usize| {
        let start = W + 32 * (i / 4) + 8 * (3 - i % 4);
        (0..8).fold(AB::Expr::ZERO, |sum, bit| {
            sum + row[start + bit] * AB::Expr::from_u32(1 << bit)
        })
    };
    let bytes: [AB::Expr; 32] =
        core::array::from_fn(|i| byte(if i < 16 { cur } else { next }, i % 16));
    let pair = |i: usize| bytes[i].clone() * AB::Expr::from_u32(256) + bytes[i + 1].clone();
    shifted.push(bytes[0].clone());
    for i in 0..16 {
        aligned.push(pair(2 * i));
        if i < 15 {
            shifted.push(pair(2 * i + 1));
        }
    }
    aligned.push(AB::Expr::ZERO);
    shifted.push(bytes[31].clone());
    for slots in limbs {
        for (lo, hi) in slots.iter().rev() {
            digest.extend([hi.clone(), lo.clone()]);
        }
    }
    digest.push(AB::Expr::ZERO);
    let count = || Count::bounded(-AB::Expr::ONE, 1);
    builder.push_exclusive_interaction(
        HASH,
        [
            (cur[PA].into(), count(), aligned),
            (cur[S] + cur[S + 2] - cur[PA], count(), shifted),
            (cur[OUT].into(), count(), digest),
        ],
    );
}
