use crate::columns::*;
use crate::sha::{self, IV, K};
use crate::{Block, Family, Instance, Packing};
use p3_baby_bear::BabyBear as F;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;
use rayon::prelude::*;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    P,
    Iv,
    Ic,
    R(usize),
    F,
}

#[derive(Clone)]
struct RowD {
    kind: Kind,
    a: [u32; 4],
    e: [u32; 4],
    w: [u32; 4],
    hin: [[u32; 2]; 4], // [slot][0 = a, 1 = e]
    mid: u32,
    pc1: bool,
    pc2: bool,
    pa: bool,
    out: bool,
}

impl RowD {
    fn blank(kind: Kind, mid: u32) -> Self {
        Self {
            kind,
            a: [0; 4],
            e: [0; 4],
            w: [0; 4],
            hin: [[0; 2]; 4],
            mid,
            pc1: false,
            pc2: false,
            pa: false,
            out: false,
        }
    }
}

struct Gen {
    rows: Vec<RowD>,
    mid: u32,
}

impl Gen {
    fn state_row(&mut self, kind: Kind, h: &[u32; 8], hin: [[u32; 2]; 4]) {
        let mut r = RowD::blank(kind, self.mid);
        for k in 0..4 {
            r.a[k] = h[3 - k];
            r.e[k] = h[7 - k];
        }
        r.hin = hin;
        self.rows.push(r);
    }

    /// 16 round rows and the F row. Returns the output state.
    fn compression(&mut self, h_in: [u32; 8], block: Block, pc: u8) -> [u32; 8] {
        let words = core::array::from_fn(|i| {
            u32::from_be_bytes(block.bytes[4 * i..4 * i + 4].try_into().unwrap())
        });
        let c = sha::compress(h_in, words);
        let hin: [[u32; 2]; 4] = core::array::from_fn(|k| [h_in[3 - k], h_in[7 - k]]);
        for r in 0..16 {
            let mut row = RowD::blank(Kind::R(r), self.mid);
            for k in 0..4 {
                row.a[k] = c.a[4 + 4 * r + k];
                row.e[k] = c.e[4 + 4 * r + k];
                row.w[k] = c.w[4 * r + k];
            }
            row.hin = hin;
            row.pc1 = pc == 1;
            row.pc2 = pc == 2;
            row.pa = block.packing == Packing::Aligned && (r == 0 || r == 2);
            self.rows.push(row);
        }
        let mut f = RowD::blank(Kind::F, self.mid);
        let mut carries = 0u32;
        for k in 0..4 {
            f.a[k] = c.h_out[3 - k];
            f.e[k] = c.h_out[7 - k];
            for (x, (hv, pv)) in [(h_in[3 - k], c.a[64 + k]), (h_in[7 - k], c.e[64 + k])]
                .into_iter()
                .enumerate()
            {
                let cl = ((hv & 0xffff) + (pv & 0xffff)) >> 16;
                let chh = ((hv >> 16) + (pv >> 16) + cl) >> 16;
                carries |= cl << (4 * k + 2 * x);
                carries |= chh << (4 * k + 2 * x + 1);
            }
        }
        f.w[0] = carries;
        f.hin = hin;
        f.pc1 = pc == 1;
        f.pc2 = pc == 2;
        f.out = block.out;
        self.rows.push(f);
        c.h_out
    }

    fn family(family: &Family, mid: u32) -> Vec<RowD> {
        let mut g = Gen {
            rows: Vec::with_capacity(family.rows()),
            mid,
        };
        g.state_row(Kind::Iv, &IV, [[0; 2]; 4]);
        let first = match *family {
            Family::One(b) | Family::Two(b, _) | Family::Shared(b, ..) => b,
        };
        let state = g.compression(IV, first, 0);
        if let Family::Two(_, second) | Family::Shared(_, second, _) = *family {
            g.compression(state, second, 1);
        }
        if let Family::Shared(_, _, third) = *family {
            let hin = core::array::from_fn(|k| [state[3 - k], state[7 - k]]);
            g.state_row(Kind::Ic, &state, hin);
            g.compression(state, third, 2);
        }
        g.rows
    }
}

fn write_rows(rows: &[RowD], v: &mut [F], previous: &[RowD]) {
    let inv16 = F::from_u32(1 << 16).inverse();
    let fi = |x: i64| -> F {
        if x >= 0 {
            F::from_u64(x as u64)
        } else {
            -F::from_u64((-x) as u64)
        }
    };
    let s0 = |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
    let s1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let (lo, hi) = (|x: u32| (x & 0xffff) as i64, |x: u32| (x >> 16) as i64);
    let mut d_prev = [[0i64; 8]; 3]; // d1, d2, d3 of the previous row
    let mut scratch = [F::ZERO; WIDTH];
    let mut output = v.as_chunks_mut::<WIDTH>().0.iter_mut();
    let mut prior: Option<&RowD> = None;
    for (i, rd) in previous.iter().chain(rows).enumerate() {
        let row = if i < previous.len() {
            &mut scratch[..]
        } else {
            output.next().unwrap()
        };
        match rd.kind {
            Kind::R(r) => row[S + r] = F::ONE,
            Kind::Iv => row[FIV] = F::ONE,
            Kind::Ic => row[FIC] = F::ONE,
            Kind::F => row[FF] = F::ONE,
            Kind::P => {}
        }
        for k in 0..4 {
            for b in 0..32 {
                row[A + 32 * k + b] = F::from_bool((rd.a[k] >> b) & 1 == 1);
                row[E + 32 * k + b] = F::from_bool((rd.e[k] >> b) & 1 == 1);
                row[W + 32 * k + b] = F::from_bool((rd.w[k] >> b) & 1 == 1);
            }
            for x in 0..2 {
                row[hc(k, x, 0)] = F::from_u32(rd.hin[k][x] & 0xffff);
                row[hc(k, x, 1)] = F::from_u32(rd.hin[k][x] >> 16);
            }
        }
        row[MID] = F::from_u32(rd.mid);
        row[PC1] = F::from_bool(rd.pc1);
        row[PC2] = F::from_bool(rd.pc2);
        row[PA] = F::from_bool(rd.pa);
        row[OUT] = F::from_bool(rd.out);
        let Some(p) = prior.replace(rd) else { continue };
        // word `back` slots before slot k of this row
        let bk = |cur: &[u32; 4], prev: &[u32; 4], k: usize, back: usize| {
            if k >= back {
                cur[k - back]
            } else {
                prev[4 + k - back]
            }
        };
        let (round, sched, r) = match rd.kind {
            Kind::R(r) => (true, r >= 4, r),
            _ => (false, false, 0),
        };
        let mut d = [[0i64; 8]; 3];
        for k in 0..4 {
            let (a1, a2, a3, a4) = (
                bk(&rd.a, &p.a, k, 1),
                bk(&rd.a, &p.a, k, 2),
                bk(&rd.a, &p.a, k, 3),
                bk(&rd.a, &p.a, k, 4),
            );
            let (e1, e2, e3, e4) = (
                bk(&rd.e, &p.e, k, 1),
                bk(&rd.e, &p.e, k, 2),
                bk(&rd.e, &p.e, k, 3),
                bk(&rd.e, &p.e, k, 4),
            );
            let sg1 = sha::big_sigma1(e1);
            let chv = sha::ch(e1, e2, e3);
            let sg0 = sha::big_sigma0(a1);
            let mjv = sha::maj(a1, a2, a3);
            let kv = if round { K[4 * r + k] } else { 0 };
            // delay line
            let x = if k < 3 { p.w[k + 1] } else { rd.w[0] };
            d[2][2 * k] = lo(p.w[k]) + lo(s0(x));
            d[2][2 * k + 1] = hi(p.w[k]) + hi(s0(x));
            let m7 = if k < 3 { rd.w[k + 1] } else { 0 };
            d[1][2 * k] = d_prev[2][2 * k] + lo(m7);
            d[1][2 * k + 1] = d_prev[2][2 * k + 1] + hi(m7);
            let m7 = if k == 3 { rd.w[0] } else { 0 };
            d[0][2 * k] = d_prev[1][2 * k] + lo(m7);
            d[0][2 * k + 1] = d_prev[1][2 * k + 1] + hi(m7);
            let w2 = if k >= 2 { rd.w[k - 2] } else { p.w[k + 2] };
            // residuals (sum minus target) of the three equations, low and high half
            let res = [
                [
                    lo(a4) + lo(e4) + lo(sg1) + lo(chv) + lo(kv) + lo(rd.w[k]) - lo(rd.e[k]),
                    hi(a4) + hi(e4) + hi(sg1) + hi(chv) + hi(kv) + hi(rd.w[k]) - hi(rd.e[k]),
                ],
                [
                    lo(rd.e[k]) - lo(a4) + lo(sg0) + lo(mjv) - lo(rd.a[k]),
                    hi(rd.e[k]) - hi(a4) + hi(sg0) + hi(mjv) - hi(rd.a[k]),
                ],
                [
                    lo(s1(w2)) + d_prev[0][2 * k] - lo(rd.w[k]),
                    hi(s1(w2)) + d_prev[0][2 * k + 1] - hi(rd.w[k]),
                ],
            ];
            if i < previous.len() {
                continue;
            }
            for (eq, residual) in res.iter().enumerate() {
                let enabled = if eq == 2 { sched } else { round };
                let off = if eq == 1 { 1i64 } else { 0 };
                if enabled {
                    let mut carry = 0i64;
                    for (limb, &value) in residual.iter().enumerate() {
                        let t = value + carry;
                        assert_eq!(
                            t.rem_euclid(65536),
                            0,
                            "row {i} slot {k} eq {eq} limb {limb}"
                        );
                        carry = t.div_euclid(65536);
                        let u = carry + off;
                        assert!(
                            (0..=if eq == 0 { 5 } else { 3 }).contains(&u),
                            "carry range row {i} eq {eq}: {carry}"
                        );
                        row[cc(k, eq, limb, 0)] = F::from_u64((u / 2) as u64);
                        row[cc(k, eq, limb, 1)] = F::from_u64((u % 2) as u64);
                    }
                } else {
                    let mut carry = F::ZERO;
                    for (limb, &value) in residual.iter().enumerate() {
                        carry = (fi(value) + carry) * inv16;
                        row[cc(k, eq, limb, 1)] = carry + fi(off);
                    }
                }
            }
        }
        for k in 0..8 {
            row[D1 + k] = fi(d[0][k]);
            row[D2 + k] = fi(d[1][k]);
            row[D3 + k] = fi(d[2][k]);
        }
        d_prev = d;
    }
}

/// Fill an instance using the same ordered family list passed to pack.
pub fn fill(instance: &Instance, families: &[Family]) -> RowMajorMatrix<F> {
    let mut values = F::zero_vec(instance.height * WIDTH);
    let mut rest = values.as_mut_slice();
    let rows: Vec<_> = instance
        .families
        .par_iter()
        .enumerate()
        .map(|(i, &index)| Gen::family(&families[index], instance.base + i as u32 + 1))
        .collect();
    let mut jobs = Vec::with_capacity(rows.len());
    let mut previous = &[][..];
    for family in &rows {
        let (chunk, tail) = rest.split_at_mut(family.len() * WIDTH);
        jobs.push((previous, family, chunk));
        // Four preceding rows determine all three incoming delay stages.
        previous = &family[family.len() - 4..];
        rest = tail;
    }
    jobs.into_par_iter().for_each(|(previous, family, chunk)| {
        write_rows(family, chunk, previous);
    });
    let mid = instance.base + rows.len() as u32;
    let padding = RowD::blank(Kind::P, mid);
    let prefix = (rest.len() / WIDTH).min(4);
    write_rows(&vec![padding; prefix], rest, previous);
    // After four padding rows there are no remaining operands or delays.
    for row in rest[prefix * WIDTH..].as_chunks_mut::<WIDTH>().0 {
        row[MID] = F::from_u32(mid);
        for k in 0..4 {
            for limb in 0..2 {
                row[cc(k, 1, limb, 1)] = F::ONE;
            }
        }
    }
    RowMajorMatrix::new(values, WIDTH)
}
