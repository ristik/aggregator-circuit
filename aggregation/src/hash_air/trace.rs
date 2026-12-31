use super::columns::*;
use super::sha::{self, IV, K};
use super::{Block, Family, Instance, Packing, base};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear as F;
use p3_matrix::dense::RowMajorMatrix;
use rayon::prelude::*;
use std::sync::LazyLock;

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
    pc: u8,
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
            pc: 0,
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
            row.pc = pc;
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
        f.pc = pc;
        f.pc1 = pc == 1;
        f.pc2 = pc == 2;
        f.out = block.out;
        self.rows.push(f);
        c.h_out
    }

    fn push_family(&mut self, family: &Family) {
        self.mid += 1;
        self.state_row(Kind::Iv, &IV, [[0; 2]; 4]);
        if let Family::List(blocks) = family {
            let mut state = IV;
            for (i, &block) in blocks.iter().enumerate() {
                state = self.compression(state, block, 3 + i as u8);
            }
            return;
        }
        let first = match *family {
            Family::List(_) => unreachable!(),
            Family::One(b) | Family::Two(b, _) | Family::Shared(b, ..) => b,
        };
        let state = self.compression(IV, first, 0);
        if let Family::Two(_, second) | Family::Shared(_, second, _) = *family {
            self.compression(state, second, 1);
        }
        if let Family::Shared(_, _, third) = *family {
            let hin = core::array::from_fn(|k| [state[3 - k], state[7 - k]]);
            self.state_row(Kind::Ic, &state, hin);
            self.compression(state, third, 2);
        }
    }
}

// Expand all 384 bit columns eight cells at a time, low bit first.
static BITS: LazyLock<[[F; 8]; 256]> = LazyLock::new(|| {
    std::array::from_fn(|byte| std::array::from_fn(|b| F::from_bool((byte >> b) & 1 != 0)))
});

fn write_rows(rows: &[RowD], v: &mut [F], previous: &[RowD]) {
    let bits = &*BITS;
    let inv16 = F::from_u32(1 << 16).inverse();
    let fi = |x: i64| -> F {
        if x >= 0 {
            F::from_u64(x as u64)
        } else {
            -F::from_u64((-x) as u64)
        }
    };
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
            for (start, word) in [(A, rd.a[k]), (E, rd.e[k]), (W, rd.w[k])] {
                let offset = start + 32 * k;
                let dst = &mut row[offset..offset + 32];
                for (chunk, byte) in dst
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(word.to_le_bytes())
                {
                    *chunk = bits[byte as usize];
                }
            }
            for x in 0..2 {
                row[hc(k, x, 0)] = F::from_u32(rd.hin[k][x] & 0xffff);
                row[hc(k, x, 1)] = F::from_u32(rd.hin[k][x] >> 16);
            }
        }
        row[MID] = F::from_u32(rd.mid);
        row[LONG] = F::from_bool(rd.pc >= 3);
        row[STEP] = F::from_u32(rd.pc.saturating_sub(3) as u32);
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
            let sigma0 = sha::small_sigma0(x);
            d[2][2 * k] = lo(p.w[k]) + lo(sigma0);
            d[2][2 * k + 1] = hi(p.w[k]) + hi(sigma0);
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
                    lo(sha::small_sigma1(w2)) + d_prev[0][2 * k] - lo(rd.w[k]),
                    hi(sha::small_sigma1(w2)) + d_prev[0][2 * k + 1] - hi(rd.w[k]),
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
    // Amortize allocation and the four-row delay warmup over whole families.
    // Keep only one group's descriptors per active job, independent of height.
    const GROUP: usize = 32;
    let mut values = F::zero_vec(instance.height * WIDTH);
    let mut rest = values.as_mut_slice();
    let mut jobs = Vec::with_capacity(instance.families.len().div_ceil(GROUP));
    for (i, group) in instance.families.chunks(GROUP).enumerate() {
        let len: usize = group.iter().map(|&index| families[index].rows()).sum();
        let (chunk, tail) = rest.split_at_mut(len * WIDTH);
        jobs.push((i * GROUP, group, chunk));
        rest = tail;
    }
    // Reconstruct just the preceding family at each boundary. Its last four
    // rows determine all incoming delay stages, including on the padding.
    let generate = |start: usize, group: &[usize], dst: &mut [F]| {
        let first = start.saturating_sub(1);
        let mut g = Gen {
            rows: Vec::with_capacity(dst.len() / WIDTH + 53),
            mid: base(instance.index) + first as u32,
        };
        if first < start {
            g.push_family(&families[instance.families[first]]);
        }
        let split = g.rows.len();
        for &index in group {
            g.push_family(&families[index]);
        }
        if group.is_empty() {
            g.rows
                .resize(split + dst.len() / WIDTH, RowD::blank(Kind::P, g.mid));
        }
        let (past, rows) = g.rows.split_at(split);
        write_rows(rows, dst, &past[split.saturating_sub(4)..]);
    };
    jobs.into_par_iter()
        .for_each(|(start, group, dst)| generate(start, group, dst));
    let mid = base(instance.index) + instance.families.len() as u32;
    let prefix = (rest.len() / WIDTH).min(4);
    if prefix != 0 {
        generate(instance.families.len(), &[], &mut rest[..prefix * WIDTH]);
    }
    // After four padding rows there are no remaining operands or delays.
    rest[prefix * WIDTH..]
        .as_chunks_mut::<WIDTH>()
        .0
        .par_iter_mut()
        .with_min_len(128)
        .for_each(|row| {
            row[MID] = F::from_u32(mid);
            for k in 0..4 {
                for limb in 0..2 {
                    row[cc(k, 1, limb, 1)] = F::ONE;
                }
            }
        });
    RowMajorMatrix::new(values, WIDTH)
}

#[cfg(test)]
#[test]
fn parallel_groups_match_one_continuous_trace() {
    let b = Block {
        bytes: std::array::from_fn(|i| (3 * i) as u8),
        packing: Packing::Aligned,
        out: true,
    };
    let first = Block { out: false, ..b };
    let families = vec![
        [
            Family::One(b),
            Family::Two(first, b),
            Family::Shared(first, b, b),
        ];
        67
    ]
    .concat();
    let (instances, _) = super::pack(&families, 4096, 3).unwrap();
    for instance in &instances {
        let mut g = Gen {
            rows: Vec::new(),
            mid: base(instance.index),
        };
        for &index in &instance.families {
            g.push_family(&families[index]);
        }
        g.rows.resize(instance.height, RowD::blank(Kind::P, g.mid));
        let mut expected = F::zero_vec(instance.height * WIDTH);
        write_rows(&g.rows, &mut expected, &[]);
        let actual = fill(instance, &families);
        assert_eq!(actual.values, expected);
    }
}
