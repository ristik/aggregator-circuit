pub const S: usize = 0; // s[0..16): round-row flags
pub const FIV: usize = 16;
pub const FIC: usize = 17;
pub const FF: usize = 18;
pub const A: usize = 19; // a[k][b], k slot 0..4, b bit 0..32 (LSB first)
pub const E: usize = A + 128;
pub const W: usize = E + 128;
pub const C: usize = W + 128; // c[k][eq][limb][0 = y, 1 = v], eq: 0 = e, 1 = a, 2 = w
pub const D1: usize = C + 48; // d1[k][limb]
pub const D2: usize = D1 + 8;
pub const D3: usize = D2 + 8;
pub const HIN: usize = D3 + 8; // hin[k][0 = a, 1 = e][limb]
pub const MID: usize = HIN + 16;
pub const PC1: usize = MID + 1;
pub const PC2: usize = PC1 + 1;
pub const PA: usize = PC2 + 1;
pub const OUT: usize = PA + 1;
pub const LONG: usize = OUT + 1;
pub const STEP: usize = LONG + 1;
pub const WIDTH: usize = STEP + 1;

pub const fn cc(k: usize, eq: usize, limb: usize, which: usize) -> usize {
    C + 12 * k + 4 * eq + 2 * limb + which
}
pub const fn hc(k: usize, x: usize, limb: usize) -> usize {
    HIN + 4 * k + 2 * x + limb
}
