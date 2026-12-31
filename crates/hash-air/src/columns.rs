pub(crate) const S: usize = 0; // s[0..16): round-row flags
pub(crate) const FIV: usize = 16;
pub(crate) const FIC: usize = 17;
pub(crate) const FF: usize = 18;
pub(crate) const A: usize = 19; // a[k][b], k slot 0..4, b bit 0..32 (LSB first)
pub(crate) const E: usize = A + 128;
pub(crate) const W: usize = E + 128;
pub(crate) const C: usize = W + 128; // c[k][eq][limb][0 = y, 1 = v], eq: 0 = e, 1 = a, 2 = w
pub(crate) const D1: usize = C + 48; // d1[k][limb]
pub(crate) const D2: usize = D1 + 8;
pub(crate) const D3: usize = D2 + 8;
pub(crate) const HIN: usize = D3 + 8; // hin[k][0 = a, 1 = e][limb]
pub(crate) const MID: usize = HIN + 16;
pub(crate) const PC1: usize = MID + 1;
pub(crate) const PC2: usize = PC1 + 1;
pub(crate) const PA: usize = PC2 + 1;
pub(crate) const OUT: usize = PA + 1;
pub const WIDTH: usize = OUT + 1;

pub(crate) const fn cc(k: usize, eq: usize, limb: usize, which: usize) -> usize {
    C + 12 * k + 4 * eq + 2 * limb + which
}
pub(crate) const fn hc(k: usize, x: usize, limb: usize) -> usize {
    HIN + 4 * k + 2 * x + limb
}
