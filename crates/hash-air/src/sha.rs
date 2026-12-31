//! Plain SHA-256 compression with all intermediate words exposed, for trace generation.

pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[inline]
pub fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
#[inline]
pub fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
#[inline]
pub fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
#[inline]
pub fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
#[inline]
pub fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ (!e & g)
}
#[inline]
pub fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

/// Every word a compression produces.
///
/// `a[i]` and `e[i]` hold the values that pass through the `a` and `e` slots:
/// indices 0..4 are the input state in reverse (`a[0] = H3 .. a[3] = H0`,
/// `e[0] = H7 .. e[3] = H4`), index `4 + t` is the value written by round `t`.
#[derive(Clone)]
pub struct Compression {
    pub w: [u32; 64],
    pub a: [u32; 68],
    pub e: [u32; 68],
    pub h_out: [u32; 8],
}

pub fn compress(h_in: [u32; 8], block: [u32; 16]) -> Compression {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&block);
    for t in 16..64 {
        w[t] = small_sigma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(small_sigma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    let mut a = [0u32; 68];
    let mut e = [0u32; 68];
    for i in 0..4 {
        a[i] = h_in[3 - i];
        e[i] = h_in[7 - i];
    }
    for t in 0..64 {
        let (aa, bb, cc, dd) = (a[t + 3], a[t + 2], a[t + 1], a[t]);
        let (ee, ff, gg, hh) = (e[t + 3], e[t + 2], e[t + 1], e[t]);
        let t1 = hh
            .wrapping_add(big_sigma1(ee))
            .wrapping_add(ch(ee, ff, gg))
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let t2 = big_sigma0(aa).wrapping_add(maj(aa, bb, cc));
        a[t + 4] = t1.wrapping_add(t2);
        e[t + 4] = dd.wrapping_add(t1);
    }
    let mut h_out = [0u32; 8];
    for i in 0..4 {
        h_out[i] = h_in[i].wrapping_add(a[67 - i]);
        h_out[4 + i] = h_in[4 + i].wrapping_add(e[67 - i]);
    }
    Compression { w, a, e, h_out }
}
