//! A single-shard benchmark checkpoint. All byte order and presence flags
//! match the revision-1 statement. The consumer must pin the initial root,
//! program key and expected history digest.
use sha2::{Digest, Sha256};

pub const HEADER: usize = 85;
pub const STATE: usize = 32 + 33 + 33 + 8 + 32;

/// Expected public values of a standalone one-round aggregate.
pub fn single(key: [u32; 8], header: &[u8]) -> [u8; STATE] {
    advance(initial(key, &header[8..41]), header)
}

pub fn initial(key: [u32; 8], origin: &[u8]) -> [u8; STATE] {
    assert_eq!(origin.len(), 33);
    assert!(origin[0] == 0 || (origin[0] == 1 && origin[1..] == [0; 32]));
    let mut out = [0; STATE];
    for (dst, word) in out[..32].as_chunks_mut::<4>().0.iter_mut().zip(key) {
        *dst = word.to_le_bytes();
    }
    out[32..65].copy_from_slice(origin);
    out[65..98].copy_from_slice(origin);
    let mut digest = Sha256::new();
    digest.update(b"rsmt/sp1/study/1\0");
    digest.update(&out[..106]);
    out[106..].copy_from_slice(&digest.finalize());
    out
}

/// Only advance after verifying this proof against its entire header.
pub fn advance(mut prev: [u8; STATE], header: &[u8]) -> [u8; STATE] {
    assert_eq!(header.len(), HEADER);
    assert_eq!(&prev[65..98], &header[8..41]);
    let count = u64::from_be_bytes(prev[98..106].try_into().unwrap());
    prev[65] = 0;
    prev[66..98].copy_from_slice(&header[41..73]);
    prev[98..106].copy_from_slice(&count.checked_add(1).unwrap().to_be_bytes());
    let mut digest = Sha256::new();
    digest.update(&prev[106..]);
    digest.update(header);
    prev[106..].copy_from_slice(&digest.finalize());
    prev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_steps_keep_the_key_and_origin_and_bind_both_headers() {
        let mut first = [0; HEADER];
        first[8] = 1;
        first[41..73].fill(7);
        first[84] = 1;
        let start = initial([3; 8], &first[8..41]);
        let middle = advance(start, &first);
        assert_eq!(single([3; 8], &first), middle);
        let mut second = first;
        second[8..41].copy_from_slice(&middle[65..98]);
        second[41..73].fill(8);
        let end = advance(middle, &second);
        assert_ne!(single([3; 8], &second), end);
        assert_eq!(&end[..65], &start[..65]);
        assert_eq!(end[65], 0);
        assert_eq!(&end[66..98], &[8; 32]);
        assert_eq!(&end[98..106], &2u64.to_be_bytes());
        first[80] = 1;
        let other = advance(advance(start, &first), &second);
        assert_ne!(&end[106..], &other[106..]);
    }

    #[test]
    #[should_panic]
    fn reject_disconnected_roots() {
        let start = initial([3; 8], &[0; 33]);
        let mut header = [0; HEADER];
        header[8] = 1;
        advance(start, &header);
    }
}
