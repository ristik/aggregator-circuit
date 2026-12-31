use native::{Digest, Envelope, Op, Statement};
use sha2::{Digest as _, Sha256};

pub const TAU: u64 = 1_800_000_000;

pub fn hash(parts: &[&[u8]]) -> Digest {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

pub fn leaf(key: Digest, tx: Digest) -> (Digest, Digest) {
    let value = hash(&[
        &[0x82, 0x58, 0x20],
        &tx,
        &[0x1a],
        &(TAU as u32).to_be_bytes(),
    ]);
    (value, hash(&[&[0], &key, &value]))
}

pub fn genesis(n: usize) -> (Envelope, Statement) {
    fn build(env: &mut Envelope, n: usize, depth: u8, prefix: Digest) -> Digest {
        if n == 1 {
            let tx = hash(&[&prefix]);
            env.batch.push((prefix, tx.to_vec()));
            env.ops.push(Op::L);
            return leaf(prefix, tx).1;
        }
        let mut right = prefix;
        right[0] |= 128 >> depth;
        let a = build(env, n / 2, depth + 1, prefix);
        let b = build(env, n - n / 2, depth + 1, right);
        env.ops.push(Op::N(depth));
        hash(&[&[1, depth], &prefix, &a, &b])
    }
    let mut env = Envelope {
        batch: vec![],
        ops: vec![],
    };
    let root = build(&mut env, n, 0, [0; 32]);
    (
        env,
        Statement {
            old: None,
            new: Some(root),
            tau: TAU,
            n: n as u32,
        },
    )
}
