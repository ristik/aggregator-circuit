//! Write plain envelopes with a 77 byte statement: plain leaves old_millions path...
use native::{Envelope, Op, Statement};

fn write_value(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(u16::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend(bytes);
}

fn encode(env: &Envelope, st: Statement) -> Vec<u8> {
    let mut o = Vec::new();
    o.push(st.old.is_none() as u8);
    o.extend(st.old.unwrap_or([0; 32]));
    o.extend(st.new.unwrap());
    o.extend(st.tau.to_be_bytes());
    o.extend(st.n.to_be_bytes());
    o.extend((env.batch.len() as u32).to_be_bytes());
    for (k, v) in &env.batch {
        o.extend(k);
        write_value(&mut o, v);
    }
    for op in &env.ops {
        match op {
            Op::S(h) => {
                o.push(0);
                o.extend(h);
            }
            Op::L => o.push(1),
            Op::N(d) => {
                o.push(2);
                o.push(*d);
            }
            Op::O {
                depth,
                region,
                left,
                right,
            } => {
                o.push(3);
                o.push(*depth);
                o.extend(region);
                o.extend(left);
                o.extend(right);
            }
            Op::OL { key, value } => {
                o.push(4);
                o.extend(key);
                write_value(&mut o, value);
            }
        }
    }
    assert_eq!(&Envelope::decode(&o[77..]).unwrap(), env);
    assert!(env.verify(st));
    o
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    assert!(
        a.len() >= 3,
        "expected leaves, old millions and output paths"
    );
    let (n, m) = (a[0].parse().unwrap(), a[1].parse().unwrap());
    let chain = prover::workload_chain(n, m, a.len() - 2).unwrap();
    for ((env, st), path) in chain.into_iter().zip(&a[2..]) {
        let o = encode(&env, st);
        println!(
            "{path} n={} ops={} envelope={}",
            st.n,
            env.ops.len(),
            o.len() - 77
        );
        std::fs::write(path, o).unwrap();
    }
}
