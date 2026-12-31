#![no_main]
#![forbid(unsafe_code)]

#[path = "../../state.rs"]
mod state;
use native::Statement;
use sha2::{Digest, Sha256};
use sp1_zkvm::{io, lib::verify::verify_sp1_proof};
use state::{HEADER, STATE};
use verifier::{Rate, Shape, compiled::Embedded};

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let (recursive, split, rounds): (bool, bool, u32) = io::read();
    let mut prev: [u8; STATE] = io::read_vec().try_into().unwrap();
    let key =
        std::array::from_fn(|i| u32::from_le_bytes(prev[4 * i..4 * i + 4].try_into().unwrap()));
    if recursive {
        assert!(rounds > 0);
        println!("cycle-tracker-report-start: previous");
        verify_sp1_proof(&key, &Sha256::digest(prev).into());
        println!("cycle-tracker-report-end: previous");
    } else {
        assert!(!split);
        assert_eq!(prev, state::initial(key, &prev[32..65]));
    }

    // A nonrecursive, zero-round invocation creates the starting checkpoint.
    let mut last = None;
    for _ in 0..rounds {
        let bytes = io::read_vec();
        let header = &bytes[..HEADER];
        if split {
            // The one-round aggregate must bind this exact header and
            // start at its old root under our own program key.
            assert_eq!(bytes.len(), HEADER);
            let isolated = state::single(key, header);
            println!("cycle-tracker-report-start: aggregate");
            verify_sp1_proof(&key, &Sha256::digest(isolated).into());
            println!("cycle-tracker-report-end: aggregate");
        } else {
            verify_shard(&bytes, &mut last);
        }
        prev = state::advance(prev, header);
    }
    io::commit_slice(&prev);
}

fn verify_shard(bytes: &[u8], last: &mut Option<(Shape, Embedded)>) {
    let header = &bytes[..HEADER];
    let statement = Statement {
        old: (header[8] == 0).then(|| header[9..41].try_into().unwrap()),
        new: Some(header[41..73].try_into().unwrap()),
        tau: u64::from_be_bytes(header[73..81].try_into().unwrap()),
        n: u32::from_be_bytes(header[81..85].try_into().unwrap()),
    };
    let rate = match header[5] {
        1 => Rate::Half,
        2 => Rate::Quarter,
        3 => Rate::Eighth,
        _ => panic!("unsupported rate"),
    };
    let shape = Shape::new(rate, header[6].into(), header[7].into()).unwrap();
    println!("cycle-tracker-report-start: setup");
    if last.as_ref().is_none_or(|(s, _)| *s != shape) {
        let setup = Embedded::from_build(
            shape,
            include_bytes!(concat!(env!("OUT_DIR"), "/layout.bin")),
        )
        .unwrap();
        *last = Some((shape, setup));
    }
    println!("cycle-tracker-report-end: setup");
    println!("cycle-tracker-report-start: verify");
    last.as_ref().unwrap().1.verify(bytes, statement).unwrap();
    println!("cycle-tracker-report-end: verify");
}
