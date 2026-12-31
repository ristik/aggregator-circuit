#![no_main]
#![forbid(unsafe_code)]
//! Check plain consistency proofs and commit each ordered statement.
use native::{Envelope, Statement};
use sp1_zkvm::io;
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let rounds: u32 = io::read();
    assert!(rounds > 0);
    let mut tip = None;
    for _ in 0..rounds {
        let head = io::read_vec();
        assert_eq!(head.len(), 77);
        let root: [u8; 32] = head[1..33].try_into().unwrap();
        assert!(head[0] == 0 || (head[0] == 1 && root == [0; 32]));
        let old = (head[0] == 0).then_some(root);
        if let Some(t) = tip {
            assert_eq!(Some(t), old);
        }
        let new: [u8; 32] = head[33..65].try_into().unwrap();
        let statement = Statement {
            old,
            new: Some(new),
            tau: u64::from_be_bytes(head[65..73].try_into().unwrap()),
            n: u32::from_be_bytes(head[73..77].try_into().unwrap()),
        };
        let bytes = io::read_vec();
        println!("cycle-tracker-report-start: decode");
        let env = Envelope::decode(&bytes).unwrap();
        println!("cycle-tracker-report-end: decode");
        println!("cycle-tracker-report-start: verify");
        assert!(env.verify(statement));
        println!("cycle-tracker-report-end: verify");
        io::commit_slice(&head);
        tip = Some(new);
    }
}
