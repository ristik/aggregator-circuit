#![no_main]
#![forbid(unsafe_code)]

#[path = "../../shared.rs"]
mod shared;
use shared::{Change, Frontier, Key, Start};
use sp1_zkvm::{io, lib::verify::verify_sp1_proof};

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let key: Key = io::read();
    let g = shared::genesis(&io::read::<Start>());
    let (recursive, count): (bool, u32) = io::read();
    let mut chains = shared::restore(&g, &io::read::<Vec<Frontier>>());
    if recursive {
        assert!(count > 0);
        let previous = shared::public(key, &g, &chains);
        println!("cycle-tracker-report-start: previous");
        verify_sp1_proof(&key, &shared::digest(&previous));
        println!("cycle-tracker-report-end: previous");
    } else {
        for chain in &chains {
            let state = chain.state();
            assert_eq!(state, g.start(state.shard).unwrap());
        }
    }

    println!("cycle-tracker-report-start: changes");
    for _ in 0..count {
        shared::apply(&mut chains, &io::read::<Change>());
    }
    println!("cycle-tracker-report-end: changes");
    io::commit_slice(&shared::public(key, &g, &chains));
}
