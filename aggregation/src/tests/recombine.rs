//! Assemble wrong histories from the parts of valid ones: alternative changes of
//! one shard, with altered fields and a witness that follows the alteration. The
//! circuit must never accept what the checker refuses. The rows and lookups are checked
//! directly, without a proof.
use super::{omit::Omit, shard::*, *};
use crate::trace::list;
use p3_field::PrimeCharacteristicRing;
use rayon::prelude::*;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 33) as usize % n
    }
    fn percent(&mut self, p: usize) -> bool {
        self.below(100) < p
    }
}

/// Nine changes in a tree of alternative histories, with the index of the previous one.
fn fork(random: &mut Random) -> Vec<(Step, Option<usize>)> {
    let depth = [0, 1, 3, 8, 16, 21][random.below(6)];
    let mut root = Builder::new(prefix(&sha(&[b"shard"]), depth));
    let time = 70_000;
    for round in 1..=random.below(8) as u64 {
        root.grow(1, round, time);
    }
    let mut nodes = vec![(root, None)];
    let mut out = vec![];
    while out.len() < 9 {
        let i = nodes.len() - 1 - random.below(nodes.len().min(3));
        let mut next = nodes[i].0.clone();
        // Different rounds give alternatives different leaves.
        let round = next.state.round + 1 + random.below(9) as u64;
        let time = next.state.time.max(time) + [0, 0, 1, 300][random.below(4)];
        let step = next.grow(1 + random.below(3), round, time);
        out.push((step, i.checked_sub(1)));
        nodes.push((next, Some(i)));
    }
    out
}

/// One attempt. Returns the verdicts of the circuit and the checker.
fn attempt(seed: u64, omit: &Omit) -> (Result<(), String>, bool) {
    let r = &mut Random(seed * 7919 + 12345);
    for _ in 0..9 {
        r.below(2);
    }
    let fork = fork(r);
    let step = |i: usize| &fork[i].0;

    // A path through the tree, then perhaps with a change dropped, repeated, swapped or replaced.
    let mut path = vec![r.below(9)];
    while let Some(previous) = fork[path[0]].1
        && r.percent(80)
    {
        path.insert(0, previous);
    }
    if r.percent(45) {
        let i = r.below(path.len());
        match r.below(4) {
            0 if path.len() > 1 => drop(path.remove(i)),
            1 => path.insert(i, path[i]),
            2 => path.swap(i, 0),
            _ => path[i] = r.below(9),
        }
    }
    let start = step(path[0]).start;

    // Either every pass continues the state before it and the entries are linked
    // to it, or every pass comes from its own history.
    let follow = r.percent(60);
    let mut witness = Witness::default();
    let (mut state, mut peaks) = (start, step(path[0]).peaks.clone());
    let mut entries = vec![];
    witness.boundary(state, 0, &peaks, true);
    for (seq, &i) in path.iter().enumerate() {
        let mut change = input(&[step(i).clone()]).changes.remove(0);
        let entry = &mut change.entry;
        if follow {
            if r.percent(70) {
                entry.previous = state.root;
            }
            if r.percent(80) {
                entry.round = entry.round.max(state.round + 1);
                entry.time = entry.time.max(state.time);
            }
        } else {
            (state, peaks) = (step(i).start, step(i).peaks.clone());
        }
        match r.below(40) {
            0 => entry.root[5] ^= 1,
            1 => entry.time += 1,
            2 => entry.round = state.round + r.below(3) as u64,
            3 => change.statement.n += 1,
            _ => {}
        }
        entries.push((change.entry, &step(i).proof[..]));
        state = witness.change(state, seq + 1, &mut peaks, &change);
    }
    let mut end = state;
    match r.below(20) {
        0 => end = step(r.below(9)).end,
        1 => end.leaves += 1,
        2 if peaks.len() > 1 => {
            peaks.swap(0, 1);
            end.digest = sha(&[&list(end.count, &peaks)]);
        }
        _ => {}
    }
    witness.boundary(end, path.len(), &peaks, false);

    let mut tapes: Vec<_> = path.iter().copied().enumerate().collect();
    match r.below(20) {
        0 if tapes.len() > 1 => (tapes[0].1, tapes[1].1) = (tapes[1].1, tapes[0].1),
        1 if tapes.len() > 1 => drop(tapes.pop()),
        _ => {}
    }
    for (seq, i) in tapes {
        let change = &input(&[step(i).clone()]).changes[0];
        witness.segment(start.shard, seq, change).unwrap();
    }
    if r.percent(5) {
        let row = r.below(witness.rows.len());
        if witness.rows[row].id != F::ZERO {
            witness.rows[row].id = F::from_usize(1 + r.below(witness.families.len()));
        }
    }
    let filled = witness.assemble(start, end).unwrap();
    let checker = replay(start, &step(path[0]).peaks, entries);
    let valid = checker.is_ok_and(|steps| steps.last().unwrap().end == end);
    (omit.check(&filled), valid)
}

#[test]
fn circuit_accepts_nothing_that_the_checker_refuses() {
    // Both accept, both refuse, and a damaged witness for a valid statement.
    let mut counts = [0; 3];
    let mut lookup = 0;
    let all = 0..600u64;
    let results: Vec<_> = all
        .into_par_iter()
        .map(|seed| attempt(seed, &Omit::default()))
        .collect();
    for (seed, (circuit, valid)) in results.into_iter().enumerate() {
        assert!(valid || circuit.is_err(), "attempt {seed} accepted");
        counts[if circuit.is_ok() {
            0
        } else {
            1 + usize::from(valid)
        }] += 1;
        lookup += usize::from(!valid && circuit == Err("lookup".into()));
    }
    println!("{counts:?}, refused only by a lookup {lookup}");
    assert!(counts[0] > 100 && lookup > 50);
}

/// The same attempts find wrong statements once a rule is missing.
#[test]
fn missing_rules_are_found() {
    let rules = (405..408).map(|i| (Table::History, i)).collect();
    let round = Omit {
        rules,
        ..Omit::default()
    };
    let peaks = Omit {
        peaks: true,
        ..Omit::default()
    };
    let change = |change| Omit {
        change,
        ..Omit::default()
    };
    let cases = [
        ("round", round),
        ("peaks", peaks),
        ("n", change(1..2)),
        ("old root", change(2..19)),
        ("new root", change(19..35)),
        ("time", change(35..38)),
    ];
    for (label, omit) in cases {
        let wrong = (0..3000).into_par_iter().find_any(|&seed| {
            let (circuit, valid) = attempt(seed, &omit);
            circuit.is_ok() && !valid
        });
        println!("without {label}: attempt {wrong:?}");
        assert!(wrong.is_some(), "{label}");
    }
}
