//! Wrong spans with an otherwise consistent witness, and inputs that `prove` returns.
use super::{shard::*, *};
use crate::trace::{Change, operations};
use crate::{Digest, Entry, Error, hash_air, prove};
use hash_air::{Block, Family, Packing};
use p3_field::PrimeCharacteristicRing;

fn span(from: usize, to: usize) -> Input {
    input(&steps(shard(ROOT), to as u64, 1)[from..])
}

#[test]
fn entries() {
    let one = span(0, 1);
    type Edit = fn(&mut Entry);
    let edits: [(&str, Edit); 7] = [
        ("time differs from the leaves", |e| e.time += 1),
        ("previous root", |e| e.previous = [1; 32]),
        ("root", |e| e.root[31] ^= 1),
        ("zero root", |e| e.root = [0; 32]),
        ("time below 2^16", |e| e.time = 65535),
        ("time 2^32", |e| e.time = 1 << 32),
        ("shard", |e| e.shard = shard(&[0x40])),
    ];
    for (label, edit) in edits {
        let mut input = one.clone();
        edit(&mut input.changes[0].entry);
        refuse(label, fill(&input));
    }
    // Another transaction with its own valid tree.
    let mut other = Builder::new(shard(ROOT));
    let key = one.changes[0].env.batch[0].0;
    let other =
        super::shard::input(&[other.insert(&[(key, [9; 32])], 1, one.changes[0].entry.time)]);
    let mut input = one.clone();
    input.changes[0].env = other.changes[0].env.clone();
    input.changes[0].statement = other.changes[0].statement;
    refuse("changed transaction", fill(&input));

    let pair = span(0, 2);
    type PairEdit = fn(Entry, &mut Entry);
    let edits: [(&str, PairEdit); 5] = [
        ("same round", |a, e| e.round = a.round),
        ("earlier round", |a, e| e.round = a.round - 1),
        ("earlier time", |a, e| e.time = a.time - 1),
        ("same root", |a, e| e.root = a.root),
        ("reversed roots", |_, e| {
            std::mem::swap(&mut e.previous, &mut e.root)
        }),
    ];
    for (label, edit) in edits {
        let mut input = pair.clone();
        edit(input.changes[0].entry, &mut input.changes[1].entry);
        refuse(label, fill(&input));
    }
}

#[test]
fn sequence_and_end() {
    let three = span(0, 3);
    let edits: [(&str, fn(&mut Vec<Change>)); 3] = [
        ("missing change", |c| drop(c.remove(1))),
        ("swapped changes", |c| c.swap(1, 2)),
        ("repeated change", |c| c[1] = c[0].clone()),
    ];
    for (label, edit) in edits {
        let mut input = three.clone();
        edit(&mut input.changes);
        refuse(label, fill(&input));
    }
    let edits: [(&str, usize, fn(&mut Row<F>)); 4] = [
        ("root within the span", 130, |r| r.data[24] += F::ONE),
        ("entry digest", 130, |r| r.acc[11] += F::ONE),
        ("sibling in a merge", 130, |r| r.slot[0] += F::ONE),
        ("parent digest", 131, |r| r.acc[3] += F::ONE),
    ];
    for (label, row, edit) in edits {
        let mut t = fill(&three);
        edit_history(&mut t, row, edit);
        refuse(label, t);
    }
    for (label, element) in [
        ("shard", 10),
        ("start time", 20),
        ("end root", 58),
        ("end digest", 74),
    ] {
        let mut t = fill(&three);
        t.public[0][element] += F::ONE;
        refuse(label, t);
    }
    let mut t = fill(&three);
    t.public[2][0] = F::ONE;
    refuse("base of a Hash table", t);
}

#[test]
fn starts() {
    let resumed = span(7, 8);
    let edits: [(&str, fn(&mut Input)); 8] = [
        ("missing peak", |i| i.peaks.truncate(2)),
        ("extra peak", |i| i.peaks.push([42; 32])),
        ("order of peaks", |i| i.peaks.swap(0, 1)),
        ("count", |i| i.start.count += 2),
        ("digest", |i| i.start.digest[0] ^= 1),
        ("round zero", |i| i.start.round = 0),
        ("zero root", |i| i.start.root = [0; 32]),
        ("fewer leaves than changes", |i| i.start.leaves = 6),
    ];
    for (label, edit) in edits {
        let mut input = resumed.clone();
        edit(&mut input);
        refuse(label, fill(&input));
    }
}

/// Drop byte `at` from a message and pad the rest correctly.
fn shorten(family: &mut Family, len: usize, at: usize) {
    let mut bytes = match family {
        Family::One(a) => a.bytes.to_vec(),
        Family::Two(a, b) => [a.bytes, b.bytes].concat(),
        _ => unreachable!(),
    };
    bytes.truncate(len);
    bytes.remove(at);
    bytes.push(0x80);
    let end = (len + 8).next_multiple_of(64);
    bytes.resize(end - 8, 0);
    bytes.extend((8 * (len as u64 - 1)).to_be_bytes());
    let blocks = bytes.as_chunks::<64>().0;
    let block = |i: usize| Block {
        bytes: blocks[i],
        packing: Packing::Shifted,
        out: i + 1 == blocks.len(),
    };
    *family = match blocks.len() {
        1 => Family::One(block(0)),
        _ => Family::Two(block(0), block(1)),
    };
}

#[test]
fn values_of_31_bytes() {
    let t = fill_with(&span(0, 1), |w| {
        let number = w.tree[0][tree_air::MIDO] as usize;
        shorten(&mut w.families[number - 1], 40, 3);
    });
    refuse("transaction", t);
    let t = fill_with(&span(1, 2), |w| {
        let opened = w.tree.iter().find(|row| row[3] == 1).unwrap();
        let number = opened[tree_air::MIDN] as usize;
        shorten(&mut w.families[number - 1], 65, 33);
    });
    refuse("opened leaf", t);
}

/// Tree proofs are measured before they are decoded into memory.
#[test]
fn bounded_decoding() {
    for step in steps(shard(ROOT), 3, 40) {
        let count = input(std::slice::from_ref(&step)).changes[0].env.ops.len();
        assert_eq!(operations(&step.proof, count), Ok(count));
        assert_eq!(operations(&step.proof, count - 1), Err(Error::Capacity));
        for cut in 0..step.proof.len() {
            // A cut between two operations leaves a shorter proof.
            let n = operations(&step.proof[..cut], count);
            assert!(n == Err(Error::Envelope) || n.is_ok_and(|n| (40..count).contains(&n)));
        }
    }
    let item = [&[7; 32][..], &[0, 32], &[7; 32]].concat();
    let long = [&[7; 32][..], &[0, 33], &[7; 33]].concat();
    let one = [0, 0, 0, 1];
    let cases = [
        // All leaves, then all operations have to fit.
        ([0, 0, 0, 9].to_vec(), Err(Error::Capacity)),
        ([&one[..], &item, &[1; 9]].concat(), Err(Error::Capacity)),
        ([&one[..], &item, &[1; 8]].concat(), Ok(8)),
        // More leaves than operations, values of 33 bytes, an unknown operation.
        ([&one[..], &item].concat(), Err(Error::Envelope)),
        ([&one[..], &long, &[1]].concat(), Err(Error::Envelope)),
        (
            [&one[..], &item, &[4], &long].concat(),
            Err(Error::Envelope),
        ),
        ([&one[..], &item, &[5]].concat(), Err(Error::Envelope)),
        ([&one[..], &item, &[4], &item, &[1]].concat(), Ok(2)),
    ];
    for (i, (proof, expected)) in cases.into_iter().enumerate() {
        assert_eq!(operations(&proof, 8), expected, "case {i}");
    }
}

#[test]
fn inputs_that_prove_returns() {
    let steps = steps(shard(ROOT), 9, 1);
    let call = |edit: &dyn Fn(&mut State, &mut Vec<Digest>, &mut Vec<(Entry, Vec<u8>)>)| {
        let (mut start, mut peaks) = (steps[7].start, steps[7].peaks.clone());
        let mut changes: Vec<_> = steps[7..]
            .iter()
            .map(|s| (s.entry, s.proof.clone()))
            .collect();
        edit(&mut start, &mut peaks, &mut changes);
        let changes: Vec<_> = changes.iter().map(|(e, p)| (*e, &p[..])).collect();
        prove(start, &peaks, &changes).err()
    };
    assert_eq!(call(&|_, _, _| {}), None);
    assert_eq!(call(&|_, _, c| c.clear()), Some(Error::Statement));
    assert_eq!(call(&|s, _, _| s.digest[0] ^= 1), Some(Error::Statement));
    assert_eq!(call(&|_, p, _| p.swap(0, 1)), Some(Error::Statement));
    assert_eq!(call(&|_, _, c| c.swap(0, 1)), Some(Error::Statement));
    assert_eq!(
        call(&|_, _, c| c[1].0.time -= 1 << 20),
        Some(Error::Statement)
    );
    assert_eq!(call(&|_, _, c| c[1].0.root[0] ^= 1), Some(Error::Envelope));
    assert_eq!(call(&|_, _, c| c[0].1.truncate(9)), Some(Error::Envelope));
    assert_eq!(call(&|_, _, c| c[0].1.push(1)), Some(Error::Envelope));
    assert_eq!(call(&|_, _, c| c[0].1 = vec![0; 4]), Some(Error::Envelope));
    let many = |c: &mut Vec<(Entry, Vec<u8>)>| *c = vec![c[0].clone(); 1100];
    assert_eq!(call(&|_, _, c| many(c)), Some(Error::Capacity));
    // Far more operations than rows, behind a valid batch.
    let flood = |c: &mut Vec<(Entry, Vec<u8>)>| c[1].1.resize(1 << 20, 1);
    assert_eq!(call(&|_, _, c| flood(c)), Some(Error::Capacity));
    assert_eq!(call(&|s, _, _| s.leaves = u64::MAX), Some(Error::Overflow));
}
