//! Every case checked by `needed` is refused by the circuit and accepted without the
//! named rule, with the same tables and public values. Some of these only damage a
//! cell of a valid span. They show that the rule acts, not that a wrong span would
//! pass without it. The carry and the two list steps, which do not use `needed`, only
//! check that the proof is refused and which rule fails.
use super::{omit::Omit, shard::*, *};
use crate::{hash_air, tree_air::*};
use Table::{Hash, History, Tree};
use p3_field::PrimeCharacteristicRing;
use std::ops::Range;

fn rules(table: Table, numbers: impl IntoIterator<Item = usize>) -> Omit {
    Omit {
        rules: numbers.into_iter().map(|i| (table, i)).collect(),
        ..Omit::default()
    }
}

#[track_caller]
fn needed(label: &str, omit: Omit, t: Filled) {
    assert!(!accepted(&t), "{label}: accepted by the circuit");
    assert_eq!(omit.check(&t), Ok(()), "{label}");
    assert!(omit.accepted(&t), "{label}: still refused");
}

/// Changes `from..to` of a history with one insert per change.
fn span(from: usize, to: usize) -> Input {
    input(&steps(shard(ROOT), to as u64, 1)[from..])
}

fn edited(input: &Input, edit: impl FnOnce(&mut Input)) -> Input {
    let mut input = input.clone();
    edit(&mut input);
    input
}

fn set_shard(input: &mut Input, shard: Shard) {
    input.start.shard = shard;
    for change in &mut input.changes {
        change.entry.shard = shard;
    }
}

/// The first change with one edited History row.
fn row(row: usize, edit: impl FnOnce(&mut Row<F>)) -> Filled {
    let mut t = fill(&span(0, 1));
    edit_history(&mut t, row, edit);
    t
}

const OPEN: usize = 0;
const CHANGE_PASS: usize = 65;
const CLOSE: usize = 130;

#[test]
fn order_and_continuity() {
    let mut t = fill(&edited(&span(0, 1), |i| i.changes.clear()));
    for row in t.tables[1]
        .values
        .as_chunks_mut::<{ tree_air::WIDTH }>()
        .0
        .iter_mut()
    {
        (row[J], row[I], row[TAG]) = (F::ONE, F::ONE, F::from_u32(0x8000));
    }
    let mut omit = rules(History, [145]);
    omit.rules.push((Tree, 220));
    needed("at least one change", omit, t);

    let t = row(10, |r| {
        (r.pos[10], r.pos[11]) = (F::ZERO, F::ONE);
        r.level = F::from_u32(52);
    });
    needed("clock", rules(History, 78..142), t);
    let mut t = fill(&span(0, 1));
    for i in CHANGE_PASS..CLOSE + 65 {
        edit_history(&mut t, i, |r| r.seq = F::TWO);
    }
    needed("change number", rules(History, [146]), t);
    let t = row(67, |r| r.shard[1] += F::ONE);
    needed("same shard", rules(History, 147..180), t);
    let t = row(66, |r| r.data[17] += F::ONE);
    needed("state within a pass", rules(History, 180..244), t);
    let t = row(67, |r| r.aux[1] += F::ONE);
    needed("differences within a pass", rules(History, 244..276), t);

    for (label, element, numbers) in [("start", 31, 284..327), ("end", 70, 327..359)] {
        let mut t = fill(&span(0, 1));
        t.public[0][element] += F::ONE;
        needed(label, rules(History, numbers), t);
    }
}

#[test]
fn arithmetic() {
    for (label, numbers, edit) in [
        (
            "first byte lane",
            359..367,
            (|r| &mut r.xbits) as fn(&mut Row<F>) -> &mut [F; 8],
        ),
        ("second byte lane", 367..375, |r| &mut r.ybits),
    ] {
        let t = row(OPEN + 1, |r| {
            edit(r)[0] += F::TWO;
            edit(r)[1] -= F::ONE;
        });
        needed(label, rules(History, numbers), t);
    }
    let t = row(CHANGE_PASS, |r| r.count_inv = F::ZERO);
    needed("root and count", rules(History, 391..393), t);
    let t = row(CHANGE_PASS, |r| r.diff_inv = F::ZERO);
    needed("roots differ", rules(History, [401]), t);
    let t = row(CHANGE_PASS, |r| r.n_inv = F::ZERO);
    needed("n is not zero", rules(History, [398]), t);
    let t = row(CHANGE_PASS, |r| r.carries[1] = F::ONE);
    needed("count + 1", rules(History, 402..405), t);

    type Edit = fn(&mut Input);
    let cases: [(&str, usize, Range<usize>, Edit); 6] = [
        ("empty start", 0, 393..395, |i| {
            i.start.round = 1;
            i.changes[0].entry.round = 2;
        }),
        ("leaves at the start", 2, 395..398, |i| {
            i.start.leaves = i.start.count - 1
        }),
        ("32-bit time", 0, 399..401, |i| {
            i.changes[0].entry.time += 1 << 32
        }),
        ("round increases", 1, 405..408, |i| {
            i.changes[0].entry.round = i.start.round
        }),
        ("time does not decrease", 0, 408..411, |i| {
            i.start.time = i.changes[0].entry.time + 1;
        }),
        ("total leaves", 1, 411..414, |i| i.start.leaves = u64::MAX),
    ];
    for (label, from, numbers, edit) in cases {
        let t = fill(&edited(&span(from, from + 1), edit));
        needed(label, rules(History, numbers), t);
    }
}

#[test]
fn peak_list() {
    let t = row(7, |r| r.partial = F::ONE);
    needed("count bits", rules(History, 419..428), t);
    let t = row(17, |r| r.id = F::ZERO);
    needed("list number", rules(History, [455]), t);
    let t = row(19, |r| r.pop = F::TWO);
    needed("peak position", rules(History, [456]), t);
    let t = row(20, |r| r.parity = F::ONE);
    needed("parity", rules(History, [457]), t);
    let t = row(18, |r| r.tail[1] += F::ONE);
    needed("tail", rules(History, 458..463), t);

    let mut t = fill(&span(2, 3));
    edit_history(&mut t, 66, |r| r.slot[3] += F::ONE);
    let omit = Omit {
        peaks: true,
        ..Omit::default()
    };
    needed("peak lookup", omit, t);

    // A list with another tag is a different message with a valid hash.
    let digest = sha(&[&[3], &[0; 8]]);
    let input = edited(&span(0, 1), |i| i.start.digest = digest);
    let t = fill_with(&input, |w| {
        for row in &mut w.rows[..65] {
            row.tail[0] = F::from_u32(3);
        }
        list_block(w, 0).bytes[0] = 3;
    });
    needed("list tag", rules(History, 447..452), t);

    // Close with a peak that is not the entry.
    let input = span(0, 1);
    let mut peak = input.changes[0].entry.digest();
    peak[0] ^= 1;
    let digest = sha(&[&[2], &1u64.to_be_bytes(), &peak]);
    let mut t = fill_with(&input, |w| {
        let slot = native::limbs(peak).map(F::from_u32);
        w.rows[CHANGE_PASS].slot = slot;
        w.rows[CLOSE + 63].slot = slot;
        for (i, row) in w.rows[CLOSE..].iter_mut().enumerate() {
            row.aux = digest.map(F::from_u8);
            if i >= 33 {
                row.ybits = std::array::from_fn(|b| F::from_u8(digest[i - 33] >> b & 1));
            }
        }
        list_block(w, 2).bytes[9] ^= 1;
    });
    let mut end = input.fill().unwrap().0;
    end.digest = digest;
    t.public[0] = crate::public_values(input.start, end).unwrap().to_vec();
    needed("new peak is the entry", rules(History, 430..446), t);
}

fn list_block(w: &mut Witness, family: usize) -> &mut hash_air::Block {
    match &mut w.families[family] {
        hash_air::Family::List(blocks) => &mut blocks[0],
        _ => unreachable!(),
    }
}

#[test]
fn carry_recurrence() {
    let t = row(66, |r| r.live = F::ONE);
    assert_eq!(Omit::default().failures(&t, 0), [429]);
    refuse("carry continues", t);
}

#[test]
fn segments() {
    let mut t = fill(&span(1, 2));
    tree_row(&mut t, 2)[SEQ] = F::TWO;
    needed("segment number", rules(Tree, [224]), t);
    let mut t = fill(&span(1, 2));
    edit_tape(tree_row(&mut t, 2), |r| r.cnt += F::ONE);
    needed("leaf count", rules(Tree, [223]), t);

    let later = edited(&span(1, 2), |i| i.changes[0].entry.time += 1);
    let mut t = fill(&later);
    let time = later.changes[0].entry.time as u32;
    let limbs = [time >> 24, time >> 8 & 0xffff, time & 255].map(F::from_u32);
    tree_row(&mut t, 0)[TIME..TAG].copy_from_slice(&limbs);
    needed("one time per segment", rules(Tree, 226..229), t);
}

#[test]
fn keys_lie_under_the_shard() {
    let one = span(0, 1);
    let mut wrong = one.changes[0].env.batch[0].0;
    wrong[0] ^= 128;
    let under = |shard| fill(&edited(&one, |i| set_shard(i, shard)));

    needed("last limb", rules(Tree, [345]), under(prefix(&wrong, 1)));
    let mut t = under(prefix(&wrong, 1));
    edit_tape(tree_row(&mut t, 0), |r| r.lb[0] = F::ONE - r.lb[0]);
    needed("key bits", rules(Tree, [344]), t);
    let limbs = (313..344).step_by(2).chain([343]);
    needed("whole limbs", rules(Tree, limbs), under(prefix(&wrong, 16)));

    // Read the 16-bit prefix 0x8000 as the empty one.
    let mut t = under(shard(&[0x80, 0, 0x80]));
    for row in t.tables[1]
        .values
        .as_chunks_mut::<{ tree_air::WIDTH }>()
        .0
        .iter_mut()
    {
        (row[J], row[J + 1], row[I]) = (F::ONE, F::ZERO, F::ONE);
    }
    let first = u16::from_be_bytes([wrong[0] ^ 128, wrong[1]]);
    edit_tape(tree_row(&mut t, 0), |r| {
        r.lb = std::array::from_fn(|b| F::from_u16(first >> (15 - b) & 1));
    });
    needed("zeros after the end", rules(Tree, (314..343).step_by(2)), t);

    let mut t = fill(&one);
    let cells = &mut t.tables[1].values;
    cells[TAG] = F::from_u32(0x4000);
    (cells[I], cells[I + 1]) = (F::ZERO, F::ONE);
    needed("one shard", rules(Tree, 229..278), t);
}

#[test]
fn list_messages() {
    use hash_air::columns::{LONG, STEP, WIDTH};
    let cases = [
        ("mode within a block", 540, LONG, F::ZERO),
        ("step within a block", 541, STEP, F::ONE),
    ];
    for (label, number, column, value) in cases {
        let mut t = fill(&span(0, 1));
        let mut rows = t.tables[2].values.as_chunks_mut::<{ WIDTH }>().0.iter_mut();
        rows.find(|r| r[LONG] == F::ONE).unwrap();
        // The second row of a block offers nothing to the lookup.
        rows.next().unwrap()[column] = value;
        needed(label, rules(Hash, [number]), t);
    }
    for (label, number, column) in [
        ("step of a short block", 458, STEP),
        ("mode off a block", 459, LONG),
    ] {
        let mut t = fill(&span(0, 1));
        let last = t.tables[2].values.len() - WIDTH;
        t.tables[2].values[last + column] = F::ONE;
        needed(label, rules(Hash, [number]), t);
    }
    // These two change the message index too, so leaving out the rule is not enough.
    for (label, number, step) in [("first step", 544, 0), ("next step", 543, 1)] {
        let mut t = fill(&span(2, 3));
        t.tables[2]
            .values
            .as_chunks_mut::<{ WIDTH }>()
            .0
            .iter_mut()
            .skip_while(|r| r[LONG] == F::ZERO || r[STEP] != F::from_u32(step))
            .take_while(|r| r[LONG] == F::ONE)
            .for_each(|r| r[STEP] += F::ONE);
        assert_eq!(Omit::default().failures(&t, 2), [number], "{label}");
        refuse(label, t);
    }
}

#[test]
fn change_tuple() {
    let bind = |label, change, t| {
        let omit = Omit {
            change,
            ..Omit::default()
        };
        needed(label, omit, t);
    };
    let swapped = edited(&span(0, 2), |i| {
        let (a, b) = i.changes.split_at_mut(1);
        std::mem::swap(&mut a[0].env, &mut b[0].env);
        std::mem::swap(&mut a[0].statement, &mut b[0].statement);
    });
    bind("number", 0..1, fill(&swapped));

    let one = span(1, 2);
    let more = edited(&one, |i| i.changes[0].statement.n += 1);
    let mut witness = Witness::default();
    let end = witness.history(&more);
    witness.trees(&one).unwrap();
    bind("n", 1..2, witness.assemble(one.start, end).unwrap());

    let edit = |edit: fn(&mut Input)| fill(&edited(&one, edit));
    let t = edit(|i| {
        i.start.root[2] ^= 1;
        i.changes[0].entry.previous = i.start.root;
    });
    bind("old root", 2..19, t);
    bind(
        "new root",
        19..35,
        edit(|i| i.changes[0].entry.root[2] ^= 1),
    );
    bind("time", 35..38, edit(|i| i.changes[0].entry.time += 1));

    let one = span(0, 1);
    let mut key = one.changes[0].env.batch[0].0;
    key[0] ^= 128;
    let mut t = fill(&edited(&one, |i| set_shard(i, prefix(&key, 1))));
    for row in t.tables[1]
        .values
        .as_chunks_mut::<{ tree_air::WIDTH }>()
        .0
        .iter_mut()
    {
        row[TAG] = F::from_u32(0x8000);
        (row[I], row[I + 1]) = (F::ONE, F::ZERO);
    }
    bind("shard", 38..55, t);
}
