//! Valid spans of every kind are proven and verified.
use super::{shard::*, *};
use crate::proof::EF;
use crate::{Digest, Entry, Error, SHAPES, longest, prove, public_values, verify, wire};
use p3_air::AirLayout;
use p3_batch_stark::symbolic::get_log_num_quotient_chunks;
use p3_lookup::LogUpGadget;
use serde_json::Value;

pub fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

pub fn list<T>(value: &Value, item: impl FnMut(&Value) -> T) -> Vec<T> {
    value.as_array().unwrap().iter().map(item).collect()
}

/// A span in a test file: `start`, `peaks` and `changes` as pairs of entry and proof.
pub fn load(value: &Value) -> Vec<Step> {
    let start = State::decode(&bytes(&value["start"])).unwrap();
    let peaks = list(&value["peaks"], |x| bytes(x).try_into().unwrap());
    let change = |x: &Value| (Entry::decode(&bytes(&x[0])).unwrap(), bytes(&x[1]));
    let changes = list(&value["changes"], change);
    replay(start, &peaks, changes.iter().map(|(e, p)| (*e, &p[..]))).unwrap()
}

fn prove_steps(steps: &[Step]) -> Result<(State, Vec<u8>), Error> {
    let changes: Vec<_> = steps.iter().map(|s| (s.entry, &s.proof[..])).collect();
    prove(steps[0].start, &steps[0].peaks, &changes)
}

fn longest_of(steps: &[Step]) -> Result<usize, Error> {
    let changes: Vec<_> = steps.iter().map(|s| (s.entry, &s.proof[..])).collect();
    longest(steps[0].start, &steps[0].peaks, &changes)
}

/// The search ends at the last change that still fits, from the start and later on.
#[test]
fn longest_span() {
    let steps = steps(shard(ROOT), 460, 1);
    let n = longest_of(&steps).unwrap();
    let fits = |steps: &[Step]| input(steps).fill().map(|_| ());
    assert_eq!(fits(&steps[..n]), Ok(()));
    assert_eq!(fits(&steps[..=n]), Err(Error::Capacity));
    assert_eq!(longest_of(&steps[n..]), Ok(steps.len() - n));
    assert_eq!(longest_of(&steps[..1]), Ok(1));
    assert_eq!(longest(steps[0].start, &[], &[]), Err(Error::Statement));
}

/// Prove through the public interface. The end must be the checker's.
fn proven(steps: &[Step]) -> Vec<u8> {
    let (end, proof) = prove_steps(steps).unwrap();
    assert_eq!(end, steps.last().unwrap().end);
    proof
}

/// The checker's vectors, with the proofs written again from the leaves.
fn vectors() -> Vec<Step> {
    let file: Value = serde_json::from_str(include_str!("../../../testdata/history.json")).unwrap();
    let mut builder = Builder::new(shard(ROOT));
    let blocks = file["blocks"].as_array().unwrap();
    list(&file["entries"], |x| {
        let entry = Entry::decode(&bytes(&x["entry"])).unwrap();
        let mut rounds = blocks.iter().filter(|b| b["index"] == entry.round);
        let block = rounds.next().unwrap();
        let batch = list(&block["leaves"], |x| {
            [&x[0], &x[1]].map(|x| bytes(x).try_into().unwrap()).into()
        });
        let step = builder.insert(&batch, entry.round, entry.time);
        assert_eq!(step.entry, entry);
        assert_eq!(step.end.encode()[..], bytes(&x["state"]));
        step
    })
}

/// Adjacent spans join by comparing public values, and the rest belongs to the whole span.
fn joins(a: &[Step], b: &[Step]) {
    let [left, right] = [a, b].map(|x| fill(&input(x)).public.remove(0));
    assert_eq!(left[..11], right[..11]);
    assert_eq!(left[43..], right[11..43]);
    let whole = public_values(a[0].start, b[b.len() - 1].end).unwrap();
    assert_eq!([&left[..43], &right[43..]].concat(), whole);
}

#[test]
fn vectors_and_resumed_spans() {
    let steps = vectors();
    for cut in 1..steps.len() {
        let (a, b) = steps.split_at(cut);
        joins(a, b);
        if [1, 7, 8, 18].contains(&cut) {
            proven(a);
            proven(b);
        }
    }
    let proof = proven(&steps[7..12]);
    let (start, end) = (steps[7].start, steps[11].end);
    assert_eq!(verify(&proof, start, end), Ok(()));
    for (a, b) in [
        (steps[6].start, end),
        (start, steps[10].end),
        (end, start),
        (
            State {
                time: start.time + 1,
                ..start
            },
            end,
        ),
        (
            State {
                leaves: start.leaves - 1,
                ..start
            },
            end,
        ),
        (
            start,
            State {
                leaves: end.leaves + 1,
                ..end
            },
        ),
    ] {
        assert_eq!(verify(&proof, a, b), Err(Error::InvalidProof));
    }
    let moved = State {
        shard: shard(&[0x40]),
        ..end
    };
    assert_eq!(verify(&proof, start, moved), Err(Error::Statement));
}

#[test]
fn small_profiles() {
    for id in [0x20, 0x60, 0xa0, 0xe0] {
        for n in [1, 3, 12] {
            proven(&steps(shard(&[id]), 4, n));
        }
    }
    let file: Value = serde_json::from_str(include_str!("../../testdata/regen13.json")).unwrap();
    let steps = load(&file);
    assert_eq!(steps.len(), 12);
    proven(&steps);
}

/// One shard of four with changes of very different sizes, resumed after the second.
#[test]
fn changes_of_different_sizes() {
    let mut builder = Builder::new(shard(&[0x20]));
    let steps: Vec<_> = (1..)
        .zip([2, 250, 250, 1])
        .map(|(round, n)| builder.grow(n, round, 1_755_000_000 + round))
        .collect();
    for cut in 1..steps.len() {
        joins(&steps[..cut], &steps[cut..]);
    }
    proven(&steps[..2]);
    proven(&steps[2..]);
}

/// The decoder's fixed sizes are those that Plonky3 derives from the tables.
#[test]
fn sizes_in_the_encoding() {
    for shape in SHAPES {
        let circuit = Circuit::cached(shape);
        for (i, table) in circuit.airs.iter().enumerate() {
            let lookups = &circuit.data.common.lookups[i];
            let layout = AirLayout::from_air::<F>(table);
            let gadget = LogUpGadget::new();
            assert_eq!(
                wire::widths(i),
                (layout.main_width, (lookups.len() + 1) * wire::EXT)
            );
            let chunks = get_log_num_quotient_chunks::<F, EF, _, _>(
                table,
                layout,
                1 << shape.0,
                lookups,
                0,
                &gadget,
            );
            assert_eq!(1 << chunks, wire::QUOTIENT_CHUNKS);
        }
    }
}

#[test]
fn every_layout_and_its_encoding() {
    let spans = [
        steps(shard(ROOT), 2, 1),
        steps(shard(ROOT), 1, 250),
        steps(shard(ROOT), 2, 500),
    ];
    for (steps, shape) in spans.iter().zip(SHAPES) {
        let proof = proven(steps);
        assert_eq!((proof[5].into(), proof[6].into()), shape);
        let check = |proof: &[u8]| verify(proof, steps[0].start, steps.last().unwrap().end);
        assert_eq!(check(&proof), Ok(()));
        assert_eq!(check(&proof[..proof.len() - 1]), Err(Error::Encoding));
        assert_eq!(check(&[&proof[..], &[0]].concat()), Err(Error::Encoding));
        assert_eq!(
            check(&vec![0; crate::MAX_PROOF_BYTES + 1]),
            Err(Error::Encoding)
        );
        for (position, error) in [(0, Error::Layout), (4, Error::Layout), (5, Error::Layout)] {
            let mut bad = proof.clone();
            bad[position] ^= 1;
            assert_eq!(check(&bad), Err(error));
        }
        // A collection length, then field elements across the proof.
        for (position, mask) in [
            (7, 0x40),
            (20, 1),
            (proof.len() / 2, 1),
            (proof.len() - 40, 1),
        ] {
            let mut bad = proof.clone();
            bad[position] ^= mask;
            let error = check(&bad).unwrap_err();
            assert!(
                [Error::Encoding, Error::InvalidProof].contains(&error),
                "{error:?}"
            );
        }
        let (_, decoded) = wire::decode(&proof).unwrap();
        assert_eq!(wire::encode(shape, &decoded).unwrap(), proof);
    }
    let too_long = steps(shard(ROOT), 1, 3000);
    assert_eq!(prove_steps(&too_long).err(), Some(Error::Capacity));
    assert_eq!(longest_of(&too_long), Err(Error::Capacity));
}

#[test]
fn times_and_prefixes() {
    let tx: Digest = [7; 32];
    let key = sha(&[b"key"]);
    for time in [1 << 16, u32::MAX.into()] {
        proven(&[Builder::new(shard(ROOT)).insert(&[(key, tx)], 1, time)]);
    }
    for depth in [0, 1, 7, 8, 15, 16, 17, 127, 255, 256] {
        let step = Builder::new(prefix(&key, depth)).insert(&[(key, tx)], 1, 70_000);
        let mut input = input(&[step]);
        assert!(accepted(&fill(&input)), "depth {depth}");
        if depth > 0 {
            let mut other = key;
            other[(depth - 1) / 8] ^= 128 >> ((depth - 1) % 8);
            input.start.shard = prefix(&other, depth);
            input.changes[0].entry.shard = input.start.shard;
            refuse(&format!("prefix of {depth} bits"), fill(&input));
        }
    }
}

/// One change after `count` others, which have arbitrary peaks. A span proof does
/// not show that its start was ever reached.
fn resumed(count: u64, round: u64) -> Step {
    let mut step = steps(shard(ROOT), 2, 1).remove(1);
    step.peaks = (0..count.count_ones()).map(|i| [i as u8; 32]).collect();
    step.entry.round = round + 1;
    step.start = State {
        count,
        round,
        leaves: count,
        digest: sha(&[&[2], &count.to_be_bytes(), step.peaks.as_flattened()]),
        ..step.start
    };
    step
}

#[test]
fn counters_and_levels() {
    for count in [
        1,
        255,
        (1 << 24) - 1,
        (1 << 48) - 1,
        (1 << 63) - 1,
        u64::MAX - 1,
    ] {
        let step = resumed(count, count);
        proven(&replay(step.start, &step.peaks, [(step.entry, &step.proof[..])]).unwrap());
    }
    let edits: [(&str, fn(&mut State)); 3] = [
        ("leaves", |s| s.leaves = u64::MAX),
        ("round", |s| s.round = u64::MAX),
        ("time", |s| s.time = u64::MAX),
    ];
    for (label, edit) in edits {
        let mut input = input(&[resumed(5, 5)]);
        edit(&mut input.start);
        refuse(label, fill(&input));
    }
    let full = resumed(u64::MAX, 5);
    let mut input = input(&[resumed(5, 5)]);
    (input.start, input.peaks) = (full.start, full.peaks.clone());
    refuse("count", fill(&input));
    assert_eq!(prove_steps(&[full]).err(), Some(Error::Overflow));
}

/// `cargo test --release -- --ignored --nocapture measure`
#[test]
#[ignore = "prints times"]
fn measure() {
    let spans = [(1, 1), (12, 1), (100, 1), (1, 250), (1, 1000)];
    for (changes, n) in spans {
        let steps = steps(shard(ROOT), changes, n);
        let seconds = |run: &dyn Fn()| {
            let mut times = [0; 5].map(|_| {
                let start = std::time::Instant::now();
                run();
                start.elapsed().as_secs_f64()
            });
            times.sort_by(f64::total_cmp);
            times[2]
        };
        let proof = proven(&steps);
        let prove = seconds(&|| drop(proven(&steps)));
        let end = steps[steps.len() - 1].end;
        let check = seconds(&|| verify(&proof, steps[0].start, end).unwrap());
        let shape = (proof[5], proof[6]);
        let size = proof.len();
        println!(
            "{changes} x {n}: {shape:?}, prove {prove:.3} s, verify {check:.3} s, {size} bytes"
        );
    }
}
