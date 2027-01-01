//! Histories over two segments: under one release, and under two releases with the
//! transition between them.

use super::*;
use crate::node::{Host, Join};
use p3_circuit_prover::CircuitVerifier;

const FIRST: [usize; 4] = [2, 1, 0, 3];
const ALL: [usize; 4] = [4, 4, 2, 3];

/// The network state as the history crate computes it.
fn end_of(net: &Net, take: &[usize]) -> [u8; 40] {
    history::Network::new(&net.genesis, &net.states(take))
        .unwrap()
        .state()
        .encode()
}

fn chain(
    net: &Net,
    releases: &[&Release],
    steps: Vec<Step>,
    objects: &[&[u8]],
) -> Result<Checkpoint, String> {
    check_chain(&net.genesis, &Schedule::new(steps)?, releases, objects)
}

#[test]
fn two_segments_under_one_release() {
    let (prover, net) = (&*PROVER, synthetic());
    let release = &*RELEASE;
    let (_, object0) = checkpoint(prover, &net, net.context(0), &[0; 4], &FIRST);
    let (histories, object1) = checkpoint(prover, &net, net.context(1), &FIRST, &ALL);
    let (ends0, ends1) = (net.states(&FIRST), net.states(&ALL));
    let s = |segment: u32| step(segment, release);
    let chain = |steps: Vec<Step>, objects: &[&[u8]]| chain(&net, &[release], steps, objects);
    let mut cases = Cases::default();

    let whole = chain(vec![s(0), s(1)], &[&object0, &object1]).unwrap();
    assert_eq!((whole.segment(), whole.ends()), (1, &ends1[..]));
    assert_eq!(whole.network().encode(), end_of(&net, &ALL));
    let first = chain(vec![s(0)], &[&object0]).unwrap();
    assert_eq!(first.ends(), ends0);
    assert_eq!(first.network().encode(), end_of(&net, &FIRST));

    let idle = unchanged(&ends1);
    cases.accepted("a third segment without a change", || {
        chain(vec![s(0), s(1), s(2)], &[&object0, &object1, &idle])
    });
    let none = unchanged(&net.states(&[0; 4]));
    const ROLE: &str = "the role does not fit the number of changed shards";
    for (name, why, steps, objects) in [
        (
            "the objects exchanged",
            REJECTED,
            2,
            vec![&object1, &object0],
        ),
        (
            "the object of segment 0 as segment 1",
            ROLE,
            2,
            vec![&object0, &object0],
        ),
        (
            "the object of segment 1 from the genesis",
            REJECTED,
            1,
            vec![&object1],
        ),
        (
            "segment 0 without a change, then the object of segment 1",
            REJECTED,
            2,
            vec![&none, &object1],
        ),
        (
            "the object of segment 1 as segment 2",
            ROLE,
            3,
            vec![&object0, &object1, &object1],
        ),
    ] {
        let objects = objects.into_iter().map(|o| &o[..]).collect::<Vec<_>>();
        cases.refused(name, why, || chain((0..steps).map(s).collect(), &objects));
    }
    // The same change of the third shard with the contexts of both segments.
    let mut one = ends0.clone();
    one[2] = net.shards[2][0].end;
    let object = |segment: u32| {
        let wrap = wrap(prover, &net.shards[2][..1], net.context(segment));
        let list = prover.merge_leaf(&wrap, 0, ZERO).unwrap();
        prover.network_object(Some(&list), &one).unwrap().encode()
    };
    let (right, stale) = (object(1), object(0));
    cases.accepted("one change in segment 1", || {
        chain(vec![s(0), s(1)], &[&object0, &right])
    });
    cases.refused(
        "the same change with the context of segment 0",
        REJECTED,
        || chain(vec![s(0), s(1)], &[&object0, &stale]),
    );
    // The history of the second shard in segment 1.
    let id = net.ids()[1];
    let object = prover
        .history_object(histories[1].as_ref().unwrap(), &ends1[1])
        .unwrap()
        .encode();
    let history = |steps: Vec<Step>, closing: &[&[u8]], id: Shard| {
        check_chain_history(
            &net.genesis,
            &Schedule::new(steps)?,
            &[release],
            closing,
            id,
            &object,
        )
    };
    cases.accepted("a history in segment 1", || {
        assert_eq!(history(vec![s(0), s(1)], &[&object0], id)?, ends1[1]);
        Ok(())
    });
    cases.refused("  checked in segment 0", REJECTED, || {
        history(vec![s(0)], &[], id)
    });
    cases.refused(
        "  without the closing checkpoint",
        "schedule: one closing checkpoint",
        || history(vec![s(0), s(1)], &[], id),
    );
    cases.refused("  with another closing checkpoint", REJECTED, || {
        history(vec![s(0), s(1)], &[&object1], id)
    });
    cases.refused("  for another shard", REJECTED, || {
        history(vec![s(0), s(1)], &[&object0], net.ids()[0])
    });
    cases.finish();
}

/// Segment 1 is proven under a second release whose five keys all differ.
#[test]
fn transition_to_another_release() {
    let net = synthetic();
    let context1 = context_of(&SECOND, &net.genesis, 1);
    let second = Prover::build(SECOND, mark).unwrap();
    let manifest = second.manifest().unwrap();
    let release_b = &Release::load(&manifest.encode(), &manifest.id(), &SECOND).unwrap();
    let (_, object1) = checkpoint(&second, &net, context1, &FIRST, &ALL);
    let (prover, release_a) = (&*PROVER, &*RELEASE);
    let (_, object0) = checkpoint(prover, &net, net.context(0), &[0; 4], &FIRST);
    let keys = |r: &Release| {
        let mut keys = Layout::ALL.map(|l| r.wrap(l).key()).to_vec();
        keys.extend([r.merge_leaf().key(), r.join().key()]);
        keys
    };
    assert!(keys(release_a).iter().all(|k| !keys(release_b).contains(k)));
    let mut cases = Cases::default();

    let (a, b) = (|n: u32| step(n, release_a), |n: u32| step(n, release_b));
    let releases = [release_a, release_b];
    let chain = |steps: Vec<Step>, objects: &[&[u8]]| chain(&net, &releases, steps, objects);
    let both: [&[u8]; 2] = [&object0, &object1];
    let whole = chain(vec![a(0), b(1)], &both).unwrap();
    assert_eq!(whole.ends(), net.states(&ALL));
    let closing = |mut step: Step, state: [u8; 40]| {
        step.closing = Some(state);
        step
    };
    let (closing0, closing1) = (end_of(&net, &FIRST), end_of(&net, &ALL));
    cases.accepted("the schedule pins both closing states", || {
        chain(
            vec![closing(a(0), closing0), closing(b(1), closing1)],
            &both,
        )
    });
    let none = unchanged(&net.states(&[0; 4]));
    let mut pin = b(1);
    pin.pin[0] ^= 1;
    let mut name = b(1);
    name.specification = *Profile::V2.specification;
    let mut ascii = b(1);
    ascii.specification[0] = 0xc3;
    const CLOSED: &str = "schedule: the segment is not closed";
    const NUMBERS: &str = "schedule: segments must be numbered";
    const COUNT: &str = "schedule: one closing checkpoint per closed segment";
    for (what, why, steps, objects) in [
        (
            "both under the first release",
            REJECTED,
            vec![a(0), a(1)],
            &both[..],
        ),
        (
            "both under the second release",
            REJECTED,
            vec![b(0), b(1)],
            &both,
        ),
        ("the releases exchanged", REJECTED, vec![b(0), a(1)], &both),
        (
            "the objects exchanged",
            REJECTED,
            vec![a(0), b(1)],
            &[&object1, &object0],
        ),
        (
            "another closing state pinned for segment 0",
            CLOSED,
            vec![closing(a(0), closing1), b(1)],
            &both,
        ),
        (
            "another closing state pinned for segment 1",
            CLOSED,
            vec![a(0), closing(b(1), closing0)],
            &both,
        ),
        (
            "segment 0 without a change, its closing state pinned",
            CLOSED,
            vec![closing(a(0), closing0), b(1)],
            &[&none, &object1],
        ),
        ("no segment", "schedule: no segment", vec![], &both),
        (
            "a schedule that starts at segment 1",
            NUMBERS,
            vec![a(1), b(2)],
            &both,
        ),
        ("segments 0 and 2", NUMBERS, vec![a(0), b(2)], &both),
        ("segment 0 twice", NUMBERS, vec![a(0), b(0)], &both),
        ("two objects for one segment", COUNT, vec![a(0)], &both),
        (
            "one object for two segments",
            COUNT,
            vec![a(0), b(1)],
            &[&object0],
        ),
        (
            "a pin no release has",
            "schedule: no loaded release",
            vec![a(0), pin],
            &both,
        ),
        (
            "another specification for the pin",
            "schedule: the pinned release has another",
            vec![a(0), name],
            &both,
        ),
        (
            "a specification that is not ASCII",
            "schedule: a specification ID",
            vec![a(0), ascii],
            &both,
        ),
    ] {
        cases.refused(what, why, || chain(steps, objects));
    }
    cases.refused(
        "the second manifest under the first pin",
        "the manifest is not the pinned one",
        || Release::load(&manifest.encode(), &V2_PIN, &SECOND),
    );
    cases.refused(
        "the second manifest under the first profile",
        "manifest of another specification",
        || Release::load(&manifest.encode(), &manifest.id(), &Profile::V2),
    );

    // Proofs of the first release with the statements of the second, as children.
    let opened = (1..4)
        .map(|i| open(&net.shards[1][i..=i]))
        .collect::<Vec<_>>();
    let old = [0, 1].map(|i| wrap_carrying(prover, &opened[i], context1, second.key()));
    let new = [0, 1, 2].map(|i| wrap_carrying(&second, &opened[i], context1, second.key()));
    let old_join = prover.join(&old[0], &old[1]).unwrap();
    let new_join = second.join(&new[0], &new[1]).unwrap();
    assert_eq!(old_join.statement, new_join.statement);
    let join =
        |proof: &Proof, verifier: &CircuitVerifier<Outer>, key, selector: usize, right: &Proof| {
            let stated = proof.statement.digest();
            let left = Input {
                proof: &proof.proof,
                stated,
                key,
                selectors: (0..5).map(|i| i == selector).collect(),
                host: Host {
                    verifier,
                    proof: &proof.proof,
                    stated,
                },
            };
            let own = Join::own_inputs(&proof.statement, &right.statement);
            second
                .join
                .prove(&left, &child(&second, right), &lift(&own))
        };
    let (old_v, new_v) = (prover.verifier(Role::Join), second.verifier(Role::Join));
    cases.accepted("a join of the second release over its own join", || {
        join(&new_join, new_v, new_v, 4, &new[2])
    });
    for (name, key, selector) in [
        ("a join of the first release, its key given", old_v, 4),
        (
            "a join of the first release, the second one's key given",
            new_v,
            4,
        ),
        (
            "a join of the first release named as the merge leaf",
            old_v,
            3,
        ),
    ] {
        cases.refused(name, CONFLICT, || {
            join(&old_join, old_v, key, selector, &new[2])
        });
    }
    let Role::Wrap(layout) = old[0].role else {
        unreachable!()
    };
    let (old_v, new_v) = (prover.verifier(old[0].role), second.verifier(old[0].role));
    for (name, key) in [
        ("a wrap of the first release, its key given", old_v),
        (
            "a wrap of the first release, the second one's key given",
            new_v,
        ),
    ] {
        cases.refused(name, CONFLICT, || {
            join(&old[0], old_v, key, layout.index(), &new[1])
        });
    }
    cases.finish();
}
