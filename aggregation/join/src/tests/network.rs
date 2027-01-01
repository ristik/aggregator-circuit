//! What the checks of the list of changed shards must refuse: positions, order, idle shards
//! and objects of another type.

use super::*;
use crate::node::list_digest;

#[test]
fn lists_and_idle_shards() {
    let (prover, net) = (&*PROVER, synthetic());
    let context = net.context(0);
    let all = net.shards.iter().map(Vec::len).collect::<Vec<_>>();
    // The first history has one span proof per change, the others one for all changes.
    let mut h = vec![history(prover, &net.shards[0], context).unwrap()];
    let single = |changes: &Vec<Change>| wrap(prover, changes, context);
    h.extend(net.shards[1..].iter().map(single));
    let ends = net.states(&all);
    let starts = net.states(&[0; 4]);
    let ends_of = |changed: &[usize]| {
        (0..4)
            .map(|i| {
                if changed.contains(&i) {
                    ends[i]
                } else {
                    starts[i]
                }
            })
            .collect::<Vec<_>>()
    };
    let anchors = Anchors::genesis(&net.genesis).unwrap();
    let check = |object: &[u8]| {
        check_network(&RELEASE, &net.genesis, &anchors, object).map(|c| c.ends().to_vec())
    };
    let network = |list: Option<&Proof>, ends: &[State]| {
        let checked = check(&prover.network_object(list, ends)?.encode())?;
        assert_eq!(checked, ends);
        Ok(())
    };
    let list = |histories: &[&Proof]| prover.join_all(prover.list(histories).unwrap()).unwrap();
    let join = |l: &Proof, r: &Proof| prover.join(l, r);
    let mut cases = Cases::default();

    let m = prover.list(&h.iter().collect::<Vec<_>>()).unwrap();
    let n01 = join(&m[0], &m[1]).unwrap();
    let n012 = join(&n01, &m[2]).unwrap();
    let n0123 = join(&n012, &m[3]).unwrap();
    cases.accepted("four shards changed", || network(Some(&n0123), &ends));
    cases.accepted("the fourth shard idle", || {
        network(Some(&n012), &ends_of(&[0, 1, 2]))
    });
    cases.accepted("only the first shard changed", || {
        network(Some(&m[0]), &ends_of(&[0]))
    });
    cases.accepted("only the third shard changed", || {
        network(Some(&list(&[&h[2]])), &ends_of(&[2]))
    });
    cases.accepted("no shard changed", || network(None, &starts));

    let edit = |mut states: Vec<State>, f: &dyn Fn(&mut Vec<State>)| {
        f(&mut states);
        states
    };
    const ROLE: &str = "the role does not fit the number of changed shards";
    const NOT_AFTER: &str = "an end state differs from its anchor";
    let three = ends_of(&[0, 1, 2]);
    for (name, why, proof, ends) in [
        ("no proof, one end state differs", ROLE, None, ends_of(&[2])),
        (
            "no proof, an idle shard with another time",
            NOT_AFTER,
            None,
            edit(starts.clone(), &|s| s[3].time += 1),
        ),
        (
            "a proven shard claimed idle",
            REJECTED,
            Some(&n0123),
            three.clone(),
        ),
        (
            "a changed shard that is not in the proof",
            REJECTED,
            Some(&n012),
            ends.clone(),
        ),
        (
            "another changed shard that is not in the proof",
            ROLE,
            Some(&m[0]),
            ends_of(&[0, 2]),
        ),
        (
            "an idle shard with another time",
            NOT_AFTER,
            Some(&n012),
            edit(three.clone(), &|s| s[3].time += 1),
        ),
        (
            "an idle shard with another root",
            NOT_AFTER,
            Some(&n012),
            edit(three, &|s| s[3].root[0] ^= 1),
        ),
        (
            "end states of two shards exchanged",
            REJECTED,
            Some(&n0123),
            edit(ends.clone(), &|s| s.swap(1, 2)),
        ),
        (
            "an end state with another root",
            REJECTED,
            Some(&n0123),
            edit(ends.clone(), &|s| s[2].root[9] ^= 1),
        ),
    ] {
        cases.refused(name, why, || network(proof, &ends));
    }

    // Order and positions of the list.
    let leaf =
        |i: usize, position: u32, digest: Key| prover.merge_leaf(&h[i], position, digest).unwrap();
    let after = |proof: &Proof| list_digest(&proof.statement);
    let skips = leaf(2, 2, after(&m[0]));
    let again = leaf(0, 0, after(&m[0]));
    let misplaced = leaf(0, 0, after(&n01));
    for (name, l, r) in [
        ("position 2 after position 0", &m[0], &skips),
        ("position 0 after position 0", &m[0], &again),
        ("position 0 after positions 0 and 1", &n01, &misplaced),
        ("list parts in reverse order", &m[1], &m[0]),
        ("a later part whose digest does not continue", &m[0], &m[2]),
        ("a history joined with a list part", &h[0], &m[1]),
    ] {
        cases.refused(name, CONFLICT, || join(l, r));
    }
    let from_one = {
        let first = leaf(1, 1, ZERO);
        let second = leaf(2, 2, after(&first));
        join(&first, &second).unwrap()
    };
    let late = wrap(prover, &net.shards[1][1..], context);
    for (name, list, ends) in [
        (
            "a shard listed twice",
            list(&[&h[0], &h[0], &h[1], &h[2], &h[3]]),
            &ends,
        ),
        (
            "shards listed in another order",
            list(&[&h[1], &h[0], &h[2], &h[3]]),
            &ends,
        ),
        (
            "a history that does not start at its anchor",
            list(&[&h[0], &late, &h[2], &h[3]]),
            &ends,
        ),
        (
            "a list that starts at position 1",
            from_one,
            &ends_of(&[1, 2]),
        ),
    ] {
        cases.refused(name, REJECTED, || network(Some(&list), ends));
    }

    // Objects of another type.
    let object = |role: NetworkRole, ends: &[State], proof: &Proof| {
        check(
            &NetworkObject::new(role, ends, proof.statement.weight(), prover.encode(proof)?)?
                .encode(),
        )
    };
    for (name, why, role, changed, proof) in [
        (
            "a merge leaf under the role of the join",
            ROLE,
            NetworkRole::Join,
            &[0][..],
            &m[0],
        ),
        (
            "a join under the role of the merge leaf",
            ROLE,
            NetworkRole::MergeLeaf,
            &[0, 1],
            &n01,
        ),
        (
            "a history as a network of one changed shard",
            REJECTED,
            NetworkRole::MergeLeaf,
            &[0],
            &h[0],
        ),
        (
            "a history as a network of two changed shards",
            REJECTED,
            NetworkRole::Join,
            &[0, 1],
            &h[0],
        ),
    ] {
        cases.refused(name, why, || object(role, &ends_of(changed), proof));
    }
    cases.accepted("a join under its role", || {
        object(NetworkRole::Join, &ends_of(&[0, 1]), &n01)
    });
    let ids = net.ids();
    let history = |id: Shard, proof: &Proof| {
        let bytes = prover.encode(proof)?;
        let object =
            HistoryObject::new(HistoryRole::Join, &ends[0], proof.statement.weight(), bytes)?;
        check_history(&RELEASE, &net.genesis, &anchors, id, &object.encode())
    };
    cases.accepted("the history of the first shard", || history(ids[0], &h[0]));
    cases.refused("a list as the history of a shard", REJECTED, || {
        history(ids[0], &n0123)
    });
    cases.refused("a merge leaf as the history of a shard", REJECTED, || {
        history(ids[0], &m[0])
    });
    cases.refused("a history for another shard", REJECTED, || {
        history(ids[1], &h[0])
    });
    let stranger = Shard::from_bytes(&[0x80]).unwrap();
    cases.refused(
        "a history for a shard outside the scheme",
        "no such shard",
        || history(stranger, &h[0]),
    );
    let one = Genesis::new(0, 0, [0; 32], &[stranger], 0, 0, [0; 32]).unwrap();
    cases.refused(
        "four end states for a scheme of one shard",
        "object: not one end state",
        || {
            let object = prover.network_object(Some(&n0123), &ends)?.encode();
            check_network(&RELEASE, &one, &Anchors::genesis(&one)?, &object)
        },
    );
    let pinned = Layout::ALL.len();
    let over = |input: &Input<'_>, proof: &Proof| {
        prover.merge_leaf.prove(input, &proof.statement, 0, ZERO)
    };
    cases.refused("a merge leaf over a list", CONFLICT, || {
        over(&prover.input(&n01, pinned), &n01)
    });
    cases.refused("a merge leaf over a merge leaf", CONFLICT, || {
        // The merge leaf's key is none of its own permitted keys.
        over(&named(prover.input(&m[0], pinned), pinned), &m[0])
    });
    cases.refused(
        "a merge leaf over a merge leaf, by the prover",
        "a merge leaf takes",
        || prover.merge_leaf(&m[0], 0, ZERO).map(|_| ()),
    );
    cases.refused("position 2^16", "list position out of range", || {
        prover.merge_leaf(&h[0], MAX_SHARDS as u32, ZERO)
    });
    cases.refused("position 2^32 - 1", "list position out of range", || {
        prover.merge_leaf(&h[0], u32::MAX, ZERO)
    });
    cases.finish();
}
