//! Small whole histories: span proofs, wraps, joins, merge leaves and the final checks.

use super::*;

/// The recorded history with one span proof per change.
#[test]
fn recorded_history() {
    let (prover, net) = (&*PROVER, recorded());
    let changes = &net.shards[0];
    let history = history(prover, changes, net.context(0)).unwrap();
    assert_eq!((history.role, history.statement.weight()), (Role::Join, 12));
    let end = changes[11].end;
    let anchors = Anchors::genesis(&net.genesis).unwrap();
    let object = prover.history_object(&history, &end).unwrap().encode();
    let checked = check_history(&RELEASE, &net.genesis, &anchors, net.ids()[0], &object);
    assert_eq!(checked.unwrap(), end);
    let list = prover.merge_leaf(&history, 0, ZERO).unwrap();
    let object = prover.network_object(Some(&list), &[end]).unwrap().encode();
    println!("{} bytes, weight {}", object.len(), list.statement.weight());
    let checked = check_network(&RELEASE, &net.genesis, &anchors, &object).unwrap();
    assert_eq!(checked.ends(), [end]);
    // One span proof for all changes gives the same 75 elements.
    let whole = open(changes);
    assert_eq!(
        whole.public[0],
        history.statement.elements()[..whole.public[0].len()]
    );
}

/// Four shards, one without a change, wraps of all three layouts.
#[test]
fn network_with_an_idle_shard() {
    let (prover, net) = (&*PROVER, synthetic());
    let take = [4, 4, 2, 0];
    let (histories, object) = checkpoint(prover, &net, net.context(0), &[0; 4], &take);
    let ends = net.states(&take);
    let anchors = Anchors::genesis(&net.genesis).unwrap();
    let checked = check_network(&RELEASE, &net.genesis, &anchors, &object).unwrap();
    assert_eq!(checked.ends(), ends);
    println!("{} bytes", object.len());
    // Each history alone is a final object too.
    for ((id, end), history) in net.ids().into_iter().zip(ends).zip(&histories) {
        let object = match history {
            Some(history) => prover.history_object(history, &end).unwrap(),
            None => HistoryObject::new(HistoryRole::Unchanged, &end, 0, vec![]).unwrap(),
        };
        let checked = check_history(&RELEASE, &net.genesis, &anchors, id, &object.encode());
        assert_eq!(checked.unwrap(), end);
    }
}

/// Finished objects as the start of longer ones: a history gets a second span, a list a second
/// shard.
#[test]
fn resumed_objects() {
    let (prover, net) = (&*PROVER, synthetic());
    let context = net.context(0);
    let anchors = Anchors::genesis(&net.genesis).unwrap();
    let ids = net.ids();
    let part = |i: usize, from, to| wrap(prover, &net.shards[i][from..to], context);

    let end = net.shards[0][0].end;
    let object = prover.history_object(&part(0, 0, 1), &end).unwrap();
    let resume = |id, object: &[u8]| resume_history(&RELEASE, &net.genesis, &anchors, id, object);
    let (state, before) = resume(ids[0], &object.encode()).unwrap();
    assert_eq!(state, end);
    let history = prover.join(&before.unwrap(), &part(0, 1, 2)).unwrap();

    let list = prover.append(None, &history).unwrap();
    let states = net.states(&[2, 0, 0, 0]);
    let object = prover.network_object(Some(&list), &states).unwrap();
    let resume_list = |object: &[u8]| resume_network(&RELEASE, &net.genesis, &anchors, object);
    let (checkpoint, list) = resume_list(&object.encode()).unwrap();
    assert_eq!(checkpoint.ends(), states);
    let other = part(1, 0, 1);
    let list = prover.append(list.as_ref(), &other).unwrap();
    let states = net.states(&[2, 1, 0, 0]);
    let object = prover.network_object(Some(&list), &states).unwrap();
    let checked = check_network(&RELEASE, &net.genesis, &anchors, &object.encode()).unwrap();
    assert_eq!(checked.ends(), states);
    assert_eq!(list.statement.weight(), 5);

    // Without a change there is no proof to go on from.
    let states = net.states(&[0; 4]);
    let none = HistoryObject::new(HistoryRole::Unchanged, &states[0], 0, vec![]).unwrap();
    assert!(resume(ids[0], &none.encode()).unwrap().1.is_none());
    assert!(resume_list(&unchanged(&states)).unwrap().1.is_none());

    let mut cases = Cases::default();
    cases.refused(
        "a history in place of the list",
        "not a part of the list of changed shards",
        || prover.append(Some(&history), &other),
    );
    let object = prover
        .history_object(&other, &net.shards[1][0].end)
        .unwrap();
    cases.refused("the history of another shard", REJECTED, || {
        resume(ids[0], &object.encode())
    });
    cases.finish();
}
