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
