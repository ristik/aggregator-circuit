use history::{
    Chain, Digest, Entry, Error, Mmr, Shard, State, advance, check_certificate, genesis,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../testdata/history.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn digest(value: &Value) -> Digest {
    bytes(value).try_into().unwrap()
}

#[test]
fn encodings_and_paths_match_model() {
    let v = vectors();
    let shard = Shard::from_bytes(&[0x80]).unwrap();
    assert_eq!(
        genesis(3, 5, core::array::from_fn(|i| i as u8), &[shard]),
        digest(&v["genesis"])
    );
    let mut list = Mmr::default();
    assert_eq!(list.digest(), digest(&v["empty"]));
    assert_eq!(Chain::new(shard).state().digest, list.digest());
    let mut entries = Vec::new();
    for row in v["entries"].as_array().unwrap() {
        let data = bytes(&row["entry"]);
        let entry = Entry::decode(&data).unwrap();
        assert_eq!(entry.encode().as_slice(), data);
        assert!(Entry::decode(&data[..data.len() - 1]).is_err());
        let data = bytes(&row["state"]);
        let state = State::decode(&data).unwrap();
        assert_eq!(state.encode().as_slice(), data);
        entries.push(entry);
        list.append(&entry).unwrap();
        assert_eq!(list.digest(), state.digest);
        assert_eq!(state.count, entries.len() as u64);
        assert!(list.path(state.count).is_none());
        let peaks: Vec<_> = row["peaks"]
            .as_array()
            .unwrap()
            .iter()
            .map(digest)
            .collect();
        for (i, e) in entries.iter().enumerate() {
            let path = list.path(i as u64).unwrap();
            let siblings: Vec<_> = row["paths"][i]
                .as_array()
                .unwrap()
                .iter()
                .map(digest)
                .collect();
            assert_eq!(path.siblings, siblings);
            let mut other = peaks.clone();
            let mut start = 0;
            for (p, h) in (0..64)
                .rev()
                .filter(|h| state.count & (1 << h) != 0)
                .enumerate()
            {
                start += 1u64 << h;
                if (i as u64) < start {
                    other.remove(p);
                    break;
                }
            }
            assert_eq!(path.other_peaks, other);
            assert!(path.check(e, state.count, state.digest));
            assert!(!path.check(e, state.count + 1, state.digest));
        }
    }
}

#[test]
fn transition_checks_plain_envelopes() {
    let v = vectors();
    let first = Entry::decode(&bytes(&v["entries"][0]["entry"])).unwrap();
    let mut chain = Chain::new(first.shard);
    let initial = chain.state();
    let leaf = &v["blocks"][0]["leaves"][0];
    let mut proof = vec![0, 0, 0, 1];
    proof.extend(bytes(&leaf[0]));
    proof.extend([0, 32]);
    proof.extend(bytes(&leaf[1]));
    proof.push(1);
    let mut changed = proof.clone();
    changed[38] ^= 1;
    assert_eq!(advance(&mut chain, &first, &changed), Err(Error::Proof));
    assert_eq!(
        advance(
            &mut chain,
            &Entry {
                time: first.time + 1,
                ..first
            },
            &proof
        ),
        Err(Error::Proof)
    );
    assert_eq!(
        advance(
            &mut chain,
            &Entry {
                previous: [1; 32],
                ..first
            },
            &proof
        ),
        Err(Error::Root)
    );
    assert_eq!(advance(&mut chain, &first, &[0; 4]), Err(Error::Proof));
    assert_eq!(chain.state(), initial);
    let state = advance(&mut chain, &first, &proof).unwrap();
    assert_eq!(state.encode().as_slice(), bytes(&v["entries"][0]["state"]));
    assert_eq!(advance(&mut chain, &first, &proof), Err(Error::Round));
    assert_eq!(
        advance(
            &mut chain,
            &Entry {
                round: first.round + 1,
                previous: first.root,
                ..first
            },
            &proof
        ),
        Err(Error::Root)
    );
    assert_eq!(chain.state(), state);
}

#[test]
fn certificate_intervals() {
    let v = vectors();
    let rows = v["entries"].as_array().unwrap();
    let entries: Vec<_> = rows
        .iter()
        .map(|r| Entry::decode(&bytes(&r["entry"])).unwrap())
        .collect();
    let state = State::decode(&bytes(&rows.last().unwrap()["state"])).unwrap();
    let mut list = Mmr::default();
    for e in &entries {
        list.append(e).unwrap();
    }
    let paths: Vec<_> = (0..state.count).map(|i| list.path(i).unwrap()).collect();
    let proof = |i: usize| Some((&entries[i], &paths[i]));
    let change = entries[0];
    assert!(check_certificate(&state, &change, proof(0), None));
    assert!(!check_certificate(
        &state,
        &Entry {
            time: change.time + 1,
            ..change
        },
        proof(0),
        None
    ));
    assert!(!check_certificate(&state, &change, proof(1), None));
    let mut bad = paths[0].clone();
    bad.siblings[0][0] ^= 1;
    assert!(!check_certificate(
        &state,
        &change,
        Some((&change, &bad)),
        None
    ));
    let mut bad = paths[0].clone();
    bad.other_peaks.pop();
    assert!(!bad.check(&change, state.count, state.digest));
    let empty = Entry {
        previous: change.root,
        round: change.round + 1,
        ..change
    };
    assert!(check_certificate(&state, &empty, proof(0), proof(1)));
    for round in [change.round, entries[1].round, entries[1].round + 1] {
        assert!(!check_certificate(
            &state,
            &Entry { round, ..empty },
            proof(0),
            proof(1)
        ));
    }
    assert!(!check_certificate(&state, &empty, proof(0), None));
    assert!(!check_certificate(&state, &empty, proof(0), proof(2)));
    assert!(!check_certificate(&state, &empty, proof(0), proof(0)));
    let before = Entry {
        round: 1,
        root: [0; 32],
        previous: [0; 32],
        ..empty
    };
    assert!(check_certificate(&state, &before, None, proof(0)));
    assert!(!check_certificate(&state, &before, None, proof(1)));
    let tip = *entries.last().unwrap();
    let after = Entry {
        round: tip.round + 1,
        previous: tip.root,
        ..tip
    };
    assert!(check_certificate(
        &state,
        &after,
        proof(entries.len() - 1),
        None
    ));
}

#[test]
fn canonical_shard_encoding() {
    for s in [&[][..], &[0][..], &[0; 34][..], &[1; 33][..]] {
        assert_eq!(Shard::from_bytes(s), Err(Error::Encoding));
    }
    let mut longest = [0; 33];
    longest[32] = 0x80;
    assert!(Shard::from_bytes(&longest).is_ok());
    assert_ne!(Shard::from_bytes(&[0x80]), Shard::from_bytes(&[0, 0x80]));
}

#[test]
fn network_membership_binds_the_shard_and_chain() {
    use history::{Network, NetworkState};
    let v = vectors();
    let mut states: Vec<_> = v["states"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| State::decode(&bytes(s)).unwrap())
        .collect();
    states.reverse();
    let network = Network::new(&states).unwrap();
    let checkpoint = network.state();
    assert_eq!(
        checkpoint,
        NetworkState::decode(&bytes(&v["network"])).unwrap()
    );
    assert_eq!(checkpoint.encode().as_slice(), bytes(&v["network"]));
    for state in &states {
        let path = network.path(state.shard).unwrap();
        assert!(path.check(state, &checkpoint));
        assert!(!path.check(
            &State {
                leaves: state.leaves + 1,
                ..*state
            },
            &checkpoint
        ));
        let mut bad = path.clone();
        bad.siblings.reverse();
        assert!(!bad.check(state, &checkpoint));
    }
    let state = states.iter().find(|s| s.count == 1).unwrap();
    let mut entry = Entry::decode(&bytes(&v["entries"][0]["entry"])).unwrap();
    entry.shard = state.shard;
    let mut list = Mmr::default();
    list.append(&entry).unwrap();
    let path = list.path(0).unwrap();
    let network_path = network.path(state.shard).unwrap();
    assert!(network_path.check_certificate(
        &checkpoint,
        state,
        &entry,
        Some((&entry, &path)),
        None
    ));
    assert!(!network_path.check_certificate(
        &checkpoint,
        state,
        &Entry { time: 0, ..entry },
        Some((&entry, &path)),
        None
    ));
    assert!(!network_path.check(
        state,
        &NetworkState {
            shards: 3,
            ..checkpoint
        }
    ));
    assert!(Network::new(&states[..3]).is_err());
    states[0] = states[1];
    assert!(Network::new(&states).is_err());
    states[0] = Chain::new(Shard::from_bytes(&[0x80]).unwrap()).state();
    assert!(Network::new(&states).is_err());
}
