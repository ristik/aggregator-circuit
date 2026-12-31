use history::{
    Chain, Coverage, Digest, Entry, Error, Genesis, Mmr, Shard, State, advance, check_certificate,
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

fn genesis(shards: &[Shard]) -> Genesis {
    Genesis::new(
        3,
        5,
        core::array::from_fn(|i| i as u8),
        shards,
        0,
        0,
        [0; 32],
    )
    .unwrap()
}

#[test]
fn encodings_and_paths_match_model() {
    let v = vectors();
    let shard = Shard::from_bytes(&[0x80]).unwrap();
    assert_eq!(genesis(&[shard]).digest(), digest(&v["genesis"]));
    let mut list = Mmr::default();
    assert_eq!(list.digest(), digest(&v["empty"]));
    assert_eq!(
        genesis(&[shard]).start(shard).unwrap().digest,
        list.digest()
    );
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
    let mut chain = Chain::new(&genesis(&[first.shard]), first.shard).unwrap();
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
    assert_eq!(advance(&mut chain, &first, &[0; 4]), Err(Error::Profile));
    assert_eq!(chain.state(), initial);
    advance(&mut chain, &first, &proof).unwrap();
    let state = chain.state();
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
    assert_eq!(
        check_certificate(&state, &change, None, None),
        Coverage::NotOnChain
    );
    assert_eq!(
        check_certificate(&state, &change, proof(0), None),
        Coverage::Changed
    );
    assert_eq!(
        check_certificate(
            &state,
            &Entry {
                time: change.time + 1,
                ..change
            },
            proof(0),
            None
        ),
        Coverage::NotOnChain
    );
    assert_eq!(
        check_certificate(&state, &change, proof(1), None),
        Coverage::NotOnChain
    );
    let mut bad = paths[0].clone();
    bad.siblings[0][0] ^= 1;
    assert_eq!(
        check_certificate(&state, &change, Some((&change, &bad)), None),
        Coverage::NotOnChain
    );
    let mut bad = paths[0].clone();
    bad.other_peaks.pop();
    assert!(!bad.check(&change, state.count, state.digest));
    let empty = Entry {
        previous: change.root,
        round: change.round + 1,
        ..change
    };
    assert_eq!(
        check_certificate(&state, &empty, proof(0), proof(1)),
        Coverage::Empty
    );
    for round in [change.round, entries[1].round, entries[1].round + 1] {
        assert_eq!(
            check_certificate(&state, &Entry { round, ..empty }, proof(0), proof(1)),
            Coverage::NotOnChain
        );
    }
    assert_eq!(
        check_certificate(&state, &empty, proof(0), None),
        Coverage::NotOnChain
    );
    assert_eq!(
        check_certificate(&state, &empty, proof(0), proof(2)),
        Coverage::NotOnChain
    );
    assert_eq!(
        check_certificate(&state, &empty, proof(0), proof(0)),
        Coverage::NotOnChain
    );
    let before = Entry {
        round: 1,
        root: [0; 32],
        previous: [0; 32],
        ..empty
    };
    assert_eq!(
        check_certificate(&state, &before, None, proof(0)),
        Coverage::Empty
    );
    assert_eq!(
        check_certificate(&state, &before, None, proof(1)),
        Coverage::NotOnChain
    );
    let tip = *entries.last().unwrap();
    let after = Entry {
        round: tip.round + 1,
        previous: tip.root,
        ..tip
    };
    assert_eq!(
        check_certificate(&state, &after, None, None),
        Coverage::Pending
    );
    assert_eq!(
        check_certificate(&state, &after, proof(entries.len() - 1), None),
        Coverage::Pending
    );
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
fn genesis_binds_the_start_and_scheme() {
    let a = Shard::from_bytes(&[0x40]).unwrap();
    let b = Shard::from_bytes(&[0xc0]).unwrap();
    let single = Shard::from_bytes(&[0x80]).unwrap();
    for ids in [vec![], vec![b, a], vec![a, a], vec![a], vec![a, single, b]] {
        assert!(Genesis::new(1, 2, [0; 32], &ids, 0, 0, [0; 32]).is_err());
    }
    assert!(Genesis::new(1, 2, [0; 32], &[a, b], 0, 0, [1; 32]).is_err());
    assert!(matches!(
        Genesis::new(1, 2, [0; 32], &[a, b], 9, 10, [0; 32]),
        Err(Error::Round)
    ));
    let g = Genesis::new(1, 2, [0; 32], &[a, b], 0, 10, [0; 32]).unwrap();
    let state = g.start(a).unwrap();
    assert_eq!((state.round, state.time), (0, 10));
    assert_eq!(g.start(single), Err(Error::Shard));
    assert_ne!(
        g.digest(),
        Genesis::new(1, 2, [0; 32], &[a, b], 0, 11, [0; 32])
            .unwrap()
            .digest()
    );
    assert!(Chain::resume(&g, State { time: 11, ..state }, &[]).is_err());
    assert!(Chain::resume(&g, state, &[[0; 32]]).is_err());
    let entry = Entry {
        shard: a,
        round: 11,
        previous: [0; 32],
        root: [0; 32],
        time: 11,
    };
    assert_eq!(
        check_certificate(&state, &entry, None, None),
        Coverage::Pending
    );
    let states = [g.start(a).unwrap(), g.start(b).unwrap()];
    let network = history::Network::new(&g, &states).unwrap();
    let path = network.path(a).unwrap();
    assert_eq!(
        path.check_certificate(&network.state(), &state, &entry, None, None),
        Coverage::Pending
    );
    assert!(history::Network::new(&genesis(&[single]), &states).is_err());
    assert!(history::Network::new(&g, &[State { time: 12, ..state }, states[1]]).is_err());
}

#[test]
fn rejects_wrong_prefix_and_out_of_profile_envelopes() {
    let v = vectors();
    let first = Entry::decode(&bytes(&v["entries"][0]["entry"])).unwrap();
    let leaf = &v["blocks"][0]["leaves"][0];
    let mut proof = vec![0, 0, 0, 1];
    proof.extend(bytes(&leaf[0]));
    proof.extend([0, 32]);
    proof.extend(bytes(&leaf[1]));
    proof.push(1);
    let a = Shard::from_bytes(&[0x40]).unwrap();
    let b = Shard::from_bytes(&[0xc0]).unwrap();
    let wrong = if a.contains(&digest(&leaf[0])) { b } else { a };
    let mut chain = Chain::new(&genesis(&[a, b]), wrong).unwrap();
    assert_eq!(
        advance(
            &mut chain,
            &Entry {
                shard: wrong,
                ..first
            },
            &proof
        ),
        Err(Error::Shard)
    );
    let mut chain = Chain::new(&genesis(&[first.shard]), first.shard).unwrap();
    for time in [65535, 1 << 32] {
        assert_eq!(
            advance(&mut chain, &Entry { time, ..first }, &proof),
            Err(Error::Profile)
        );
    }
    let mut short = proof.clone();
    short[37] = 31;
    short.remove(38);
    assert_eq!(advance(&mut chain, &first, &short), Err(Error::Profile));
    let mut opened = proof;
    opened.pop();
    opened.push(4);
    opened.extend([0; 32]);
    opened.extend([0, 31]);
    opened.extend([0; 31]);
    opened.extend([1, 2, 0]);
    assert_eq!(advance(&mut chain, &first, &opened), Err(Error::Profile));
}

#[test]
fn wrong_certificate_shard_is_refused() {
    let v = vectors();
    let entry = Entry::decode(&bytes(&v["entries"][0]["entry"])).unwrap();
    let state = State::decode(&bytes(&v["entries"][0]["state"])).unwrap();
    let mut list = Mmr::default();
    list.append(&entry).unwrap();
    let path = list.path(0).unwrap();
    let other = Entry {
        shard: Shard::from_bytes(&[0x40]).unwrap(),
        round: entry.round + 1,
        ..entry
    };
    assert_eq!(
        check_certificate(&state, &other, Some((&entry, &path)), None),
        Coverage::NotOnChain
    );
}

#[test]
fn newer_rounds_are_pending_regardless_of_paths() {
    let v = vectors();
    let rows = &v["entries"];
    let tip = Entry::decode(&bytes(&rows[0]["entry"])).unwrap();
    let state = State::decode(&bytes(&rows[0]["state"])).unwrap();
    let change = Entry::decode(&bytes(&rows[1]["entry"])).unwrap();
    let empty = Entry {
        round: change.round + 1,
        previous: change.root,
        ..change
    };
    assert_ne!(empty.root, state.root);
    let mut list = Mmr::default();
    list.append(&tip).unwrap();
    let path = list.path(0).unwrap();
    let tip_path = Some((&tip, &path));
    for certificate in [change, empty] {
        for preceding in [None, tip_path] {
            for next in [None, tip_path] {
                assert_eq!(
                    check_certificate(&state, &certificate, preceding, next),
                    Coverage::Pending
                );
            }
        }
    }
}

#[cfg(feature = "replay")]
#[test]
fn history_resumes_at_every_boundary_and_random_cuts() {
    let v = vectors();
    let mut tree = rsmt::SparseMerkleTree::new();
    let mut changes = Vec::new();
    for (row, block) in v["entries"].as_array().unwrap().iter().zip(
        v["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["previous"] != b["root"] && b["position"] != 1),
    ) {
        let entry = Entry::decode(&bytes(&row["entry"])).unwrap();
        let mut batch: Vec<_> = block["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| (digest(&pair[0]), bytes(&pair[1])))
            .collect();
        batch.sort_unstable_by_key(|p| p.0);
        let stored: Vec<_> = batch
            .iter()
            .map(|(key, tx)| (*key, rsmt::leaf_value(tx, entry.time).to_vec()))
            .collect();
        let (_, ops) = rsmt::batch_insert_with_proof(&mut tree, &stored).unwrap();
        changes.push((
            entry,
            rsmt::encode_aggregator_envelope_v1(&batch, &ops),
            State::decode(&bytes(&row["state"])).unwrap(),
        ));
    }
    assert_eq!(changes.len(), 19);
    let shard = changes[0].0.shard;
    let g = genesis(&[shard]);
    let mut full = Chain::new(&g, shard).unwrap();
    for (entry, proof, expected) in &changes {
        advance(&mut full, entry, proof).unwrap();
        assert_eq!(full.state(), *expected);
    }
    let mut seed = 17u64;
    for split in 0..=changes.len() + 40 {
        let mut chain = Chain::new(&g, shard).unwrap();
        for (i, (entry, proof, _)) in changes.iter().enumerate() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            if split == i || (split > changes.len() && seed >> 62 == 0) {
                let state = State::decode(&chain.state().encode()).unwrap();
                chain = Chain::resume(&g, state, chain.peaks()).unwrap();
            }
            advance(&mut chain, entry, proof).unwrap();
        }
        assert_eq!(chain.state(), full.state());
        assert_eq!(chain.peaks(), full.peaks());
    }
    let state = full.state();
    let mut peaks = full.peaks().to_vec();
    assert!(Chain::resume(&g, state, &peaks[1..]).is_err());
    peaks.push(peaks[0]);
    assert!(Chain::resume(&g, state, &peaks).is_err());
    peaks.pop();
    peaks.swap(0, 1);
    assert!(Chain::resume(&g, state, &peaks).is_err());
    assert!(
        Chain::resume(
            &g,
            State {
                count: state.count + 2,
                ..state
            },
            full.peaks()
        )
        .is_err()
    );
    let mut resumed = Chain::resume(&g, changes[0].2, &[changes[0].0.digest()]).unwrap();
    let (entry, proof, _) = &changes[1];
    assert_eq!(entry.time, changes[0].0.time);
    assert_eq!(
        advance(
            &mut resumed,
            &Entry {
                time: entry.time - 1,
                ..*entry
            },
            proof
        ),
        Err(Error::Time)
    );
    advance(&mut resumed, entry, proof).unwrap();
    let mut overflow = Chain::resume(
        &g,
        State {
            leaves: u64::MAX,
            ..changes[0].2
        },
        &[changes[0].0.digest()],
    )
    .unwrap();
    assert_eq!(advance(&mut overflow, entry, proof), Err(Error::Overflow));
}

#[cfg(feature = "replay")]
#[test]
fn first_change_at_profile_time_bounds() {
    let shard = Shard::from_bytes(&[0x80]).unwrap();
    let g = genesis(&[shard]);
    let batch = vec![([0; 32], vec![1; 32])];
    let proof = rsmt::encode_aggregator_envelope_v1(&batch, &vec![rsmt::ProofOp::L]);
    for time in [65536, u32::MAX as u64] {
        let mut chain = Chain::new(&g, shard).unwrap();
        let value = rsmt::leaf_value(&batch[0].1, time);
        let root = rsmt::hash_leaf(&batch[0].0, &value);
        advance(
            &mut chain,
            &Entry {
                shard,
                round: 1,
                time,
                previous: [0; 32],
                root,
            },
            &proof,
        )
        .unwrap();
        assert_eq!(chain.state().time, time);
    }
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
    let mut ids: Vec<_> = states.iter().map(|s| s.shard).collect();
    ids.sort_unstable();
    let genesis = genesis(&ids);
    let network = Network::new(&genesis, &states).unwrap();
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
    assert_eq!(
        network_path.check_certificate(&checkpoint, state, &entry, Some((&entry, &path)), None),
        Coverage::Changed
    );
    assert_eq!(
        network_path.check_certificate(
            &checkpoint,
            state,
            &Entry { time: 0, ..entry },
            Some((&entry, &path)),
            None
        ),
        Coverage::NotOnChain
    );
    assert!(!network_path.check(
        state,
        &NetworkState {
            shards: 3,
            ..checkpoint
        }
    ));
    assert!(Network::new(&genesis, &states[..3]).is_err());
    states[0] = states[1];
    assert!(Network::new(&genesis, &states).is_err());
    states[0] = genesis.start(ids[0]).unwrap();
    assert!(Network::new(&genesis, &states).is_err());
}
