//! Every entry of the model's list as a path, against certificates that agree with the history
//! and certificates that do not.
#![cfg(feature = "input")]
use ciborium::Value as Cbor;
use history::input::{Outcome, Proof, Start, VerifiedPath, Witness, genesis_for};
use history::{Entry, Mmr, Network, Shard, State};
use serde_json::Value;

const ROOT: [u8; 32] = [7; 32];

struct History {
    start: Start,
    entries: Vec<Entry>,
    list: Mmr,
    states: [State; 2],
}

/// The model's entries in the shard 40. The shard c0 has no change.
fn history() -> History {
    let v: Value = serde_json::from_str(include_str!("../../../testdata/history.json")).unwrap();
    let start = (3, 7, [1; 32], 0, vec![vec![0x40], vec![0xc0]]);
    let genesis = genesis_for(&start).unwrap();
    let [shard, idle] = [0, 1].map(|i| genesis.shards()[i]);
    let bytes = |value: &Value| hex::decode(value.as_str().unwrap()).unwrap();
    let rows = v["entries"].as_array().unwrap();
    let mut list = Mmr::default();
    let mut entries = vec![];
    for row in rows {
        let entry = Entry::decode(&bytes(&row["entry"])).unwrap();
        let entry = Entry { shard, ..entry };
        list.append(&entry).unwrap();
        entries.push(entry);
    }
    let state = State::decode(&bytes(&rows.last().unwrap()["state"])).unwrap();
    let digest = list.digest();
    let state = State {
        shard,
        digest,
        ..state
    };
    let states = [state, genesis.start(idle).unwrap()];
    History {
        start,
        entries,
        list,
        states,
    }
}

impl History {
    fn witness(&self, i: usize) -> Option<Witness> {
        Some(Witness::new(
            &self.entries[i],
            self.list.path(i as u64).unwrap(),
        ))
    }

    fn path(&self, slot: usize, preceding: Option<Witness>, next: Option<Witness>) -> Proof {
        let genesis = genesis_for(&self.start).unwrap();
        let network = Network::new(&genesis, &self.states).unwrap();
        let siblings = &network.path(self.states[slot].shard).unwrap().siblings;
        Proof {
            version: 1,
            genesis: self.start.clone(),
            state: hex::encode(self.states[slot].encode()),
            network: siblings.iter().map(hex::encode).collect(),
            preceding,
            next,
        }
    }

    fn verify(&self, path: &Proof) -> Result<VerifiedPath, String> {
        let genesis = genesis_for(&self.start).unwrap();
        let network = Network::new(&genesis, &self.states).unwrap().state();
        path.verify(genesis.digest(), network)
    }

    fn check(&self, path: &Proof, certificate: &Entry) -> Result<Outcome, String> {
        self.verify(path)?.compare(certificate)
    }
}

/// An unsigned certificate with the fields of an entry and these two roots.
fn raw(entry: &Entry, previous: &Cbor, root: &Cbor) -> Vec<u8> {
    let tagged = |tag, fields| Cbor::Tag(tag, Box::new(Cbor::Array(fields)));
    let n = |value: u64| Cbor::from(value);
    let record = vec![
        n(1),
        n(entry.round),
        n(0),
        previous.clone(),
        root.clone(),
        Cbor::Null,
        n(entry.time),
        Cbor::Null,
        n(0),
        Cbor::Null,
    ];
    let shard = Cbor::Bytes(entry.shard.as_bytes().to_vec());
    let mut seal = vec![Cbor::Null; 8];
    (seal[0], seal[1]) = (n(1), n(3));
    let fields = vec![
        n(1),
        tagged(39002, record),
        Cbor::Null,
        Cbor::Null,
        tagged(39003, vec![n(1), shard, Cbor::Null]),
        tagged(39004, vec![n(1), n(7), Cbor::Null]),
        tagged(39005, seal),
    ];
    let mut bytes = vec![];
    ciborium::into_writer(&tagged(39001, fields), &mut bytes).unwrap();
    bytes
}

fn refused<T: std::fmt::Debug>(result: Result<T, String>, reason: &str) {
    assert_eq!(result.unwrap_err(), reason);
}

const ROUND: &str = "invalid path: nothing about the round of the certificate";
const INTERVAL: &str = "invalid path: the entries do not enclose an interval";
const ENTRY: &str = "invalid path: an entry is not in the history";

#[test]
fn rounds_with_a_change() {
    let h = history();
    for (i, entry) in h.entries.iter().enumerate() {
        let path = h.path(0, h.witness(i), None);
        assert_eq!(h.check(&path, entry), Ok(Outcome::Matched));
        let (round, time) = (entry.round, entry.time + 1);
        for certificate in [
            Entry { time, ..*entry },
            Entry {
                previous: ROOT,
                ..*entry
            },
            Entry {
                root: ROOT,
                ..*entry
            },
            // Unchanged, with the root before or after the change.
            Entry {
                root: entry.previous,
                ..*entry
            },
            Entry {
                previous: entry.root,
                ..*entry
            },
        ] {
            assert_eq!(h.check(&path, &certificate), Ok(Outcome::Conflict));
        }
        refused(
            h.check(
                &path,
                &Entry {
                    round: round - 1,
                    ..*entry
                },
            ),
            ROUND,
        );
        if i + 1 < h.entries.len() {
            refused(
                h.check(
                    &path,
                    &Entry {
                        round: round + 1,
                        ..*entry
                    },
                ),
                ROUND,
            );
        }
    }
}

#[test]
fn rounds_without_a_change() {
    let h = history();
    let mut left = (0, [0; 32]);
    for (i, next) in h.entries.iter().enumerate() {
        let path = h.path(0, i.checked_sub(1).and_then(|i| h.witness(i)), h.witness(i));
        let (after, root) = left;
        let empty = Entry {
            previous: root,
            root,
            ..*next
        };
        for round in after + 1..next.round {
            let empty = Entry { round, ..empty };
            assert_eq!(h.check(&path, &empty), Ok(Outcome::Unchanged));
            // The history has no time here.
            assert_eq!(
                h.check(&path, &Entry { time: 1, ..empty }),
                Ok(Outcome::Unchanged)
            );
            for certificate in [
                Entry {
                    previous: ROOT,
                    ..empty
                },
                Entry {
                    root: ROOT,
                    ..empty
                },
                Entry {
                    previous: ROOT,
                    root: ROOT,
                    ..empty
                },
                // The next change, certified too early.
                Entry { round, ..*next },
            ] {
                assert_eq!(h.check(&path, &certificate), Ok(Outcome::Conflict));
            }
        }
        refused(
            h.check(
                &path,
                &Entry {
                    round: next.round,
                    ..empty
                },
            ),
            ROUND,
        );
        let reason = if after == 0 {
            "the history starts after round 0"
        } else {
            ROUND
        };
        refused(
            h.check(
                &path,
                &Entry {
                    round: after,
                    ..empty
                },
            ),
            reason,
        );
        left = (next.round, next.root);
    }
}

#[test]
fn rounds_after_the_last_change() {
    let h = history();
    let last = h.entries.len() - 1;
    let tip = h.entries[last];
    for (preceding, next) in [(None, None), (Some(last), None), (Some(0), Some(1))] {
        let path = h.path(
            0,
            preceding.and_then(|i| h.witness(i)),
            next.and_then(|i| h.witness(i)),
        );
        for certificate in [
            Entry {
                round: tip.round + 1,
                previous: tip.root,
                ..tip
            },
            Entry {
                round: u64::MAX,
                ..tip
            },
        ] {
            assert_eq!(h.check(&path, &certificate), Ok(Outcome::Pending));
        }
    }
    refused(h.check(&h.path(0, None, None), &tip), ROUND);
    // Every round of a shard without a change is pending, except round zero.
    let idle = h.states[1].shard;
    let path = h.path(1, None, None);
    let certificate = Entry {
        shard: idle,
        round: 1,
        previous: [0; 32],
        root: [0; 32],
        time: 1,
    };
    assert_eq!(h.check(&path, &certificate), Ok(Outcome::Pending));
    let zero = Entry {
        round: 0,
        ..certificate
    };
    refused(h.check(&path, &zero), "the history starts after round 0");
}

#[test]
fn null_and_empty_roots() {
    const ROOTS: &str = "invalid certificate root";
    let h = history();
    let last = h.entries.len() - 1;
    let [first, second, tip] = [0, 1, last].map(|i| h.entries[i]);
    let idle = h.states[1].shard;
    let value = |root: [u8; 32]| Cbor::Bytes(root.to_vec());
    let zero = value([0; 32]);
    let path = |left: Option<usize>, right: Option<usize>| {
        let witness = |i: Option<usize>| i.and_then(|i| h.witness(i));
        h.verify(&h.path(0, witness(left), witness(right))).unwrap()
    };
    let without = h.verify(&h.path(1, None, None)).unwrap();
    for none in [Cbor::Null, Cbor::Bytes(vec![])] {
        // After the last change every valid path gives the same answer.
        for (left, right) in [
            (None, None),
            (None, Some(0)),
            (Some(0), None),
            (Some(0), Some(1)),
            (Some(last - 1), Some(last)),
            (Some(last), None),
        ] {
            let path = path(left, right);
            for round in [tip.round + 1, u64::MAX] {
                let later = Entry { round, ..tip };
                let root = value(tip.root);
                for (previous, root) in [(&none, &none), (&none, &root), (&root, &none)] {
                    refused(path.check_certificate(&raw(&later, previous, root)), ROOTS);
                }
                let zeros = raw(&later, &zero, &zero);
                assert_eq!(path.check_certificate(&zeros), Ok(Outcome::Pending));
            }
            // A certificate of the other shard is not malformed. It needs another path.
            let other = Entry { shard: idle, ..tip };
            refused(
                path.check_certificate(&raw(&other, &none, &none)),
                "invalid path: of another shard",
            );
        }
        // Without a change it can be the initial record or a repeat at any round.
        for round in [1, u64::MAX] {
            let entry = Entry {
                shard: idle,
                round,
                ..tip
            };
            for root in [&none, &zero] {
                assert_eq!(
                    without.check_certificate(&raw(&entry, root, root)),
                    Ok(Outcome::Pending)
                );
            }
        }
        // Up to the first change, and not after it.
        let before = Entry { round: 1, ..first };
        assert_eq!(
            path(None, Some(0)).check_certificate(&raw(&before, &none, &none)),
            Ok(Outcome::Unchanged)
        );
        let change = |i: usize, entry: &Entry| {
            path(Some(i), None).check_certificate(&raw(entry, &none, &value(entry.root)))
        };
        assert_eq!(change(0, &first), Ok(Outcome::Matched));
        refused(change(1, &second), ROOTS);
    }
}

#[test]
fn certificates_of_another_shard() {
    let h = history();
    let path = h.path(0, h.witness(0), None);
    let unknown = Shard::from_bytes(&[0x80]).unwrap();
    let entry = Entry {
        shard: unknown,
        ..h.entries[0]
    };
    refused(h.check(&path, &entry), "wrong certificate shard");
    let entry = Entry {
        shard: h.states[1].shard,
        ..entry
    };
    refused(h.check(&path, &entry), "invalid path: of another shard");
}

#[test]
fn entries_that_do_not_belong_together() {
    let h = history();
    let path = |left: Option<usize>, right: Option<usize>| {
        h.path(
            0,
            left.and_then(|i| h.witness(i)),
            right.and_then(|i| h.witness(i)),
        )
    };
    // A wrong path is refused also for a round that would be pending, and before any conflict.
    let later = Entry {
        round: u64::MAX,
        ..h.entries[0]
    };
    for certificate in [h.entries[0], later] {
        for (left, right) in [
            (None, Some(1)),
            (Some(0), Some(0)),
            (Some(1), Some(0)),
            (Some(0), Some(2)),
        ] {
            refused(h.check(&path(left, right), &certificate), INTERVAL);
        }
        let edits: [fn(&mut Witness); 5] = [
            |w| w.index += 1,
            |w| w.siblings[0] = hex::encode(ROOT),
            |w| w.other_peaks[0] = hex::encode(ROOT),
            |w| drop(w.other_peaks.pop()),
            |w| w.entry.replace_range(66..68, "01"),
        ];
        for edit in edits {
            let (mut left, mut right) = (path(Some(0), Some(1)), path(Some(0), Some(1)));
            edit(left.preceding.as_mut().unwrap());
            edit(right.next.as_mut().unwrap());
            refused(h.check(&left, &certificate), ENTRY);
            refused(h.check(&right, &certificate), ENTRY);
        }
    }
}
