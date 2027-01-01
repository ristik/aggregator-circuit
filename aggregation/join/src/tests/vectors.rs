//! Test vectors for a second verifier, in `testdata/vectors`. The objects are proofs and
//! differ from run to run; every other value is computed from them. The ordinary test reads
//! the objects, checks them and computes all values again. `write_vectors` makes new objects.

use super::*;
use crate::profile::{
    KIND_CHANGES, MAX_WEIGHT, context_input, list_input, sponge, statement_input,
};
use crate::release::{Checkpoint, Pinned, SUFFIX};
use p3_field::PrimeField32;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    Sha256::digest(parts.concat()).into()
}

/// Field elements as decimal numbers separated by spaces.
fn ints(values: &[F]) -> String {
    let text = values.iter().map(|v| v.as_canonical_u32().to_string());
    text.collect::<Vec<_>>().join(" ")
}

fn hexes(states: &[State]) -> Vec<String> {
    states.iter().map(|s| hex::encode(s.encode())).collect()
}

/// The folder of the vectors. With `write` the files are made, without it they are compared.
struct Folder {
    dir: PathBuf,
    write: bool,
    files: Vec<String>,
}

impl Folder {
    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn file(&mut self, name: &str, bytes: &[u8]) {
        if self.write {
            std::fs::write(self.dir.join(name), bytes).unwrap();
        }
        assert!(self.read(name) == bytes, "{name} differs");
        self.files.push(name.into());
    }

    fn json(&mut self, name: &str, value: &impl serde::Serialize) {
        self.file(
            name,
            (serde_json::to_string_pretty(value).unwrap() + "\n").as_bytes(),
        );
    }

    /// An object: made now, or the one in the folder.
    fn object(&self, name: &str, make: impl FnOnce() -> Vec<u8>) -> Vec<u8> {
        if self.write { make() } else { self.read(name) }
    }

    fn finish(mut self) {
        self.files.sort();
        self.files.dedup();
        let line =
            |name: &String| format!("{}  {name}\n", hex::encode(sha256(&[&self.read(name)])));
        let sums = self.files.iter().map(line).collect::<String>();
        self.file("SHA256SUMS", sums.as_bytes());
        let found = std::fs::read_dir(&self.dir).unwrap().count();
        assert_eq!(found, self.files.len(), "a file that no case names");
    }
}

/// One case: what the verifier is given, and its name in the folder.
struct Case<'a> {
    name: &'a str,
    what: &'a str,
    net: &'a Net,
    steps: Vec<Step>,
    releases: &'a [&'a Release],
    /// One network object per segment; for a history one per closed segment.
    objects: Vec<&'a [u8]>,
    /// The shard and its object in the last segment.
    history: Option<(Shard, &'a [u8])>,
}

/// Bytes replaced at an offset, then a new length, then bytes appended.
struct Changed(
    &'static str,
    Option<(usize, Vec<u8>)>,
    Option<usize>,
    Vec<u8>,
);

fn replace(what: &'static str, at: usize, bytes: &[u8]) -> Changed {
    Changed(what, Some((at, bytes.to_vec())), None, vec![])
}

fn append(what: &'static str) -> Changed {
    Changed(what, None, None, vec![0])
}

fn cut(what: &'static str, length: usize) -> Changed {
    Changed(what, None, Some(length), vec![])
}

fn genesis(net: &Net) -> Value {
    let (network, partition, entry) = net.parts;
    let shards = net
        .ids()
        .into_iter()
        .map(|s| net.genesis.start(s).unwrap().encode()[..33].to_vec());
    let shards = shards.collect::<Vec<_>>();
    let mut bytes = b"aggregator-history-v2\0".to_vec();
    bytes.extend(network.to_be_bytes());
    bytes.extend(partition.to_be_bytes());
    bytes.extend(entry);
    bytes.extend((shards.len() as u64).to_be_bytes());
    bytes.extend(shards.concat());
    bytes.extend([0; 48]);
    assert_eq!(sha256(&[&bytes]), net.genesis.digest());
    json!({
        "network": network,
        "partition": partition,
        "entry_id": hex::encode(entry),
        "shards": shards.iter().map(hex::encode).collect::<Vec<_>>(),
        "round": 0,
        "time": 0,
        "root": hex::encode([0u8; 32]),
        "bytes": hex::encode(&bytes),
        "digest": hex::encode(net.genesis.digest()),
    })
}

fn name(specification: &[u8]) -> String {
    String::from_utf8_lossy(specification).into()
}

fn schedule(steps: &[Step], releases: &[&Release]) -> Value {
    let step = |step: &Step| {
        let release = releases.iter().find(|r| r.id() == step.pin);
        json!({
            "segment": step.segment,
            "specification": name(&step.specification),
            "pin": hex::encode(step.pin),
            "closing": step.closing.map(hex::encode),
            "manifest": release.map(|r| format!("manifest-{}.json", name(r.profile().specification))),
        })
    };
    steps.iter().map(step).collect()
}

/// The prefix tree over the states of all slots: leaves in scheme order, and root.
fn tree(states: &[State]) -> (Vec<[u8; 32]>, [u8; 32]) {
    fn depth(shard: &[u8]) -> usize {
        let last = shard.iter().rposition(|&b| b != 0).unwrap();
        8 * last + 7 - shard[last].trailing_zeros() as usize
    }
    fn build(states: &[[u8; 129]], level: usize) -> [u8; 32] {
        if let [state] = states
            && depth(&state[..33]) == level
        {
            return sha256(&[&[3], state]);
        }
        let split = states.partition_point(|s| s[level / 8] & (128 >> (level % 8)) == 0);
        let (left, right) = states.split_at(split);
        sha256(&[&[4], &build(left, level + 1), &build(right, level + 1)])
    }
    let states = states.iter().map(State::encode).collect::<Vec<_>>();
    (
        states.iter().map(|s| sha256(&[&[3], s])).collect(),
        build(&states, 0),
    )
}

/// What the object, the release and the segment give before anything is compared.
fn head(file: &str, release: &Release, net: &Net, segment: u32, object: &[u8]) -> (Value, Key) {
    let specification = release.profile().specification;
    let input = context_input(specification, &net.genesis.digest(), segment).unwrap();
    let context = sponge(input.clone());
    let value = json!({
        "segment": segment,
        "specification": name(specification),
        "pin": hex::encode(release.id()),
        "join_key": ints(&release.key()),
        "context_input": ints(&input),
        "context": ints(&context),
        "object": file,
        "object_bytes": object.len(),
        "object_sha256": hex::encode(sha256(&[object])),
        "role": object[4],
    });
    (value, context)
}

/// The statement the proof must have, checked against the proof under the pinned circuit.
fn stated(circuit: &str, pinned: &Pinned, statement: &Statement, proof: &[u8]) -> Value {
    let digest = statement.digest();
    pinned.check(proof, &digest).unwrap();
    let bytes = digest.map(|v| v.as_canonical_u32().to_le_bytes()).concat();
    json!({
        "circuit": circuit,
        "statement": ints(statement.elements()),
        "input": ints(&statement_input(statement.elements())),
        "digest": ints(&digest),
        "artifact_statement": hex::encode(bytes),
        "proof_bytes": proof.len(),
        "proof_sha256": hex::encode(sha256(&[proof])),
    })
}

fn insert(value: &mut Value, fields: Value) {
    let Value::Object(fields) = fields else {
        unreachable!()
    };
    value.as_object_mut().unwrap().extend(fields);
}

/// The weight and the proof, which end an object.
fn tail(object: &[u8], at: usize) -> (u32, &[u8]) {
    (
        u32::from_le_bytes(object[at..at + 4].try_into().unwrap()),
        &object[at + 8..],
    )
}

/// One network object: every value a verifier derives on the way.
fn network(
    file: &str,
    release: &Release,
    net: &Net,
    anchors: &Anchors,
    object: &[u8],
) -> (Value, Checkpoint) {
    let checkpoint = check_network(release, &net.genesis, anchors, object).unwrap();
    let (mut value, context) = head(file, release, net, anchors.segment(), object);
    let ends = checkpoint.ends();
    let (weight, proof) = tail(object, 9 + SUFFIX * ends.len());
    let mut digest = ZERO;
    let mut changed = vec![];
    for (slot, (anchor, end)) in anchors.states().iter().zip(ends).enumerate() {
        if anchor != end {
            let mut listed = span::public_values(*anchor, *end).unwrap().to_vec();
            listed.push(F::from_u32(KIND_CHANGES));
            let input = list_input(digest, &listed);
            digest = sponge(input.clone());
            changed.push(json!({
                "slot": slot,
                "position": changed.len(),
                "listed": ints(&listed),
                "input": ints(&input),
                "digest": ints(&digest),
            }));
        }
    }
    let count = changed.len() as u32;
    let proof = (count > 0).then(|| {
        let key = release.key();
        let statement = Statement::shards((0, ZERO), (count, digest), context, key, weight);
        let (circuit, pinned) = match count {
            1 => ("merge_leaf", release.merge_leaf()),
            _ => ("join", release.join()),
        };
        stated(circuit, pinned, &statement.unwrap(), proof)
    });
    let (leaves, root) = tree(ends);
    let slots = (ends.len() as u64).to_be_bytes();
    let state = [&slots[..], &sha256(&[&[5], &slots, &root])].concat();
    assert_eq!(state, checkpoint.network().encode());
    insert(
        &mut value,
        json!({
            "slots": ends.len(),
            "weight": weight,
            "anchors": hexes(anchors.states()),
            "ends": hexes(ends),
            "changed": changed,
            "proof": proof,
            "tree_leaves": leaves.iter().map(hex::encode).collect::<Vec<_>>(),
            "tree_root": hex::encode(root),
            "network_state": hex::encode(state),
        }),
    );
    (value, checkpoint)
}

fn history(
    file: &str,
    release: &Release,
    net: &Net,
    anchors: &Anchors,
    shard: Shard,
    object: &[u8],
) -> Value {
    let end = check_history(release, &net.genesis, anchors, shard, object).unwrap();
    let (mut value, context) = head(file, release, net, anchors.segment(), object);
    let start = anchors.states().iter().find(|s| s.shard == shard).unwrap();
    let (weight, proof) = tail(object, 5 + SUFFIX);
    let pinned = match object[4] {
        0 => None,
        1 => Some(("wraps[0]", release.wrap(Layout::Small))),
        2 => Some(("wraps[1]", release.wrap(Layout::Medium))),
        3 => Some(("wraps[2]", release.wrap(Layout::Large))),
        _ => Some(("join", release.join())),
    };
    let proof = pinned.map(|(circuit, pinned)| {
        let vector = span::public_values(*start, end).unwrap();
        let statement = Statement::changes(&vector, context, release.key(), weight).unwrap();
        stated(circuit, pinned, &statement, proof)
    });
    insert(
        &mut value,
        json!({
            "weight": weight,
            "shard": hex::encode(&start.encode()[..33]),
            "start": hex::encode(start.encode()),
            "end": hex::encode(end.encode()),
            "proof": proof,
        }),
    );
    value
}

impl Case<'_> {
    fn add(&self, folder: &mut Folder) {
        let release = |step: &Step| *self.releases.iter().find(|r| r.id() == step.pin).unwrap();
        let schedule_ = Schedule::new(self.steps.clone()).unwrap();
        let (genesis_, last) = (&self.net.genesis, self.steps.len() - 1);
        let result = match self.history {
            None => {
                let end = check_chain(genesis_, &schedule_, self.releases, &self.objects).unwrap();
                json!({
                    "accepted": true,
                    "segment": end.segment(),
                    "ends": hexes(end.ends()),
                    "network_state": hex::encode(end.network().encode()),
                })
            }
            Some((shard, object)) => {
                let end = check_chain_history(
                    genesis_,
                    &schedule_,
                    self.releases,
                    &self.objects,
                    shard,
                    object,
                );
                json!({ "accepted": true, "segment": last, "end": hex::encode(end.unwrap().encode()) })
            }
        };
        let mut anchors = Anchors::genesis(genesis_).unwrap();
        let mut segments = vec![];
        for (i, object) in self.objects.iter().enumerate() {
            let file = format!("{}.segment{i}.bin", self.name);
            folder.file(&file, object);
            let (value, end) = network(&file, release(&self.steps[i]), self.net, &anchors, object);
            segments.push(value);
            if i < last {
                anchors = end.close().unwrap();
            }
        }
        let history = self.history.map(|(shard, object)| {
            let file = format!("{}.history.bin", self.name);
            folder.file(&file, object);
            history(
                &file,
                release(&self.steps[last]),
                self.net,
                &anchors,
                shard,
                object,
            )
        });
        let value = json!({
            "name": self.name,
            "what": self.what,
            "genesis": genesis(self.net),
            "schedule": schedule(&self.steps, self.releases),
            "segments": segments,
            "history": history,
            "result": result,
        });
        folder.json(&format!("{}.json", self.name), &value);
    }

    /// Changes to the last object that must be refused before its proof is read.
    fn refused(&self, changes: Vec<Changed>) -> Vec<Value> {
        let schedule = Schedule::new(self.steps.clone()).unwrap();
        let genesis = &self.net.genesis;
        let refuse = |Changed(what, edit, length, more): Changed| {
            let mut object = self
                .history
                .map_or_else(|| self.objects[self.objects.len() - 1], |h| h.1)
                .to_vec();
            if let Some((at, bytes)) = &edit {
                object[*at..at + bytes.len()].copy_from_slice(bytes);
            }
            object.truncate(length.unwrap_or(usize::MAX));
            object.extend(&more);
            let result = match self.history {
                None => {
                    let mut all = self.objects.clone();
                    *all.last_mut().unwrap() = &object;
                    check_chain(genesis, &schedule, self.releases, &all).map(|_| ())
                }
                Some((shard, _)) => check_chain_history(
                    genesis,
                    &schedule,
                    self.releases,
                    &self.objects,
                    shard,
                    &object,
                )
                .map(|_| ()),
            };
            let file = match self.history {
                None => format!("{}.segment{}.bin", self.name, self.objects.len() - 1),
                Some(_) => format!("{}.history.bin", self.name),
            };
            json!({
                "case": self.name,
                "object": file,
                "what": what,
                "edits": edit.iter().map(|(at, bytes)| json!([at, hex::encode(bytes)])).collect::<Vec<_>>(),
                "truncate": length,
                "append": hex::encode(&more),
                "reason": reason(what, result),
            })
        };
        changes.into_iter().map(refuse).collect()
    }

    /// Schedules that must be refused for the first `count` objects.
    fn schedules(&self, all: Vec<(&str, Vec<Step>, usize)>) -> Vec<Value> {
        let refuse = |(what, steps, count): (&str, Vec<Step>, usize)| {
            let result = Schedule::new(steps.clone()).and_then(|schedule| {
                check_chain(
                    &self.net.genesis,
                    &schedule,
                    self.releases,
                    &self.objects[..count],
                )
            });
            json!({
                "case": self.name,
                "what": what,
                "schedule": schedule(&steps, self.releases),
                "objects": count,
                "reason": reason(what, result.map(|_| ())),
            })
        };
        all.into_iter().map(refuse).collect()
    }
}

fn reason(what: &str, result: Result<(), String>) -> String {
    let reason = result.expect_err(what);
    assert!(
        !reason.starts_with("proof: "),
        "{what}: refused only by the proof: {reason}"
    );
    reason
}

/// The constants of the permutation in the field library, and known answers.
fn poseidon2() -> Value {
    use p3_koala_bear::{
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL as LAST,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL as FIRST,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL as INTERNAL, default_koalabear_poseidon2_16,
    };
    use p3_symmetric::Permutation;
    let permuted = |input: [F; 16]| {
        let output = default_koalabear_poseidon2_16().permute(input);
        json!({ "input": ints(&input), "output": ints(&output) })
    };
    let hashed =
        |input: Vec<F>| json!({ "input": ints(&input), "digest": ints(&sponge(input.clone())) });
    let count = |n: u32| (1..=n).map(F::from_u32).collect::<Vec<_>>();
    json!({
        "modulus": F::ORDER_U32,
        "external_initial": FIRST.iter().map(|row| ints(row)).collect::<Vec<_>>(),
        "internal": ints(&INTERNAL),
        "external_final": LAST.iter().map(|row| ints(row)).collect::<Vec<_>>(),
        "permutation": [
            permuted([F::ZERO; 16]),
            permuted(std::array::from_fn(|i| F::from_u32(i as u32))),
            permuted([F::NEG_ONE; 16]),
        ],
        "sponge": [hashed(count(8)), hashed(count(24)), hashed(vec![F::ZERO; 96])],
    })
}

fn vectors(write: bool) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/vectors");
    let mut folder = Folder {
        dir,
        write,
        files: vec![],
    };
    folder.json("poseidon2.json", &poseidon2());
    let release = &*RELEASE;
    let only = [release];
    folder.file("manifest-unicity-join-v2.json", V2_MANIFEST);
    let first = |segment: u32| step(segment, release);
    let mut refused = vec![];

    // One shard.
    let net = recorded();
    let (id, changes) = (net.ids()[0], &net.shards[0]);
    let case = |name, what, object| Case {
        name,
        what,
        net: &net,
        steps: vec![first(0)],
        releases: &only,
        objects: vec![],
        history: Some((id, object)),
    };
    let object = |n: usize| {
        let history = history_of(&PROVER, &changes[..n], net.context(0));
        PROVER
            .history_object(&history, &changes[n - 1].end)
            .unwrap()
            .encode()
    };
    let none = HistoryObject::new(HistoryRole::Unchanged, &changes[0].start, 0, vec![]);
    let none = none.unwrap().encode();
    let small = folder.object("history-wrap-small.history.bin", || object(1));
    let joined = folder.object("history-join.history.bin", || object(3));
    let at = 5 + SUFFIX;
    let idle = case(
        "history-none",
        "history of a shard without a change: no proof",
        &none,
    );
    idle.add(&mut folder);
    case(
        "history-wrap-small",
        "one change under the wrap of layout 2^12",
        &small,
    )
    .add(&mut folder);
    let three = case(
        "history-join",
        "three changes, each wrapped, and two joins: weight 3",
        &joined,
    );
    three.add(&mut folder);
    let length = (joined.len() - at - 8) as u32;
    refused.extend(three.refused(vec![
        replace("first letter changed", 0, b"V"),
        replace("the letters of a network object", 2, b"N"),
        replace("version 3", 3, &[3]),
        replace("role 5", 4, &[5]),
        replace("role 0 (no change) with the proof kept", 4, &[0]),
        replace("role 1 (a wrap) with weight 3", 4, &[1]),
        replace(
            "weight 1 under the role of the join",
            at,
            &1u32.to_le_bytes(),
        ),
        replace("weight 0 with a proof", at, &[0; 4]),
        replace("weight 2^29 + 1", at, &(MAX_WEIGHT + 1).to_le_bytes()),
        replace(
            "proof length one more than the bytes that follow",
            at + 4,
            &(length + 1).to_le_bytes(),
        ),
        replace("number of changes 0 in the end state", 5, &[0; 8]),
        append("one byte appended"),
        cut("last byte removed", joined.len() - 1),
        cut("cut inside the end state", 40),
        cut("empty", 0),
    ]));
    refused.extend(idle.refused(vec![
        replace("no proof, weight 1", at, &1u32.to_le_bytes()),
        replace(
            "no proof, but the end state has one change",
            5,
            &1u64.to_be_bytes(),
        ),
        replace("role 4 (join) without a proof", 4, &[4]),
    ]));

    // Four shards: the larger layouts, and checkpoints with idle shards.
    let net = synthetic();
    let ids = net.ids();
    let case = |name, what, objects, history| Case {
        name,
        what,
        net: &net,
        steps: vec![first(0)],
        releases: &only,
        objects,
        history,
    };
    let large = |name: &str, layout, shard: usize| {
        folder.object(name, || {
            let changes = &net.shards[shard][..2];
            let proof = wrap(&PROVER, changes, net.context(0));
            assert_eq!(proof.role, Role::Wrap(layout));
            PROVER
                .history_object(&proof, &changes[1].end)
                .unwrap()
                .encode()
        })
    };
    let medium = large("history-wrap-medium.history.bin", Layout::Medium, 1);
    let large = large("history-wrap-large.history.bin", Layout::Large, 2);
    for (name, what, shard, object) in [
        (
            "history-wrap-medium",
            "two changes in one span proof under the wrap of layout 2^14",
            1,
            &medium,
        ),
        (
            "history-wrap-large",
            "two changes in one span proof under the wrap of layout 2^16",
            2,
            &large,
        ),
    ] {
        case(name, what, vec![], Some((ids[shard], object))).add(&mut folder);
    }
    let starts = net.states(&[0; 4]);
    let none = unchanged(&starts);
    let idle = case(
        "network-none",
        "checkpoint of four shards without any change: no proof",
        vec![&none],
        None,
    );
    idle.add(&mut folder);
    let one = folder.object("network-merge-leaf.segment0.bin", || {
        let history = history_of(&PROVER, &net.shards[0], net.context(0));
        let list = PROVER.merge_leaf(&history, 0, ZERO).unwrap();
        PROVER
            .network_object(Some(&list), &net.states(&[4, 0, 0, 0]))
            .unwrap()
            .encode()
    });
    case(
        "network-merge-leaf",
        "checkpoint of four shards, one changed: the proof is a merge leaf",
        vec![&one],
        None,
    )
    .add(&mut folder);
    let three = folder.object("network-join-idle.segment0.bin", || {
        checkpoint(&PROVER, &net, net.context(0), &[0; 4], &[4, 4, 2, 0]).1
    });
    let list = case(
        "network-join-idle",
        "checkpoint of four shards, three changed and one without a change: the proof is a join",
        vec![&three],
        None,
    );
    list.add(&mut folder);
    let at = 9 + 4 * SUFFIX;
    let length = (three.len() - at - 8) as u32;
    refused.extend(list.refused(vec![
        replace("the letters of a history object", 2, b"H"),
        replace("version 1", 3, &[1]),
        replace("role 3", 4, &[3]),
        replace("role 0 (no change) with the proof kept", 4, &[0]),
        replace("role 1 (merge leaf) with three changed shards", 4, &[1]),
        replace("slot count 5", 5, &5u32.to_le_bytes()),
        replace("slot count 2^32 - 1", 5, &[0xff; 4]),
        replace("weight 0 with a proof", at, &[0; 4]),
        replace(
            "weight 5: below two per changed shard",
            at,
            &5u32.to_le_bytes(),
        ),
        replace("weight 2^29 + 1", at, &(MAX_WEIGHT + 1).to_le_bytes()),
        replace(
            "proof length one less than the bytes that follow",
            at + 4,
            &(length - 1).to_le_bytes(),
        ),
        replace(
            "number of changes 0 in the end state of a changed shard",
            9,
            &[0; 8],
        ),
        append("one byte appended"),
        cut("cut after the header", 5),
        cut("cut inside an end state", 9 + SUFFIX + 10),
    ]));
    refused.extend(idle.refused(vec![
        replace(
            "no proof, but one end state has one change",
            9,
            &1u64.to_be_bytes(),
        ),
        replace("no proof, weight 1", at, &1u32.to_le_bytes()),
        replace("role 2 (join) without a proof", 4, &[2]),
    ]));

    // Two segments, the second under this release and under another one.
    let (half, all) = ([2, 1, 0, 3], [4, 4, 2, 3]);
    let segment0 = folder.object("chain-one-release.segment0.bin", || {
        checkpoint(&PROVER, &net, net.context(0), &[0; 4], &half).1
    });
    let segment1 = folder.object("chain-one-release.segment1.bin", || {
        checkpoint(&PROVER, &net, net.context(1), &half, &all).1
    });
    let second = write.then(|| Prover::build(SECOND, mark).unwrap());
    let manifest = folder.object("manifest-unicity-join-t2.json", || {
        second.as_ref().unwrap().manifest().unwrap().encode()
    });
    folder.file("manifest-unicity-join-t2.json", &manifest);
    let other = &Release::load(&manifest, &sha256(&[&manifest]), &SECOND).unwrap();
    let mut made = second.map(|second| {
        let context = context_of(&SECOND, &net.genesis, 1);
        let (histories, network) = checkpoint(&second, &net, context, &half, &all);
        let end = net.shards[1][3].end;
        let history = second
            .history_object(histories[1].as_ref().unwrap(), &end)
            .unwrap();
        (network, history.encode())
    });
    let (network1, history1) = made.take().unwrap_or_else(|| {
        let read = |name| folder.read(name);
        (
            read("chain-three-segments.segment1.bin"),
            read("chain-history.history.bin"),
        )
    });
    let closing = |mut step: Step, take: &[usize]| {
        let states = net.states(take);
        step.closing = Some(
            history::Network::new(&net.genesis, &states)
                .unwrap()
                .state()
                .encode(),
        );
        step
    };
    let idle = unchanged(&net.states(&all));
    let releases = [release, other];
    let case = |name, what, steps, objects, history| Case {
        name,
        what,
        net: &net,
        steps,
        releases: &releases,
        objects,
        history,
    };
    let (a, b) = (first, |segment: u32| step(segment, other));
    case(
        "chain-one-release",
        "two segments under one release, one shard without a change in each; the state that closes the last segment is pinned",
        vec![a(0), closing(a(1), &all)],
        vec![&segment0, &segment1],
        None,
    )
    .add(&mut folder);
    let three = case(
        "chain-three-segments",
        "segment 0 under one release with its closing state pinned, segment 1 under a test release with other keys, segment 2 without any change",
        vec![closing(a(0), &half), b(1), b(2)],
        vec![&segment0, &network1, &idle],
        None,
    );
    three.add(&mut folder);
    let one = case(
        "chain-history",
        "history of one shard in segment 1 after the closing checkpoint of segment 0; the pinned closing state of segment 1 is not used for a history",
        vec![a(0), closing(b(1), &all)],
        vec![&segment0],
        Some((ids[1], &history1)),
    );
    one.add(&mut folder);
    refused.extend(one.refused(vec![
        replace("role 0 (no change) with the proof kept", 4, &[0]),
        append("one byte appended"),
    ]));
    let mut pin = b(1);
    pin.pin[0] ^= 1;
    let mut name = b(1);
    name.specification = *Profile::V2.specification;
    refused.extend(three.schedules(vec![
        ("a schedule that starts at segment 1", vec![a(1), b(2)], 2),
        ("a gap: segments 0 and 2", vec![a(0), b(2)], 2),
        ("segment number 0 twice", vec![a(0), b(0)], 2),
        (
            "two segments in the schedule, three objects",
            vec![a(0), b(1)],
            3,
        ),
        (
            "three segments in the schedule, two objects",
            vec![a(0), b(1), b(2)],
            2,
        ),
        ("no segment", vec![], 0),
        ("a pin that no release has", vec![a(0), pin], 2),
        (
            "a step that names another specification for its pin",
            vec![a(0), name],
            2,
        ),
        (
            "another closing state pinned for segment 0",
            vec![closing(a(0), &all), b(1)],
            2,
        ),
        (
            "another closing state pinned for the last segment",
            vec![a(0), closing(b(1), &half)],
            2,
        ),
    ]));
    folder.json("refused.json", &refused);
    folder.finish();
}

fn history_of(prover: &Prover, changes: &[Change], context: Key) -> Proof {
    super::history(prover, changes, context).unwrap()
}

#[test]
fn recorded_vectors() {
    vectors(false);
}

/// Makes new objects and writes all files: about a minute, for a new release.
#[test]
#[ignore = "writes testdata/vectors"]
fn write_vectors() {
    vectors(true);
}
