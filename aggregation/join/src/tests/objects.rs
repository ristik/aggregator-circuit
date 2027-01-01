//! Strict decoding of the final objects and of the release manifest, and the limits.

use super::*;
use crate::profile::{MAX_PROOF_BYTES, VECTOR};
use crate::release::SUFFIX;
use sha2::{Digest as _, Sha256};

/// Objects that carry an invalid proof of the right form: decoding comes first, so all of
/// them must be refused before the proof is read.
const PROOF: [u8; 100] = [7; 100];

type Edit<'a> = Box<dyn Fn(&mut Vec<u8>) + 'a>;

fn set<'a>(at: usize, bytes: &'a [u8]) -> Edit<'a> {
    Box::new(move |b| b[at..at + bytes.len()].copy_from_slice(bytes))
}

const KIND: &str = "object: another kind or version";
const ROLE: &str = "object: no such role";
const WEIGHT: &str = "object: weight out of range";
const LENGTH: &str = "object: proof length does not match";
const PRESENT: &str = "object: a proof is present exactly when";
const SLOTS: &str = "object: not one end state per shard";
const TRUNCATED: &str = "object: truncated";

/// Changes to an object whose weight stands at `at`, followed by the length and the proof,
/// each with the reason of the refusal.
fn common<'a>(at: usize) -> Vec<(&'a str, &'a str, Edit<'a>)> {
    vec![
        ("one byte appended", LENGTH, Box::new(|b| b.push(0))),
        (
            "last byte removed",
            LENGTH,
            Box::new(|b| b.truncate(b.len() - 1)),
        ),
        ("first letter", KIND, set(0, b"V")),
        ("version 1", KIND, set(3, &[1])),
        ("version 3", KIND, set(3, &[3])),
        ("role 5", ROLE, set(4, &[5])),
        ("role 255", ROLE, set(4, &[255])),
        ("no change, with a proof", WEIGHT, set(4, &[0])),
        ("weight 0 with a proof", WEIGHT, set(at, &[0; 4])),
        ("weight 2^29 + 1", WEIGHT, set(at, &[1, 0, 0, 0x20])),
        ("proof length one more", LENGTH, set(at + 4, &[101])),
        ("proof length one less", LENGTH, set(at + 4, &[99])),
        (
            "no proof under the same role",
            PRESENT,
            Box::new(move |b| {
                b.truncate(at + 4);
                b.extend([0; 4]);
            }),
        ),
        (
            "a proof of 2^20 + 1 bytes",
            "object: proof too long",
            Box::new(move |b| {
                b.truncate(at + 4);
                b.extend((MAX_PROOF_BYTES as u32 + 1).to_le_bytes());
                b.resize(at + 8 + MAX_PROOF_BYTES + 1, 0);
            }),
        ),
        (
            "cut after the header",
            TRUNCATED,
            Box::new(|b| b.truncate(5)),
        ),
        (
            "cut inside an end state",
            TRUNCATED,
            Box::new(|b| b.truncate(40)),
        ),
        ("empty", TRUNCATED, Box::new(Vec::clear)),
    ]
}

#[test]
fn objects() {
    let net = synthetic();
    let ends = net.states(&[4, 4, 2, 0]);
    let anchors = Anchors::genesis(&net.genesis).unwrap();
    let mut cases = Cases::default();

    let history = |object: &[u8]| {
        check_history(&RELEASE, &net.genesis, &anchors, net.ids()[0], object).map(|_| ())
    };
    let good = HistoryObject::new(HistoryRole::Join, &ends[0], 4, PROOF.to_vec())
        .unwrap()
        .encode();
    cases.refused(
        "history object, control: the proof is read",
        "proof: BadMagic",
        || history(&good),
    );
    let at = 5 + SUFFIX;
    let mut edits = common(at);
    edits.push(("the letters of a network object", KIND, set(2, b"N")));
    for (name, why, edit) in &edits {
        let mut bytes = good.clone();
        edit(&mut bytes);
        cases.refused(&format!("history object: {name}"), why, || history(&bytes));
    }
    let start = net.states(&[0; 4])[0];
    let idle = HistoryObject::new(HistoryRole::Unchanged, &start, 0, vec![])
        .unwrap()
        .encode();
    assert_eq!(idle.len(), 109);
    cases.accepted("history object without a change", || history(&idle));
    for (name, why, at, bytes) in [
        ("weight 1", WEIGHT, at, &[1][..]),
        (
            "another number of changes",
            "no proof, but the end state is not",
            12,
            &[1],
        ),
        ("the role of the join", WEIGHT, 4, &[4]),
    ] {
        let mut object = idle.clone();
        set(at, bytes)(&mut object);
        cases.refused(
            &format!("history object without a change: {name}"),
            why,
            || history(&object),
        );
    }
    let wrapped = HistoryObject::new(
        HistoryRole::Wrap(Layout::Small),
        &ends[0],
        2,
        PROOF.to_vec(),
    );
    cases.refused(
        "history object of a wrap with weight 2",
        "the weight does not fit the role",
        || history(&wrapped?.encode()),
    );

    let network =
        |object: &[u8]| check_network(&RELEASE, &net.genesis, &anchors, object).map(|_| ());
    let good = NetworkObject::new(NetworkRole::Join, &ends, 13, PROOF.to_vec())
        .unwrap()
        .encode();
    cases.refused(
        "network object, control: the proof is read",
        "proof: BadMagic",
        || network(&good),
    );
    let at = 9 + 4 * SUFFIX;
    let mut edits = common(at);
    edits.extend::<Vec<(&str, &str, Edit<'_>)>>(vec![
        ("the letters of a history object", KIND, set(2, b"H")),
        ("role 3", ROLE, set(4, &[3])),
        ("five slots, four end states", SLOTS, set(5, &[5])),
        (
            "five slots, five end states",
            SLOTS,
            Box::new(move |b| {
                b[5] = 5;
                let extra = b[9..9 + SUFFIX].to_vec();
                b.splice(at..at, extra);
            }),
        ),
        ("three slots, four end states", SLOTS, set(5, &[3])),
        (
            "three slots, three end states",
            SLOTS,
            Box::new(move |b| {
                b[5] = 3;
                b.drain(at - SUFFIX..at);
            }),
        ),
        ("2^32 - 1 slots", SLOTS, set(5, &[0xff; 4])),
    ]);
    for (name, why, edit) in &edits {
        let mut bytes = good.clone();
        edit(&mut bytes);
        cases.refused(&format!("network object: {name}"), why, || network(&bytes));
    }
    cases.finish();
}

/// The circuits that this source builds are those of the release, byte for byte.
#[test]
fn the_release_is_rebuilt() {
    let manifest = PROVER.manifest().unwrap();
    assert!(
        manifest.encode() == V2_MANIFEST,
        "another release: {}",
        hex::encode(manifest.id())
    );
    assert_eq!(manifest.id(), V2_PIN);
}

#[test]
fn manifest() {
    let v2 = Profile::V2;
    let sha256 = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
    let mut cases = Cases::default();
    cases.accepted("the release", Release::v2);
    cases.refused("another pin", "the manifest is not the pinned one", || {
        Release::load(V2_MANIFEST, &[0; 32], &v2)
    });
    let mut digit = V2_MANIFEST.to_vec();
    let middle = digit.len() / 2;
    digit[middle] = if digit[middle] == b'0' { b'1' } else { b'0' };
    cases.refused(
        "one digit changed",
        "the manifest is not the pinned one",
        || Release::load(&digit, &V2_PIN, &v2),
    );
    // From here on the pin is the SHA-256 of the changed bytes.
    let text = std::str::from_utf8(V2_MANIFEST).unwrap();
    let manifest: Manifest = serde_json::from_slice(V2_MANIFEST).unwrap();
    assert_eq!(manifest.encode(), V2_MANIFEST);
    let changed = |f: &dyn Fn(&mut Manifest)| {
        let mut m = manifest.clone();
        f(&mut m);
        m.encode()
    };
    const ENCODING: &str = "the manifest is not in its one encoding";
    const FORMAT: &str = "manifest of another format or version";
    const WRAPS: &str = "the manifest must have one wrap per layout";
    const SAME: &str = "two pinned circuits have the same key";
    let twice = text.replacen("\"version\": 2,", "\"version\": 2,\n  \"version\": 2,", 1);
    for (name, why, bytes) in [
        (
            "a space appended",
            ENCODING,
            format!("{text} ").into_bytes(),
        ),
        (
            "compact JSON",
            ENCODING,
            serde_json::to_vec(&manifest).unwrap(),
        ),
        (
            "an unknown field",
            "manifest: unknown field",
            text.replacen('{', "{\n  \"note\": \"x\",", 1).into_bytes(),
        ),
        (
            "a field twice",
            "manifest: duplicate field",
            twice.into_bytes(),
        ),
        ("version 3", FORMAT, changed(&|m| m.version = 3)),
        (
            "another format",
            FORMAT,
            changed(&|m| m.format = "unicity-join".into()),
        ),
        (
            "another specification",
            "manifest of another specification",
            changed(&|m| m.specification = "unicity-join-t2".into()),
        ),
        ("two wraps", WRAPS, changed(&|m| m.wraps.truncate(2))),
        (
            "four wraps",
            WRAPS,
            changed(&|m| m.wraps.push(m.wraps[0].clone())),
        ),
        (
            "the same wrap twice",
            SAME,
            changed(&|m| m.wraps[1] = m.wraps[0].clone()),
        ),
        (
            "the merge leaf as the join",
            SAME,
            changed(&|m| m.join = m.merge_leaf.clone()),
        ),
        (
            "a description cut short",
            "Truncated",
            changed(&|m| m.join.truncate(m.join.len() - 2)),
        ),
        (
            "a description in upper case",
            ENCODING,
            changed(&|m| m.join = m.join.to_uppercase()),
        ),
        ("empty", "manifest: EOF", vec![]),
    ] {
        cases.refused(&format!("manifest: {name}"), why, || {
            Release::load(&bytes, &sha256(&bytes), &v2)
        });
    }
    let heights = Profile {
        heights: [9, 9, 17, 16, 13, 8],
        ..v2
    };
    let queries = Profile {
        outer: Fri {
            num_queries: 89,
            ..v2.outer
        },
        ..v2
    };
    for (name, why, profile) in [
        (
            "heights",
            "a pinned circuit does not have the table heights",
            heights,
        ),
        ("queries", "TypedConfigMismatch", queries),
        ("specification", "manifest of another specification", SECOND),
    ] {
        cases.refused(&format!("a profile with other {name}"), why, || {
            Release::load(V2_MANIFEST, &V2_PIN, &profile)
        });
    }
    cases.finish();
}

/// The manifest names the bytes of the specification ID, whatever JSON has to escape.
#[test]
fn specification_bytes() {
    let v2: Manifest = serde_json::from_slice(V2_MANIFEST).unwrap();
    let bytes = |text: &String| hex::decode(text).unwrap();
    let wraps = v2.wraps.iter().map(bytes).collect::<Vec<_>>();
    let mut cases = Cases::default();
    let profile = Profile {
        specification: b"\"\\/\n\x01\x1f\x7f uniJ_v9",
        ..Profile::V2
    };
    let manifest = Manifest::new(&profile, &wraps, &bytes(&v2.merge_leaf), &bytes(&v2.join));
    assert_eq!(manifest.specification.as_bytes(), profile.specification);
    let text = String::from_utf8(manifest.encode()).unwrap();
    let line = "\n  \"specification\": \"\\\"\\\\/\\n\\u0001\\u001f\x7f uniJ_v9\",\n";
    assert!(text.contains(line));
    cases.accepted("an ID that JSON escapes", || {
        Release::load(text.as_bytes(), &manifest.id(), &profile)
    });
    let profile = Profile {
        specification: b"unicity-join-v\xb2",
        ..Profile::V2
    };
    let why = "a specification ID is 15 ASCII bytes";
    cases.refused("building for an ID that is not ASCII", why, || {
        Prover::new(profile)
    });
    cases.refused("loading for an ID that is not ASCII", why, || {
        Release::load(V2_MANIFEST, &V2_PIN, &profile)
    });
    cases.refused("a context for an ID that is not ASCII", why, || {
        context(profile.specification, &[0; 32], 0)
    });
    cases.finish();
}

#[test]
fn limits() {
    let net = synthetic();
    let end = net.states(&[1; 4])[0];
    let mut cases = Cases::default();
    let history = |role, weight, proof: Vec<u8>| HistoryObject::new(role, &end, weight, proof);
    let (join, idle) = (HistoryRole::Join, HistoryRole::Unchanged);
    cases.accepted("history object of a join", || {
        history(join, 2, vec![0; MAX_PROOF_BYTES])
    });
    let long = "object: proof too long";
    for (name, why, role, weight, length) in [
        (
            "a proof of 2^20 + 1 bytes",
            long,
            join,
            2,
            MAX_PROOF_BYTES + 1,
        ),
        ("a join without a proof", PRESENT, join, 2, 0),
        ("no change, with a proof", PRESENT, idle, 0, 1),
        ("no change, weight 1", WEIGHT, idle, 1, 0),
        ("a join, weight 0", WEIGHT, join, 0, 1),
        ("a join, weight 2^29 + 1", WEIGHT, join, MAX_WEIGHT + 1, 1),
    ] {
        cases.refused(name, why, || history(role, weight, vec![0; length]));
    }
    let network =
        |slots: usize| NetworkObject::new(NetworkRole::Unchanged, &vec![end; slots], 0, vec![]);
    cases.accepted("2^16 slots", || network(MAX_SHARDS));
    cases.refused("no slot", "shard scheme out of range", || network(0));
    cases.refused("2^16 + 1 slots", "shard scheme out of range", || {
        network(MAX_SHARDS + 1)
    });
    cases.refused(
        "decoding for 2^16 + 1 slots",
        "shard scheme out of range",
        || {
            let mut bytes = b"UJN\x02\x02".to_vec();
            bytes.extend((MAX_SHARDS as u32 + 1).to_le_bytes());
            NetworkObject::decode(&bytes, MAX_SHARDS + 1)
        },
    );
    cases.refused(
        "a scheme of 2^17 shards",
        "shard scheme out of range",
        || {
            let id = |i: u32| Shard::from_bytes(&((i << 7) | (1 << 6)).to_be_bytes()[1..]).unwrap();
            let shards = (0..1 << 17).map(id).collect::<Vec<_>>();
            Anchors::genesis(&Genesis::new(0, 0, [0; 32], &shards, 0, 0, [0; 32]).unwrap())
        },
    );

    let vector = span::public_values(net.shards[0][0].start, end).unwrap();
    let changes = |vector: &[F], weight| Statement::changes(vector, ZERO, ZERO, weight);
    cases.accepted("weight 2^29", || changes(&vector, MAX_WEIGHT));
    cases.refused("weight 0", "weight out of range", || changes(&vector, 0));
    cases.refused("weight 2^29 + 1", "weight out of range", || {
        changes(&vector, MAX_WEIGHT + 1)
    });
    cases.refused(
        "a span of 74 elements",
        "a span has 75 elements, not 74",
        || changes(&vector[1..VECTOR], 1),
    );
    cases.refused(
        "a statement of 92 elements",
        "a statement has 93 elements, not 92",
        || Statement::new(&[F::ONE; 92]),
    );
    cases.refused(
        "a list part that ends at 2^16 + 1",
        "list position out of range",
        || Statement::shards((0, ZERO), (MAX_SHARDS as u32 + 1, ZERO), ZERO, ZERO, 2),
    );
    cases.refused("segment 2^24", "segment number out of range", || {
        context(Profile::V2.specification, &[0; 32], MAX_SEGMENT + 1)
    });
    cases.finish();
}
