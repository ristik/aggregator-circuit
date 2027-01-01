//! Tests of the circuits and of the final checks. A case that must be refused stands beside
//! one that must be accepted, and names the place that refuses it.
//!
//! The circuits need some gigabytes: run one test at a time (`--test-threads=1`).

mod chain;
mod join;
mod network;
mod objects;
mod operands;
mod segments;
mod vectors;
mod wrap;

use crate::circuit::{Builder, Outer};
use crate::node::Input;
use crate::profile::{Key, Layout, Profile, SHARD, Statement, context};
use crate::prover::ZERO;
use crate::*;
use history::{Entry, Genesis, Shard, State};
use p3_circuit::ExprId;
use p3_circuit_prover::BatchStarkProof;
use p3_field::PrimeCharacteristicRing;
use span::adapter::{self, Opened};
use span::shard::{Step as Change, replay};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

/// The circuits of the release, built once.
static PROVER: LazyLock<Prover> = LazyLock::new(|| Prover::for_release(&RELEASE).unwrap());
static RELEASE: LazyLock<Release> = LazyLock::new(|| Release::v2().unwrap());

/// A profile with another specification ID. With `mark` applied to the wraps it makes a
/// second release that shares no key with the first.
const SECOND: Profile = Profile {
    specification: b"unicity-join-t2",
    ..Profile::V2
};

/// Another circuit for the same statement.
fn mark(builder: &mut Builder, statement: &mut [ExprId]) {
    shift(builder, statement);
    let one = builder.define_const(Challenge::ONE);
    statement[SHARD - 1] = builder.sub(statement[SHARD - 1], one);
}

/// A circuit that states another shard than the span proof.
fn shift(builder: &mut Builder, statement: &mut [ExprId]) {
    let one = builder.define_const(Challenge::ONE);
    statement[SHARD - 1] = builder.add(statement[SHARD - 1], one);
}

/// Reasons of a refusal: the prover finds no values for the circuit, or the pinned verifier
/// has read a well-formed proof and rejects it.
const CONFLICT: &str = "witness: WitnessConflict";
const REJECTED: &str = "proof: VerificationRejected";

/// The cases of one test. All are run before the test fails.
#[derive(Default)]
struct Cases {
    failed: Vec<String>,
}

impl Cases {
    /// Run one case and compare its end with `expected`. A panic is neither: it always fails
    /// the test.
    fn run<T>(
        &mut self,
        name: &str,
        expected: impl FnOnce(&Result<T, String>) -> bool,
        case: impl FnOnce() -> Result<T, String>,
    ) {
        let result = catch_unwind(AssertUnwindSafe(case));
        let (right, text) = match &result {
            Ok(result) => (
                expected(result),
                match result {
                    Ok(_) => "accepted".into(),
                    Err(e) => format!("refused: {}", e.chars().take(150).collect::<String>()),
                },
            ),
            Err(_) => (false, "panic".into()),
        };
        println!("{name:<80} {text}");
        if !right {
            self.failed.push(format!("{name}: {text}"));
        }
    }

    /// The case must be refused, for a reason that is `why` or continues it after a space or a
    /// colon. So `InvalidPowWitness` does not stand for `InvalidPowWitness(Query)`.
    fn refused<T>(&mut self, name: &str, why: &str, case: impl FnOnce() -> Result<T, String>) {
        assert!(!why.is_empty(), "{name}: no reason");
        self.run(
            name,
            |result| {
                let rest = result.as_ref().err().and_then(|e| e.strip_prefix(why));
                rest.is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':']))
            },
            case,
        );
    }

    fn accepted<T>(&mut self, name: &str, case: impl FnOnce() -> Result<T, String>) {
        self.run(name, Result::is_ok, case);
    }

    fn finish(self) {
        assert!(
            self.failed.is_empty(),
            "not as expected:\n{}",
            self.failed.join("\n")
        );
    }
}

/// The harness itself: a panic, a success and another reason are no refusals.
#[test]
fn only_the_named_refusal_counts() {
    let refuse = |case: fn() -> Result<(), String>| {
        let mut cases = Cases::default();
        cases.refused("case", "object:", case);
        cases.failed.len()
    };
    assert_eq!(refuse(|| Err("object: truncated".into())), 0);
    assert_eq!(refuse(|| Err("proof: object:".into())), 1);
    assert_eq!(refuse(|| Err("object:(Query)".into())), 1);
    assert_eq!(refuse(|| Ok(())), 1);
    assert_eq!(refuse(|| panic!("object:")), 1);
}

/// A network with the changes of every shard, in the order of the scheme.
struct Net {
    /// Network, partition and the ID of the first trust-base entry.
    parts: (u16, u32, [u8; 32]),
    genesis: Genesis,
    shards: Vec<Vec<Change>>,
}

impl Net {
    fn new(parts: (u16, u32, [u8; 32]), shards: Vec<Vec<Change>>) -> Self {
        let (network, partition, entry) = parts;
        let ids = shards.iter().map(|s| s[0].start.shard).collect::<Vec<_>>();
        Self {
            parts,
            genesis: Genesis::new(network, partition, entry, &ids, 0, 0, [0; 32]).unwrap(),
            shards,
        }
    }

    fn ids(&self) -> Vec<Shard> {
        self.genesis.shards().to_vec()
    }

    /// The state of every shard after its first `take` changes.
    fn states(&self, take: &[usize]) -> Vec<State> {
        let state = |(changes, &n): (&Vec<Change>, &usize)| match n {
            0 => changes[0].start,
            n => changes[n - 1].end,
        };
        self.shards.iter().zip(take).map(state).collect()
    }

    fn context(&self, segment: u32) -> Key {
        context_of(&Profile::V2, &self.genesis, segment)
    }
}

fn context_of(profile: &Profile, genesis: &Genesis, segment: u32) -> Key {
    context(profile.specification, &genesis.digest(), segment).unwrap()
}

/// A network of one shard: a part of a recorded testnet history, 12 changes.
fn recorded() -> Net {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/regen13.json")).unwrap();
    let bytes = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let start = State::decode(&bytes(&file["start"])).unwrap();
    assert!(file["peaks"].as_array().unwrap().is_empty());
    let changes = file["changes"].as_array().unwrap();
    let changes = changes
        .iter()
        .map(|c| (bytes(&c[0]), bytes(&c[1])))
        .collect::<Vec<_>>();
    let changes = changes
        .iter()
        .map(|(e, p)| (Entry::decode(e).unwrap(), &p[..]));
    let entry = "d6b4de659e58707018fb638993ebdfd5e136c41af60e19be617060cfd264cb7e";
    let entry = hex::decode(entry).unwrap().try_into().unwrap();
    Net::new((3, 7, entry), vec![replay(start, &[], changes).unwrap()])
}

/// A synthetic network of four shards. The second change of the second shard needs the
/// second layout and the last change of the third shard the largest.
fn synthetic() -> Net {
    let shard = |id: u8| Shard::from_bytes(&[id]).unwrap();
    let ids = [0x20, 0x60, 0xa0, 0xe0].map(shard);
    let sizes: [&[usize]; 4] = [&[1, 2, 1, 1], &[1, 200, 1, 1], &[1, 1500], &[1, 1, 1]];
    let history = |(id, sizes): (Shard, &[usize])| {
        let mut shard = span::shard::Builder::new(id);
        let mut round = 0;
        let mut grow = |&n: &usize| {
            round += 1;
            shard.grow(n, round, 1_755_000_000 + round)
        };
        sizes.iter().map(&mut grow).collect()
    };
    Net::new(
        (0, 0, [0; 32]),
        ids.into_iter().zip(sizes).map(history).collect(),
    )
}

fn span(changes: &[Change]) -> Vec<u8> {
    let list = changes
        .iter()
        .map(|c| (c.entry, &c.proof[..]))
        .collect::<Vec<_>>();
    let (end, proof) = span::prove(changes[0].start, &changes[0].peaks, &list).unwrap();
    assert_eq!(end, changes[changes.len() - 1].end);
    proof
}

fn open(changes: &[Change]) -> Opened {
    let end = changes[changes.len() - 1].end;
    adapter::open(&span(changes), changes[0].start, end).unwrap()
}

/// Wrap one span proof for all changes together.
fn wrap(prover: &Prover, changes: &[Change], context: Key) -> Proof {
    let end = changes[changes.len() - 1].end;
    prover
        .wrap(&span(changes), changes[0].start, end, context)
        .unwrap()
}

/// Wrap a span proof with a carried key of the prover's choice.
fn wrap_carrying(prover: &Prover, opened: &Opened, context: Key, carried: Key) -> Proof {
    let (proof, statement) = prover.wraps[opened.layout]
        .prove(opened, context, carried)
        .unwrap();
    Proof {
        role: Role::Wrap(Layout::ALL[opened.layout]),
        proof,
        statement,
    }
}

/// One span proof and wrap per change, joined from left to right; nothing for no change.
fn history(prover: &Prover, changes: &[Change], context: Key) -> Option<Proof> {
    let wraps = changes
        .iter()
        .map(|c| wrap(prover, std::slice::from_ref(c), context));
    (!changes.is_empty()).then(|| prover.join_all(wraps).unwrap())
}

/// The checkpoint of a network whose shards made the changes `from[i]..to[i]`.
fn checkpoint(
    prover: &Prover,
    net: &Net,
    context: Key,
    from: &[usize],
    to: &[usize],
) -> (Vec<Option<Proof>>, Vec<u8>) {
    let part = |i: usize| history(prover, &net.shards[i][from[i]..to[i]], context);
    let histories = (0..net.shards.len()).map(part).collect::<Vec<_>>();
    let changed = histories.iter().flatten().collect::<Vec<_>>();
    let list = prover.join_all(prover.list(&changed).unwrap()).unwrap();
    let wraps = (0..net.shards.len())
        .map(|i| to[i] - from[i])
        .sum::<usize>();
    assert_eq!(list.statement.weight() as usize, wraps + changed.len());
    let object = prover.network_object(Some(&list), &net.states(to)).unwrap();
    (histories, object.encode())
}

fn unchanged(states: &[State]) -> Vec<u8> {
    let object = NetworkObject::new(NetworkRole::Unchanged, states, 0, vec![]);
    object.unwrap().encode()
}

fn step(segment: u32, release: &Release) -> Step {
    Step {
        segment,
        specification: *release.profile().specification,
        pin: release.id(),
        closing: None,
    }
}

/// `proof` as a child of the release's join.
fn child<'a>(prover: &'a Prover, proof: &'a Proof) -> Input<'a> {
    prover.input(proof, Layout::ALL.len() + 1)
}

/// The same child under the name of another permitted key.
fn named<'a>(mut input: Input<'a>, selector: usize) -> Input<'a> {
    for (i, s) in input.selectors.iter_mut().enumerate() {
        *s = i == selector;
    }
    input
}

fn lift(own: &[F]) -> Vec<Challenge> {
    own.iter().map(|v| Challenge::from(*v)).collect()
}

fn copy<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
    postcard::from_bytes(&postcard::to_allocvec(value).unwrap()).unwrap()
}

/// The statement with one element changed.
fn with(statement: &Statement, index: usize, value: F) -> Statement {
    let mut elements = statement.elements().to_vec();
    elements[index] = value;
    Statement::new(&elements).unwrap()
}
