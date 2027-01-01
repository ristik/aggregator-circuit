//! What a join must refuse: children that do not belong together, keys outside the
//! permitted set, other contexts; and what the history check must refuse.

use super::*;
use crate::circuit::{Outer, key_of, outer_config};
use crate::node::{JOIN_INPUTS, Join, Template};
use crate::profile::{CONTEXT, END, KEY, MAX_WEIGHT, START, STATE, WEIGHT};
use crate::release::SUFFIX;
use crate::wrap::{Host, Wrap};
use p3_field::BasedVectorSpace;

type Made = Result<(BatchStarkProof<Outer>, Statement), String>;

/// Positions of the join's own inputs.
const OWN_CONTEXT: usize = 0;
const OWN_KEY: usize = 8;
const OWN_SHARD: usize = 16;
const OWN_KIND: usize = OWN_SHARD + SHARD;
const OWN_START: usize = OWN_KIND + 1;
const OWN_MIDDLE: usize = OWN_START + STATE;
const OWN_END: usize = OWN_MIDDLE + STATE;

/// The recorded history of one shard and its final check.
struct Histories {
    net: Net,
    anchors: Anchors,
}

impl Histories {
    fn new() -> Self {
        let net = recorded();
        let anchors = Anchors::genesis(&net.genesis).unwrap();
        Self { net, anchors }
    }

    /// The check of an object whose weight fits its role, so that the proof is read.
    fn object(&self, role: HistoryRole, proof: &Proof, end: &State) -> Result<(), String> {
        let weight = match role {
            HistoryRole::Wrap(_) => 1,
            _ => proof.statement.weight().max(2),
        };
        let object = HistoryObject::new(role, end, weight, PROVER.encode(proof)?)?.encode();
        let id = self.net.ids()[0];
        check_history(&RELEASE, &self.net.genesis, &self.anchors, id, &object).map(|_| ())
    }

    fn check(&self, proof: &Proof, end: &State) -> Result<(), String> {
        let role = match proof.role {
            Role::Wrap(layout) => HistoryRole::Wrap(layout),
            _ => HistoryRole::Join,
        };
        self.object(role, proof, end)
    }
}

fn pair(left: &Proof, right: &Proof) -> Made {
    given(left, right, &own(left, right))
}

fn own(left: &Proof, right: &Proof) -> Vec<F> {
    Join::own_inputs(&left.statement, &right.statement)
}

/// The join of two children with own inputs of the prover's choice.
fn given(left: &Proof, right: &Proof, own: &[F]) -> Made {
    PROVER
        .join
        .prove(&child(&PROVER, left), &child(&PROVER, right), &lift(own))
}

/// The own inputs with eight elements replaced.
fn replaced(mut own: Vec<F>, at: usize, key: Key) -> Vec<F> {
    own[at..at + 8].copy_from_slice(&key);
    own
}

/// Another circuit for the smallest layout that is given to the tests as a child.
fn other_wrap(edit: impl FnOnce(&mut Builder, &mut [ExprId])) -> Wrap {
    let layout = adapter::layout(0).unwrap();
    let sample = adapter::sample(0).unwrap();
    let outer = outer_config(Profile::V2.outer).unwrap();
    Wrap::new(
        &layout,
        layout.tables,
        &sample,
        outer,
        Profile::V2.packing(),
        edit,
    )
    .unwrap()
}

/// A proof of `other_wrap` that states `statement`.
fn other_proof(wrap: &Wrap, opened: &Opened, statement: Statement) -> Proof {
    let layout = adapter::layout(0).unwrap();
    let host = Host {
        opened,
        config: layout.config,
        settings: adapter::settings(),
    };
    Proof {
        role: Role::Wrap(Layout::Small),
        proof: wrap
            .prove_from(&layout, layout.tables, opened, &host, &statement)
            .unwrap(),
        statement,
    }
}

/// A proof of another circuit as a child: `key` is the circuit whose key is given.
fn outside<'a>(
    proof: &'a Proof,
    wrap: &'a Wrap,
    key: &'a p3_circuit_prover::CircuitVerifier<Outer>,
    selectors: Vec<bool>,
) -> Input<'a> {
    let stated = proof.statement.digest();
    Input {
        proof: &proof.proof,
        stated,
        key,
        selectors,
        host: crate::node::Host {
            verifier: &wrap.prepared.verifier,
            proof: &proof.proof,
            stated,
        },
    }
}

/// A proof of another circuit with its own key.
fn outside_own<'a>(proof: &'a Proof, wrap: &'a Wrap, selectors: Vec<bool>) -> Input<'a> {
    outside(proof, wrap, &wrap.prepared.verifier, selectors)
}

fn only(selector: usize, of: usize) -> Vec<bool> {
    (0..of).map(|i| i == selector).collect()
}

/// A join over the smallest wrap and other circuits, for statements a release cannot make.
fn test_join(others: &[&Wrap]) -> Join {
    let prover = &*PROVER;
    let sample = adapter::sample(0).unwrap();
    let proof = wrap_carrying(prover, &sample, ZERO, ZERO);
    let template = Template {
        verifier: &prover.wraps[0].prepared.verifier,
        proof: &proof.proof,
        stated: proof.statement.digest(),
    };
    let mut pinned = vec![key_of(&prover.wraps[0].prepared.verifier)];
    pinned.extend(others.iter().map(|w| key_of(&w.prepared.verifier)));
    let outer = outer_config(Profile::V2.outer).unwrap();
    Join::new(&template, &pinned, outer, Profile::V2.packing()).unwrap()
}

#[test]
fn what_two_children_have_in_common() {
    let prover = &*PROVER;
    let h = Histories::new();
    let changes = &h.net.shards[0];
    let context = h.net.context(0);
    let opened = (0..4).map(|i| open(&changes[i..=i])).collect::<Vec<_>>();
    let g = opened
        .iter()
        .map(|o| wrap_carrying(prover, o, context, prover.key()))
        .collect::<Vec<_>>();
    let mut cases = Cases::default();
    let join = |l: &Proof, r: &Proof| prover.join(l, r).unwrap();
    let (j01, j23) = (join(&g[0], &g[1]), join(&g[2], &g[3]));

    cases.accepted("join + join", || pair(&j01, &j23));
    cases.accepted("join + wrap", || pair(&j01, &g[2]));
    cases.accepted("wrap + join", || pair(&g[1], &j23));
    let long = synthetic();
    let long_context = long.context(0);
    let spans = [0..1, 1..2].map(|r| wrap(prover, &long.shards[1][r], long_context));
    assert_ne!(spans[0].role, spans[1].role);
    cases.accepted("wraps of two layouts", || pair(&spans[0], &spans[1]));

    let ends = |i: usize| changes[i].end;
    cases.accepted("history of one span", || h.check(&g[0], &ends(0)));
    cases.accepted("history of two spans", || h.check(&j01, &ends(1)));
    cases.refused("history that starts at a later state", REJECTED, || {
        h.check(&j23, &ends(3))
    });
    let span = |start: &State, proof: &Proof, end: &State| {
        let object = prover.history_object(proof, end)?.encode();
        check_span(&RELEASE, &h.net.genesis, &h.anchors, start, &object)
    };
    cases.accepted("the same proof as a span between two states", || {
        span(&changes[2].start, &j23, &ends(3))
    });
    let mut root = ends(1);
    root.root[9] ^= 1;
    cases.refused("history with another end root", REJECTED, || {
        h.check(&j01, &root)
    });
    // The span proof leaves the start time to its caller.
    let mut late = changes[0].start;
    late.time += 1;
    let list = [(changes[0].entry, &changes[0].proof[..])];
    let (end, bytes) = span::prove(late, &[], &list).unwrap();
    let late_wrap = prover.wrap(&bytes, late, end, context).unwrap();
    cases.accepted("start one second after the genesis, as a span", || {
        span(&late, &late_wrap, &end)
    });
    cases.refused(
        "start one second after the genesis, as a history",
        REJECTED,
        || h.check(&late_wrap, &end),
    );
    cases.refused("  joined with the next change", REJECTED, || {
        h.check(&prover.join(&late_wrap, &g[1])?, &ends(1))
    });

    for (name, l, r) in [
        ("states do not connect", &g[0], &g[2]),
        ("children in reverse order", &g[1], &g[0]),
        ("a span joined with itself", &g[0], &g[0]),
        ("a join joined with its own left child", &j01, &g[0]),
    ] {
        cases.refused(name, CONFLICT, || pair(l, r));
    }
    cases.refused(
        "states do not connect, middle from the right child",
        CONFLICT,
        || {
            let mut own = own(&g[0], &g[2]);
            own[OWN_MIDDLE..OWN_END].copy_from_slice(&g[2].statement.elements()[START..END]);
            given(&g[0], &g[2], &own)
        },
    );

    // One of the join's own inputs is changed. Once the children's digests are those their
    // proofs state, once those of the statements that the join builds.
    let honest = own(&g[0], &g[1]);
    assert_eq!(honest.len(), JOIN_INPUTS);
    let children = |own: &[F]| {
        let statement = |start: usize, weight: usize| {
            let states = &own[start..start + 2 * STATE];
            let parts = [
                &own[OWN_SHARD..OWN_KIND],
                states,
                &own[OWN_KIND..OWN_START],
                &own[..OWN_SHARD],
                &[own[weight]],
            ];
            Statement::new(&parts.concat()).unwrap()
        };
        [
            statement(OWN_START, JOIN_INPUTS - 2),
            statement(OWN_MIDDLE, JOIN_INPUTS - 1),
        ]
    };
    assert_eq!(children(&honest), [g[0].statement, g[1].statement]);
    for (name, index) in [
        ("context", OWN_CONTEXT + 3),
        ("carried key", OWN_KEY + 3),
        ("shard", OWN_KIND - 1),
        ("kind", OWN_KIND),
        ("left start: root", OWN_START + 9),
        ("middle: root", OWN_MIDDLE + 9),
        ("right end: root", OWN_END + 9),
        ("right end: number of changes", OWN_END + 2),
        ("left weight", JOIN_INPUTS - 2),
        ("right weight", JOIN_INPUTS - 1),
    ] {
        let mut own = honest.clone();
        own[index] += F::ONE;
        cases.refused(&format!("own input: {name}"), CONFLICT, || {
            given(&g[0], &g[1], &own)
        });
        cases.refused(&format!("own input and digests: {name}"), CONFLICT, || {
            let [left, right] = children(&own);
            let (mut l, mut r) = (child(prover, &g[0]), child(prover, &g[1]));
            l.stated = left.digest();
            r.stated = right.digest();
            prover.join.prove(&l, &r, &lift(&own))
        });
    }
    const LOOKUPS: &str = r#"verifier: Verify("Lookup(TerminalSumNonZero)")"#;
    // The sponge reads base elements only. Nothing but the lookups of the proof refuses the
    // first two; the weight is taken apart into bits.
    for (name, index, why) in [
        ("context", 3, LOOKUPS),
        ("right end: root", OWN_END + 9, LOOKUPS),
        ("left weight", JOIN_INPUTS - 2, CONFLICT),
    ] {
        cases.refused(
            &format!("own input outside the base field: {name}"),
            why,
            || {
                let mut own = lift(&honest);
                own[index] += Challenge::from_basis_coefficients_fn(|i| F::from_bool(i == 1));
                prover
                    .join
                    .prove(&child(prover, &g[0]), &child(prover, &g[1]), &own)
            },
        );
    }
    let mut changed = copy(&g[1].proof);
    let values = &mut changed.proof.opened_values.instances[2].base_opened_values;
    values.trace_local[7] += Challenge::ONE;
    cases.refused("child proof with a changed value", CONFLICT, || {
        let mut right = child(prover, &g[1]);
        right.proof = &changed;
        prover
            .join
            .prove(&child(prover, &g[0]), &right, &lift(&honest))
    });

    for (name, l, r) in [
        (
            "wrap named as a join",
            child(prover, &g[0]),
            named(child(prover, &g[1]), 4),
        ),
        (
            "wrap named as another wrap",
            child(prover, &g[0]),
            named(child(prover, &g[1]), 1),
        ),
    ] {
        cases.refused(name, CONFLICT, || prover.join.prove(&l, &r, &lift(&honest)));
    }
    cases.refused("join named as a wrap", CONFLICT, || {
        prover.join.prove(
            &named(child(prover, &j01), 0),
            &child(prover, &g[2]),
            &lift(&own(&j01, &g[2])),
        )
    });
    for (name, role, proof, end) in [
        (
            "join proof under the role of a wrap",
            HistoryRole::Wrap(Layout::Small),
            &j01,
            1,
        ),
        (
            "wrap proof under the role of the join",
            HistoryRole::Join,
            &g[0],
            0,
        ),
        (
            "wrap proof under the role of another wrap",
            HistoryRole::Wrap(Layout::Medium),
            &g[0],
            0,
        ),
    ] {
        cases.refused(name, REJECTED, || h.object(role, proof, &ends(end)));
    }
    cases.finish();
}

/// Two finished proofs for the same three changes, of weights 3 and 2. The final verifier
/// takes the weight from the object: each proof passes with its own weight only.
#[test]
fn two_weights_of_one_history() {
    let prover = &*PROVER;
    let h = Histories::new();
    let (changes, context, id) = (&h.net.shards[0][..3], h.net.context(0), h.net.ids()[0]);
    // Three wraps, from the vectors.
    let three = include_bytes!("../../testdata/vectors/history-join.history.bin");
    // The first two changes under one wrap.
    let parts = [&changes[..2], &changes[2..]].map(|c| wrap(prover, c, context));
    let two = prover.join(&parts[0], &parts[1]).unwrap();
    let vector = span::public_values(changes[0].start, changes[2].end).unwrap();
    let stated = |weight| Statement::changes(&vector, context, prover.key(), weight).unwrap();
    assert_eq!(two.statement, stated(2));
    assert_eq!(
        stated(3).elements()[..WEIGHT],
        stated(2).elements()[..WEIGHT]
    );

    let two = prover.history_object(&two, &changes[2].end).unwrap();
    let weight = 5 + SUFFIX;
    let mut cases = Cases::default();
    for (own, object) in [(3u32, three.to_vec()), (2, two.encode())] {
        assert_eq!(object[weight..weight + 4], own.to_le_bytes());
        for claimed in [3u32, 2] {
            let mut object = object.clone();
            object[weight..weight + 4].copy_from_slice(&claimed.to_le_bytes());
            let name = format!("proof of weight {own}, object of weight {claimed}");
            let check = || check_history(&RELEASE, &h.net.genesis, &h.anchors, id, &object);
            if claimed == own {
                cases.accepted(&name, || {
                    assert_eq!(check()?, changes[2].end);
                    Ok(())
                });
            } else {
                cases.refused(&name, REJECTED, check);
            }
        }
    }
    cases.finish();
}

#[test]
fn keys_and_contexts() {
    let prover = &*PROVER;
    let h = Histories::new();
    let changes = &h.net.shards[0];
    let ends = |i: usize| changes[i].end;
    let (context, key) = (h.net.context(0), prover.key());
    let opened = (0..3).map(|i| open(&changes[i..=i])).collect::<Vec<_>>();
    let carrying =
        |i: usize, context: Key, key: Key| wrap_carrying(prover, &opened[i], context, key);
    let g = (0..3)
        .map(|i| carrying(i, context, key))
        .collect::<Vec<_>>();
    let j01 = prover.join(&g[0], &g[1]).unwrap();
    let mut cases = Cases::default();

    // A circuit that is not in the release and proves the same statement.
    let marked = other_wrap(mark);
    let foreign_key = key_of(&marked.prepared.verifier);
    let foreign = |i: usize, key: Key| {
        let statement = Statement::changes(&opened[i].public[0], context, key, 1).unwrap();
        other_proof(&marked, &opened[i], statement)
    };
    let (real, pinned0) = (
        &marked.prepared.verifier,
        &prover.wraps[0].prepared.verifier,
    );
    let f1 = foreign(1, key);
    assert_eq!(f1.statement, g[1].statement);
    let join = |l: &Proof, r: &Input<'_>, statement: &Statement| {
        let own = Join::own_inputs(&l.statement, statement);
        prover.join.prove(&child(prover, l), r, &lift(&own))
    };
    for (name, given, selectors) in [
        (
            "foreign child, its key given, named as a wrap",
            real,
            only(0, 5),
        ),
        ("foreign child, a pinned key given", pinned0, only(0, 5)),
        (
            "foreign child, its key given, named as the join",
            real,
            only(4, 5),
        ),
        ("foreign child, no key named", real, vec![false; 5]),
    ] {
        cases.refused(name, CONFLICT, || {
            join(
                &g[0],
                &outside(&f1, &marked, given, selectors),
                &f1.statement,
            )
        });
    }
    // Two selectors at once: a pinned key plus a carried key that is the difference.
    let pinned = key_of(pinned0);
    let difference = std::array::from_fn(|i| foreign_key[i] - pinned[i]);
    let (g0, f1) = (carrying(0, context, difference), foreign(1, difference));
    cases.refused(
        "two keys named that add up to the foreign key",
        CONFLICT,
        || {
            let selectors = vec![true, false, false, false, true];
            join(&g0, &outside(&f1, &marked, real, selectors), &f1.statement)
        },
    );
    // All carry the foreign key: such a join can be made and nothing accepts it.
    let (g0x, f1x) = (carrying(0, context, foreign_key), foreign(1, foreign_key));
    let (proof, statement) = join(
        &g0x,
        &outside(&f1x, &marked, real, only(4, 5)),
        &f1x.statement,
    )
    .unwrap();
    let bad = Proof {
        role: Role::Join,
        proof,
        statement,
    };
    cases.refused(
        "a join that carries the foreign key: history check",
        REJECTED,
        || h.check(&bad, &ends(1)),
    );
    cases.refused(
        "  as a child of a join that carries the right key",
        CONFLICT,
        || given(&bad, &g[2], &replaced(own(&bad, &g[2]), OWN_KEY, key)),
    );
    let g2x = carrying(2, context, foreign_key);
    cases.refused(
        "  as a child of a join that carries the foreign key",
        CONFLICT,
        || pair(&bad, &g2x),
    );
    cases.refused(
        "a wrap that carries the foreign key: history check",
        REJECTED,
        || h.check(&g0x, &ends(0)),
    );
    let g1x = carrying(1, context, foreign_key);
    for (name, r, carried) in [
        ("children carry two keys, the join the left one", &g1x, key),
        (
            "children carry two keys, the join the right one",
            &g1x,
            foreign_key,
        ),
        ("the join carries a third key", &g[1], ZERO),
    ] {
        cases.refused(name, CONFLICT, || {
            given(&g[0], r, &replaced(own(&g[0], r), OWN_KEY, carried))
        });
    }

    // Specification, genesis and segment.
    let other = Genesis::new(3, 7, [1; 32], &h.net.ids(), 0, 0, [0; 32]).unwrap();
    let next = h.net.context(1);
    for (name, other) in [
        (
            "another genesis with the same start",
            context_of(&Profile::V2, &other, 0),
        ),
        ("segment 1", next),
        (
            "another specification",
            context_of(&SECOND, &h.net.genesis, 0),
        ),
    ] {
        assert_ne!(other, context);
        let proof = carrying(0, other, key);
        cases.refused(&format!("context of {name}"), REJECTED, || {
            h.check(&proof, &ends(0))
        });
    }
    let (n0, n1) = (carrying(0, next, key), carrying(1, next, key));
    for (name, l, r, stated) in [
        (
            "children of segments 0 and 1, the join states 0",
            &g[0],
            &n1,
            context,
        ),
        (
            "children of segments 0 and 1, the join states 1",
            &g[0],
            &n1,
            next,
        ),
        (
            "children of segment 0, the join states 1",
            &g[0],
            &g[1],
            next,
        ),
    ] {
        cases.refused(name, CONFLICT, || {
            given(l, r, &replaced(own(l, r), OWN_CONTEXT, stated))
        });
    }
    let n01 = prover.join(&n0, &n1).unwrap();
    cases.refused(
        "join of segment 1, history check in segment 0",
        REJECTED,
        || h.check(&n01, &ends(1)),
    );
    cases.refused(
        "join of segment 1 joined with a span of segment 0",
        CONFLICT,
        || pair(&n01, &g[2]),
    );
    let object = prover.history_object(&j01, &ends(1)).unwrap().encode();
    let id = h.net.ids()[0];
    let anchors = Anchors::genesis(&other).unwrap();
    cases.refused("the verifier has another genesis", REJECTED, || {
        check_history(&RELEASE, &other, &anchors, id, &object)
    });
    cases.refused(
        "anchors of another genesis",
        "anchors of another genesis",
        || check_history(&RELEASE, &h.net.genesis, &anchors, id, &object),
    );

    // A merge leaf takes the same rules from `child`.
    let pinned = Layout::ALL.len();
    let leaf = |input: &Input<'_>, statement: &Statement| {
        prover.merge_leaf.prove(input, statement, 0, ZERO)
    };
    cases.accepted("merge leaf over a wrap", || {
        leaf(&prover.input(&g[0], pinned), &g[0].statement)
    });
    for (name, at) in [
        ("context", CONTEXT),
        ("carried key", KEY),
        ("weight", WEIGHT),
    ] {
        let claimed = with(&g[0].statement, at, g[0].statement.elements()[at] + F::ONE);
        cases.refused(
            &format!("merge leaf that states another {name}"),
            CONFLICT,
            || leaf(&prover.input(&g[0], pinned), &claimed),
        );
    }
    cases.refused("merge leaf over a foreign child", CONFLICT, || {
        let f0 = foreign(0, key);
        leaf(&outside(&f0, &marked, real, only(0, 4)), &f0.statement)
    });
    cases.refused(
        "merge leaf over a join that carries the foreign key",
        CONFLICT,
        || leaf(&prover.input(&bad, pinned), &bad.statement),
    );
    cases.finish();
}

/// Statements that no circuit of the release makes, from circuits that state them.
#[test]
fn another_shard_and_the_largest_weight() {
    let prover = &*PROVER;
    let net = recorded();
    let changes = &net.shards[0];
    let context = net.context(0);
    let opened = [0, 1].map(|i| open(&changes[i..=i]));
    let plain = [0, 1].map(|i| wrap_carrying(prover, &opened[i], context, ZERO));
    let mut cases = Cases::default();
    let small = &prover.wraps[0];
    type Child<'a> = (&'a Proof, &'a Wrap, usize);
    let prove = |join: &Join, l: Child<'_>, r: Child<'_>, of: usize| {
        let input = |(proof, wrap, selector)| outside_own(proof, wrap, only(selector, of));
        join.prove(&input(l), &input(r), &lift(&own(l.0, r.0)))
    };

    let shifted = other_wrap(shift);
    let other_shard = with(
        &plain[1].statement,
        SHARD - 1,
        plain[1].statement.elements()[SHARD - 1] + F::ONE,
    );
    let other_shard = other_proof(&shifted, &opened[1], other_shard);
    let join = test_join(&[&shifted]);
    cases.accepted("control: two wraps of one shard", || {
        prove(&join, (&plain[0], small, 0), (&plain[1], small, 0), 3)
    });
    cases.refused(
        "the right child continues the state under another shard",
        CONFLICT,
        || prove(&join, (&plain[0], small, 0), (&other_shard, &shifted, 1), 3),
    );
    drop((join, shifted));

    let heavy = |weight: u32| {
        other_wrap(move |builder, statement| {
            statement[WEIGHT] = builder.define_const(Challenge::from_u32(weight));
        })
    };
    let (half, full) = (heavy(MAX_WEIGHT / 2), heavy(MAX_WEIGHT));
    let stating = |wrap: &Wrap, i: usize, weight: u32| {
        let statement = with(&plain[i].statement, WEIGHT, F::from_u32(weight));
        other_proof(wrap, &opened[i], statement)
    };
    let h0 = stating(&half, 0, MAX_WEIGHT / 2);
    let h1 = stating(&half, 1, MAX_WEIGHT / 2);
    let f0 = stating(&full, 0, MAX_WEIGHT);
    let join = test_join(&[&half, &full]);
    cases.accepted("weights 2^28 and 2^28", || {
        let (_, statement) = prove(&join, (&h0, &half, 1), (&h1, &half, 1), 4)?;
        assert_eq!(statement.weight(), MAX_WEIGHT);
        Ok(())
    });
    cases.refused("weights 2^29 and 1", CONFLICT, || {
        prove(&join, (&f0, &full, 2), (&plain[1], small, 0), 4)
    });
    cases.refused("weights 2^29 and 2^28", CONFLICT, || {
        prove(&join, (&f0, &full, 2), (&h1, &half, 1), 4)
    });
    cases.finish();
}
