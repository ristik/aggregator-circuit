//! What the wrap must refuse: every changed span proof that the span verifier refuses, and
//! the building of a circuit for other tables or from an invalid sample.

use super::*;
use crate::circuit::outer_config;
use crate::profile::{END, START};
use crate::wrap::{Host, Wrap};
use p3_air::{Air, AirBuilder, BaseAir};
use p3_batch_stark::{ProverData, StarkInstance, prove_batch, verify_batch};
use p3_lookup::InteractionBuilder;
use span::adapter::{Config, Settings, Table, config_with, settings};

/// The prover replays the span proof before it fills the circuit, so a changed proof stops
/// there, nearly always at the 16 bits of query work. Cases of the circuit alone pass the
/// replay by another proof and name what the circuit does.
const REPLAY: &str = "witness: ";

/// The tables of the span proof with one further true constraint, or with further public
/// values in the Tree table.
#[derive(Clone, Copy)]
struct Variant {
    table: Table,
    constraint: bool,
    values: usize,
}

impl BaseAir<F> for Variant {
    fn width(&self) -> usize {
        BaseAir::<F>::width(&self.table)
    }
    fn num_public_values(&self) -> usize {
        let more = if self.table == Table::Tree {
            self.values
        } else {
            0
        };
        BaseAir::<F>::num_public_values(&self.table) + more
    }
}

impl<B: InteractionBuilder<F = F>> Air<B> for Variant {
    fn eval(&self, builder: &mut B) {
        self.table.eval(builder);
        // The last shard element is zero for every shard identifier below 30 bytes.
        if self.constraint && self.table == Table::History {
            let last: B::Expr = builder.public_values()[SHARD - 1].into();
            builder
                .when_first_row()
                .assert_zero(last.clone() * (last - B::Expr::ONE));
        }
    }
}

fn variant(constraint: bool, values: usize) -> Vec<Variant> {
    let tables = adapter::layout(0).unwrap().tables.iter();
    tables
        .map(|&table| Variant {
            table,
            constraint,
            values,
        })
        .collect()
}

/// Prove tables of the smallest layout with other settings or other constraints.
fn prove(config: &Config, tables: &[Variant], filled: &adapter::Tables) -> Opened {
    let degrees = vec![adapter::LAYOUTS[0].0; tables.len()];
    let data = ProverData::from_airs_and_degrees(config, tables, &degrees).unwrap();
    let matrices = filled.tables.iter().collect::<Vec<_>>();
    let instances = StarkInstance::new_multiple(tables, &matrices, &filled.public);
    let opened = Opened {
        layout: 0,
        proof: prove_batch(config, &instances, &data).unwrap(),
        public: filled.public.clone(),
    };
    verify_batch(config, tables, &opened.proof, &opened.public, &data.common).unwrap();
    opened
}

fn duplicate(opened: &Opened) -> Opened {
    Opened {
        layout: opened.layout,
        proof: copy(&opened.proof),
        public: opened.public.clone(),
    }
}

fn fill(changes: &[Change]) -> adapter::Tables {
    let list = changes
        .iter()
        .map(|c| (c.entry, &c.proof[..]))
        .collect::<Vec<_>>();
    adapter::fill(changes[0].start, &changes[0].peaks, &list).unwrap()
}

fn native(opened: &Opened) -> Result<(), String> {
    let layout = adapter::layout(0).unwrap();
    let common = &layout.data.common;
    verify_batch(
        layout.config,
        layout.tables,
        &opened.proof,
        &opened.public,
        common,
    )
    .map_err(|e| format!("span: {e:?}"))
}

#[test]
fn refusals_of_the_wrap() {
    let (prover, net) = (&*PROVER, recorded());
    let changes = &net.shards[0];
    let (context, key) = (net.context(0), prover.key());
    let layout = adapter::layout(0).unwrap();
    let wrap = &prover.wraps[0];
    let good = open(&changes[..1]);
    let mut cases = Cases::default();

    // The circuit alone: it is given `opened`, the prover prepares the Merkle paths from a
    // proof that it accepts.
    let circuit =
        |opened: &Opened, from: &Opened, settings: (adapter::Mmcs, Settings), config: &Config| {
            let host = Host {
                opened: from,
                config,
                settings,
            };
            let statement = Statement::changes(&opened.public[0], context, key, 1)?;
            wrap.prove_from(&layout, layout.tables, opened, &host, &statement)
        };
    cases.accepted("unchanged span proof: span verifier", || native(&good));
    cases.accepted("unchanged span proof: wrap", || {
        wrap.prove(&good, context, key)
    });

    type Edit<'a> = Box<dyn Fn(&mut Opened) + 'a>;
    let value = |at: usize| -> Edit<'_> { Box::new(move |o| o.public[0][at] += F::ONE) };
    let states = |start: State, end: State| -> Edit<'_> {
        Box::new(move |o| o.public[0] = span::public_values(start, end).unwrap().to_vec())
    };
    let edits: Vec<(&str, Edit<'_>)> = vec![
        (
            "History row value",
            Box::new(|o| {
                o.proof.opened_values.instances[0]
                    .base_opened_values
                    .trace_local[5] += Challenge::ONE;
            }),
        ),
        (
            "Tree row value",
            Box::new(|o| {
                o.proof.opened_values.instances[1]
                    .base_opened_values
                    .trace_local[7] += Challenge::ONE;
            }),
        ),
        (
            "Hash next-row value",
            Box::new(|o| {
                let values = &mut o.proof.opened_values.instances[2].base_opened_values;
                values.trace_next.as_mut().unwrap()[100] += Challenge::ONE;
            }),
        ),
        (
            "lookup column value",
            Box::new(|o| {
                o.proof.opened_values.instances[1].permutation_local[0] += Challenge::ONE;
            }),
        ),
        (
            "quotient value",
            Box::new(|o| {
                let values = &mut o.proof.opened_values.instances[0].base_opened_values;
                values.quotient_chunks[0][0] += Challenge::ONE;
            }),
        ),
        (
            "query work value",
            Box::new(|o| o.proof.opening_proof.query_pow_witness += F::ONE),
        ),
        (
            "folding work value, needs no work",
            Box::new(|o| {
                o.proof.opening_proof.commit_pow_witnesses[0] = F::ONE;
            }),
        ),
        ("shard", value(0)),
        ("start: number of changes", value(START + 2)),
        ("start: root", value(START + 9)),
        ("start: list digest", value(START + 23)),
        ("end: number of changes", value(END + 2)),
        ("end: round", value(END + 5)),
        ("end: time", value(END + 7)),
        ("end: root", value(END + 9)),
        ("end: number of leaves", value(END + 20)),
        ("end: list digest", value(END + 23)),
        (
            "constant of the Hash table",
            Box::new(|o| o.public[2][0] += F::ONE),
        ),
        (
            "end state claimed equal to the start state",
            states(changes[0].start, changes[0].start),
        ),
        (
            "one change claimed for two",
            states(changes[0].start, changes[1].end),
        ),
    ];
    for (name, edit) in &edits {
        let mut opened = duplicate(&good);
        edit(&mut opened);
        cases.refused(&format!("{name}: span verifier"), "span:", || {
            native(&opened)
        });
        cases.refused(&format!("{name}: wrap"), REPLAY, || {
            wrap.prove(&opened, context, key)
        });
        cases.refused(&format!("{name}: wrap circuit"), CONFLICT, || {
            circuit(&opened, &good, settings(), layout.config)
        });
    }
    // These values are no inputs of the circuit: reading the proof must refuse them.
    type Plain<T> = fn(&mut T);
    let edits: [(&str, &str, Plain<Opened>); 3] = [
        ("batch work value", "witness: NonCanonicalPowWitness", |o| {
            o.proof.opening_proof.batch_pow_witness = F::ONE
        }),
        (
            "opening point work value",
            "witness: InvalidPowWitness",
            |o| o.proof.ood_pow_witness = F::ONE,
        ),
        ("lookup work value", "witness: InvalidPowWitness", |o| {
            o.proof.lookup_pow_witness = Some(F::ONE)
        }),
    ];
    for (name, why, edit) in edits {
        let mut opened = duplicate(&good);
        edit(&mut opened);
        cases.refused(
            &format!("{name}, needs no work: span verifier"),
            "span:",
            || native(&opened),
        );
        cases.refused(&format!("{name}, needs no work: wrap"), why, || {
            wrap.prove(&opened, context, key)
        });
    }

    // Proofs that are valid under other settings or for other tables.
    let filled = [fill(&changes[..1]), fill(&changes[1..2])];
    // The circuit has inputs for 90 queries, so 89 do not even fill them.
    let weaker: [(&str, &str, &str, Plain<Settings>); 2] = [
        (
            // A proof with one bit has all 16 by chance in one of 2^15 cases.
            "1 instead of 16 work bits",
            "witness: InvalidPowWitness(Query)",
            CONFLICT,
            |s| s.query_proof_of_work_bits = 1,
        ),
        (
            "89 instead of 90 queries",
            "witness: CommitPhaseQueryCountMismatch",
            "witness: PrivateInputLengthMismatch",
            |s| s.num_queries = 89,
        ),
    ];
    for (name, replay, circuit_why, edit) in weaker {
        let other = || {
            let mut settings = settings();
            edit(&mut settings.1);
            settings
        };
        let other_config = config_with(other());
        let opened = prove(&other_config, &variant(false, 0), &filled[0]);
        cases.refused(&format!("{name}: span verifier"), "span:", || {
            native(&opened)
        });
        cases.refused(&format!("{name}: wrap"), replay, || {
            wrap.prove(&opened, context, key)
        });
        cases.refused(&format!("{name}: wrap circuit"), circuit_why, || {
            circuit(&opened, &opened, other(), &other_config)
        });
    }
    let opened = prove(layout.config, &variant(true, 0), &filled[0]);
    cases.refused(
        "other constraints, same shape: span verifier",
        "span:",
        || native(&opened),
    );
    cases.refused("other constraints, same shape: wrap", CONFLICT, || {
        wrap.prove(&opened, context, key)
    });
    let [mut mixed, other] = filled;
    mixed.tables[1..].clone_from_slice(&other.tables[1..]);
    let matrices = mixed.tables.iter().collect::<Vec<_>>();
    let instances = StarkInstance::new_multiple(layout.tables, &matrices, &mixed.public);
    let opened = Opened {
        layout: 0,
        proof: prove_batch(layout.config, &instances, layout.data).unwrap(),
        public: mixed.public,
    };
    cases.refused(
        "lookup sums that do not balance: span verifier",
        "span:",
        || native(&opened),
    );
    cases.refused("lookup sums that do not balance: wrap", CONFLICT, || {
        wrap.prove(&opened, context, key)
    });

    // A span proof of another layout: the circuit has another number of inputs.
    let medium = adapter::sample(1).unwrap();
    for (name, wrap, opened) in [
        ("2^14 proof given to the 2^12 wrap", 0, &medium),
        ("2^12 proof given to the 2^14 wrap", 1, &good),
        ("2^14 proof given to the 2^16 wrap", 2, &medium),
    ] {
        let wrap = &prover.wraps[wrap];
        cases.refused(name, "span proof of another layout", || {
            wrap.prove(opened, context, key)
        });
        let statement = Statement::changes(&opened.public[0], context, key, 1).unwrap();
        let layout = adapter::layout(opened.layout).unwrap();
        cases.refused(
            &format!("{name}: circuit"),
            "witness: PublicInputLengthMismatch",
            || {
                let host = Host {
                    opened,
                    config: layout.config,
                    settings: settings(),
                };
                wrap.prove_from(&layout, layout.tables, opened, &host, &statement)
            },
        );
    }
    cases.finish();
}

#[test]
fn building_a_wrap() {
    let layout = adapter::layout(0).unwrap();
    let sample = adapter::sample(0).unwrap();
    let build = |tables: &[Variant], sample: &Opened| {
        let outer = outer_config(Profile::V2.outer)?;
        Wrap::new(
            &layout,
            tables,
            sample,
            outer,
            Profile::V2.packing(),
            |_, _| (),
        )
        .map(|_| ())
    };
    let mut cases = Cases::default();
    cases.accepted("the tables of the span proof", || {
        build(&variant(false, 0), &sample)
    });
    cases.refused(
        "one more public value",
        "wrap: public values per table",
        || {
            let mut wider = duplicate(&sample);
            wider.public[1].push(F::ZERO);
            build(&variant(false, 1), &wider)
        },
    );
    cases.refused("sample with a changed value", "wrap: sample proof", || {
        let mut changed = duplicate(&sample);
        let values = &mut changed.proof.opened_values.instances[0].base_opened_values;
        values.trace_local[5] += Challenge::ONE;
        build(&variant(false, 0), &changed)
    });
    cases.refused(
        "sample with another constant of the Hash table",
        "wrap: sample proof",
        || {
            let mut changed = duplicate(&sample);
            changed.public[2][0] += F::ONE;
            build(&variant(false, 0), &changed)
        },
    );
    cases.refused("no such layout", "Layout", || {
        adapter::layout(3).map(|_| ()).map_err(|e| format!("{e:?}"))
    });
    cases.finish();
}
