//! Every operand that a rule of the arithmetic table uses is tied to its value.
//!
//! The pass reads the fixed columns that the key commits to. An operand that a row rule uses
//! and that has no lookup must hold a value that occurs nowhere else: then nothing else
//! depends on it.

use super::*;
use crate::circuit::{Prepared, key_of, table_set};
use p3_air::BaseAir;
use p3_batch_stark::StarkGenericConfig;
use p3_circuit::Op;
use p3_circuit_prover::ConstraintProfile;
use p3_circuit_prover::common::get_airs_and_degrees_with_prep;
use p3_commit::{Pcs, UnivariateStarkPcs};
use p3_field::PrimeField32;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_recursion::FriRecursionConfig;
use p3_recursion::traits::Recursive;
use std::collections::HashMap;

/// Fixed columns of one lane: active, four operation selectors, slots of a, b, c and out,
/// counts of b and out, readers a and c.
const LANE: usize = 13;
/// Fixed columns of a further Horner step: slots of a and c, two unused here, readers a and c.
const STEP: usize = 6;
/// Base field elements per slot number.
const D: u32 = 5;

/// The fixed columns of the six tables, computed again from the circuit.
fn fixed_columns(prepared: &Prepared) -> Vec<RowMajorMatrix<F>> {
    let (preprocessors, air_builders) = table_set(&prepared.schema);
    let (airs, _, _) = get_airs_and_degrees_with_prep::<Outer, Challenge, 5>(
        &prepared.circuit,
        &prepared.packing,
        &preprocessors,
        &air_builders,
        ConstraintProfile::Standard,
    )
    .unwrap();
    airs.iter()
        .map(|(air, _)| BaseAir::<F>::preprocessed_trace(air).unwrap())
        .collect()
}

/// The commitment to fixed columns, as the key of a circuit.
fn commit(config: &Outer, columns: &[RowMajorMatrix<F>]) -> Vec<Challenge> {
    type Challenger = <Outer as StarkGenericConfig>::Challenger;
    let pcs = config.pcs();
    let domain = |m: &RowMajorMatrix<F>| {
        <_ as Pcs<Challenge, Challenger>>::natural_domain_for_degree(pcs, m.height())
    };
    let input = columns
        .iter()
        .map(|m| (domain(m), m.clone()))
        .collect::<Vec<_>>();
    let (commitment, _) =
        <_ as UnivariateStarkPcs<Challenge, Challenger>>::commit_preprocessing(pcs, input).unwrap();
    <<Outer as FriRecursionConfig>::Commitment as Recursive<Challenge>>::get_values(&commitment)
}

struct Operand {
    slot: u32,
    /// It has a lookup.
    tied: bool,
    /// A row rule uses it.
    used: bool,
    bit_check: bool,
}

/// The operands of `lanes` lanes per row and of rows with up to `steps` Horner steps.
fn operands(alu: &RowMajorMatrix<F>, lanes: usize, steps: usize) -> Vec<Operand> {
    assert_eq!(alu.width, lanes * LANE + (steps - 1) * (1 + STEP));
    let slot = |v: F| {
        assert_eq!(v.as_canonical_u32() % D, 0);
        v.as_canonical_u32() / D
    };
    let mut out = vec![];
    for row in alu.values.chunks(alu.width) {
        let (row, packed) = row.split_at(lanes * LANE);
        for (lane, c) in row.chunks(LANE).enumerate() {
            if c[0] == F::ZERO {
                assert!(
                    c.iter().all(|v| *v == F::ZERO),
                    "fixed values in an unused lane"
                );
                continue;
            }
            assert_eq!(c[0], F::NEG_ONE);
            let on = (1..5).filter(|&i| c[i] != F::ZERO).collect::<Vec<_>>();
            assert!(on.len() <= 1 && on.iter().all(|&i| c[i] == F::ONE));
            // No selector: multiplication. 1: addition, 2: bit check, 3: multiply-add,
            // 4: Horner step.
            let kind = on.first().copied().unwrap_or(0);
            let bit_check = kind == 2;
            let counts = [c[0] * c[11], c[9], c[0] * c[12], c[10]];
            let used = [true, !bit_check, kind >= 3, !bit_check];
            out.extend((0..4).map(|role| Operand {
                slot: slot(c[5 + role]),
                tied: counts[role] != F::ZERO,
                used: used[role],
                bit_check,
            }));
            if lane > 0 {
                continue;
            }
            let (selectors, further) = packed.split_at(steps - 1);
            let chosen = (0..steps - 1)
                .filter(|&i| selectors[i] != F::ZERO)
                .collect::<Vec<_>>();
            assert!(chosen.len() <= 1 && (chosen.is_empty() || kind == 4));
            let count = chosen.first().map_or(0, |i| i + 1);
            for (i, s) in further.chunks(STEP).enumerate() {
                assert!(
                    i < count || s[4] == F::ZERO && s[5] == F::ZERO,
                    "an unused step is read"
                );
                if i < count {
                    out.extend([(s[0], s[4]), (s[1], s[5])].map(|(at, count)| Operand {
                        slot: slot(at),
                        tied: count != F::ZERO,
                        used: true,
                        bit_check: false,
                    }));
                }
            }
        }
    }
    out.retain(|o| o.tied || o.used);
    out
}

#[test]
fn every_operand_is_tied() {
    let prover = &*PROVER;
    let profile = prover.profile();
    for (i, prepared) in prover.circuits().enumerate() {
        let columns = fixed_columns(prepared);
        let key = commit(prepared.verifier.config(), &columns);
        assert_eq!(
            key,
            key_of(&prepared.verifier).map(Challenge::from),
            "circuit {i}: key"
        );
        let operands = operands(&columns[2], profile.lanes, profile.horner);
        let mut occurrences = HashMap::<u32, usize>::new();
        let mut public = vec![];
        for operand in &operands {
            *occurrences.entry(operand.slot).or_default() += 1;
        }
        for op in &prepared.circuit.ops {
            match op {
                Op::Const { out, .. } => *occurrences.entry(out.0).or_default() += 1,
                Op::Public { out, .. } => public.push(out.0),
                Op::NonPrimitiveOpWithExecutor {
                    inputs, outputs, ..
                } => {
                    for w in inputs.iter().chain(outputs).flatten() {
                        *occurrences.entry(w.0).or_default() += 1;
                    }
                }
                _ => {}
            }
        }
        for slot in public {
            let count = occurrences.entry(slot).or_default();
            assert_ne!(*count, 0, "circuit {i}: nothing reads public input {slot}");
            *count += 1;
        }
        let used = operands.iter().filter(|o| o.used).collect::<Vec<_>>();
        let checks = used.iter().filter(|o| o.bit_check).count();
        let untied = used.iter().filter(|o| !o.tied).collect::<Vec<_>>();
        println!(
            "circuit {i}: {} operands, {checks} bit checks, {} without a lookup",
            used.len(),
            untied.len()
        );
        // The pass sees the table it is meant for.
        assert!(checks > 1_000 && used.len() > 100_000);
        for operand in untied {
            assert!(
                !operand.bit_check,
                "circuit {i}: slot {} in a bit check",
                operand.slot
            );
            assert_eq!(
                occurrences[&operand.slot], 1,
                "circuit {i}: slot {}",
                operand.slot
            );
        }
    }
}
