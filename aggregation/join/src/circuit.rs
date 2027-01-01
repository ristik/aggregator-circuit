//! What wrap, merge leaf and join have in common: the outer proof settings, the set of
//! tables, the digest a proof states, and the key of a circuit.

use crate::profile::{Fri, Key, STATEMENT, STATEMENT_INPUT, Statement, TAG_STATEMENT};
use crate::{Challenge, DIGEST, F};
use p3_circuit::ops::Poseidon2Config;
use p3_circuit::{
    Circuit, CircuitBuilder, CircuitRunner, ExprId, StatementExport, StatementSchema,
};
use p3_circuit_prover::batch_stark_prover::{poseidon2_air_builders_d5, recompose_air_builders};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, NUM_PRIMITIVE_TABLES,
    Poseidon2Preprocessor, PreparedCircuitProver, RecomposePreprocessor, StatementAirBuilder,
    StatementPreprocessor, StatementProver, TablePacking,
};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_recursion::FriRecursionConfig;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::builtin_config::{
    FriConfigV1, KoalaBearD5Poseidon2BinaryConfig, SuiteIdV1, koala_bear_d5_poseidon2_binary,
};
use p3_recursion::traits::Recursive;

/// Proof system of the wrap, merge leaf and join proofs.
pub(crate) type Outer = KoalaBearD5Poseidon2BinaryConfig;
pub(crate) type Builder = CircuitBuilder<Challenge>;
pub(crate) const POSEIDON2: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D1_W16;

pub(crate) fn outer_config(fri: Fri) -> Result<Outer, String> {
    let descriptor = FriConfigV1::new(
        SuiteIdV1::KoalaBearD5Poseidon2BinaryFri,
        fri.log_blowup as u32,
        fri.log_final_poly_len as u32,
        fri.max_log_arity as u32,
        fri.num_queries as u32,
        0,
        fri.query_pow_bits as u32,
        0,
        0,
        0,
        0,
    );
    koala_bear_d5_poseidon2_binary(&descriptor, &ArtifactLimits::default().verifier)
        .map_err(|e| format!("outer settings: {e:?}"))
}

/// A builder with the operations of every circuit: Poseidon2 and recompose.
pub(crate) fn builder(outer: &Outer) -> Result<Builder, String> {
    let mut builder = Builder::new();
    outer
        .prepare_circuit_for_verification(&mut builder)
        .map_err(|e| format!("{e:?}"))?;
    Ok(builder)
}

pub(crate) fn inputs(builder: &mut Builder, count: usize) -> Vec<ExprId> {
    (0..count).map(|_| builder.public_input()).collect()
}

/// Require x = y. Both connected expressions are results of arithmetic operations, as in the
/// library's own equality for a child's key.
pub(crate) fn equal(builder: &mut Builder, x: ExprId, y: ExprId) {
    let difference = builder.sub(x, y);
    let zero = builder.define_const(Challenge::ZERO);
    let negative = builder.sub(zero, x);
    let sum = builder.add(x, negative);
    builder.connect(difference, sum);
}

/// The first eight elements of the Poseidon2 sponge over whole blocks.
pub(crate) fn hash(builder: &mut Builder, input: &[ExprId]) -> Result<Vec<ExprId>, String> {
    let digest = builder
        .add_hash_slice(&POSEIDON2, input, true)
        .map_err(|e| format!("{e:?}"))?;
    Ok(digest[..DIGEST].to_vec())
}

/// The digest of a statement, as `profile::statement_digest`.
pub(crate) fn hash_statement(
    builder: &mut Builder,
    statement: &[ExprId],
) -> Result<Vec<ExprId>, String> {
    assert_eq!(statement.len(), STATEMENT);
    let zero = builder.define_const(Challenge::ZERO);
    let mut input = vec![builder.define_const(Challenge::from_u32(TAG_STATEMENT))];
    input.extend(statement);
    input.resize(STATEMENT_INPUT, zero);
    hash(builder, &input)
}

pub(crate) type Preprocessors = Vec<Box<dyn NpoPreprocessor<F>>>;
pub(crate) type AirBuilders = Vec<Box<dyn NpoAirBuilder<Outer, 5>>>;

/// The tables beside the three primitive ones: Poseidon2, recompose, statement.
pub(crate) fn table_set(schema: &StatementSchema) -> (Preprocessors, AirBuilders) {
    let preprocessors: Preprocessors = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders: AirBuilders = poseidon2_air_builders_d5::<Outer>();
    air_builders.extend(recompose_air_builders::<Outer, 5>(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<5>::new(schema.clone())));
    (preprocessors, air_builders)
}

/// A finished circuit with its fixed tables. It states the digest of its statement and
/// nothing else.
pub(crate) struct Prepared {
    pub circuit: Circuit<Challenge>,
    pub verifier: CircuitVerifier<Outer>,
    prover: PreparedCircuitProver<Outer>,
    #[cfg(test)]
    pub schema: StatementSchema,
    #[cfg(test)]
    pub packing: TablePacking,
}

impl Prepared {
    pub fn new(
        mut builder: Builder,
        statement: &[ExprId],
        outer: Outer,
        packing: TablePacking,
    ) -> Result<Self, String> {
        let exports = hash_statement(&mut builder, statement)?
            .into_iter()
            .map(StatementExport::Base)
            .collect::<Vec<_>>();
        let schema = builder
            .set_statement_exports::<F>(&exports)
            .map_err(|e| format!("{e:?}"))?;
        let circuit = builder.build().map_err(|e| format!("{e:?}"))?;
        let (preprocessors, air_builders) = table_set(&schema);
        let mut prover = BatchStarkProver::new(outer).with_table_packing(packing.clone());
        prover.register_poseidon2_table::<5>(POSEIDON2);
        prover.register_recompose_table::<5>(true);
        prover.register_table_prover(Box::new(StatementProver::<5>::new(schema.clone())));
        let prover = prover
            .prepare_circuit::<Challenge, 5>(
                &circuit,
                &preprocessors,
                &air_builders,
                ConstraintProfile::Standard,
            )
            .map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            circuit,
            verifier: prover.verifier(),
            prover,
            #[cfg(test)]
            schema,
            #[cfg(test)]
            packing,
        })
    }

    /// Run the circuit on the given inputs and prove it. `private` sets the Merkle paths of
    /// the checked proofs. The result is verified and states the digest of `statement`.
    pub fn prove(
        &self,
        public: &[Challenge],
        private: &[Challenge],
        paths: impl FnOnce(&mut CircuitRunner<'_, Challenge>) -> Result<(), String>,
        statement: &Statement,
    ) -> Result<BatchStarkProof<Outer>, String> {
        let witness = |e| format!("witness: {e:?}");
        let mut runner = self.circuit.runner();
        runner.set_public_inputs(public).map_err(witness)?;
        runner.set_private_inputs(private).map_err(witness)?;
        paths(&mut runner)?;
        let traces = runner.run().map_err(witness)?;
        let proof = self
            .prover
            .prove(&traces)
            .map_err(|e| format!("prover: {e:?}"))?;
        if stated(&self.verifier, &proof) != Some(&statement.digest()[..]) {
            return Err("the proof states another digest than expected".into());
        }
        self.verifier
            .verify(&proof, &statement.digest())
            .map_err(|e| format!("verifier: {e:?}"))?;
        Ok(proof)
    }
}

/// What a proof states: the values of its statement table.
fn stated<'a>(
    verifier: &CircuitVerifier<Outer>,
    proof: &'a BatchStarkProof<Outer>,
) -> Option<&'a [F]> {
    let instance = verifier.statement_layout().table_instance()?;
    let table = instance.checked_sub(NUM_PRIMITIVE_TABLES)?;
    Some(&proof.non_primitives.get(table)?.public_values)
}

/// The key of a circuit: the commitment to its fixed columns.
pub(crate) fn key_of(verifier: &CircuitVerifier<Outer>) -> Key {
    let commitment = &verifier
        .common_data()
        .preprocessed
        .as_ref()
        .expect("a circuit has fixed columns")
        .commitment;
    type Commitment = <Outer as FriRecursionConfig>::Commitment;
    let values = <Commitment as Recursive<Challenge>>::get_values(commitment);
    assert_eq!(values.len(), DIGEST, "one commitment root");
    std::array::from_fn(|i| values[i].as_basis_coefficients_slice()[0])
}
