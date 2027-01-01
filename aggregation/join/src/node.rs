//! Merge leaf and join: the circuits that check proofs of the release.
//!
//! A circuit that checks a child builds the child's 93 elements from its own inputs, hashes
//! them and compares the digest with what the child proof states. It checks the child under a
//! key that the prover supplies and requires this key to be one of the pinned constants or
//! the carried key. Context and carried key of a child are the parent's own: the same values
//! enter both hashes. The final check builds all 93 elements itself and takes the pinned key
//! of the join for the carried key.

use crate::circuit::{
    Builder, Outer, POSEIDON2, Prepared, builder, equal, hash, hash_statement, inputs,
};
use crate::profile::{
    CONTEXT, END, KIND, KIND_CHANGES, KIND_SHARDS, Key, LIST_INPUT, LISTED, MAX_SHARDS, SHARD,
    START, STATE, STATEMENT, Statement, TAG_LIST, VECTOR, WEIGHT, WEIGHT_BITS, list_state,
    list_step,
};
use crate::{Challenge, DIGEST, F};
use p3_circuit::ops::Poseidon2Config;
use p3_circuit::{CircuitRunner, ExprId, NonPrimitiveOpId};
use p3_circuit_prover::{BatchStarkProof, CircuitVerifier, TablePacking};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_lookup::logup::LogUpGadget;
use p3_recursion::prepared::TrustedPcsRecursionBackend;
use p3_recursion::verifier::{ObservableCommitment, verify_trusted_p3_batch_proof_circuit};
use p3_recursion::{
    BatchOnly, BatchStarkVerifierInputsBuilder, FriRecursionBackend, FriRecursionBackendD5,
    FriRecursionConfig,
};

type Commitment = <Outer as FriRecursionConfig>::Commitment;
type InputProof = <Outer as FriRecursionConfig>::InputProof;
type Opening = <Outer as FriRecursionConfig>::OpeningProof;
type Inputs = BatchStarkVerifierInputsBuilder<Outer, Commitment, Opening>;
type Backend = FriRecursionBackendD5<16, 8, Poseidon2Config>;

/// A valid proof that lends its shape when a checking circuit is built.
pub(crate) struct Template<'a> {
    pub verifier: &'a CircuitVerifier<Outer>,
    pub proof: &'a BatchStarkProof<Outer>,
    pub stated: Key,
}

/// One child as the checking circuit is given it.
#[derive(Clone)]
pub(crate) struct Input<'a> {
    pub proof: &'a BatchStarkProof<Outer>,
    /// The digest the child proof is claimed to state.
    pub stated: Key,
    /// The circuit whose key is given as the child's key.
    pub key: &'a CircuitVerifier<Outer>,
    /// Which permitted key it is: one selector per pinned key, then one for the carried key.
    pub selectors: Vec<bool>,
    pub host: Host<'a>,
}

/// The proof that the prover restores the Merkle paths from, and its circuit. In tests it
/// differs from what the checking circuit is given, to reach the checks of the circuit.
#[derive(Clone, Copy)]
pub(crate) struct Host<'a> {
    pub verifier: &'a CircuitVerifier<Outer>,
    pub proof: &'a BatchStarkProof<Outer>,
    pub stated: Key,
}

struct Child {
    inputs: Inputs,
    op_ids: Vec<NonPrimitiveOpId>,
}

/// `weight - 1` is a number of `WEIGHT_BITS` bits. The circuits of both children required the
/// same, so a sum of two weights is the whole number it stands for.
fn weight_in_range(builder: &mut Builder, weight: ExprId) -> Result<(), String> {
    let one = builder.define_const(Challenge::ONE);
    let less = builder.sub(weight, one);
    builder
        .decompose_to_bits::<F>(less, WEIGHT_BITS)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

/// Check one child proof. `statement` are its 93 elements, built by the caller from its own
/// inputs: the child must state their digest. The child's key must be one of `pinned` or
/// `carried`.
fn child(
    builder: &mut Builder,
    template: &Template<'_>,
    pinned: &[Key],
    carried: &[ExprId],
    statement: &[ExprId],
) -> Result<Child, String> {
    let (inputs, op_ids) = verify_trusted_p3_batch_proof_circuit::<
        Outer,
        Commitment,
        InputProof,
        Opening,
        LogUpGadget,
        Poseidon2Config,
        16,
        8,
        5,
    >(
        template.verifier,
        builder,
        template.proof,
        &template.stated,
        template.verifier.config().pcs_verifier_params(),
        &LogUpGadget::new(),
        POSEIDON2,
    )
    .map_err(|e| format!("{e:?}"))?;
    let key = inputs
        .common_data
        .preprocessed_commitment()
        .ok_or("child without fixed columns")?
        .to_observation_targets();
    if key.len() != DIGEST {
        return Err(format!("child key has {} elements", key.len()));
    }
    let table = template
        .verifier
        .statement_layout()
        .table_instance()
        .ok_or("child without a statement")?;
    for (i, values) in inputs.air_public_targets.iter().enumerate() {
        if i != table && !values.is_empty() {
            return Err(format!("table {i} of the child has public values"));
        }
    }
    let stated = &inputs.air_public_targets[table];
    if stated.len() != DIGEST {
        return Err(format!("child states {} elements", stated.len()));
    }
    let digest = hash_statement(builder, statement)?;
    for (x, y) in stated.iter().zip(digest) {
        equal(builder, *x, y);
    }
    let selectors = self::inputs(builder, pinned.len() + 1);
    builder
        .assert_exactly_one(&selectors)
        .map_err(|e| format!("{e:?}"))?;
    for i in 0..DIGEST {
        let mut selected = builder.mul(selectors[pinned.len()], carried[i]);
        for (selector, known) in selectors.iter().zip(pinned) {
            let constant = builder.define_const(Challenge::from(known[i]));
            selected = builder.mul_add(*selector, constant, selected);
        }
        equal(builder, key[i], selected);
    }
    Ok(Child { inputs, op_ids })
}

impl Child {
    /// Append one child's values: proof, claimed key and the choice of the permitted key.
    fn feed(
        &self,
        input: &Input<'_>,
        public: &mut Vec<Challenge>,
        private: &mut Vec<Challenge>,
    ) -> Result<(), String> {
        let tables = input
            .host
            .verifier
            .table_public_values(&input.stated)
            .map_err(|e| format!("witness: {e:?}"))?;
        let (p, q) = self
            .inputs
            .pack_values(&tables, &input.proof.proof, input.key.common_data());
        public.extend(p);
        private.extend(q);
        public.extend(input.selectors.iter().map(|s| Challenge::from_bool(*s)));
        Ok(())
    }

    fn paths(
        &self,
        host: &Host<'_>,
        runner: &mut CircuitRunner<'_, Challenge>,
    ) -> Result<(), String> {
        let backend: Backend = FriRecursionBackend::<16, 8, _>::new_d5(POSEIDON2);
        <Backend as TrustedPcsRecursionBackend<Outer, BatchOnly, 5>>::set_private_data_for_trusted_batch(
            &backend,
            host.verifier,
            host.proof,
            &host.stated,
            runner,
            &self.op_ids,
        )
        .map_err(|e| format!("witness: {e:?}"))
    }
}

/// The join's own inputs, in order:
/// `[context (8) | carried key (8) | shard (11) | kind | left start (32) | middle (32) |
/// right end (32) | left weight | right weight]`.
/// The left child's statement is built from shard, left start, middle and the left weight, the
/// right child's from shard, middle, right end and the right weight, both with the same kind,
/// context and carried key. The join's weight is the sum of the two.
pub(crate) const JOIN_INPUTS: usize = 2 * DIGEST + SHARD + 1 + 3 * STATE + 2;

/// The join: two children, one carried key.
pub(crate) struct Join {
    pub prepared: Prepared,
    left: Child,
    right: Child,
}

impl Join {
    pub fn new(
        template: &Template<'_>,
        pinned: &[Key],
        outer: Outer,
        packing: TablePacking,
    ) -> Result<Self, String> {
        let mut builder = builder(&outer)?;
        let context = inputs(&mut builder, DIGEST);
        let carried = inputs(&mut builder, DIGEST);
        let shard = inputs(&mut builder, SHARD);
        let kind = builder.public_input();
        let left_start = inputs(&mut builder, STATE);
        let middle = inputs(&mut builder, STATE);
        let right_end = inputs(&mut builder, STATE);
        let left_weight = builder.public_input();
        let right_weight = builder.public_input();
        let weight = builder.add(left_weight, right_weight);
        weight_in_range(&mut builder, weight)?;
        // Same shard, same kind, and the right part starts where the left part ends: the
        // same inputs enter both statements. Context and carried key likewise.
        let statement = |start: &[ExprId], end: &[ExprId], weight: ExprId| {
            let mut s = [&shard[..], start, end, &[kind], &context, &carried].concat();
            s.push(weight);
            s
        };
        let mut check =
            |statement: Vec<ExprId>| child(&mut builder, template, pinned, &carried, &statement);
        let left = check(statement(&left_start, &middle, left_weight))?;
        let right = check(statement(&middle, &right_end, right_weight))?;
        let exports = statement(&left_start, &right_end, weight);
        Ok(Self {
            prepared: Prepared::new(builder, &exports, outer, packing)?,
            left,
            right,
        })
    }

    /// The join's own inputs for two children: everything from the left child's statement,
    /// end and weight also from the right child's.
    pub fn own_inputs(left: &Statement, right: &Statement) -> Vec<F> {
        let (left, right) = (left.elements(), right.elements());
        let mut own = left[CONTEXT..WEIGHT].to_vec();
        own.extend(&left[..SHARD]);
        own.push(left[KIND]);
        own.extend(&left[START..VECTOR]);
        own.extend(&right[END..VECTOR]);
        own.extend([left[WEIGHT], right[WEIGHT]]);
        own
    }

    /// Prove the join of two children for the given own inputs.
    pub fn prove(
        &self,
        left: &Input<'_>,
        right: &Input<'_>,
        own: &[Challenge],
    ) -> Result<(BatchStarkProof<Outer>, Statement), String> {
        assert_eq!(own.len(), JOIN_INPUTS);
        let (mut public, mut private) = (own.to_vec(), vec![]);
        self.left.feed(left, &mut public, &mut private)?;
        self.right.feed(right, &mut public, &mut private)?;
        // What the proof must state.
        let base = own
            .iter()
            .map(|v| v.as_basis_coefficients_slice()[0])
            .collect::<Vec<_>>();
        let (keys, rest) = base.split_at(2 * DIGEST);
        let (shard, rest) = rest.split_at(SHARD);
        let (kind, rest) = rest.split_at(1);
        let (states, weights) = rest.split_at(3 * STATE);
        let (start, end) = (&states[..STATE], &states[2 * STATE..]);
        let weight = [weights[0] + weights[1]];
        let statement = Statement::new(&[shard, start, end, kind, keys, &weight].concat())?;
        let proof = self.prepared.prove(
            &public,
            &private,
            |runner| {
                self.left.paths(&left.host, runner)?;
                self.right.paths(&right.host, runner)
            },
            &statement,
        )?;
        Ok((proof, statement))
    }
}

/// The merge leaf: the history of one shard becomes one step of the list of changed shards.
/// Own inputs: `[context (8) | carried key (8) | digest in (8) | position | shard (11) |
/// start (32) | end (32) | child weight]`. The child's statement is built from them and the
/// constant kind 1. The merge leaf states a zero shard, start = (position, digest in, 0...),
/// end = (position + 1, digest out, 0...), kind 2 and the weight child weight + 1, where
/// digest out is `profile::list_step`.
pub(crate) struct MergeLeaf {
    pub prepared: Prepared,
    child: Child,
}

impl MergeLeaf {
    pub fn new(
        template: &Template<'_>,
        pinned: &[Key],
        outer: Outer,
        packing: TablePacking,
    ) -> Result<Self, String> {
        let mut builder = builder(&outer)?;
        let context = inputs(&mut builder, DIGEST);
        let carried = inputs(&mut builder, DIGEST);
        let digest_in = inputs(&mut builder, DIGEST);
        let position = builder.public_input();
        let mut listed = inputs(&mut builder, VECTOR);
        listed.push(builder.define_const(Challenge::from_u32(KIND_CHANGES)));
        assert_eq!(listed.len(), LISTED);
        let child_weight = builder.public_input();
        let mut statement = [&listed[..], &context, &carried].concat();
        statement.push(child_weight);
        let child = child(&mut builder, template, pinned, &carried, &statement)?;

        let zero = builder.define_const(Challenge::ZERO);
        let one = builder.define_const(Challenge::ONE);
        let weight = builder.add(child_weight, one);
        weight_in_range(&mut builder, weight)?;
        let next = builder.add(position, one);
        let mut input = vec![builder.define_const(Challenge::from_u32(TAG_LIST))];
        input.extend(&digest_in);
        input.extend(&listed);
        input.resize(LIST_INPUT, zero);
        let digest_out = hash(&mut builder, &input)?;

        let mut exports = vec![zero; SHARD];
        exports.push(position);
        exports.extend(&digest_in);
        exports.resize(END, zero);
        exports.push(next);
        exports.extend(&digest_out);
        exports.resize(VECTOR, zero);
        exports.push(builder.define_const(Challenge::from_u32(KIND_SHARDS)));
        exports.extend(&context);
        exports.extend(&carried);
        exports.push(weight);
        assert_eq!(exports.len(), STATEMENT);
        Ok(Self {
            prepared: Prepared::new(builder, &exports, outer, packing)?,
            child,
        })
    }

    /// One step at `position` after `digest_in`. Context, carried key, shard, states and
    /// child weight are taken from `claimed`, the child's statement.
    pub fn prove(
        &self,
        input: &Input<'_>,
        claimed: &Statement,
        position: u32,
        digest_in: Key,
    ) -> Result<(BatchStarkProof<Outer>, Statement), String> {
        // A list has at most `MAX_SHARDS` entries.
        let next = position
            .checked_add(1)
            .filter(|next| *next as usize <= MAX_SHARDS)
            .ok_or("list position out of range")?;
        let child = claimed.elements();
        let mut own = child[CONTEXT..WEIGHT].to_vec();
        own.extend(digest_in);
        own.push(F::from_u32(position));
        own.extend(&child[..VECTOR]);
        own.push(child[WEIGHT]);
        let mut public = own.into_iter().map(Challenge::from).collect::<Vec<_>>();
        let mut private = vec![];
        self.child.feed(input, &mut public, &mut private)?;

        let mut listed = child[..VECTOR].to_vec();
        listed.push(F::from_u32(KIND_CHANGES));
        let mut statement = vec![F::ZERO; SHARD];
        statement.extend(list_state(position, digest_in));
        statement.extend(list_state(next, list_step(digest_in, &listed)));
        statement.push(F::from_u32(KIND_SHARDS));
        statement.extend(&child[CONTEXT..WEIGHT]);
        statement.push(child[WEIGHT] + F::ONE);
        let statement = Statement::new(&statement)?;
        let proof = self.prepared.prove(
            &public,
            &private,
            |runner| self.child.paths(&input.host, runner),
            &statement,
        )?;
        Ok((proof, statement))
    }
}

/// The digest a part of the list ends with.
pub(crate) fn list_digest(statement: &Statement) -> Key {
    statement.elements()[END + 1..END + 1 + DIGEST]
        .try_into()
        .expect("eight elements")
}
