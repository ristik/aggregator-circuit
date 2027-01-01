//! The wrap: a circuit that checks one span proof of one layout.
//!
//! The span proof has the tables History, Tree and k Hash tables. Its statement is the 75
//! public values of the History table (`span::public_values`): shard, start state, end state.
//! The wrap requires the single public value of Hash table j to be its constant, takes over
//! the 75 values and adds kind, context, carried key and the weight 1.

use crate::circuit::{Builder, Outer, POSEIDON2, Prepared, builder, equal, inputs};
use crate::profile::{KIND_CHANGES, Key, STATEMENT, Statement, VECTOR};
use crate::{Challenge, DIGEST, F};
use p3_air::{Air, BaseAir};
use p3_batch_stark::folder::VerifierConstraintFolderWithLookups;
use p3_circuit::{ExprId, NonPrimitiveOpId};
use p3_circuit_prover::{BatchStarkProof, TablePacking};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::logup::LogUpGadget;
use p3_lookup::symbolic::InteractionSymbolicBuilder;
use p3_recursion::pcs::{
    FriProofTargets, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs, RecValMmcs, Witness,
    restore_fri_query_paths, set_fri_mmcs_private_data,
};
use p3_recursion::{
    BatchStarkVerifierInputsBuilder, FriVerifierParams, OpeningTranscript, observe_opened_values,
    replay_batch_stark_transcript, verify_batch_circuit,
};
use span::adapter::{self, Compress, Config, Layout, Opened, Settings, Sponge};

type ValMmcs = RecValMmcs<F, DIGEST, Sponge, Compress>;
type Opening = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, DIGEST, ValMmcs>,
    InputProofTargets<F, Challenge, ValMmcs>,
    Witness<F>,
>;
type Inputs = BatchStarkVerifierInputsBuilder<Config, MerkleCapTargets<F, DIGEST>, Opening>;

/// What the tables of a span proof must implement: the native verifier and the circuit read
/// their rules from it.
pub(crate) trait Tables:
    Air<InteractionSymbolicBuilder<F, Challenge>>
    + for<'a> Air<VerifierConstraintFolderWithLookups<'a, Config>>
{
}
impl<T> Tables for T where
    T: Air<InteractionSymbolicBuilder<F, Challenge>>
        + for<'a> Air<VerifierConstraintFolderWithLookups<'a, Config>>
{
}

fn verifier_params(fri: &Settings) -> FriVerifierParams {
    FriVerifierParams::with_mmcs(
        fri.log_blowup,
        fri.log_final_poly_len,
        fri.max_log_arity,
        fri.commit_proof_of_work_bits,
        fri.query_proof_of_work_bits,
        fri.num_queries,
        POSEIDON2,
    )
}

pub(crate) struct Wrap {
    pub layout: usize,
    pub prepared: Prepared,
    inputs: Inputs,
    op_ids: Vec<NonPrimitiveOpId>,
}

impl Wrap {
    /// The wrap for a layout, whose tables are `tables`. `sample` lends its shape.
    ///
    /// `edit` sees the 93 elements before they are hashed. A release leaves them as they
    /// are; the tests make circuits with other keys and statements.
    pub fn new<A: Tables>(
        layout: &Layout,
        tables: &[A],
        sample: &Opened,
        outer: Outer,
        packing: TablePacking,
        edit: impl FnOnce(&mut Builder, &mut [ExprId]),
    ) -> Result<Self, String> {
        let refuse = |e| format!("wrap: {e}");
        let counts = tables
            .iter()
            .map(BaseAir::<F>::num_public_values)
            .collect::<Vec<_>>();
        let mut expected = vec![VECTOR, 0];
        expected.resize(tables.len().max(3), 1);
        if counts != expected
            || sample
                .public
                .iter()
                .map(Vec::len)
                .ne(counts.iter().copied())
        {
            return Err(refuse(format!(
                "public values per table are {counts:?}, expected {expected:?}"
            )));
        }
        // The sample must be valid: this runs every check of the native verifier that
        // depends on the shape alone.
        let common = &layout.data.common;
        p3_batch_stark::verify_batch(layout.config, tables, &sample.proof, &sample.public, common)
            .map_err(|e| refuse(format!("sample proof: {e:?}")))?;

        let mut builder = builder(&outer)?;
        let inner = Inputs::allocate(&mut builder, &sample.proof, common, &counts)
            .map_err(|e| refuse(format!("{e:?}")))?;
        let op_ids = verify_batch_circuit::<_, _, _, _, _, _, _, 16, 8>(
            layout.config,
            tables,
            &mut builder,
            &inner.proof_targets,
            &inner.air_public_targets,
            &verifier_params(&adapter::settings().1),
            &inner.common_data,
            &LogUpGadget::new(),
            POSEIDON2,
        )
        .map_err(|e| refuse(format!("{e:?}")))?;
        for (j, values) in inner.air_public_targets[2..].iter().enumerate() {
            let base = builder.define_const(Challenge::from_u32(adapter::hash_base(j)));
            equal(&mut builder, values[0], base);
        }

        let mut statement = inner.air_public_targets[0].clone();
        assert_eq!(statement.len(), VECTOR);
        statement.push(builder.define_const(Challenge::from_u32(KIND_CHANGES)));
        // Context and carried key. The parent or the final check fixes both.
        statement.extend(inputs(&mut builder, 2 * DIGEST));
        statement.push(builder.define_const(Challenge::ONE));
        edit(&mut builder, &mut statement);
        assert_eq!(statement.len(), STATEMENT);
        Ok(Self {
            layout: sample.layout,
            prepared: Prepared::new(builder, &statement, outer, packing).map_err(refuse)?,
            inputs: inner,
            op_ids,
        })
    }

    /// Wrap one span proof.
    pub fn prove(
        &self,
        opened: &Opened,
        context: Key,
        carried: Key,
    ) -> Result<(BatchStarkProof<Outer>, Statement), String> {
        if opened.layout != self.layout {
            return Err("span proof of another layout".into());
        }
        let layout = adapter::layout(self.layout).map_err(|e| format!("{e:?}"))?;
        let statement = Statement::changes(&opened.public[0], context, carried, 1)?;
        let host = Host {
            opened,
            config: layout.config,
            settings: adapter::settings(),
        };
        let proof = self.prove_from(&layout, layout.tables, opened, &host, &statement)?;
        Ok((proof, statement))
    }

    /// The circuit is given `opened`; the query paths are restored from `host`. Context and
    /// carried key are those of `statement`, which the proof must state.
    pub fn prove_from<A: Tables>(
        &self,
        layout: &Layout,
        tables: &[A],
        opened: &Opened,
        host: &Host<'_>,
        statement: &Statement,
    ) -> Result<BatchStarkProof<Outer>, String> {
        let witness = |e: &dyn std::fmt::Debug| format!("witness: {e:?}");
        let common = &layout.data.common;
        let (mut public, private) = self
            .inputs
            .pack_values(&opened.public, &opened.proof, common);
        public.extend(statement.context().map(Challenge::from));
        public.extend(statement.key().map(Challenge::from));
        let transcript = replay_batch_stark_transcript(
            tables,
            host.config,
            &host.opened.proof,
            &host.opened.public,
            common,
            &LogUpGadget::new(),
        );
        let (transcript, _) = transcript.map_err(|e| witness(&e))?;
        let OpeningTranscript {
            mut challenger,
            commitments_with_opening_points,
        } = transcript;
        observe_opened_values::<Config>(&mut challenger, &commitments_with_opening_points, 0);
        let claims = commitments_with_opening_points
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        let (mmcs, fri) = &host.settings;
        let paths = restore_fri_query_paths(
            fri,
            mmcs,
            mmcs,
            &host.opened.proof.opening_proof,
            &mut challenger,
            &claims,
        )
        .map_err(|e| witness(&e))?;
        self.prepared.prove(
            &public,
            &private,
            |runner| {
                set_fri_mmcs_private_data::<F, Challenge, DIGEST>(
                    runner,
                    &self.op_ids,
                    &paths,
                    POSEIDON2,
                )
                .map_err(|e| witness(&e))
            },
            statement,
        )
    }
}

/// The proof that the prover restores the Merkle paths from, with its settings. In tests it
/// differs from the proof given to the circuit, to reach the checks of the circuit.
pub(crate) struct Host<'a> {
    pub opened: &'a Opened,
    pub config: &'a Config,
    pub settings: (adapter::Mmcs, Settings),
}
