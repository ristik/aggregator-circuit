use crate::air::History;
use crate::hash_air::{self, HashAir};
use crate::trace::{Filled, Input};
use crate::tree_air::{self, TreeAir};
use crate::{Digest, Entry, Error, F, PUBLIC_WIDTH, SHAPES, Shape, State, columns, wire};
use p3_air::{Air, BaseAir};
use p3_batch_stark::{BatchProof, ProverData, StarkInstance, prove_batch, verify_batch};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{Field, PrimeCharacteristicRing, extension::QuinticTrinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_koala_bear::{Poseidon2KoalaBear, default_koalabear_poseidon2_16};
use p3_lookup::{InteractionBuilder, check_multiplicity_height_bound};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use std::sync::OnceLock;

pub(crate) type EF = QuinticTrinomialExtensionField<F>;
type Perm = Poseidon2KoalaBear<16>;
type Sponge = PaddingFreeSponge<Perm, 16, 8, 8>;
type Compress = TruncatedPermutation<Perm, 2, 8, 16>;
type Packed = <F as Field>::Packing;
type Mmcs = MerkleTreeMmcs<Packed, Packed, Sponge, Compress, 2, 8>;
type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, EF, Mmcs>>;
pub(crate) type Config = StarkConfig<Pcs, EF, DuplexChallenger<F, Perm, 16, 8>>;

pub(crate) const LOG_BLOWUP: usize = 2;
pub(crate) const LOG_FINAL: usize = 8;
pub(crate) const LOG_ARITY: usize = 3;
pub(crate) const QUERIES: usize = 90;

pub(crate) fn config() -> Config {
    let perm = default_koalabear_poseidon2_16();
    let sponge = PaddingFreeSponge::new(perm.clone());
    let mmcs = Mmcs::new(sponge, TruncatedPermutation::new(perm.clone()), 0);
    let fri = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL,
        max_log_arity: LOG_ARITY,
        num_queries: QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    Config::new(
        TwoAdicFriPcs::new(Radix2DitParallel::default(), mmcs, fri),
        DuplexChallenger::new(perm),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Table {
    History,
    Tree,
    Hash,
}

impl BaseAir<F> for Table {
    fn width(&self) -> usize {
        match self {
            Self::History => columns::WIDTH,
            Self::Tree => tree_air::WIDTH,
            Self::Hash => hash_air::WIDTH,
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::History => PUBLIC_WIDTH,
            Self::Tree => 0,
            Self::Hash => 1,
        }
    }
}

impl<B: InteractionBuilder<F = F>> Air<B> for Table {
    fn eval(&self, b: &mut B) {
        match self {
            Self::History => History.eval(b),
            Self::Tree => TreeAir.eval(b),
            Self::Hash => HashAir.eval(b),
        }
    }
}

pub(crate) struct Circuit {
    pub config: Config,
    pub airs: Vec<Table>,
    pub data: ProverData<Config>,
    pub shape: Shape,
}

impl Circuit {
    fn new(shape: Shape) -> Self {
        let mut airs = vec![Table::History, Table::Tree];
        airs.resize(2 + shape.1, Table::Hash);
        let config = config();
        let data =
            ProverData::from_airs_and_degrees(&config, &airs, &vec![shape.0; airs.len()]).unwrap();
        check_multiplicity_height_bound(&data.common.lookups, &vec![1 << shape.0; airs.len()])
            .unwrap();
        Self {
            config,
            airs,
            data,
            shape,
        }
    }

    /// `shape` must be one of `SHAPES`.
    pub fn cached(shape: Shape) -> &'static Self {
        static CACHE: [OnceLock<Circuit>; SHAPES.len()] = [const { OnceLock::new() }; SHAPES.len()];
        let slot = SHAPES.iter().position(|&s| s == shape).unwrap();
        CACHE[slot].get_or_init(|| Self::new(shape))
    }

    pub fn prove(&self, filled: &Filled) -> Result<BatchProof<Config>, Error> {
        let tables: Vec<_> = filled.tables.iter().collect();
        let instances = StarkInstance::new_multiple(&self.airs, &tables, &filled.public);
        prove_batch(&self.config, &instances, &self.data).map_err(|_| Error::Internal)
    }

    pub fn verify(&self, proof: &BatchProof<Config>, public: &[F]) -> Result<(), Error> {
        if proof.degree_bits != vec![self.shape.0; self.airs.len()] {
            return Err(Error::Layout);
        }
        let mut all = vec![public.to_vec(), vec![]];
        all.extend((0..self.shape.1).map(|i| vec![F::from_u32(hash_air::base(i))]));
        verify_batch(&self.config, &self.airs, proof, &all, &self.data.common)
            .map_err(|_| Error::InvalidProof)
    }
}

/// Prove the changes that follow `start`, whose list has the given peaks in
/// descending order. Returns the state after them and a checked proof.
pub fn prove(
    start: State,
    peaks: &[Digest],
    changes: &[(Entry, &[u8])],
) -> Result<(State, Vec<u8>), Error> {
    let (end, filled) = Input::new(start, peaks, changes)?.fill()?;
    let proof = Circuit::cached(filled.shape).prove(&filled)?;
    let bytes = wire::encode(filled.shape, &proof)?;
    verify(&bytes, start, end)?;
    Ok((end, bytes))
}

/// Check that at least one valid change, and nothing else, leads from `start`
/// to `end`. The caller must know `start` to be genuine, see the README.
///
/// A panic becomes `Error::Internal` only if the final binary is built with
/// `panic = "unwind"`. Aborts and exhausted memory are not caught.
pub fn verify(bytes: &[u8], start: State, end: State) -> Result<(), Error> {
    std::panic::catch_unwind(|| {
        let public = crate::public_values(start, end)?;
        let (shape, proof) = wire::decode(bytes)?;
        Circuit::cached(shape).verify(&proof, &public)
    })
    .map_err(|_| Error::Internal)?
}
