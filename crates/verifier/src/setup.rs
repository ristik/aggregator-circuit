use crate::Error;
use hash_air::HashAir;
use native::Statement;
use p3_air::{Air, AirLayout, BaseAir};
use p3_baby_bear::BabyBear as F;
use p3_batch_stark::{
    ProverData,
    symbolic::{get_max_constraint_degree, get_symbolic_constraints},
};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{PrimeCharacteristicRing, PrimeField32, extension::BinomialExtensionField};
use p3_fri::{FriParameters, TwoAdicFriPcs, fold_schedule};
use p3_lookup::{
    InteractionBuilder, InteractionSymbolicBuilder, LogUpGadget, check_multiplicity_height_bound,
};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sha256::{Sha256, Sha256Compress};
use p3_symmetric::SerializingHasher;
use p3_uni_stark::StarkConfig;
use std::sync::OnceLock;
use tree_air::TreeAir;

#[cfg(feature = "compiled-setup")]
pub mod compiled;

type EF = BinomialExtensionField<F, 5>;
type Mmcs = MerkleTreeMmcs<F, u8, SerializingHasher<Sha256>, Sha256Compress, 2, 32>;
type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, EF, Mmcs>>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Sha256, 32>>;
pub type Config = StarkConfig<Pcs, EF, Challenger>;

pub(crate) const REVISION: u8 = 1;
#[cfg(feature = "mixed-height")]
const MEASUREMENT_TAG: u8 = 0xff;
const FINAL: usize = 8;
const ARITY: usize = 3;
const QUERY_GRIND: usize = 16;
const BATCH_GRIND: usize = 12;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Rate {
    Half = 1,
    #[default]
    Quarter = 2,
    Eighth = 3,
}

impl Rate {
    pub fn queries(self) -> usize {
        match self {
            Self::Half => 184,
            Self::Quarter => 90,
            Self::Eighth => 60,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub(crate) rate: Rate,
    pub(crate) log_height: usize,
    pub(crate) hashes: usize,
}

impl Shape {
    pub fn new(rate: Rate, log_height: usize, hashes: usize) -> Result<Self, Error> {
        if !(9..=22).contains(&log_height) || !(1..=4).contains(&hashes) {
            return Err(Error::Profile);
        }
        Ok(Self {
            rate,
            log_height,
            hashes,
        })
    }

    pub fn height(self) -> usize {
        1 << self.log_height
    }
    pub fn hashes(self) -> usize {
        self.hashes
    }
    pub fn cells(self) -> usize {
        (278 + 516 * self.hashes) * self.height()
    }

    fn cache_index(self) -> usize {
        let rate = self.rate as usize - 1;
        (rate * 14 + self.log_height - 9) * 4 + self.hashes - 1
    }
    pub(crate) fn folds(self) -> Vec<usize> {
        let blowup = self.rate as usize;
        fold_schedule(&[self.log_height + blowup], FINAL + blowup, ARITY)
    }
}

/// Minimum size of the three opened input rows alone, before paths and OOD data.
pub fn minimum_bytes(shape: Shape) -> usize {
    4 * shape.rate.queries() * (278 + 516 * shape.hashes)
}

#[derive(Clone, Copy)]
pub enum AirKind {
    Tree,
    Hash,
}

impl BaseAir<F> for AirKind {
    fn width(&self) -> usize {
        match self {
            Self::Tree => BaseAir::<F>::width(&TreeAir),
            Self::Hash => BaseAir::<F>::width(&HashAir),
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Tree => BaseAir::<F>::num_public_values(&TreeAir),
            Self::Hash => BaseAir::<F>::num_public_values(&HashAir),
        }
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Tree => BaseAir::<F>::main_next_row_columns(&TreeAir),
            Self::Hash => BaseAir::<F>::main_next_row_columns(&HashAir),
        }
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Tree => BaseAir::<F>::max_constraint_degree(&TreeAir),
            Self::Hash => BaseAir::<F>::max_constraint_degree(&HashAir),
        }
    }
}

impl<B: InteractionBuilder<F = F>> Air<B> for AirKind {
    fn eval(&self, builder: &mut B) {
        match self {
            Self::Tree => TreeAir.eval(builder),
            Self::Hash => HashAir.eval(builder),
        }
    }
}

pub struct Setup {
    pub config: Config,
    pub airs: Vec<AirKind>,
    pub data: ProverData<Config>,
}

fn prefix_header(revision: u8, rate: Rate, logs: &[usize], airs: &[AirKind]) -> Vec<u8> {
    let mut bytes = b"aggregator_rsmt_v1/consistency/air-v2\0".to_vec();
    let mut push = |fields: &[usize]| {
        for &value in fields {
            bytes.extend_from_slice(&(value as u32).to_be_bytes());
        }
    };
    push(&[
        revision as usize,
        F::ORDER_U32 as usize,
        5,
        rate as usize,
        rate.queries(),
        QUERY_GRIND,
        BATCH_GRIND,
        ARITY,
        FINAL,
        0,
        airs.len(),
    ]);
    for (i, air) in airs.iter().enumerate() {
        let (kind, perm, base) = if i == 0 {
            (0, 11, 0)
        } else {
            (1, 2, hash_air::base(i - 1) as usize)
        };
        push(&[
            kind,
            logs[i],
            air.width(),
            air.preprocessed_width(),
            air.num_public_values(),
            perm,
            2,
            base,
        ]);
    }
    bytes
}

fn interactions(airs: &[AirKind]) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![];
    let mut push = |fields: &[usize]| {
        for &value in fields {
            bytes.extend_from_slice(&(value as u32).to_be_bytes());
        }
    };
    for air in airs {
        let builder = InteractionSymbolicBuilder::<F, EF>::from_air(air, AirLayout::from_air(air));
        let local = builder.local_interactions();
        let global = builder.global_interactions();
        let exclusive = builder.exclusive_interactions();
        let count = local.len() + global.len() + exclusive.len();
        if !builder.indexed_reads().is_empty() || !builder.indexed_tables().is_empty() {
            return Err(Error::Layout);
        }
        push(&[count]);
        for group in local {
            push(&[0, 0, 53, group.tuples.len()]);
            for (fields, weight) in &group.tuples {
                if fields.len() != 53 {
                    return Err(Error::Layout);
                }
                push(&[weight.clone().into_parts().1 as usize]);
            }
        }
        for group in global {
            if group.bus_name != hash_air::HASH || group.fields.len() != 19 {
                return Err(Error::Layout);
            }
            push(&[1, 1, 19, 1, group.count_weight as usize]);
        }
        for group in exclusive {
            if group.bus_name != hash_air::HASH {
                return Err(Error::Layout);
            }
            push(&[1, 2, 19, group.branches.len()]);
            for branch in &group.branches {
                if branch.fields.len() != 19 {
                    return Err(Error::Layout);
                }
                push(&[branch.count_weight as usize]);
            }
        }
    }
    Ok(bytes)
}

fn prefix(revision: u8, rate: Rate, logs: &[usize], airs: &[AirKind]) -> Result<Vec<u8>, Error> {
    let mut bytes = prefix_header(revision, rate, logs, airs);
    bytes.extend(interactions(airs)?);
    Ok(bytes)
}

impl Setup {
    /// Setup depends on the shape alone. There are 3 * 14 * 4 admitted shapes.
    pub fn cached(shape: Shape) -> Result<&'static Self, Error> {
        static CACHE: [OnceLock<Setup>; 168] = [const { OnceLock::new() }; 168];
        let slot = &CACHE[shape.cache_index()];
        if let Some(setup) = slot.get() {
            return Ok(setup);
        }
        // Only a successful build may populate the slot. Concurrent first
        // callers can build independently, but all use the published setup.
        let setup = Self::new(shape)?;
        Ok(slot.get_or_init(|| setup))
    }

    pub fn new(shape: Shape) -> Result<Self, Error> {
        Self::build(
            REVISION,
            shape.rate,
            &vec![shape.log_height; 1 + shape.hashes],
        )
    }

    /// Local measurements only. The pinned calculator covers equal heights.
    /// Use a separate transcript tag even when all the selected heights coincide.
    /// Neither the revision-1 codec nor its setup cache takes this path.
    #[cfg(feature = "mixed-height")]
    pub fn for_measurement(rate: Rate, tree: usize, hashes: &[usize]) -> Result<Self, Error> {
        if !(1..=4).contains(&hashes.len())
            || !tree.is_power_of_two()
            || !(512..=1 << 22).contains(&tree)
            || hashes.windows(2).any(|p| p[0] < p[1])
            || hashes
                .iter()
                .any(|h| !h.is_power_of_two() || !(512..=1 << 24).contains(h))
        {
            return Err(Error::Profile);
        }
        let logs = std::iter::once(&tree)
            .chain(hashes)
            .map(|h| h.ilog2() as usize)
            .collect::<Vec<_>>();
        Self::build(MEASUREMENT_TAG, rate, &logs)
    }

    fn config(rate: Rate, prefix: Vec<u8>) -> Config {
        let challenger = Challenger::from_hasher(prefix, Sha256);
        let mmcs = Mmcs::new(SerializingHasher::new(Sha256), Sha256Compress, 0);
        let fri = FriParameters {
            log_blowup: rate as usize,
            log_final_poly_len: FINAL,
            max_log_arity: ARITY,
            num_queries: rate.queries(),
            batch_proof_of_work_bits: BATCH_GRIND,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: QUERY_GRIND,
            mmcs: ExtensionMmcs::new(mmcs),
        };
        Config::new(
            TwoAdicFriPcs::new(Radix2DitParallel::default(), mmcs, fri),
            challenger,
        )
    }

    fn build(revision: u8, rate: Rate, logs: &[usize]) -> Result<Self, Error> {
        let mut airs = vec![AirKind::Tree];
        airs.resize(logs.len(), AirKind::Hash);
        let config = Self::config(rate, prefix(revision, rate, logs, &airs)?);
        let data =
            ProverData::from_airs_and_degrees(&config, &airs, logs).map_err(|_| Error::Layout)?;
        let heights = logs.iter().map(|&log| 1 << log).collect::<Vec<_>>();
        let lookups = &data.common.lookups;
        check_multiplicity_height_bound(lookups, &heights).map_err(|_| Error::Layout)?;
        for (i, (air, lookup)) in airs.iter().zip(lookups).enumerate() {
            let layout = AirLayout::from_air(air);
            let (base, ext) =
                get_symbolic_constraints::<F, EF, _, _>(air, layout, lookup, &LogUpGadget);
            let degree = get_max_constraint_degree::<F, EF, _, _>(
                air,
                layout,
                heights[i],
                lookup,
                &LogUpGadget,
            );
            let expected = if i == 0 {
                (213, 37, 312, 13, 10, 19)
            } else {
                (496, 1, 635, 4, 1, 1)
            };
            let chunks = p3_batch_stark::symbolic::get_log_num_quotient_chunks::<F, EF, _, _>(
                air,
                layout,
                heights[i],
                lookup,
                0,
                &LogUpGadget,
            );
            if (
                air.width(),
                air.num_public_values(),
                base.len(),
                ext.len(),
                lookup.len(),
                lookup.total_count_weight(),
            ) != expected
                || chunks != 1
                || degree != 3
                || air.preprocessed_width() != 0
                || air.num_periodic_columns() != 0
                || air.main_next_row_columns().len() != air.width()
            {
                return Err(Error::Layout);
            }
        }
        Ok(Self { config, airs, data })
    }

    pub fn public_values(&self, statement: Statement) -> Result<Vec<Vec<F>>, Error> {
        let mut values = vec![
            tree_air::public_values(statement)
                .map_err(|_| Error::Statement)?
                .to_vec(),
        ];
        for i in 1..self.airs.len() {
            values.push(vec![F::from_u32(hash_air::base(i - 1))]);
        }
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "mixed-height")]
    #[test]
    fn measurement_transcript_binds_each_height_and_uses_its_own_tag() {
        let rate = Rate::Quarter;
        let setup = Setup::for_measurement(rate, 512, &[2048, 1024]).unwrap();
        let bytes = prefix(MEASUREMENT_TAG, rate, &[9, 11, 10], &setup.airs).unwrap();
        let offset = b"aggregator_rsmt_v1/consistency/air-v2\0".len();
        let word = |i: usize| {
            let pos = offset + 4 * i;
            u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap())
        };
        assert_eq!([word(0), word(12), word(20), word(28)], [0xff, 9, 11, 10]);
        assert_ne!(word(0), u32::from(REVISION));
    }

    #[test]
    fn cache_covers_each_shape_once() {
        let mut seen = [false; 168];
        for rate in [Rate::Half, Rate::Quarter, Rate::Eighth] {
            for h in 9..=22 {
                for k in 1..=4 {
                    let index = Shape::new(rate, h, k).unwrap().cache_index();
                    assert!(!seen[index]);
                    seen[index] = true;
                }
            }
        }
        assert!(seen.into_iter().all(|slot| slot));
        let shape = Shape::new(Rate::Quarter, 9, 2).unwrap();
        let setup = Setup::cached(shape).unwrap();
        assert!(std::ptr::eq(setup, Setup::cached(shape).unwrap()));
    }
    use p3_security::{
        GrindingSites, InstanceShape, StarkAirParams,
        fri::FriRegime,
        logup::{LogUpAir, security_term},
        stark::{conjectured_security_report, proven_security_report},
    };
    use p3_uni_stark::OpeningShape;

    #[test]
    fn admitted_shapes_meet_budget() {
        let mut minimum = f64::INFINITY;
        for rate in [Rate::Half, Rate::Quarter, Rate::Eighth] {
            let regime = FriRegime {
                log_blowup: rate as usize,
                num_queries: rate.queries(),
                log_final_poly_len: FINAL,
                max_log_arity: ARITY,
                commit_pow_bits: 0,
                query_pow_bits: QUERY_GRIND,
            };
            let grinding = GrindingSites {
                batch_combination: BATCH_GRIND,
                ..GrindingSites::NONE
            };
            for k in 1..=4 {
                let openings = |width, fractions| {
                    p3_batch_stark::num_batched_openings(
                        width,
                        true,
                        0,
                        false,
                        2,
                        fractions,
                        5,
                        OpeningShape::new(),
                    )
                };
                let powers = openings(213, 10) + k * openings(496, 1);
                assert_eq!(powers, 546 + 1022 * k);
                let air = StarkAirParams {
                    num_constraints: 325 + 639 * k,
                    max_constraint_degree: 3,
                    num_quotient_chunks: 2,
                    max_combo: 2,
                };
                let logup = LogUpAir {
                    num_interactions: 19 + k,
                    num_interactions_per_proof: 0,
                    max_message_width: 53,
                };
                for h in 9..=22 {
                    Shape::new(rate, h, k).unwrap();
                    let shape = InstanceShape {
                        log_trace_length: h,
                        modulus_bits: 154,
                        collision_resistance: 128,
                        num_batched_functions: powers,
                    };
                    let extras = [security_term(&logup, &shape, &grinding).unwrap()];
                    let report = proven_security_report(&regime, &air, &shape, &extras, &grinding);
                    let bits = report.security_bits();
                    assert!(bits >= 100.0, "{rate:?}, h={h}, k={k}, bits={bits}");
                    minimum = minimum.min(bits);
                    if h == 22 && k == 4 {
                        let conjectured =
                            conjectured_security_report(&regime, &air, &shape, &extras, &grinding);
                        eprintln!("{rate:?} h={h} k={k}: {report:?} {conjectured:?}");
                    }
                }
            }
        }
        eprintln!("minimum proven bits {minimum}");
    }

    #[test]
    fn revision_one_transcript_vector() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/integration.json")).unwrap();
        let shape = Shape::new(Rate::Quarter, 9, 1).unwrap();
        let setup = Setup::new(shape).unwrap();
        let prefix_bytes = hex::decode(vector["prefix"].as_str().unwrap()).unwrap();
        assert_eq!(
            prefix(REVISION, shape.rate, &[9, 9], &setup.airs).unwrap(),
            prefix_bytes
        );
        let public: Vec<Vec<u32>> = serde_json::from_value(vector["public"].clone()).unwrap();
        let statement = Statement {
            old: None,
            new: Some(
                hex::decode(vector["new"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            tau: vector["tau"].as_u64().unwrap(),
            n: 1,
        };
        assert_eq!(
            setup.public_values(statement).unwrap(),
            public
                .iter()
                .map(|row| row.iter().copied().map(F::from_u32).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn layout_and_prefix() {
        let shape = Shape::new(Rate::Quarter, 9, 2).unwrap();
        let setup = Setup::new(shape).unwrap();
        let bytes = prefix(REVISION, shape.rate, &[9, 9, 9], &setup.airs).unwrap();
        let prefix = b"aggregator_rsmt_v1/consistency/air-v2\0";
        assert!(bytes.starts_with(prefix));
        let fields = bytes[prefix.len()..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| u32::from_be_bytes(*word))
            .collect::<Vec<_>>();
        let mut expected = vec![
            1,
            2013265921,
            5,
            2,
            90,
            16,
            12,
            3,
            8,
            0,
            3,
            0,
            9,
            213,
            0,
            37,
            11,
            2,
            0,
            1,
            9,
            496,
            0,
            1,
            2,
            2,
            0,
            1,
            9,
            496,
            0,
            1,
            2,
            2,
            1 << 24,
            18,
            0,
            0,
            53,
            2,
            1,
            1,
        ];
        for _ in 0..17 {
            expected.extend([1, 1, 19, 1, 1]);
        }
        for _ in 0..2 {
            expected.extend([1, 1, 2, 19, 3, 1, 1, 1]);
        }
        assert_eq!(fields, expected);
    }
}
