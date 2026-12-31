use super::*;
use p3_air::{Air, BaseAir, WindowAccess};
use p3_batch_stark::{ProverData, StarkInstance, prove_batch, verify_batch};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_lookup::{Count, InteractionBuilder};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_sha256::{Sha256 as Hash, Sha256Compress};
use p3_symmetric::SerializingHasher;
use p3_uni_stark::StarkConfig;
use std::time::Instant;

type Mmcs = MerkleTreeMmcs<F, u8, SerializingHasher<Hash>, Sha256Compress, 2, 32>;
type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, EF, Mmcs>>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Hash, 32>>;
type Config = StarkConfig<Pcs, EF, Challenger>;

fn config() -> Config {
    let mmcs = Mmcs::new(SerializingHasher::new(Hash), Sha256Compress, 0);
    // Small integration tests use fewer queries and no grinding.
    let fri = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 8,
        max_log_arity: 3,
        num_queries: 4,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(mmcs),
    };
    Config::new(
        TwoAdicFriPcs::new(Radix2DitParallel::default(), mmcs, fri),
        Challenger::from_hasher(vec![], Hash),
    )
}

#[derive(Clone, Copy)]
enum Table {
    Hash,
    Request,
}

impl BaseAir<F> for Table {
    fn width(&self) -> usize {
        match self {
            Self::Hash => BaseAir::<F>::width(&HashAir),
            Self::Request => TUPLE_WIDTH + 1,
        }
    }
    fn num_public_values(&self) -> usize {
        match self {
            Self::Hash => BaseAir::<F>::num_public_values(&HashAir),
            Self::Request => 0,
        }
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Hash => BaseAir::<F>::main_next_row_columns(&HashAir),
            Self::Request => vec![],
        }
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Hash => BaseAir::<F>::max_constraint_degree(&HashAir),
            Self::Request => None,
        }
    }
}

impl<AB: InteractionBuilder<F = F>> Air<AB> for Table {
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Hash => HashAir.eval(builder),
            Self::Request => {
                let main = builder.main();
                let row = main.current_slice();
                builder.assert_bool(row[0]);
                builder.push_interaction(
                    HASH,
                    row[1..].iter().copied(),
                    Count::bounded(row[0].into(), 1),
                );
            }
        }
    }
}

// Build requests directly from the bytes and sha2, independently of the trace.
fn request(mid: u32, idx: u32, bytes: &[u8], shifted: bool) -> [F; 20] {
    let mut row = [F::ZERO; 20];
    row[0] = F::ONE;
    row[1] = F::from_u32(mid);
    row[2] = F::from_u32(idx);
    let pairs = if shifted {
        row[3] = F::from_u8(bytes[0]);
        row[19] = F::from_u8(bytes[31]);
        &bytes[1..31]
    } else {
        bytes
    };
    for (i, pair) in pairs.as_chunks::<2>().0.iter().enumerate() {
        row[3 + usize::from(shifted) + i] = F::from_u16(u16::from_be_bytes(*pair));
    }
    row
}

fn requests(families: &[Family], mids: &[u32]) -> RowMajorMatrix<F> {
    let mut values = Vec::new();
    for (&family, &mid) in families.iter().zip(mids) {
        let blocks = match family {
            Family::One(a) => vec![a],
            Family::Two(a, b) => vec![a, b],
            Family::Shared(a, b, c) => vec![a, b, c],
        };
        for (pc, block) in blocks.iter().enumerate() {
            let shifted = block.packing == Packing::Shifted;
            let idx = 3 * pc as u32 + if shifted { 9 } else { 0 };
            values.extend(request(mid, idx, &block.bytes[..32], shifted));
            values.extend(request(mid, idx + 1, &block.bytes[32..], shifted));
            if block.out {
                let mut message = Vec::new();
                if pc != 0 {
                    message.extend(blocks[0].bytes);
                }
                message.extend(block.bytes);
                let bits = u64::from_be_bytes(block.bytes[56..].try_into().unwrap());
                let digest = Sha256::digest(&message[..bits as usize / 8]);
                values.extend(request(mid, 3 * pc as u32 + 2, &digest, false));
            }
        }
    }
    values.resize(512 * 20, F::ZERO);
    RowMajorMatrix::new(values, 20)
}

fn fixture() -> [Family; 3] {
    let value = padded(&[17; 40], Packing::Shifted);
    let leaf = padded(&[23; 65], Packing::Shifted);
    let first = padded(&[48; 98], Packing::Aligned);
    let mut other = [48; 98];
    other[64..].fill(72);
    let second = padded(&other, Packing::Aligned);
    [
        Family::One(value[0]),
        Family::Two(leaf[0], leaf[1]),
        Family::Shared(first[0], first[1], second[1]),
    ]
}

fn round_trip(families: &[Family], heights: &[usize]) {
    let plan = pack(families, heights).unwrap();
    let mut traces: Vec<_> = plan
        .instances
        .iter()
        .map(|instance| fill(instance, families))
        .collect();
    traces.push(requests(families, &plan.mids));
    let mut airs = vec![Table::Hash; heights.len()];
    airs.push(Table::Request);
    let mut public: Vec<_> = (0..heights.len())
        .map(|j| vec![F::from_u32(base(j))])
        .collect();
    public.push(vec![]);
    let refs = traces.iter().collect::<Vec<_>>();
    let instances = StarkInstance::new_multiple(&airs, &refs, &public);
    let config = config();
    let data = ProverData::from_instances(&config, &instances).unwrap();
    let start = Instant::now();
    let proof = prove_batch(&config, &instances, &data).unwrap();
    let proving = start.elapsed();
    let start = Instant::now();
    verify_batch(&config, &airs, &proof, &public, &data.common).unwrap();
    eprintln!(
        "Hash heights {heights:?}, prove {proving:?}, verify {:?}",
        start.elapsed()
    );
    if heights.len() == 2 {
        public[1][0] = public[0][0];
        assert!(verify_batch(&config, &airs, &proof, &public, &data.common).is_err());
    }
}

#[test]
fn one_instance() {
    // Exactly 512 rows, so the final F row must still supply its digest.
    let mut families = vec![fixture()[0]; 9];
    families.extend([fixture()[1]; 10]);
    round_trip(&families, &[512]);
}

#[test]
fn two_instances() {
    let mut families = vec![fixture()[2]; 19];
    families.extend(fixture());
    round_trip(&families, &[1024, 512]);
}

#[test]
fn mismatched_requests_fail_on_hash_bus() {
    use p3_lookup::debug_util::{LookupDebugInstance, check_lookups};
    let families = fixture();
    let plan = pack(&families, &[512]).unwrap();
    let trace = fill(&plan.instances[0], &families);
    let requester = requests(&families, &plan.mids);
    let hash_lookups = Lookups::<F>::from_air::<EF, _>(&Table::Hash).unwrap();
    let request_lookups = Lookups::<F>::from_air::<EF, _>(&Table::Request).unwrap();
    let check = |hash: &RowMajorMatrix<F>, requests: &RowMajorMatrix<F>| {
        let inputs = [
            LookupDebugInstance {
                main_trace: hash,
                preprocessed_trace: &None,
                public_values: &[F::ZERO],
                periodic_columns: &[],
                lookups: &hash_lookups,
                permutation_challenges: &[],
            },
            LookupDebugInstance {
                main_trace: requests,
                preprocessed_trace: &None,
                public_values: &[],
                periodic_columns: &[],
                lookups: &request_lookups,
                permutation_challenges: &[],
            },
        ];
        check_lookups(&inputs);
    };
    let reject = |hash: &RowMajorMatrix<F>, requests: &RowMajorMatrix<F>| {
        let failure = std::panic::catch_unwind(|| check(hash, requests)).unwrap_err();
        let message = failure.downcast_ref::<String>().unwrap();
        assert!(
            message.contains("Lookup mismatch") && message.contains(HASH),
            "{message}"
        );
    };
    check(&trace, &requester);
    for case in 0..8 {
        let mut changed = requester.clone();
        let rows = changed.values.as_chunks_mut::<20>().0;
        match case {
            0 => rows[0][3] += F::ONE,
            1 => {
                for i in 3..20 {
                    let value = rows[0][i];
                    rows[0][i] = rows[3][i];
                    rows[3][i] = value;
                }
            }
            2 => rows[8] = request(3, 9, &[48; 32], true),
            3 => rows[1][0] = F::ZERO,
            4 => {
                let other = rows[7];
                rows[2][3..].copy_from_slice(&other[3..]);
            }
            5 => {
                // Change a left-child byte in the shared prefix of the old side.
                let mut old = [48; 98];
                old[64..].fill(72);
                old[34] ^= 1;
                rows[15] = request(3, 8, &Sha256::digest(old), false);
            }
            6 => {
                for row in &mut rows[13..16] {
                    row[1] += F::ONE;
                }
            }
            7 => {
                for row in &mut rows[8..16] {
                    row[0] = F::ZERO;
                }
            }
            _ => unreachable!(),
        }
        reject(&trace, &changed);
    }
    let Family::One(value) = families[0] else {
        unreachable!()
    };
    let Family::Shared(first, second, third) = families[2] else {
        unreachable!()
    };
    let shifted = [Family::Shared(
        first,
        second,
        Block {
            packing: Packing::Shifted,
            ..third
        },
    )];
    let plan = pack(&shifted, &[512]).unwrap();
    let trace = fill(&plan.instances[0], &shifted);
    let requests_for_third = requests(&shifted, &plan.mids);
    let rows = requests_for_third.values.as_chunks::<20>().0;
    assert_eq!(
        [rows[5][2], rows[6][2], rows[7][2]],
        [15, 16, 8].map(F::from_u32)
    );
    check(&trace, &requests_for_third);

    // A node and a value at the same mid cannot reuse the first block's
    // output as the value digest. The shifted pieces belong to position 2.
    let shared = [Family::Shared(
        Block { out: true, ..first },
        second,
        Block {
            out: false,
            ..value
        },
    )];
    let trace = fill(&plan.instances[0], &shared);
    let mut combined = requests(&[Family::Two(first, second), families[0]], &[1, 1]);
    combined.values.as_chunks_mut::<20>().0[7] = request(1, 2, &Sha256::digest(first.bytes), false);
    reject(&trace, &combined);

    // The value request matches the first block and its digest exactly.
    // The unrequested continuation must still leave two unmatched pieces.
    let continued = [Family::Two(
        value,
        Block {
            out: false,
            ..value
        },
    )];
    let plan = pack(&continued, &[512]).unwrap();
    let trace = fill(&plan.instances[0], &continued);
    reject(&trace, &requests(&families[..1], &plan.mids));
}
