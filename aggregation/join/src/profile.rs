//! What is fixed for every proof of a release: the layout of the statement, the three hashes
//! with their purpose tags, the limits, and the table shape of the circuits.

use crate::{DIGEST, F};
use p3_circuit::NpoTypeId;
use p3_circuit_prover::TablePacking;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_symmetric::CryptographicHasher;
use span::adapter::Sponge;

/// Eight field elements: a Poseidon2 digest, a circuit key or a context.
pub type Key = [F; DIGEST];

/// Elements of the shard identifier, shared by both ends of a span.
pub(crate) const SHARD: usize = 11;
/// Elements of one state without the shard (96 bytes as big-endian triples).
pub(crate) const STATE: usize = 32;
pub(crate) const START: usize = SHARD;
pub(crate) const END: usize = START + STATE;
/// The statement of the span proof: shard, start state, end state.
pub(crate) const VECTOR: usize = END + STATE;
const _: () = assert!(VECTOR == span::adapter::PUBLIC_WIDTH);
pub(crate) const KIND: usize = VECTOR;
/// What one entry of the list of changed shards takes in: shard, start, end, kind.
pub(crate) const LISTED: usize = KIND + 1;
pub(crate) const CONTEXT: usize = LISTED;
pub(crate) const KEY: usize = CONTEXT + DIGEST;
/// The weight of the proof: 1 for a wrap, child + 1 for a merge leaf, left + right for a join.
pub(crate) const WEIGHT: usize = KEY + DIGEST;
/// All elements of a statement. A proof states their digest.
pub(crate) const STATEMENT: usize = WEIGHT + 1;
/// Elements of the hash input of a statement: tag, statement, two zeros.
pub(crate) const STATEMENT_INPUT: usize = 96;

/// Merge leaf and join require their own weight minus 1 to be a number of this many bits.
/// Twice the largest weight is below the field characteristic, so the sum of two weights
/// does not wrap around. Every child weighs less than its parent, so a tree of weight w has
/// depth below w and fewer than 2w proofs.
pub(crate) const WEIGHT_BITS: usize = 29;
pub const MAX_WEIGHT: u32 = 1 << WEIGHT_BITS;
const _: () = assert!(2 * (MAX_WEIGHT as u64) < F::ORDER_U32 as u64);

/// Kind of a span of changes of one shard.
pub(crate) const KIND_CHANGES: u32 = 1;
/// Kind of a part of the list of changed shards.
pub(crate) const KIND_SHARDS: u32 = 2;

/// First element of each hash input, one value per purpose.
pub(crate) const TAG_STATEMENT: u32 = 1;
pub(crate) const TAG_LIST: u32 = 2;
pub(crate) const TAG_CONTEXT: u32 = 3;

/// Slots of a shard scheme a network object may have. Checked before anything is allocated.
pub const MAX_SHARDS: usize = 1 << 16;
/// Bytes of the proof inside a final object.
pub const MAX_PROOF_BYTES: usize = 1 << 20;
/// A segment number is one field element of three bytes.
pub const MAX_SEGMENT: u32 = (1 << 24) - 1;

/// Settings of the FRI argument. Folding and batching need no work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fri {
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    /// Specification ID, 15 ASCII bytes. Part of the context of every proof.
    pub specification: &'static [u8; 15],
    /// Settings of wrap, merge leaf and join proofs.
    pub outer: Fri,
    /// Base-2 logarithm of the height of each table: constants, public inputs, arithmetic,
    /// Poseidon2, recompose, statement.
    pub heights: [usize; 6],
    /// Operations per row of the arithmetic table.
    pub lanes: usize,
    /// Horner steps per row of the arithmetic table.
    pub horner: usize,
}

impl Profile {
    /// The release of `docs/join.md`.
    pub const V2: Self = Self {
        specification: b"unicity-join-v2",
        outer: Fri {
            log_blowup: 2,
            log_final_poly_len: 5,
            max_log_arity: 3,
            num_queries: 90,
            query_pow_bits: 16,
        },
        heights: [9, 9, 16, 16, 13, 8],
        lanes: 3,
        horner: 5,
    };

    /// The non-primitive tables in proof order.
    pub(crate) fn operations() -> [NpoTypeId; 3] {
        [
            NpoTypeId::poseidon2_perm(crate::circuit::POSEIDON2),
            NpoTypeId::recompose_with_coeff_lookups(),
            NpoTypeId::statement(),
        ]
    }

    /// Every table at its fixed height.
    pub(crate) fn packing(&self) -> TablePacking {
        let mut packing = TablePacking::new(1, self.lanes)
            .with_horner_pack_k(self.horner)
            .with_fri_params(self.outer.log_final_poly_len, self.outer.log_blowup)
            .with_const_min_height(1 << self.heights[0])
            .with_public_min_height(1 << self.heights[1])
            .with_alu_min_height(1 << self.heights[2]);
        for (operation, log) in Self::operations().into_iter().zip(&self.heights[3..]) {
            packing = packing.with_npo_min_height(operation, 1 << log);
        }
        packing
    }
}

/// The Poseidon2 sponge over whole blocks of eight elements.
pub(crate) fn sponge(input: Vec<F>) -> Key {
    assert_eq!(input.len() % DIGEST, 0);
    Sponge::new(default_koalabear_poseidon2_16()).hash_iter(input)
}

/// The hash input of a statement: `[1 | 93 elements | 0 0]`.
pub(crate) fn statement_input(statement: &[F]) -> Vec<F> {
    assert_eq!(statement.len(), STATEMENT);
    let mut input = vec![F::from_u32(TAG_STATEMENT)];
    input.extend(statement);
    input.resize(STATEMENT_INPUT, F::ZERO);
    input
}

/// The 93 elements a proof stands for, in their fixed layout:
/// `[shard (11) | start (32) | end (32) | kind | context (8) | carried key (8) | weight]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement([F; STATEMENT]);

impl Statement {
    pub(crate) fn new(elements: &[F]) -> Result<Self, String> {
        elements.try_into().map(Self).map_err(|_| {
            format!(
                "a statement has {STATEMENT} elements, not {}",
                elements.len()
            )
        })
    }

    /// A span of changes of one shard: the 75 elements of the span proof.
    pub(crate) fn changes(
        vector: &[F],
        context: Key,
        key: Key,
        weight: u32,
    ) -> Result<Self, String> {
        if vector.len() != VECTOR {
            return Err(format!(
                "a span has {VECTOR} elements, not {}",
                vector.len()
            ));
        }
        let mut elements = vector.to_vec();
        elements.push(F::from_u32(KIND_CHANGES));
        elements.extend(context);
        elements.extend(key);
        elements.push(weight_element(weight)?);
        Self::new(&elements)
    }

    /// A part of the list of changed shards, from `(from, digest_from)` to `(to, digest_to)`.
    pub(crate) fn shards(
        (from, digest_from): (u32, Key),
        (to, digest_to): (u32, Key),
        context: Key,
        key: Key,
        weight: u32,
    ) -> Result<Self, String> {
        if from > to || to as usize > MAX_SHARDS {
            return Err("list position out of range".into());
        }
        let mut elements = vec![F::ZERO; SHARD];
        elements.extend(list_state(from, digest_from));
        elements.extend(list_state(to, digest_to));
        elements.push(F::from_u32(KIND_SHARDS));
        elements.extend(context);
        elements.extend(key);
        elements.push(weight_element(weight)?);
        Self::new(&elements)
    }

    pub fn elements(&self) -> &[F] {
        &self.0
    }

    pub fn context(&self) -> Key {
        self.0[CONTEXT..KEY].try_into().expect("eight elements")
    }

    /// The carried key.
    pub fn key(&self) -> Key {
        self.0[KEY..WEIGHT].try_into().expect("eight elements")
    }

    pub fn weight(&self) -> u32 {
        self.0[WEIGHT].as_canonical_u32()
    }

    /// The digest a proof states.
    pub fn digest(&self) -> Key {
        sponge(statement_input(&self.0))
    }
}

fn weight_element(weight: u32) -> Result<F, String> {
    if weight == 0 || weight > MAX_WEIGHT {
        return Err("weight out of range".into());
    }
    Ok(F::from_u32(weight))
}

/// The three layouts of the span proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// 2^12 rows, one Hash table.
    Small,
    /// 2^14 rows, four Hash tables.
    Medium,
    /// 2^16 rows, four Hash tables.
    Large,
}

impl Layout {
    pub const ALL: [Self; 3] = [Self::Small, Self::Medium, Self::Large];

    /// Index into `span::adapter::LAYOUTS`.
    pub fn index(self) -> usize {
        match self {
            Self::Small => 0,
            Self::Medium => 1,
            Self::Large => 2,
        }
    }
}

/// The hash input of one step of the list of changed shards:
/// `[2 | digest so far | 76 elements | 0 0 0]`.
pub(crate) fn list_input(digest: Key, listed: &[F]) -> Vec<F> {
    assert_eq!(listed.len(), LISTED);
    let mut input = vec![F::from_u32(TAG_LIST)];
    input.extend(digest);
    input.extend(listed);
    input.resize(LIST_INPUT, F::ZERO);
    input
}
pub(crate) const LIST_INPUT: usize = DIGEST + LISTED + 4;

/// One step of the list of changed shards.
pub(crate) fn list_step(digest: Key, listed: &[F]) -> Key {
    sponge(list_input(digest, listed))
}

/// One end of a part of the list: position and digest in the 32 elements of a state.
pub(crate) fn list_state(position: u32, digest: Key) -> Vec<F> {
    let mut state = vec![F::from_u32(position)];
    state.extend(digest);
    state.resize(STATE, F::ZERO);
    state
}

/// Bytes as field elements of three bytes each, big-endian, as the span proof packs states.
fn triples(bytes: &[u8]) -> impl Iterator<Item = F> {
    let (triples, []) = bytes.as_chunks::<3>() else {
        panic!("whole triples");
    };
    triples
        .iter()
        .map(|&[a, b, c]| F::from_u32(u32::from_be_bytes([0, a, b, c])))
}

/// Required wherever a specification ID enters: of a profile, a context and a schedule.
pub(crate) fn check_specification(specification: &[u8; 15]) -> Result<(), String> {
    if !specification.is_ascii() {
        return Err("a specification ID is 15 ASCII bytes".into());
    }
    Ok(())
}

/// The hash input of the context of a segment: `[3 | specification ID (5) | genesis digest and
/// a zero byte (11) | segment | 0 0 0 0 0 0]`.
pub(crate) fn context_input(
    specification: &[u8; 15],
    genesis: &[u8; 32],
    segment: u32,
) -> Result<Vec<F>, String> {
    check_specification(specification)?;
    if segment > MAX_SEGMENT {
        return Err("segment number out of range".into());
    }
    let mut input = vec![F::from_u32(TAG_CONTEXT)];
    input.extend(triples(specification));
    input.extend(triples(&[&genesis[..], &[0]].concat()));
    input.push(F::from_u32(segment));
    input.resize(24, F::ZERO);
    Ok(input)
}

/// The context of a segment, from the specification ID, the digest of the genesis and the
/// segment number.
pub fn context(specification: &[u8; 15], genesis: &[u8; 32], segment: u32) -> Result<Key, String> {
    context_input(specification, genesis, segment).map(sponge)
}
