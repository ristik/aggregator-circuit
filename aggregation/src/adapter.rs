//! What a circuit needs that checks a span proof inside another proof (`join/`). The
//! tables, settings and decoding are those of `prove` and `verify`.

use crate::proof::Circuit;
use crate::trace::{Input, list, sha};
use crate::{Entry, Error, F, SHAPES, State, hash_air, public_values, wire};
use history::Shard;
use p3_batch_stark::{BatchProof, ProverData};
use p3_field::PrimeCharacteristicRing;

pub use crate::proof::{
    Compress, Config, EF, Mmcs, Settings, Sponge, Table, config_with, settings,
};

/// Base-2 logarithm of the table height and number of Hash tables of every layout.
pub const LAYOUTS: [(usize, usize); 3] = SHAPES;
/// Public values of the History table. Tree has none, every Hash table has one.
pub const PUBLIC_WIDTH: usize = crate::PUBLIC_WIDTH;

/// One layout: its tables in order and the data shared by prover and verifier.
pub struct Layout {
    pub config: &'static Config,
    pub tables: &'static [Table],
    pub data: &'static ProverData<Config>,
}

pub fn layout(index: usize) -> Result<Layout, Error> {
    let circuit = Circuit::cached(*SHAPES.get(index).ok_or(Error::Layout)?);
    Ok(Layout {
        config: &circuit.config,
        tables: &circuit.airs,
        data: &circuit.data,
    })
}

/// The constant public value of Hash table `j`.
pub fn hash_base(j: usize) -> u32 {
    hash_air::base(j)
}

/// A decoded proof with the public values of every table, in table order.
pub struct Opened {
    /// Index into `LAYOUTS`.
    pub layout: usize,
    pub proof: BatchProof<Config>,
    pub public: Vec<Vec<F>>,
}

/// Decode a proof as `verify` does, without checking it.
pub fn open(bytes: &[u8], start: State, end: State) -> Result<Opened, Error> {
    let (shape, proof) = wire::decode(bytes)?;
    let layout = SHAPES
        .iter()
        .position(|&s| s == shape)
        .ok_or(Error::Layout)?;
    let mut public = vec![public_values(start, end)?.to_vec(), vec![]];
    public.extend((0..shape.1).map(|j| vec![F::from_u32(hash_base(j))]));
    Ok(Opened {
        layout,
        proof,
        public,
    })
}

/// A valid proof in the given layout of a fixed span: one key is inserted into an empty
/// tree. It lends its shape to the circuit that checks proofs of this layout.
pub fn sample(layout: usize) -> Result<Opened, Error> {
    let shape = *SHAPES.get(layout).ok_or(Error::Layout)?;
    let shard = Shard::from_bytes(&[0x80]).map_err(|_| Error::Internal)?;
    let (key, tx, time) = ([0; 32], [0; 32], 1u32 << 16);
    let value = sha(&[&[0x82, 0x58, 0x20], &tx[..], &[0x1a], &time.to_be_bytes()].concat());
    let start = State {
        shard,
        count: 0,
        round: 0,
        time: 0,
        root: [0; 32],
        leaves: 0,
        digest: sha(&list(0, &[])),
    };
    let entry = Entry {
        shard,
        round: 1,
        previous: start.root,
        root: sha(&[&[0], &key[..], &value].concat()),
        time: time.into(),
    };
    let tree = [&1u32.to_be_bytes(), &key[..], &[0, 32], &tx, &[1]].concat();
    let (_, filled) = Input::new(start, &[], &[(entry, &tree)])?.fill_in(&[shape])?;
    Ok(Opened {
        layout,
        proof: Circuit::cached(shape).prove(&filled)?,
        public: filled.public,
    })
}

/// The filled tables of a span, for tests that prove them with other settings or tables.
#[cfg(feature = "fixtures")]
pub struct Tables {
    pub layout: usize,
    pub end: State,
    pub tables: Vec<p3_matrix::dense::RowMajorMatrix<F>>,
    pub public: Vec<Vec<F>>,
}

/// Fill the tables as `prove` does.
#[cfg(feature = "fixtures")]
pub fn fill(
    start: State,
    peaks: &[crate::Digest],
    changes: &[(Entry, &[u8])],
) -> Result<Tables, Error> {
    let (end, filled) = Input::new(start, peaks, changes)?.fill()?;
    Ok(Tables {
        layout: SHAPES
            .iter()
            .position(|&s| s == filled.shape)
            .ok_or(Error::Layout)?,
        end,
        tables: filled.tables,
        public: filled.public,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_are_valid_in_every_layout() {
        for (i, &shape) in SHAPES.iter().enumerate() {
            let sample = sample(i).unwrap();
            Circuit::cached(shape)
                .verify(&sample.proof, &sample.public[0])
                .unwrap();
            assert_eq!(sample.proof.degree_bits, vec![shape.0; 2 + shape.1]);
        }
        assert!(sample(SHAPES.len()).is_err());
    }
}
