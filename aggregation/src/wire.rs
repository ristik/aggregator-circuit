//! "SPAN", revision, base-2 logarithm of the height, number of Hash tables, then one
//! canonical postcard `BatchProof`. The states are not part of the proof.
use crate::proof::{Config, LOG_ARITY, LOG_BLOWUP, LOG_FINAL, QUERIES};
use crate::{Error, F, SHAPES, Shape, columns, hash_air, tree_air};
use p3_batch_stark::BatchProof;
use p3_field::PrimeField32;
use p3_fri::fold_schedule;

pub(crate) const EXT: usize = 5;
const MAGIC: [u8; 5] = *b"SPAN\x01";
/// Honest proofs stay below 1.3 MB.
pub const MAX_PROOF_BYTES: usize = 2 << 20;

pub(crate) fn encode(shape: Shape, proof: &BatchProof<Config>) -> Result<Vec<u8>, Error> {
    let mut bytes = MAGIC.to_vec();
    bytes.extend([shape.0 as u8, shape.1 as u8]);
    postcard::to_extend(proof, bytes).map_err(|_| Error::Encoding)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<(Shape, BatchProof<Config>), Error> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(Error::Encoding);
    }
    let (prefix, body) = bytes.split_first_chunk::<7>().ok_or(Error::Encoding)?;
    let shape = (prefix[5].into(), prefix[6].into());
    if prefix[..5] != MAGIC || !SHAPES.contains(&shape) {
        return Err(Error::Layout);
    }
    scan(body, shape)?;
    let (proof, rest) = postcard::take_from_bytes(body).map_err(|_| Error::Encoding)?;
    if !rest.is_empty() || postcard::to_allocvec(&proof).map_err(|_| Error::Encoding)? != body {
        return Err(Error::Encoding);
    }
    Ok((shape, proof))
}

// Validate every attacker-controlled collection length before serde can
// reserve a vector. The pinned binary field encoding is four little-endian
// Montgomery bytes, and an extension is a fixed tuple of five such words.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (part, rest) = self.0.split_at_checked(n).ok_or(Error::Encoding)?;
        self.0 = rest;
        Ok(part)
    }
    fn length(&mut self) -> Result<usize, Error> {
        let (n, rest) = postcard::take_from_bytes(self.0).map_err(|_| Error::Encoding)?;
        self.0 = rest;
        Ok(n)
    }
    fn expect(&mut self, n: usize) -> Result<(), Error> {
        if self.length()? != n {
            return Err(Error::Encoding);
        }
        Ok(())
    }
    fn fields(&mut self, n: usize) -> Result<(), Error> {
        for word in self.take(n * 4)?.as_chunks::<4>().0 {
            if u32::from_le_bytes(*word) >= F::ORDER_U32 {
                return Err(Error::Encoding);
            }
        }
        Ok(())
    }
    fn vector(&mut self, len: usize, width: usize) -> Result<(), Error> {
        self.expect(len)?;
        self.fields(len * width)
    }
    fn commitment(&mut self) -> Result<(), Error> {
        self.expect(1)?;
        self.fields(8)?;
        Ok(())
    }
    fn path(&mut self, queries: usize, depth: usize) -> Result<(), Error> {
        let count = self.length()?;
        if count > queries * depth {
            return Err(Error::Encoding);
        }
        self.fields(count * 8)?;
        Ok(())
    }
}

/// Main columns, and lookup columns in base field elements: one extension element
/// for each packed fraction and one for the running sum.
pub(crate) fn widths(table: usize) -> (usize, usize) {
    match table {
        0 => (columns::WIDTH, 10 * EXT),
        1 => (tree_air::WIDTH, 12 * EXT),
        _ => (hash_air::WIDTH, 2 * EXT),
    }
}

pub(crate) const QUOTIENT_CHUNKS: usize = 2;

fn scan(body: &[u8], shape: Shape) -> Result<(), Error> {
    let mut reader = Reader(body);
    let count = 2 + shape.1;
    let queries = QUERIES;
    let folds = fold_schedule(&[shape.0 + LOG_BLOWUP], LOG_BLOWUP + LOG_FINAL, LOG_ARITY);
    let mut depth = shape.0 + LOG_BLOWUP;

    // Main, permutation and quotient caps, followed by the absent hiding cap.
    reader.commitment()?;
    reader.expect(1)?;
    reader.commitment()?;
    reader.commitment()?;
    reader.expect(0)?;
    reader.expect(count)?;
    for i in 0..count {
        let (main, perm) = widths(i);
        reader.vector(main, EXT)?;
        reader.expect(1)?;
        reader.vector(main, EXT)?;
        reader.expect(0)?;
        reader.expect(0)?;
        reader.expect(QUOTIENT_CHUNKS)?;
        for _ in 0..QUOTIENT_CHUNKS {
            reader.vector(EXT, EXT)?;
        }
        reader.expect(0)?;
        reader.vector(perm, EXT)?;
        reader.vector(perm, EXT)?;
    }

    // FRI commitments, per-round grinding witnesses and shared input paths.
    reader.fields(1)?;
    reader.expect(folds.len())?;
    for _ in &folds {
        reader.commitment()?;
    }
    reader.vector(folds.len(), 1)?;
    // PCS input order differs from the order of the commitment fields.
    // The pinned prover opens main, quotient chunks, then permutation.
    reader.expect(3)?;
    for batch in 0..3 {
        reader.expect(queries)?;
        for _ in 0..queries {
            reader.expect(if batch == 1 {
                count * QUOTIENT_CHUNKS
            } else {
                count
            })?;
            for i in 0..count {
                let (main, perm) = widths(i);
                match batch {
                    0 => reader.vector(main, 1)?,
                    2 => reader.vector(perm, 1)?,
                    _ => {
                        for _ in 0..QUOTIENT_CHUNKS {
                            reader.vector(EXT, 1)?;
                        }
                    }
                }
            }
        }
        reader.path(queries, depth)?;
    }
    reader.expect(folds.len())?;
    for log_arity in folds {
        depth -= log_arity;
        reader.expect(queries)?;
        for _ in 0..queries {
            reader.vector((1 << log_arity) - 1, EXT)?;
        }
        reader.path(queries, depth)?;
    }
    reader.vector(1 << LOG_FINAL, EXT)?;
    reader.fields(1)?;
    reader.expect(count)?;
    for _ in 0..count {
        reader.expect(1)?;
        reader.fields(EXT)?;
    }
    reader.expect(count)?;
    for _ in 0..count {
        reader.expect(shape.0)?;
    }
    reader.expect(1)?;
    reader.fields(2)?;
    if !reader.0.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(())
}
