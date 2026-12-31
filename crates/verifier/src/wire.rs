//! Revision 1: RSMT, revision, log blowup, common log height, Hash count,
//! old-absent flag, old and new roots, big-endian tau and n, then one
//! canonical postcard BatchProof. Empty transitions use zero bytes.
use crate::{Config, Error, Rate, Shape, setup::REVISION};
use native::Statement;
use p3_baby_bear::BabyBear;
use p3_batch_stark::BatchProof;
use p3_field::PrimeField32;

const HEADER: usize = 85;
const EXT: usize = 5;

fn header(shape: Shape, statement: Statement) -> Result<[u8; HEADER], Error> {
    statement.public_values().map_err(|_| Error::Statement)?;
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(b"RSMT");
    bytes[4..9].copy_from_slice(&[
        REVISION,
        shape.rate as u8,
        shape.log_height as u8,
        shape.hashes as u8,
        statement.old.is_none() as u8,
    ]);
    bytes[9..41].copy_from_slice(&statement.old.unwrap_or_default());
    bytes[41..73].copy_from_slice(&statement.new.ok_or(Error::Statement)?);
    bytes[73..81].copy_from_slice(&statement.tau.to_be_bytes());
    bytes[81..].copy_from_slice(&statement.n.to_be_bytes());
    Ok(bytes)
}

pub fn encode(
    shape: Shape,
    statement: Statement,
    proof: &BatchProof<Config>,
) -> Result<Vec<u8>, Error> {
    let mut bytes = header(shape, statement)?.to_vec();
    let body = postcard::to_allocvec(proof).map_err(|_| Error::Encoding)?;
    scan(&body, shape)?;
    bytes.extend(body);
    Ok(bytes)
}

pub(crate) fn decode(
    bytes: &[u8],
    statement: Statement,
    rate: Rate,
) -> Result<(Shape, BatchProof<Config>), Error> {
    let (prefix, body) = bytes.split_at_checked(HEADER).ok_or(Error::Encoding)?;
    if &prefix[..4] != b"RSMT" || prefix[4] != REVISION || prefix[5] != rate as u8 {
        return Err(Error::Profile);
    }
    let shape = Shape::new(rate, prefix[6].into(), prefix[7].into())?;
    if prefix != header(shape, statement)? {
        return Err(Error::Statement);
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
            if u32::from_le_bytes(*word) >= BabyBear::ORDER_U32 {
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
        self.take(32)?;
        Ok(())
    }
    fn path(&mut self, queries: usize, depth: usize) -> Result<(), Error> {
        let count = self.length()?;
        if count > queries * depth {
            return Err(Error::Encoding);
        }
        self.take(count * 32)?;
        Ok(())
    }
}

fn scan(body: &[u8], shape: Shape) -> Result<(), Error> {
    let mut reader = Reader(body);
    let count = 1 + shape.hashes;
    let queries = shape.rate.queries();
    let folds = shape.folds();
    let mut depth = shape.log_height + shape.rate as usize;
    let widths = |i| if i == 0 { (213, 55) } else { (496, 10) };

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
        reader.expect(2)?;
        for _ in 0..2 {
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
            reader.expect(if batch == 1 { count * 2 } else { count })?;
            for i in 0..count {
                let (main, perm) = widths(i);
                match batch {
                    0 => reader.vector(main, 1)?,
                    2 => reader.vector(perm, 1)?,
                    _ => {
                        reader.vector(EXT, 1)?;
                        reader.vector(EXT, 1)?;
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
    reader.vector(256, EXT)?;
    reader.fields(1)?;
    reader.expect(count)?;
    for _ in 0..count {
        reader.expect(1)?;
        reader.fields(EXT)?;
    }
    reader.expect(count)?;
    for _ in 0..count {
        reader.expect(shape.log_height)?;
    }
    reader.expect(1)?;
    reader.fields(2)?;
    if !reader.0.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(())
}
