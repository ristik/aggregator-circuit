#![forbid(unsafe_code)]

#[cfg(test)]
mod bus;
mod workload;
pub use workload::workload;

use hash_air::{Block, Family, Packing, Plan};
use native::{Envelope, Message, Statement, Trace};
use p3_batch_stark::{StarkInstance, prove_batch};
use std::time::{Duration, Instant};
use verifier::{Rate, Setup, Shape};

#[derive(Debug)]
pub enum Error {
    Native(native::Error),
    NoShape,
    ProofLimit,
    Proving,
    Verifier(verifier::Error),
}

pub struct Output {
    pub bytes: Vec<u8>,
    pub shape: Option<Shape>,
    pub check_rows: Duration,
    pub filling: Duration,
    pub proving: Duration,
    /// Time spent verifying the returned proof, including wire decoding.
    pub verifying: Duration,
}

fn blocks(message: &[u8], packing: Packing) -> [Block; 2] {
    let mut bytes = [0; 128];
    let length = if message.len() <= 55 { 64 } else { 128 };
    bytes[..message.len()].copy_from_slice(message);
    bytes[message.len()] = 0x80;
    bytes[length - 8..length].copy_from_slice(&(message.len() as u64 * 8).to_be_bytes());
    std::array::from_fn(|i| Block {
        bytes: bytes[64 * i..64 * i + 64].try_into().unwrap(),
        packing,
        out: 64 * (i + 1) == length,
    })
}

fn family(message: &Message) -> Family {
    match message {
        Message::Value(msg) => Family::One(blocks(msg, Packing::Shifted)[0]),
        Message::Leaf(msg) => {
            let [first, second] = blocks(msg, Packing::Shifted);
            Family::Two(first, second)
        }
        Message::Node(msg) => {
            let [first, second] = blocks(msg, Packing::Aligned);
            Family::Two(first, second)
        }
        Message::Shared { new, old_right, .. } => {
            let [first, second] = blocks(new, Packing::Aligned);
            let mut third = second;
            third.bytes[2..34].copy_from_slice(old_right);
            Family::Shared(first, second, third)
        }
    }
}

fn candidates(families: &[Family], tree_rows: usize, rate: Rate) -> Vec<Shape> {
    let required = families.iter().map(Family::rows).sum::<usize>();
    let mut shapes = Vec::new();
    for k in 1..=4 {
        let height = tree_rows
            .max(required.div_ceil(k))
            .max(512)
            .next_power_of_two();
        for log in height.ilog2() as usize..=22 {
            shapes.push(Shape::new(rate, log, k).unwrap());
        }
    }
    shapes.sort_by_key(|s| (s.cells(), s.hashes()));
    shapes
}

fn renumber(trace: &mut Trace, plan: &Plan) {
    for row in &mut trace.rows {
        for id in [&mut row.mido, &mut row.midn] {
            if *id != 0 {
                *id = plan.mids[*id as usize - 1];
            }
        }
    }
}

/// Prove a decoded envelope. The native postorder pass validates the roots
/// and batch as it produces the witness. An empty round has no STARK.
/// For each instance count we try the smallest height that packs, as in
/// section 13.7. The byte limit applies to the actual serialized proof.
/// The caller checks the signed leaf count before converting it to `Statement::n`.
pub fn prove(
    envelope: &Envelope,
    statement: Statement,
    rate: Rate,
    cap: Option<usize>,
) -> Result<Output, Error> {
    let start = Instant::now();
    if statement.n == 0 {
        if !envelope.verify(statement) {
            return Err(Error::Native(native::Error::InvalidProof));
        }
        return Ok(Output {
            bytes: vec![],
            shape: None,
            check_rows: start.elapsed(),
            filling: Duration::ZERO,
            proving: Duration::ZERO,
            verifying: Duration::ZERO,
        });
    }
    if envelope.ops.len() > 1 << 22 {
        return Err(Error::NoShape);
    }
    let height = envelope.ops.len().max(1).next_power_of_two();
    let trace = envelope
        .trace(statement, height, true)
        .map_err(Error::Native)?;
    let families = trace
        .families
        .iter()
        .map(|f| family(&f.message))
        .collect::<Vec<_>>();
    let mut check_rows = start.elapsed();
    let mut filling = Duration::ZERO;
    let mut proving = Duration::ZERO;
    let mut tried = [false; 4];
    let mut limited = false;
    for shape in candidates(&families, height, rate) {
        let k = shape.hashes();
        if tried[k - 1] {
            continue;
        }
        if cap.is_some_and(|max| verifier::minimum_bytes(shape) > max) {
            limited = true;
            continue;
        }
        let start = Instant::now();
        let Some(plan) = hash_air::pack(&families, &vec![shape.height(); k]) else {
            continue;
        };
        tried[k - 1] = true;
        let setup = Setup::cached(shape).map_err(Error::Verifier)?;
        let public = setup.public_values(statement).map_err(Error::Verifier)?;
        check_rows += start.elapsed();
        let start = Instant::now();
        let mut tree = Trace {
            rows: trace.rows.clone(),
            families: Vec::new(),
        };
        renumber(&mut tree, &plan);
        let padding = shape.height() - height;
        tree.rows.resize(shape.height(), native::Row::default());
        tree.rows.rotate_right(padding);
        let mut matrices = vec![tree_air::matrix(&tree)];
        drop(tree);
        matrices.extend(
            plan.instances
                .iter()
                .map(|instance| hash_air::fill(instance, &families)),
        );
        filling += start.elapsed();
        let refs = matrices.iter().collect::<Vec<_>>();
        let instances = StarkInstance::new_multiple(&setup.airs, &refs, &public);
        let start = Instant::now();
        let proof =
            prove_batch(&setup.config, &instances, &setup.data).map_err(|_| Error::Proving)?;
        proving += start.elapsed();
        let bytes = verifier::encode(shape, statement, &proof).map_err(Error::Verifier)?;
        if cap.is_some_and(|max| bytes.len() > max) {
            limited = true;
            continue;
        }
        let start = Instant::now();
        verifier::verify(&bytes, statement, rate).map_err(Error::Verifier)?;
        let verifying = start.elapsed();
        return Ok(Output {
            bytes,
            shape: Some(shape),
            check_rows,
            filling,
            proving,
            verifying,
        });
    }
    Err(if limited {
        Error::ProofLimit
    } else {
        Error::NoShape
    })
}

/// Decode and prove an envelope with the same signed count check as `prove`.
pub fn prove_bytes(
    bytes: &[u8],
    statement: Statement,
    rate: Rate,
    cap: Option<usize>,
) -> Result<Output, Error> {
    prove(
        &Envelope::decode(bytes).map_err(Error::Native)?,
        statement,
        rate,
        cap,
    )
}

#[cfg(test)]
#[test]
fn next_shape_after_a_first_fit_miss() {
    let block = blocks(&[0; 40], Packing::Shifted)[0];
    let mut families = vec![Family::One(block); 27];
    families.extend([Family::Two(block, block); 15]);
    let shapes = candidates(&families, 32, Rate::Quarter);
    let fits = |s: Shape| hash_air::pack(&families, &vec![s.height(); s.hashes()]).is_some();
    assert_eq!((shapes[0].height(), shapes[0].hashes()), (512, 2));
    assert!(!fits(shapes[0]));
    let next = shapes.into_iter().find(|&s| fits(s)).unwrap();
    assert_eq!((next.height(), next.hashes()), (1024, 1));
}
