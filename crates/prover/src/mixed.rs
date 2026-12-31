//! Local measurements of unequal-height batch proofs (design §§5.3, 11).
//! The upstream report only covers equal heights. No mixed proof is returned
//! or accepted by the revision-1 codec, verifier or C interface.

use super::{Envelope, Error, Family, Plan, Rate, Setup, Statement, Witness};
use p3_batch_stark::verify_batch;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct Measurement {
    pub tree_height: usize,
    pub hash_heights: Vec<usize>,
    pub check_rows: Duration,
    pub filling: Duration,
    pub proving: Duration,
    /// Verification of the local, in-memory batch.
    pub verifying: Duration,
    /// Postcard size of the batch alone. There is no wire header.
    pub body_bytes: usize,
}

impl Measurement {
    pub fn cells(&self) -> usize {
        278 * self.tree_height + 516 * self.hash_heights.iter().sum::<usize>()
    }
}

// At most 4,844 nonempty, nonincreasing vectors (16 powers of two, k <= 4).
// The Tree is fixed, so minimizing total Hash height minimizes committed cells.
fn candidates(required: usize, max_hashes: usize) -> Vec<Vec<usize>> {
    fn visit(prefix: &mut Vec<usize>, remaining: usize, slots: usize, out: &mut Vec<Vec<usize>>) {
        let largest = prefix.last().copied().unwrap_or(1 << 24);
        for log in 9..=largest.ilog2() {
            let height = 1 << log;
            if height * slots < remaining {
                continue;
            }
            prefix.push(height);
            if height >= remaining {
                out.push(prefix.clone());
            }
            // With at most 52 unused rows per closed bin, this prefix
            // already guarantees a fit. Extending it cannot save cells.
            let fits = height >= remaining + 52 * (prefix.len() - 1);
            if !fits && slots > 1 {
                visit(prefix, remaining.saturating_sub(height), slots - 1, out);
            }
            prefix.pop();
            if fits {
                break;
            }
        }
    }

    let mut out = Vec::new();
    visit(&mut Vec::new(), required, max_hashes, &mut out);
    out.sort_by_key(|h| (h.iter().sum::<usize>(), h.len()));
    out
}

fn plan(families: &[Family], max_hashes: usize) -> Result<(Vec<usize>, Plan), Error> {
    let required = families.iter().map(Family::rows).sum::<usize>();
    candidates(required, max_hashes)
        .into_iter()
        .find_map(|heights| hash_air::pack(families, &heights).map(|p| (heights, p)))
        .ok_or(Error::NoShape)
}

/// Prove and self-verify a batch locally. Set the Hash instance limit to 1–4.
/// The caller supplies the authenticated statement just as for [crate::prove].
pub fn measure(
    envelope: &Envelope,
    statement: Statement,
    rate: Rate,
    max_hashes: usize,
) -> Result<Measurement, Error> {
    if !(1..=4).contains(&max_hashes) {
        return Err(Error::NoShape);
    }
    let start = Instant::now();
    let Some(witness) = Witness::prepare(envelope, statement)? else {
        return Ok(Measurement {
            check_rows: start.elapsed(),
            ..Measurement::default()
        });
    };
    let tree_height = witness.rows.len().max(512);
    let (hash_heights, plan) = plan(&witness.families, max_hashes)?;
    let setup =
        Setup::for_measurement(rate, tree_height, &hash_heights).map_err(Error::Verifier)?;
    let check_rows = start.elapsed();
    let batch = witness.prove_batch(&setup, statement, tree_height, &plan)?;
    let body_bytes = postcard::to_allocvec(&batch.proof)
        .map_err(|_| Error::Proving)?
        .len();

    let start = Instant::now();
    let logs = std::iter::once(&tree_height)
        .chain(&hash_heights)
        .map(|h| h.ilog2() as usize);
    if !logs.eq(batch.proof.degree_bits.iter().copied()) {
        return Err(Error::Proving);
    }
    let public = setup.public_values(statement).map_err(Error::Verifier)?;
    verify_batch(
        &setup.config,
        &setup.airs,
        &batch.proof,
        &public,
        &setup.data.common,
    )
    .map_err(|_| Error::Verifier(verifier::Error::InvalidProof))?;
    Ok(Measurement {
        tree_height,
        hash_heights,
        check_rows,
        filling: batch.filling,
        proving: batch.proving,
        verifying: start.elapsed(),
        body_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Packing, blocks, workload};

    #[test]
    fn whole_families_can_require_the_next_capacity() {
        let b = blocks(&[0; 40], Packing::Shifted)[0];
        let mut families = vec![Family::One(b)];
        families.extend([Family::Two(b, b); 43]);
        assert_eq!(candidates(1523, 2)[0], [1024, 512]);
        assert!(hash_air::pack(&families, &[1024, 512]).is_none());
        assert_eq!(plan(&families, 2).unwrap().0, [2048]);
    }

    #[test]
    fn capacity_and_count_limits() {
        assert_eq!(candidates(1, 4)[0], [512]);
        assert_eq!(candidates(1024, 4)[0], [1024]);
        assert_eq!(candidates(1 << 26, 4)[0], [1 << 24; 4]);
        for k in 1..=4 {
            assert!(candidates((k << 24) + 1, k).is_empty());
        }
    }

    #[test]
    fn primary_workload_layouts() {
        for (n, old, tree, hashes) in [
            (250, 1, 13, vec![17, 16, 13, 12]),
            (250, 100, 14, vec![18, 15, 14]),
            (1000, 1, 15, vec![19, 17, 16]),
            (1000, 100, 16, vec![20, 16, 12, 9]),
        ] {
            let (envelope, statement) = workload(n, old).unwrap();
            let witness = Witness::prepare(&envelope, statement).unwrap().unwrap();
            assert_eq!(witness.rows.len(), 1 << tree);
            let (heights, _) = plan(&witness.families, 4).unwrap();
            assert_eq!(
                heights,
                hashes.iter().map(|&h| 1 << h).collect::<Vec<usize>>()
            );
        }
    }
}
