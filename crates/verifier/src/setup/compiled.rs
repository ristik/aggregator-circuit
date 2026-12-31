//! Offline specialization for a verifier running in a zkVM. The only input
//! here that may come from the prover is the validated revision-1 shape.
//! Embed the build output in the program whose verification key is pinned.
//! Never obtain layout data from a witness or a proof.
use super::*;
use p3_batch_stark::{CommonData, ProverOnlyData};
use p3_lookup::Lookups;

type Layout = (Vec<u8>, Vec<u8>, Vec<Lookups<F>>);

fn template() -> Result<Vec<u8>, Error> {
    let template = Setup::new(Shape::new(Rate::Quarter, 9, 1)?)?;
    postcard::to_allocvec(&(
        interactions(&[AirKind::Tree])?,
        interactions(&[AirKind::Hash])?,
        template.data.common.lookups,
    ))
    .map_err(|_| Error::Layout)
}

/// Run on the build host. Check that the two templates reproduce every
/// admitted profile, including interaction order and packed lookup expressions.
pub fn generate() -> Result<Vec<u8>, Error> {
    let image = template()?;
    for rate in [Rate::Half, Rate::Quarter, Rate::Eighth] {
        for log in 9..=22 {
            for k in 1..=4 {
                let shape = Shape::new(rate, log, k)?;
                let checked = Setup::new(shape)?;
                let (prefix_bytes, common) = expand(shape, &image, &checked.airs)?;
                let logs = vec![log; k + 1];
                if checked.data.common.preprocessed.is_some()
                    || prefix_bytes != prefix(REVISION, rate, &logs, &checked.airs)?
                    || postcard::to_allocvec(&common.lookups).map_err(|_| Error::Layout)?
                        != postcard::to_allocvec(&checked.data.common.lookups)
                            .map_err(|_| Error::Layout)?
                {
                    return Err(Error::Layout);
                }
            }
        }
    }
    Ok(image)
}

fn expand(
    shape: Shape,
    image: &[u8],
    airs: &[AirKind],
) -> Result<(Vec<u8>, CommonData<Config>), Error> {
    let (tree, hash, mut lookups): Layout =
        postcard::from_bytes(image).map_err(|_| Error::Layout)?;
    if lookups.len() != 2 {
        return Err(Error::Layout);
    }
    let logs = vec![shape.log_height; shape.hashes + 1];
    let mut bytes = prefix_header(REVISION, shape.rate, &logs, airs);
    bytes.extend(tree);
    for _ in 0..shape.hashes {
        bytes.extend_from_slice(&hash);
    }
    lookups.resize(airs.len(), lookups[1].clone());
    check_multiplicity_height_bound(&lookups, &vec![shape.height(); airs.len()])
        .map_err(|_| Error::Layout)?;
    Ok((bytes, CommonData::new(None, lookups)))
}

/// Trusted program data, isolated from the regular setup cache.
pub struct Embedded {
    shape: Shape,
    setup: Setup,
}

impl Embedded {
    /// Only call with the output of [generate] from this build, via include_bytes!.
    pub fn from_build(shape: Shape, image: &'static [u8]) -> Result<Self, Error> {
        let mut airs = vec![AirKind::Tree];
        airs.resize(shape.hashes + 1, AirKind::Hash);
        let (prefix, common) = expand(shape, image, &airs)?;
        let data = ProverData {
            common,
            prover_only: ProverOnlyData {
                preprocessed_prover_data: None,
            },
        };
        let setup = Setup {
            config: Setup::config(shape.rate, prefix),
            airs,
            data,
        };
        Ok(Self { shape, setup })
    }

    pub fn verify(&self, bytes: &[u8], statement: Statement) -> Result<(), Error> {
        crate::verify_with(bytes, statement, self.shape.rate, |shape| {
            if shape != self.shape {
                return Err(Error::Profile);
            }
            Ok(&self.setup)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "generate all 168 profiles in release mode"]
    fn generated_layout_covers_all_shapes() {
        assert!(!generate().unwrap().is_empty());
    }

    #[test]
    fn embedded_checks_the_same_profile_and_statement() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../../testdata/integration.json")).unwrap();
        let bytes = hex::decode(vector["proof"].as_str().unwrap()).unwrap();
        let statement = Statement {
            old: None,
            new: Some(bytes[41..73].try_into().unwrap()),
            tau: vector["tau"].as_u64().unwrap(),
            n: 1,
        };
        let image: &'static [u8] = template().unwrap().leak();
        let setup =
            |rate, log, k| Embedded::from_build(Shape::new(rate, log, k).unwrap(), image).unwrap();
        let valid = setup(Rate::Quarter, 9, 1);
        valid.verify(&bytes, statement).unwrap();
        for other in [
            setup(Rate::Half, 9, 1),
            setup(Rate::Quarter, 10, 1),
            setup(Rate::Quarter, 9, 2),
        ] {
            assert_eq!(other.verify(&bytes, statement), Err(Error::Profile));
        }
        assert!(
            valid
                .verify(&bytes, Statement { n: 2, ..statement })
                .is_err()
        );
        assert!(valid.verify(&bytes[..bytes.len() - 1], statement).is_err());
    }
}
