use native::{Digest, Envelope, Error, Statement};
use rsmt_verify::{decode_aggregator_envelope_v1, verify_consistency};
use serde::Deserialize;

#[derive(Deserialize)]
struct Sample {
    envelope: String,
    #[serde(alias = "prev_root")]
    old: String,
    #[serde(alias = "new_root")]
    new: String,
    #[serde(default)]
    tau: u64,
}

fn root(hex: &str) -> Option<Digest> {
    (!hex.is_empty()).then(|| hex::decode(hex).unwrap().try_into().unwrap())
}

fn compare(sample: &Sample, tau: u64) -> (bool, bool) {
    let bytes = hex::decode(&sample.envelope).unwrap();
    let env = Envelope::decode(&bytes).unwrap();
    let (batch, proof) = decode_aggregator_envelope_v1(&bytes).unwrap();
    assert_eq!(env.batch, batch);
    let s = Statement {
        old: root(&sample.old),
        new: root(&sample.new),
        tau,
        n: batch.len() as u32,
    };
    let accepted = verify_consistency(&proof, s.old, s.new, &batch, tau);
    assert_eq!(env.verify(s), accepted);
    let profile = env.in_profile(s);
    let height = env.ops.len().next_power_of_two();
    assert_eq!(env.trace(s, height, true).is_ok(), accepted && profile);
    (accepted, profile)
}

#[test]
fn reference_fixtures() {
    #[derive(Deserialize)]
    struct Fixtures {
        reference_time: u64,
        fixtures: Vec<Sample>,
    }
    let fixtures: Fixtures =
        serde_json::from_str(include_str!("../../../model/fixtures.json")).unwrap();
    assert_eq!(fixtures.fixtures.len(), 12);
    let mut profile = 0;
    for sample in &fixtures.fixtures {
        let (accepted, inside) = compare(sample, fixtures.reference_time);
        assert!(accepted);
        profile += usize::from(inside);
    }
    assert_eq!(profile, 3);
}

#[test]
fn random_rounds_and_edits() {
    let samples: Vec<Sample> =
        serde_json::from_str(include_str!("../../../testdata/reference.json")).unwrap();
    let mut accepted = 0;
    for sample in &samples {
        accepted += usize::from(compare(sample, sample.tau).0);
    }
    assert!(accepted >= 200 && accepted < samples.len());
}

#[test]
fn checked_decoding() {
    let fixtures: serde_json::Value =
        serde_json::from_str(include_str!("../../../model/fixtures.json")).unwrap();
    for sample in fixtures["fixtures"].as_array().unwrap() {
        let bytes = hex::decode(sample["envelope"].as_str().unwrap()).unwrap();
        for end in 0..bytes.len() {
            assert_eq!(
                Envelope::decode(&bytes[..end]).is_ok(),
                decode_aggregator_envelope_v1(&bytes[..end]).is_ok()
            );
        }
    }
    assert_eq!(Envelope::decode(&[0, 16, 0, 1]), Err(Error::TooManyLeaves));
    assert_eq!(Envelope::decode(&[0, 16, 0, 0]), Err(Error::Truncated));
    assert_eq!(
        Envelope::decode(&[0, 0, 0, 0, 255]),
        Err(Error::UnknownTag(255))
    );
    for tag in [0, 2, 3, 4] {
        assert_eq!(Envelope::decode(&[0, 0, 0, 0, tag]), Err(Error::Truncated));
    }
}

#[test]
fn profile_boundaries() {
    let s = Statement {
        old: Some([0; 32]),
        new: Some([0; 32]),
        tau: 65536,
        n: 1,
    };
    let mut env = Envelope {
        batch: vec![([0; 32], vec![0; 32])],
        ops: vec![native::Op::L],
    };
    assert_eq!(s.public_values().unwrap()[16], 0);
    assert_eq!(Statement { old: None, ..s }.public_values().unwrap()[16], 1);
    for tau in [0, 65535, 1 << 32, u64::MAX] {
        assert!(!env.in_profile(Statement { tau, ..s }));
    }
    for tau in [65536, u32::MAX as u64] {
        assert!(env.in_profile(Statement { tau, ..s }));
    }
    for n in [0, 2, (1 << 20) + 1] {
        assert!(!env.in_profile(Statement { n, ..s }));
    }
    assert!(!env.in_profile(Statement { new: None, ..s }));
    env.ops.push(native::Op::OL {
        key: [0; 32],
        value: vec![0; 31],
    });
    assert!(!env.in_profile(s));
    env.ops.pop();
    env.batch[0].1.push(0);
    assert!(!env.in_profile(s));
}
