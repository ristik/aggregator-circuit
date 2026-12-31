use native::{Digest, Envelope, Statement};
use prover::prove_bytes;
use verifier::{Rate, verify};

fn root(value: &serde_json::Value) -> Option<Digest> {
    let hex = value.as_str().unwrap();
    (!hex.is_empty()).then(|| hex::decode(hex).unwrap().try_into().unwrap())
}

fn fixtures() -> Vec<(Vec<u8>, Statement)> {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../../model/fixtures.json")).unwrap();
    let tau = data["reference_time"].as_u64().unwrap();
    data["fixtures"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| {
            let bytes = hex::decode(f["envelope"].as_str().unwrap()).unwrap();
            let env = Envelope::decode(&bytes).unwrap();
            let statement = Statement {
                old: root(&f["prev_root"]),
                new: root(&f["new_root"]),
                tau,
                n: env.batch.len() as u32,
            };
            assert!(env.verify(statement));
            env.in_profile(statement).then_some((bytes, statement))
        })
        .collect()
}

#[test]
fn reference_rounds() {
    let fixtures = fixtures();
    assert_eq!(fixtures.len(), 3);
    for (bytes, statement) in fixtures {
        let proof = prove_bytes(&bytes, statement, Rate::Quarter, None).unwrap();
        verify(&proof.bytes, statement, Rate::Quarter).unwrap();
    }
}
