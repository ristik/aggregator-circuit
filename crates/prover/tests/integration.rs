use native::{Digest, Envelope, Op, Statement};
use prover::{prove, prove_bytes};
#[path = "support/genesis.rs"]
mod fixtures;
use fixtures::{TAU, genesis, hash, leaf};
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

#[test]
fn random_rounds() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/tree.json")).unwrap();
    for (index, rate) in [(6, Rate::Half), (7, Rate::Eighth), (8, Rate::Quarter)] {
        let row = &data[index];
        let bytes = hex::decode(row["envelope"].as_str().unwrap()).unwrap();
        let envelope = Envelope::decode(&bytes).unwrap();
        let statement = Statement {
            old: root(&row["old"]),
            new: root(&row["new"]),
            tau: row["tau"].as_u64().unwrap(),
            n: envelope.batch.len() as u32,
        };
        assert!(envelope.verify(statement));
        let proof = prove(&envelope, statement, rate, None).unwrap();
        verify(&proof.bytes, statement, rate).unwrap();
    }
}

#[test]
fn first_transition() {
    let (env, statement) = genesis(1);
    let (key, tx) = &env.batch[0];
    let (value, old) = leaf(*key, tx.as_slice().try_into().unwrap());
    assert_eq!(Some(old), statement.new);
    let right = [128; 32];
    let new = hash(&[&[1, 0], &[0; 32], &old, &leaf(right, [9; 32]).1]);
    let env = Envelope {
        batch: vec![(right, vec![9; 32])],
        ops: vec![
            Op::OL {
                key: *key,
                value: value.to_vec(),
            },
            Op::L,
            Op::N(0),
        ],
    };
    let statement = Statement {
        old: Some(old),
        new: Some(new),
        ..statement
    };
    let proof = prove(&env, statement, Rate::Quarter, None).unwrap();
    verify(&proof.bytes, statement, Rate::Quarter).unwrap();
}

#[cfg(feature = "mixed-height")]
#[test]
fn unequal_height_batches() {
    let (env, statement) = genesis(37);
    for (rate, limit, heights) in [
        (Rate::Half, 1, vec![4096]),
        (Rate::Quarter, 4, vec![2048, 1024, 512]),
        (Rate::Eighth, 2, vec![4096]),
    ] {
        let m = prover::mixed::measure(&env, statement, rate, limit).unwrap();
        assert_eq!(m.tree_height, 512);
        assert_eq!(m.hash_heights, heights);
        assert_eq!(m.cells(), 278 * 512 + 516 * heights.iter().sum::<usize>());
        assert!(m.body_bytes > 0);
    }
}

#[test]
fn empty_rounds_preserve_root_presence() {
    let env = Envelope {
        batch: vec![],
        ops: vec![],
    };
    for root in [None, Some([0; 32]), Some([4; 32])] {
        let s = Statement {
            old: root,
            new: root,
            tau: TAU,
            n: 0,
        };
        let out = prove(&env, s, Rate::Quarter, None).unwrap();
        #[cfg(feature = "mixed-height")]
        {
            let m = prover::mixed::measure(&env, s, Rate::Quarter, 4).unwrap();
            assert_eq!((m.cells(), m.body_bytes), (0, 0));
        }
        assert!(out.bytes.is_empty());
        assert!(out.verifying.is_zero());
        verify(&out.bytes, s, Rate::Quarter).unwrap();
        assert!(verify(&[0], s, Rate::Quarter).is_err());
    }
    let bad = Statement {
        old: None,
        new: Some([0; 32]),
        tau: TAU,
        n: 0,
    };
    assert!(verify(&[], bad, Rate::Quarter).is_err());
    assert!(prove(&env, bad, Rate::Quarter, None).is_err());
}

#[test]
fn hash_limit_selects_a_taller_wire_proof_directly() {
    let (env, statement) = genesis(19);
    for (limit, height, hashes) in [(1, 2048, 1), (2, 1024, 2), (4, 512, 4)] {
        let out =
            prover::prove_with_hash_limit(&env, statement, Rate::Quarter, None, limit).unwrap();
        let shape = out.shape.unwrap();
        assert_eq!((shape.height(), shape.hashes()), (height, hashes));
        verify(&out.bytes, statement, Rate::Quarter).unwrap();
    }
    for limit in [0, 5] {
        assert!(
            prover::prove_with_hash_limit(&env, statement, Rate::Quarter, None, limit).is_err()
        );
    }
    assert!(matches!(
        prover::prove_with_hash_limit(&env, statement, Rate::Quarter, Some(1), 1),
        Err(prover::Error::ProofLimit)
    ));
}

#[test]
fn one_to_four_instances_and_proof_limits() {
    for (n, k) in [(1, 1), (7, 2), (13, 3), (19, 4)] {
        let (env, s) = genesis(n);
        let proof = prove(&env, s, Rate::Quarter, None).unwrap();
        assert!(!proof.verifying.is_zero());
        let shape = proof.shape.unwrap();
        assert_eq!((shape.height(), shape.hashes()), (512, k));
        verify(&proof.bytes, s, Rate::Quarter).unwrap();
        if k == 1 {
            reject_changes(&proof.bytes, s);
        }
        if k == 2 {
            let smaller = prove(&env, s, Rate::Quarter, Some(500_000)).unwrap();
            assert_eq!(smaller.shape.unwrap().hashes(), 1);
            assert!(smaller.bytes.len() <= 500_000);
            verify(&smaller.bytes, s, Rate::Quarter).unwrap();
        }
        assert!(prove(&env, s, Rate::Quarter, Some(1)).is_err());
        assert!(prove(&env, Statement { n: s.n + 1, ..s }, Rate::Quarter, None).is_err());
    }
}

fn reject_changes(bytes: &[u8], s: Statement) {
    let reject = |proof: &[u8], statement: Statement| {
        assert!(verify(proof, statement, Rate::Quarter).is_err());
    };
    for pos in [
        0,
        4,
        5,
        6,
        7,
        8,
        9,
        41,
        73,
        81,
        86,
        120,
        153,
        189,
        bytes.len() / 2,
        bytes.len() - 64,
        bytes.len() - 1,
    ] {
        let mut changed = bytes.to_vec();
        changed[pos] ^= 1;
        reject(&changed, s);
    }
    for pos in [0, 1, 84, 85, 118, 188, bytes.len() / 2, bytes.len() - 1] {
        reject(&bytes[..pos], s);
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    reject(&trailing, s);
    let mut noncanonical = bytes.to_vec();
    noncanonical[189..193].fill(255);
    reject(&noncanonical, s);
    let mut length = bytes.to_vec();
    length.splice(85..86, [0xff; 10]);
    reject(&length, s);
    let mut overlong = bytes.to_vec();
    overlong.splice(85..86, [0x81, 0]);
    reject(&overlong, s);
    for (offset, invalid) in [(4, 2), (5, 4), (6, 8), (6, 23), (7, 0), (7, 5), (8, 2)] {
        let mut changed = bytes.to_vec();
        changed[offset] = invalid;
        reject(&changed, s);
    }
    for bad in [
        Statement {
            old: Some([0; 32]),
            ..s
        },
        Statement { new: None, ..s },
        Statement {
            new: Some([42; 32]),
            ..s
        },
        Statement { n: 0, ..s },
        Statement { n: 2, ..s },
        Statement {
            n: (1 << 20) + 1,
            ..s
        },
        Statement {
            tau: s.tau + 1,
            ..s
        },
        Statement { tau: 65535, ..s },
        Statement { tau: 1 << 32, ..s },
    ] {
        reject(bytes, bad);
    }
    assert!(verify(bytes, s, Rate::Half).is_err());
    // Rewrite the claimed public values as well, so the proof itself must fail.
    let mut changed = bytes.to_vec();
    let tau = s.tau + 1;
    changed[73..81].copy_from_slice(&tau.to_be_bytes());
    reject(&changed, Statement { tau, ..s });
}

#[test]
fn revision_one_wire_vector() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/integration.json")).unwrap();
    let bytes = hex::decode(vector["proof"].as_str().unwrap()).unwrap();
    let envelope =
        Envelope::decode(&hex::decode(vector["envelope"].as_str().unwrap()).unwrap()).unwrap();
    let statement = Statement {
        old: None,
        new: root(&vector["new"]),
        tau: vector["tau"].as_u64().unwrap(),
        n: 1,
    };
    assert!(envelope.verify(statement));
    verify(&bytes, statement, Rate::Quarter).unwrap();
    let regenerated = prove(&envelope, statement, Rate::Quarter, None).unwrap();
    assert!(regenerated.bytes == bytes, "revision-1 proof bytes changed");
}
