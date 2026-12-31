use super::*;
use replay::export::{Block, uniform_id};
use rsmt::{SparseMerkleTree, batch_insert, leaf_value};

fn fixture(shards: u64) -> (Report, Vec<Block>) {
    let ids: Vec<_> = (0..shards).map(|i| uniform_id(i, shards.ilog2())).collect();
    let start = (3, 7, [1; 32], 0, ids.clone());
    let mut records = Vec::new();
    let mut input = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let mut tree = SparseMerkleTree::new();
        for round in 1..=25 {
            let time = 1_800_000_000 + round;
            let previous = tree.root_hash().unwrap_or_default();
            let mut leaves = Vec::new();
            if round % 2 == 0 {
                let mut key = [round as u8; 32];
                key[0] = (i << (8 - shards.ilog2())) as u8;
                let tx = [round as u8; 32];
                batch_insert(&mut tree, &[(key, leaf_value(&tx, time).to_vec())]).unwrap();
                leaves.push((hex::encode(key), hex::encode(tx)));
            }
            let block = Block {
                position: records.len() as u64,
                index: round,
                time,
                previous: hex::encode(previous),
                root: hex::encode(tree.root_hash().unwrap_or_default()),
                certificate: String::new(),
                leaves,
                synthetic: true,
                shard: hex::encode(id),
                shards,
            };
            serde_json::to_writer(&mut input, &block).unwrap();
            input.push(b'\n');
            records.push(block);
        }
    }
    let report = replay::replay(
        vec![input.as_slice()],
        Mode::Synthetic,
        Some(start),
        &[],
        true,
    )
    .unwrap();
    (report, records)
}

#[test]
fn every_change_and_interval() {
    for shards in [1, 4] {
        let (report, records) = fixture(shards);
        let g = replay::genesis_for(&report.start).unwrap();
        let network = report.network.unwrap();
        for block in records {
            let shard = Shard::from_bytes(&hex::decode(&block.shard).unwrap()).unwrap();
            let proof = build(&report, shard, block.index).unwrap();
            let bytes = serde_json::to_vec(&proof).unwrap();
            let decoded = serde_json::from_slice(&bytes).unwrap();
            let cert = serde_json::to_vec(&block).unwrap();
            let result = check(&decoded, &cert, g.digest(), network, true).unwrap();
            assert_eq!(
                result,
                match block.index {
                    25 => Coverage::Pending,
                    n if n % 2 == 0 => Coverage::Changed,
                    _ => Coverage::Empty,
                }
            );
        }
    }
}

#[test]
fn rejects_wrong_path_and_changed_certificate() {
    let (report, records) = fixture(4);
    let g = replay::genesis_for(&report.start).unwrap();
    let network = report.network.unwrap();
    let mut proof = build(&report, g.shards()[0], 2).unwrap();
    let cert = serde_json::to_vec(&records[1]).unwrap();
    let verify = |p: &Proof, c: &[u8]| check(p, c, g.digest(), network, true);
    assert_eq!(verify(&proof, &cert), Ok(Coverage::Changed));
    proof.version = 2;
    assert!(verify(&proof, &cert).is_err());
    proof.version = 1;
    for field in ["root", "index", "time"] {
        let mut changed: serde_json::Value = serde_json::from_slice(&cert).unwrap();
        changed[field] = match field {
            "root" => serde_json::json!("01".repeat(32)),
            "time" => serde_json::json!(1_800_000_003),
            _ => serde_json::json!(4),
        };
        assert!(verify(&proof, &serde_json::to_vec(&changed).unwrap()).is_err());
    }
    assert!(verify(&proof, &serde_json::to_vec(&records[26]).unwrap()).is_err());
    assert!(check(&proof, &cert, [0; 32], network, true).is_err());
    assert!(
        check(
            &proof,
            &cert,
            g.digest(),
            NetworkState {
                digest: [0; 32],
                ..network
            },
            true
        )
        .is_err()
    );
    proof.preceding.as_mut().unwrap().siblings[0] = "00".repeat(32);
    assert!(verify(&proof, &cert).is_err());
    let mut proof = build(&report, g.shards()[0], 2).unwrap();
    proof.network[0] = "00".repeat(32);
    assert!(verify(&proof, &cert).is_err());
}

#[test]
fn checks_certificate_network_and_partition() {
    let mut block = serde_json::from_str::<serde_json::Value>(include_str!(
        "../../../../testdata/history.json"
    ))
    .unwrap()["blocks"][0]
        .clone();
    let certs: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../testdata/history-certificates.json"
    ))
    .unwrap();
    block["previous"] = serde_json::json!("");
    block["certificate"] = certs["initial_null"].clone();
    let bytes = hex::decode(block["certificate"].as_str().unwrap()).unwrap();
    let line = format!("{block}\n");
    let start = (0, 0, [0; 32], 0, vec![vec![128]]);
    let report = replay::replay(
        vec![line.as_bytes()],
        Mode::Certificates,
        Some(start),
        &[],
        true,
    )
    .unwrap();
    let g = replay::genesis_for(&report.start).unwrap();
    let proof = build(&report, g.shards()[0], block["index"].as_u64().unwrap()).unwrap();
    let verify = |cert: &[u8]| check(&proof, cert, g.digest(), report.network.unwrap(), false);
    assert_eq!(verify(&bytes), Ok(Coverage::Changed));
    let mut newer = bytes.clone();
    let record = newer
        .windows(3)
        .position(|w| w == [0xd9, 0x98, 0x5a])
        .unwrap();
    newer[record + 5] += 1;
    assert_eq!(verify(&newer), Ok(Coverage::Pending));
    for tag in [0x5c, 0x5d] {
        let mut wrong = bytes.clone();
        let i = wrong
            .windows(3)
            .position(|w| w == [0xd9, 0x98, tag])
            .unwrap();
        wrong[i + 5] = 1;
        assert!(verify(&wrong).is_err());
    }
}
