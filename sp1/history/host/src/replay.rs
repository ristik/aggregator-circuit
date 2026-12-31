use crate::shared::{Change, Start};
use history::{Digest, Entry, NetworkState, Shard, State};
use rsmt::{SparseMerkleTree, batch_insert_with_proof, encode_aggregator_envelope_v1, leaf_value};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    process::Command,
};

#[path = "../../../../crates/history/src/export.rs"]
#[allow(dead_code)]
mod export;
use export::Block;

pub struct Replay {
    pub start: Start,
    pub states: Vec<State>,
    pub network: NetworkState,
}

// The checker validates the complete export, including repeated and empty
// records. Its network output is the independent expectation for the proof.
pub fn check(path: &str, synthetic: bool) -> Replay {
    let mut command = Command::new("target/release/history");
    if synthetic {
        command.arg("--synthetic");
    }
    let result = command.arg(path).output().unwrap();
    assert!(
        result.status.success(),
        "history: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let text = String::from_utf8(result.stdout).unwrap();
    let states: Vec<_> = text
        .lines()
        .filter_map(|s| s.strip_prefix("state="))
        .map(|s| State::decode(&hex::decode(s).unwrap()).unwrap())
        .collect();
    let network = text
        .lines()
        .find_map(|s| s.strip_prefix("network="))
        .expect("complete scheme required");
    let ids = states.iter().map(|s| s.shard.as_bytes().to_vec()).collect();
    Replay {
        start: (0, 0, [0; 32], 0, ids),
        states,
        network: NetworkState::decode(&hex::decode(network).unwrap()).unwrap(),
    }
}

fn root(hex: &str) -> Digest {
    hex::decode(hex).unwrap().try_into().unwrap()
}

// Rebuild envelopes in export order. Only changes enter the guest.
pub fn changes(path: &str, replay: &Replay) -> Vec<Change> {
    let mut trees = BTreeMap::new();
    let mut changes = Vec::new();
    for line in BufReader::new(File::open(path).unwrap()).lines() {
        let line = line.unwrap();
        if line == r#"{"format":"aggregator-history-v2"}"# {
            continue;
        }
        let block: Block = serde_json::from_str(&line).unwrap();
        if block.leaves.is_empty() {
            continue;
        }
        let shard = if block.synthetic {
            Shard::from_bytes(&hex::decode(&block.shard).unwrap()).unwrap()
        } else {
            replay.states[0].shard
        };
        let (tree, last) = trees
            .entry(shard)
            .or_insert_with(|| (SparseMerkleTree::new(), 0));
        if block.index == *last {
            continue;
        }
        *last = block.index;
        let mut batch: Vec<_> = block
            .leaves
            .iter()
            .map(|(key, tx)| (root(key), hex::decode(tx).unwrap()))
            .collect();
        batch.sort_unstable_by_key(|(key, _)| *key);
        let derived: Vec<_> = batch
            .iter()
            .map(|(key, tx)| (*key, leaf_value(tx, block.time).to_vec()))
            .collect();
        let (inserted, proof) = batch_insert_with_proof(tree, &derived).unwrap();
        assert_eq!(inserted.len(), batch.len());
        let entry = Entry {
            shard,
            round: block.index,
            previous: root(&block.previous),
            root: root(&block.root),
            time: block.time,
        };
        changes.push((
            entry.encode().to_vec(),
            encode_aggregator_envelope_v1(&batch, &proof),
        ));
    }
    changes
}
