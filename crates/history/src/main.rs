#![forbid(unsafe_code)]

use ciborium::value::Value;
use history::{Chain, Digest, Entry, Network, Shard, advance};
mod export;
use export::Block;
use rsmt::{SparseMerkleTree, batch_insert_with_proof, encode_aggregator_envelope_v1, leaf_value};
use std::{
    collections::BTreeMap,
    env,
    fs::File,
    io::{BufRead, BufReader},
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Certificates,
    Stub,
    Synthetic,
}

fn digest(s: &str) -> Result<Digest, String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(s, &mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn tagged(value: &Value, tag: u64, len: usize) -> Result<&[Value], String> {
    if let Value::Tag(t, inner) = value
        && *t == tag
        && let Value::Array(fields) = inner.as_ref()
        && fields.len() == len
        && fields[0].as_integer() == Some(1.into())
    {
        return Ok(fields);
    }
    Err(format!("invalid certificate tag {tag}"))
}

fn number(value: &Value) -> Result<u64, String> {
    value
        .as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .ok_or_else(|| "invalid certificate integer".into())
}

fn bytes(value: &Value) -> Result<&[u8], String> {
    value
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or_else(|| "invalid certificate bytes".into())
}

impl Block {
    fn entry(&self, mode: Mode) -> Result<(Entry, Value), String> {
        if mode == Mode::Synthetic {
            if !self.synthetic || !self.certificate.is_empty() || self.shards == 0 {
                return Err("expected marked synthetic data".into());
            }
            let bytes = hex::decode(&self.shard).map_err(|e| e.to_string())?;
            let shard = Shard::from_bytes(&bytes).map_err(|_| "invalid shard")?;
            return Ok((
                Entry {
                    shard,
                    round: self.index,
                    previous: digest(&self.previous)?,
                    root: digest(&self.root)?,
                    time: self.time,
                },
                Value::Null,
            ));
        }
        if self.synthetic || !self.shard.is_empty() || self.shards != 0 {
            return Err("synthetic data requires --synthetic".into());
        }
        let data = hex::decode(&self.certificate).map_err(|e| e.to_string())?;
        let mut input = data.as_slice();
        let uc: Value = ciborium::from_reader(&mut input).map_err(|e| e.to_string())?;
        if !input.is_empty() {
            return Err("trailing certificate data".into());
        }
        let uc = tagged(&uc, 39001, 7)?;
        let ir = tagged(&uc[1], 39002, 10)?;
        let shard = Shard::from_bytes(bytes(&tagged(&uc[4], 39003, 3)?[1])?)
            .map_err(|_| "invalid shard")?;
        let previous =
            if mode == Mode::Stub && ir[3].is_null() && uc[5].is_null() && uc[2].is_null() {
                if self.previous.is_empty() {
                    [0; 32]
                } else {
                    digest(&self.previous)?
                }
            } else {
                bytes(&ir[3])?
                    .try_into()
                    .map_err(|_| "invalid previous root")?
            };
        let root = bytes(&ir[4])?
            .try_into()
            .map_err(|_| "invalid certificate root")?;
        let round = number(&ir[1])?;
        let time = number(&ir[6])?;
        if round != self.index || time != self.time || root != digest(&self.root)? {
            return Err("block disagrees with certificate round, root or time".into());
        }
        Ok((
            Entry {
                shard,
                round,
                previous,
                root,
                time,
            },
            uc[1].clone(),
        ))
    }

    fn proof(&self, tree: &mut SparseMerkleTree) -> Result<Vec<u8>, String> {
        if self.leaves.len() > native::MAX_LEAVES {
            return Err("too many leaves".into());
        }
        let mut batch = Vec::with_capacity(self.leaves.len());
        for (key, tx) in &self.leaves {
            let tx = hex::decode(tx).map_err(|e| e.to_string())?;
            if tx.len() > u16::MAX as usize {
                return Err("transaction hash too long".into());
            }
            batch.push((digest(key)?, tx));
        }
        batch.sort_unstable_by_key(|(key, _)| *key);
        let derived: Vec<_> = batch
            .iter()
            .map(|(key, tx)| (*key, leaf_value(tx, self.time).to_vec()))
            .collect();
        let (inserted, proof) =
            batch_insert_with_proof(tree, &derived).map_err(|e| e.to_string())?;
        if inserted.len() != batch.len() {
            return Err("duplicate or previously inserted leaf".into());
        }
        Ok(encode_aggregator_envelope_v1(&batch, &proof))
    }
}

struct Replay {
    chain: Chain,
    tree: SparseMerkleTree,
    previous: Option<(Entry, Value, Block)>,
}

fn replay(mut input: impl BufRead, mode: Mode) -> Result<Vec<history::State>, String> {
    let start = Instant::now();
    let mut chains = BTreeMap::new();
    let mut position = 0;
    let mut expected_shards = 0;
    let (mut empty, mut repeated, mut proof_bytes, mut export_bytes) = (0u64, 0u64, 0u64, 0u64);
    let mut line = String::new();
    loop {
        line.clear();
        let size = input.read_line(&mut line).map_err(|e| e.to_string())?;
        if size == 0 {
            break;
        }
        let result = (|| -> Result<(), String> {
            if !line.ends_with('\n') {
                return Err("incomplete export record".into());
            }
            let block: Block = serde_json::from_str(&line).map_err(|e| e.to_string())?;
            if block.position != position {
                return Err("missing or misplaced block".into());
            }
            let (entry, ir) = block.entry(mode)?;
            if position == 0 {
                expected_shards = block.shards.max(1);
            }
            if block.shards.max(1) != expected_shards {
                return Err("inconsistent shard count".into());
            }
            let Replay {
                chain,
                tree,
                previous,
            } = chains.entry(entry.shard).or_insert_with(|| Replay {
                chain: Chain::new(entry.shard),
                tree: SparseMerkleTree::new(),
                previous: None,
            });
            let old = chain.state();
            if let Some((last, last_ir, prior)) = previous.as_ref()
                && entry.round == last.round
            {
                if entry != *last || ir != *last_ir || block.leaves != prior.leaves {
                    return Err("conflicting repeated round".into());
                }
                repeated += 1;
            } else {
                if entry.shard != old.shard
                    || entry.round == 0
                    || previous
                        .as_ref()
                        .is_some_and(|(last, _, _)| entry.round <= last.round)
                {
                    return Err("wrong shard or non-increasing round".into());
                }
                if entry.previous != old.root {
                    return Err("previous root mismatch".into());
                }
                if entry.root == old.root {
                    if !block.leaves.is_empty() {
                        return Err("leaves in an empty round".into());
                    }
                    empty += 1;
                } else {
                    if block.leaves.is_empty() {
                        return Err("missing leaves".into());
                    }
                    let proof = block.proof(tree)?;
                    if tree.root_hash() != Some(entry.root) {
                        return Err("replayed root mismatch".into());
                    }
                    advance(chain, &entry, &proof).map_err(|e| format!("transition: {e:?}"))?;
                    proof_bytes += proof.len() as u64;
                }
            }
            *previous = Some((entry, ir, block));
            Ok(())
        })();
        result.map_err(|e| format!("block {position}: {e}"))?;
        export_bytes += size as u64;
        position += 1;
    }
    if chains.is_empty() || chains.len() as u64 != expected_shards {
        return Err("empty export or missing shard".into());
    }
    let states: Vec<_> = chains.values().map(|r| r.chain.state()).collect();
    let changed: u64 = states.iter().map(|s| s.count).sum();
    let leaves: u64 = states.iter().map(|s| s.leaves).sum();
    let elapsed = start.elapsed().as_secs_f64();
    let rounds = empty + changed;
    println!(
        "source={} shards={expected_shards}",
        match mode {
            Mode::Certificates => "certificates",
            Mode::Stub => "stub",
            Mode::Synthetic => "synthetic",
        }
    );
    println!(
        "rounds={rounds} changed={} empty={empty} repeated={repeated} leaves={}",
        changed, leaves
    );
    println!(
        "export_bytes={export_bytes} proof_bytes={proof_bytes} entry_bytes={} state_bytes={}",
        changed * history::ENTRY_BYTES as u64,
        states.len() * history::STATE_BYTES
    );
    println!(
        "seconds={elapsed:.6} rounds_per_second={:.1} leaves_per_second={:.1}",
        rounds as f64 / elapsed,
        leaves as f64 / elapsed
    );
    for state in &states {
        println!("state={}", hex::encode(state.encode()));
    }
    if mode == Mode::Synthetic || states[0].shard == Shard::from_bytes(&[0x80]).unwrap() {
        let network = Network::new(&states).map_err(|_| "incomplete shard scheme")?;
        println!("network={}", hex::encode(network.state().encode()));
    }
    Ok(states)
}

fn main() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let first = args
        .next()
        .ok_or("usage: history [--stub|--synthetic] EXPORT")?;
    let (mode, path) = match first.as_str() {
        "--stub" => (Mode::Stub, args.next().ok_or("missing export path")?),
        "--synthetic" => (Mode::Synthetic, args.next().ok_or("missing export path")?),
        _ => (Mode::Certificates, first),
    };
    if args.next().is_some() {
        return Err("usage: history [--stub] EXPORT".into());
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    replay(BufReader::new(file), mode).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../testdata/history.json")).unwrap()
    }

    fn run(blocks: &[serde_json::Value]) -> Result<history::State, String> {
        let mut input = String::new();
        for b in blocks {
            input.push_str(&b.to_string());
            input.push('\n');
        }
        replay(input.as_bytes(), Mode::Certificates).map(|states| states[0])
    }

    #[test]
    fn replay_from_empty() {
        let data = vectors();
        let blocks = data["blocks"].as_array().unwrap();
        let state = run(blocks).unwrap();
        let expected = data["entries"].as_array().unwrap().last().unwrap()["state"]
            .as_str()
            .unwrap();
        assert_eq!(hex::encode(state.encode()), expected);
        assert_eq!(state.count, 19);
        assert_eq!(state.leaves, 37);
    }

    #[test]
    fn rejects_changed_and_missing_data() {
        let data = vectors();
        let blocks = data["blocks"].as_array().unwrap();
        let mut changed = blocks.clone();
        changed[3]["leaves"][0][1] = json!("01".repeat(32));
        assert!(run(&changed).unwrap_err().contains("replayed root"));
        for (field, wrong) in [
            ("time", json!(1)),
            ("index", json!(3)),
            ("root", json!("00".repeat(32))),
        ] {
            let mut changed = blocks.clone();
            changed[3][field] = wrong;
            assert!(
                run(&changed)
                    .unwrap_err()
                    .contains("disagrees with certificate")
            );
        }
        let mut changed = blocks.clone();
        changed.remove(2);
        assert!(run(&changed).is_err());
        let mut changed = blocks.clone();
        changed.remove(3);
        for (i, b) in changed.iter_mut().enumerate() {
            b["position"] = json!(i);
        }
        assert!(
            run(&changed)
                .unwrap_err()
                .contains("previous root mismatch")
        );
        let mut changed = blocks.clone();
        changed.swap(3, 4);
        assert!(run(&changed).is_err());
        let mut changed = blocks.clone();
        changed[3] = blocks[0].clone();
        changed[3]["position"] = json!(3);
        assert!(run(&changed).unwrap_err().contains("non-increasing round"));
        let mut changed = blocks.clone();
        changed[1]["leaves"] = json!([]);
        assert!(
            run(&changed)
                .unwrap_err()
                .contains("conflicting repeated round")
        );
    }
}
