use ciborium::value::Value;
use history::{Chain, Digest, Entry, Genesis, Network, Shard, advance, certificate_root};
#[path = "export.rs"]
pub mod export;
use export::Block;
use rsmt::{SparseMerkleTree, batch_insert_with_proof, encode_aggregator_envelope_v1, leaf_value};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Certificates,
    Stub,
    Synthetic,
}

pub fn digest(s: &str) -> Result<Digest, String> {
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

pub fn certificate(
    data: &[u8],
    identity: Option<(u16, u32)>,
    initial: bool,
    stub: Option<Digest>,
) -> Result<(Entry, Value), String> {
    let mut input = data;
    let uc: Value = ciborium::from_reader(&mut input).map_err(|e| e.to_string())?;
    if !input.is_empty() {
        return Err("trailing certificate data".into());
    }
    let uc = tagged(&uc, 39001, 7)?;
    let ir = tagged(&uc[1], 39002, 10)?;
    if let Some((network, partition)) = identity {
        let seal = tagged(&uc[6], 39005, 8)?;
        let tree = tagged(&uc[5], 39004, 3)?;
        if number(&seal[1])? != u64::from(network) {
            return Err("wrong certificate network".into());
        }
        if number(&tree[1])? != u64::from(partition) {
            return Err("wrong certificate partition".into());
        }
    }
    let shard =
        Shard::from_bytes(bytes(&tagged(&uc[4], 39003, 3)?[1])?).map_err(|_| "invalid shard")?;
    let field = |v: &Value| {
        let raw = if v.is_null() { None } else { Some(bytes(v)?) };
        certificate_root(raw, initial).map_err(|_| "invalid certificate root".to_owned())
    };
    let previous = if ir[3].is_null()
        && uc[5].is_null()
        && uc[2].is_null()
        && let Some(stored) = stub
    {
        stored
    } else {
        field(&ir[3])?
    };
    let root = field(&ir[4])?;
    let round = number(&ir[1])?;
    let time = number(&ir[6])?;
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

impl Block {
    pub fn entry(
        &self,
        mode: Mode,
        initial: bool,
        identity: Option<(u16, u32)>,
    ) -> Result<(Entry, Value), String> {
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
        let stored = hex::decode(&self.previous).map_err(|e| e.to_string())?;
        let stored =
            certificate_root(Some(&stored), initial).map_err(|_| "invalid stored previous root")?;
        let (entry, ir) = certificate(
            &data,
            identity,
            initial,
            (mode == Mode::Stub).then_some(stored),
        )?;
        let recorded = hex::decode(&self.root).map_err(|e| e.to_string())?;
        if entry.round != self.index
            || entry.time != self.time
            || entry.previous != stored
            || entry.root
                != certificate_root(Some(&recorded), initial).map_err(|_| "invalid stored root")?
        {
            return Err(
                "block disagrees with certificate round, previous root, root or time".into(),
            );
        }
        Ok((entry, ir))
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
    first: u64,
    skipped: u64,
}

pub fn scheme(count: u64) -> Result<Vec<Shard>, String> {
    if !count.is_power_of_two() || count > 256 {
        return Err("invalid synthetic shard count".into());
    }
    let bits = count.ilog2();
    (0..count)
        .map(|i| {
            let bytes = export::uniform_id(i, bits);
            Shard::from_bytes(&bytes).map_err(|_| "invalid shard".into())
        })
        .collect()
}

pub type Start = (u16, u32, Digest, u64, Vec<Vec<u8>>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisFile {
    network: u16,
    partition: u32,
    trust_base: String,
    time: u64,
    shards: Vec<String>,
}

pub fn genesis_for(start: &Start) -> Result<Genesis, String> {
    let (network, partition, trust, time, ids) = start;
    let shards = ids
        .iter()
        .map(|id| Shard::from_bytes(id).map_err(|_| "invalid shard".to_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    Genesis::new(*network, *partition, *trust, &shards, 0, *time, [0; 32])
        .map_err(|_| "invalid genesis shard scheme".into())
}

pub fn read_start(path: &str) -> Result<Start, String> {
    let file = File::open(path).map_err(|e| format!("genesis: {e}"))?;
    let data: GenesisFile = serde_json::from_reader(file).map_err(|e| format!("genesis: {e}"))?;
    let ids = data
        .shards
        .iter()
        .map(|s| hex::decode(s).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let start = (
        data.network,
        data.partition,
        digest(&data.trust_base)?,
        data.time,
        ids,
    );
    genesis_for(&start)?;
    Ok(start)
}

pub struct Report {
    pub start: Start,
    pub states: Vec<history::State>,
    pub network: Option<history::NetworkState>,
    pub changes: Vec<(Vec<u8>, Vec<u8>)>,
}

pub fn files(
    paths: &[String],
    mode: Mode,
    start: Option<Start>,
    scheme_ids: &[Shard],
    collect: bool,
) -> Result<Report, String> {
    let inputs = paths
        .iter()
        .map(|path| {
            File::open(path)
                .map(BufReader::new)
                .map_err(|e| format!("{path}: {e}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    replay(inputs, mode, start, scheme_ids, collect)
}

pub fn replay(
    inputs: Vec<impl BufRead>,
    mode: Mode,
    supplied: Option<Start>,
    scheme_ids: &[Shard],
    collect: bool,
) -> Result<Report, String> {
    let identity = supplied.as_ref().map(|s| (s.0, s.1));
    let mut changes = Vec::new();
    let mut start_values = supplied;
    let mut genesis = start_values.as_ref().map(genesis_for).transpose()?;
    let start = Instant::now();
    let mut chains = BTreeMap::new();
    let mut expected_shards = 0;
    let (mut empty, mut repeated, mut proof_bytes, mut export_bytes) = (0u64, 0u64, 0u64, 0u64);
    for mut input in inputs {
        let mut position = 0;
        let mut file_shard = None;
        let mut line = String::new();
        if input
            .fill_buf()
            .map_err(|e| e.to_string())?
            .starts_with(b"{\"format\":")
        {
            let size = input.read_line(&mut line).map_err(|e| e.to_string())?;
            if line != "{\"format\":\"aggregator-history-v2\"}\n" {
                return Err("invalid export header".into());
            }
            export_bytes += size as u64;
        }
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
                let initial = position == 0
                    || (mode != Mode::Synthetic
                        && file_shard
                            .and_then(|shard| chains.get(&shard))
                            .is_some_and(|r: &Replay| r.first == block.index));
                let (entry, ir) = block.entry(mode, initial, identity)?;
                if mode != Mode::Synthetic {
                    if position == 0 && chains.contains_key(&entry.shard) {
                        return Err("duplicate shard export".into());
                    }
                    if *file_shard.get_or_insert(entry.shard) != entry.shard {
                        return Err("multiple shards in one certificate export".into());
                    }
                }
                if chains.is_empty() {
                    expected_shards = block.shards.max(1);
                    let shards = if mode == Mode::Synthetic {
                        scheme(expected_shards)?
                    } else {
                        scheme_ids.to_vec()
                    };
                    if genesis.is_none() {
                        let ids = shards.iter().map(|s| s.as_bytes().to_vec()).collect();
                        let values = (0, 0, [0; 32], 0, ids);
                        genesis = Some(genesis_for(&values)?);
                        start_values = Some(values);
                    }
                    if mode != Mode::Synthetic && identity.is_some() {
                        expected_shards =
                            genesis.as_ref().ok_or("missing genesis")?.shards().len() as u64;
                    }
                }
                if mode == Mode::Synthetic && block.shards != expected_shards {
                    return Err("inconsistent shard count".into());
                }
                let genesis = genesis.as_ref().ok_or("missing genesis")?;
                if let std::collections::btree_map::Entry::Vacant(slot) = chains.entry(entry.shard)
                {
                    slot.insert(Replay {
                        chain: Chain::new(genesis, entry.shard)
                            .map_err(|_| "shard outside scheme")?,
                        tree: SparseMerkleTree::new(),
                        previous: None,
                        first: entry.round,
                        skipped: 0,
                    });
                }
                let Replay {
                    chain,
                    tree,
                    previous,
                    skipped,
                    ..
                } = chains.get_mut(&entry.shard).ok_or("missing shard")?;
                if let Some((last, last_ir, prior)) = previous.as_ref()
                    && entry.round == last.round
                {
                    if entry != *last || ir != *last_ir || block.leaves != prior.leaves {
                        return Err("conflicting repeated round".into());
                    }
                    repeated += 1;
                } else {
                    if entry.round == 0
                        || previous
                            .as_ref()
                            .is_some_and(|(last, _, _)| entry.round <= last.round)
                    {
                        return Err("wrong shard or non-increasing round".into());
                    }
                    if let Some((last, _, _)) = previous {
                        *skipped += entry.round - last.round - 1;
                    }
                    if entry.previous != chain.root() {
                        return Err("previous root mismatch".into());
                    }
                    if entry.root == chain.root() {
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
                        if collect {
                            changes.push((entry.encode().to_vec(), proof));
                        }
                    }
                }
                *previous = Some((entry, ir, block));
                Ok(())
            })();
            result.map_err(|e| format!("block {position}: {e}"))?;
            export_bytes += size as u64;
            position += 1;
        }
        if position == 0 {
            return Err("empty export".into());
        }
    }
    if chains.is_empty() || chains.len() as u64 != expected_shards {
        return Err("empty export or missing shard".into());
    }
    let states: Vec<_> = chains.values().map(|r| r.chain.state()).collect();
    let genesis = genesis.ok_or("missing genesis")?;
    let network = if states.len() == genesis.shards().len() {
        Some(Network::new(&genesis, &states).map_err(|_| "incomplete shard scheme")?)
    } else {
        None
    };
    if identity.is_some() && network.is_none() {
        return Err("incomplete shard scheme".into());
    }
    let changed: u64 = states.iter().map(|s| s.count).sum();
    let leaves: u64 = states.iter().map(|s| s.leaves).sum();
    let elapsed = start.elapsed().as_secs_f64();
    let rounds = empty + changed;
    if !collect {
        for (shard, r) in &chains {
            let last = r.previous.as_ref().ok_or("missing round")?.0.round;
            println!(
                "shard={} first_round={} last_round={last} skipped_rounds={}",
                hex::encode(shard.as_bytes()),
                r.first,
                r.skipped
            );
        }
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
        println!("genesis={}", hex::encode(genesis.digest()));
        if let Some(network) = &network {
            println!("network={}", hex::encode(network.state().encode()));
        }
    }
    Ok(Report {
        start: start_values.ok_or("missing genesis")?,
        states,
        network: network.map(|n| n.state()),
        changes,
    })
}
