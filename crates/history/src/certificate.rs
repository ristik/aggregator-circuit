use crate::replay::{self, Mode, Report, Start};
use history::{
    Coverage, Digest, Entry, Mmr, Network, NetworkPath, NetworkState, Path, Shard, State,
};
use serde::{Deserialize, Serialize};
use std::fs;

#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    entry: String,
    index: u64,
    siblings: Vec<String>,
    other_peaks: Vec<String>,
}

impl Witness {
    fn new(entry: &Entry, path: Path) -> Self {
        Self {
            entry: hex::encode(entry.encode()),
            index: path.index,
            siblings: path.siblings.iter().map(hex::encode).collect(),
            other_peaks: path.other_peaks.iter().map(hex::encode).collect(),
        }
    }

    fn decode(&self) -> Result<(Entry, Path), String> {
        let entry = Entry::decode(&hex::decode(&self.entry).map_err(|_| "invalid entry hex")?)
            .map_err(|_| "invalid entry")?;
        let path = Path {
            index: self.index,
            siblings: hashes(&self.siblings)?,
            other_peaks: hashes(&self.other_peaks)?,
        };
        Ok((entry, path))
    }
}

fn hashes(values: &[String]) -> Result<Vec<Digest>, String> {
    values.iter().map(|s| replay::digest(s)).collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    version: u8,
    genesis: Start,
    state: String,
    network: Vec<String>,
    preceding: Option<Witness>,
    next: Option<Witness>,
}

fn build(report: &Report, shard: Shard, round: u64) -> Result<Proof, String> {
    let g = replay::genesis_for(&report.start)?;
    let network = Network::new(&g, &report.states).map_err(|_| "incomplete network")?;
    let state = report
        .states
        .iter()
        .find(|s| s.shard == shard)
        .ok_or("unknown shard")?;
    let path = network.path(shard).ok_or("unknown shard")?;
    let mut list = Mmr::default();
    let mut entries = Vec::new();
    for (bytes, _) in &report.changes {
        let entry = Entry::decode(bytes).map_err(|_| "invalid replay entry")?;
        if entry.shard == shard {
            list.append(&entry).map_err(|_| "list overflow")?;
            entries.push(entry);
        }
    }
    if list.digest() != state.digest || entries.len() as u64 != state.count {
        return Err("list disagrees with replay".into());
    }
    let at = |i: usize| -> Result<Witness, String> {
        let path = list.path(i as u64).ok_or("missing list path")?;
        Ok(Witness::new(&entries[i], path))
    };
    let i = entries.partition_point(|entry| entry.round < round);
    let (preceding, next) = if round > state.round {
        (None, None)
    } else if entries.get(i).is_some_and(|entry| entry.round == round) {
        (Some(at(i)?), None)
    } else {
        (i.checked_sub(1).map(at).transpose()?, Some(at(i)?))
    };
    Ok(Proof {
        version: 1,
        genesis: report.start.clone(),
        state: hex::encode(state.encode()),
        network: path.siblings.iter().map(hex::encode).collect(),
        preceding,
        next,
    })
}

fn check(
    proof: &Proof,
    certificate: &[u8],
    genesis: Digest,
    network: NetworkState,
    synthetic: bool,
) -> Result<Coverage, String> {
    if proof.version != 1 {
        return Err("unsupported path version".into());
    }
    let g = replay::genesis_for(&proof.genesis)?;
    if g.digest() != genesis {
        return Err("wrong genesis digest".into());
    }
    let state = State::decode(&hex::decode(&proof.state).map_err(|_| "invalid state hex")?)
        .map_err(|_| "invalid shard state")?;
    if g.shards().len() as u64 != network.shards || !g.shards().contains(&state.shard) {
        return Err("shard scheme disagrees with genesis".into());
    }
    let preceding = proof.preceding.as_ref().map(Witness::decode).transpose()?;
    let next = proof.next.as_ref().map(Witness::decode).transpose()?;
    let entry = if synthetic {
        let block: replay::export::Block =
            serde_json::from_slice(certificate).map_err(|e| e.to_string())?;
        block.entry(Mode::Synthetic, false, None)?.0
    } else {
        // The list proves the first change, not which empty records preceded it.
        // The wallet authenticates the certificate and its original encoding.
        let initial = preceding.as_ref().is_none_or(|(_, path)| path.index == 0);
        replay::certificate(
            certificate,
            Some((proof.genesis.0, proof.genesis.1)),
            initial,
            None,
        )?
        .0
    };
    if entry.shard != state.shard {
        return Err("wrong certificate shard".into());
    }
    let path = NetworkPath {
        siblings: hashes(&proof.network)?,
    };
    let coverage = path.check_certificate(
        &network,
        &state,
        &entry,
        preceding.as_ref().map(|(entry, path)| (entry, path)),
        next.as_ref().map(|(entry, path)| (entry, path)),
    );
    match coverage {
        Coverage::NotOnChain => Err("certificate or path does not match the checkpoint".into()),
        _ => Ok(coverage),
    }
}

pub fn run(command: &str, mut args: Vec<String>) -> Result<(), String> {
    let synthetic = args.first().is_some_and(|arg| arg == "--synthetic");
    if synthetic {
        args.remove(0);
    }
    match (command, args.as_slice()) {
        ("path", [genesis, shard, round, output, exports @ ..]) if !exports.is_empty() => {
            let start = replay::read_start(genesis)?;
            let shard = Shard::from_bytes(&hex::decode(shard).map_err(|_| "invalid shard hex")?)
                .map_err(|_| "invalid shard")?;
            let round = round.parse::<u64>().map_err(|_| "invalid round")?;
            if round == 0 {
                return Err("round must be positive".into());
            }
            let mode = if synthetic { Mode::Synthetic } else { Mode::Certificates };
            let report = replay::files(exports, mode, Some(start), &[], true)?;
            let proof = build(&report, shard, round)?;
            let bytes = serde_json::to_vec(&proof).map_err(|e| e.to_string())?;
            fs::write(output, bytes).map_err(|e| e.to_string())
        }
        ("certificate", [cert, file, genesis, network]) => {
            let bytes = fs::read(file).map_err(|e| e.to_string())?;
            let proof: Proof = serde_json::from_slice(&bytes).map_err(|e| format!("invalid path: {e}"))?;
            let cert = fs::read(cert).map_err(|e| e.to_string())?;
            let network = NetworkState::decode(&hex::decode(network).map_err(|_| "invalid network hex")?)
                .map_err(|_| "invalid network state")?;
            let result = check(&proof, &cert, replay::digest(genesis)?, network, synthetic)?;
            println!("{}", match result {
                Coverage::Changed => "matched",
                Coverage::Empty => "unchanged interval",
                Coverage::Pending => "pending",
                Coverage::NotOnChain => return Err("not on chain".into()),
            });
            Ok(())
        }
        _ => Err("usage: history path [--synthetic] GENESIS SHARD ROUND OUTPUT EXPORT... or history certificate [--synthetic] CERTIFICATE PATH GENESIS_DIGEST NETWORK".into()),
    }
}
