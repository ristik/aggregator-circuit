use crate::replay::{self, Mode, Report};
use history::input::{Outcome, Proof, Witness};
use history::{Digest, Entry, Mmr, Network, NetworkState, Shard};
use std::fs;

#[cfg(test)]
mod tests;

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
) -> Result<Outcome, String> {
    let path = proof.verify(genesis, network)?;
    if !synthetic {
        return path.check_certificate(certificate);
    }
    let block: replay::export::Block =
        serde_json::from_slice(certificate).map_err(|e| e.to_string())?;
    path.compare(&block.entry(Mode::Synthetic, false, None)?.0)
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
            println!("{}", result.name());
            if result == Outcome::Conflict {
                std::process::exit(2);
            }
            Ok(())
        }
        _ => Err("usage: history path [--synthetic] GENESIS SHARD ROUND OUTPUT EXPORT... or history certificate [--synthetic] CERTIFICATE PATH GENESIS_DIGEST NETWORK".into()),
    }
}
