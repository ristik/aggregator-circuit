#![forbid(unsafe_code)]
#[path = "../../../../crates/history/src/replay.rs"]
mod replay;
#[path = "../../shared.rs"]
mod shared;
#[cfg(test)]
mod tests;

use bincode::Options;
use history::{Chain, Digest, Entry, NetworkState, State};
use shared::{Change, Frontier, Key, Start};
use sp1_sdk::{
    SP1Proof, SP1VerifyingKey,
    blocking::{ProverClient, prelude::*},
};
use std::{env, fs, io::Write, os::unix::fs::PermissionsExt, path::Path, time::Instant};

const PIN: &str = include_str!("../../program.hex");
const ELF: &str = "target/study/history.elf";
const VK: &str = "sp1/history/program.vk";
const HEADER: &[u8] = b"SP1-HISTORY\x01";
type Result<T> = std::result::Result<T, String>;

#[derive(serde::Serialize, serde::Deserialize)]
struct Checkpoint {
    proof: SP1ProofWithPublicValues,
    start: Start,
    saved: Vec<Frontier>,
}

fn key_bytes(key: Key) -> String {
    hex::encode(key.map(u32::to_le_bytes).concat())
}

fn verify<P: Prover>(
    client: &P,
    vk: &SP1VerifyingKey,
    checkpoint: &Checkpoint,
    genesis: Digest,
) -> Result<NetworkState> {
    if !matches!(checkpoint.proof.proof, SP1Proof::Compressed(_)) {
        return Err("invalid proof".into());
    }
    let bytes = checkpoint.proof.public_values.as_slice();
    if bytes.len() != 104 {
        return Err("damaged public values".into());
    }
    if hex::encode(&bytes[..32]) != PIN.trim() {
        return Err("wrong program".into());
    }
    if bytes[32..64] != genesis {
        return Err("wrong genesis".into());
    }
    let started = Instant::now();
    client
        .verify(&checkpoint.proof, vk, None)
        .map_err(|_| "invalid proof")?;
    let seconds = started.elapsed().as_secs_f64();
    let g = replay::genesis_for(&checkpoint.start).map_err(|_| "damaged genesis")?;
    if g.digest() != genesis {
        return Err("wrong genesis".into());
    }
    if checkpoint.saved.len() != g.shards().len() {
        return Err("damaged shard list".into());
    }
    let mut chains = Vec::new();
    for (shard, (bytes, peaks)) in g.shards().iter().zip(&checkpoint.saved) {
        let state = State::decode(bytes).map_err(|_| "damaged shard state")?;
        if state.shard != *shard {
            return Err("wrong shard".into());
        }
        chains.push(Chain::resume(&g, state, peaks).map_err(|_| "damaged frontier")?);
    }
    let public = shared::public(vk.hash_u32(), &g, &chains);
    if bytes != public {
        return Err("checkpoint state does not match public values".into());
    }
    let network = NetworkState::decode(&public[64..]).map_err(|_| "damaged network state")?;
    println!(
        "verify_s={seconds:.3} genesis={} network={}",
        hex::encode(genesis),
        hex::encode(network.encode())
    );
    Ok(network)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|_| "damaged file".into())
}

fn read(path: &str) -> Result<Checkpoint> {
    let bytes = fs::read(path).map_err(|e| format!("checkpoint: {e}"))?;
    decode(
        bytes
            .strip_prefix(HEADER)
            .ok_or("unsupported checkpoint format")?,
    )
}

fn pinned(vk: &SP1VerifyingKey) -> Result<()> {
    if key_bytes(vk.hash_u32()) != PIN.trim() {
        return Err("wrong program".into());
    }
    Ok(())
}

fn verifying_key() -> Result<SP1VerifyingKey> {
    let bytes = fs::read(VK).map_err(|e| format!("verifying key: {e}"))?;
    let vk = decode(&bytes)?;
    pinned(&vk)?;
    Ok(vk)
}

fn output(path: &str) -> Result<tempfile::NamedTempFile> {
    let dir = Path::new(path).parent().ok_or("invalid checkpoint path")?;
    if Path::new(path).is_dir() {
        return Err("checkpoint path is a directory".into());
    }
    tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("checkpoint output: {e}"))
}

fn write(mut tmp: tempfile::NamedTempFile, path: &str, checkpoint: &Checkpoint) -> Result<()> {
    tmp.write_all(HEADER).map_err(|e| e.to_string())?;
    bincode::serialize_into(&mut tmp, checkpoint).map_err(|e| e.to_string())?;
    tmp.flush().map_err(|e| e.to_string())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn input(
    key: Key,
    start: &Start,
    saved: &[Frontier],
    changes: &[Change],
    recursive: bool,
) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    stdin.write(&key);
    stdin.write(start);
    stdin.write(&(recursive, u32::try_from(changes.len()).unwrap()));
    stdin.write(&saved);
    for change in changes {
        stdin.write(change);
    }
    stdin
}

fn attach(stdin: &mut SP1Stdin, checkpoint: &Checkpoint, vk: &SP1VerifyingKey) {
    let SP1Proof::Compressed(proof) = &checkpoint.proof.proof else {
        unreachable!()
    };
    stdin.write_proof((**proof).clone(), vk.vk.clone());
}

fn save(chains: &[Chain]) -> Vec<Frontier> {
    chains
        .iter()
        .map(|chain| (chain.state().encode().to_vec(), chain.peaks().to_vec()))
        .collect()
}

fn prove(replay: replay::Report, previous: Option<&str>, destination: Option<&str>) -> Result<()> {
    let tmp = destination.map(output).transpose()?;
    let g = shared::genesis(&replay.start);
    let elf = Elf::Dynamic(fs::read(ELF).map_err(|e| format!("guest: {e}"))?.into());
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(elf.clone()).map_err(|e| e.to_string())?;
    let vk = pk.verifying_key();
    let key = vk.hash_u32();
    pinned(vk)?;
    let previous = previous.map(read).transpose()?;
    let mut chains = if let Some(checkpoint) = &previous {
        verify(&client, vk, checkpoint, g.digest())?;
        shared::restore(&g, &checkpoint.saved)
    } else {
        g.shards()
            .iter()
            .map(|s| Chain::new(&g, *s).unwrap())
            .collect()
    };
    let saved = save(&chains);
    let mut changes = replay.changes;
    // Each shard may have a different cut. The saved state must be the exact
    // prefix of that shard's replay, including the list digest and counters.
    let mut prefix: Vec<_> = g
        .shards()
        .iter()
        .map(|s| Chain::new(&g, *s).unwrap())
        .collect();
    changes.retain(|change| {
        let entry = Entry::decode(&change.0).unwrap();
        let i = g.shards().binary_search(&entry.shard).unwrap();
        if prefix[i].state().count < chains[i].state().count {
            shared::apply(&mut prefix, change);
            false
        } else {
            true
        }
    });
    if save(&prefix) != saved {
        return Err("previous checkpoint is not a prefix".into());
    }
    if previous.is_some() && changes.is_empty() {
        return Err("no progress".into());
    }
    let mut stdin = input(key, &replay.start, &saved, &changes, previous.is_some());
    if let Some(checkpoint) = &previous {
        let expected = shared::public(key, &g, &chains);
        assert_eq!(
            checkpoint.proof.public_values.hash(),
            shared::digest(&expected)
        );
        attach(&mut stdin, checkpoint, vk);
    }
    for change in &changes {
        shared::apply(&mut chains, change);
    }
    let expected = shared::encode(
        key,
        g.digest(),
        replay.network.ok_or("incomplete shard scheme")?,
    );
    if !chains
        .iter()
        .map(Chain::state)
        .eq(replay.states.iter().copied())
        || shared::public(key, &g, &chains) != expected
    {
        return Err("replay mismatch".into());
    }
    let start = Instant::now();
    let (result, report) = client
        .execute(elf, stdin.clone())
        .deferred_proof_verification(true)
        .run()
        .map_err(|e| format!("execution: {e}"))?;
    if report.exit_code != 0 || result.as_slice() != expected {
        return Err("guest rejected the span or returned wrong public values".into());
    }
    assert_eq!(
        report
            .invocation_tracker
            .get("previous")
            .copied()
            .unwrap_or_default(),
        u64::from(previous.is_some())
    );
    println!(
        "changes={} instructions={} gas={:?} previous={} execute_s={:.3}",
        changes.len(),
        report.total_instruction_count(),
        report.gas(),
        report
            .cycle_tracker
            .get("previous")
            .copied()
            .unwrap_or_default(),
        start.elapsed().as_secs_f64()
    );
    let (Some(tmp), Some(path)) = (tmp, destination) else {
        return Ok(());
    };
    println!("start=step");
    let start = Instant::now();
    let proof = client
        .prove(&pk, stdin)
        .compressed()
        .run()
        .map_err(|e| format!("proving: {e}"))?;
    let seconds = start.elapsed().as_secs_f64();
    let SP1Proof::Compressed(body) = &proof.proof else {
        unreachable!()
    };
    println!(
        "prove_s={seconds:.3} proof_bytes={}",
        bincode::serialized_size(&**body).unwrap()
    );
    assert_eq!(proof.public_values.as_slice(), expected);
    let checkpoint = Checkpoint {
        proof,
        start: replay.start,
        saved: save(&chains),
    };
    verify(&client, vk, &checkpoint, g.digest())?;
    write(tmp, path, &checkpoint)
}

fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let mode = args
        .next()
        .ok_or("expected genesis, key, write-key, verify, check, execute or prove")?;
    let mut synthetic = false;
    let mut previous = None;
    let mut start = None;
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--synthetic" if !synthetic => synthetic = true,
            "--genesis" if start.is_none() => {
                start = Some(replay::read_start(
                    &args.next().ok_or("missing genesis file")?,
                )?)
            }
            "--previous" if previous.is_none() => {
                previous = Some(args.next().ok_or("missing checkpoint")?)
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}")),
            _ => files.push(arg),
        }
    }
    if (synthetic || start.is_some()) && !matches!(mode.as_str(), "prove" | "execute" | "check") {
        return Err("--genesis and --synthetic require prove, execute or check".into());
    }
    if previous.is_some() && !matches!(mode.as_str(), "prove" | "execute") {
        return Err("--previous requires prove or execute".into());
    }
    match (mode.as_str(), files.as_slice()) {
        ("genesis", [file]) => {
            println!("{}", hex::encode(replay::genesis_for(&replay::read_start(file)?)?.digest()));
        }
        ("key" | "write-key", []) => {
            let elf = Elf::Dynamic(fs::read(ELF).map_err(|e| format!("guest: {e}"))?.into());
            let client = ProverClient::builder().light().build();
            let pk = client.setup(elf).map_err(|e| e.to_string())?;
            let vk = pk.verifying_key();
            pinned(vk)?;
            if mode == "write-key" {
                fs::write(VK, bincode::serialize(vk).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("verifying key: {e}"))?;
            }
            println!("{}", key_bytes(vk.hash_u32()));
        }
        ("verify", [genesis, path]) => {
            let digest: Digest = hex::decode(genesis).map_err(|_| "invalid genesis digest")?
                .try_into().map_err(|_| "invalid genesis digest")?;
            let checkpoint = read(path)?;
            let vk = verifying_key()?;
            let client = ProverClient::builder().light().build();
            verify(&client, &vk, &checkpoint, digest)?;
        }
        ("execute" | "prove" | "check", _) => {
            if !synthetic && start.is_none() {
                return Err("certificate exports require --genesis FILE".into());
            }
            let destination = if mode == "execute" { None } else {
                Some(files.pop().ok_or("missing checkpoint path")?)
            };
            if files.is_empty() || (synthetic && files.len() != 1) {
                return Err("expected one synthetic file or one export per shard".into());
            }
            let source = if synthetic { replay::Mode::Synthetic } else { replay::Mode::Certificates };
            let report = replay::files(&files, source, start, &[], mode != "check")?;
            if mode == "check" {
                let checkpoint = read(destination.as_deref().ok_or("missing checkpoint")?)?;
                let g = replay::genesis_for(&report.start)?;
                let vk = verifying_key()?;
                let client = ProverClient::builder().light().build();
                let network = verify(&client, &vk, &checkpoint, g.digest())?;
                if Some(network) != report.network {
                    return Err("checkpoint disagrees with replay".into());
                }
                println!("replay=matched");
            } else {
                prove(report, previous.as_deref(), destination.as_deref())?;
            }
        }
        _ => return Err("expected genesis FILE, key, write-key, verify DIGEST CHECKPOINT, check EXPORT... CHECKPOINT, execute EXPORT... or prove EXPORT... CHECKPOINT".into()),
    }
    Ok(())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
