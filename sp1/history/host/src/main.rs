#![forbid(unsafe_code)]
mod replay;
#[path = "../../shared.rs"]
mod shared;
#[cfg(test)]
mod tests;

use bincode::Options;
use history::{Chain, Digest, Entry, NetworkState};
use shared::{Change, Frontier, Key, Start};
use sp1_sdk::{
    SP1Proof, SP1VerifyingKey,
    blocking::{ProverClient, prelude::*},
};
use std::{env, fs, io::Write, path::Path, time::Instant};

const PIN: &str = include_str!("../../program.hex");
const ELF: &str = "target/study/history.elf";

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
) -> NetworkState {
    assert!(matches!(checkpoint.proof.proof, SP1Proof::Compressed(_)));
    let started = Instant::now();
    client.verify(&checkpoint.proof, vk, None).unwrap();
    let seconds = started.elapsed().as_secs_f64();
    let g = shared::genesis(&checkpoint.start);
    assert_eq!(g.digest(), genesis, "wrong genesis");
    let chains = shared::restore(&g, &checkpoint.saved);
    let public = shared::public(vk.hash_u32(), &g, &chains);
    assert_eq!(
        checkpoint.proof.public_values.as_slice(),
        public,
        "wrong public values"
    );
    let network = NetworkState::decode(&public[64..]).unwrap();
    println!(
        "verify_s={seconds:.3} genesis={} network={}",
        hex::encode(genesis),
        hex::encode(network.encode())
    );
    network
}

fn read(path: &str) -> Checkpoint {
    let bytes = fs::read(path).unwrap();
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(&bytes)
        .unwrap()
}

fn write(path: &str, checkpoint: &Checkpoint) {
    let dir = Path::new(path).parent().unwrap();
    let mut tmp = tempfile::NamedTempFile::new_in(dir).unwrap();
    bincode::serialize_into(&mut tmp, checkpoint).unwrap();
    tmp.flush().unwrap();
    tmp.as_file().sync_all().unwrap();
    tmp.persist(path).unwrap();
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

fn prove(path: &str, synthetic: bool, previous: Option<&str>, output: &str, execute: bool) {
    let replay = replay::check(path, synthetic);
    let g = shared::genesis(&replay.start);
    let elf = Elf::Dynamic(fs::read(ELF).unwrap().into());
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(elf.clone()).unwrap();
    let vk = pk.verifying_key();
    let key = vk.hash_u32();
    assert_eq!(key_bytes(key), PIN.trim(), "wrong program key");
    let previous = previous.map(read);
    let mut chains = if let Some(checkpoint) = &previous {
        verify(&client, vk, checkpoint, g.digest());
        shared::restore(&g, &checkpoint.saved)
    } else {
        g.shards()
            .iter()
            .map(|s| Chain::new(&g, *s).unwrap())
            .collect()
    };
    let saved = save(&chains);
    let mut changes = replay::changes(path, &replay);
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
    assert_eq!(save(&prefix), saved, "previous checkpoint is not a prefix");
    assert!(previous.is_none() || !changes.is_empty(), "no progress");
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
    let expected = shared::encode(key, g.digest(), replay.network);
    assert_eq!(shared::public(key, &g, &chains), expected);
    let start = Instant::now();
    let (result, report) = client
        .execute(elf, stdin.clone())
        .deferred_proof_verification(true)
        .run()
        .unwrap();
    assert_eq!(report.exit_code, 0);
    assert_eq!(result.as_slice(), expected);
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
    if execute {
        return;
    }
    println!("start=step");
    let start = Instant::now();
    let proof = client.prove(&pk, stdin).compressed().run().unwrap();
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
    verify(&client, vk, &checkpoint, g.digest());
    write(output, &checkpoint);
}

fn main() {
    let mut args = env::args().skip(1);
    let mode = args
        .next()
        .expect("expected key, verify, check, execute or prove");
    let mut synthetic = false;
    let mut previous = None;
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--synthetic" => synthetic = true,
            "--previous" => previous = Some(args.next().expect("missing checkpoint")),
            _ => files.push(arg),
        }
    }
    if mode == "prove" || mode == "execute" {
        assert_eq!(files.len(), if mode == "prove" { 2 } else { 1 });
        prove(
            &files[0],
            synthetic,
            previous.as_deref(),
            files.get(1).map_or("", String::as_str),
            mode == "execute",
        );
        return;
    }
    assert!(previous.is_none());
    let elf = Elf::Dynamic(fs::read(ELF).unwrap().into());
    let client = ProverClient::builder().light().build();
    let pk = client.setup(elf).unwrap();
    let vk = pk.verifying_key();
    let key = key_bytes(vk.hash_u32());
    assert_eq!(key, PIN.trim(), "wrong program key");
    match (mode.as_str(), files.as_slice()) {
        ("key", []) => println!("{key}"),
        ("verify", [genesis, path]) => {
            verify(
                &client,
                vk,
                &read(path),
                hex::decode(genesis).unwrap().try_into().unwrap(),
            );
        }
        ("check", [export, path]) => {
            let replay = replay::check(export, synthetic);
            let genesis = shared::genesis(&replay.start).digest();
            let checkpoint = read(path);
            let network = verify(&client, vk, &checkpoint, genesis);
            assert_eq!(network, replay.network, "checkpoint disagrees with replay");
            println!("replay=matched");
        }
        _ => panic!(
            "expected key, verify GENESIS CHECKPOINT, check EXPORT CHECKPOINT, execute EXPORT or prove EXPORT CHECKPOINT"
        ),
    }
}
