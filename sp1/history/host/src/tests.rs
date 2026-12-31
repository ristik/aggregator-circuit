use super::*;
use history::State;
use std::process::Command;

fn elf(path: &str) -> Elf {
    Elf::Dynamic(fs::read(path).unwrap().into())
}

fn fixture() -> (Start, Vec<Frontier>, Vec<Change>) {
    let output = Command::new("target/release/generate")
        .args([
            "idle", "--shards", "4", "--rounds", "3", "--empty", "0", "--repeat", "0", "--jump",
            "0",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&output.stdout).unwrap();
    let path = file.path().to_str().unwrap();
    let replay = replay::files(&[path.into()], replay::Mode::Synthetic, None, &[], true).unwrap();
    let g = shared::genesis(&replay.start);
    let chains: Vec<_> = g
        .shards()
        .iter()
        .map(|&s| Chain::new(&g, s).unwrap())
        .collect();
    (replay.start, save(&chains), replay.changes)
}

fn decreasing_time(first: &Change, second: &Change) -> Change {
    use rsmt::{
        SparseMerkleTree, batch_insert_with_proof, encode_aggregator_envelope_v1, leaf_value,
    };
    let mut tree = SparseMerkleTree::new();
    let mut entry = Entry::decode(&second.0).unwrap();
    entry.time = Entry::decode(&first.0).unwrap().time - 1;
    let mut proof = Vec::new();
    for (change, time) in [(first, entry.time + 1), (second, entry.time)] {
        let batch = native::Envelope::decode(&change.1).unwrap().batch;
        let derived: Vec<_> = batch
            .iter()
            .map(|(key, tx)| (*key, leaf_value(tx, time).to_vec()))
            .collect();
        let (_, witness) = batch_insert_with_proof(&mut tree, &derived).unwrap();
        proof = encode_aggregator_envelope_v1(&batch, &witness);
    }
    entry.root = tree.root_hash().unwrap();
    assert!(
        native::Envelope::decode(&proof)
            .unwrap()
            .verify(native::Statement {
                old: Some(entry.previous),
                new: Some(entry.root),
                tau: entry.time,
                n: 1
            })
    );
    (entry.encode().to_vec(), proof)
}

#[test]
#[ignore = "requires the guest, checker and generator built at the repository root"]
fn guest_refusals() {
    let client = ProverClient::builder().light().build();
    let elf = elf(ELF);
    let pk = client.setup(elf.clone()).unwrap();
    let key = pk.verifying_key().hash_u32();
    let (start, initial, changes) = fixture();
    let g = shared::genesis(&start);
    let accept = |saved: &[Frontier], steps: &[Change], recursive: bool| {
        let mut chains = shared::restore(&g, saved);
        for step in steps {
            shared::apply(&mut chains, step);
        }
        let stdin = input(key, &start, saved, steps, recursive);
        let (output, report) = client.execute(elf.clone(), stdin).run().unwrap();
        assert_eq!(report.exit_code, 0);
        assert_eq!(output.as_slice(), shared::public(key, &g, &chains));
        assert_eq!(
            report
                .invocation_tracker
                .get("previous")
                .copied()
                .unwrap_or_default(),
            u64::from(recursive)
        );
        save(&chains)
    };
    accept(&initial, &[], false);
    accept(&initial, &changes, false);
    let after_three = accept(&initial, &changes[..3], false);
    assert_eq!(
        accept(&after_three, &changes[3..4], true),
        accept(&initial, &changes[..4], false)
    );
    let reject = |label: &str, saved: &[Frontier], steps: &[Change], recursive: bool| {
        let stdin = input(key, &start, saved, steps, recursive);
        let (output, report) = client.execute(elf.clone(), stdin).run().unwrap();
        assert_eq!(report.exit_code, 1, "{label}");
        assert!(output.as_slice().is_empty(), "{label}");
        println!("refused={label}");
    };
    let mut saved = initial.clone();
    saved.pop();
    reject("missing shard", &saved, &[], false);
    saved.push(initial[3].clone());
    saved.push(initial[3].clone());
    reject("extra shard", &saved, &[], false);
    saved.pop();
    saved.swap(0, 1);
    reject("misordered shards", &saved, &[], false);
    let mut chains = shared::restore(&shared::genesis(&start), &initial);
    for change in &changes[..3] {
        shared::apply(&mut chains, change);
    }
    let saved = save(&chains);
    reject("non-genesis base", &saved, &[], false);
    reject("no progress", &saved, &[], true);
    reject("wrong span start", &saved, &changes[..1], true);
    for label in ["altered", "missing", "extra", "reordered"] {
        let mut bad = saved.clone();
        let peaks = &mut bad[0].1;
        match label {
            "altered" => peaks[0][0] ^= 1,
            "missing" => {
                peaks.pop();
            }
            "extra" => peaks.push(peaks[0]),
            _ => peaks.swap(0, 1),
        }
        reject(label, &bad, &changes[3..4], true);
    }
    let mut bad = changes[..3].to_vec();
    bad[0].1[38] ^= 1;
    reject("changed leaf", &initial, &bad, false);
    reject("missing change", &initial, &changes[1..3], false);
    reject(
        "repeated change",
        &initial,
        &[changes[0].clone(), changes[0].clone()],
        false,
    );
    bad = changes[..3].to_vec();
    bad.swap(0, 1);
    reject("swapped changes", &initial, &bad, false);
    let first = Entry::decode(&changes[0].0).unwrap();
    for label in [
        "time",
        "decreasing time",
        "round",
        "previous root",
        "root",
        "wrong shard",
        "empty batch",
    ] {
        let mut bad = changes[..2].to_vec();
        let mut entry = Entry::decode(&bad[1].0).unwrap();
        match label {
            "time" => entry.time += 1,
            "decreasing time" => {
                bad[1] = decreasing_time(&changes[0], &changes[1]);
                reject(label, &initial, &bad, false);
                continue;
            }
            "round" => entry.round = first.round,
            "previous root" => entry.previous = [0; 32],
            "root" => entry.root[0] ^= 1,
            "wrong shard" => {
                bad.truncate(1);
                entry = first;
                entry.shard = State::decode(&initial[1].0).unwrap().shard;
                bad[0].0 = entry.encode().to_vec();
                reject(label, &initial, &bad, false);
                continue;
            }
            _ => bad[1].1 = vec![0; 4],
        }
        bad[1].0 = entry.encode().to_vec();
        reject(label, &initial, &bad, false);
    }
}

#[test]
#[ignore = "CPU trial with a real checkpoint and a second guest build"]
fn deferred_refusal() {
    sp1_sdk::utils::setup_logger();
    let scenario = env::var("HISTORY_CASE").unwrap();
    let client = ProverClient::builder().cpu().build();
    let pk = client.setup(elf(ELF)).unwrap();
    let vk = pk.verifying_key();
    let key = vk.hash_u32();
    assert_eq!(key_bytes(key), PIN.trim());
    let previous = read("target/study/cut.bin").unwrap();
    let g = shared::genesis(&previous.start);
    verify(&client, vk, &previous, g.digest()).unwrap();
    let replay = replay::files(
        &["target/study/trial.jsonl".into()],
        replay::Mode::Synthetic,
        Some(previous.start.clone()),
        &[],
        true,
    )
    .unwrap();
    let changes = replay.changes;
    assert_eq!(changes.len(), 12);
    let mut start = previous.start.clone();
    if scenario == "genesis" {
        start.0 = 1;
    }
    let mut stdin = input(key, &start, &previous.saved, &changes[6..7], true);
    match scenario.as_str() {
        "missing" => {}
        "genesis" | "control" => attach(&mut stdin, &previous, vk),
        "states" => {
            let other = read("target/study/trial.bin").unwrap();
            verify(&client, vk, &other, g.digest()).unwrap();
            assert_eq!(State::decode(&other.saved[0].0).unwrap().count, 12);
            assert_eq!(State::decode(&previous.saved[0].0).unwrap().count, 6);
            assert_ne!(
                other.proof.public_values.as_slice(),
                previous.proof.public_values.as_slice()
            );
            attach(&mut stdin, &other, vk);
        }
        "key" => {
            let other = client.setup(elf("target/study/other.elf")).unwrap();
            assert_ne!(other.verifying_key().hash_u32(), key);
            let initial = save(&[Chain::new(&g, g.shards()[0]).unwrap()]);
            let origin = input(key, &start, &initial, &changes[..6], false);
            let proof = client.prove(&other, origin).compressed().run().unwrap();
            client.verify(&proof, other.verifying_key(), None).unwrap();
            assert_eq!(
                proof.public_values.as_slice(),
                previous.proof.public_values.as_slice()
            );
            let checkpoint = Checkpoint {
                proof,
                start,
                saved: previous.saved.clone(),
            };
            attach(&mut stdin, &checkpoint, other.verifying_key());
        }
        _ => panic!("unknown case"),
    }
    println!("start=step");
    let result = client.prove(&pk, stdin).compressed().run();
    if scenario == "control" {
        let proof = result.unwrap();
        client.verify(&proof, vk, None).unwrap();
        let mut chains = shared::restore(&g, &previous.saved);
        shared::apply(&mut chains, &changes[6]);
        assert_eq!(
            proof.public_values.as_slice(),
            shared::public(key, &g, &chains)
        );
        println!("control=verified");
        return;
    }
    let error = result.expect_err("unexpected compressed proof");
    println!("refused={scenario} error={error}");
}
