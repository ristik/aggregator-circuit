//! Offline benchmark. No mock prover, remote service or wrapped SNARK.
#![forbid(unsafe_code)]
#[path = "../../state.rs"]
mod state;

use sp1_core_executor::SyscallCode;
use sp1_sdk::{
    SP1Proof,
    blocking::{ProverClient, prelude::*},
};
use state::{HEADER, STATE};
use std::{env, fs, time::Instant};

fn input(prev: &[u8; STATE], data: &[Vec<u8>], recursive: bool, split: bool) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    stdin.write(&(recursive, split, u32::try_from(data.len()).unwrap()));
    stdin.write_slice(prev);
    for bytes in data {
        stdin.write_slice(if split { &bytes[..HEADER] } else { bytes });
    }
    stdin
}

fn attach(
    stdin: &mut SP1Stdin,
    previous: &SP1ProofWithPublicValues,
    vk: &sp1_sdk::SP1VerifyingKey,
) {
    let SP1Proof::Compressed(proof) = &previous.proof else {
        unreachable!()
    };
    stdin.write_proof((**proof).clone(), vk.vk.clone());
}

fn execute<P: Prover>(
    client: &P,
    elf: Elf,
    stdin: SP1Stdin,
    expected: &[u8; STATE],
    rounds: usize,
    split: bool,
) {
    let proofs = stdin.proofs.len();
    let buffer_bytes: usize = stdin.buffer.iter().map(Vec::len).sum();
    let input_bytes = bincode::serialized_size(&stdin).unwrap();
    println!(
        "rounds={rounds} guest_bytes={buffer_bytes} stdin_bytes={input_bytes} proofs={proofs}"
    );
    let start = Instant::now();
    let (output, report) = client
        .execute(elf, stdin)
        .deferred_proof_verification(true)
        .run()
        .unwrap();
    let ms = start.elapsed().as_secs_f64() * 1000.;
    assert_eq!(report.exit_code, 0);
    assert_eq!(output.as_slice(), expected);
    let count = |label: &str| {
        report
            .invocation_tracker
            .get(label)
            .copied()
            .unwrap_or_default()
    };
    let cycles = |label: &str| report.cycle_tracker.get(label).copied().unwrap_or_default();
    // Deferred checks are recorded separately from precompile rows.
    let deferred = count("previous") + count("aggregate");
    assert_eq!(deferred, proofs as u64);
    assert_eq!(count("aggregate"), if split { rounds as u64 } else { 0 });
    assert_eq!(count("verify"), if split { 0 } else { rounds as u64 });
    let compress = report.syscall_counts[SyscallCode::SHA_COMPRESS];
    assert!(compress > 0, "missing SHA precompile");
    println!(
        "execute_ms={ms:.2} instructions={} setup={} verify={} sha_compress={compress} deferred={deferred} gas={:?}",
        report.total_instruction_count(),
        cycles("setup"),
        cycles("verify"),
        report.gas()
    );
}

fn compressed<P: Prover>(
    client: &P,
    pk: &P::ProvingKey,
    stdin: SP1Stdin,
    expected: &[u8; STATE],
    label: &str,
) -> SP1ProofWithPublicValues {
    println!("start={label}");
    let start = Instant::now();
    let proof = client.prove(pk, stdin).compressed().run().unwrap();
    let elapsed = start.elapsed().as_secs_f64();
    let start = Instant::now();
    client.verify(&proof, pk.verifying_key(), None).unwrap();
    assert_eq!(proof.public_values.as_slice(), expected);
    println!(
        "verified={label} prove_s={elapsed:.3} verify_s={:.3}",
        start.elapsed().as_secs_f64()
    );
    proof
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Execute,
    Prefixes,
    Recurse,
    Split,
}

fn run<P: Prover>(client: P, elf: Elf, paths: &[String], mode: Mode, batch: usize) {
    let pk = client.setup(elf.clone()).unwrap();
    let vk = pk.verifying_key();
    let key = vk.hash_u32();
    let mut tip: Option<SP1ProofWithPublicValues> = None;
    for chunk in paths.chunks(batch) {
        let data: Vec<_> = chunk.iter().map(|path| fs::read(path).unwrap()).collect();
        let initial = state::initial(key, &data[0][8..41]);
        if mode != Mode::Execute && tip.is_none() {
            tip = Some(compressed(
                &client,
                &pk,
                input(&initial, &[], false, false),
                &initial,
                "checkpoint",
            ));
        }
        let prev = match &tip {
            Some(proof) => proof.public_values.as_slice().try_into().unwrap(),
            None => initial,
        };
        let mut expected = prev;
        let mut raw = 0;
        for (i, bytes) in data.iter().enumerate() {
            println!(
                "input={} bytes={} n={} log_h={} k={}",
                chunk[i],
                bytes.len(),
                u32::from_be_bytes(bytes[81..85].try_into().unwrap()),
                bytes[6],
                bytes[7]
            );
            expected = state::advance(expected, &bytes[..HEADER]);
            raw += bytes.len();
            // The prefix sweep reuses a single real starting proof. Each
            // invocation starts afresh and processes one more transition.
            if mode != Mode::Prefixes && i + 1 != data.len() {
                continue;
            }
            let rounds = &data[..=i];
            let split = mode == Mode::Split;
            let mut stdin = input(&prev, rounds, tip.is_some(), split);
            if let Some(previous) = &tip {
                attach(&mut stdin, previous, vk);
            }
            if split {
                // Independent jobs can run in parallel on a server. Measure
                // them one at a time here and time history separately.
                for shard in rounds {
                    let header = &shard[..HEADER];
                    let origin = state::initial(key, &header[8..41]);
                    let aggregate = compressed(
                        &client,
                        &pk,
                        input(&origin, std::slice::from_ref(shard), false, false),
                        &state::single(key, header),
                        "aggregate",
                    );
                    attach(&mut stdin, &aggregate, vk);
                }
            }
            println!("raw_bytes={raw}");
            match mode {
                Mode::Execute | Mode::Prefixes => {
                    execute(&client, elf.clone(), stdin, &expected, rounds.len(), split)
                }
                Mode::Recurse | Mode::Split => {
                    execute(
                        &client,
                        elf.clone(),
                        stdin.clone(),
                        &expected,
                        rounds.len(),
                        split,
                    );
                    let label = if split { "history" } else { "step" };
                    tip = Some(compressed(&client, &pk, stdin, &expected, label));
                }
            }
        }
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let backend = args
        .next()
        .expect("expected execute, prefixes, recurse or cuda");
    let elf = Elf::Dynamic(
        fs::read(args.next().expect("expected guest ELF"))
            .unwrap()
            .into(),
    );
    let mut batch = 1;
    let mut split = false;
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--batch" => batch = args.next().expect("expected batch size").parse().unwrap(),
            "--split" => split = true,
            _ => paths.push(arg),
        }
    }
    assert!(
        batch > 0 && !paths.is_empty(),
        "expected a positive batch size and proof files"
    );
    assert!(
        !split || matches!(backend.as_str(), "cuda" | "recurse"),
        "--split requires a proving backend"
    );
    let mode = if split { Mode::Split } else { Mode::Recurse };
    let builder = ProverClient::builder();
    match backend.as_str() {
        "execute" => run(builder.light().build(), elf, &paths, Mode::Execute, batch),
        "prefixes" => run(
            builder.cpu().build(),
            elf,
            &paths,
            Mode::Prefixes,
            paths.len(),
        ),
        "recurse" => run(builder.cpu().build(), elf, &paths, mode, batch),
        #[cfg(feature = "cuda")]
        "cuda" => run(builder.cuda().build(), elf, &paths, mode, batch),
        #[cfg(not(feature = "cuda"))]
        "cuda" => panic!("build with --features cuda on a supported GPU host"),
        _ => panic!("expected execute, prefixes, recurse or cuda"),
    }
}
