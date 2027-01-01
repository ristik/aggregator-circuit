//! Makes a network checkpoint from exported rounds, extends it later, checks it and checks
//! certificates against it. The README describes the commands and the working directory.
#![forbid(unsafe_code)]

mod prove;
/// The history checker's own replay.
#[allow(dead_code)]
#[path = "../../../crates/history/src/replay.rs"]
mod replay;

use checkpoint_verifier::{Checkpoint, Outcome, check_certificate, verify_checkpoint};
use prove::Options;
use replay::{Mode, genesis_for, read_start};

const USAGE: &str = "usage: checkpoint prove --genesis FILE --work DIRECTORY [--jobs N] \
                     [--synthetic] EXPORT... OBJECT\n       checkpoint check --genesis FILE OBJECT\n       \
                     checkpoint certificate --genesis FILE OBJECT CERTIFICATE PATH";

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn check(genesis: &str, object: &str) -> Result<Checkpoint, String> {
    verify_checkpoint(&genesis_for(&read_start(genesis)?)?, &read(object)?)
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(USAGE)?;
    let (mut genesis, mut work, mut jobs) = (None, None, None);
    let mut mode = Mode::Certificates;
    let mut files = vec![];
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--genesis" => genesis = Some(value()?),
            "--work" => work = Some(value()?),
            "--jobs" => jobs = Some(value()?),
            "--synthetic" => mode = Mode::Synthetic,
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}\n{USAGE}")),
            _ => files.push(arg),
        }
    }
    let genesis = genesis.ok_or(USAGE)?;
    let verifies = work.is_none() && jobs.is_none() && mode == Mode::Certificates;
    match (command.as_str(), work, files.as_slice()) {
        ("prove", Some(work), [exports @ .., object]) if !exports.is_empty() => {
            let jobs = jobs.as_deref().unwrap_or("1").parse();
            prove::run(&Options {
                start: read_start(&genesis)?,
                mode,
                exports: exports.to_vec(),
                work: work.into(),
                jobs: jobs.map_err(|_| "--jobs takes a number from 1")?,
                object: object.into(),
            })
        }
        ("check", None, [object]) if verifies => {
            print!("{}", check(&genesis, object)?);
            Ok(())
        }
        ("certificate", None, [object, certificate, path]) if verifies => {
            let checkpoint = check(&genesis, object)?;
            let outcome = check_certificate(&checkpoint, &read(certificate)?, &read(path)?)?;
            println!("{}", outcome.name());
            if outcome == Outcome::Conflict {
                std::process::exit(2);
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    if let Err(message) = run() {
        eprintln!("refused: {message}");
        std::process::exit(1);
    }
}
