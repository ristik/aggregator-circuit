//! Makes a network checkpoint from exported rounds, extends it later and checks it. The README
//! describes the commands and the working directory.
#![forbid(unsafe_code)]

mod prove;
/// The history checker's own replay.
#[allow(dead_code)]
#[path = "../../../crates/history/src/replay.rs"]
mod replay;

use history::Genesis;
use join::{Anchors, Checkpoint, Release, check_network};
use prove::Options;
use replay::{Mode, genesis_for, read_start};

const USAGE: &str = "usage: checkpoint prove --genesis FILE --work DIRECTORY [--jobs N] \
                     [--synthetic] EXPORT... OBJECT\n       checkpoint check --genesis FILE OBJECT";

/// The lines in which the history checker prints the same values.
fn print(genesis: &Genesis, checkpoint: &Checkpoint) {
    for state in checkpoint.ends() {
        println!("state={}", hex::encode(state.encode()));
    }
    println!("genesis={}", hex::encode(genesis.digest()));
    println!("network={}", hex::encode(checkpoint.network().encode()));
}

fn check(genesis: &str, object: &str) -> Result<(), String> {
    let genesis = genesis_for(&read_start(genesis)?)?;
    let object = std::fs::read(object).map_err(|e| format!("{object}: {e}"))?;
    let anchors = Anchors::genesis(&genesis)?;
    let checkpoint = check_network(&Release::v2()?, &genesis, &anchors, &object)?;
    print(&genesis, &checkpoint);
    Ok(())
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
    let object = files.pop().ok_or(USAGE)?;
    match (command.as_str(), work) {
        ("prove", Some(work)) if !files.is_empty() => {
            let jobs = jobs.as_deref().unwrap_or("1").parse();
            prove::run(&Options {
                start: read_start(&genesis)?,
                mode,
                exports: files,
                work: work.into(),
                jobs: jobs.map_err(|_| "--jobs takes a number from 1")?,
                object: object.into(),
            })
        }
        ("check", None) if files.is_empty() && jobs.is_none() && mode == Mode::Certificates => {
            check(&genesis, &object)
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
