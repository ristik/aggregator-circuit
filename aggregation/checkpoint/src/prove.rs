//! From exported rounds to a network object, by way of the finished pieces in the working
//! directory: the history of every changed shard, and the list of changed shards so far.

use crate::print;
use crate::replay::{self, Mode, Start, genesis_for};
use history::{Chain, Digest, Entry, Genesis, Shard, State, advance};
use join::{
    Anchors, MAX_WEIGHT, NetworkObject, NetworkRole, Proof, Prover, Release, check_network,
    resume_history, resume_network,
};
use std::cell::LazyCell;
use std::fs::{self, File, TryLockError};
use std::io::{ErrorKind, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct Options {
    pub start: Start,
    pub mode: Mode,
    pub exports: Vec<String>,
    /// The working directory.
    pub work: PathBuf,
    /// Span proofs made at the same time.
    pub jobs: NonZeroUsize,
    pub object: PathBuf,
}

/// Consecutive changes of one shard that go into one span proof.
struct Span<'a> {
    /// Index of the shard in the scheme.
    slot: usize,
    start: State,
    peaks: Vec<Digest>,
    changes: Vec<(Entry, &'a [u8])>,
    end: State,
}

/// A shard with its kept history, if any.
struct Kept {
    file: PathBuf,
    end: State,
    proof: Option<Proof>,
}

fn name(shard: &Shard) -> String {
    hex::encode(shard.as_bytes())
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write a file under a temporary name beside its place and rename it, so that a file with
/// the final name is always whole.
fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let store = || {
        let mut file = File::create(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    };
    store().map_err(|e| format!("{}: {e}", path.display()))
}

/// Replay the changes of a shard after its kept history and cut them into spans, each as long
/// as one span proof can be. The state at the cut must be the kept one.
fn cut<'a>(
    genesis: &Genesis,
    slot: usize,
    kept: &State,
    changes: &'a [(Entry, &'a [u8])],
) -> Result<Vec<Span<'a>>, String> {
    let shard = genesis.shards()[slot];
    let mut chain = Chain::new(genesis, shard).map_err(|e| format!("genesis: {e:?}"))?;
    let go = |chain: &mut Chain, changes: &[(Entry, &[u8])]| {
        changes
            .iter()
            .try_for_each(|(entry, proof)| advance(chain, entry, proof))
            .map_err(|e| format!("shard {}: transition: {e:?}", name(&shard)))
    };
    let done = usize::try_from(kept.count).unwrap_or(usize::MAX);
    if done > changes.len() {
        return Err(format!(
            "shard {}: the export ends after change {}, before the kept history, which has {}",
            name(&shard),
            changes.len(),
            kept.count
        ));
    }
    let (before, mut rest) = changes.split_at(done);
    go(&mut chain, before)?;
    if chain.state() != *kept {
        return Err(format!(
            "shard {}: the export does not continue the kept history: another state after \
             change {}",
            name(&shard),
            kept.count
        ));
    }
    let mut spans = vec![];
    while let Some((next, _)) = rest.first() {
        let (start, peaks) = (chain.state(), chain.peaks().to_vec());
        let length = span::longest(start, &peaks, rest).map_err(|e| match e {
            span::Error::Capacity => format!(
                "shard {}: the change of round {} fits no layout of the span circuit and cannot \
                 be proven",
                name(&shard),
                next.round
            ),
            e => format!(
                "shard {}: span from round {}: {e:?}",
                name(&shard),
                next.round
            ),
        })?;
        let changes;
        (changes, rest) = rest.split_at(length);
        go(&mut chain, changes)?;
        spans.push(Span {
            slot,
            start,
            peaks,
            changes: changes.to_vec(),
            end: chain.state(),
        });
    }
    Ok(spans)
}

/// One segment holds a bounded number of wraps and merge leaves, whatever was kept of it.
fn check_segment(weight: u64) -> Result<(), String> {
    if weight > u64::from(MAX_WEIGHT) {
        return Err(format!(
            "the segment is full: the checkpoint needs {weight} wraps and merge leaves, and a \
             segment has at most {MAX_WEIGHT}; this program makes no second segment"
        ));
    }
    Ok(())
}

/// The end states of the first `n` shards that changed, and the anchors of all others.
fn partial(anchors: &[State], ends: &[State], mut n: usize) -> Vec<State> {
    let state = |(anchor, end): (&State, &State)| {
        if anchor == end || n == 0 {
            return *anchor;
        }
        n -= 1;
        *end
    };
    anchors.iter().zip(ends).map(state).collect()
}

pub fn run(options: &Options) -> Result<(), String> {
    let started = Instant::now();
    let seconds = || started.elapsed().as_secs_f64();
    let genesis = genesis_for(&options.start)?;
    let anchors = Anchors::genesis(&genesis)?;
    let release = Release::v2()?;

    let start = Some(options.start.clone());
    let report = replay::files(&options.exports, options.mode, start, &[], true)?;
    let expected = report.network.ok_or("incomplete shard scheme")?;
    let mut changes = vec![vec![]; genesis.shards().len()];
    for (entry, proof) in &report.changes {
        let entry = Entry::decode(entry).map_err(|e| format!("replay: {e:?}"))?;
        let slot = genesis.shards().binary_search(&entry.shard);
        changes[slot.map_err(|_| "shard outside scheme")?].push((entry, &proof[..]));
    }
    println!("seconds={:.1} replayed", seconds());

    // What is kept, checked first on its own and then against the replay.
    let place = |e| format!("{}: {e}", options.work.display());
    fs::create_dir_all(&options.work).map_err(place)?;
    // The lock is held until the end of the run.
    let directory = File::open(&options.work).map_err(place)?;
    directory.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => format!("{}: in use by another run", options.work.display()),
        TryLockError::Error(e) => place(e),
    })?;
    let refuse = |file: &Path, e: String| {
        format!(
            "{}: not a valid piece for this genesis and release: {e}",
            file.display()
        )
    };
    let mut shards = vec![];
    let mut spans = vec![];
    for (slot, (shard, changes)) in genesis.shards().iter().zip(&changes).enumerate() {
        let file = options.work.join(format!("{}.history", name(shard)));
        let (end, proof) = match read(&file)? {
            Some(object) => resume_history(&release, &genesis, &anchors, *shard, &object)
                .map_err(|e| refuse(&file, e))?,
            None => (anchors.states()[slot], None),
        };
        let new = cut(&genesis, slot, &end, changes)?;
        println!(
            "shard={} changes={} kept={} spans={}",
            name(shard),
            changes.len(),
            end.count,
            new.len()
        );
        spans.extend(new);
        shards.push(Kept { file, end, proof });
    }
    let list_file = options.work.join("network.part");
    let list = match read(&list_file)? {
        Some(object) => Some(
            resume_network(&release, &genesis, &anchors, &object)
                .map_err(|e| refuse(&list_file, e))?,
        ),
        None => None,
    };
    let weights = shards.iter().flat_map(|s| &s.proof);
    let weights = weights.map(|p| u64::from(p.statement().weight()));
    let changed = changes.iter().filter(|c| !c.is_empty()).count();
    check_segment(weights.sum::<u64>() + (spans.len() + changed) as u64)?;

    // The circuits take seconds and gigabytes, so they are built when a proof is needed.
    let prover = LazyCell::new(|| {
        let prover = Prover::for_release(&release)?;
        println!("seconds={:.1} circuits built", seconds());
        Ok::<_, String>(prover)
    });
    for batch in spans.chunks(options.jobs.get()) {
        let prover = prover.as_ref().map_err(String::clone)?;
        let context = prover.context(&genesis, anchors.segment())?;
        let wrap = |span: &Span<'_>| {
            let (_, proof) = span::prove(span.start, &span.peaks, &span.changes)
                .map_err(|e| format!("span proof: {e:?}"))?;
            prover.wrap(&proof, span.start, span.end, context)
        };
        let wraps = std::thread::scope(|scope| {
            let threads = batch.iter().map(|span| scope.spawn(|| wrap(span)));
            let threads = threads.collect::<Vec<_>>();
            let result = |t: std::thread::ScopedJoinHandle<'_, _>| {
                t.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
            };
            threads.into_iter().map(result).collect::<Vec<_>>()
        });
        for (span, wrap) in batch.iter().zip(wraps) {
            let (kept, wrap) = (&mut shards[span.slot], wrap?);
            let history = match &kept.proof {
                Some(before) => prover.join(before, &wrap)?,
                None => wrap,
            };
            let object = prover.history_object(&history, &span.end)?;
            write(&kept.file, &object.encode())?;
            println!(
                "seconds={:.1} shard={} changes={}..{}",
                seconds(),
                name(&span.end.shard),
                span.start.count + 1,
                span.end.count
            );
            (kept.proof, kept.end) = (Some(history), span.end);
        }
    }

    // The list so far is of use if it holds the first changed shards in their present states.
    let ends = shards.iter().map(|s| s.end).collect::<Vec<_>>();
    let listed = |list: &(join::Checkpoint, Option<Proof>)| {
        let ends = list.0.ends().iter().zip(anchors.states());
        ends.filter(|(end, anchor)| end != anchor).count()
    };
    let list = list.filter(|l| l.0.ends() == partial(anchors.states(), &ends, listed(l)));
    let done = list.as_ref().map_or(0, listed);
    let mut list = list.and_then(|(_, proof)| proof);
    let histories = shards.iter().flat_map(|s| &s.proof);
    for (n, history) in (1..).zip(histories).skip(done) {
        let prover = prover.as_ref().map_err(String::clone)?;
        let longer = prover.append(list.as_ref(), history)?;
        let states = partial(anchors.states(), &ends, n);
        let object = prover.network_object(Some(&longer), &states)?;
        write(&list_file, &object.encode())?;
        println!("seconds={:.1} merged={n}", seconds());
        list = Some(longer);
    }

    let object = match list {
        Some(_) => read(&list_file)?.ok_or("the finished list is gone")?,
        None => NetworkObject::new(NetworkRole::Unchanged, &ends, 0, vec![])?.encode(),
    };
    let checkpoint = check_network(&release, &genesis, &anchors, &object)?;
    if checkpoint.ends() != report.states || checkpoint.network() != expected {
        return Err("the checkpoint differs from the replay".into());
    }
    write(&options.object, &object)?;
    println!("seconds={:.1} bytes={}", seconds(), object.len());
    print(&genesis, &checkpoint);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_segment() {
        assert_eq!(check_segment(1 << 29), Ok(()));
        let refused = check_segment((1 << 29) + 1).unwrap_err();
        assert!(refused.starts_with("the segment is full: "), "{refused}");
    }
}
