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

/// Replay the changes of a shard after its kept history and cut them into spans, each
/// with as many as the search finds to fit one span proof. The state at the cut must be the kept one.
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
        let length = span::fitting(start, &peaks, rest).map_err(|e| match e {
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

/// The weight of a list of changed shards: every history and its merge leaf.
fn list_weight(histories: impl IntoIterator<Item = u64>) -> u64 {
    histories.into_iter().map(|weight| weight + 1).sum()
}

pub fn run(options: &Options) -> Result<(), String> {
    let started = Instant::now();
    let seconds = || started.elapsed().as_secs_f64();
    let genesis = genesis_for(&options.start)?;
    let anchors = Anchors::genesis(&genesis)?;
    let release = Release::v2()?;

    let place = |e| format!("{}: {e}", options.work.display());
    fs::create_dir_all(&options.work).map_err(place)?;
    // Only the kept files belong there: the object could take the place of one of them.
    let parent = match options.object.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent)
        .map_err(|e| format!("directory of {}: {e}", options.object.display()))?;
    if parent == fs::canonicalize(&options.work).map_err(place)? {
        return Err(format!(
            "{}: the object must not lie in the working directory",
            options.object.display()
        ));
    }
    // The lock is held until the end of the run.
    let directory = File::open(&options.work).map_err(place)?;
    directory.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => format!("{}: in use by another run", options.work.display()),
        TryLockError::Error(e) => place(e),
    })?;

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
    let refuse = |file: &Path, e: String| {
        format!(
            "{}: not a valid piece for this genesis and release: {e}",
            file.display()
        )
    };
    let weight = |proof: &Proof| u64::from(proof.statement().weight());
    let mut shards = vec![];
    // The weight of every history after this run.
    let mut planned = vec![];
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
        let kept = proof.as_ref().map_or(0, weight);
        planned.push(kept + new.len() as u64);
        spans.extend(new);
        shards.push(Kept { file, end, proof });
    }
    let list_file = options.work.join("network.part");
    let kept_list = match read(&list_file)? {
        Some(object) => Some(
            resume_network(&release, &genesis, &anchors, &object)
                .map_err(|e| refuse(&list_file, e))?,
        ),
        None => None,
    };
    planned.retain(|weight| *weight > 0);
    check_segment(list_weight(planned))?;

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

    // Go on from the kept list if it holds the first changed shards in their present states
    // and with the weights of their histories. Otherwise make the list again.
    let changed = shards.iter().enumerate();
    let changed = changed
        .filter_map(|(slot, kept)| Some((slot, kept.end, kept.proof.as_ref()?)))
        .collect::<Vec<_>>();
    let (mut states, mut done, mut list) = (anchors.states().to_vec(), 0, None);
    if let Some((checkpoint, Some(proof))) = kept_list {
        let listed = checkpoint.ends().iter().zip(&states);
        let listed = listed.filter(|(end, anchor)| end != anchor).count();
        let mut prefix = states.clone();
        let mut weights = vec![];
        for (slot, end, history) in changed.iter().take(listed) {
            prefix[*slot] = *end;
            weights.push(weight(history));
        }
        if checkpoint.ends() == prefix && weight(&proof) == list_weight(weights) {
            (states, done, list) = (prefix, listed, Some(proof));
        }
    }
    for (n, (slot, end, history)) in (1..).zip(&changed).skip(done) {
        let prover = prover.as_ref().map_err(String::clone)?;
        let longer = prover.append(list.as_ref(), history)?;
        states[*slot] = *end;
        let object = prover.network_object(Some(&longer), &states)?;
        write(&list_file, &object.encode())?;
        println!("seconds={:.1} merged={n}", seconds());
        list = Some(longer);
    }

    let object = match list {
        Some(_) => read(&list_file)?.ok_or("the finished list is gone")?,
        None => NetworkObject::new(NetworkRole::Unchanged, &states, 0, vec![])?.encode(),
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

    /// Two histories of one and three wraps, then the largest list and one wrap more.
    #[test]
    fn weights() {
        assert_eq!(list_weight([]), 0);
        assert_eq!(list_weight([1, 3]), 6);
        let most = (1 << 29) - 3;
        assert_eq!(check_segment(list_weight([1, most])), Ok(()));
        assert!(check_segment(list_weight([2, most])).is_err());
    }

    #[test]
    fn full_segment() {
        assert_eq!(check_segment(1 << 29), Ok(()));
        let refused = check_segment((1 << 29) + 1).unwrap_err();
        assert!(refused.starts_with("the segment is full: "), "{refused}");
    }
}
