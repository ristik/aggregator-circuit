//! Runs the program as an operator does, beside the history checker on the same files. The
//! histories come from the checker's generator.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

const PROGRAM: &str = env!("CARGO_BIN_EXE_checkpoint");
const SHARDS: [&str; 4] = ["20", "60", "a0", "e0"];
/// Records for each shard. The last one stays idle. The third needs two spans.
const FIRST: [usize; 4] = [3, 2, 450, 3];
const SECOND: [usize; 4] = [5, 2, 451, 9];

/// The checker and its generator, built from the same source tree.
static TOOLS: LazyLock<PathBuf> = LazyLock::new(|| {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target");
    let build = Command::new(env!("CARGO"))
        .args(["build", "--locked", "--release", "-p", "history"])
        .arg("--target-dir")
        .arg(&target)
        .current_dir(&root)
        .status();
    assert!(build.unwrap().success());
    target.join("release")
});

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// A directory of one test with two genesis files that differ in the network number.
struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        for (file, network) in [("genesis.json", 3), ("other.json", 4)] {
            let genesis = json!({"network": network, "partition": 7, "time": 0,
                "trust_base": "11".repeat(32), "shards": SHARDS});
            fs::write(path.join(file), genesis.to_string()).unwrap();
        }
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().into()
    }

    /// The first `take[i]` records of shard `i` of a generated network. Shards marked idle get
    /// empty rounds instead.
    fn export(&self, name: &str, seed: u32, take: [usize; 4], idle: [bool; 4]) {
        let all = Command::new(TOOLS.join("generate"))
            .args([
                "idle", "--empty", "0", "--repeat", "0", "--shards", "4", "--rounds", "500",
            ])
            .args(["--seed", &seed.to_string()])
            .output();
        let all = all.unwrap().stdout;
        let mut left = take;
        let mut position = 0;
        let mut export = String::new();
        for line in text(&all).lines() {
            let mut record: Value = serde_json::from_str(line).unwrap();
            let slot = SHARDS.iter().position(|s| record["shard"] == *s).unwrap();
            if left[slot] == 0 {
                continue;
            }
            left[slot] -= 1;
            record["position"] = json!(position);
            position += 1;
            if idle[slot] {
                record["leaves"] = json!([]);
                record["previous"] = json!("00".repeat(32));
                record["root"] = json!("00".repeat(32));
            }
            export += &format!("{record}\n");
        }
        assert_eq!(left, [0; 4]);
        fs::write(self.path(name), export).unwrap();
    }

    fn prove(&self, genesis: &str, work: &str, export: &str, object: &str) -> Command {
        let mut command = Command::new(PROGRAM);
        command
            .args(["prove", "--synthetic", "--genesis", &self.path(genesis)])
            .args(["--work", &self.path(work), "--jobs", "2"])
            .args([self.path(export), self.path(object)]);
        command
    }

    fn check(&self, genesis: &str, object: &str) -> Command {
        let mut command = Command::new(PROGRAM);
        command.args([
            "check",
            "--genesis",
            &self.path(genesis),
            &self.path(object),
        ]);
        command
    }

    /// Start the program and kill it as soon as `file` is there.
    fn stop_at(&self, mut command: Command, file: &str) {
        let mut child = command.stdout(Stdio::null()).spawn().unwrap();
        while !self.0.join(file).exists() {
            assert_eq!(child.try_wait().unwrap(), None, "ended before {file}");
            std::thread::sleep(Duration::from_millis(5));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
    }

    /// The program must print the end states, the genesis and the network state that the
    /// history checker prints for the export.
    fn as_checker(&self, command: &mut Command, export: &str) -> String {
        let values = |output: &Output| {
            assert!(output.status.success(), "{}", text(&output.stderr));
            let lines = text(&output.stdout).lines().map(String::from);
            let named = |l: &String| {
                ["state=", "genesis=", "network="]
                    .iter()
                    .any(|n| l.starts_with(n))
            };
            lines.filter(named).collect::<Vec<_>>()
        };
        let checker = Command::new(TOOLS.join("history"))
            .args(["--synthetic", "--genesis", &self.path("genesis.json")])
            .arg(self.path(export))
            .output();
        let output = command.output().unwrap();
        let expected = values(&checker.unwrap());
        assert_eq!(expected.len(), SHARDS.len() + 2);
        assert_eq!(values(&output), expected);
        text(&output.stdout).into()
    }

    fn read(&self, file: &str) -> Vec<u8> {
        fs::read(self.0.join(file)).unwrap()
    }

    /// A copy of a working directory with one file replaced.
    fn changed(&self, work: &str, file: &str, bytes: &[u8]) -> String {
        let copy = format!("{work}-changed");
        let _ = fs::remove_dir_all(self.0.join(&copy));
        fs::create_dir(self.0.join(&copy)).unwrap();
        for entry in fs::read_dir(self.0.join(work)).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), self.0.join(&copy).join(entry.file_name())).unwrap();
        }
        fs::write(self.0.join(&copy).join(file), bytes).unwrap();
        copy
    }
}

/// The program must end with exactly this refusal: a panic has another exit code. No circuit
/// is built before it.
fn refused(mut command: Command, reason: &str) {
    let output = command.output().unwrap();
    let error = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{reason}: {error}");
    assert!(error.starts_with("refused: "), "{reason}: {error}");
    assert!(error.contains(reason), "{reason}: {error}");
    assert!(!text(&output.stdout).contains("circuits built"), "{reason}");
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}

/// Number of shards with a change in a network object, and the weight.
fn listed(object: &[u8]) -> (usize, u32) {
    let (ends, rest) = object[9..].split_at(96 * SHARDS.len());
    let changed = ends.chunks(96).filter(|end| end[..8] != [0; 8]);
    (changed.count(), number(&rest[..4]))
}

fn flipped(mut bytes: Vec<u8>, index: usize) -> Vec<u8> {
    bytes[index] ^= 1;
    bytes
}

#[test]
fn stops_extension_and_refusals() {
    let place = Place::new("network");
    let idle = [false, false, false, true];
    place.export("first", 1, FIRST, idle);
    place.export("second", 1, SECOND, idle);
    place.export("foreign", 2, SECOND, idle);
    let genesis = "genesis.json";

    // Stop after the first history, then after the first entry of the list.
    let first = || place.prove(genesis, "work", "first", "first.bin");
    place.stop_at(first(), "work/20.history");
    let history = place.read("work/20.history");
    assert_eq!(history[5..13], 3u64.to_be_bytes());
    assert!(!place.0.join("work/a0.history").exists());
    place.stop_at(first(), "work/network.part");
    assert!(!place.0.join("first.bin").exists());
    assert_eq!(listed(&place.read("work/network.part")), (1, 2));
    // Role and weight of the third history: a join of two wraps.
    assert_eq!(place.read("work/a0.history")[4], 4);
    assert_eq!(number(&place.read("work/a0.history")[101..105]), 2);
    // A stop while a file is written leaves a part of it under the temporary name.
    fs::write(place.path("work/network.part.tmp"), "part").unwrap();
    let log = place.as_checker(&mut first(), "first");
    // Proofs differ from run to run, so an equal file was not made again.
    assert_eq!(place.read("work/20.history"), history);
    assert!(
        log.contains("shard=a0 ") && !log.contains("changes=1.."),
        "{log}"
    );
    assert!(
        log.contains("merged=3") && !log.contains("merged=1"),
        "{log}"
    );
    assert_eq!(listed(&place.read("first.bin")), (3, 1 + 1 + 2 + 3));
    place.as_checker(&mut place.check(genesis, "first.bin"), "first");

    // The extension proves the new changes only.
    let second = || place.prove(genesis, "work", "second", "second.bin");
    let idle = place.read("work/60.history");
    let log = place.as_checker(&mut second(), "second");
    assert!(log.contains("shard=20 changes=5 kept=3 spans=1"), "{log}");
    assert!(log.contains("shard=60 changes=2 kept=2 spans=0"), "{log}");
    assert!(log.contains("shard=e0 changes=0 kept=0 spans=0"), "{log}");
    assert_eq!(place.read("work/60.history"), idle);
    place.as_checker(&mut place.check(genesis, "second.bin"), "second");

    // With everything kept the same command makes the same object and no proof.
    let object = place.read("second.bin");
    assert_eq!(listed(&object), (3, 2 + 1 + 3 + 3));
    let log = place.as_checker(&mut second(), "second");
    assert!(!log.contains("circuits built"), "{log}");
    assert_eq!(place.read("second.bin"), object);

    // Kept files that are damaged, of another shard or of another genesis.
    let prove = |work: &str| place.prove(genesis, work, "second", "refused.bin");
    let kept = place.read("work/20.history");
    let invalid = "20.history: not a valid piece for this genesis and release: ";
    for (bytes, reason) in [
        (flipped(kept.clone(), 0), "object: another kind or version"),
        (flipped(kept.clone(), 12), "proof: "),
        (flipped(kept.clone(), kept.len() / 2), "proof: "),
        (kept[..kept.len() - 1].to_vec(), "object: proof length"),
        (idle, "proof: VerificationRejected"),
    ] {
        let work = place.changed("work", "20.history", &bytes);
        refused(prove(&work), &format!("{invalid}{reason}"));
    }
    let list = place.read("work/network.part");
    let work = place.changed(
        "work",
        "network.part",
        &flipped(list.clone(), list.len() / 2),
    );
    refused(
        prove(&work),
        "network.part: not a valid piece for this genesis and release: proof: ",
    );
    refused(
        place.prove("other.json", "work", "second", "refused.bin"),
        &format!("{invalid}proof: VerificationRejected"),
    );
    fs::create_dir(place.path("list")).unwrap();
    fs::write(place.path("list/network.part"), &list).unwrap();
    refused(
        place.prove("other.json", "list", "second", "refused.bin"),
        "network.part: not a valid piece for this genesis and release: proof: VerificationRejected",
    );

    // Exports that do not continue what is kept.
    refused(
        place.prove(genesis, "work", "first", "refused.bin"),
        "shard 20: the export ends after change 3, before the kept history, which has 5",
    );
    refused(
        place.prove(genesis, "work", "foreign", "refused.bin"),
        "shard 20: the export does not continue the kept history",
    );

    let directory = fs::File::open(place.0.join("work")).unwrap();
    directory.lock().unwrap();
    refused(prove("work"), "work: in use by another run");
    drop(directory);

    // An object in the working directory, under the name of a kept file or another one, and
    // by other spellings of its path.
    std::os::unix::fs::symlink(place.path("work"), place.path("link")).unwrap();
    for object in [
        "work/20.history",
        "work/new.bin",
        "./work/network.part",
        "list/../work/network.part.tmp",
        "link/network.part",
    ] {
        refused(
            place.prove(genesis, "work", "second", object),
            "the object must not lie in the working directory",
        );
    }
    assert!(!place.0.join("work/new.bin").exists());
    assert_eq!(place.read("work/network.part"), list);
    assert!(!place.0.join("refused.bin").exists());
    assert_eq!(place.read("work/20.history"), kept);

    // Objects that `check` must refuse.
    for (bytes, reason) in [
        (flipped(object.clone(), 20), "proof: VerificationRejected"),
        (flipped(object.clone(), object.len() / 2), "proof: "),
        (object[..object.len() - 1].to_vec(), "object: proof length"),
        (kept, "object: another kind or version"),
    ] {
        fs::write(place.path("changed.bin"), bytes).unwrap();
        refused(place.check(genesis, "changed.bin"), reason);
    }
    refused(
        place.check("other.json", "second.bin"),
        "proof: VerificationRejected",
    );
}

#[test]
fn network_without_changes() {
    let place = Place::new("idle");
    place.export("export", 1, [2; 4], [true; 4]);
    let mut prove = place.prove("genesis.json", "work", "export", "object.bin");
    let log = place.as_checker(&mut prove, "export");
    assert!(!log.contains("circuits built"), "{log}");
    assert_eq!(place.read("object.bin").len(), 17 + 96 * SHARDS.len());
    place.as_checker(&mut place.check("genesis.json", "object.bin"), "export");
}

/// Valid lists that are not the beginning of the one to make are replaced.
#[test]
fn lists_that_do_not_fit() {
    let place = Place::new("lists");
    let idle = [false, true, true, true];
    place.export("one", 1, [1; 4], idle);
    place.export("two", 1, [2, 1, 1, 1], idle);
    let prove = |work: &str, export: &str| {
        let mut command = place.prove("genesis.json", work, export, "object.bin");
        let log = place.as_checker(&mut command, export);
        assert!(log.contains("merged=1"), "{log}");
        listed(&place.read("object.bin"))
    };
    // Both changes in one span.
    assert_eq!(prove("whole", "two"), (1, 2));
    let list = place.read("whole/network.part");

    // A list with another end state than the history.
    fs::create_dir(place.path("parts")).unwrap();
    fs::write(place.path("parts/network.part"), &list).unwrap();
    assert_eq!(prove("parts", "one"), (1, 2));
    // The same end state, but the history now has two wraps and the list was made from one.
    fs::write(place.path("parts/network.part"), &list).unwrap();
    assert_eq!(prove("parts", "two"), (1, 3));
}
