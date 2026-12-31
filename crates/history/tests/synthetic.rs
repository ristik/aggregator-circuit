#![cfg(feature = "replay")]

use std::process::Command;

fn generate(profile: &str, shards: &str) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_generate"))
        .args([
            profile, "--shards", shards, "--seed", "123", "--rounds", "3", "--start", "2",
            "--repeat", "100", "--jump", "100",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    output.stdout
}

#[test]
fn profiles_replay_deterministically() {
    for profile in ["idle", "load", "burst", "mixed"] {
        for shards in ["1", "4"] {
            let data = generate(profile, shards);
            assert_eq!(data, generate(profile, shards));
            let file = std::env::temp_dir().join(format!(
                "history-{}-{profile}-{shards}.jsonl",
                std::process::id()
            ));
            std::fs::write(&file, data).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_history"))
                .arg("--synthetic")
                .arg(&file)
                .output()
                .unwrap();
            let unmarked = Command::new(env!("CARGO_BIN_EXE_history"))
                .arg(&file)
                .output()
                .unwrap();
            std::fs::remove_file(file).unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!unmarked.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(&format!("source=synthetic shards={shards}")));
            assert!(text.contains(&format!("repeated={}", shards.parse::<u64>().unwrap() * 3)));
            assert!(text.contains("network="));
        }
    }
}

#[test]
fn idle_shards_are_included() {
    let data = Command::new(env!("CARGO_BIN_EXE_generate"))
        .args([
            "idle", "--shards", "4", "--rounds", "3", "--empty", "100", "--repeat", "0",
        ])
        .output()
        .unwrap();
    assert!(data.status.success());
    let file = std::env::temp_dir().join(format!("history-{}-idle.jsonl", std::process::id()));
    std::fs::write(&file, data.stdout).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_history"))
        .arg("--synthetic")
        .arg(&file)
        .output()
        .unwrap();
    std::fs::remove_file(file).unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("rounds=12 changed=0 empty=12 repeated=0 leaves=0"));
    assert_eq!(text.matches("skipped_rounds=").count(), 4);
    assert_eq!(text.matches("state=").count(), 4);
    assert!(text.contains("network="));
}
