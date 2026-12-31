#![forbid(unsafe_code)]

mod certificate;
mod replay;
use history::Shard;
use replay::{Mode, files, genesis_for, read_start, scheme};
use std::env;

fn main() -> Result<(), String> {
    let mut args = env::args().skip(1).peekable();
    if args
        .peek()
        .is_some_and(|arg| matches!(arg.as_str(), "path" | "certificate"))
    {
        let command = args.next().ok_or("missing command")?;
        return certificate::run(&command, args.collect()).map_err(|e| format!("refused: {e}"));
    }
    let mut mode = Mode::Certificates;
    let mut start = None;
    let mut shards = scheme(1)?;
    let mut explicit_scheme = false;
    let mut paths = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "genesis" if paths.is_empty() => {
                let path = args.next().ok_or("missing genesis file")?;
                if args.next().is_some() {
                    return Err("usage: history genesis FILE".into());
                }
                println!(
                    "{}",
                    hex::encode(genesis_for(&read_start(&path)?)?.digest())
                );
                return Ok(());
            }
            "--stub" if mode == Mode::Certificates => mode = Mode::Stub,
            "--synthetic" if mode == Mode::Certificates => mode = Mode::Synthetic,
            "--genesis" if start.is_none() => {
                start = Some(read_start(&args.next().ok_or("missing genesis file")?)?)
            }
            "--scheme" if !explicit_scheme => {
                explicit_scheme = true;
                shards = args
                    .next()
                    .ok_or("missing shard scheme")?
                    .split(',')
                    .map(|s| {
                        let raw = hex::decode(s).map_err(|e| e.to_string())?;
                        Shard::from_bytes(&raw).map_err(|_| "invalid shard".to_owned())
                    })
                    .collect::<Result<_, String>>()?;
            }
            _ if arg.starts_with('-') => return Err(format!("unknown option {arg}")),
            _ => paths.push(arg),
        }
    }
    if explicit_scheme && (start.is_some() || mode == Mode::Synthetic) {
        return Err("--scheme conflicts with --genesis or --synthetic".into());
    }
    if paths.is_empty() || (paths.len() > 1 && (mode != Mode::Certificates || start.is_none())) {
        return Err(
            "usage: history [--genesis FILE] [--stub|--synthetic|--scheme PREFIXES] EXPORT..."
                .into(),
        );
    }
    let report = files(&paths, mode, start, &shards, false)?;
    let _ = (report.start, report.states, report.network, report.changes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../../testdata/history.json")).unwrap()
    }

    fn run(blocks: &[serde_json::Value]) -> Result<history::State, String> {
        let mut input = String::new();
        for b in blocks {
            input.push_str(&b.to_string());
            input.push('\n');
        }
        replay::replay(
            vec![input.as_bytes()],
            Mode::Certificates,
            None,
            &scheme(1)?,
            false,
        )
        .map(|r| r.states[0])
    }

    #[test]
    fn checks_identity_and_initial_change() {
        let data = vectors();
        let mut block = data["blocks"][0].clone();
        let certs: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/history-certificates.json"))
                .unwrap();
        block["certificate"] = certs["initial_null"].clone();
        block["previous"] = json!("");
        let line = format!("{block}\n");
        let start = (0, 0, [0; 32], 0, vec![vec![128]]);
        let run = |start| {
            replay::replay(
                vec![line.as_bytes()],
                Mode::Certificates,
                Some(start),
                &[],
                true,
            )
        };
        let result = run(start.clone()).unwrap();
        let entry = history::Entry::decode(&result.changes[0].0).unwrap();
        assert_eq!(entry.previous, [0; 32]);
        let mut wrong = start.clone();
        wrong.0 = 1;
        assert!(
            run(wrong)
                .err()
                .unwrap()
                .contains("wrong certificate network")
        );
        let mut wrong = start;
        wrong.1 = 1;
        assert!(
            run(wrong)
                .err()
                .unwrap()
                .contains("wrong certificate partition")
        );
    }

    #[test]
    fn combines_one_export_per_shard() {
        let data = vectors();
        let mut block = data["blocks"][0].clone();
        let certs: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/history-certificates.json"))
                .unwrap();
        block["previous"] = json!("");
        let mut cert = hex::decode(certs["initial_null"].as_str().unwrap()).unwrap();
        let marker = cert
            .windows(6)
            .position(|w| w == [0xd9, 0x98, 0x5b, 0x83, 1, 0x41])
            .unwrap()
            + 6;
        let lines = [64, 192].map(|id| {
            cert[marker] = id;
            block["certificate"] = json!(hex::encode(&cert));
            block["root"] = json!("00".repeat(32));
            block["leaves"] = json!([]);
            let mut raw = cert.clone();
            let root = raw.windows(2).position(|w| w == [0x58, 0x20]).unwrap() + 2;
            raw[root..root + 32].fill(0);
            block["certificate"] = json!(hex::encode(raw));
            format!("{block}\n")
        });
        let start = (0, 0, [0; 32], 0, vec![vec![64], vec![192]]);
        let run = |files| replay::replay(files, Mode::Certificates, Some(start.clone()), &[], true);
        let (a, b) = (lines[0].as_bytes(), lines[1].as_bytes());
        let report = run(vec![b, a]).unwrap();
        assert_eq!(report.network.unwrap().shards, 2);
        assert!(run(vec![a]).is_err());
        assert!(run(vec![b, b]).is_err());
    }

    #[test]
    fn replay_from_empty() {
        let data = vectors();
        let blocks = data["blocks"].as_array().unwrap();
        let state = run(blocks).unwrap();
        let expected = data["entries"].as_array().unwrap().last().unwrap()["state"]
            .as_str()
            .unwrap();
        assert_eq!(hex::encode(state.encode()), expected);
        assert_eq!(state.count, 19);
        assert_eq!(state.leaves, 37);
    }

    #[test]
    fn initial_roots_and_recertification() {
        let data = vectors();
        let blocks = data["blocks"].as_array().unwrap();
        let certs: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/history-certificates.json"))
                .unwrap();
        let expected = run(&blocks[..1]).unwrap();
        for key in ["initial_null", "initial_empty", "initial_zero"] {
            let mut first = blocks[0].clone();
            first["certificate"] = certs[key].clone();
            first["previous"] = json!("");
            assert_eq!(run(&[first]).unwrap(), expected);
        }
        let mut repeated = blocks.clone();
        repeated[0]["certificate"] = certs["initial_null"].clone();
        repeated[1]["certificate"] = certs["initial_repeat"].clone();
        assert_eq!(run(&repeated).unwrap(), run(blocks).unwrap());
        for key in ["later_null", "later_empty"] {
            let mut later = blocks.clone();
            later[3]["certificate"] = certs[key].clone();
            assert!(
                run(&later)
                    .unwrap_err()
                    .contains("invalid certificate root")
            );
        }
    }

    #[test]
    fn rejects_changed_and_missing_data() {
        let data = vectors();
        let blocks = data["blocks"].as_array().unwrap();
        let mut changed = blocks.clone();
        changed[3]["leaves"][0][1] = json!("01".repeat(32));
        assert!(run(&changed).unwrap_err().contains("replayed root"));
        for (field, wrong) in [
            ("time", json!(1)),
            ("index", json!(3)),
            ("root", json!("00".repeat(32))),
            ("previous", json!("00".repeat(32))),
        ] {
            let mut changed = blocks.clone();
            changed[3][field] = wrong;
            assert!(
                run(&changed)
                    .unwrap_err()
                    .contains("disagrees with certificate")
            );
        }
        let mut changed = blocks.clone();
        changed.remove(2);
        assert!(run(&changed).is_err());
        let mut changed = blocks.clone();
        changed.remove(3);
        for (i, b) in changed.iter_mut().enumerate() {
            b["position"] = json!(i);
        }
        assert!(
            run(&changed)
                .unwrap_err()
                .contains("previous root mismatch")
        );
        let mut changed = blocks.clone();
        changed.swap(3, 4);
        assert!(run(&changed).is_err());
        changed[3]["position"] = json!(3);
        changed[4]["position"] = json!(4);
        assert!(
            run(&changed)
                .unwrap_err()
                .contains("previous root mismatch")
        );
        let mut changed = blocks.clone();
        changed[3] = blocks[0].clone();
        changed[3]["position"] = json!(3);
        assert!(run(&changed).unwrap_err().contains("non-increasing round"));
        let mut changed = blocks.clone();
        changed[1]["leaves"] = json!([]);
        assert!(
            run(&changed)
                .unwrap_err()
                .contains("conflicting repeated round")
        );
    }
}
