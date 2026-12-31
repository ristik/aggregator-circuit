//! Prove a recorded native envelope and its authenticated statement offline.
mod support;
use native::{Digest, Statement};
use serde_json::Value;
use support::{Mode, measure, parse_rate, print_worker, run_prover};
use verifier::Rate;

fn digest(value: &Value) -> Result<Option<Digest>, String> {
    if value.is_null() || value.as_str() == Some("") {
        return Ok(None);
    }
    let encoded = value.as_str().ok_or("expected a hexadecimal root")?;
    let mut bytes = [0; 32];
    hex::decode_to_slice(encoded, &mut bytes).map_err(|e| e.to_string())?;
    Ok(Some(bytes))
}

fn run(path: &str, rate: Rate, mode: Mode) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let record: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    prove_record(&record, rate, mode)
}

fn prove_record(record: &Value, rate: Rate, mode: Mode) -> Result<String, String> {
    let n = record["n"].as_u64().ok_or("missing signed leaf count")?;
    let statement = Statement {
        old: digest(record.get("old").ok_or("missing old root")?)?,
        new: digest(record.get("new").ok_or("missing new root")?)?,
        tau: record["tau"].as_u64().ok_or("missing reference time")?,
        n: u32::try_from(n).map_err(|_| "leaf count out of range")?,
    };
    let envelope = hex::decode(record["envelope"].as_str().ok_or("missing envelope")?)
        .map_err(|e| e.to_string())?;
    let decoded = native::Envelope::decode(&envelope).map_err(|e| format!("{e:?}"))?;
    run_prover(
        &decoded,
        statement,
        rate,
        mode,
        &format!("envelope_bytes={}", envelope.len()),
    )
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    let mode = Mode::parse(&mut args)?;
    if let [worker, path, rate, rest @ ..] = args.as_slice()
        && worker == "--worker"
        && (rest.is_empty() || rest == ["--proc-peak"])
    {
        return print_worker(&run(path, parse_rate(rate)?, mode)?, !rest.is_empty());
    }
    let (path, rate) = match args.as_slice() {
        [path] => (path, "1/4"),
        [path, flag, rate] if flag == "--rate" => (path, rate.as_str()),
        [flag, rate, path] if flag == "--rate" => (path, rate.as_str()),
        _ => {
            return Err(
                "usage: prove-file <record.json> [--mixed[=N]] [--rate 1/2|1/4|1/8]".into(),
            );
        }
    };
    parse_rate(rate)?;
    measure(vec!["--worker".into(), path.clone(), rate.into()], mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stored_envelope() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/integration.json"
        );
        let line = run(path, Rate::Quarter, Mode::Equal).unwrap();
        assert!(line.contains("leaves=1") && line.contains("self_verify_ms="));
    }

    #[test]
    fn empty_record() {
        let record = serde_json::json!({"old": null, "new": "", "tau": 1800000000, "n": 0, "envelope": "00000000"});
        let line = prove_record(&record, Rate::Quarter, Mode::Equal).unwrap();
        assert!(line.contains("height=0 hashes=0 cells=0") && line.ends_with(" bytes=0"));
    }
}
