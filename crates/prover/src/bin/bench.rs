mod support;
use support::{measure, parse_rate, print_worker, summary};
use verifier::Rate;

fn run(leaves: usize, old_millions: usize, rate: Rate) -> Result<String, String> {
    let (envelope, statement) = prover::workload(leaves, old_millions)?;
    let output = prover::prove(&envelope, statement, rate, None).map_err(|e| format!("{e:?}"))?;
    Ok(summary(
        &output,
        rate,
        leaves,
        &format!("old_millions={old_millions}"),
    ))
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    if let [worker, leaves, old, rate, rest @ ..] = args.as_slice()
        && worker == "--worker"
        && (rest.is_empty() || rest == ["--proc-peak"])
    {
        let row = run(
            leaves.parse().map_err(|_| "leaves")?,
            old.parse().map_err(|_| "old millions")?,
            parse_rate(rate)?,
        )?;
        return print_worker(&row, !rest.is_empty());
    }
    let rate = if let Some(i) = args.iter().position(|arg| arg == "--rate") {
        let rate = parse_rate(args.get(i + 1).ok_or("missing rate")?)?;
        args.drain(i..=i + 1);
        rate
    } else {
        Rate::default()
    };
    let cases = match args.as_slice() {
        [] => vec![(250, 1), (250, 100), (1000, 1), (1000, 100)],
        [leaves, old] => vec![(
            leaves.parse().map_err(|_| "leaves")?,
            old.parse().map_err(|_| "old millions")?,
        )],
        _ => return Err("usage: bench [--rate 1/2|1/4|1/8] [leaves old_millions]".into()),
    };
    // A separate process per measurement gives an independent peak RSS.
    for (leaves, old) in cases {
        for _ in 0..2 {
            measure(&[
                "--worker".into(),
                leaves.to_string(),
                old.to_string(),
                format!("1/{}", 1 << (rate as u8)),
            ])?;
        }
    }
    Ok(())
}
