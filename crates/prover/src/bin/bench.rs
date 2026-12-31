mod support;
use support::{Mode, measure, parse_rate, print_worker, run_prover};
use verifier::Rate;

fn run(leaves: usize, old_millions: usize, rate: Rate, mode: Mode) -> Result<String, String> {
    let (envelope, statement) = prover::workload(leaves, old_millions)?;
    run_prover(
        &envelope,
        statement,
        rate,
        mode,
        &format!("old_millions={old_millions}"),
    )
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1).collect::<Vec<_>>();
    let mode = Mode::parse(&mut args)?;
    if let [worker, leaves, old, rate, rest @ ..] = args.as_slice()
        && worker == "--worker"
        && (rest.is_empty() || rest == ["--proc-peak"])
    {
        let row = run(
            leaves.parse().map_err(|_| "leaves")?,
            old.parse().map_err(|_| "old millions")?,
            parse_rate(rate)?,
            mode,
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
        _ => {
            return Err(
                "usage: bench [--mixed[=N]] [--rate 1/2|1/4|1/8] [leaves old_millions]".into(),
            );
        }
    };
    // A separate process per measurement gives an independent peak RSS.
    for (leaves, old) in cases {
        for _ in 0..2 {
            measure(
                vec![
                    "--worker".into(),
                    leaves.to_string(),
                    old.to_string(),
                    format!("1/{}", 1 << (rate as u8)),
                ],
                mode,
            )?;
        }
    }
    Ok(())
}
