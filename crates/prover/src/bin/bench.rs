use native::{Digest, Envelope, Op, Statement};
use sha2::{Digest as _, Sha256};
use std::process::Command;
use verifier::Rate;

const TAU: u64 = 1_800_000_000;

fn hash(parts: &[&[u8]]) -> Digest {
    let mut sha = Sha256::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize().into()
}

fn data(i: usize, tag: u8) -> Digest {
    hash(&[&[tag], &(i as u64).to_be_bytes()])
}

fn right(mut key: Digest, depth: u8) -> Digest {
    key[usize::from(depth / 8)] |= 128 >> (depth % 8);
    key
}

fn node(depth: u8, key: &Digest, left: Digest, right: Digest) -> Digest {
    hash(&[&[1, depth], key, &left, &right])
}

struct Builder {
    leaves: usize,
    siblings: usize,
    opened: usize,
    envelope: Envelope,
}

impl Builder {
    fn build(&mut self, lo: usize, hi: usize, depth: u8, prefix: Digest) -> (Digest, Digest) {
        if hi - lo > 1 {
            let mid = (lo + hi) / 2;
            let (a, b) = self.build(lo, mid, depth + 1, prefix);
            let (c, d) = self.build(mid, hi, depth + 1, right(prefix, depth));
            self.envelope.ops.push(Op::N(depth));
            return (node(depth, &prefix, a, c), node(depth, &prefix, b, d));
        }
        let start = lo * self.siblings / self.leaves;
        let end = hi * self.siblings / self.leaves;
        let mut key = prefix;
        let mut chain = Vec::new();
        for ordinal in start..end {
            let d = depth + (ordinal - start) as u8;
            let sibling = data(ordinal, 0);
            let on_left = ordinal % 2 == 0;
            chain.push((d, key, sibling, on_left));
            if on_left {
                self.envelope.ops.push(Op::S(sibling));
                key = right(key, d);
            }
        }
        let d = depth + (end - start) as u8;
        let tx = data(lo, 1);
        let value = hash(&[
            &[0x82, 0x58, 0x20],
            &tx,
            &[0x1a],
            &(TAU as u32).to_be_bytes(),
        ]);
        let leaf = hash(&[&[0], &key, &value]);
        self.envelope.batch.push((key, tx.to_vec()));
        self.envelope.ops.push(Op::L);
        let region = right(key, d);
        let mut old = if lo < self.opened {
            let left = data(lo, 2);
            let right = data(lo, 3);
            self.envelope.ops.push(Op::O {
                depth: d + 1,
                region,
                left,
                right,
            });
            node(d + 1, &region, left, right)
        } else {
            let value = data(lo, 4);
            self.envelope.ops.push(Op::OL {
                key: region,
                value: value.to_vec(),
            });
            hash(&[&[0], &region, &value])
        };
        let mut new = node(d, &key, leaf, old);
        self.envelope.ops.push(Op::N(d));
        for (d, region, sibling, on_left) in chain.into_iter().rev() {
            if on_left {
                old = node(d, &region, sibling, old);
                new = node(d, &region, sibling, new);
            } else {
                self.envelope.ops.push(Op::S(sibling));
                old = node(d, &region, old, sibling);
                new = node(d, &region, new, sibling);
            }
            self.envelope.ops.push(Op::N(d));
        }
        (old, new)
    }
}

fn run(leaves: usize, old_millions: usize, rate: Rate) -> Result<String, String> {
    let (siblings, opened) = match (leaves, old_millions) {
        (250, 1) => (2600, 70),
        (250, 100) => (4260, 70),
        (1000, 1) => (8400, 280),
        (1000, 100) => (15050, 280),
        _ => return Err("unknown workload".into()),
    };
    let mut builder = Builder {
        leaves,
        siblings,
        opened,
        envelope: Envelope {
            batch: vec![],
            ops: vec![],
        },
    };
    let (old, new) = builder.build(0, leaves, 0, [0; 32]);
    let statement = Statement {
        old: Some(old),
        new: Some(new),
        tau: TAU,
        n: leaves as u32,
    };
    let output =
        prover::prove(&builder.envelope, statement, rate, None).map_err(|e| format!("{e:?}"))?;
    let shape = output.shape.ok_or("empty proof")?;
    Ok(format!(
        "rate=1/{} leaves={leaves} old_millions={old_millions} height={} hashes={} cells={} check_rows_ms={:.3} fill_ms={:.3} prove_ms={:.3} self_verify_ms={:.3} bytes={}",
        1 << (rate as u8),
        shape.height(),
        shape.hashes(),
        shape.cells(),
        output.check_rows.as_secs_f64() * 1000.,
        output.filling.as_secs_f64() * 1000.,
        output.proving.as_secs_f64() * 1000.,
        output.verifying.as_secs_f64() * 1000.,
        output.bytes.len()
    ))
}

fn parse_rate(value: &str) -> Result<Rate, String> {
    match value {
        "1/2" => Ok(Rate::Half),
        "1/4" => Ok(Rate::Quarter),
        "1/8" => Ok(Rate::Eighth),
        _ => Err("expected rate 1/2, 1/4 or 1/8".into()),
    }
}

fn proc_peak() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmHWM:"))?;
    line.split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)
}

fn measure(leaves: usize, old: usize, rate: Rate) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = [
        "--worker".to_owned(),
        leaves.to_string(),
        old.to_string(),
        format!("1/{}", 1 << (rate as u8)),
    ];
    let mut time = Command::new("/usr/bin/time");
    if cfg!(target_os = "macos") {
        time.arg("-l");
    } else {
        time.args(["-f", "%M"]);
    }
    let output = match time.arg(&executable).args(&args).output() {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && cfg!(target_os = "macos") => {
            // Darwin reports ru_maxrss in bytes. Use the same child resource
            // counter through Python when the system time utility is absent.
            let status = Command::new("python3")
                .args(["-c", "import resource, subprocess, sys\nrow = subprocess.check_output(sys.argv[1:], text=True).strip()\nprint(row, 'peak_bytes=' + str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))"])
                .arg(&executable)
                .args(&args)
                .status()
                .map_err(|e| e.to_string())?;
            return if status.success() {
                Ok(())
            } else {
                Err(format!("worker failed: {status}"))
            };
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Minimal Linux installations expose the worker's peak through procfs.
            let status = Command::new(&executable)
                .args(&args)
                .arg("--proc-peak")
                .status()
                .map_err(|e| e.to_string())?;
            return if status.success() {
                Ok(())
            } else {
                Err(format!("worker failed: {status}"))
            };
        }
        Err(e) => return Err(e.to_string()),
    };
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(stderr.into_owned());
    }
    let rss = if cfg!(target_os = "macos") {
        stderr
            .lines()
            .find(|line| line.contains("maximum resident set size"))
            .and_then(|line| line.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
    } else {
        stderr.trim().parse::<u64>().ok().map(|n| n * 1024)
    };
    println!(
        "{} peak_bytes={}",
        String::from_utf8_lossy(&output.stdout).trim(),
        rss.ok_or("peak RSS unavailable")?
    );
    Ok(())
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
        if rest == ["--proc-peak"] {
            println!(
                "{row} peak_bytes={}",
                proc_peak().ok_or("peak RSS unavailable")?
            );
        } else {
            println!("{row}");
        }
        return Ok(());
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
            measure(leaves, old, rate)?;
        }
    }
    Ok(())
}
