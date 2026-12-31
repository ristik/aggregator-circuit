use std::process::Command;
use verifier::Rate;

pub fn summary(output: &prover::Output, rate: Rate, leaves: usize, workload: &str) -> String {
    let (height, hashes, cells) = output.shape.map_or((0, 0, 0), |shape| {
        (shape.height(), shape.hashes(), shape.cells())
    });
    format!(
        "rate=1/{} leaves={leaves} {workload} height={} hashes={} cells={} check_rows_ms={:.3} fill_ms={:.3} prove_ms={:.3} self_verify_ms={:.3} bytes={}",
        1 << (rate as u8),
        height,
        hashes,
        cells,
        output.check_rows.as_secs_f64() * 1000.,
        output.filling.as_secs_f64() * 1000.,
        output.proving.as_secs_f64() * 1000.,
        output.verifying.as_secs_f64() * 1000.,
        output.bytes.len()
    )
}

pub fn parse_rate(value: &str) -> Result<Rate, String> {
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

pub fn measure(args: &[String]) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut time = Command::new("/usr/bin/time");
    if cfg!(target_os = "macos") {
        time.arg("-l");
    } else {
        time.args(["-f", "%M"]);
    }
    let output = match time.arg(&executable).args(args).output() {
        Ok(output) => output,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && cfg!(target_os = "macos") => {
            // Darwin reports ru_maxrss in bytes. Use the same child resource
            // counter through Python when the system time utility is absent.
            let status = Command::new("python3")
                .args(["-c", "import resource, subprocess, sys\nrow = subprocess.check_output(sys.argv[1:], text=True).strip()\nprint(row, 'peak_bytes=' + str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))"])
                .arg(&executable)
                .args(args)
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
                .args(args)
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

pub fn print_worker(row: &str, proc: bool) -> Result<(), String> {
    if proc {
        println!(
            "{row} peak_bytes={}",
            proc_peak().ok_or("peak RSS unavailable")?
        );
    } else {
        println!("{row}");
    }
    Ok(())
}
