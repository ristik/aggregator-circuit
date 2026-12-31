//! One-thread measurements and a deterministic, bounded ABI exercise.
#[path = "../../prover/tests/support/genesis.rs"]
mod fixtures;

use native::{Envelope, Statement};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use verifier::Rate;
use verifier_c::{rsmt_verify_v1, rsmt_warm_v1};

struct Sample {
    bytes: Vec<u8>,
    statement: Statement,
}

impl Sample {
    fn verify(&self, len: usize) -> u32 {
        let s = self.statement;
        let old = s.old.unwrap_or_default();
        let new = s.new.unwrap();
        // Both roots and the requested prefix of the proof live through the call.
        unsafe {
            rsmt_verify_v1(
                self.bytes.as_ptr(),
                len as u64,
                old.as_ptr(),
                new.as_ptr(),
                u8::from(s.old.is_none()),
                s.tau,
                u64::from(s.n),
            )
        }
    }
}

fn samples(exercise: bool) -> Vec<Sample> {
    let start = Instant::now();
    assert_eq!(rsmt_warm_v1(), 0);
    println!("warm_ms={:.3}", start.elapsed().as_secs_f64() * 1000.);
    let mut inputs: Vec<(Envelope, Statement)> = if exercise {
        [1, 7, 13, 19].into_iter().map(fixtures::genesis).collect()
    } else {
        Vec::new()
    };
    inputs.push(prover::workload(250, 1).unwrap());
    if !exercise {
        inputs.push(prover::workload(250, 100).unwrap());
        inputs.push(prover::workload(1000, 1).unwrap());
    }
    inputs
        .into_iter()
        .map(|(envelope, statement)| {
            let proof = prover::prove(&envelope, statement, Rate::Quarter, None).unwrap();
            let shape = proof.shape.unwrap();
            let sample = Sample {
                bytes: proof.bytes,
                statement,
            };
            assert_eq!(sample.verify(sample.bytes.len()), 0);
            println!(
                "height={} hashes={} bytes={} prove_ms={:.3} self_verify_ms={:.3}",
                shape.height(),
                shape.hashes(),
                sample.bytes.len(),
                proof.proving.as_secs_f64() * 1000.,
                proof.verifying.as_secs_f64() * 1000.
            );
            sample
        })
        .collect()
}

fn measure(samples: &[Sample]) {
    for s in samples {
        let mut times = Vec::new();
        for _ in 0..50 {
            let start = Instant::now();
            assert_eq!(s.verify(s.bytes.len()), 0);
            times.push(start.elapsed().as_secs_f64() * 1000.);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "bytes={} calls=50 min_ms={:.3} median_ms={:.3} max_ms={:.3}",
            s.bytes.len(),
            times[0],
            (times[24] + times[25]) / 2.,
            times[49]
        );
    }
}

fn exercise(mut samples: Vec<Sample>, duration: Duration) {
    static PANICS: AtomicUsize = AtomicUsize::new(0);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        PANICS.fetch_add(1, Ordering::Relaxed);
        hook(info);
    }));
    const SEED: u64 = 42;
    let mut state = SEED;
    let checkpoint = std::env::temp_dir().join(format!("exercise-{}.case", std::process::id()));
    println!("seed={SEED} checkpoint={}", checkpoint.display());
    let mut counts = [0u64; 6];
    let mut cases = 0usize;
    let start = Instant::now();
    while start.elapsed() < duration {
        let index = cases % samples.len();
        let mode = (cases / samples.len()) % 8;
        let sample = &mut samples[index];
        let size = sample.bytes.len();
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let pos = (state >> 16) as usize % size;
        let at = match mode {
            1 => pos % 32,
            2 => pos % 85,
            3 => 85 + pos % 100,
            4 => size - 1 - pos % 256,
            _ => pos,
        };
        let bit = state >> 61;
        let mask = 1 << bit;
        let case =
            format!("seed={SEED} case={cases} sample={index} mode={mode} position={at} bit={bit}");
        std::fs::write(&checkpoint, &case).unwrap();
        let status = match mode {
            0 => sample.verify(at),
            1 => {
                sample.statement.new.as_mut().unwrap()[at] ^= mask;
                let status = sample.verify(size);
                sample.statement.new.as_mut().unwrap()[at] ^= mask;
                status
            }
            _ => {
                sample.bytes[at] ^= mask;
                let status = sample.verify(size);
                sample.bytes[at] ^= mask;
                status
            }
        };
        assert!((1..=4).contains(&status), "{case} status={status}");
        assert_eq!(PANICS.load(Ordering::Relaxed), 0, "{case}");
        counts[status as usize] += 1;
        cases += 1;
    }
    let panics = PANICS.load(Ordering::Relaxed);
    println!(
        "elapsed_s={:.3} cases={cases} statuses={counts:?} panics={panics}",
        start.elapsed().as_secs_f64()
    );
    assert_eq!(panics, 0);
    for s in samples {
        assert_eq!(s.verify(s.bytes.len()), 0);
    }
    if cases > 0 {
        std::fs::remove_file(checkpoint).unwrap();
    }
}

fn main() {
    match std::env::args().nth(1) {
        None => measure(&samples(false)),
        Some(seconds) => exercise(samples(true), Duration::from_secs(seconds.parse().unwrap())),
    }
}
