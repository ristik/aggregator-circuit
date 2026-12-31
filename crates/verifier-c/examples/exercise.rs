//! One-thread measurements and a deterministic, bounded ABI exercise.
use native::Statement;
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

fn samples() -> Vec<Sample> {
    let start = Instant::now();
    assert_eq!(rsmt_warm_v1(), 0);
    println!("warm_ms={:.3}", start.elapsed().as_secs_f64() * 1000.);
    [(250, 1), (250, 100), (1000, 1)]
        .into_iter()
        .map(|(leaves, old)| {
            let (envelope, statement) = prover::workload(leaves, old).unwrap();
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
    std::panic::set_hook(Box::new(|_| {
        PANICS.fetch_add(1, Ordering::Relaxed);
    }));
    let mut state = 42u64;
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
        let status = match mode {
            0 => sample.verify(pos),
            1 => {
                let key = &mut sample.statement.new.as_mut().unwrap()[pos % 32];
                *key ^= 1;
                let status = sample.verify(size);
                sample.statement.new.as_mut().unwrap()[pos % 32] ^= 1;
                status
            }
            mode => {
                let at = match mode {
                    2 => pos % 85,
                    3 => 85 + pos % 100,
                    4 => size - 1 - pos % 256,
                    _ => pos,
                };
                let bit = 1 << (state % 8);
                sample.bytes[at] ^= bit;
                let status = sample.verify(size);
                sample.bytes[at] ^= bit;
                status
            }
        };
        counts[status as usize] += 1;
        cases += 1;
        assert!((1..=4).contains(&status), "case {cases}, status {status}");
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
}

fn main() {
    let samples = samples();
    match std::env::args().nth(1) {
        None => measure(&samples),
        Some(seconds) => exercise(samples, Duration::from_secs(seconds.parse().unwrap())),
    }
}
