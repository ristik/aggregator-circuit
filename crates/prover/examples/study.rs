//! Emit self-verified inputs for the SP1 benchmark and report inclusive
//! Plonky3 phase timings. Multiple paths request consecutive transitions.
use std::{
    collections::BTreeMap,
    env, fs,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tracing::{
    Metadata, Subscriber,
    span::{Attributes, Id},
};
use tracing_subscriber::{
    Layer, Registry,
    layer::{Context, SubscriberExt},
    registry::LookupSpan,
};
use verifier::Rate;

fn phase(name: &str) -> Option<&'static str> {
    Some(match name {
        "coset_lde_batch_with_transform" | "coset_lde_batch_with_blocks" => "lde",
        "build merkle tree" | "build merkle tree over leaf digests" => "merkle",
        "generate lookup permutation" => "lookup",
        "compute quotient polynomial" => "quotient",
        "compute opened values with Lagrange interpolation" => "interpolate",
        "reduce matrix quotient" => "reduce",
        "FRI prover" => "fri",
        "grind for proof-of-work witness" => "grind",
        _ => return None,
    })
}

type Timings = BTreeMap<&'static str, Vec<(Instant, Instant)>>;
#[derive(Clone, Default)]
struct Profile(Arc<Mutex<Timings>>);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Profile {
    fn enabled(&self, meta: &Metadata<'_>, _: Context<'_, S>) -> bool {
        meta.is_span() && phase(meta.name()).is_some()
    }
    fn on_new_span(&self, _: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        ctx.span(id)
            .unwrap()
            .extensions_mut()
            .insert(Instant::now());
    }
    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let end = Instant::now();
        let span = ctx.span(&id).unwrap();
        let start = *span.extensions().get::<Instant>().unwrap();
        let name = phase(span.name()).unwrap();
        self.0
            .lock()
            .unwrap()
            .entry(name)
            .or_default()
            .push((start, end));
    }
}

// Merge overlapping worker spans within each category. Different categories
// may still overlap, in particular during fused transforms and commitments.
fn union_ms(spans: &mut [(Instant, Instant)]) -> f64 {
    spans.sort_unstable();
    let mut through = spans[0].0;
    let mut elapsed = Duration::ZERO;
    for &(start, end) in spans.iter() {
        elapsed += end.saturating_duration_since(through.max(start));
        through = through.max(end);
    }
    elapsed.as_secs_f64() * 1000.
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert!(
        args.len() >= 5,
        "usage: study leaves old_millions 1/2|1/4|1/8 max_hashes path [path ...]"
    );
    let leaves = args[0].parse().unwrap();
    let old_millions = args[1].parse().unwrap();
    let (chain, paths) = if args[4] == "--endpoints" {
        assert_eq!(args.len(), 7, "expected --endpoints rounds output.bin");
        let joint =
            prover::workload_endpoints(leaves, old_millions, args[5].parse().unwrap()).unwrap();
        (vec![joint], &args[6..])
    } else {
        let paths = &args[4..];
        (
            prover::workload_chain(leaves, old_millions, paths.len()).unwrap(),
            paths,
        )
    };
    let rate = match args[2].as_str() {
        "1/2" => Rate::Half,
        "1/4" => Rate::Quarter,
        "1/8" => Rate::Eighth,
        _ => panic!("unsupported rate"),
    };
    let max_hashes = args[3].parse().unwrap();
    let profile = Profile::default();
    tracing::subscriber::set_global_default(Registry::default().with(profile.clone())).unwrap();
    for ((env, statement), path) in chain.into_iter().zip(paths) {
        profile.0.lock().unwrap().clear();
        let start = Instant::now();
        let out = prover::prove_with_hash_limit(&env, statement, rate, None, max_hashes).unwrap();
        let wall = start.elapsed();
        let shape = out.shape.unwrap();
        fs::write(path, &out.bytes).unwrap();
        let mut timings = BTreeMap::new();
        for (&name, spans) in profile.0.lock().unwrap().iter_mut() {
            timings.insert(name, union_ms(spans));
        }
        let ms = |d: Duration| d.as_secs_f64() * 1000.;
        println!(
            "{}",
            serde_json::json!({
                "file": path, "rate": args[2], "n":statement.n, "old_millions": old_millions,
                "height": shape.height(), "k":shape.hashes(), "cells":shape.cells(),
                "bytes":out.bytes.len(), "open_row_bytes":verifier::minimum_bytes(shape),
                "wall_ms":ms(wall), "check_ms":ms(out.check_rows), "fill_ms":ms(out.filling),
                "prove_ms":ms(out.proving), "verify_ms":ms(out.verifying), "spans_ms":timings,
            })
        );
    }
}
