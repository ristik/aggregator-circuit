//! The interface of the WebAssembly file, for `verifier.js`. One instance holds one checkpoint.
//! The caller asks for room for an input and writes the bytes there. `verify_checkpoint` and
//! `check_certificate` read inputs 0 and 1 and return 1, or 0 for a refusal. `output` then has
//! the result or the reason as text. A trap is neither: the instance must not be used again.
#![allow(unsafe_code)] // For the exported names only.

use crate::Checkpoint;
use history::input::{genesis_for, parse_start};
use std::cell::RefCell;

#[derive(Default)]
struct Instance {
    inputs: [Vec<u8>; 2],
    output: String,
    checkpoint: Option<Checkpoint>,
}

thread_local! {
    static INSTANCE: RefCell<Instance> = RefCell::default();
}

fn run(call: impl FnOnce(&mut Instance) -> Result<String, String>) -> u32 {
    INSTANCE.with_borrow_mut(|instance| {
        let result = call(instance);
        let accepted = result.is_ok();
        instance.output = result.unwrap_or_else(|reason| reason);
        accepted.into()
    })
}

#[unsafe(no_mangle)]
extern "C" fn input(index: usize, length: usize) -> *mut u8 {
    INSTANCE.with_borrow_mut(|instance| {
        instance.inputs[index] = vec![0; length];
        instance.inputs[index].as_mut_ptr()
    })
}

#[unsafe(no_mangle)]
extern "C" fn output() -> *const u8 {
    INSTANCE.with_borrow(|instance| instance.output.as_ptr())
}

#[unsafe(no_mangle)]
extern "C" fn output_length() -> usize {
    INSTANCE.with_borrow(|instance| instance.output.len())
}

/// Inputs: genesis file, object. Output: the lines of `Checkpoint`.
#[unsafe(no_mangle)]
extern "C" fn verify_checkpoint() -> u32 {
    run(|instance| {
        let [genesis, object] = &instance.inputs;
        instance.checkpoint = None;
        let genesis = genesis_for(&parse_start(genesis)?)?;
        let checkpoint = crate::verify_checkpoint(&genesis, object)?;
        Ok(instance.checkpoint.insert(checkpoint).to_string())
    })
}

/// Inputs: certificate, path file. Output: the outcome.
#[unsafe(no_mangle)]
extern "C" fn check_certificate() -> u32 {
    run(|instance| {
        let [certificate, path] = &instance.inputs;
        let checkpoint = instance.checkpoint.as_ref().ok_or("no checkpoint")?;
        let coverage = crate::check_certificate(checkpoint, certificate, path)?;
        Ok(coverage.name().into())
    })
}
