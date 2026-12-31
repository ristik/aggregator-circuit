#![deny(unsafe_op_in_unsafe_fn)]

use native::{Digest, Statement};
use std::panic::catch_unwind;
use verifier::{Error, Rate, Setup, Shape};

const ABI: u32 = 1;
const VALID: u32 = 0;
const STATEMENT: u32 = 1;
const PROFILE: u32 = 2;
const ENCODING: u32 = 3;
const PROOF: u32 = 4;
const INTERNAL: u32 = 5;
const MAX_PROOF: u64 = 2 * 1024 * 1024;
const KNOWN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/known.proof"));
const ROOT: Digest = *include_bytes!(concat!(env!("OUT_DIR"), "/known.root"));

fn guarded(call: impl FnOnce() -> u32 + std::panic::UnwindSafe) -> u32 {
    catch_unwind(call).unwrap_or(INTERNAL)
}

#[unsafe(no_mangle)]
pub extern "C" fn rsmt_abi_version() -> u32 {
    guarded(|| ABI)
}

#[unsafe(no_mangle)]
pub extern "C" fn rsmt_warm_v1() -> u32 {
    guarded(|| {
        for h in 9..=22 {
            for k in 1..=4 {
                if Shape::new(Rate::Quarter, h, k)
                    .and_then(Setup::cached)
                    .is_err()
                {
                    return INTERNAL;
                }
            }
        }
        let statement = Statement {
            old: None,
            new: Some(ROOT),
            tau: 1_800_000_000,
            n: 1,
        };
        if verifier::verify(KNOWN, statement, Rate::Quarter).is_err() {
            return INTERNAL;
        }
        let mut changed = KNOWN.to_vec();
        changed[86] ^= 1;
        if verifier::verify(&changed, statement, Rate::Quarter) != Err(Error::InvalidProof) {
            return INTERNAL;
        }
        VALID
    })
}

fn status(result: Result<(), Error>) -> u32 {
    match result {
        Ok(()) => VALID,
        Err(Error::Statement) => STATEMENT,
        Err(Error::Profile) => PROFILE,
        Err(Error::Encoding) => ENCODING,
        Err(Error::InvalidProof) => PROOF,
        Err(Error::Layout | Error::Internal) => INTERNAL,
    }
}

/// # Safety
/// Non-null root pointers must be readable for 32 bytes. A non-null proof
/// must be readable for the stated length when within the limit. The caller
/// keeps these buffers alive and immutable until the function returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rsmt_verify_v1(
    proof: *const u8,
    proof_len: u64,
    old_root: *const u8,
    new_root: *const u8,
    old_absent: u8,
    tau: u64,
    count: u64,
) -> u32 {
    guarded(|| {
        if old_root.is_null() || new_root.is_null() || old_absent > 1 {
            return STATEMENT;
        }
        if count > native::MAX_LEAVES as u64
            || (count != 0 && !(1 << 16..=u32::MAX as u64).contains(&tau))
        {
            return STATEMENT;
        }
        if proof_len > MAX_PROOF || (proof_len != 0 && proof.is_null()) {
            return ENCODING;
        }
        // The ABI requires both fixed-size buffers even when the old root is absent.
        let old = unsafe { old_root.cast::<Digest>().read() };
        let new = unsafe { new_root.cast::<Digest>().read() };
        if old_absent == 1 && old != [0; 32] {
            return STATEMENT;
        }
        let statement = Statement {
            old: (old_absent == 0).then_some(old),
            new: Some(new),
            tau,
            n: count as u32,
        };
        let bytes = if proof_len == 0 {
            &[][..]
        } else {
            // The limit fits usize and isize on both supported targets.
            unsafe { std::slice::from_raw_parts(proof, proof_len as usize) }
        };
        status(verifier::verify(bytes, statement, Rate::Quarter))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn internal_failure_does_not_latch() {
        assert_eq!(guarded(|| panic!("test unwind")), INTERNAL);
        assert_eq!(status(Err(Error::Internal)), INTERNAL);
        let result = unsafe {
            rsmt_verify_v1(
                KNOWN.as_ptr(),
                KNOWN.len() as u64,
                [0; 32].as_ptr(),
                ROOT.as_ptr(),
                1,
                1_800_000_000,
                1,
            )
        };
        assert_eq!(result, VALID);
    }
}
