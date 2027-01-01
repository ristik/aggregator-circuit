//! Rebuild the circuits of the release from this source.
//!
//! `release` compares them with the manifest and its pin. `release candidate <file>` writes
//! their manifest to a file. It becomes the release when somebody puts it in the place of
//! the manifest and its SHA-256 in the place of the pin.

use join::{Profile, Prover, Release, V2_MANIFEST};

fn main() -> Result<(), String> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let manifest = || Prover::new(Profile::V2)?.manifest();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {
            let release = Release::v2()?;
            if manifest()?.encode() != V2_MANIFEST {
                return Err("this source builds other circuits than the manifest".into());
            }
            println!("rebuilt byte for byte: {}", hex::encode(release.id()));
        }
        ["candidate", file] => {
            let manifest = manifest()?;
            std::fs::write(file, manifest.encode()).map_err(|e| e.to_string())?;
            println!("candidate: {}", hex::encode(manifest.id()));
        }
        _ => return Err("usage: release [candidate <file>]".into()),
    }
    Ok(())
}
