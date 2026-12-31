use std::{env, fs, path::PathBuf};

fn main() {
    let path = "../../testdata/integration.json";
    println!("cargo:rerun-if-changed={path}");
    let vector: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let proof = hex::decode(vector["proof"].as_str().unwrap()).unwrap();
    let root = hex::decode(vector["new"].as_str().unwrap()).unwrap();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out.join("known.proof"), proof).unwrap();
    fs::write(out.join("known.root"), root).unwrap();
    assert!(vector["old"].is_null());
    assert_eq!(vector["n"], 1);
    assert_eq!(vector["tau"], 1_800_000_000);
}
