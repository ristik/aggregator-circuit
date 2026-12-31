use serde::{Deserialize, Serialize};

pub fn uniform_id(index: u64, bits: u32) -> Vec<u8> {
    let prefix = (index << (8 - bits)) as u8;
    if bits == 8 {
        vec![prefix, 128]
    } else {
        vec![prefix | (128 >> bits)]
    }
}

#[derive(Serialize, Deserialize)]
pub struct Block {
    pub position: u64,
    pub index: u64,
    pub time: u64,
    pub previous: String,
    pub root: String,
    pub certificate: String,
    pub leaves: Vec<(String, String)>,
    #[serde(default)]
    pub synthetic: bool,
    #[serde(default)]
    pub shard: String,
    #[serde(default)]
    pub shards: u64,
}
