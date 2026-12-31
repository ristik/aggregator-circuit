use serde::{Deserialize, Serialize};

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
