#![forbid(unsafe_code)]

mod export;
use export::Block;
use history::Digest;
use rsmt::{SparseMerkleTree, batch_insert, leaf_value};
use sha2::{Digest as _, Sha256};
use std::io::{self, Write};

struct Config {
    seed: u64,
    shards: u64,
    rounds: u64,
    leaves: u64,
    empty: u64,
    repeat: u64,
    jump: u64,
    start: u64,
    mixed: bool,
}

impl Config {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let profile=args.next().ok_or("usage: generate idle|load|burst|mixed [--seed N --shards N --rounds N --leaves N --empty P --repeat P --jump P --start N]")?;
        let (leaves, empty) = match profile.as_str() {
            "idle" => (1, 95),
            "load" => (250, 0),
            "burst" => (1000, 0),
            "mixed" => (250, 25),
            _ => return Err("unknown profile".into()),
        };
        let mut cfg = Self {
            seed: 1,
            shards: 1,
            rounds: 100,
            leaves,
            empty,
            repeat: 5,
            jump: 10,
            start: 0,
            mixed: profile == "mixed",
        };
        while let Some(flag) = args.next() {
            let value = args
                .next()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("invalid {flag}"))?;
            match flag.as_str() {
                "--seed" => cfg.seed = value,
                "--shards" => cfg.shards = value,
                "--rounds" => cfg.rounds = value,
                "--leaves" => {
                    cfg.leaves = value;
                    cfg.mixed = false;
                }
                "--empty" => cfg.empty = value,
                "--repeat" => cfg.repeat = value,
                "--jump" => cfg.jump = value,
                "--start" => cfg.start = value,
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        if !cfg.shards.is_power_of_two()
            || cfg.shards > 256
            || cfg.rounds == 0
            || cfg.leaves == 0
            || cfg.leaves > native::MAX_LEAVES as u64
            || [cfg.empty, cfg.repeat, cfg.jump].iter().any(|&p| p > 100)
        {
            return Err("use 1–256 power-of-two shards, positive rounds and leaves, and percentages from 0 to 100".into());
        }
        Ok(cfg)
    }
}

struct Rng(u64);
impl Rng {
    fn draw(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.0 >> 32) % limit
    }
}

fn sample(seed: u64, shard: u64, index: u64, kind: u8) -> Digest {
    let mut h = Sha256::new();
    h.update([kind]);
    h.update(seed.to_be_bytes());
    h.update(shard.to_be_bytes());
    h.update(index.to_be_bytes());
    h.finalize().into()
}

fn generate(cfg: &Config, mut out: impl Write) -> Result<(), String> {
    let mut rng = Rng(cfg.seed);
    let mut position = 0;
    let bits = cfg.shards.ilog2();
    for shard in 0..cfg.shards {
        let prefix = (shard << (8 - bits)) as u8;
        let id = if bits == 8 {
            vec![prefix, 128]
        } else {
            vec![prefix | (128 >> bits)]
        };
        let mut tree = SparseMerkleTree::new();
        let mut index = 0u64;
        let mut count = 0u64;
        let mut initial = cfg.start;
        let mut rounds = cfg.rounds;
        while initial > 0 || rounds > 0 {
            let setup = initial > 0;
            let n = if setup {
                let n = initial.min(10_000);
                initial -= n;
                n
            } else {
                rounds -= 1;
                if rng.draw(100) < cfg.empty {
                    0
                } else if cfg.mixed {
                    [1, 250, 1000][rng.draw(3) as usize]
                } else {
                    cfg.leaves
                }
            };
            let step = if !setup && rng.draw(100) < cfg.jump {
                2 + rng.draw(7)
            } else {
                1
            };
            index = index.checked_add(step).ok_or("round overflow")?;
            let time = 1_755_000_000u64.checked_add(index).ok_or("time overflow")?;
            let previous = tree.root_hash().unwrap_or_default();
            let mut leaves = Vec::with_capacity(n as usize);
            let mut batch = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let mut key = sample(cfg.seed, shard, count, 0);
                key[0] = prefix | (key[0] & (255u16 >> bits) as u8);
                let tx = sample(cfg.seed, shard, count, 1);
                count = count.checked_add(1).ok_or("leaf count overflow")?;
                batch.push((key, leaf_value(&tx, time).to_vec()));
                leaves.push((hex::encode(key), hex::encode(tx)));
            }
            if batch_insert(&mut tree, &batch)
                .map_err(|e| e.to_string())?
                .len()
                != batch.len()
            {
                return Err("duplicate generated key".into());
            }
            let mut block = Block {
                position,
                index,
                time,
                previous: hex::encode(previous),
                root: hex::encode(tree.root_hash().unwrap_or_default()),
                certificate: String::new(),
                leaves,
                synthetic: true,
                shard: hex::encode(&id),
                shards: cfg.shards,
            };
            let copies = if !setup && rng.draw(100) < cfg.repeat {
                2
            } else {
                1
            };
            for _ in 0..copies {
                block.position = position;
                serde_json::to_writer(&mut out, &block).map_err(|e| e.to_string())?;
                out.write_all(b"\n").map_err(|e| e.to_string())?;
                position += 1;
            }
        }
    }
    out.flush().map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    let cfg = Config::parse(std::env::args().skip(1))?;
    generate(&cfg, io::BufWriter::new(io::stdout().lock()))
}
