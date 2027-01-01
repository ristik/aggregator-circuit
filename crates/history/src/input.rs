//! What a verifier reads beside a checkpoint: the genesis file, a raw certificate and the JSON
//! file with its path.
use crate::{
    Coverage, Digest, Entry, Genesis, NetworkPath, NetworkState, Path, Shard, State,
    certificate_root,
};
use alloc::{borrow::ToOwned, format, string::String, string::ToString, vec::Vec};
use ciborium::value::Value;
use serde::{Deserialize, Serialize};

pub fn digest(s: &str) -> Result<Digest, String> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(s, &mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn tagged(value: &Value, tag: u64, len: usize) -> Result<&[Value], String> {
    if let Value::Tag(t, inner) = value
        && *t == tag
        && let Value::Array(fields) = inner.as_ref()
        && fields.len() == len
        && fields[0].as_integer() == Some(1.into())
    {
        return Ok(fields);
    }
    Err(format!("invalid certificate tag {tag}"))
}

fn number(value: &Value) -> Result<u64, String> {
    value
        .as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .ok_or_else(|| "invalid certificate integer".into())
}

fn bytes(value: &Value) -> Result<&[u8], String> {
    value
        .as_bytes()
        .map(Vec::as_slice)
        .ok_or_else(|| "invalid certificate bytes".into())
}

pub fn certificate(
    data: &[u8],
    identity: Option<(u16, u32)>,
    initial: bool,
    stub: Option<Digest>,
) -> Result<(Entry, Value), String> {
    let mut input = data;
    let uc: Value = ciborium::from_reader(&mut input).map_err(|e| e.to_string())?;
    if !input.is_empty() {
        return Err("trailing certificate data".into());
    }
    let uc = tagged(&uc, 39001, 7)?;
    let ir = tagged(&uc[1], 39002, 10)?;
    if let Some((network, partition)) = identity {
        let seal = tagged(&uc[6], 39005, 8)?;
        let tree = tagged(&uc[5], 39004, 3)?;
        if number(&seal[1])? != u64::from(network) {
            return Err("wrong certificate network".into());
        }
        if number(&tree[1])? != u64::from(partition) {
            return Err("wrong certificate partition".into());
        }
    }
    let shard =
        Shard::from_bytes(bytes(&tagged(&uc[4], 39003, 3)?[1])?).map_err(|_| "invalid shard")?;
    let field = |v: &Value| {
        let raw = if v.is_null() { None } else { Some(bytes(v)?) };
        certificate_root(raw, initial).map_err(|_| "invalid certificate root".to_owned())
    };
    let previous = if ir[3].is_null()
        && uc[5].is_null()
        && uc[2].is_null()
        && let Some(stored) = stub
    {
        stored
    } else {
        field(&ir[3])?
    };
    let root = field(&ir[4])?;
    let round = number(&ir[1])?;
    let time = number(&ir[6])?;
    Ok((
        Entry {
            shard,
            round,
            previous,
            root,
            time,
        },
        uc[1].clone(),
    ))
}

pub type Start = (u16, u32, Digest, u64, Vec<Vec<u8>>);

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisFile {
    network: u16,
    partition: u32,
    trust_base: String,
    time: u64,
    shards: Vec<String>,
}

pub fn genesis_for(start: &Start) -> Result<Genesis, String> {
    let (network, partition, trust, time, ids) = start;
    let shards = ids
        .iter()
        .map(|id| Shard::from_bytes(id).map_err(|_| "invalid shard".to_owned()))
        .collect::<Result<Vec<_>, _>>()?;
    Genesis::new(*network, *partition, *trust, &shards, 0, *time, [0; 32])
        .map_err(|_| "invalid genesis shard scheme".into())
}

pub fn parse_start(file: &[u8]) -> Result<Start, String> {
    let data: GenesisFile = serde_json::from_slice(file).map_err(|e| format!("genesis: {e}"))?;
    let ids = data
        .shards
        .iter()
        .map(|s| hex::decode(s).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let start = (
        data.network,
        data.partition,
        digest(&data.trust_base)?,
        data.time,
        ids,
    );
    genesis_for(&start)?;
    Ok(start)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub entry: String,
    pub index: u64,
    pub siblings: Vec<String>,
    pub other_peaks: Vec<String>,
}

impl Witness {
    pub fn new(entry: &Entry, path: Path) -> Self {
        Self {
            entry: hex::encode(entry.encode()),
            index: path.index,
            siblings: path.siblings.iter().map(hex::encode).collect(),
            other_peaks: path.other_peaks.iter().map(hex::encode).collect(),
        }
    }

    fn decode(&self) -> Result<(Entry, Path), String> {
        let entry = Entry::decode(&hex::decode(&self.entry).map_err(|_| "invalid entry hex")?)
            .map_err(|_| "invalid entry")?;
        let path = Path {
            index: self.index,
            siblings: hashes(&self.siblings)?,
            other_peaks: hashes(&self.other_peaks)?,
        };
        Ok((entry, path))
    }
}

fn hashes(values: &[String]) -> Result<Vec<Digest>, String> {
    values.iter().map(|s| digest(s)).collect()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub version: u8,
    pub genesis: Start,
    pub state: String,
    pub network: Vec<String>,
    pub preceding: Option<Witness>,
    pub next: Option<Witness>,
}

impl Coverage {
    pub fn name(self) -> &'static str {
        match self {
            Self::Changed => "matched",
            Self::Empty => "unchanged interval",
            Self::Pending => "pending",
            Self::NotOnChain => "not on chain",
        }
    }
}

impl Proof {
    /// Whether the certificate may have the null or empty root of an initial record: the list
    /// proves the first change, not which empty records preceded it. The wallet authenticates
    /// the certificate and its original encoding.
    fn initial(&self) -> bool {
        self.preceding.as_ref().is_none_or(|w| w.index == 0)
    }

    /// Read a raw certificate of the network and partition of this path and check it.
    pub fn check_certificate(
        &self,
        data: &[u8],
        genesis: Digest,
        network: NetworkState,
    ) -> Result<Coverage, String> {
        self.check(genesis, network, || {
            let identity = (self.genesis.0, self.genesis.1);
            Ok(certificate(data, Some(identity), self.initial(), None)?.0)
        })
    }

    /// Check the entry that `read` returns against a verified network state. `read` is called
    /// once the genesis of the path is known to be the given one.
    pub fn check(
        &self,
        genesis: Digest,
        network: NetworkState,
        read: impl FnOnce() -> Result<Entry, String>,
    ) -> Result<Coverage, String> {
        if self.version != 1 {
            return Err("unsupported path version".into());
        }
        let g = genesis_for(&self.genesis)?;
        if g.digest() != genesis {
            return Err("wrong genesis digest".into());
        }
        let state = State::decode(&hex::decode(&self.state).map_err(|_| "invalid state hex")?)
            .map_err(|_| "invalid shard state")?;
        if g.shards().len() as u64 != network.shards || !g.shards().contains(&state.shard) {
            return Err("shard scheme disagrees with genesis".into());
        }
        let preceding = self.preceding.as_ref().map(Witness::decode).transpose()?;
        let next = self.next.as_ref().map(Witness::decode).transpose()?;
        let entry = read()?;
        if entry.shard != state.shard {
            return Err("wrong certificate shard".into());
        }
        let path = NetworkPath {
            siblings: hashes(&self.network)?,
        };
        let coverage = path.check_certificate(
            &network,
            &state,
            &entry,
            preceding.as_ref().map(|(entry, path)| (entry, path)),
            next.as_ref().map(|(entry, path)| (entry, path)),
        );
        match coverage {
            Coverage::NotOnChain => Err("certificate or path does not match the checkpoint".into()),
            _ => Ok(coverage),
        }
    }
}
