//! What a verifier reads beside a checkpoint: the genesis file, a raw certificate and the JSON
//! file with its path.
use crate::{
    Digest, Entry, Genesis, NetworkPath, NetworkState, Path, Shard, State, certificate_root,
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

impl Proof {
    /// Check all that does not depend on a certificate: the genesis, the shard state against the
    /// verified network state, and the entries against the list of that state.
    pub fn verify(&self, genesis: Digest, network: NetworkState) -> Result<VerifiedPath, String> {
        let invalid = |reason: &str| format!("invalid path: {reason}");
        if self.version != 1 {
            return Err(invalid("unsupported version"));
        }
        let g = genesis_for(&self.genesis).map_err(|e| invalid(&e))?;
        if g.digest() != genesis {
            return Err(invalid("another genesis"));
        }
        let state = hex::decode(&self.state).map_err(|_| invalid("state is not hex"))?;
        let state = State::decode(&state).map_err(|_| invalid("not a shard state"))?;
        let start = g.start(state.shard).map_err(|_| invalid("no such shard"))?;
        let siblings = hashes(&self.network).map_err(|e| invalid(&e))?;
        if g.shards().len() as u64 != network.shards
            || !(NetworkPath { siblings }).check(&state, &network)
        {
            return Err(invalid("the shard state is not in the checkpoint"));
        }
        let entry = |witness: &Witness| {
            let (entry, path) = witness.decode().map_err(|e| invalid(&e))?;
            if entry.shard != state.shard || !path.check(&entry, state.count, state.digest) {
                return Err(invalid("an entry is not in the history"));
            }
            Ok((entry, path.index))
        };
        let preceding = self.preceding.as_ref().map(entry).transpose()?;
        let next = self.next.as_ref().map(entry).transpose()?;
        let shown = match (preceding, next) {
            (None, None) => Shown::Nothing,
            (Some((entry, index)), None) => Shown::Change {
                entry,
                first: index == 0,
            },
            (None, Some((next, 0))) => Shown::Interval {
                after: start.round,
                before: next.round,
                root: start.root,
                first: true,
            },
            (Some((entry, i)), Some((next, j))) if i.checked_add(1) == Some(j) => Shown::Interval {
                after: entry.round,
                before: next.round,
                root: entry.root,
                first: false,
            },
            _ => return Err(invalid("the entries do not enclose an interval")),
        };
        Ok(VerifiedPath {
            genesis: g,
            state,
            shown,
        })
    }
}

/// What the entries of a path show about the rounds of a shard. `first`: no change is earlier.
enum Shown {
    Nothing,
    Change {
        entry: Entry,
        first: bool,
    },
    /// No change between two rounds, both excluded, and the root there.
    Interval {
        after: u64,
        before: u64,
        root: Digest,
        first: bool,
    },
}

/// A path that belongs to a verified network state.
pub struct VerifiedPath {
    genesis: Genesis,
    state: State,
    shown: Shown,
}

/// What a verified history says about a certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// The certificate is a change in the history.
    Matched,
    /// It left the root unchanged, and the history has this root and no change there.
    Unchanged,
    /// Its round is after the last change of the shard.
    Pending,
    /// The history says something else about its round.
    Conflict,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::Unchanged => "unchanged interval",
            Self::Pending => "pending",
            Self::Conflict => "conflict",
        }
    }
}

impl VerifiedPath {
    /// Read a raw certificate of the network and partition of the genesis and compare it.
    pub fn check_certificate(&self, data: &[u8]) -> Result<Outcome, String> {
        let identity = (self.genesis.network, self.genesis.partition);
        let read = |initial| Ok::<_, String>(certificate(data, Some(identity), initial, None)?.0);
        let outcome = self.compare(&read(true)?)?;
        // Only the initial record and its repeats may have a null or empty root. They cannot be
        // later than the first change, whatever entries the path has. Before it, the list does
        // not prove which empty records came first.
        let initial = match (outcome, &self.shown) {
            (Outcome::Pending, _) => self.state.count == 0,
            (_, Shown::Change { first, .. } | Shown::Interval { first, .. }) => *first,
            (_, Shown::Nothing) => false,
        };
        if !initial {
            read(false)?;
        }
        Ok(outcome)
    }

    /// Compare the fields of a certificate that the history covers. An error is a refusal and
    /// says nothing about the certificate's place in the history.
    pub fn compare(&self, certificate: &Entry) -> Result<Outcome, String> {
        if self.genesis.start(certificate.shard).is_err() {
            return Err("wrong certificate shard".into());
        }
        if certificate.round == 0 {
            return Err("the history starts after round 0".into());
        }
        if certificate.shard != self.state.shard {
            return Err("invalid path: of another shard".into());
        }
        if certificate.round > self.state.round {
            return Ok(Outcome::Pending);
        }
        let (agrees, outcome) = match &self.shown {
            Shown::Change { entry, .. } if entry.round == certificate.round => {
                (entry == certificate, Outcome::Matched)
            }
            Shown::Interval {
                after,
                before,
                root,
                ..
            } if *after < certificate.round && certificate.round < *before => (
                certificate.previous == *root && certificate.root == *root,
                Outcome::Unchanged,
            ),
            _ => return Err("invalid path: nothing about the round of the certificate".into()),
        };
        Ok(if agrees { outcome } else { Outcome::Conflict })
    }
}
