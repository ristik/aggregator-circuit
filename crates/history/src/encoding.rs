use crate::{Digest, Entry, Error, State};
use sha2::{Digest as _, Sha256};

pub const ENTRY_BYTES: usize = 113;
pub const STATE_BYTES: usize = 121;

/// The certificate's MSB-first bit string, including its end marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shard([u8; 33]);

impl Shard {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 33
            || bytes.last().is_none_or(|&b| b == 0)
            || (bytes.len() == 33 && bytes[32] != 0x80)
        {
            return Err(Error::Encoding);
        }
        let mut padded = [0; 33];
        padded[..bytes.len()].copy_from_slice(bytes);
        Ok(Self(padded))
    }

    fn decode(bytes: [u8; 33]) -> Result<Self, Error> {
        let end = bytes.iter().rposition(|&b| b != 0).ok_or(Error::Encoding)?;
        Self::from_bytes(&bytes[..=end])
    }
}

fn read<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (value, rest) = input.split_first_chunk().ok_or(Error::Encoding)?;
    *input = rest;
    Ok(*value)
}

impl Entry {
    pub fn encode(&self) -> [u8; ENTRY_BYTES] {
        let mut bytes = [0; ENTRY_BYTES];
        bytes[..33].copy_from_slice(&self.shard.0);
        bytes[33..41].copy_from_slice(&self.round.to_be_bytes());
        bytes[41..73].copy_from_slice(&self.previous);
        bytes[73..105].copy_from_slice(&self.root);
        bytes[105..].copy_from_slice(&self.time.to_be_bytes());
        bytes
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != ENTRY_BYTES {
            return Err(Error::Encoding);
        }
        Ok(Self {
            shard: Shard::decode(read(&mut bytes)?)?,
            round: u64::from_be_bytes(read(&mut bytes)?),
            previous: read(&mut bytes)?,
            root: read(&mut bytes)?,
            time: u64::from_be_bytes(read(&mut bytes)?),
        })
    }

    pub fn digest(&self) -> Digest {
        hash(&[&[0], &self.encode()])
    }
}

impl State {
    pub fn encode(&self) -> [u8; STATE_BYTES] {
        let mut bytes = [0; STATE_BYTES];
        bytes[..33].copy_from_slice(&self.shard.0);
        bytes[33..41].copy_from_slice(&self.count.to_be_bytes());
        bytes[41..49].copy_from_slice(&self.round.to_be_bytes());
        bytes[49..81].copy_from_slice(&self.root);
        bytes[81..89].copy_from_slice(&self.leaves.to_be_bytes());
        bytes[89..].copy_from_slice(&self.digest);
        bytes
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != STATE_BYTES {
            return Err(Error::Encoding);
        }
        Ok(Self {
            shard: Shard::decode(read(&mut bytes)?)?,
            count: u64::from_be_bytes(read(&mut bytes)?),
            round: u64::from_be_bytes(read(&mut bytes)?),
            root: read(&mut bytes)?,
            leaves: u64::from_be_bytes(read(&mut bytes)?),
            digest: read(&mut bytes)?,
        })
    }
}

pub fn genesis(network: u16, partition: u32, trust_base: Digest, shards: &[Shard]) -> Digest {
    let mut h = Sha256::new();
    h.update(b"aggregator-history-v1\0");
    h.update(network.to_be_bytes());
    h.update(partition.to_be_bytes());
    h.update(trust_base);
    h.update((shards.len() as u64).to_be_bytes());
    for shard in shards {
        h.update(shard.0);
    }
    h.finalize().into()
}

pub(crate) fn hash(parts: &[&[u8]]) -> Digest {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

pub(crate) fn parent(left: &Digest, right: &Digest) -> Digest {
    hash(&[&[1], left, right])
}

pub(crate) fn commitment(count: u64, peaks: &[Digest]) -> Digest {
    let mut h = Sha256::new();
    h.update([2]);
    h.update(count.to_be_bytes());
    for peak in peaks {
        h.update(peak);
    }
    h.finalize().into()
}
