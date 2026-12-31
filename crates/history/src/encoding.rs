use crate::{Digest, Entry, Error, Genesis, NetworkState, State};
use sha2::{Digest as _, Sha256};

pub const ENTRY_BYTES: usize = 113;
pub const STATE_BYTES: usize = 129;
pub const NETWORK_BYTES: usize = 40;

/// Convert an IR root field, including CBOR null (None). Only the initial
/// record and its repeats may use null or an empty byte string. A 32-byte
/// zero digest is the empty tree at any point in the wire format.
pub fn certificate_root(field: Option<&[u8]>, initial: bool) -> Result<Digest, Error> {
    match field {
        None | Some([]) if initial => Ok([0; 32]),
        Some(bytes) => bytes.try_into().map_err(|_| Error::Root),
        None => Err(Error::Root),
    }
}

/// The certificate's MSB-first bit string, including its end marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Shard([u8; 33]);

impl Shard {
    /// Return the certificate representation, without the fixed-width padding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..=self.depth() / 8]
    }

    pub(crate) fn depth(self) -> usize {
        let last = self.0.iter().rposition(|&b| b != 0).unwrap();
        8 * last + 7 - self.0[last].trailing_zeros() as usize
    }

    pub(crate) fn bit(self, i: usize) -> bool {
        self.0[i / 8] & (128 >> (i % 8)) != 0
    }

    pub fn contains(self, key: &Digest) -> bool {
        (0..self.depth()).all(|i| self.bit(i) == (key[i / 8] & (128 >> (i % 8)) != 0))
    }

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
        bytes[49..57].copy_from_slice(&self.time.to_be_bytes());
        bytes[57..89].copy_from_slice(&self.root);
        bytes[89..97].copy_from_slice(&self.leaves.to_be_bytes());
        bytes[97..].copy_from_slice(&self.digest);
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
            time: u64::from_be_bytes(read(&mut bytes)?),
            root: read(&mut bytes)?,
            leaves: u64::from_be_bytes(read(&mut bytes)?),
            digest: read(&mut bytes)?,
        })
    }
}

impl NetworkState {
    pub fn encode(&self) -> [u8; NETWORK_BYTES] {
        let mut bytes = [0; NETWORK_BYTES];
        bytes[..8].copy_from_slice(&self.shards.to_be_bytes());
        bytes[8..].copy_from_slice(&self.digest);
        bytes
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != NETWORK_BYTES {
            return Err(Error::Encoding);
        }
        let shards = u64::from_be_bytes(read(&mut bytes)?);
        if shards == 0 {
            return Err(Error::Encoding);
        }
        Ok(Self {
            shards,
            digest: read(&mut bytes)?,
        })
    }
}

pub(crate) fn shard_leaf(state: &State) -> Digest {
    hash(&[&[3], &state.encode()])
}

pub(crate) fn shard_node(left: &Digest, right: &Digest) -> Digest {
    hash(&[&[4], left, right])
}

pub(crate) fn network_digest(shards: u64, root: Digest) -> Digest {
    hash(&[&[5], &shards.to_be_bytes(), &root])
}

impl Genesis {
    pub fn digest(&self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"aggregator-history-v2\0");
        h.update(self.network.to_be_bytes());
        h.update(self.partition.to_be_bytes());
        h.update(self.trust_base);
        h.update((self.shards.len() as u64).to_be_bytes());
        for shard in &self.shards {
            h.update(shard.0);
        }
        h.update(self.round.to_be_bytes());
        h.update(self.time.to_be_bytes());
        h.update(self.root);
        h.finalize().into()
    }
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
