use crate::{
    Digest, Entry, Error,
    encoding::{commitment, parent},
};
use alloc::vec::Vec;

#[derive(Default)]
pub(crate) struct Frontier {
    count: u64,
    peaks: Vec<Digest>,
}

impl Frontier {
    pub fn resume(count: u64, digest: Digest, peaks: &[Digest]) -> Result<Self, Error> {
        if peaks.len() != count.count_ones() as usize || commitment(count, peaks) != digest {
            return Err(Error::Path);
        }
        Ok(Self {
            count,
            peaks: peaks.to_vec(),
        })
    }

    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn peaks(&self) -> &[Digest] {
        &self.peaks
    }

    pub fn digest(&self) -> Digest {
        commitment(self.count, &self.peaks)
    }

    pub fn append(
        &mut self,
        mut node: Digest,
        mut store: impl FnMut(usize, Digest),
    ) -> Result<(), Error> {
        let next = self.count.checked_add(1).ok_or(Error::Overflow)?;
        for level in 0..=self.count.trailing_ones() as usize {
            if level != 0 {
                let left = self.peaks.pop().ok_or(Error::Path)?;
                node = parent(&left, &node);
            }
            store(level, node);
        }
        self.peaks.push(node);
        self.count = next;
        Ok(())
    }
}

/// A full list retains completed subtrees for producing paths. The transition
/// alone needs only the peaks, even for a long history.
#[derive(Default)]
pub struct Mmr {
    frontier: Frontier,
    levels: Vec<Vec<Digest>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Path {
    pub index: u64,
    pub siblings: Vec<Digest>,
    pub other_peaks: Vec<Digest>,
}

impl Mmr {
    pub fn append(&mut self, entry: &Entry) -> Result<(), Error> {
        self.frontier.append(entry.digest(), |level, node| {
            if level == self.levels.len() {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(node);
        })
    }

    pub fn digest(&self) -> Digest {
        self.frontier.digest()
    }

    pub fn path(&self, index: u64) -> Option<Path> {
        let (peak, height) = mountain(self.frontier.count, index)?;
        let mut siblings = Vec::with_capacity(height);
        for level in 0..height {
            let neighbor = usize::try_from((index >> level) ^ 1).ok()?;
            siblings.push(*self.levels.get(level)?.get(neighbor)?);
        }
        let mut other_peaks = self.frontier.peaks.clone();
        other_peaks.remove(peak);
        Some(Path {
            index,
            siblings,
            other_peaks,
        })
    }
}

// The set bits of the count give the mountain sizes in descending order.
fn mountain(count: u64, index: u64) -> Option<(usize, usize)> {
    if index >= count {
        return None;
    }
    let mut start = 0;
    let mut peak = 0;
    for height in (0..64).rev() {
        let size = 1u64 << height;
        if count & size != 0 {
            if index < start + size {
                return Some((peak, height));
            }
            start += size;
            peak += 1;
        }
    }
    None
}

impl Path {
    pub fn check(&self, entry: &Entry, count: u64, expected: Digest) -> bool {
        let Some((peak, height)) = mountain(count, self.index) else {
            return false;
        };
        if self.siblings.len() != height
            || self.other_peaks.len() != count.count_ones() as usize - 1
        {
            return false;
        }
        let mut node = entry.digest();
        for (level, sibling) in self.siblings.iter().enumerate() {
            node = if (self.index >> level) & 1 == 0 {
                parent(&node, sibling)
            } else {
                parent(sibling, &node)
            };
        }
        let mut peaks = self.other_peaks.clone();
        peaks.insert(peak, node);
        commitment(count, &peaks) == expected
    }
}
