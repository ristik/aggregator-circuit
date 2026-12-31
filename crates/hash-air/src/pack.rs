use crate::Family;

const STRIDE: u32 = 1 << 24;
const LENGTHS: [usize; 3] = [53, 35, 18];

/// H8 binds one trace to its public base. The batch caller must also
/// enforce the disjoint counter intervals in instance order.
pub fn valid_bases(bases: &[u32]) -> bool {
    (1..=4).contains(&bases.len())
        && bases
            .iter()
            .enumerate()
            .all(|(i, &base)| base == i as u32 * STRIDE)
}

/// Families in trace order, with the original stream index retained for request renumbering.
pub struct Instance {
    pub(crate) height: usize,
    pub(crate) base: u32,
    pub(crate) families: Vec<usize>,
}

impl Instance {
    pub fn height(&self) -> usize {
        self.height
    }
    pub fn base(&self) -> u32 {
        self.base
    }
    pub fn families(&self) -> &[usize] {
        &self.families
    }
}

pub struct Plan {
    pub instances: Vec<Instance>,
    /// Indexed by the original family number, starting at zero.
    pub mids: Vec<u32>,
}

/// Allocate whole families for one selected profile. The caller chooses the
/// profile and sharing policy before packing.
pub fn pack(families: &[Family], heights: &[usize]) -> Option<Plan> {
    if !(1..=4).contains(&heights.len())
        || heights
            .iter()
            .any(|&h| !h.is_power_of_two() || !(512..=1 << 24).contains(&h))
        || heights.windows(2).any(|p| p[0] < p[1])
    {
        return None;
    }
    let mut instances: Vec<_> = heights
        .iter()
        .enumerate()
        .map(|(i, &height)| Instance {
            height,
            base: i as u32 * STRIDE,
            families: Vec::new(),
        })
        .collect();
    let mut room = heights.to_vec();
    for (index, family) in families.iter().enumerate() {
        let size = family.rows();
        let Some(bin) = room.iter().position(|&n| n >= size) else {
            allocate(families, &mut instances)?;
            break;
        };
        room[bin] -= size;
        instances[bin].families.push(index);
    }
    let mut mids = vec![0; families.len()];
    for instance in &instances {
        for (i, &index) in instance.families.iter().enumerate() {
            mids[index] = instance.base + i as u32 + 1;
        }
    }
    Some(Plan { instances, mids })
}

fn allocate(families: &[Family], instances: &mut [Instance]) -> Option<()> {
    let mut groups = [Vec::new(), Vec::new(), Vec::new()];
    for (index, family) in families.iter().enumerate() {
        let kind = match family {
            Family::Shared(..) => 0,
            Family::Two(..) => 1,
            Family::One(..) => 2,
        };
        groups[kind].push(index);
    }
    let mut counts = vec![[0; 3]; instances.len()];
    let mut room: Vec<_> = instances.iter().map(|i| i.height).collect();
    let remaining = groups.each_ref().map(Vec::len);
    if !assign(&mut room, &mut counts, remaining, 0, 0) {
        return None;
    }
    for (instance, allocation) in instances.iter_mut().zip(counts) {
        instance.families.clear();
        for (group, n) in groups.iter_mut().zip(allocation) {
            instance.families.extend(group.drain(..n));
        }
        instance.families.sort_unstable();
    }
    Some(())
}

// Only the first two counts need a search. Once they are placed, the
// remaining capacity for 18-row families is independent in each bin.
fn assign(
    room: &mut [usize],
    counts: &mut [[usize; 3]],
    mut remaining: [usize; 3],
    kind: usize,
    bin: usize,
) -> bool {
    let required: usize = remaining
        .iter()
        .zip(LENGTHS)
        .map(|(n, size)| n * size)
        .sum();
    let Some(slack) = room.iter().sum::<usize>().checked_sub(required) else {
        return false;
    };
    if kind == 2 {
        for (space, allocation) in room.iter().zip(counts) {
            allocation[2] = remaining[2].min(space / LENGTHS[2]);
            remaining[2] -= allocation[2];
        }
        return remaining[2] == 0;
    }
    let size = LENGTHS[kind];
    let later: usize = room[bin + 1..].iter().map(|n| n / size).sum();
    let low = remaining[kind].saturating_sub(later);
    let high = remaining[kind].min(room[bin] / size);
    for n in (low..=high).rev() {
        let left = room[bin] - n * size;
        if kind == 0 && !can_finish(left, slack, remaining[1]) {
            continue;
        }
        if kind == 1 && left % 18 > slack {
            continue;
        }
        counts[bin][kind] = n;
        room[bin] -= n * size;
        remaining[kind] -= n;
        let (next_kind, next_bin) = if bin + 1 == room.len() {
            (kind + 1, 0)
        } else {
            (kind, bin + 1)
        };
        if assign(room, counts, remaining, next_kind, next_bin) {
            return true;
        }
        remaining[kind] += n;
        room[bin] += n * size;
    }
    false
}

// Once the shared count is fixed, every 35-row family contributes -1
// modulo 18. Check the smallest such count for each possible remainder
// before searching the other bins.
fn can_finish(space: usize, slack: usize, two_blocks: usize) -> bool {
    (0..=slack.min(17).min(space)).any(|unused| {
        let used = space - unused;
        let needed = (18 - used % 18) % 18;
        needed <= two_blocks && needed * 35 <= used
    })
}
