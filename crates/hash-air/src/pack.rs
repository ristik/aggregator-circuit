use crate::Family;

/// The public base of Hash instance j, for j in 0..4.
pub fn base(instance_index: usize) -> u32 {
    assert!(instance_index < 4);
    (instance_index as u32) << 24
}

/// Families in trace order, with the original stream index retained for request renumbering.
pub struct Instance {
    pub(crate) height: usize,
    index: usize,
    pub(crate) families: Vec<usize>,
}

impl Instance {
    pub fn height(&self) -> usize {
        self.height
    }
    pub fn base(&self) -> u32 {
        base(self.index)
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
/// profile and sharing policy before packing. First fit in stream order
/// succeeds if total capacity is at least R + 52(k - 1), where R is the
/// number of occupied rows and k the instance count. Otherwise the caller
/// can try the next profile if a family fits nowhere.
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
            index: i,
            families: Vec::new(),
        })
        .collect();
    let mut room = heights.to_vec();
    for (index, family) in families.iter().enumerate() {
        let size = family.rows();
        let bin = room.iter().position(|&n| n >= size)?;
        room[bin] -= size;
        instances[bin].families.push(index);
    }
    let mut mids = vec![0; families.len()];
    for instance in &instances {
        for (i, &index) in instance.families.iter().enumerate() {
            mids[index] = instance.base() + i as u32 + 1;
        }
    }
    Some(Plan { instances, mids })
}
