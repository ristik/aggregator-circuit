pub const WIDTH: usize = 213;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Row<T> {
    pub kn: T,
    pub ks: T,
    pub ko: T,
    pub kv: T,
    pub kl: T,
    pub idx: T,
    pub ss: T,
    pub cnt: T,
    pub lc: T,
    pub ho: T,
    pub lss: T,
    pub lho: T,
    pub ladv: T,
    pub ldep: T,
    pub rho: T,
    pub radv: T,
    pub midn: T,
    pub mido: T,
    pub ob: T,
    pub share: T,
    pub kb: T,
    pub h0: [T; 16],
    pub h1: [T; 16],
    pub reg: [T; 16],
    pub lh0: [T; 16],
    pub lh1: [T; 16],
    pub lreg: [T; 16],
    pub rh1: [T; 16],
    pub oj: [T; 16],
    pub oi: [T; 16],
    pub lb: [T; 16],
    pub rb: [T; 16],
    pub ldb: [T; 8],
    pub rdb: [T; 8],
}

impl<T: Copy> Row<T> {
    pub fn from_slice(c: &[T]) -> Option<Self> {
        let c: &[T; WIDTH] = c.try_into().ok()?;
        let (
            &[
                kn,
                ks,
                ko,
                kv,
                kl,
                idx,
                ss,
                cnt,
                lc,
                ho,
                lss,
                lho,
                ladv,
                ldep,
                rho,
                radv,
                midn,
                mido,
                ob,
                share,
                kb,
            ],
            mut cells,
        ) = c.split_first_chunk()?;
        let mut limbs = || {
            let (limb, rest) = cells.split_first_chunk::<16>()?;
            cells = rest;
            Some(*limb)
        };
        Some(Self {
            kn,
            ks,
            ko,
            kv,
            kl,
            idx,
            ss,
            cnt,
            lc,
            ho,
            lss,
            lho,
            ladv,
            ldep,
            rho,
            radv,
            midn,
            mido,
            ob,
            share,
            kb,
            h0: limbs()?,
            h1: limbs()?,
            reg: limbs()?,
            lh0: limbs()?,
            lh1: limbs()?,
            lreg: limbs()?,
            rh1: limbs()?,
            oj: limbs()?,
            oi: limbs()?,
            lb: limbs()?,
            rb: limbs()?,
            ldb: *cells.first_chunk()?,
            rdb: *cells.last_chunk()?,
        })
    }

    pub fn cells(&self) -> impl Iterator<Item = T> {
        [
            self.kn, self.ks, self.ko, self.kv, self.kl, self.idx, self.ss, self.cnt, self.lc,
            self.ho, self.lss, self.lho, self.ladv, self.ldep, self.rho, self.radv, self.midn,
            self.mido, self.ob, self.share, self.kb,
        ]
        .into_iter()
        .chain(
            [
                self.h0, self.h1, self.reg, self.lh0, self.lh1, self.lreg, self.rh1, self.oj,
                self.oi, self.lb, self.rb,
            ]
            .into_iter()
            .flatten(),
        )
        .chain(self.ldb)
        .chain(self.rdb)
    }
}
