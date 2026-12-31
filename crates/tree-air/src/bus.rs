use native::{PUBLIC_WIDTH, Row};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};

pub const HASH: &str = "HASH";
pub const TREE: &str = "TREE";

fn hash<B: InteractionBuilder>(
    b: &mut B,
    count: B::Expr,
    mid: B::Var,
    idx: B::Expr,
    fields: impl IntoIterator<Item = B::Expr>,
) {
    b.push_interaction(
        HASH,
        [mid.into(), idx].into_iter().chain(fields),
        Count::bounded(count, 1),
    );
}

fn first<B: InteractionBuilder>(
    b: &mut B,
    count: B::Expr,
    mid: B::Var,
    hdr: B::Expr,
    reg: &[B::Var; 16],
    left: &[B::Var; 16],
) {
    for (idx, head, tail) in [(0, hdr, reg), (1, reg[15].into(), left)] {
        hash(
            b,
            count.clone(),
            mid,
            B::Expr::from_u32(idx),
            std::iter::once(head)
                .chain(tail[..15].iter().copied().map(Into::into))
                .chain([B::Expr::ZERO]),
        );
    }
}

fn second<B: InteractionBuilder>(
    b: &mut B,
    count: B::Expr,
    mid: B::Var,
    idx: B::Expr,
    left: B::Var,
    right: &[B::Var; 16],
) {
    hash(
        b,
        count.clone(),
        mid,
        idx.clone(),
        std::iter::once(left.into())
            .chain(right[..15].iter().copied().map(Into::into))
            .chain([B::Expr::ZERO]),
    );
    let mut fields = std::array::from_fn::<_, 17, _>(|_| B::Expr::ZERO);
    fields[0] = right[15].into();
    fields[1] = B::Expr::from_u32(0x8000);
    fields[15] = B::Expr::from_u32(0x0310);
    hash(b, count, mid, idx + B::Expr::ONE, fields);
}

fn digest<B: InteractionBuilder>(
    b: &mut B,
    count: B::Expr,
    mid: B::Var,
    idx: B::Expr,
    h: [B::Var; 16],
) {
    hash(
        b,
        count,
        mid,
        idx,
        h.into_iter().map(Into::into).chain([B::Expr::ZERO]),
    );
}

pub(super) fn send<B: InteractionBuilder>(
    b: &mut B,
    r: &Row<B::Var>,
    s: &Row<B::Var>,
    pv: &[B::PublicVar; PUBLIC_WIDTH],
    adv: B::Expr,
    depth: B::Expr,
) {
    // TREE is local, so the two directions belong to a single interaction.
    let mut own = vec![r.idx.into(), r.ss.into(), r.ho.into()];
    own.extend(r.h0.map(Into::into));
    own.extend(r.h1.map(Into::into));
    own.extend([adv.clone(), depth.clone()]);
    own.extend(r.reg.map(Into::into));
    let mut child = vec![r.ss - B::F::ONE, s.lss.into(), s.lho.into()];
    child.extend(s.lh0.map(Into::into));
    child.extend(s.lh1.map(Into::into));
    child.extend([s.ladv.into(), s.ldep.into()]);
    child.extend(s.lreg.map(Into::into));
    b.push_local_interaction([
        (own, Count::bounded(r.lc.into(), 1)),
        (child, Count::bounded(-s.kn.into(), 1)),
    ]);

    let hdr = depth + B::F::from_u32(256);
    let node = r.kn + r.ko;
    first(b, node.clone(), r.midn, hdr.clone(), &r.reg, &r.lh1);
    second(b, node, r.midn, B::Expr::from_u32(3), r.lh1[15], &r.rh1);

    let leaf = r.kl + r.kv;
    let k30 = (r.reg[15] - r.kb) * B::F::ONE.div_2exp_u64(8);
    hash(
        b,
        leaf.clone(),
        r.midn,
        B::Expr::from_u32(9),
        std::iter::once(B::Expr::ZERO)
            .chain(r.reg[..15].iter().copied().map(Into::into))
            .chain([k30]),
    );
    hash(
        b,
        leaf.clone(),
        r.midn,
        B::Expr::from_u32(10),
        std::iter::once(r.kb.into()).chain(r.lh0.map(Into::into)),
    );
    let mut pad = std::array::from_fn::<_, 17, _>(|_| B::Expr::ZERO);
    pad[0] = r.lss.into();
    pad[1] = B::Expr::from_u32(0x8000);
    hash(b, leaf.clone(), r.midn, B::Expr::from_u32(12), pad);
    let mut length = std::array::from_fn::<_, 17, _>(|_| B::Expr::ZERO);
    length[15] = B::Expr::from_u32(2);
    length[16] = B::Expr::from_u32(8);
    hash(b, leaf, r.midn, B::Expr::from_u32(13), length);
    digest(b, adv, r.midn, B::Expr::from_u32(5), r.h1);

    first(b, r.ob - r.share, r.mido, hdr, &r.reg, &r.lh0);
    digest(
        b,
        r.ob.into(),
        r.mido,
        r.share * B::F::from_u32(3) + B::F::from_u32(5),
        r.h0,
    );

    hash(
        b,
        r.kl.into(),
        r.mido,
        B::Expr::from_u32(9),
        [B::Expr::from_u32(0x82), B::Expr::from_u32(0x5820)]
            .into_iter()
            .chain(r.lh1[..15].iter().copied().map(Into::into)),
    );
    let mut value = std::array::from_fn::<_, 17, _>(|_| B::Expr::ZERO);
    value[0] = r.lh1[15].into();
    value[1] = r.ldep.into();
    value[2] = pv[33].into() + B::F::from_u32(0x1a00);
    value[3] = pv[34].into();
    value[4] = pv[35].into() * B::F::from_u32(256) + B::F::from_u32(0x80);
    value[15] = B::Expr::ONE;
    value[16] = B::Expr::from_u32(0x40);
    hash(b, r.kl.into(), r.mido, B::Expr::from_u32(10), value);
    let last = r.lh0[15] * B::F::from_u32(256) + r.lss;
    hash(
        b,
        r.kl.into(),
        r.mido,
        B::Expr::from_u32(2),
        r.lh0[..15]
            .iter()
            .copied()
            .map(Into::into)
            .chain([last, B::Expr::ZERO]),
    );

    // The old right digest is available only in the preceding row.
    second(
        b,
        s.ob.into(),
        s.mido,
        s.share * B::F::from_u32(3) + B::F::from_u32(3),
        s.lh0[15],
        &r.h0,
    );
}
