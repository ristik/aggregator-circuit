//! Regression test for the Tree and Hash rules shared with revision 1: their values
//! agree at four pairs of pseudorandom rows. Lookup entries are compared as one list
//! of values, without bus names, weights and grouping. Revision 1 uses another Plonky3 version, so its source files are
//! compiled here against the version of this workspace.
#![allow(dead_code, unused_imports, clippy::duplicate_mod)]

#[path = "../../crates/hash-air/src/air.rs"]
mod air;
#[path = "../../crates/hash-air/src/columns.rs"]
mod columns;
#[path = "../src/hash_air/mod.rs"]
mod hash_air;
#[path = "../../crates/hash-air/src/sha.rs"]
mod sha;
#[path = "../src/tests/symbolic.rs"]
mod symbolic;
#[path = "../src/tree_air/mod.rs"]
mod tree_air;
#[path = "../../crates/tree-air/src/lib.rs"]
mod tree_revision1;
use hash_air::HASH;

use p3_air::{Air, AirLayout, BaseAir, symbolic::SymbolicExpression};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear as F;
use p3_lookup::InteractionSymbolicBuilder;
use symbolic::Window;

type Builder = InteractionSymbolicBuilder<F>;

/// Assertions, lookup entries on the global buses except CHANGE, local lookup entries.
type Values = [Vec<F>; 3];

fn evaluate<A: Air<Builder> + BaseAir<F>>(air: &A, window: &Window) -> Values {
    let builder = Builder::from_air(air, AirLayout::from_air(air));
    let value = |e: &SymbolicExpression<F>| window.value(e);
    let mut global = vec![];
    for x in builder.global_interactions() {
        if x.bus_name != tree_air::CHANGE {
            global.extend(x.fields.iter().chain([&x.count]).map(value));
        }
    }
    for x in builder.exclusive_interactions() {
        for branch in &x.branches {
            global.extend(
                branch
                    .fields
                    .iter()
                    .chain([&branch.flag, &branch.count])
                    .map(value),
            );
        }
    }
    let mut local = vec![];
    for x in builder.local_interactions() {
        for (fields, count) in &x.tuples {
            let count = count.clone().into_parts().0;
            local.extend(fields.iter().chain([&count]).map(value));
        }
    }
    let constraints = builder.base_constraints();
    [constraints.iter().map(value).collect(), global, local]
}

fn random(seed: u64, n: usize) -> Vec<F> {
    let mut x = seed;
    let next = |_| {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        F::from_u64(x >> 33)
    };
    (0..n).map(next).collect()
}

fn windows(width: usize, zero: &[usize], mut check: impl FnMut(&[F], &[F], bool, bool)) {
    for seed in 0..4 {
        let mut rows = [random(2 * seed, width), random(2 * seed + 1, width)];
        for row in &mut rows {
            for &column in zero {
                row[column] = F::ZERO;
            }
        }
        check(&rows[0], &rows[1], seed == 1, seed == 2);
    }
}

#[test]
fn hash_without_lists_is_revision_1() {
    use hash_air::columns::{LONG, STEP, WIDTH};
    assert_eq!((LONG, STEP), (columns::WIDTH, columns::WIDTH + 1));
    windows(WIDTH, &[LONG, STEP], |row, next, first, last| {
        let window = |width| Window {
            rows: [&row[..width], &next[..width]],
            public: &[F::TWO],
            first,
            last,
        };
        let old = evaluate(&air::HashAir, &window(columns::WIDTH));
        let mut new = evaluate(&hash_air::HashAir, &window(WIDTH));
        // The nine rules for the list columns hold when these are zero.
        let mut left = old[0].iter().peekable();
        let extra = new[0].iter().filter(|x| left.next_if_eq(x).is_none());
        assert_eq!(extra.map(|&x| assert_eq!(x, F::ZERO)).count(), 9);
        assert!(left.next().is_none());
        new[0] = old[0].clone();
        assert!(old == new);
    });
}

#[test]
fn tree_differs_from_revision_1_only_by_segments() {
    use tree_air::{TIME, WIDTH};
    windows(WIDTH, &[], |row, next, first, last| {
        let mut public = random(99, native::PUBLIC_WIDTH);
        public[33..36].copy_from_slice(&row[TIME..TIME + 3]);
        let old = evaluate(
            &tree_revision1::TreeAir,
            &Window {
                rows: [&row[..native::WIDTH], &next[..native::WIDTH]],
                public: &public,
                first,
                last,
            },
        );
        let new = evaluate(
            &tree_air::TreeAir,
            &Window {
                rows: [row, next],
                public: &[],
                first,
                last,
            },
        );
        assert!(old[1..] == new[1..]);
        // T1 to T14, then T15 to T18 or the segment rules, then T19 to T21.
        let (common, single) = (216, 42);
        assert!(old[0][..common] == new[0][..common]);
        let tail = &old[0][common + single..];
        assert_eq!(tail.len(), 54);
        assert!(new[0].ends_with(tail));
    });
}
