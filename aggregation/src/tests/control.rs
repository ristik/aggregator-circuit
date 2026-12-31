//! Listings of selected control columns under the rules that read nothing else, taken
//! from the symbolic constraints. History: all kinds and positions of a row. Hash:
//! row types and block flags. Tree: tapes of up to nine rows. The listing itself
//! supplies the adjacency of the operands and the stack lookup.
use super::{symbolic::Window, *};
use crate::hash_air::columns as hash;
use Table::{Hash, History, Tree};
use p3_air::symbolic::{BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression};
use p3_air::{AirLayout, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::InteractionSymbolicBuilder;
use std::collections::BTreeSet;

type Expression = SymbolicExpression<F>;
type Cells = Vec<(usize, u32)>;

/// Collect what an expression reads: columns as (row, column), (2, 0) for a row
/// selector and (2, MAX) for a public value.
fn reads(e: &Expression, out: &mut BTreeSet<(usize, usize)>) {
    match e {
        SymbolicExpr::Leaf(BaseLeaf::Constant(_)) => {}
        SymbolicExpr::Leaf(BaseLeaf::Variable(v)) => match v.entry {
            BaseEntry::Main { offset } => drop(out.insert((offset, v.index))),
            _ => drop(out.insert((2, usize::MAX))),
        },
        SymbolicExpr::Leaf(_) => drop(out.insert((2, 0))),
        SymbolicExpr::Neg { x, .. } => reads(x, out),
        SymbolicExpr::Add { x, y, .. }
        | SymbolicExpr::Sub { x, y, .. }
        | SymbolicExpr::Mul { x, y, .. } => {
            reads(x, out);
            reads(y, out);
        }
    }
}

/// The rules of a table that read nothing but the given columns.
struct Rules {
    width: usize,
    /// With a mark for those on a single row.
    rules: Vec<(Expression, bool)>,
}

impl Rules {
    fn new(table: Table, over: impl IntoIterator<Item = usize>) -> Self {
        let over: BTreeSet<_> = over.into_iter().collect();
        let layout = AirLayout::from_air(&table);
        let builder = InteractionSymbolicBuilder::<F>::from_air(&table, layout);
        let select = |e: Expression| {
            let mut used = BTreeSet::new();
            reads(&e, &mut used);
            let kept = used.iter().all(|(_, column)| over.contains(column));
            let single = used.iter().all(|&(row, _)| row == 0);
            kept.then_some((e, single))
        };
        Self {
            width: BaseAir::<F>::width(&table),
            rules: builder
                .base_constraints()
                .into_iter()
                .filter_map(select)
                .collect(),
        }
    }

    fn hold(&self, rows: [&Cells; 2], first: bool, last: bool, single: bool) -> bool {
        let rows = rows.map(|cells| {
            let mut row = vec![F::ZERO; self.width];
            for &(i, x) in cells {
                row[i] = F::from_u32(x);
            }
            row
        });
        let window = Window {
            rows: [&rows[0], &rows[1]],
            public: &[],
            first,
            last,
        };
        let mut rules = self.rules.iter().filter(|(_, s)| *s || !single);
        rules.all(|(e, _)| window.value(e) == F::ZERO)
    }

    /// Drop the rows that break a rule on a single row.
    fn valid<N>(&self, rows: &mut Vec<(N, Cells)>) {
        rows.retain(|(_, a)| self.hold([a, a], false, false, true));
    }

    fn after<N: Copy>(&self, a: &Cells, rows: &[(N, Cells)]) -> Vec<N> {
        let next = rows
            .iter()
            .filter(|(_, b)| self.hold([a, b], false, false, false));
        next.map(|r| r.0).collect()
    }
}

#[test]
fn history_passes() {
    // Kind (0 padding, 1 opening, 2 change, 4 closing) and position. The positions
    // are bits whose sum is a bit, so at most one of them is set.
    let (head, finish, clock) = (4, 5, 28);
    let rules = Rules::new(
        History,
        (0..3).chain([head, finish]).chain(clock..clock + 65),
    );
    let mut rows = vec![];
    for kind in 0..8u32 {
        for position in 0..=65 {
            for flags in 0..4 {
                let mut cells: Cells = (0..3).map(|i| (i, kind >> i & 1)).collect();
                cells.extend([(head, flags & 1), (finish, flags >> 1)]);
                cells.extend((position < 65).then_some((clock + position, 1)));
                rows.push(((kind, position), cells));
            }
        }
    }
    rules.valid(&mut rows);
    assert_eq!(rows.len(), 3 * 65 + 1);
    let padding = (0, 65);
    for ((kind, position), cells) in &rows {
        let expected = match (kind, position) {
            (1, 64) => vec![(2, 0)],
            (2, 64) => vec![(2, 0), (4, 0)],
            (4, 64) | (0, 65) => vec![padding],
            _ => vec![(*kind, position + 1)],
        };
        assert_eq!(
            rules.after(cells, &rows),
            expected,
            "after {kind} {position}"
        );
    }
    let at = |first| {
        let fits = |a: &&((u32, usize), Cells)| {
            rows.iter()
                .any(|b| rules.hold([&a.1, &b.1], first, !first, false))
        };
        rows.iter().filter(fits).map(|r| r.0).collect::<Vec<_>>()
    };
    assert_eq!(at(true), [(1, 0)]);
    assert_eq!(at(false), [padding, (4, 64)]);
}

#[test]
fn hash_messages() {
    // Row type (rounds 0..16, IV, second IV, feed-forward, padding), and block 0,
    // 1 or 2 of a short message or 3 for a list.
    let flags = [hash::PC1, hash::PC2, hash::LONG];
    let rules = Rules::new(Hash, (0..19).chain(flags));
    let (iv, second, end, padding) = (hash::FIV, hash::FIC, hash::FF, 19);
    let mut rows = vec![];
    for kind in 0..=padding {
        for block in 0..4 {
            let mut cells = Cells::new();
            cells.extend((kind < padding).then_some((kind, 1)));
            cells.extend((block > 0).then(|| (flags[block - 1], 1)));
            rows.push(((kind, block), cells));
        }
    }
    rules.valid(&mut rows);
    for ((kind, block), cells) in &rows {
        // The block flags are not read outside the compressions.
        let mut next = rules.after(cells, &rows);
        next.retain(|&(kind, block)| kind < 16 || kind == end || block == 0);
        let mut expected = match (*kind, *block) {
            (15, _) => vec![(end, *block)],
            (0..15, _) => vec![(kind + 1, *block)],
            (16, _) => vec![(0, 0), (0, 3)],
            (17, _) => vec![(0, 2)],
            (18, 0) => vec![(0, 1), (iv, 0), (padding, 0)],
            (18, 1) => vec![(iv, 0), (second, 0), (padding, 0)],
            (18, 3) => vec![(0, 3), (iv, 0), (padding, 0)],
            _ => vec![(iv, 0), (padding, 0)],
        };
        expected.sort();
        assert_eq!(next, expected, "after {kind} {block}");
    }
}

/// Row number, join or leaf, first row of its subtree, `lc`, `END`.
fn tree_cells(i: usize, join: bool, start: usize, offer: bool, end: bool) -> Cells {
    let (kn, kl, idx, ss, lc, lss) = (0, 4, 5, 6, 8, 10);
    let mut cells = vec![(idx, i), (ss, start), (lc, offer.into())];
    cells.extend([
        (tree_air::END, end.into()),
        if join { (lss, start) } else { (kl, 1) },
    ]);
    cells.push((kn, join.into()));
    cells.into_iter().map(|(i, x)| (i, x as u32)).collect()
}

/// Extend a tape in every way that the row rules and the stack lookup allow, and
/// count the complete ones. `tape` has the cells and the first row of the subtree
/// for each row, and whether its segment is one tree so far. `offered` has the rows
/// not yet taken by a join, and `base` is the first row of the current segment.
fn tapes(
    rules: &Rules,
    tape: &mut Vec<(Cells, usize, bool)>,
    offered: &[usize],
    base: usize,
) -> usize {
    let i = tape.len();
    let above = tape.last().cloned();
    let holds = |next: &Cells, last| match &above {
        Some((cells, ..)) => rules.hold([cells, next], i == 1, last, false),
        None => true,
    };
    let mut count = 0;
    if i > 0 && offered.is_empty() && holds(&vec![], true) {
        assert!(
            tape.iter().all(|row| row.2),
            "not one tree per segment: {tape:?}"
        );
        count = 1;
    }
    if i == 9 {
        return count;
    }
    // The right operand of a join is the row above, the left one ends before it.
    let left = above
        .as_ref()
        .and_then(|(_, start, _)| start.checked_sub(1));
    let left = left.filter(|q| offered.contains(q));
    let mut operands = vec![(None, i)];
    operands.extend(left.map(|q| (left, tape[q].1)));
    for (left, start) in operands {
        for (offer, end) in [(false, false), (true, false), (false, true), (true, true)] {
            let cells = tree_cells(i, left.is_some(), start, offer, end);
            if !holds(&cells, false) {
                continue;
            }
            let mut offered = offered.to_vec();
            offered.retain(|&q| Some(q) != left);
            offered.extend(offer.then_some(i));
            let whole = left.is_none_or(|q| q >= base) && (!end || start == base);
            tape.push((cells, start, whole));
            count += tapes(rules, tape, &offered, if end { i + 1 } else { base });
            tape.pop();
        }
    }
    count
}

/// Up to nine rows, every segment is one complete tree in its own rows, although
/// no column records where a segment starts. All kinds of leaves and opened nodes
/// have the same rules here, so the listing uses one of them.
#[test]
fn tree_segments() {
    let rules = Rules::new(Tree, [0, 1, 2, 3, 4, 5, 6, 8, 10, tree_air::END]);
    assert_eq!(tapes(&rules, &mut vec![], &[], 0), 148);
}
