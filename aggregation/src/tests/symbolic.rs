//! Evaluate symbolic constraints on given rows.
use p3_air::symbolic::{BaseEntry, BaseLeaf, SymbolicExpr, SymbolicExpression};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear as F;

/// Current row, next row and public values.
pub struct Window<'a> {
    pub rows: [&'a [F]; 2],
    pub public: &'a [F],
    pub first: bool,
    pub last: bool,
}

impl Window<'_> {
    pub fn value(&self, e: &SymbolicExpression<F>) -> F {
        match e {
            SymbolicExpr::Leaf(leaf) => match leaf {
                BaseLeaf::Variable(v) => match v.entry {
                    BaseEntry::Main { offset } => self.rows[offset][v.index],
                    BaseEntry::Public => self.public[v.index],
                    _ => unreachable!(),
                },
                BaseLeaf::IsFirstRow => F::from_bool(self.first),
                BaseLeaf::IsLastRow => F::from_bool(self.last),
                BaseLeaf::IsTransition => F::from_bool(!self.last),
                BaseLeaf::Constant(c) => *c,
            },
            SymbolicExpr::Add { x, y, .. } => self.value(x) + self.value(y),
            SymbolicExpr::Sub { x, y, .. } => self.value(x) - self.value(y),
            SymbolicExpr::Neg { x, .. } => -self.value(x),
            SymbolicExpr::Mul { x, y, .. } => self.value(x) * self.value(y),
        }
    }
}
