//! Leave out single rules. The builder numbers the assertions of a table in the
//! order of evaluation, so the constraint code needs no names or switches.
use crate::proof::{Config, Table, config};
use crate::{F, tests::tables, trace::Filled, tree_air::CHANGE};
use p3_air::{Air, AirBuilder, BaseAir, check_all_constraints};
use p3_batch_stark::{ProverData, StarkInstance, prove_batch, verify_batch};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::debug_util::{LookupDebugInstance, check_lookups};
use p3_lookup::{Count, InteractionBuilder};
use std::{ops::Range, panic};

/// Assertions by table and number, a range of the CHANGE tuple, or the peak lookup.
#[derive(Clone, Default)]
pub struct Omit {
    pub rules: Vec<(Table, usize)>,
    pub change: Range<usize>,
    pub peaks: bool,
}

#[derive(Clone)]
struct Relaxed<'a>(Table, &'a Omit);

impl BaseAir<F> for Relaxed<'_> {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn num_public_values(&self) -> usize {
        self.0.num_public_values()
    }
}

impl<B: InteractionBuilder<F = F>> Air<B> for Relaxed<'_> {
    fn eval(&self, inner: &mut B) {
        self.0.eval(&mut Without {
            inner,
            air: self,
            next: 0,
        });
    }
}

struct Without<'a, B> {
    inner: &'a mut B,
    air: &'a Relaxed<'a>,
    next: usize,
}

impl<B: AirBuilder> AirBuilder for Without<'_, B> {
    type F = B::F;
    type Expr = B::Expr;
    type Var = B::Var;
    type PreprocessedWindow = B::PreprocessedWindow;
    type MainWindow = B::MainWindow;
    type PublicVar = B::PublicVar;
    type PeriodicVar = B::PeriodicVar;

    fn main(&self) -> Self::MainWindow {
        self.inner.main()
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        self.inner.preprocessed()
    }
    fn is_first_row(&self) -> Self::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> Self::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> Self::Expr {
        self.inner.is_transition()
    }
    fn public_values(&self) -> &[Self::PublicVar] {
        self.inner.public_values()
    }
    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        if !self.air.1.rules.contains(&(self.air.0, self.next)) {
            self.inner.assert_zero(x);
        }
        self.next += 1;
    }
}

impl<B: InteractionBuilder> InteractionBuilder for Without<'_, B> {
    fn push_interaction<E: Into<Self::Expr>>(
        &mut self,
        bus: &str,
        fields: impl IntoIterator<Item = E>,
        count: impl Into<Count<Self::Expr>>,
    ) {
        let omit = &self.air.1.change;
        let field = |(i, x): (usize, E)| match bus == CHANGE && omit.contains(&i) {
            true => Self::Expr::ZERO,
            false => x.into(),
        };
        let fields = fields.into_iter().enumerate().map(field);
        self.inner.push_interaction(bus, fields, count);
    }
    fn push_local_interaction(
        &mut self,
        tuples: impl IntoIterator<Item = (Vec<Self::Expr>, Count<Self::Expr>)>,
    ) {
        if !(self.air.1.peaks && self.air.0 == Table::History) {
            self.inner.push_local_interaction(tuples);
        }
    }
    fn push_exclusive_interaction(
        &mut self,
        bus: &str,
        branches: impl IntoIterator<Item = (Self::Expr, Count<Self::Expr>, Vec<Self::Expr>)>,
    ) {
        self.inner.push_exclusive_interaction(bus, branches);
    }
}

impl Omit {
    /// Numbers of the assertions that fail somewhere in table `i`.
    pub fn failures(&self, t: &Filled, i: usize) -> Vec<usize> {
        let air = Relaxed(tables(t)[i], self);
        let report = check_all_constraints(&air, &t.tables[i], &t.public[i], None);
        let mut numbers: Vec<_> = report.failures.iter().map(|f| f.constraint).collect();
        numbers.sort();
        numbers.dedup();
        numbers
    }

    /// Check all rows and lookups without a proof.
    pub fn check(&self, t: &Filled) -> Result<(), String> {
        for (i, table) in tables(t).iter().enumerate() {
            let failures = self.failures(t, i);
            if !failures.is_empty() {
                return Err(format!("{table:?} rules {failures:?}"));
            }
        }
        let data = self.setup(t);
        let instances: Vec<_> = (0..t.tables.len())
            .map(|i| LookupDebugInstance {
                main_trace: &t.tables[i],
                preprocessed_trace: &None,
                public_values: &t.public[i],
                lookups: &data.common.lookups[i],
                permutation_challenges: &[],
            })
            .collect();
        panic::catch_unwind(panic::AssertUnwindSafe(|| check_lookups(&instances)))
            .map_err(|_| "lookup".into())
    }

    fn airs(&self, t: &Filled) -> Vec<Relaxed<'_>> {
        tables(t)
            .iter()
            .map(|&table| Relaxed(table, self))
            .collect()
    }

    fn setup(&self, t: &Filled) -> ProverData<Config> {
        let airs = self.airs(t);
        ProverData::from_airs_and_degrees(&config(), &airs, &vec![t.shape.0; airs.len()]).unwrap()
    }

    /// Prove and verify with the reduced rules.
    pub fn accepted(&self, t: &Filled) -> bool {
        let (config, airs, data) = (config(), self.airs(t), self.setup(t));
        let tables: Vec<_> = t.tables.iter().collect();
        let instances = StarkInstance::new_multiple(&airs, &tables, &t.public);
        let proof = prove_batch(&config, &instances, &data).unwrap();
        verify_batch(&config, &airs, &proof, &t.public, &data.common).is_ok()
    }
}
