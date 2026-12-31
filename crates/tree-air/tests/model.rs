use native::{Envelope, Message, PUBLIC_WIDTH, Statement, WIDTH};
use p3_air::{Air, AirBuilder, RowWindow, symbolic::AirLayout};
use p3_baby_bear::BabyBear as F;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_lookup::{Count, InteractionBuilder, InteractionSymbolicBuilder};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use tree_air::{HASH, TreeAir, matrix, public_values};

#[test]
fn symbolic_layout() {
    let layout = AirLayout::from_air::<F>(&TreeAir);
    assert_eq!(layout.main_width, 213);
    assert_eq!(layout.num_public_values, 37);
    let b = InteractionSymbolicBuilder::<F>::from_air(&TreeAir, layout);
    assert_eq!(b.interaction_degree(), Some(1));
    assert_eq!(b.global_interactions().len(), 17);
    for msg in b.global_interactions() {
        assert_eq!(msg.bus_name, "HASH");
        assert_eq!(msg.fields.len(), 19);
        assert_eq!(msg.count_weight, 1);
    }
    let [local] = b.local_interactions() else {
        panic!("TREE interaction")
    };
    assert_eq!(local.tuples.len(), 2);
    for (fields, count) in &local.tuples {
        assert_eq!(fields.len(), 53);
        assert_eq!(count.weight(), 1);
    }
    let constraints = b.finish();
    assert_eq!(constraints.max_constraint_degrees().base, 3);
    assert_eq!(constraints.base_constraints().len(), labels().len());
}

// The builder emits scalar assertions in design order, including one per limb or bit.
fn labels() -> Vec<&'static str> {
    let mut names = Vec::new();
    for (name, len) in [
        ("T1.kN", 1),
        ("T1.kS", 1),
        ("T1.kO", 1),
        ("T1.kV", 1),
        ("T1.kL", 1),
        ("T1.lc", 1),
        ("T1.ho", 1),
        ("T1.lho", 1),
        ("T1.rho", 1),
        ("T1.ladv", 1),
        ("T1.radv", 1),
        ("T1.ob", 1),
        ("T1.share", 1),
        ("T1.oj", 16),
        ("T1.oi", 16),
        ("T1.lb", 16),
        ("T1.rb", 16),
        ("T1.ldb", 8),
        ("T1.rdb", 8),
        ("T1.real", 1),
        ("T2.lc", 1),
        ("T2.lho", 1),
        ("T2.rho", 1),
        ("T2.ladv", 1),
        ("T2.radv", 1),
        ("T3.oj", 1),
        ("T3.oi", 1),
        ("T4.term", 1),
        ("T4.junc", 1),
        ("T5", 16),
        ("T6.ho", 1),
        ("T6.h", 16),
        ("T6.L", 1),
        ("T7.ob", 1),
        ("T7.ho", 1),
        ("T8", 16),
        ("T9", 16),
        ("T10.dec", 1),
        ("T10.zero", 1),
        ("T11.pre", 16),
        ("T11.dec", 1),
        ("T11.limb", 1),
        ("T11.side", 1),
        ("T11.depth", 1),
        ("T12.one", 1),
        ("T12.newl", 1),
        ("T12.newr", 1),
        ("T13.ob", 1),
        ("T13.mid", 1),
        ("T13.l", 15),
        ("T14.kN", 1),
        ("T14.idx", 1),
        ("T14.cnt", 1),
        ("T15.real", 1),
        ("T15.lc", 1),
        ("T15.ss", 1),
        ("T15.cnt", 1),
        ("T15.ho", 1),
        ("T15.h0", 16),
        ("T15.h1", 16),
        ("T16", 1),
        ("T17.idx", 1),
        ("T17.cnt", 1),
        ("T18.lc", 1),
        ("T18.kN", 1),
        ("T19.rho", 1),
        ("T19.radv", 1),
        ("T19.rh1", 16),
        ("T20", 16),
        ("T21.pre", 16),
        ("T21.dec", 1),
        ("T21.limb", 1),
        ("T21.side", 1),
        ("T21.depth", 1),
    ] {
        names.extend(std::iter::repeat_n(name, len));
    }
    names
}

#[derive(Default)]
struct Results {
    first: Option<&'static str>,
    failed: BTreeSet<&'static str>,
    tree: Vec<Vec<i64>>,
    hash: Vec<Vec<i64>>,
}

struct Checker<'a> {
    main: RowWindow<'a, F>,
    empty: RowWindow<'a, F>,
    public: &'a [F],
    first: F,
    last: F,
    labels: &'a [&'static str],
    pos: usize,
    result: &'a mut Results,
}

impl<'a> AirBuilder for Checker<'a> {
    type F = F;
    type Expr = F;
    type Var = F;
    type PreprocessedWindow = RowWindow<'a, F>;
    type MainWindow = RowWindow<'a, F>;
    type PublicVar = F;
    type PeriodicVar = F;

    fn main(&self) -> Self::MainWindow {
        self.main
    }
    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.empty
    }
    fn is_first_row(&self) -> F {
        self.first
    }
    fn is_last_row(&self) -> F {
        self.last
    }
    fn is_transition(&self) -> F {
        F::ONE - self.last
    }
    fn public_values(&self) -> &[F] {
        self.public
    }
    fn periodic_values(&self) -> &[F] {
        &[]
    }
    fn assert_zero<I: Into<F>>(&mut self, value: I) {
        if value.into() != F::ZERO {
            self.result.first.get_or_insert(self.labels[self.pos]);
            self.result.failed.insert(self.labels[self.pos]);
        }
        self.pos += 1;
    }
}

fn tuple(count: Count<F>, fields: impl IntoIterator<Item = F>) -> Option<Vec<i64>> {
    let (count, weight) = count.into_parts();
    assert_eq!(weight, 1);
    if count == F::ZERO {
        return None;
    }
    let signed = if count == -F::ONE {
        -1
    } else {
        i64::from(count.as_canonical_u32())
    };
    Some(
        std::iter::once(signed)
            .chain(fields.into_iter().map(|x| i64::from(x.as_canonical_u32())))
            .collect(),
    )
}

impl InteractionBuilder for Checker<'_> {
    fn push_interaction<E: Into<F>>(
        &mut self,
        bus: &str,
        fields: impl IntoIterator<Item = E>,
        count: impl Into<Count<F>>,
    ) {
        assert_eq!(bus, HASH);
        self.result
            .hash
            .extend(tuple(count.into(), fields.into_iter().map(Into::into)));
    }
    fn push_local_interaction(&mut self, tuples: impl IntoIterator<Item = (Vec<F>, Count<F>)>) {
        for (fields, count) in tuples {
            self.result.tree.extend(tuple(count, fields));
        }
    }
}

fn check(rows: &[Vec<u32>], public: &[u32]) -> Results {
    let rows: Vec<Vec<_>> = rows
        .iter()
        .map(|r| r.iter().copied().map(F::from_u32).collect())
        .collect();
    let pv: Vec<_> = public.iter().copied().map(F::from_u32).collect();
    let labels = labels();
    let mut result = Results::default();
    for i in 0..rows.len() {
        let mut b = Checker {
            main: RowWindow::from_two_rows(&rows[i], &rows[(i + 1) % rows.len()]),
            empty: RowWindow::from_two_rows(&[], &[]),
            public: &pv,
            first: F::from_bool(i == 0),
            last: F::from_bool(i + 1 == rows.len()),
            labels: &labels,
            pos: 0,
            result: &mut result,
        };
        TreeAir.eval(&mut b);
        assert_eq!(b.pos, labels.len());
    }
    result
}

fn balanced(entries: &[Vec<i64>]) -> bool {
    let mut balance = BTreeMap::new();
    for t in entries {
        *balance.entry(&t[1..]).or_insert(0) += t[0];
    }
    balance.values().all(|v| *v == 0)
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    envelope: String,
    old: String,
    new: String,
    tau: u64,
    sharing: bool,
    rows: Vec<Vec<u32>>,
    public: Vec<u32>,
    tree: Vec<Vec<i64>>,
    hash: Vec<Vec<i64>>,
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("../../../testdata/tree.json")).unwrap()
}

#[test]
fn model_rows_and_buses() {
    for v in vectors() {
        let env = Envelope::decode(&hex::decode(v.envelope).unwrap()).unwrap();
        let s = Statement {
            old: (!v.old.is_empty()).then(|| hex::decode(v.old).unwrap().try_into().unwrap()),
            new: Some(hex::decode(v.new).unwrap().try_into().unwrap()),
            tau: v.tau,
            n: env.batch.len() as u32,
        };
        let trace = env.trace(s, v.rows.len(), v.sharing).unwrap();
        assert_eq!(
            public_values(s)
                .unwrap()
                .map(|x| x.as_canonical_u32())
                .as_slice(),
            v.public
        );
        assert_eq!(v.public.len(), PUBLIC_WIDTH);
        let matrix = matrix(&trace);
        assert_eq!(matrix.width, WIDTH);
        assert_eq!(
            matrix
                .values
                .iter()
                .map(|x| x.as_canonical_u32())
                .collect::<Vec<_>>(),
            v.rows.concat(),
            "{}",
            v.name
        );
        let result = check(&v.rows, &v.public);
        assert!(result.failed.is_empty(), "{} {:?}", v.name, result.failed);
        assert_eq!(result.tree, v.tree, "{}", v.name);
        assert!(balanced(&result.tree));
        assert_eq!(result.hash, v.hash, "{}", v.name);
        let mut messages = result.hash;
        messages.extend(family_tuples(&trace.families));
        assert!(balanced(&messages), "{}", v.name);
    }
}

fn family_tuples(families: &[native::Family]) -> Vec<Vec<i64>> {
    let mut messages = Vec::new();
    for family in families {
        let (bytes, shifted, output): (&[u8], bool, i64) = match &family.message {
            Message::Value(m) => (m, true, 2),
            Message::Leaf(m) => (m, true, 5),
            Message::Node(m) | Message::Shared { new: m, .. } => (m, false, 5),
        };
        let mut blocks = bytes.to_vec();
        blocks.push(128);
        blocks.resize((bytes.len() + 9).next_multiple_of(64) - 8, 0);
        blocks.extend_from_slice(&(bytes.len() as u64 * 8).to_be_bytes());
        let mut emit = |idx: i64, piece: &[u8], shifted: bool| {
            let mut tuple = vec![-1, i64::from(family.id), idx];
            let limbs = if shifted {
                tuple.push(piece[0].into());
                &piece[1..31]
            } else {
                piece
            };
            tuple.extend(
                limbs
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| i64::from(u16::from_be_bytes(*p))),
            );
            tuple.push(if shifted { piece[31].into() } else { 0 });
            messages.push(tuple);
        };
        for (i, piece) in blocks.as_chunks::<32>().0.iter().enumerate() {
            emit(
                i as i64 + i as i64 / 2 + if shifted { 9 } else { 0 },
                piece,
                shifted,
            );
        }
        emit(output, &family.digest, false);
        if let Message::Shared {
            old_right,
            old_digest,
            ..
        } = &family.message
        {
            blocks[66..98].copy_from_slice(old_right);
            emit(6, &blocks[64..96], false);
            emit(7, &blocks[96..], false);
            emit(8, old_digest, false);
        }
    }
    messages
}

#[test]
fn named_model_rejections() {
    #[derive(Deserialize)]
    struct Case {
        rows: Vec<Vec<u32>>,
        public: Vec<u32>,
    }
    let cases: BTreeMap<String, Case> =
        serde_json::from_str(include_str!("../../../testdata/negative.json")).unwrap();
    assert_eq!(cases.len(), 22);
    for (name, case) in cases {
        let result = check(&case.rows, &case.public);
        assert_eq!(result.first, Some(name.as_str()), "{:?}", result.failed);
    }
}

#[test]
fn changed_rows_and_public_values() {
    #[derive(Deserialize)]
    struct Edit {
        base: usize,
        delta: Vec<(usize, usize, u32)>,
        expected: String,
    }
    let edits: BTreeMap<String, Edit> =
        serde_json::from_str(include_str!("../../../testdata/edits.json")).unwrap();
    let samples = vectors();
    for (name, edit) in edits {
        let source = &samples[edit.base];
        let mut rows = source.rows.clone();
        let mut public = source.public.clone();
        for (i, j, x) in edit.delta {
            if i == rows.len() {
                public[j] = x;
            } else {
                rows[i][j] = x;
            }
        }
        let result = check(&rows, &public);
        match edit.expected.as_str() {
            "bus TREE" => assert!(!balanced(&result.tree), "{name}"),
            "bus HASH" => {
                let mut entries = result.hash;
                entries.extend(receipts(&source.hash));
                assert!(!balanced(&entries), "{name}");
            }
            target => assert_eq!(result.first, Some(target), "{name}: {:?}", result.failed),
        }
        if name == "left index" {
            assert!(!balanced(&result.tree));
        }
        if name == "first junction" {
            assert!(result.failed.contains("T14.kN"));
        }
        if name == "two opaque children" {
            assert!(result.failed.contains("T12.one"));
        }
        if name == "old request without both children" {
            assert!(result.failed.contains("T7.ob"));
        }
    }
}

fn receipts(requests: &[Vec<i64>]) -> impl Iterator<Item = Vec<i64>> {
    requests.iter().cloned().map(|mut tuple| {
        tuple[0] = -tuple[0];
        tuple
    })
}

#[test]
fn changed_bus_entries() {
    let samples = vectors();
    let sample = &samples[3];
    let result = check(&sample.rows, &sample.public);
    let mut entries = result.hash.clone();
    entries.extend(receipts(&sample.hash));
    assert!(balanced(&entries));
    let find = |idx| sample.hash.iter().position(|t| t[2] == idx).unwrap();
    let piece = find(0);
    let shifted = find(9);
    let digest = find(5);
    let value = find(2);
    let mut changed = entries.clone();
    changed[piece][3] ^= 1;
    assert!(!balanced(&changed));
    let other = sample.hash.iter().rposition(|t| t[2] == 0).unwrap();
    changed = entries.clone();
    changed[piece][1] = entries[other][1];
    changed[other][1] = entries[piece][1];
    assert!(!balanced(&changed));
    changed = entries.clone();
    changed[piece][2] = entries[shifted][2];
    assert!(!balanced(&changed));
    changed = entries.clone();
    changed.remove(piece);
    assert!(!balanced(&changed));
    changed = entries.clone();
    changed[digest][1] = entries[value][1];
    assert!(!balanced(&changed));
    changed = entries.clone();
    for t in &mut changed[..sample.hash.len()] {
        if t[1] == entries[value][1] {
            t[1] = entries[piece][1];
        }
    }
    assert!(!balanced(&changed));
    changed = entries.clone();
    changed.retain(|t| t[0] < 0 || t[1] != entries[piece][1]);
    assert!(!balanced(&changed));
    changed = entries.clone();
    let old = sample.hash.iter().find(|t| t[2] == 8).unwrap();
    changed.push(old.clone());
    assert!(!balanced(&changed));
    let mut tree = result.tree;
    let i = tree.iter().position(|t| t[0] < 0).unwrap();
    tree[i][1] += 1;
    assert!(!balanced(&tree));
}
