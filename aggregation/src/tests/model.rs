//! End, public values and the used History and Tree rows equal those of the separate
//! model in `model/spans.py`. Hash tables and padding are not compared.
use super::{omit::Omit, shard::*, spans::*, *};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use serde_json::Value;
use std::collections::BTreeMap;

/// SHA-256 of the rows, with the message numbers replaced in the order of appearance.
fn digest<'a, const N: usize>(
    rows: impl Iterator<Item = &'a [F; N]>,
    columns: [usize; 2],
    numbers: &mut BTreeMap<F, usize>,
) -> String {
    let mut out = vec![];
    for row in rows {
        for (i, &cell) in row.iter().enumerate() {
            let next = numbers.len();
            let cell = match columns.contains(&i) {
                true => *numbers.entry(cell).or_insert(next) as u32,
                false => cell.as_canonical_u32(),
            };
            out.extend(cell.to_le_bytes());
        }
    }
    hex::encode(sha(&[&out]))
}

#[test]
fn tables_equal_the_model() {
    let file: Value = serde_json::from_str(include_str!("../../testdata/spans.json")).unwrap();
    for (i, span) in file.as_array().unwrap().iter().enumerate() {
        let steps = load(span);
        let input = input(&steps);
        let (end, t) = input.fill().unwrap();
        assert_eq!(end, steps.last().unwrap().end);
        let public: Vec<_> = t.public[0]
            .iter()
            .map(|x| x.as_canonical_u32().into())
            .collect();
        assert_eq!(Value::Array(public), span["public"], "span {i}");

        let mut numbers = BTreeMap::from([(F::ZERO, 0)]);
        let history = t.tables[0].values.as_chunks::<{ WIDTH }>().0.iter();
        let history = history.take(65 * (steps.len() + 2));
        assert_eq!(
            digest(history, [22, 23], &mut numbers),
            span["history"],
            "span {i}"
        );
        let tree = t.tables[1]
            .values
            .as_chunks::<{ tree_air::WIDTH }>()
            .0
            .iter();
        let tree = tree.skip_while(|row| row[..5] == [F::ZERO; 5]);
        let numbers_of = [tree_air::MIDN, tree_air::MIDO];
        assert_eq!(
            digest(tree, numbers_of, &mut numbers),
            span["tree"],
            "span {i}"
        );
        assert_eq!(Omit::default().check(&t), Ok(()));
    }
}
