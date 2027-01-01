#![allow(clippy::type_complexity)] // tables of cases

mod control;
mod deletion;
mod model;
mod omit;
mod recombine;
mod refusals;
mod spans;
mod symbolic;

use crate::proof::{Circuit, Table};
use crate::shard;
use crate::trace::{Filled, Input, Witness};
use crate::{F, State, columns::Row, columns::WIDTH, tree_air};
use history::Shard;
use native::Row as Tape;

const ROOT: &[u8] = &[0x80];

fn shard(id: &[u8]) -> Shard {
    Shard::from_bytes(id).unwrap()
}

fn input(steps: &[shard::Step]) -> Input {
    let changes: Vec<_> = steps.iter().map(|s| (s.entry, &s.proof[..])).collect();
    Input::new(steps[0].start, &steps[0].peaks, &changes).unwrap()
}

/// Lay out any input, right or wrong.
fn fill(input: &Input) -> Filled {
    fill_with(input, |_| {})
}

fn fill_with(input: &Input, edit: impl FnOnce(&mut Witness)) -> Filled {
    let mut witness = Witness::default();
    let end = witness.history(input);
    witness.trees(input).unwrap();
    edit(&mut witness);
    let shard = input.start.shard;
    witness
        .assemble(input.start, State { shard, ..end })
        .unwrap()
}

fn edit_history(t: &mut Filled, row: usize, edit: impl FnOnce(&mut Row<F>)) {
    let cells = &mut t.tables[0].values[row * WIDTH..][..WIDTH];
    let mut r = Row::read(cells);
    edit(&mut r);
    let mut out = vec![];
    r.append(&mut out);
    cells.copy_from_slice(&out);
}

/// Row of the Tree table, counted from its end.
fn tree_row(t: &mut Filled, from_end: usize) -> &mut [F] {
    let width = tree_air::WIDTH;
    let start = t.tables[1].values.len() - (from_end + 1) * width;
    &mut t.tables[1].values[start..][..width]
}

fn edit_tape(cells: &mut [F], edit: impl FnOnce(&mut Tape<F>)) {
    let mut row = Tape::from_slice(&cells[..native::WIDTH]).unwrap();
    edit(&mut row);
    for (cell, value) in cells.iter_mut().zip(row.cells()) {
        *cell = value;
    }
}

/// Prove without any check of the witness and let the verifier decide.
fn accepted(t: &Filled) -> bool {
    let circuit = Circuit::cached(t.shape);
    let proof = circuit.prove(t).unwrap();
    circuit.verify(&proof, &t.public[0]).is_ok()
}

#[track_caller]
fn refuse(label: &str, t: Filled) {
    assert!(!accepted(&t), "accepted: {label}");
}

fn tables(t: &Filled) -> &'static [Table] {
    &Circuit::cached(t.shape).airs
}
