use super::*;
use crate::columns::*;
use p3_air::{AirLayout, check_all_constraints};
use p3_baby_bear::BabyBear as F;
use p3_field::{PrimeCharacteristicRing, PrimeField32, extension::BinomialExtensionField};
use p3_lookup::{InteractionSymbolicBuilder, LogUpGadget, Lookups};
use p3_matrix::dense::RowMajorMatrix;
use sha2::{Digest, Sha256};

mod batch;

type EF = BinomialExtensionField<F, 5>;

#[test]
fn symbolic_layout() {
    let layout = AirLayout::from_air::<F>(&HashAir);
    assert_eq!(layout.main_width, 496);
    assert_eq!(layout.num_public_values, 1);
    let builder = InteractionSymbolicBuilder::<F, EF>::from_air(&HashAir, layout);
    let constraints = builder.base_constraints();
    assert_eq!(constraints.len(), 635);
    assert_eq!(
        constraints.iter().map(|x| x.degree_multiple()).max(),
        Some(3)
    );
    let groups = builder.exclusive_interactions();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].bus_name, HASH);
    assert_eq!(groups[0].branches.len(), 3);
    for branch in &groups[0].branches {
        assert_eq!(branch.fields.len(), 19);
        assert!(branch.fields.iter().all(|x| x.degree_multiple() <= 1));
        assert_eq!(branch.flag.degree_multiple(), 1);
        assert_eq!(branch.count_weight, 1);
    }
    let lookups = Lookups::<F>::from_air::<EF, _>(&HashAir).unwrap();
    assert_eq!(lookups.total_count_weight(), 1);
    assert_eq!(
        p3_batch_stark::symbolic::get_max_constraint_degree::<F, EF, _, _>(
            &HashAir,
            layout,
            512,
            &lookups,
            &LogUpGadget
        ),
        3
    );
}

fn padded(message: &[u8], packing: Packing) -> Vec<Block> {
    let mut bytes = message.to_vec();
    bytes.push(128);
    bytes.resize((bytes.len() + 8).next_multiple_of(64) - 8, 0);
    bytes.extend_from_slice(&(message.len() as u64 * 8).to_be_bytes());
    let count = bytes.len() / 64;
    bytes
        .as_chunks::<64>()
        .0
        .iter()
        .enumerate()
        .map(|(i, bytes)| Block {
            bytes: *bytes,
            packing,
            out: i + 1 == count,
        })
        .collect()
}

fn digest(row: &[F]) -> [u8; 32] {
    let mut bytes = [0; 32];
    for i in 0..8 {
        let start = if i < 4 { A } else { E } + 32 * (3 - i % 4);
        let value = (0..32)
            .map(|k| row[start + k].as_canonical_u32() << k)
            .sum::<u32>();
        bytes[i * 4..i * 4 + 4].copy_from_slice(&value.to_be_bytes());
    }
    bytes
}

#[test]
fn random_messages_match_sha2() {
    let mut seed = 42u64;
    let mut random = |len| {
        (0..len)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 56) as u8
            })
            .collect::<Vec<_>>()
    };
    let mut families = Vec::new();
    let mut expected = Vec::new();
    for i in 0..32 {
        let msg = random(i * 55 / 31);
        families.push(Family::One(padded(&msg, Packing::Shifted)[0]));
        expected.push(Sha256::digest(&msg));
        let msg = random(56 + i * 63 / 31);
        let blocks = padded(&msg, Packing::Shifted);
        families.push(Family::Two(blocks[0], blocks[1]));
        expected.push(Sha256::digest(&msg));
        let left = random(98);
        let mut right = left[..64].to_vec();
        right.extend(random(34));
        let first = padded(&left, Packing::Aligned);
        let second = padded(&right, Packing::Aligned);
        families.push(Family::Shared(first[0], first[1], second[1]));
        expected.extend([Sha256::digest(&left), Sha256::digest(&right)]);
    }
    let plan = pack(&families, &[4096]).unwrap();
    let trace = fill(&plan.instances[0], &families);
    let report = check_all_constraints(&HashAir, &trace, &[F::ZERO], Some(1));
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    let got = trace
        .values
        .as_chunks::<WIDTH>()
        .0
        .iter()
        .filter(|row| row[OUT] == F::ONE)
        .map(|row| digest(row))
        .collect::<Vec<_>>();
    assert_eq!(got.len(), expected.len());
    for (got, expected) in got.iter().zip(expected) {
        assert_eq!(got.as_slice(), expected.as_slice());
    }
}

#[test]
fn whole_family_packing_and_renumbering() {
    let block = padded(b"abc", Packing::Shifted)[0];
    let one = Family::One(block);
    let two = Family::Two(block, block);
    let shared = Family::Shared(block, block, block);
    let families = [one, two, shared].repeat(16);
    let plan = pack(&families, &[512; 4]).unwrap();
    let mut seen = vec![false; families.len()];
    for (j, instance) in plan.instances.iter().enumerate() {
        assert_eq!(instance.base(), base(j));
        assert_eq!(base(j), (j as u32) << 24);
        let mut used = 0;
        for (i, &index) in instance.families().iter().enumerate() {
            assert!(!seen[index]);
            seen[index] = true;
            used += families[index].rows();
            assert_eq!(plan.mids[index], instance.base() + 1 + i as u32);
        }
        assert!(used <= instance.height());
        let trace = fill(instance, &families);
        assert!(
            check_all_constraints(&HashAir, &trace, &[F::from_u32(base(j))], Some(1))
                .failures
                .is_empty()
        );
    }
    assert!(seen.into_iter().all(|v| v));
    assert!(pack(&families, &[512; 3]).is_none());
    assert!(pack(&families, &[512; 5]).is_none());
    // First fit leaves 26 and 22 rows before the final 35-row family.
    // A different allocation could fit 3 + 13 and 24 + 2 families.
    let mut tight = vec![one; 27];
    tight.extend([two; 15]);
    assert!(pack(&tight, &[512, 512]).is_none());

    // Exactly full bins require a different allocation of shared families.
    let mut exact = vec![shared; 2473];
    exact.extend(vec![two; 3457]);
    exact.extend(vec![one; 560]);
    assert!(pack(&exact, &[65536; 4]).is_none());

    // At the sufficient bound, the final shared family still fits.
    let mut boundary = Vec::new();
    for _ in 0..3 {
        boundary.extend([two; 8]);
        boundary.extend([one; 10]);
    }
    boundary.extend([two; 9]);
    boundary.extend([one; 8]);
    boundary.push(shared);
    assert_eq!(
        boundary.iter().map(Family::rows).sum::<usize>() + 52 * 3,
        512 * 4
    );
    assert!(pack(&boundary, &[512; 4]).is_some());
}

// DebugConstraintBuilder numbers assertions in evaluation order. Distinguish
// the individual parts even where two constraints share a design label.
fn part(index: usize) -> &'static str {
    match index {
        0..128 => "H1.a",
        128..256 => "H1.e",
        256..384 => "H1.w",
        384..391 => [
            "H1.fIv", "H1.fIc", "H1.fF", "H1.pc1", "H1.pc2", "H1.pa", "H1.out",
        ][index - 384],
        391..407 => "H1.s",
        407 => "H2",
        408..456 => ["H3.ye", "H3.ya", "H3.yw", "H4.ve", "H4.va", "H4.vw"][(index - 408) % 6],
        456..459 => ["H5.pa", "H5.out", "H5.pc"][index - 456],
        459..491 => ["H6.a", "H7.a", "H6.e", "H7.e"][(index - 459) % 8 / 2],
        491..507 => "H8.s",
        507 => "H8.fF",
        508 => "H8.fIc",
        509 => "H8.mid",
        510 => "H9",
        511..526 => "H10.shift",
        526..539 => [
            "H10.F",
            "H10.I_then_R0",
            "H10.R0_from",
            "H10.Iv_after",
            "H10.Ic_afterF",
            "H10.Ic_pc1",
            "H10.chain_pc",
            "H10.pc1_const",
            "H10.pc2_const",
            "H10.pc_chain",
            "H10.pc_copy",
            "H10.pc_iv",
            "H10.mid",
        ][index - 526],
        539..587 => [
            "H11.load",
            "H11.load",
            "H11.carry",
            "H11.carry",
            "H11.ff_lo",
            "H11.ff_hi",
        ][(index - 539) % 6],
        587..635 => [
            "H12.lo", "H12.hi", "H13.lo", "H13.hi", "H14.d3", "H14.d3", "H14.d2", "H14.d2",
            "H14.d1", "H14.d1", "H14.lo", "H14.hi",
        ][(index - 587) % 12],
        _ => panic!("unexpected constraint {index}"),
    }
}

#[test]
fn random_rows_match_model_evaluations() {
    use p3_air::DebugConstraintBuilder;
    use p3_matrix::{dense::RowMajorMatrixView, stack::ViewPair};
    use std::collections::BTreeMap;

    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/hash_eval.json")).unwrap();
    let field = |v: &serde_json::Value| F::from_u64(v.as_u64().unwrap());
    let public = [field(&vector[0])];
    let rows = vector[1].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let rows = rows
        .iter()
        .map(|row| {
            let cells = row.as_array().unwrap();
            assert_eq!(cells.len(), WIDTH);
            cells.iter().map(field).collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let builder =
        InteractionSymbolicBuilder::<F, EF>::from_air(&HashAir, AirLayout::from_air::<F>(&HashAir));
    let constraints = builder.base_constraints();
    let branches = &builder.exclusive_interactions()[0].branches;
    for i in 0..3 {
        let main = ViewPair::new(
            RowMajorMatrixView::new_row(rows[i].as_slice()),
            RowMajorMatrixView::new_row(rows[(i + 1) % 3].as_slice()),
        );
        let empty = RowMajorMatrixView::new(&[], 0);
        let row = DebugConstraintBuilder::new(
            i,
            main,
            ViewPair::new(empty, empty),
            &public,
            F::from_bool(i == 0),
            F::from_bool(i == 2),
            F::from_bool(i != 2),
            &[],
        );
        let mut offsets = BTreeMap::new();
        for (index, expression) in constraints.iter().enumerate() {
            let name = part(index);
            let offset = offsets.entry(name).or_insert(0usize);
            let expected = field(&vector[2][i][name][*offset]);
            assert_eq!(
                expression.resolve(&row),
                expected,
                "row {i}, {name}, constraint {index}"
            );
            *offset += 1;
        }
        assert_eq!(offsets.values().sum::<usize>(), 635);
        for (j, branch) in branches.iter().enumerate() {
            let expected = &vector[3][i][j];
            assert_eq!(branch.flag.resolve(&row), field(&expected[0]));
            assert_eq!(branch.count.resolve(&row), field(&expected[1]));
            for (k, expression) in branch.fields.iter().enumerate() {
                assert_eq!(
                    expression.resolve(&row),
                    field(&expected[2][k]),
                    "row {i}, branch {j}, field {k}"
                );
            }
        }
    }
}

#[test]
fn model_tables_fail_only_the_named_part() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/hash.json")).unwrap();
    let cases = vectors.as_object().unwrap();
    assert_eq!(cases.len(), 50);
    for (name, table) in cases {
        let base = F::from_u64(table[0].as_u64().unwrap());
        let mut values = Vec::new();
        for row in table[1].as_array().unwrap() {
            let mut cells = [F::ZERO; WIDTH];
            for (i, digit) in row[0].as_str().unwrap().chars().rev().enumerate() {
                let bits = digit.to_digit(16).unwrap();
                for b in 0..4 {
                    cells[4 * i + b] = F::from_u32((bits >> b) & 1);
                }
            }
            for pair in row[1].as_array().unwrap() {
                cells[pair[0].as_u64().unwrap() as usize] = F::from_u64(pair[1].as_u64().unwrap());
            }
            let tail = row[2].as_array().unwrap();
            assert_eq!(tail.len(), WIDTH - C);
            for (cell, value) in cells[C..].iter_mut().zip(tail) {
                *cell = F::from_u64(value.as_u64().unwrap());
            }
            values.extend(cells);
        }
        let trace = RowMajorMatrix::new(values, WIDTH);
        let report = check_all_constraints(&HashAir, &trace, &[base], None);
        assert!(!report.failures.is_empty(), "{name}");
        for failure in report.failures {
            assert_eq!(part(failure.constraint), name, "{failure:?}");
        }
    }
}

#[test]
fn changed_cells() {
    let block = padded(b"abc", Packing::Shifted)[0];
    let families = [Family::Shared(block, block, block), Family::One(block)];
    let plan = pack(&families, &[512]).unwrap();
    let trace = fill(&plan.instances[0], &families);
    let check = |changed: &RowMajorMatrix<F>, label: &str| {
        let report = check_all_constraints(&HashAir, changed, &[F::ZERO], None);
        assert!(
            report
                .failures
                .iter()
                .any(|f| part(f.constraint).starts_with(label)),
            "{label}: {:?}",
            report.failures
        );
    };
    for (row, col, label) in [
        (8, A + 37, "H13"),
        (2, W + 73, "H12"),
        (8, W + 3, "H14"),
        (8, hc(2, 1, 0), "H11.carry"),
        (17, E + 7, "H11.ff"),
        (17, W + 3, "H11.ff"),
        (2, D1 + 2, "H14.d1"),
        (8, S + 7, "H10.shift"),
        (35, A + 65, "H7.a"),
        (53, E + 3, "H6.e"),
        (8, MID, "H10.mid"),
        (34, PC1, "H10.pc1_const"),
        (8, PA, "H5.pa"),
        (8, OUT, "H5.out"),
        (8, FIV, "H10.Iv_after"),
        (72, S, "H10.R0_from"),
        (18, FIC, "H10.Ic_pc1"),
        (35, S, "H10.chain_pc"),
    ] {
        let mut changed = trace.clone();
        let cell = &mut changed.values[row * WIDTH + col];
        *cell = F::ONE - *cell;
        check(&changed, label);
    }
    for (eq, label) in [(0, "H4.ve"), (2, "H4.vw")] {
        let mut changed = trace.clone();
        let offset = (5..=16)
            .flat_map(|row| (0..4).map(move |k| row * WIDTH + cc(k, eq, 0, 0)))
            .find(|&i| changed.values[i] != F::ZERO)
            .unwrap();
        changed.values[offset] -= F::ONE;
        changed.values[offset + 1] += F::TWO;
        check(&changed, label);
    }
    let truncated = RowMajorMatrix::new(trace.values[..16 * WIDTH].to_vec(), WIDTH);
    check(&truncated, "H9");
}

#[test]
#[ignore = "release-mode trace timing"]
fn fill_2_18() {
    let block = padded(&[7; 40], Packing::Shifted)[0];
    let node = padded(&[8; 98], Packing::Aligned);
    let mut families = vec![Family::One(block); 250];
    families.extend([Family::Two(node[0], node[1]); 3850]);
    families.extend([Family::Shared(node[0], node[1], node[1]); 1300]);
    let plan = pack(&families, &[1 << 18]).unwrap();
    let start = std::time::Instant::now();
    let trace = fill(&plan.instances[0], &families);
    let elapsed = start.elapsed();
    assert_eq!(trace.values.len(), WIDTH * (1 << 18));
    eprintln!(
        "fill 2^18 rows, {} threads, {elapsed:?}",
        rayon::current_num_threads()
    );
}
