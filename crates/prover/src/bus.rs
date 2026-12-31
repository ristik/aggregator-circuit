use super::*;
use native::Trace;
use p3_air::check_all_constraints;
use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::debug_util::{LookupDebugInstance, check_lookups};
use p3_matrix::dense::RowMajorMatrix;

fn fixture() -> (Trace, Statement) {
    let source: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/tree.json")).unwrap();
    let row = &source[5];
    let root = |name: &str| {
        Some(
            hex::decode(row[name].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    let envelope =
        Envelope::decode(&hex::decode(row["envelope"].as_str().unwrap()).unwrap()).unwrap();
    let statement = Statement {
        old: root("old"),
        new: root("new"),
        tau: row["tau"].as_u64().unwrap(),
        n: envelope.batch.len() as u32,
    };
    (envelope.trace(statement, 512, true).unwrap(), statement)
}

// Plonky3's debug assertions check the witness before proving. Exercise the
// verifier with actual proofs in the release build, where those checks are off.
#[test]
#[cfg_attr(debug_assertions, ignore = "requires release-mode prove_batch")]
fn mismatched_witnesses_are_refused() {
    let (mut tree, truth) = fixture();
    let families = tree
        .families
        .iter()
        .map(|f| family(&f.message))
        .collect::<Vec<_>>();
    let plan = hash_air::pack(&families, &[512, 512]).unwrap();
    assert!(!plan.instances[1].families().is_empty());
    let rate = Rate::Quarter;
    let shape = Shape::new(rate, 9, 2).unwrap();
    let setup = Setup::cached(shape).unwrap();
    let mut matrices = vec![tree_air::matrix(&tree)];
    matrices.extend(plan.instances.iter().map(|i| hash_air::fill(i, &families)));
    let verify_claim = |matrices: &[RowMajorMatrix<BabyBear>], claim: Statement| {
        let public = setup.public_values(claim).unwrap();
        let refs = matrices.iter().collect::<Vec<_>>();
        let instances = StarkInstance::new_multiple(&setup.airs, &refs, &public);
        let proof = prove_batch(&setup.config, &instances, &setup.data).unwrap();
        let bytes = verifier::encode(shape, claim, &proof).unwrap();
        verifier::verify(&bytes, claim, rate)
    };
    // Keep the original stream IDs while the second Hash instance uses its base.
    assert_eq!(
        verify_claim(&matrices, truth),
        Err(verifier::Error::InvalidProof)
    );
    tree.rows = renumber(&tree.rows, &plan).collect();
    matrices[0] = tree_air::matrix(&tree);
    verify_claim(&matrices, truth).unwrap();
    let changed = |mut digest: native::Digest| {
        digest[0] ^= 1;
        digest
    };
    for claim in [
        Statement {
            tau: truth.tau + 1,
            ..truth
        },
        Statement {
            n: truth.n + 1,
            ..truth
        },
        Statement {
            new: truth.new.map(changed),
            ..truth
        },
        Statement {
            old: truth.old.map(changed),
            ..truth
        },
    ] {
        assert_eq!(
            verify_claim(&matrices, claim),
            Err(verifier::Error::InvalidProof)
        );
    }
    matrices.swap(1, 2);
    assert_eq!(
        verify_claim(&matrices, truth),
        Err(verifier::Error::InvalidProof)
    );
}

#[test]
fn real_tree_and_hash_requests() {
    let (mut tree, statement) = fixture();
    let families = tree
        .families
        .iter()
        .map(|f| family(&f.message))
        .collect::<Vec<_>>();
    let plan = hash_air::pack(&families, &[512, 512]).unwrap();
    tree.rows = renumber(&tree.rows, &plan).collect();
    let shape = Shape::new(Rate::Quarter, 9, 2).unwrap();
    let setup = Setup::new(shape).unwrap();
    let public = setup.public_values(statement).unwrap();
    let hashes = |families: &[Family]| {
        plan.instances
            .iter()
            .map(|i| hash_air::fill(i, families))
            .collect::<Vec<_>>()
    };
    let check = |tree: &Trace, hashes: &[RowMajorMatrix<BabyBear>]| {
        let matrix = tree_air::matrix(tree);
        let inputs = std::iter::once(&matrix)
            .chain(hashes)
            .enumerate()
            .map(|(i, main_trace)| LookupDebugInstance {
                main_trace,
                preprocessed_trace: &None,
                public_values: &public[i],
                periodic_columns: &[],
                lookups: &setup.data.common.lookups[i],
                permutation_challenges: &[],
            })
            .collect::<Vec<_>>();
        check_lookups(&inputs);
    };
    let reject = |tree: &Trace, hashes: &[RowMajorMatrix<BabyBear>]| {
        let err = std::panic::catch_unwind(|| check(tree, hashes)).unwrap_err();
        assert!(
            err.downcast_ref::<String>()
                .unwrap()
                .contains("Lookup mismatch")
        );
    };
    let correct = hashes(&families);
    check(&tree, &correct);
    let leaves = tree
        .rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kl == 1)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let shared = tree.rows.iter().position(|r| r.share == 1).unwrap();
    let first = leaves[0];
    let second = leaves[1];
    let mut changed = Trace {
        rows: tree.rows.clone(),
        families: vec![],
    };
    changed.rows[first].lh1[0] ^= 1;
    reject(&changed, &correct);
    changed.rows.clone_from(&tree.rows);
    let another = tree.rows[second].h1;
    changed.rows[first].h1 = another;
    reject(&changed, &correct);
    changed.rows.clone_from(&tree.rows);
    changed.rows[shared].mido += 1;
    reject(&changed, &correct);
    changed.rows.clone_from(&tree.rows);
    changed.rows[shared].lh0[0] ^= 1;
    let report = check_all_constraints(
        &tree_air::TreeAir,
        &tree_air::matrix(&changed),
        &public[0],
        None,
    );
    assert!(!report.failures.is_empty());
    changed.rows.clone_from(&tree.rows);
    changed.rows[shared].ob = 0;
    reject(&changed, &correct);
    changed.rows.clone_from(&tree.rows);
    changed.rows[first].kl = 0;
    reject(&changed, &correct);

    let values = families
        .iter()
        .enumerate()
        .filter_map(|(i, f)| match f {
            Family::One(block) => Some((i, *block)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let (a, mut left) = values[0];
    let (b, mut right) = values[1];
    let mut swapped = families.clone();
    left.bytes[..32].swap_with_slice(&mut right.bytes[..32]);
    swapped[a] = Family::One(left);
    swapped[b] = Family::One(right);
    reject(&tree, &hashes(&swapped));
    let mut wrong_form = families.clone();
    let index = families
        .iter()
        .position(|f| matches!(f,Family::Two(x,_) if x.packing==Packing::Aligned))
        .unwrap();
    let Family::Two(mut node, tail) = families[index] else {
        unreachable!()
    };
    node.packing = Packing::Shifted;
    wrong_form[index] = Family::Two(node, tail);
    reject(&tree, &hashes(&wrong_form));

    let mut missing = correct.clone();
    // Drop the first shifted piece on the first value's R0 row.
    let row = plan.instances[0]
        .families()
        .iter()
        .take_while(|&&i| i != a)
        .map(|&i| families[i].rows())
        .sum::<usize>()
        + 1;
    missing[0].values[row * hash_air::WIDTH] = BabyBear::ZERO;
    reject(&tree, &missing);

    let mut continued = families.clone();
    let value = values[0].1;
    continued[a] = Family::Two(
        value,
        Block {
            out: false,
            ..value
        },
    );
    let extra = hash_air::pack(&continued, &[512, 512]).unwrap();
    let extra_hashes = extra
        .instances
        .iter()
        .map(|i| hash_air::fill(i, &continued))
        .collect::<Vec<_>>();
    reject(&tree, &extra_hashes);
}
