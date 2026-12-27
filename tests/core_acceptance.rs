//! Stable decision reference for the no-default-features workspace build.

#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;
#[path = "support/vectors/mod.rs"]
mod vectors;

use std::{collections::BTreeSet, convert::Infallible, path::Path};

use decisions::{CONFORMANCE, id, replay_vector};
use homefield::authority::canonical::document_hash;
use serde_json::Value;
use vector_inputs::{Pass, Read};
use vectors::Vector;

const CASES: usize = 49;
const REFERENCE: &str = include_str!("fixtures/core-decisions.tsv");

fn replay(cases: &[Vector]) -> Vec<String> {
    assert_eq!(
        cases.len(),
        CASES,
        "incomplete pinned core vector inventory"
    );
    let mut ids = BTreeSet::new();
    let mut approval_passes = 0;
    let mut unreadable_defaults = 0;

    let rows = cases
        .iter()
        .enumerate()
        .map(|(sequence, case)| {
            let decision = case
                .check(|input| Ok::<_, Infallible>(replay_vector(input, id(sequence))))
                .unwrap_or_else(|error| panic!("{error}"));
            let decision_id = decision["id"].as_str().unwrap();
            assert!(
                ids.insert(decision_id.to_owned()),
                "duplicate {decision_id}"
            );
            approval_passes += usize::from(matches!(case.inputs.state.pass, Pass::Second { .. }));
            if case.inputs.defaults == Read::Unreadable {
                assert_eq!(decision["refusal"], "policy_unreadable");
                assert_eq!(decision["policy_digest"], Value::Null);
                assert_eq!(decision["compiled_digest"], Value::Null);
                unreadable_defaults += 1;
            }
            let digest = document_hash(&decision).unwrap();
            format!("{}\t{decision_id}\t{digest}", case.id)
        })
        .collect();

    assert_eq!((approval_passes, unreadable_defaults), (5, 2));
    rows
}

fn pinned_cases() -> Vec<Vector> {
    vectors::load_core(Path::new(CONFORMANCE)).unwrap_or_else(|error| {
        panic!("{error}\nRun `scripts/fetch-spec.sh` from the checkout root.")
    })
}

#[test]
fn published_decisions_match_the_core_reference() {
    let cases = pinned_cases();
    let actual = replay(&cases);
    let repeated = replay(&cases);
    for row in &actual {
        println!("core-reference\t{row}");
    }
    assert_eq!(actual, repeated, "core replay must be deterministic");
    let expected = REFERENCE.lines().collect::<Vec<_>>();
    assert_eq!(expected.len(), CASES, "incomplete decision reference");
    for (actual, expected) in actual.iter().zip(expected) {
        assert_eq!(actual, expected, "core decision drift");
    }
    println!("49/49 decisions, including five approval passes and two unreadable defaults");
}

#[test]
#[should_panic(expected = "incomplete pinned core vector inventory")]
fn missing_published_case_fails_qualification() {
    let mut cases = pinned_cases();
    assert_eq!(cases.len(), CASES);
    cases.remove(CASES / 2);
    replay(&cases);
}
