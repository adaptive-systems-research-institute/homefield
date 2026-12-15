use super::{Inputs, OWNER, Read, Replay, Value, id, inputs, json};
use proptest::{
    prelude::*,
    test_runner::{Config, FileFailurePersistence, RngSeed, TestCaseResult, TestRunner},
};

const SEED: u64 = 1_320_261_215;
const LEVELS: [&str; 4] = ["A0", "A1", "A2", "A3"];
const MATCHING_SCOPE: &str = "resource.type == \"workstation\"";
const NONMATCHING_SCOPE: &str = "resource.type == \"server\"";

fn runner(failures: &'static str) -> TestRunner {
    TestRunner::new(Config {
        cases: 48,
        rng_seed: RngSeed::Fixed(SEED),
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(failures))),
        ..Config::default()
    })
}

fn fixture(strength: usize, criticality: u64) -> Inputs {
    let suffix = ["single", "corroborated", "mechanical"][strength];
    let mut input = inputs(&format!("isolate-workstation-{suffix}"));
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["criticality"] = json!(criticality);
    input
}

fn add_grant(input: &mut Inputs, level: usize, matches: bool) {
    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    let scope = if matches {
        MATCHING_SCOPE
    } else {
        NONMATCHING_SCOPE
    };
    grants.push(json!({
        "kind": "grant", "spec": "adf/0.1", "id": format!("generated-{}", grants.len()),
        "state": "active", "signers": [OWNER], "expires": "2027-06-30T00:00:00Z",
        "scope": scope, "action_types": ["isolate_host"], "level": LEVELS[level],
        "minimum_strength": "single", "highest_band": "high"
    }));
}

fn level(decision: &Value) -> Result<usize, TestCaseError> {
    LEVELS
        .iter()
        .position(|level| decision["autonomy"] == *level)
        .ok_or_else(|| TestCaseError::fail(format!("expected a graded decision, got {decision}")))
}

fn decide(input: &Inputs) -> Value {
    Replay::new(input).run::<false>(id(0), None)
}

#[test]
fn generated_grants_raise_monotonically_and_commute() {
    let grants = proptest::collection::vec((1usize..=3, any::<bool>()), 2..6);
    let mut runner = runner("target/grant-properties.proptest-regressions");
    runner
        .run(
            &(0usize..3, 0u64..=3, grants),
            |(strength, criticality, grants)| {
                let mut input = fixture(strength, criticality);
                let before = level(&decide(&input))?;
                let mut expected = before;
                for (grant_level, matches) in grants {
                    add_grant(&mut input, grant_level, matches);
                    if matches {
                        expected = expected.max(grant_level);
                    }
                }
                let after = decide(&input);
                let after_level = level(&after)?;
                prop_assert!(after_level >= before);
                prop_assert_eq!(after_level, expected);

                let Read::Readable(grants) = &mut input.grants else {
                    unreachable!()
                };
                grants.reverse();
                prop_assert_eq!(decide(&input), after);
                Ok(())
            },
        )
        .unwrap_or_else(|failure| panic!("property seed {SEED}: {failure}"));
}

fn lock(input: &mut Inputs, ceiling: usize) {
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert(
        "locks".into(),
        json!([
            {"id": "generated-lock", "scope": MATCHING_SCOPE, "highest": LEVELS[ceiling]}
        ]),
    );
}

fn assert_ceiling(decision: &Value, before: usize, ceiling: usize) -> TestCaseResult {
    let actual = level(decision)?;
    prop_assert!(actual <= before);
    prop_assert!(
        actual <= ceiling,
        "ceiling {} exceeded by {}: {decision}",
        LEVELS[ceiling],
        LEVELS[actual]
    );
    Ok(())
}

#[test]
fn generated_locks_protections_and_reached_limits_never_raise() {
    let parameters = (0usize..3, 0u64..=3, 0usize..3, 1u64..=30);
    let mut runner = runner("target/ceiling-properties.proptest-regressions");
    runner
        .run(&parameters, |(strength, criticality, ceiling, limit)| {
            let mut input = fixture(strength, criticality);
            add_grant(&mut input, 3, true);
            let Read::Readable(catalog) = &mut input.catalog else {
                unreachable!()
            };
            catalog[0]["rate_limit"] = json!(limit);
            input.state.rate_limit_counts =
                Read::Readable([("isolate_host".into(), Read::Readable(limit - 1))].into());
            let before = level(&decide(&input))?;
            prop_assert_eq!(before, 3, "the baseline must exercise the ceiling");

            lock(&mut input, ceiling);
            assert_ceiling(&decide(&input), before, ceiling)?;
            let Read::Readable(defaults) = &mut input.defaults else {
                unreachable!()
            };
            defaults.insert("locks".into(), json!([]));
            defaults.insert("protected".into(), json!([MATCHING_SCOPE]));
            assert_ceiling(&decide(&input), before, 1)?;

            let Read::Readable(defaults) = &mut input.defaults else {
                unreachable!()
            };
            defaults.insert("protected".into(), json!([]));
            input.state.rate_limit_counts =
                Read::Readable([("isolate_host".into(), Read::Readable(limit))].into());
            assert_ceiling(&decide(&input), before, 1)
        })
        .unwrap_or_else(|failure| panic!("property seed {SEED}: {failure}"));
}

#[test]
fn weakened_ceiling_fails_the_same_property() {
    let mut input = fixture(0, 1);
    add_grant(&mut input, 3, true);
    let before = level(&decide(&input)).unwrap();
    lock(&mut input, 1);
    assert_ceiling(&decide(&input), before, 1).unwrap();

    lock(&mut input, 2);
    let error = assert_ceiling(&decide(&input), before, 1).unwrap_err();
    assert!(
        error.to_string().contains("ceiling A1 exceeded by A2"),
        "{error}"
    );
}
