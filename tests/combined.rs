//! Cross-feature controls and the CI entry point for the serial matrix.

#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;

use std::{env, path::PathBuf, process::Command};

use decisions::published;
use homefield::formats::{Kind, Problem, parse_document_as};
use serde_json::{Value, json};

#[test]
fn workspace_ci_qualifies_the_feature_matrix() {
    if env::var_os("HOMEFIELD_MATRIX_CHILD").is_some()
        || env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
    {
        return;
    }
    let logs = PathBuf::from(env::var_os("RUNNER_TEMP").expect("GitHub Actions runner temp"))
        .join("homefield-feature-matrix");
    let status = Command::new("python3")
        .arg("scripts/check-feature-matrix.py")
        .arg("--logs")
        .arg(logs)
        .arg("--cargo")
        .arg(env!("CARGO"))
        .status()
        .expect("launch the feature matrix");
    assert!(status.success(), "feature matrix exited with {status}");
}

#[test]
fn disabled_inputs_retain_their_document_boundary() {
    let base = published("two-grants-highest-level");
    for (enabled, kind, original, field, value) in [
        (
            cfg!(feature = "l2"),
            Kind::Defaults,
            &base["defaults"],
            "after_human_reversal",
            json!({"hold_at":"A1", "for":"7d"}),
        ),
        (
            cfg!(feature = "l3"),
            Kind::Grant,
            &base["grants"][1],
            "conditions",
            json!(["working_hours"]),
        ),
        (
            cfg!(feature = "l4"),
            Kind::ActionRequest,
            &base["request"],
            "origin",
            json!("person_started"),
        ),
        (
            cfg!(feature = "l4"),
            Kind::Grant,
            &base["grants"][1],
            "origins",
            json!(["rule"]),
        ),
        (
            cfg!(feature = "l5"),
            Kind::Finding,
            &base["findings"][0],
            "confidence",
            json!(80),
        ),
        (
            cfg!(feature = "l5"),
            Kind::Grant,
            &base["grants"][1],
            "minimum_confidence",
            json!(80),
        ),
        (
            cfg!(feature = "l6"),
            Kind::FindingClass,
            &base["finding_classes"][0],
            "position",
            json!("established"),
        ),
        (
            cfg!(feature = "l6"),
            Kind::Grant,
            &base["grants"][1],
            "positions",
            json!(["established"]),
        ),
        (
            cfg!(feature = "l11"),
            Kind::Asset,
            &base["estate"][0],
            "decoy",
            json!(true),
        ),
        (
            cfg!(feature = "l12"),
            Kind::Grant,
            &base["grants"][1],
            "finding_classes",
            json!(["host.intrusion"]),
        ),
    ] {
        let mut document = original.clone();
        parse_document_as(&document.to_string(), kind).unwrap();
        document[field] = value;
        let parsed = parse_document_as(&document.to_string(), kind);
        if enabled {
            assert_ne!(
                parsed.unwrap().value()[field],
                Value::Null,
                "{kind}/{field}"
            );
        } else {
            let error = parsed.expect_err("unsupported field must make its document unreadable");
            assert_eq!(error.kind, Some(kind));
            assert_eq!(error.problem, Problem::Unsupported);
            assert_eq!(error.field, format!("/{field}"));
        }
    }
}

#[cfg(all(
    feature = "l2",
    feature = "l4",
    feature = "l5",
    feature = "l6",
    feature = "l12"
))]
#[test]
fn filters_only_narrow_grants_and_timed_locks_own_the_ceiling() {
    use decisions::{OWNER, id, replay_vector};
    use homefield::authority::canonical::document_hash;
    use vector_inputs::Inputs;

    let mut base = published("two-grants-highest-level");
    base["findings"][0]["confidence"] = json!(80);
    base["finding_classes"][0]["position"] = json!("established");
    base["grants"][1]["minimum_confidence"] = json!(80);
    base["grants"][1]["positions"] = json!(["established"]);
    base["grants"][1]["finding_classes"] = json!(["host.intrusion"]);
    let decide = |value: &Value, sequence| {
        replay_vector(
            &serde_json::from_value::<Inputs>(value.clone()).unwrap(),
            id(sequence),
        )
    };
    let allowed = decide(&base, 0);
    assert_eq!(allowed["autonomy"], "A3");

    for (index, (field, failing_value)) in [
        ("minimum_confidence", json!(81)),
        ("positions", json!(["outside"])),
        ("finding_classes", json!(["malware.known_hash"])),
        ("origins", json!(["rule"])),
    ]
    .into_iter()
    .enumerate()
    {
        let mut filtered = base.clone();
        filtered["grants"][1][field] = failing_value;
        let decision = decide(&filtered, index + 1);
        assert_eq!(decision["outcome"], "allow", "{field}");
        assert_eq!(decision["autonomy"], "A2", "{field}");
        assert_eq!(
            decision["raised_by"],
            json!([
                {"default":"moderate.single", "level":"A1"},
                {"grant":"isolate-ws-a", "level":"A2"},
            ]),
            "{field}"
        );
    }

    let expiry = "2026-12-12T14:31:10Z";
    base["state"]["now"] = json!("2026-12-12T14:31:09Z");
    base["defaults"]["locks"] = json!([{
        "id":"incident-hold", "highest":"A1", "action_types":["isolate_host"],
        "positions":["established"], "expires":expiry,
    }]);
    let asking = decide(&base, 5);
    assert_eq!(asking["outcome"], "require_approval");
    assert_eq!(asking["autonomy"], "A1");
    assert_eq!(asking["computed"]["band"], "moderate");
    assert_eq!(asking["approval"]["needed"], 1);
    assert_eq!(asking["approval"]["approvers"], json!([OWNER]));
    assert_eq!(asking["approval"]["expires"], "2026-12-12T15:01:09Z");

    let other_asking = decide(&base, 6);
    let asking_hash = document_hash(&asking).unwrap();
    let other_hash = document_hash(&other_asking).unwrap();
    assert_ne!(asking_hash, other_hash);
    let vote = json!({
        "kind":"approval", "spec":"adf/0.1", "decision":asking_hash,
        "request_hash":asking["request_hash"], "approver":OWNER,
        "answer":"approve", "decided":base["state"]["now"],
    });
    base["state"]["approvals"] = json!([vote]);
    base["state"]["asking_decision"] = json!(other_hash);
    let mismatched = decide(&base, 7);
    assert_eq!(mismatched["outcome"], "require_approval");
    assert_eq!(mismatched["approvals"], json!([]));
    base["state"]["asking_decision"] = json!(asking_hash);
    let approved = decide(&base, 8);
    assert_eq!(approved["outcome"], "allow");
    assert_eq!(approved["autonomy"], "A1");
    assert_eq!(
        approved["approvals"],
        json!([document_hash(&vote).unwrap()])
    );

    base["state"]
        .as_object_mut()
        .unwrap()
        .remove("asking_decision");
    base["state"].as_object_mut().unwrap().remove("approvals");
    base["state"]["now"] = json!(expiry);
    let elapsed = decide(&base, 9);
    assert_eq!(elapsed["autonomy"], "A3");
    assert_eq!(elapsed["outcome"], "allow");
    assert_eq!(elapsed["approvals"], json!([]));
}

#[cfg(all(feature = "l9", feature = "l11", feature = "l12"))]
#[test]
fn a_class_filtered_grant_keeps_the_disposition_lock_on_a_decoy() {
    use decisions::{id, replay_vector};
    use homefield::formats::decode_signing_draft;
    use vector_inputs::Inputs;

    let mut input =
        decode_signing_draft(include_str!("vectors/later/l9/protected-close.yaml")).unwrap();
    for (sequence, (decoy, class)) in [
        (false, "host.intrusion"),
        (true, "host.intrusion"),
        (true, "malware.known_hash"),
    ]
    .into_iter()
    .enumerate()
    {
        input["estate"][0]["decoy"] = json!(decoy);
        input["grants"][0]["finding_classes"] = json!([class]);
        let inputs: Inputs = serde_json::from_value(input.clone()).unwrap();
        let decision = replay_vector(&inputs, id(sequence));
        assert_eq!(decision["outcome"], "require_approval");
        assert_eq!(decision["autonomy"], "A1");
        assert!(decision["lowered_by"].as_array().unwrap().contains(&json!({
            "action_type_lock":"close_finding",
            "highest":"A1",
        })));
        assert_eq!(
            decision["raised_by"].as_array().unwrap().contains(&json!({
                "grant":"disposition-grant",
                "level":"A3",
            })),
            class == "host.intrusion",
        );
    }
}
