use super::{
    decisions::{assert_decision, id, published, replay_vector},
    vector_inputs::Inputs,
    vectors::compare::decision,
};
use homefield::formats::decode_signing_draft;
use serde::Deserialize;
use serde_json::{Map, Value, json};

#[derive(Deserialize)]
struct PositionCase {
    id: String,
    findings: Vec<(Option<String>, String, Option<String>)>,
    grant: Vec<String>,
    lock: Vec<String>,
    #[serde(default)]
    core_lock: bool,
    expected: Map<String, Value>,
}

fn producer(name: &str) -> (&'static str, bool) {
    match name {
        "observer" => ("rule:observer", false),
        "check" => ("check:known-bad-hash", true),
        "person" => ("person:owner", false),
        // Even a model listed as deterministic cannot authenticate scoping.
        "model" => ("agent:triage", true),
        _ => panic!("unknown fixture producer {name}"),
    }
}

fn fixture(case: &PositionCase, reverse: bool) -> Value {
    let mut vector = published("isolate-workstation-mechanical");
    let template = vector["findings"][0].clone();
    let target = vector["request"]["target"].clone();
    vector["catalog"][0]["visibility"] = json!(true);
    vector["defaults"]["locks"] = json!([{
        "id": "unmapped-intruder", "highest": "A1",
        "action_types": ["isolate_host", "revoke_sessions"], "positions": case.lock,
    }]);
    if case.core_lock {
        vector["defaults"]["locks"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "core-ceiling", "highest": "A1"}));
    }
    vector["grants"] = json!([{
        "kind": "grant", "spec": "adf/0.1", "id": "position-grant", "state": "active",
        "scope": "true", "level": "A3", "action_types": ["isolate_host"],
        "positions": case.grant, "highest_band": "high", "minimum_strength": "single",
        "expires": "2026-12-13T00:00:00Z", "signers": ["person:owner"], "signatures": [],
    }]);
    let mut findings = Vec::new();
    let mut classes = Vec::new();
    let mut citations = Vec::new();
    let mut rechecks = Map::new();
    let mut declared = case.findings.clone();
    if reverse {
        declared.reverse();
    }
    // An unrelated finding has no position. It must never affect the result.
    for (index, (position, who, scoped)) in declared
        .into_iter()
        .chain([(None, "observer".into(), None)])
        .enumerate()
    {
        let class_id = format!("fixture-{index}");
        let finding_id = format!("f-{index}");
        let (identity, deterministic) = producer(&who);
        let mut class = json!({
            "kind": "finding_class", "spec": "adf/0.1", "id": class_id,
            "subject": ["host"], "producers": [{"id": identity, "deterministic": deterministic}],
            "replaces": null, "signatures": [],
        });
        if let Some(position) = position {
            class["position"] = json!(position);
        }
        let mut finding = template.clone();
        finding["id"] = json!(finding_id);
        finding["class"] = json!(class_id);
        finding["produced_by"] = json!(identity);
        if let Some(scoped) = scoped {
            finding["scoped"] = json!(producer(&scoped).0);
        }
        if index < case.findings.len() {
            assert_eq!(finding["subject"], target);
        } else {
            finding["subject"] = json!("host:unrelated");
        }
        if who == "check" {
            rechecks.insert(finding_id.clone(), json!("holds"));
        }
        citations.push(finding_id);
        findings.push(finding);
        classes.push(class);
    }
    if reverse {
        citations.reverse();
        findings.reverse();
    }
    vector["findings"] = json!(findings);
    vector["finding_classes"] = json!(classes);
    vector["request"]["findings"] = json!(citations);
    vector["state"]["rechecks"] = json!(rechecks);
    vector
}

fn evaluate(vector: Value) -> Value {
    let inputs: Inputs = serde_json::from_value(vector).unwrap();
    let result = replay_vector(&inputs, id(0));
    assert_decision(&result);
    result
}

#[test]
fn proposed_position_cases() {
    let cases: Vec<PositionCase> = serde_json::from_value(
        decode_signing_draft(include_str!("../vectors/later/l6/position.yaml")).unwrap(),
    )
    .unwrap();
    assert_eq!(cases.len(), 8);
    let core_grade = published("isolate-workstation-mechanical")["expected"]["computed"].clone();
    for case in &cases {
        for reverse in [false, true] {
            let result = evaluate(fixture(case, reverse));
            decision(&case.expected, &result)
                .unwrap_or_else(|error| panic!("{}: {error}", case.id));
            if !case.findings.is_empty() {
                assert_eq!(result["computed"], core_grade, "{}", case.id);
            }
        }
    }
    println!("8 proposed L6 position cases, each in two orders");
}

#[test]
fn outside_visibility_preserves_the_mechanical_block() {
    let mut vector = published("ban-unregistered-address");
    let expected = vector["expected"].as_object().unwrap().clone();
    vector["finding_classes"][0]["position"] = json!("outside");
    vector["defaults"]["locks"] = json!([{
        "id": "unmapped-intruder", "positions": ["foothold", "established"],
        "action_types": ["block_ip"], "highest": "A1",
    }]);
    for visible in [false, true] {
        vector["catalog"][0]["visibility"] = json!(visible);
        decision(&expected, &evaluate(vector.clone())).unwrap();
    }
}
