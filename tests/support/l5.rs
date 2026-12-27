//! Local L5 candidates. Published Appendix C cases run independently.

use homefield::{
    authority::canonical::{document_hash, request_hash},
    formats::{Kind, parse_document_as},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    decisions::{id, published, replay_vector},
    vector_inputs::Inputs,
    vectors::compare,
};

const GRANT: &str = "fixture-confidence";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Evidence {
    Single,
    Corroborated,
    Mechanical,
}

impl Evidence {
    fn strength(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Corroborated => "corroborated",
            Self::Mechanical => "mechanical",
        }
    }

    fn default_level(self) -> &'static str {
        match self {
            Self::Single => "A1",
            Self::Corroborated | Self::Mechanical => "A2",
        }
    }

    fn band(self) -> &'static str {
        match self {
            Self::Mechanical => "low",
            Self::Single | Self::Corroborated => "moderate",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Extra {
    Unrelated,
    Unregistered,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    id: String,
    strength: Evidence,
    reports: Vec<Option<u8>>,
    floor: Option<u8>,
    minimum_strength: String,
    level: String,
    extra: Option<Extra>,
}

fn inputs(evidence: Evidence, reports: &[Option<u8>], floor: Option<u8>, minimum: &str) -> Value {
    let mut input = published("isolate-workstation-corroborated");
    // Keep a default permission observable when the grant's floor misses.
    input["defaults"]["matrix"]["low"]["mechanical"] = json!("A2");
    let available = input["findings"].as_array().unwrap();
    let mut findings = match evidence {
        Evidence::Single => vec![available[1].clone()],
        Evidence::Corroborated => available.clone(),
        Evidence::Mechanical => {
            let mechanical = published("isolate-workstation-mechanical");
            input["state"]["rechecks"] = mechanical["state"]["rechecks"].clone();
            vec![
                mechanical["findings"][0].clone(),
                input["findings"][1].clone(),
            ]
        }
    };
    assert!(reports.len() <= findings.len());
    findings.truncate(reports.len());
    for (finding, report) in findings.iter_mut().zip(reports) {
        if let Some(report) = report {
            finding["confidence"] = json!(report);
        }
    }
    input["request"]["findings"] = json!(
        findings
            .iter()
            .map(|finding| &finding["id"])
            .collect::<Vec<_>>()
    );
    input["findings"] = json!(findings);
    let mut grant = json!({
        "kind": "grant", "spec": "adf/0.1", "id": GRANT, "state": "active",
        "signers": ["person:owner"], "signatures": [], "expires": "2026-12-13T00:00:00Z",
        "scope": "true", "action_types": ["isolate_host"], "level": "A3",
        "minimum_strength": minimum,
    });
    if let Some(floor) = floor {
        grant["minimum_confidence"] = json!(floor);
    }
    input["grants"] = json!([grant]);
    input
}

fn check(name: &str, input: Value, strength: Evidence, level: &str, sequence: usize) {
    let parsed: Inputs = serde_json::from_value(input).unwrap();
    let actual = replay_vector(&parsed, id(sequence));
    let computed = &actual["computed"];
    assert_eq!(computed["strength"], strength.strength(), "{name}");
    assert_eq!(computed["band"], strength.band(), "{name}");
    let mut raised = vec![json!({
        "default": format!("{}.{}", strength.band(), strength.strength()),
        "level": strength.default_level()
    })];
    if level == "A3" {
        raised.push(json!({"grant": GRANT, "level": "A3"}));
    }
    let expected = json!({
        "outcome": if level == "A1" { "require_approval" } else { "allow" },
        "autonomy": level,
        "raised_by": raised,
        "lowered_by": [],
        "errors": [],
        "lease": "1h",
    });
    compare::decision(expected.as_object().unwrap(), &actual)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    parse_document_as(&actual.to_string(), Kind::Decision).unwrap();
}

#[test]
fn local_candidates_use_the_counted_set_and_independent_strength() {
    let cases: Vec<Candidate> =
        serde_json::from_str(include_str!("../vectors/later/l5/confidence.json")).unwrap();
    assert_eq!(cases.len(), 10);
    for (sequence, case) in cases.into_iter().enumerate() {
        let mut input = inputs(
            case.strength,
            &case.reports,
            case.floor,
            &case.minimum_strength,
        );
        if let Some(extra) = case.extra {
            let mut finding = input["findings"][1].clone();
            finding["id"] = json!("fixture-low");
            finding["confidence"] = json!(0);
            match extra {
                Extra::Unrelated => finding["subject"] = json!("host:elsewhere"),
                Extra::Unregistered => finding["produced_by"] = json!("agent:unregistered"),
            }
            input["findings"].as_array_mut().unwrap().push(finding);
            input["request"]["findings"]
                .as_array_mut()
                .unwrap()
                .push(json!("fixture-low"));
        }
        check(&case.id, input, case.strength, &case.level, sequence);
    }
    println!("10/10 proposed local L5 candidate decisions");
}

#[test]
fn schema_accepts_only_optional_whole_percentages() {
    let input = inputs(Evidence::Single, &[Some(100)], Some(0), "single");
    for (kind, document, field) in [
        (Kind::Finding, &input["findings"][0], "confidence"),
        (Kind::Grant, &input["grants"][0], "minimum_confidence"),
    ] {
        for allowed in [0, 50, 100] {
            let mut value = document.clone();
            value[field] = json!(allowed);
            let decoded = parse_document_as(&value.to_string(), kind).unwrap();
            assert_eq!(decoded.value(), &value);
        }
        for rejected in [
            json!(-1),
            json!(101),
            json!(99.5),
            json!("50"),
            Value::Null,
            json!(true),
        ] {
            let mut value = document.clone();
            value[field] = rejected;
            assert!(
                parse_document_as(&value.to_string(), kind).is_err(),
                "{value}"
            );
        }
        let mut value = document.clone();
        value.as_object_mut().unwrap().remove(field);
        parse_document_as(&value.to_string(), kind).unwrap();
    }
}

#[test]
fn approval_pass_rechecks_the_floor() {
    let mut input = inputs(Evidence::Single, &[Some(90)], Some(90), "single");
    input["defaults"]["matrix"]["moderate"]["single"] = json!("A0");
    input["grants"][0]["level"] = json!("A1");
    let ask = replay_vector(&serde_json::from_value(input.clone()).unwrap(), id(0));
    assert_eq!(ask["outcome"], "require_approval");

    let asking_hash = document_hash(&ask).unwrap();
    input["state"]["asking_decision"] = json!(asking_hash);
    input["state"]["approvals"] = json!([{
        "kind": "approval", "spec": "adf/0.1", "decision": asking_hash,
        "request_hash": request_hash(&input["request"]).unwrap(),
        "approver": "person:owner", "answer": "approve", "decided": input["state"]["now"]
    }]);
    let approved = replay_vector(&serde_json::from_value(input.clone()).unwrap(), id(1));
    assert_eq!(approved["outcome"], "allow");
    assert_eq!(approved["autonomy"], "A1");
    assert_eq!(approved["approvals"].as_array().unwrap().len(), 1);

    input["findings"][0]["confidence"] = json!(89);
    let dropped = replay_vector(&serde_json::from_value(input).unwrap(), id(2));
    assert_eq!(dropped["outcome"], "advise");
    assert_eq!(dropped["approvals"], json!([]));
}

#[test]
fn source_floors_on_the_shared_isolation_case() {
    let corpus: Vec<Value> =
        serde_json::from_str(include_str!("../../tools/translators/requests.json")).unwrap();
    let shared = corpus
        .iter()
        .find(|case| case["id"] == "isolate-confidence-low")
        .unwrap();
    let wazuh: Value =
        serde_json::from_str(include_str!("../../tools/translators/wazuh/policy.json")).unwrap();
    let actions = &wazuh["actions"];
    let sources = [
        ("AiSOC 0.90", 90),
        ("AiSOC 0.98", 98),
        ("AiSOC 0.99", 99),
        (
            "Wazuh block_ip",
            actions["block_ip"]["confidence"].as_u64().unwrap() as u8,
        ),
        (
            "Wazuh isolate_host",
            actions["isolate_host"]["confidence"].as_u64().unwrap() as u8,
        ),
        (
            "Wazuh active_response",
            actions["active_response"]["confidence"].as_u64().unwrap() as u8,
        ),
    ];
    let mut sequence = 0;
    for (source, floor) in sources {
        for evidence in [
            Evidence::Single,
            Evidence::Corroborated,
            Evidence::Mechanical,
        ] {
            for report in [
                Some(shared["scenario"]["confidence_percent"].as_u64().unwrap() as u8),
                Some(floor - 1),
                Some(floor),
                Some(floor + 1),
                None,
            ] {
                let reports = if matches!(evidence, Evidence::Corroborated) {
                    vec![Some(100), report]
                } else {
                    vec![report]
                };
                let mut input = inputs(evidence, &reports, Some(floor), evidence.strength());
                let target = &shared["request"]["target"];
                input["estate"][0]["id"] = target.clone();
                input["estate"][0]["criticality"] = shared["scenario"]["criticality"].clone();
                for finding in input["findings"].as_array_mut().unwrap() {
                    finding["subject"] = target.clone();
                }
                input["request"]["target"] = target.clone();
                input["request"]["arguments"] = shared["request"]["arguments"].clone();
                input["request"]["requested_by"] = shared["request"]["requested_by"].clone();
                input["request"]["requested"] = shared["request"]["requested"].clone();
                input["catalog"][0]["arguments"] = json!({"lease_seconds": "count"});
                let level = match report {
                    Some(value) if value >= floor => "A3",
                    _ => evidence.default_level(),
                };
                check(
                    &format!("{source}: {report:?}"),
                    input,
                    evidence,
                    level,
                    sequence,
                );
                sequence += 1;
            }
        }
    }
    assert_eq!(sequence, 90);
    println!("90/90 source-threshold projections on the shared isolation case");
}
