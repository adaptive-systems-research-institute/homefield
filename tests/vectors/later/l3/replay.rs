use serde::Deserialize;
use serde_json::{Value, json};

use super::{Inputs, id, published, replay_vector};
use crate::vectors::compare::decision as compare_candidate;
use homefield::formats::{Kind, decode_signing_draft, parse_document_as};

#[derive(Deserialize)]
struct Fixture {
    working_hours: Value,
    boundary_cases: Vec<Boundary>,
}

#[derive(Deserialize)]
struct Boundary {
    id: String,
    now: String,
    inside: bool,
}

fn fixture() -> Fixture {
    serde_json::from_value(decode_signing_draft(include_str!("conditions.yaml")).unwrap()).unwrap()
}

fn source(id: &str, name: &str, value: Value, now: &str) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": id, "type": "source",
        "owner": "person:owner", "criticality": 1,
        "depends_on": [], "dependents": [], "reachable_by": [], "tags": [], "shared_writable": false,
        "source": "source:inventory", "confirmed": now, "fresh_for": "5m",
        "facts": [{"name": name, "value": value, "source": id,
            "confirmed": now, "fresh_for": "30s"}]
    })
}

fn candidate(now: &str, hours: &Value, on_call: bool, freeze: bool) -> Value {
    let mut case = published("two-grants-highest-level");
    case["state"]["now"] = json!(now);
    case["defaults"]["working_hours"] = hours.clone();
    case["grants"][1]["conditions"] =
        json!(["working_hours", "someone_on_call", "no_change_freeze"]);
    for asset in case["estate"].as_array_mut().unwrap() {
        asset["confirmed"] = json!(now);
        for fact in asset["facts"].as_array_mut().unwrap() {
            fact["confirmed"] = json!(now);
        }
    }
    for finding in case["findings"].as_array_mut().unwrap() {
        finding["observed"] = json!(now);
    }
    case["estate"].as_array_mut().unwrap().extend([
        source("source:on-call", "someone_on_call", json!(on_call), now),
        source("source:change-freeze", "change_freeze", json!(freeze), now),
    ]);
    case
}

fn decide(case: Value) -> Value {
    replay_vector(&serde_json::from_value::<Inputs>(case).unwrap(), id(0))
}

fn expect_raise(case: Value, expected: bool, label: &str) {
    let actual = decide(case);
    let mut expected_rules = vec![
        json!({"default":"moderate.single", "level":"A1"}),
        json!({"grant":"isolate-ws-a", "level":"A2"}),
    ];
    if expected {
        expected_rules.push(json!({"grant":"isolate-ws-b", "level":"A3"}));
    }
    let expected = json!({
        "outcome": "allow", "autonomy": if expected { "A3" } else { "A2" },
        "raised_by": expected_rules, "errors": []
    });
    compare_candidate(expected.as_object().unwrap(), &actual)
        .unwrap_or_else(|error| panic!("{label}: {error}"));
    parse_document_as(&actual.to_string(), Kind::Decision).unwrap();
}

#[test]
fn proposed_truth_table_and_madrid_boundaries() {
    let fixture = fixture();
    for hours in [false, true] {
        let now = if hours {
            "2026-10-23T07:00:00Z"
        } else {
            "2026-10-23T06:59:59Z"
        };
        for on_call in [false, true] {
            for freeze in [false, true] {
                expect_raise(
                    candidate(now, &fixture.working_hours, on_call, freeze),
                    hours && on_call && !freeze,
                    &format!("hours={hours} on_call={on_call} freeze={freeze}"),
                );
            }
        }
    }
    for boundary in fixture.boundary_cases {
        expect_raise(
            candidate(&boundary.now, &fixture.working_hours, true, false),
            boundary.inside,
            &boundary.id,
        );
    }
}

#[test]
fn unavailable_schedule_fact_removes_only_its_grant_and_locks_still_lower() {
    let mut case = candidate(
        "2026-10-23T07:00:00Z",
        &fixture().working_hours,
        true,
        false,
    );
    case["estate"]
        .as_array_mut()
        .unwrap()
        .retain(|asset| asset["id"] != "source:on-call");
    let actual = decide(case.clone());
    assert_eq!(actual["autonomy"], "A2");
    assert_eq!(
        actual["errors"],
        json!([{"grant":"isolate-ws-b","error":"missing_fact"}])
    );
    for condition in [json!([]), json!(["working_hours", "no_change_freeze"])] {
        case["grants"][1]["conditions"] = condition;
        assert_eq!(decide(case.clone())["autonomy"], "A3");
    }
    case["defaults"]["locks"] = json!([{"id":"force-approval","highest":"A1"}]);
    let actual = decide(case);
    assert_eq!(actual["autonomy"], "A1");
    assert_eq!(
        actual["lowered_by"],
        json!([{"lock":"force-approval","highest":"A1"}])
    );
}

#[test]
fn proposed_schedule_crosswalk() {
    let wazuh: Value = serde_json::from_str(include_str!(
        "../../../../tools/translators/wazuh/candidates.json"
    ))
    .unwrap();
    let mut case = wazuh["outside-hours"]["inputs"].clone();
    let mut hours = fixture().working_hours;
    hours["from"] = json!("14:00"); // 12:00 UTC is 13:00 in Madrid in January.
    case["defaults"]["working_hours"] = hours;
    case["grants"] = json!([{
        "kind":"grant", "spec":"adf/0.1", "id":"business-hours", "state":"active",
        "signers":["person:owner"], "signatures":[], "expires":"2027-06-30T00:00:00Z",
        "scope":"true", "action_types":["block_address"], "level":"A3",
        "minimum_strength":"single", "conditions":["working_hours"]
    }]);
    let outside = decide(case.clone());
    assert_eq!(
        outside["outcome"],
        wazuh["outside-hours"]["expected"]["outcome"]
    );
    assert_eq!(
        outside["approval"],
        wazuh["outside-hours"]["expected"]["approval"]
    );
    case["defaults"]["working_hours"]["from"] = json!("13:00");
    assert_eq!(decide(case)["autonomy"], "A3");

    let aisoc: Value = serde_json::from_str(include_str!(
        "../../../../tools/translators/aisoc/report.json"
    ))
    .unwrap();
    let schedule = aisoc["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["request_id"] == "isolate-outside-hours")
        .unwrap();
    assert_eq!(schedule["original"]["outcome"]["gap"]["item"], "L3");
    let run = |now| {
        let mut case = candidate(now, &fixture().working_hours, true, false);
        // Model the shared outside-hours case as a scheduled grant over A1.
        case["grants"] = json!([case["grants"][1]]);
        case["grants"][0]["conditions"] = json!(["working_hours"]);
        decide(case)
    };
    assert_eq!(run("2026-10-23T06:59:59Z")["outcome"], "require_approval");
    assert_eq!(run("2026-10-23T07:00:00Z")["autonomy"], "A3");
}
