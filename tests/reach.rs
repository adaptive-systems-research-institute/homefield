use chrono::{DateTime, TimeDelta, Utc};
use homefield::{
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, Kind, Value, decode_signing_draft, parse_document_as},
    gate::reach::{Reach, ReachRefusal, ReachStage, evaluate_reach},
};
use serde_json::json;

fn graph() -> Vec<Value> {
    decode_signing_draft(include_str!("fixtures/estate/reach.yaml"))
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn document(value: &Value, kind: Kind) -> Document {
    parse_document_as(&value.to_string(), kind).unwrap()
}

fn snapshot(graph: &[Value]) -> Snapshot {
    Snapshot::new(graph.iter().map(|value| document(value, Kind::Asset))).unwrap()
}

fn now() -> DateTime<Utc> {
    "2026-12-12T14:00:00Z".parse().unwrap()
}

fn action_for(target_type: &str, reach: &str) -> Value {
    let example = include_str!("../examples/catalogs/isolation.yaml");
    let mut action = decode_signing_draft(example.split_once("\n---\n").unwrap().0).unwrap();
    action["target"] = json!(target_type);
    action["reach"] = json!(reach);
    action
}

fn request(target_id: &str, arguments: Value) -> Document {
    document(
        &json!({
            "kind": "action_request",
            "spec": "adf/0.1",
            "action_type": "isolate_host",
            "target": target_id,
            "arguments": arguments,
            "findings": [],
            "requested_by": "person:owner",
            "requested": "2026-12-12T14:00:00Z",
        }),
        Kind::ActionRequest,
    )
}

fn ready<'a>(
    target: &str,
    action: &Value,
    map: Option<&'a Snapshot>,
    clock: DateTime<Utc>,
) -> (ResolvedTarget<'a>, Reach) {
    let result = evaluate_reach(
        &request(target, json!({})),
        &document(action, Kind::ActionType),
        clock,
        || Some(false),
        || Ok(map),
    );
    let ReachStage::Ready { target, reach } = result.unwrap() else {
        panic!("expected computed reach");
    };
    (target, reach)
}

#[test]
fn follows_both_edge_declarations_across_a_diamond_and_cycle() {
    let map = snapshot(&graph());
    let (target, reach) = ready(
        "host:root",
        &action_for("host", "dependents"),
        Some(&map),
        now(),
    );
    assert_eq!(target.resolved_asset(), Some("host:root"));
    assert_eq!(target.attribute("type").as_deref(), Some(&json!("server")));
    assert_eq!(reach.count(), Some(&4u32.into()));
    assert_eq!(reach.highest_criticality(), 3);

    let (_, reach) = ready(
        "host:root",
        &action_for("host", "target"),
        Some(&map),
        now(),
    );
    assert_eq!(reach.count(), Some(&1u32.into()));
    assert_eq!(reach.highest_criticality(), 1);

    let (_, reach) = ready(
        "service:collector",
        &action_for("service", "dependents"),
        Some(&map),
        now(),
    );
    assert_eq!(reach.count(), Some(&2u32.into()));
}

#[test]
fn distinguishes_a_clean_address_miss_from_ambiguity_and_read_failure() {
    let mut records = graph();
    records[1]["address"] = records[0]["address"].clone();
    records[1]["confirmed"] = json!("2026-11-01T00:00:00Z");
    let map = snapshot(&records);
    let by_address = action_for("ip_address", "dependents");
    let (target, reach) = ready("ip_address:192.0.2.10", &by_address, Some(&map), now());
    assert!(matches!(target, ResolvedTarget::Unknown));
    assert_eq!(reach, Reach::Unknown);

    let (target, reach) = ready("ip_address:2001:db8::7", &by_address, Some(&map), now());
    assert!(matches!(target, ResolvedTarget::UnregisteredAddress(_)));
    assert_eq!(target.resolved_asset(), None);
    assert_eq!(
        target.attribute("type").as_deref(),
        Some(&json!("ip_address"))
    );
    assert_eq!(
        target.attribute("address").as_deref(),
        Some(&json!("2001:db8::7"))
    );
    assert_eq!(target.attribute("tags").as_deref(), Some(&json!([])));
    assert_eq!(target.attribute("dependents").as_deref(), Some(&json!([])));
    for name in ["owner", "facts", "isolation_supported"] {
        assert_eq!(target.attribute(name), None);
    }
    assert_eq!(reach.count(), Some(&1u32.into()));
    assert_eq!(reach.highest_criticality(), 0);

    let (target, reach) = ready("ip_address:2001:db8::7", &by_address, None, now());
    assert!(matches!(target, ResolvedTarget::Unknown));
    assert_eq!(reach, Reach::Unknown);
    assert_eq!(reach.highest_criticality(), 3);

    let (target, reach) = ready(
        "host:absent",
        &action_for("host", "target"),
        Some(&map),
        now(),
    );
    assert_eq!(target.resolved_asset(), None);
    assert_eq!(reach, Reach::Unknown);
}

#[test]
fn record_and_fact_freshness_are_independent() {
    let map = snapshot(&graph());
    let action = action_for("host", "dependents");
    let (target, reach) = ready(
        "host:root",
        &action,
        Some(&map),
        now() + TimeDelta::seconds(1),
    );
    assert_eq!(target.resolved_asset(), Some("host:root"));
    assert_eq!(reach, Reach::Unknown);
    for name in ["type", "criticality", "dependents", "isolated"] {
        assert_eq!(target.attribute(name), None);
    }
    assert_eq!(
        target.attribute("isolation_supported").as_deref(),
        Some(&json!(true))
    );

    let mut records = graph();
    records[3]["fresh_for"] = json!("1m");
    let map = snapshot(&records);
    let (_, reach) = ready("host:root", &action, Some(&map), now());
    assert_eq!(reach, Reach::Unknown);
}

#[test]
fn unknown_reach_excludes_a_matching_high_grant() {
    let grant = document(
        &json!({
            "kind": "grant",
            "spec": "adf/0.1",
            "id": "isolate_in_scope",
            "state": "active",
            "signers": ["person:owner"],
            "signatures": [],
            "expires": "2027-01-01T00:00:00Z",
            "scope": "resource.tags.contains(\"in_scope\")",
            "action_types": ["isolate_host"],
            "level": "A3",
            "minimum_strength": "corroborated",
            "highest_band": "high"
        }),
        Kind::Grant,
    );
    let action = action_for("host", "dependents");
    let mut records = graph();
    let complete = snapshot(&records);
    records[0]["dependents"] = json!(["service:left", "service:missing"]);
    let incomplete = snapshot(&records);

    let (target, unknown) = ready("host:root", &action, Some(&incomplete), now());
    assert_eq!(
        target.attribute("tags").as_deref(),
        Some(&json!(["in_scope"]))
    );
    assert_eq!(grant.value()["action_types"][0], action["id"]);
    assert_eq!(grant.value()["highest_band"], "high");
    let candidates = [grant];
    let (_, known) = ready("host:root", &action, Some(&complete), now());
    assert_eq!(known.eligible_grants(&candidates).len(), 1);
    assert_eq!(unknown, Reach::Unknown);
    assert_eq!(unknown.highest_criticality(), known.highest_criticality());
    assert!(unknown.eligible_grants(&candidates).is_empty());
}

#[test]
fn only_the_named_count_is_added_and_large_counts_remain_exact() {
    let mut records = graph();
    let inventory = records
        .iter_mut()
        .find(|record| record["id"] == "source:inventory")
        .unwrap();
    inventory["fresh_for"] = json!("1m");
    let map = snapshot(&records);
    let mut action = action_for("host", "target");
    action["arguments"] = json!({"enforcement": "asset", "named": "count", "other": "count"});
    action["reach_count"] = json!("named");
    let action = document(&action, Kind::ActionType);
    for (supplied, expected) in [("0", "1"), ("18446744073709551616", "18446744073709551617")] {
        let request = request(
            "host:root",
            json!({"enforcement": "source:inventory", "named": supplied.parse::<Value>().unwrap(), "other": 100}),
        );
        let ReachStage::Ready { reach, .. } =
            evaluate_reach(&request, &action, now(), || Some(false), || Ok(Some(&map))).unwrap()
        else {
            panic!("expected computed reach");
        };
        assert_eq!(reach.count().unwrap().to_string(), expected);
        assert_eq!(reach.highest_criticality(), 1);
    }

    let missing = request(
        "host:root",
        json!({"enforcement": "source:inventory", "other": 100}),
    );
    let mismatched = request(
        "service:right",
        json!({"enforcement": "source:inventory", "named": 0, "other": 100}),
    );
    for (request, field) in [(&missing, "/arguments/named"), (&mismatched, "/target")] {
        let error = evaluate_reach(
            request,
            &action,
            now(),
            || panic!("read pause before validation"),
            || panic!("read estate before validation"),
        )
        .unwrap_err();
        assert_eq!(error.code(), "invalid_request");
        assert!(matches!(error, ReachRefusal::InvalidRequest(error) if error.field == field));
    }
}

#[test]
fn nonconforming_facts_and_unreadable_arguments_refuse_at_step_three() {
    let mut action = action_for("host", "target");
    action["arguments"] = json!({"where": "asset"});
    let action = document(&action, Kind::ActionType);
    let request = request("host:root", json!({"where": "service:left"}));
    let error = evaluate_reach(&request, &action, now(), || Some(false), || Ok(None)).unwrap_err();
    assert_eq!(error.code(), "facts");
    assert!(matches!(
        error,
        ReachRefusal::UnreadableArgumentAsset { .. }
    ));

    let mut records = graph();
    records[0]["facts"][0]["name"] = json!("criticality");
    let error = evaluate_reach(
        &request,
        &action,
        now(),
        || Some(false),
        || {
            let malformed = parse_document_as(&records[0].to_string(), Kind::Asset).unwrap_err();
            Err(malformed)
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "facts");
    assert!(matches!(error, ReachRefusal::InvalidFacts(error) if error.field == "/facts/0/name"));
}
