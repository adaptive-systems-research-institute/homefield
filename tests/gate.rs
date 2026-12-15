//! Homefield-only gate regressions.

#[path = "support/approval_pass.rs"]
mod approval_pass;
#[path = "support/authority_model.rs"]
mod authority_model;
#[path = "support/decisions.rs"]
mod decisions;
#[path = "support/estate_store.rs"]
mod estate_store;
#[path = "support/gate_properties.rs"]
mod gate_properties;
#[path = "support/sensing.rs"]
mod sensing;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;

use chrono::DateTime;
use homefield::{
    authority::canonical::document_hash,
    gate::decide::{ApprovalEvidence, ApprovalPass, PolicyUnavailable, RequestInput},
};
use serde_json::{Value, json};

use decisions::{BACKUP, OWNER, Replay, assert_decision, check_refusal, id, published};
use vector_inputs::{Inputs, Read, Recheck};

fn inputs(name: &str) -> Inputs {
    serde_json::from_value(published(name)).unwrap()
}

#[test]
fn all_nine_matrix_cells_through_decide() {
    for (band, criticality, lease, levels) in [
        ("low", 1, "15m", ["A2", "A2", "A3"]),
        ("moderate", 2, "1h", ["A1", "A2", "A2"]),
        ("high", 3, "1h", ["A0", "A1", "A1"]),
    ] {
        for (strength, level) in ["single", "corroborated", "mechanical"]
            .into_iter()
            .zip(levels)
        {
            let mut input = inputs(&format!("isolate-workstation-{strength}"));
            let Read::Readable(catalog) = &mut input.catalog else {
                unreachable!()
            };
            catalog[0]["lease"] = json!(lease);
            let Read::Readable(estate) = &mut input.estate else {
                unreachable!()
            };
            estate[0]["criticality"] = json!(criticality);
            let decision = Replay::new(&input).run::<false>(id(0), None);
            assert_decision(&decision);
            assert_eq!(decision["computed"]["band"], band, "{decision}");
            assert_eq!(decision["computed"]["strength"], strength, "{decision}");
            assert_eq!(decision["autonomy"], level, "{decision}");
            assert_eq!(
                decision["raised_by"],
                json!([{"default": format!("{band}.{strength}"), "level": level}])
            );
        }
    }
}

#[test]
fn unreadable_policy_precedes_validation_pause_and_estate() {
    for pause in [false, true] {
        for validity in ["valid", "unknown", "malformed"] {
            let mut input = inputs("isolate-workstation-single");
            input.state.pause = Read::Readable(pause);
            if validity != "valid" {
                input.request["action_type"] = json!("unlisted");
            }
            if validity == "malformed" {
                input.request["requested"] = json!("invalid time");
            }
            let replay = Replay::new(&input);
            for component in [
                PolicyUnavailable::Catalog,
                PolicyUnavailable::Defaults,
                PolicyUnavailable::Locks,
                PolicyUnavailable::Signers,
            ] {
                let decision = replay.run::<false>(id(0), Some(component));
                check_refusal(&decision, "policy_unreadable");
                assert_eq!(decision["errors"], json!([]));
                assert_eq!(decision["policy_digest"], Value::Null);
                assert_eq!(decision["compiled_digest"], Value::Null);
            }
            let readable = replay.run::<false>(id(1), None);
            assert!(readable["policy_digest"].is_string());
            assert!(readable["compiled_digest"].is_string());
            match validity {
                "malformed" => check_refusal(&readable, "invalid_request"),
                "unknown" => check_refusal(&readable, "unknown_action_type"),
                _ if pause => assert_eq!(readable["outcome"], "advise"),
                _ => assert_eq!(readable["outcome"], "require_approval"),
            }
        }
    }

    let input = inputs("isolate-workstation-single");
    let replay = Replay::new(&input);
    let bad_yaml = RequestInput::Yaml("arguments: [");
    let decision = replay.run_request::<false>(id(0), bad_yaml, Some(PolicyUnavailable::Defaults));
    check_refusal(&decision, "policy_unreadable");
    let decision = replay.run_request::<false>(id(1), RequestInput::Yaml("arguments: ["), None);
    check_refusal(&decision, "invalid_request");
    assert_eq!(replay.estate_reads.get(), 0);
    assert_eq!(replay.findings_reads.get(), 0);
}

#[test]
fn repeated_fields_and_request_time_are_projected_correctly() {
    let fields = [
        "action_type",
        "target",
        "arguments",
        "findings",
        "requested_by",
    ];
    for omitted in fields {
        let mut input = inputs("isolate-workstation-single");
        input.request.as_object_mut().unwrap().remove(omitted);
        let replay = Replay::new(&input);
        let decision = replay.run::<false>(id(0), None);
        check_refusal(&decision, "invalid_request");
        for field in fields {
            assert_eq!(
                decision[field], input.request[field],
                "{omitted} omitted, {field}"
            );
        }
        assert_eq!(replay.estate_reads.get(), 0);
        assert_eq!(replay.findings_reads.get(), 0);
        assert!(!decision.as_object().unwrap().contains_key("requested"));
    }

    for name in [
        "isolate-workstation-single",
        "isolate-workstation-mechanical",
    ] {
        let mut input = inputs(name);
        let replay = Replay::new(&input);
        let first = replay.run::<false>(id(0), None);
        let second = replay.run::<false>(id(1), None);
        assert_ne!(first["id"], second["id"]);
        assert_ne!(
            document_hash(&first).unwrap(),
            document_hash(&second).unwrap()
        );
        let mut renamed = second;
        renamed["id"] = first["id"].clone();
        assert_eq!(first, renamed);
        input.request["requested"] = json!("2027-12-12T14:21:00Z");
        let shifted = Replay::new(&input).run::<false>(id(0), None);
        assert_eq!(first, shifted);
    }
}

#[test]
fn pause_validation_schema_and_ledger_fail_closed() {
    for (name, refusal) in [
        ("invalid-request-while-paused", "unknown_action_type"),
        ("count-argument-negative", "invalid_request"),
        ("declared-argument-missing", "invalid_request"),
        ("argument-asset-not-in-map", "facts"),
        ("fact-named-like-a-field", "facts"),
        ("precondition-false", "precondition"),
        ("target-not-in-map", "precondition"),
    ] {
        let input = inputs(name);
        let decision = Replay::new(&input).run::<false>(id(0), None);
        check_refusal(&decision, refusal);
    }

    for (name, field, value) in [
        (
            "isolate-workstation-single",
            "target",
            json!("service:gateway"),
        ),
        (
            "isolate-workstation-single",
            "arguments",
            json!({"unexpected": 1}),
        ),
        (
            "argument-asset-not-in-map",
            "arguments",
            json!({"where": 1}),
        ),
    ] {
        let mut input = inputs(name);
        input.state.pause = Read::Readable(true);
        input.request[field] = value;
        let replay = Replay::new(&input);
        check_refusal(&replay.run::<false>(id(0), None), "invalid_request");
        assert_eq!(replay.estate_reads.get(), 0);
    }

    let mut input = inputs("isolate-workstation-mechanical");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0].as_object_mut().unwrap().remove("criticality");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!(["resource.criticality == 3"]));
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["preconditions"] = json!(["false"]);
    let replay = Replay::new(&input);
    let decision = replay.run::<false>(id(0), None);
    check_refusal(&decision, "facts");
    assert!(
        decision["reasons"][0]
            .as_str()
            .unwrap()
            .contains("criticality")
    );

    for name in [
        "pause-switch-on",
        "pause-switch-unreadable",
        "argument-asset-not-in-map-while-paused",
    ] {
        let input = inputs(name);
        let replay = Replay::new(&input);
        let decision = replay.run::<true>(id(0), None);
        assert_decision(&decision);
        assert_eq!(decision["outcome"], "advise");
        assert_eq!(decision["shadow"], true);
        assert_eq!(
            decision["lowered_by"],
            json!([{"pause_switch": true, "highest": "A0"}])
        );
        assert_eq!(decision["computed"], Value::Null);
        assert_eq!(decision["raised_by"], json!([]));
        assert_eq!(replay.estate_reads.get(), 0, "{name}");
        assert_eq!(replay.findings_reads.get(), 0, "{name}");
    }

    for (name, outcome) in [
        ("isolate-workstation-mechanical", "refuse"),
        ("read-on-critical-host", "allow"),
    ] {
        let input = inputs(name);
        let mut replay = Replay::new(&input);
        replay.ledger_writable = false;
        let decision = replay.run::<false>(id(0), None);
        assert_decision(&decision);
        assert_eq!(decision["outcome"], outcome);
        if outcome == "refuse" {
            check_refusal(&decision, "ledger");
        }
    }
}

#[test]
fn active_pause_restriction_stops_before_reading_the_estate() {
    let input = inputs("isolate-workstation-mechanical");
    let mut replay = Replay::new(&input);
    replay.restrictions.push(
        homefield::formats::parse_document(
            &json!({
                "kind": "restriction", "spec": "adf/0.1", "id": "emergency-pause",
                "restricts": {"pause_switch": true},
                "set_by": "component:verifier", "set": "2026-12-12T14:00:00Z"
            })
            .to_string(),
        )
        .unwrap(),
    );
    let decision = replay.run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["outcome"], "advise");
    assert_eq!(
        decision["lowered_by"],
        json!([{"pause_switch": true, "highest": "A0"}])
    );
    assert_eq!(decision["computed"], Value::Null);
    assert_eq!(replay.estate_reads.get(), 0);
    assert_eq!(replay.findings_reads.get(), 0);
}

#[test]
fn records_failed_permits_and_forbids_alongside_every_ceiling() {
    let mut input = inputs("two-grants-highest-level");
    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    grants[0]["scope"] = json!("resource has criticality && resource.managed_by_it");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!(["resource.handles_card_data"]));
    defaults.insert(
        "locks".into(),
        json!([
            {"id": "full-ceiling", "band": "moderate", "highest": "A3"},
            {"id": "stale-lock", "scope": "resource has criticality && resource[\"isolation_supported\"]", "highest": "A2"}
        ]),
    );
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["lock"] = json!("A2");
    catalog[0]["preconditions"] = json!([]);
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["facts"][0]["confirmed"] = json!("2026-12-01T13:00:00Z");
    let mut replay = Replay::new(&input);
    replay.restrictions.push(
        homefield::formats::parse_document(
            &json!({
                "kind": "restriction", "spec": "adf/0.1", "id": "tightened-rate",
                "restricts": {"rate_limit": {"action_type": "isolate_host", "limit": 0}},
                "set_by": "component:verifier", "set": "2026-12-12T14:00:00Z"
            })
            .to_string(),
        )
        .unwrap(),
    );
    let decision = replay.run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["autonomy"], "A1");
    assert_eq!(
        decision["raised_by"],
        json!([
            {"default": "moderate.single", "level": "A1"},
            {"grant": "isolate-ws-b", "level": "A3"}
        ])
    );
    assert_eq!(
        decision["lowered_by"],
        json!([
            {"action_type_lock": "isolate_host", "highest": "A2"},
            {"lock": "full-ceiling", "highest": "A3"},
            {"lock": "stale-lock", "highest": "A2"},
            {"protected": "resource.handles_card_data", "highest": "A1"},
            {"restriction": "tightened-rate", "highest": "A1"}
        ])
    );
    assert_eq!(
        decision["errors"],
        json!([
            {"grant": "isolate-ws-a", "error": "missing_fact"},
            {"lock": "stale-lock", "error": "stale_fact"},
            {"protected": "resource.handles_card_data", "error": "missing_fact"}
        ])
    );
}

#[test]
fn unknown_dependent_excludes_a_grant_that_would_cover_high() {
    let mut input = inputs("dependent-not-in-map");
    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    grants.push(json!({
        "kind": "grant", "spec": "adf/0.1", "id": "otherwise-matches",
        "state": "active", "signers": [OWNER], "expires": "2027-06-30T00:00:00Z",
        "scope": "true", "action_types": ["isolate_host"], "level": "A3",
        "minimum_strength": "single", "highest_band": "high"
    }));
    let decision = Replay::new(&input).run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count": "unknown", "highest_criticality": 3})
    );
    assert_eq!(
        decision["raised_by"],
        json!([{"default": "high.corroborated", "level": "A1"}])
    );
    assert_eq!(decision["errors"], json!([]));
}

#[test]
fn unreadable_optional_inputs_use_the_b6_defaults() {
    let mut input = inputs("two-grants-highest-level");
    input.grants = Read::Unreadable;
    let decision = Replay::new(&input).run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["autonomy"], "A1");
    assert_eq!(
        decision["raised_by"],
        json!([{"default": "moderate.single", "level": "A1"}])
    );

    let mut input = inputs("isolate-workstation-mechanical");
    for answers in [
        Read::Unreadable,
        Read::Readable([("f-4004".into(), Read::Readable(Recheck::Fails))].into()),
    ] {
        input.state.rechecks = answers;
        let decision = Replay::new(&input).run::<false>(id(1), None);
        assert_decision(&decision);
        assert_eq!(decision["computed"]["strength"], "single");
        assert_eq!(decision["errors"], json!([]));
    }
    input.state.rechecks =
        Read::Readable([("f-4004".into(), Read::Readable(Recheck::Holds))].into());
    input.findings = Read::Unreadable;
    let decision = Replay::new(&input).run::<false>(id(2), None);
    assert_eq!(decision["computed"]["strength"], "single");
    assert_eq!(decision["errors"], json!([]));

    let mut input = inputs("argument-asset-not-in-map");
    input.estate = Read::Unreadable;
    check_refusal(&Replay::new(&input).run::<false>(id(3), None), "facts");

    let mut input = inputs("two-grants-highest-level");
    input.estate = Read::Unreadable;
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["preconditions"] = json!([]);
    let decision = Replay::new(&input).run::<false>(id(4), None);
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count": "unknown", "highest_criticality": 3})
    );
    assert_eq!(
        decision["raised_by"],
        json!([{"default": "high.single", "level": "A0"}])
    );
}

#[test]
fn stale_precondition_and_duplicate_facts_are_refused() {
    let mut input = inputs("isolate-workstation-mechanical");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    let fact = &mut estate[0]["facts"][0];
    assert_eq!(fact["name"], "isolation_supported");
    fact["confirmed"] = json!("2026-12-01T13:00:00Z");
    let refusal = Replay::new(&input).run::<false>(id(0), None);
    check_refusal(&refusal, "precondition");
    assert!(
        refusal["reasons"][0]
            .as_str()
            .unwrap()
            .contains("isolation_supported")
    );

    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    let facts = estate[0]["facts"].as_array_mut().unwrap();
    facts.push(facts[0].clone());
    let refusal = Replay::new(&input).run::<false>(id(1), None);
    check_refusal(&refusal, "facts");
}
