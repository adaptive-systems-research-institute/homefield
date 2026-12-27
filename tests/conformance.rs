//! Runs the published Appendix C decision suite against the pure gate.

#[cfg(feature = "l12")]
#[path = "later/l12.rs"]
mod l12;

#[path = "support/decisions.rs"]
mod decisions;
#[cfg(feature = "l3")]
#[path = "vectors/later/l3/replay.rs"]
mod l3;
#[cfg(feature = "l5")]
#[path = "support/l5.rs"]
mod l5;
#[cfg(feature = "l6")]
#[path = "later/l6.rs"]
mod l6;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;
#[path = "support/vectors/mod.rs"]
mod vectors;

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
    fs,
    path::Path,
};

use chrono::DateTime;
use decisions::{
    CONFORMANCE, Replay, check_refusal, id, published, recheck_answers, replay_vector,
};
use homefield::{
    authority::canonical,
    catalog::{ActionType, Catalog},
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, Kind, parse_document_as},
    gate::reach::{ReachRefusal, ReachStage, evaluate_reach},
    gate::regret::{BandThresholds, RegretPredicate, grade_regret},
    gate::strength::{Strength, count_findings},
};
use serde_json::{Value, json};
use vector_inputs::{Assumptions, Inputs, Pass, Read, Recheck, State};
use vectors::Vector;

fn cases() -> Vec<Vector> {
    vectors::load_core(Path::new(CONFORMANCE)).unwrap_or_else(|error| {
        panic!("{error}\nRun `scripts/fetch-spec.sh` from the checkout root.")
    })
}

fn case<'a>(cases: &'a [Vector], name: &str) -> &'a Vector {
    let id = format!("core-{name}");
    cases.iter().find(|vector| vector.id == id).unwrap()
}

fn hash_answers() -> serde_yaml_ng::Value {
    let contents = fs::read_to_string(Path::new(CONFORMANCE).join("hashes.yaml")).unwrap();
    serde_yaml_ng::from_str(&contents).unwrap()
}

fn reach_inputs(vector: &Value) -> (Document, Document, Snapshot) {
    let request = parse_document_as(&vector["request"].to_string(), Kind::ActionRequest).unwrap();
    let action_id = &request.value()["action_type"];
    let action = vector["catalog"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == *action_id)
        .unwrap();
    let action = parse_document_as(&action.to_string(), Kind::ActionType).unwrap();
    let estate = vector["estate"].as_array().unwrap().iter().map(|asset| {
        parse_document_as(&asset.to_string(), Kind::Asset)
            .unwrap_or_else(|error| panic!("{error} on {}", asset["id"]))
    });
    (request, action, Snapshot::new(estate).unwrap())
}

fn findings_inputs(inputs: &Inputs) -> (Catalog, BTreeMap<&str, Document>) {
    let Read::Readable(classes) = &inputs.finding_classes else {
        panic!("expected a readable finding catalog");
    };
    let catalog = Catalog::from_authenticated(
        classes
            .iter()
            .map(|value| parse_document_as(&value.to_string(), Kind::FindingClass).unwrap()),
    )
    .unwrap();
    let findings = match &inputs.findings {
        Read::Readable(findings) => findings
            .iter()
            .map(|value| {
                (
                    value["id"].as_str().unwrap(),
                    parse_document_as(&value.to_string(), Kind::Finding).unwrap(),
                )
            })
            .collect(),
        Read::Unreadable => BTreeMap::new(),
    };
    (catalog, findings)
}

#[cfg(feature = "l10")]
#[test]
fn published_tool_definition_matches_canonical_bytes_and_hash() {
    use homefield::later::l10::{canonical_definition, definition_hash};

    let fixture = hash_answers();
    let answers = fixture["answers"].as_sequence().unwrap();
    let answer = answers
        .iter()
        .find(|answer| answer["name"] == "tool-definition")
        .unwrap();
    assert_eq!(answer["of"], "tool_definition");
    let definition = serde_json::to_value(&answer["input"]).unwrap();
    for _ in 0..2 {
        let canonical = canonical_definition(&definition).unwrap();
        assert_eq!(
            canonical.as_bytes(),
            answer["canonical"].as_str().unwrap().as_bytes()
        );
        assert_eq!(
            definition_hash(&definition).unwrap(),
            answer["hash"].as_str().unwrap()
        );
        let payload: Value = serde_json::from_str(&canonical).unwrap();
        assert_eq!(
            payload["inputSchema"]["properties"]["state"],
            definition["inputSchema"]["properties"]["state"]
        );
    }
    println!("Published L10 hash answers: 1/1; core answers are checked separately");
}

#[test]
fn published_core_decisions() {
    let vectors = cases();
    let mut ids = BTreeSet::new();
    let mut second_passes = 0;
    let mut approval_based_allows = 0;
    let mut unreadable_policy = 0;

    for (index, vector) in vectors.iter().enumerate() {
        let name = &vector.id;
        let decision = vector
            .check(|input| Ok::<_, Infallible>(replay_vector(input, id(index))))
            .unwrap_or_else(|error| panic!("{error}"));
        let decision_id = decision["id"].as_str().unwrap();
        assert!(
            ids.insert(decision_id.to_owned()),
            "{name}: repeated ID {decision_id}"
        );

        let second_pass = matches!(vector.inputs.state.pass, Pass::Second { .. });
        second_passes += usize::from(second_pass);
        if decision["outcome"] == "refuse" {
            let code = decision["refusal"].as_str().unwrap();
            check_refusal(&decision, code);
            assert!(
                !decision["reasons"].as_array().unwrap().is_empty(),
                "{name}"
            );
        }

        if vector.inputs.defaults == Read::Unreadable {
            check_refusal(&decision, "policy_unreadable");
            assert_eq!(decision.get("policy_digest"), Some(&Value::Null), "{name}");
            assert_eq!(
                decision.get("compiled_digest"),
                Some(&Value::Null),
                "{name}"
            );
            assert_eq!(decision["errors"], json!([]), "{name}");
            unreadable_policy += 1;
        } else {
            assert!(decision["policy_digest"].is_string(), "{name}");
            assert!(decision["compiled_digest"].is_string(), "{name}");
        }

        if name == "core-approved-request-allowed" {
            assert!(second_pass, "{name}");
            assert_eq!(decision["outcome"], "allow", "{name}");
            assert_eq!(decision["autonomy"], "A1", "{name}");
            assert_eq!(decision["approvals"].as_array().unwrap().len(), 1, "{name}");
            approval_based_allows += 1;
        } else {
            assert_eq!(decision["approvals"], json!([]), "{name}");
        }

        let pass = if second_pass { "second" } else { "first" };
        println!(
            "{name}\t{pass}\t{}\t{}\t{}\tpass",
            decision["outcome"], decision["autonomy"], decision["refusal"]
        );
    }
    assert_eq!(
        (
            ids.len(),
            second_passes,
            approval_based_allows,
            unreadable_policy
        ),
        (49, 5, 1, 2)
    );
    println!("Published core decisions: 49/49 (44 first passes, 5 second passes, 0 skipped)");
}

#[test]
fn persisted_gate_inputs_match_published_estate_controls() {
    for name in [
        "block-registered-partner-address",
        "block-registered-partner-address-unprotected",
        "stale-asset-record",
        "upstream-source-record-stale",
        "fact-named-like-a-field",
    ] {
        let input: Inputs = serde_json::from_value(published(name)).unwrap();
        let Read::Readable(estate) = &input.estate else {
            panic!("expected a readable estate for {name}");
        };
        let directory = tempfile::tempdir().unwrap();
        let store = EstateStore::open(directory.path()).unwrap();
        let revision = store
            .import(
                &json!({
                    "format": 1, "observed": input.state.now, "assets": estate
                })
                .to_string(),
            )
            .unwrap();
        let snapshot = store.snapshot(revision).unwrap().unwrap();
        assert_eq!(
            Replay::new(&input)
                .with_estate(&snapshot)
                .run::<false>(id(0), None),
            replay_vector(&input, id(0)),
            "{name}"
        );
    }
}

#[test]
fn strength_replays_published_rechecks_and_provenance() {
    let vectors = cases();
    for (name, counted_ids) in [
        ("recheck-gives-no-answer", &["f-3001"][..]),
        ("finding-about-another-subject", &["f-4002"][..]),
        ("sources-share-an-upstream", &["f-4001", "f-4003"][..]),
        ("upstream-source-record-stale", &["f-4001", "f-4002"][..]),
        ("finding-about-a-property", &["f-4002"][..]),
        ("isolate-workstation-mechanical", &["f-4004"][..]),
        (
            "isolate-workstation-corroborated",
            &["f-4001", "f-4002"][..],
        ),
    ] {
        let vector = case(&vectors, name);
        let raw = published(name);
        let (request, action, snapshot) = reach_inputs(&raw);
        let now = vector.inputs.state.now.parse().unwrap();
        let ReachStage::Ready { target, .. } = evaluate_reach(
            &request,
            &action,
            now,
            || Some(false),
            || Ok(Some(&snapshot)),
        )
        .unwrap() else {
            panic!("{name}: expected a resolved reach stage");
        };
        let (catalog, findings) = findings_inputs(&vector.inputs);
        let counted = count_findings(&catalog, &request, target, |id| {
            let finding = findings.get(id)?;
            // The published vectors supply the producer as a trusted input.
            Some((finding, finding.value()["produced_by"].as_str().unwrap()))
        });
        let answers = recheck_answers(&vector.inputs.state);
        let strength = match counted.strength(Some(&snapshot), now, &answers) {
            Strength::Single => "single",
            Strength::Corroborated => "corroborated",
            Strength::Mechanical => "mechanical",
        };
        assert_eq!(strength, raw["expected"]["computed"]["strength"], "{name}");
        assert_eq!(
            counted
                .documents()
                .map(|document| document.value()["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            counted_ids,
            "{name}"
        );
    }
}

#[test]
fn regret_matches_published_computed_fields() {
    let mut graded = 0;
    for vector in cases() {
        let name = vector.id.strip_prefix("core-").unwrap();
        let raw = published(name);
        let expected = &raw["expected"]["computed"];
        if expected.is_null() {
            continue;
        }
        let (request, declaration, snapshot) = reach_inputs(&raw);
        let now = vector.inputs.state.now.parse().unwrap();
        let ReachStage::Ready { target, reach } = evaluate_reach(
            &request,
            &declaration,
            now,
            || raw["state"]["pause"].as_bool(),
            || Ok(Some(&snapshot)),
        )
        .unwrap() else {
            panic!("{name}: expected a resolved reach stage");
        };
        // Appendix C lets the vector omit the undo type named by the action.
        let action = ActionType::from_authenticated(declaration).unwrap();
        let defaults = parse_document_as(&raw["defaults"].to_string(), Kind::Defaults).unwrap();
        let thresholds = BandThresholds::from_authenticated_defaults(&defaults).unwrap();
        let (catalog, findings) = findings_inputs(&vector.inputs);
        let counted = count_findings(&catalog, &request, target, |id| {
            let finding = findings.get(id)?;
            Some((finding, finding.value()["produced_by"].as_str().unwrap()))
        });
        let strength =
            counted.strength(Some(&snapshot), now, &recheck_answers(&vector.inputs.state));
        let regret = grade_regret(&action, target, &reach, &counted, strength, &thresholds);
        let profile = regret.reversibility;
        assert_eq!(
            json!({
                "restore": profile.restore.as_str(),
                "persistence": profile.persistence,
                "undo_effort": profile.undo_effort,
                "undo_window": profile.undo_window,
                "residue": profile.residue,
            }),
            expected["reversibility"],
            "{name}"
        );
        assert_eq!(regret.disruption, expected["disruption"], "{name}");
        assert_eq!(regret.destroys_value, expected["destroys_value"], "{name}");
        assert_eq!(regret.predicate.band().as_str(), expected["band"], "{name}");
        match name {
            "ban-unregistered-address" => {
                assert_eq!(regret.predicate, RegretPredicate::ShortAutomaticUndo);
            }
            "isolate-workstation-mechanical" => {
                assert_eq!(
                    regret.predicate,
                    RegretPredicate::MechanicalWithoutValueLoss
                );
            }
            "revoke-public-credential-corroborated" => {
                assert_eq!(regret.predicate, RegretPredicate::ModerateFallback);
                assert!(action.has_nothing_to_end());
            }
            "read-on-critical-host" => assert_eq!(regret.predicate, RegretPredicate::Read),
            _ => {}
        }
        graded += 1;
    }
    assert_eq!(graded, 34);
}

#[test]
fn reach_matches_published_computed_fields() {
    for name in [
        "block-registered-partner-address",
        "block-registered-partner-address-unprotected",
        "stale-asset-record",
        "dependent-not-in-map",
        "count-argument-widens-reach",
    ] {
        let vector = published(name);
        let (request, action, map) = reach_inputs(&vector);
        let now = vector["state"]["now"].as_str().unwrap().parse().unwrap();
        let result = evaluate_reach(
            &request,
            &action,
            now,
            || vector["state"]["pause"].as_bool(),
            || Ok(Some(&map)),
        );
        let ReachStage::Ready { target, reach } = result.unwrap() else {
            panic!("{name}: missing reach facts");
        };
        let expected = &vector["expected"]["computed"];
        let actual_count = reach.count().map_or(json!("unknown"), |count| {
            count.to_string().parse::<Value>().unwrap()
        });
        assert_eq!(json!(target.resolved_asset()), expected["target"], "{name}");
        assert_eq!(actual_count, expected["reach"]["count"], "{name}");
        assert_eq!(
            reach.highest_criticality(),
            expected["reach"]["highest_criticality"],
            "{name}"
        );

        if name == "stale-asset-record" {
            assert_eq!(target.attribute("type"), None);
            assert_eq!(
                target.attribute("isolation_supported").as_deref(),
                Some(&json!(true))
            );
        }
    }
}

#[test]
fn pause_stops_before_the_missing_asset_argument_is_read() {
    let unpaused = published("argument-asset-not-in-map");
    let paused = published("argument-asset-not-in-map-while-paused");
    assert_eq!(unpaused["request"], paused["request"]);
    for vector in [&paused, &unpaused] {
        let (request, action, map) = reach_inputs(vector);
        let reads = Cell::new(0);
        let now = vector["state"]["now"].as_str().unwrap().parse().unwrap();
        let result = evaluate_reach(
            &request,
            &action,
            now,
            || vector["state"]["pause"].as_bool(),
            || {
                reads.set(reads.get() + 1);
                Ok(Some(&map))
            },
        );
        let expected = &vector["expected"];
        match result {
            Ok(ReachStage::AdviseA0 {
                pause_unreadable: false,
            }) => {
                assert_eq!(reads.get(), 0);
                assert_eq!(expected["outcome"], "advise");
                assert_eq!(expected["autonomy"], "A0");
                assert!(expected["computed"].is_null());
            }
            Err(error @ ReachRefusal::UnreadableArgumentAsset { .. }) => {
                assert_eq!(reads.get(), 1);
                assert_eq!(expected["outcome"], "refuse");
                assert_eq!(expected["refusal"], error.code());
                assert!(expected["computed"].is_null());
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    let (request, action, _) = reach_inputs(&unpaused);
    let now = unpaused["state"]["now"].as_str().unwrap().parse().unwrap();
    let result = evaluate_reach(
        &request,
        &action,
        now,
        || None,
        || panic!("read estate while paused"),
    );
    assert!(matches!(
        result,
        Ok(ReachStage::AdviseA0 {
            pause_unreadable: true
        })
    ));
}

#[test]
fn published_sources_are_loaded_without_changing_inputs() {
    let cases = cases();
    let second_passes = cases
        .iter()
        .filter(|vector| matches!(vector.inputs.state.pass, Pass::Second { .. }))
        .count();
    assert_eq!((cases.len(), second_passes), (49, 5));

    for vector in &cases {
        let id = &vector.id;
        let source = published(id.strip_prefix("core-").unwrap());
        let inputs = &vector.inputs;
        for (name, input) in [
            ("catalog", &inputs.catalog),
            ("finding_classes", &inputs.finding_classes),
            ("grants", &inputs.grants),
            ("estate", &inputs.estate),
            ("findings", &inputs.findings),
        ] {
            let expected = match input {
                Read::Readable(documents) => json!(documents),
                Read::Unreadable => json!("unreadable"),
            };
            assert_eq!(source[name], expected, "{id} /{name}");
        }
        let defaults = match &inputs.defaults {
            Read::Readable(defaults) => json!(defaults),
            Read::Unreadable => json!("unreadable"),
        };
        assert_eq!(source["defaults"], defaults, "{id} /defaults");
        assert_eq!(source["request"], inputs.request, "{id} /request");
        assert_eq!(source["state"]["now"], inputs.state.now, "{id} /state/now");
        assert_eq!(
            inputs.assumptions,
            Assumptions {
                policy_signatures_valid: true,
                signer_list_readable: true,
                ledger_writable: true,
            },
            "{id}"
        );
    }

    let answers = hash_answers();
    let answers = answers["answers"].as_sequence().unwrap();
    let later = answers
        .iter()
        .filter(|answer| answer["of"] == "tool_definition")
        .count();
    let core = answers.len() - later;
    assert_eq!((core, later), (11, 1));
    println!(
        "Published decisions loaded: {} ({second_passes} second passes)",
        cases.len()
    );
    println!("Published hash answers inventoried: {core} core, {later} Later (L10)");
}

#[test]
fn unreadable_defaults_vectors_retain_original_requests_and_pause() {
    let cases = cases();
    let unreadable: Vec<_> = cases
        .iter()
        .filter(|vector| vector.inputs.defaults == Read::Unreadable)
        .map(|vector| vector.id.as_str())
        .collect();
    assert_eq!(
        unreadable,
        [
            "core-defaults-unreadable-while-paused",
            "core-invalid-request-while-defaults-unreadable"
        ]
    );

    for (name, paused, action_type) in [
        ("defaults-unreadable-while-paused", true, "isolate_host"),
        (
            "invalid-request-while-defaults-unreadable",
            false,
            "shutdown_host",
        ),
    ] {
        let input = &case(&cases, name).inputs;
        let source = published(name);
        assert_eq!(input.state.pause, Read::Readable(paused), "{name}");
        assert_eq!(input.request, source["request"], "{name}");
        assert_eq!(input.request["action_type"], action_type, "{name}");
    }
}

#[test]
fn comparison_controls_use_an_actual_gate_decision() {
    let vectors = cases();
    let vector = case(&vectors, "approved-request-allowed");
    let mut actual = replay_vector(&vector.inputs, id(0));
    vector.compare(&actual).unwrap();

    actual["reasons"] = json!(["alternative wording"]);
    vector.compare(&actual).unwrap();

    actual["computed"]["reach"]["count"] = json!(2);
    assert_diff(vector, &actual, "/computed/reach/count");
}

#[test]
fn comparator_distinguishes_empty_lists_from_null() {
    let vectors = cases();
    let vector = case(&vectors, "isolate-workstation-mechanical");
    let actual = replay_vector(&vector.inputs, id(0));
    vector.compare(&actual).unwrap();
    assert_eq!(actual["approval"], Value::Null);
    assert_eq!(actual["approvals"], json!([]));

    let mut changed = actual.clone();
    changed.as_object_mut().unwrap().remove("approval");
    vector.compare(&changed).unwrap();
    changed["approvals"] = Value::Null;
    assert_diff(vector, &changed, "/approvals");
    changed.as_object_mut().unwrap().remove("approvals");
    assert_diff(vector, &changed, "/approvals");
}

#[test]
fn missing_map_entries_and_recorded_grant_state_are_preserved() {
    let cases = cases();
    let inputs = &case(&cases, "target-not-in-map").inputs;
    let Read::Readable(catalog) = &inputs.catalog else {
        panic!("missing catalog")
    };
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0]["reversibility"]["undo"], "release_host");
    let Read::Readable(estate) = &inputs.estate else {
        panic!("missing estate")
    };
    assert_eq!(inputs.request["target"], "host:ws-9999");
    assert!(
        estate
            .iter()
            .all(|asset| asset["id"] != inputs.request["target"])
    );

    let inputs = &case(&cases, "expired-grant-ignored").inputs;
    let Read::Readable(grants) = &inputs.grants else {
        panic!("missing grants")
    };
    assert_eq!(grants[0]["state"], "active");
    let now = DateTime::parse_from_rfc3339(&inputs.state.now).unwrap();
    let expiry = DateTime::parse_from_rfc3339(grants[0]["expires"].as_str().unwrap()).unwrap();
    assert_eq!(inputs.state.now, "2026-12-12T14:31:09Z");
    assert!(expiry < now);
}

#[test]
fn runtime_state_preserves_unreadable_inputs_and_recheck_answers() {
    let cases = cases();
    assert_eq!(
        case(&cases, "pause-switch-unreadable").inputs.state.pause,
        Read::Unreadable
    );
    assert_eq!(
        case(&cases, "rate-limit-count-unreadable")
            .inputs
            .state
            .rate_limit_counts,
        Read::Unreadable
    );
    assert_eq!(
        case(&cases, "rate-limit-reached")
            .inputs
            .state
            .rate_limit_counts,
        Read::Readable([("isolate_host".into(), Read::Readable(20))].into())
    );
    assert_eq!(
        case(&cases, "isolate-workstation-mechanical")
            .inputs
            .state
            .rechecks,
        Read::Readable([("f-4004".into(), Read::Readable(Recheck::Holds))].into())
    );
    assert_eq!(
        case(&cases, "recheck-gives-no-answer")
            .inputs
            .state
            .rechecks,
        Read::Readable([("f-3001".into(), Read::Readable(Recheck::NoAnswer))].into())
    );

    let mut data = published("recheck-gives-no-answer")["state"].clone();
    data["rechecks"] = json!({"f-3001": "fails", "f-3002": "unreadable"});
    data["rate_limit_counts"] = json!({"block_ip": 3, "isolate_host": "unreadable"});
    let state: State = serde_json::from_value(data).unwrap();
    assert_eq!(
        state.rechecks,
        Read::Readable(
            [
                ("f-3001".into(), Read::Readable(Recheck::Fails)),
                ("f-3002".into(), Read::Unreadable),
            ]
            .into()
        )
    );
    assert_eq!(
        state.rate_limit_counts,
        Read::Readable(
            [
                ("block_ip".into(), Read::Readable(3)),
                ("isolate_host".into(), Read::Unreadable),
            ]
            .into()
        )
    );
}

#[test]
fn second_pass_retains_every_answer_and_checks_its_request_hash() {
    let mut answer_count = 0;
    let mut other_decisions = Vec::new();
    for vector in cases() {
        let inputs = &vector.inputs;
        let Pass::Second {
            asking_decision,
            approvals,
        } = &inputs.state.pass
        else {
            continue;
        };
        let source = published(vector.id.strip_prefix("core-").unwrap());
        assert_eq!(source["state"]["asking_decision"], *asking_decision);
        assert_eq!(source["state"]["approvals"], json!(approvals));
        let hash = canonical::request_hash(&inputs.request).unwrap();
        assert!(!approvals.is_empty(), "{}", vector.id);
        for (index, answer) in approvals.iter().enumerate() {
            assert_eq!(answer["kind"], "approval", "{}", vector.id);
            assert_eq!(
                answer["request_hash"], hash,
                "{} /state/approvals/{index}/request_hash",
                vector.id
            );
            answer_count += 1;
            if answer["decision"] != *asking_decision {
                other_decisions.push(vector.id.clone());
            }
        }
    }
    assert_eq!(other_decisions, ["core-approval-names-another-decision"]);
    assert_eq!(answer_count, 5);

    for missing in ["asking_decision", "approvals"] {
        let mut data = published("approved-request-allowed")["state"].clone();
        data.as_object_mut().unwrap().remove(missing).unwrap();
        let error = serde_json::from_value::<State>(data).unwrap_err();
        assert!(error.to_string().contains(missing), "{error}");
    }
}

#[test]
fn comparison_reports_semantic_differences_in_supplied_decisions() {
    let cases = cases();
    let name = "approved-request-allowed";
    let allowed = case(&cases, name);
    let decision = published(name)["expected"].clone();

    let mut changed = decision.clone();
    changed["raised_by"][0]["level"] = json!("A3");
    assert_diff(allowed, &changed, "/raised_by");

    let different_hash = format!("sha256:{}", "1".repeat(64));
    for hashes in [
        json!([]),
        json!([different_hash]),
        json!([decision["approvals"][0], different_hash]),
    ] {
        let mut changed = decision.clone();
        changed["approvals"] = hashes;
        assert_diff(allowed, &changed, "/approvals");
    }
    let mut changed = decision.clone();
    changed
        .as_object_mut()
        .unwrap()
        .remove("approvals")
        .unwrap();
    assert_diff(allowed, &changed, "/approvals");

    let mut changed = decision.clone();
    changed.as_object_mut().unwrap().remove("approval").unwrap();
    allowed.compare(&changed).unwrap();
    changed.as_object_mut().unwrap().remove("errors").unwrap();
    assert_diff(allowed, &changed, "/errors");

    let mut changed = decision;
    changed["lease"] = json!("10m");
    changed["valid_until"] = json!("2026-12-12T14:36:10Z");
    assert_diff(allowed, &changed, "/lease");
    assert_diff(allowed, &changed, "/valid_until");

    let name = "approval-names-another-decision";
    let asking_again = case(&cases, name);
    let mut changed = published(name)["expected"].clone();
    changed["approval"]["expires"] = json!("2026-12-12T15:01:10Z");
    assert_diff(asking_again, &changed, "/approval/expires");

    let name = "unknown-action-type";
    let refused = case(&cases, name);
    refused
        .compare(&json!({"outcome": "refuse", "refusal": "unknown_action_type", "computed": {}}))
        .unwrap();
    let mut changed = published(name)["expected"].clone();
    changed["refusal"] = json!("invalid_request");
    assert_diff(refused, &changed, "/refusal");
}

fn assert_diff(vector: &Vector, changed: &Value, field: &str) {
    let error = vector
        .compare(changed)
        .expect_err("comparison accepted a changed field");
    assert!(error.contains(&vector.id), "{error}");
    assert!(error.contains(&format!("{field}:")), "{error}");
}

#[test]
fn runner_validates_complete_output_after_projection() {
    let cases = cases();
    let vector = case(&cases, "isolate-workstation-corroborated");
    // The separate B.4 decision fixture supplies a complete A.4 document for
    // testing the output boundary.
    let answers = hash_answers();
    let fixture = answers["answers"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|answer| answer["name"] == "decision")
        .unwrap();
    let mut decision = serde_json::to_value(&fixture["input"]).unwrap();
    vector
        .check(|_| Ok::<_, Infallible>(decision.clone()))
        .unwrap();

    decision.as_object_mut().unwrap().remove("id").unwrap();
    vector.compare(&decision).unwrap();
    let error = vector.check(|_| Ok::<_, Infallible>(decision)).unwrap_err();
    assert!(error.contains("output schema: decision /id"), "{error}");
}
