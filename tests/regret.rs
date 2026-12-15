use std::fs;

use chrono::{DateTime, Utc};
use homefield::{
    catalog::{ActionType, Catalog, Restore},
    estate::snapshot::Snapshot,
    formats::{Document, Kind, decode_signing_draft, parse_document_as},
    gate::{
        reach::{ReachStage, evaluate_reach},
        regret::{BandThresholds, Regret, RegretPredicate, grade_regret},
        strength::{Strength, count_findings},
    },
};
use serde_json::{Value, json};

use RegretPredicate::*;

fn document(value: &Value, kind: Kind) -> Document {
    parse_document_as(&value.to_string(), kind).unwrap()
}

fn fixture() -> Value {
    decode_signing_draft(include_str!("fixtures/estate/regret.yaml")).unwrap()
}

fn published(name: &str) -> Value {
    let path = format!(".adf-spec/spec/conformance/core/{name}.yaml");
    decode_signing_draft(&fs::read_to_string(path).unwrap()).unwrap()
}

fn shipped_thresholds() -> BandThresholds {
    let source = published("ban-unregistered-address");
    BandThresholds::from_authenticated_defaults(&document(&source["defaults"], Kind::Defaults))
        .unwrap()
}

fn action(value: &Value) -> ActionType {
    ActionType::from_authenticated(document(value, Kind::ActionType)).unwrap()
}

fn grade<'a>(
    action: &'a ActionType,
    estate: &[Value],
    extra: Value,
    strength: Strength,
    time: &str,
) -> Regret<'a> {
    let now: DateTime<Utc> = time.parse().unwrap();
    let snapshot = Snapshot::new(estate.iter().map(|asset| document(asset, Kind::Asset))).unwrap();
    let request = document(
        &json!({
            "kind": "action_request", "spec": "adf/0.1",
            "action_type": "change_host_configuration", "target": "host:target",
            "arguments": {"extra": extra}, "findings": [],
            "requested_by": "agent:fixture", "requested": now.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        }),
        Kind::ActionRequest,
    );
    let ReachStage::Ready { target, reach } = evaluate_reach(
        &request,
        action.document(),
        now,
        || Some(false),
        || Ok(Some(&snapshot)),
    )
    .unwrap() else {
        panic!("unpaused request did not reach grading");
    };
    let catalog = Catalog::default();
    let counted = count_findings(&catalog, &request, target, |_| None);
    grade_regret(
        action,
        target,
        &reach,
        &counted,
        strength,
        &shipped_thresholds(),
    )
}

const FRESH: &str = "2026-12-12T13:10:00Z";

#[test]
fn thresholds_and_lease_absence_select_the_first_write_predicate() {
    let fixture = fixture();
    for (lease, count, expected) in [
        ("15m", 1, ShortAutomaticUndo),
        ("900s", 1, ShortAutomaticUndo),
        ("16m", 1, ModerateFallback),
        ("none", 1, ModerateFallback),
        ("15m", 2, ModerateFallback),
        ("15m", 25, ModerateFallback),
        ("15m", 26, WideReach),
    ] {
        let mut declaration = fixture["action"].clone();
        declaration["lease"] = json!(lease);
        let action = action(&declaration);
        let result = grade(
            &action,
            &[fixture["estate"][0].clone()],
            json!(count - 1),
            Strength::Single,
            FRESH,
        );
        assert_eq!(result.predicate, expected, "{lease} at reach {count}");
        assert_eq!(action.has_nothing_to_end(), lease == "none");
    }
}

#[test]
fn residue_isolated_as_a_write_and_as_a_read() {
    let fixture = fixture();
    for (residue, expected_write) in [
        ("warning", ShortAutomaticUndo),
        ("evidence", ShortAutomaticUndo),
        ("lost_business", ShortAutomaticUndo),
        ("outside_notice", OutsideNotice),
    ] {
        for (changes_state, expected) in [(true, expected_write), (false, Read)] {
            let mut declaration = fixture["action"].clone();
            declaration["residue"] = json!([residue]);
            declaration["changes_state"] = json!(changes_state);
            let action = action(&declaration);
            let result = grade(
                &action,
                &[fixture["estate"][0].clone()],
                json!(0),
                Strength::Mechanical,
                FRESH,
            );
            assert_eq!(
                result.predicate, expected,
                "{residue}, write={changes_state}"
            );
        }
    }
}

#[test]
fn confirmed_preparation_precedes_the_target_rehearsal_check() {
    let fixture = fixture();
    let mut declaration = fixture["action"].clone();
    // Retain both preparations in the fixture. The exact one comes first.
    declaration["reversibility"]["restore"] = json!("none");
    declaration["reversibility"]["undo"] = Value::Null;
    declaration["lease"] = json!("none");
    declaration["residue"] = json!(["warning", "lost_business"]);
    let action = action(&declaration);

    for (asset_type, now, snapshot_fact, expected) in [
        ("workstation", FRESH, Some(json!(true)), Restore::Exact),
        ("server", FRESH, Some(json!(true)), Restore::Partial),
        ("workstation", FRESH, None, Restore::Partial),
        ("server", FRESH, None, Restore::None),
        ("server", FRESH, Some(json!(false)), Restore::None),
        ("server", FRESH, Some(json!("true")), Restore::None),
        (
            "workstation",
            "2026-12-12T14:10:00Z",
            Some(json!(true)),
            Restore::Partial,
        ),
        (
            "workstation",
            "2026-12-12T17:10:00Z",
            Some(json!(true)),
            Restore::None,
        ),
    ] {
        let mut asset = fixture["estate"][0].clone();
        asset["type"] = json!(asset_type);
        if let Some(value) = snapshot_fact {
            asset["facts"][0]["value"] = value;
        } else {
            asset["facts"].as_array_mut().unwrap().remove(0);
        }
        let result = grade(&action, &[asset], json!(0), Strength::Single, now);
        assert_eq!(
            result.reversibility.restore, expected,
            "{asset_type} at {now}"
        );
        assert_eq!(result.reversibility.persistence, "until_undone");
        assert_eq!(result.reversibility.undo_effort, "automatic");
        assert_eq!(result.reversibility.undo_window, "1h");
        assert_eq!(
            result.reversibility.loss_while_in_force,
            declaration["loss_while_in_force"]
        );
        assert_eq!(
            result.reversibility.residue,
            declaration["residue"].as_array().unwrap()
        );
        assert!(action.has_nothing_to_end());
    }

    let action = self::action(&fixture["action"]);
    let result = grade(
        &action,
        &[fixture["estate"][0].clone()],
        json!(0),
        Strength::Single,
        "2026-12-12T17:10:00Z",
    );
    assert_eq!(result.reversibility.restore, Restore::None);
    assert!(!action.has_nothing_to_end());
}

#[test]
fn disruption_depends_on_the_target_even_when_reach_is_target_only() {
    let fixture = fixture();
    let estate = fixture["estate"].as_array().unwrap();
    for (declared, actual, expected) in [
        ("one", "service", ModerateFallback),
        ("none", "none", ShortAutomaticUndo),
        ("outside", "outside", ShortAutomaticUndo),
        ("service", "service", ModerateFallback),
    ] {
        let mut declaration = fixture["action"].clone();
        declaration["disruption"] = json!(declared);
        let result_action = action(&declaration);
        let result = grade(&result_action, estate, json!(0), Strength::Single, FRESH);
        assert_eq!(result.disruption, actual);
        assert_eq!(result.predicate, expected);

        let unknown = grade(&result_action, &[], json!(0), Strength::Mechanical, FRESH);
        assert_eq!(unknown.disruption, actual);
        assert_eq!(unknown.predicate, UnknownReach);
    }
}

#[test]
fn high_triggers_override_mechanical_and_short_undo() {
    let fixture = fixture();
    for (criticality, undo_effort, count, expected) in [
        (1, "automatic", 1, ShortAutomaticUndo),
        (2, "automatic", 1, ModerateFallback),
        (3, "automatic", 1, CriticalityThree),
        (1, "coordination", 1, CoordinatedUndo),
        (1, "automatic", 26, WideReach),
    ] {
        let mut asset = fixture["estate"][0].clone();
        asset["criticality"] = json!(criticality);
        let mut declaration = fixture["action"].clone();
        declaration["reversibility"]["undo_effort"] = json!(undo_effort);
        let action = action(&declaration);
        let result = grade(
            &action,
            &[asset],
            json!(count - 1),
            Strength::Mechanical,
            FRESH,
        );
        assert_eq!(result.predicate, expected);
    }
}

#[test]
fn value_exception_requires_a_counted_finding() {
    let vector = published("revoke-public-credential");
    let mut declaration = vector["catalog"][0].clone();
    let action = action(&declaration);
    let request = document(&vector["request"], Kind::ActionRequest);
    let estate = vector["estate"].as_array().unwrap();
    let snapshot = Snapshot::new(estate.iter().map(|asset| document(asset, Kind::Asset))).unwrap();
    let now = vector["state"]["now"].as_str().unwrap().parse().unwrap();
    let ReachStage::Ready { target, reach } = evaluate_reach(
        &request,
        action.document(),
        now,
        || Some(false),
        || Ok(Some(&snapshot)),
    )
    .unwrap() else {
        panic!("expected reach");
    };
    let class = document(&vector["finding_classes"][0], Kind::FindingClass);
    let catalog = Catalog::from_authenticated([class]).unwrap();
    let cited = vector["findings"][0].clone();
    let mut unrelated = cited.clone();
    unrelated["subject"] = json!("identity:unrelated");
    let thresholds = shipped_thresholds();
    for (finding, destroys_value, expected) in [
        (Some(cited), false, MechanicalWithoutValueLoss),
        (Some(unrelated), true, NoRestoreAndValueDestroyed),
        (None, true, NoRestoreAndValueDestroyed),
    ] {
        let finding = finding.map(|value| document(&value, Kind::Finding));
        let counted = count_findings(&catalog, &request, target, |id| {
            let finding = finding.as_ref()?;
            let value = finding.value();
            (value["id"] == id).then(|| (finding, value["produced_by"].as_str().unwrap()))
        });
        let result = grade_regret(
            &action,
            target,
            &reach,
            &counted,
            Strength::Mechanical,
            &thresholds,
        );
        assert_eq!(result.destroys_value, destroys_value);
        assert_eq!(result.predicate, expected);

        declaration["destroys_value"] = json!(false);
        let preserves_value = self::action(&declaration);
        let result = grade_regret(
            &preserves_value,
            target,
            &reach,
            &counted,
            Strength::Mechanical,
            &thresholds,
        );
        assert!(!result.destroys_value);
    }
}
