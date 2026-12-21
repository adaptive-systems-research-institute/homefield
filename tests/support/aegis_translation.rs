use std::collections::{BTreeMap, BTreeSet};

use homefield::authority::canonical::{document_hash, request_hash, sha256};
use serde_json::{Value, json};

use super::{
    aegis::{self, Aegis, DENY, DRY_RUN, GATED, SOURCE, TIMED},
    decisions::{self, Replay, fixture_key, sign},
    translators::*,
    vector_inputs::Inputs,
};

const VECTORS: &str = include_str!("../../tools/translators/aegis/vectors.json");

fn terms() -> ApprovalTerms {
    ApprovalTerms {
        approvers: BTreeSet::from(["person:owner".into()]),
        needed: 1,
        deadline_seconds: 1800,
        separates_requester: true,
        exact_request: true,
        single_use: true,
        policy_recheck: true,
    }
}

fn unsupported(reason: &str) -> Outcome {
    Outcome::Unsupported {
        gap: MappingGap::Unrepresentable {
            reason: reason.into(),
        },
    }
}

fn row(case: &Case, outcome: Outcome, rules: BTreeSet<String>, explanation: &str) -> DecisionRow {
    DecisionRow {
        request_id: case.id.clone(),
        case_digest: case.digest(),
        outcome,
        matched_rules: rules,
        explanation: explanation.into(),
    }
}

struct Expected<'a>(&'a Value);

impl DecisionSource for Expected<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let rows = cases.iter().map(|case| {
            let (outcome, rule, explanation) = if let Some(reason) =
                self.0["unsupported"][&case.id].as_str()
            {
                (unsupported(reason), None, reason)
            } else {
                match case.request["action_type"].as_str() {
                    Some("isolate_host") if case.request["arguments"]["lease_seconds"] == 600 => (
                        Outcome::Allow { lease_seconds: Some(600), relied_on_approval: false },
                        Some(TIMED),
                        "The synthetic high-severity, bounded isolation takes the timed branch.",
                    ),
                    Some("isolate_host" | "release_host") => (
                        Outcome::RequireApproval { terms: terms(), lease_seconds: None },
                        Some(GATED),
                        "The fixture assigns the permanent action and requested undo to the gated tier.",
                    ),
                    Some("unlisted_operation") => (
                        Outcome::Refuse, Some(DENY), "The unknown operation has no assigned tier.",
                    ),
                    _ => return Err(format!("missing aegis fixture for {}", case.id)),
                }
            };
            Ok(row(case, outcome, rule.into_iter().map(str::to_owned).collect(), explanation))
        }).collect::<Result<_, String>>()?;
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: sha256(SOURCE.policy_bytes),
            rows,
        })
    }
}

fn asset(id: &Value, kind: &str, now: &Value, criticality: &Value, facts: Value) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": id, "type": kind,
        "owner": "person:owner", "criticality": criticality, "depends_on": [],
        "dependents": [], "reachable_by": [], "tags": [], "shared_writable": false,
        "source":"source:fixture-inventory", "confirmed":now, "fresh_for":"1d", "facts":facts
    })
}

fn core_vector(case: &Case, translation: &Translation) -> Value {
    let mut request = case.request.clone();
    let now = &case.request["requested"];
    let target = &case.request["target"];
    let catalog: Vec<_> = translation
        .documents
        .iter()
        .map(|doc| doc.document().value())
        .filter(|doc| doc["kind"] == "action_type")
        .collect();
    let defaults = translation
        .documents
        .iter()
        .map(|doc| doc.document().value())
        .find(|doc| doc["kind"] == "defaults")
        .unwrap();
    if request["action_type"] == "isolate_host" {
        assert_eq!(request["arguments"].as_object().unwrap().len(), 1);
        request["action_type"] = match request["arguments"]["lease_seconds"].as_u64() {
            Some(600) => json!("isolate_host_10m"),
            Some(0) => json!("isolate_host_permanent"),
            other => panic!("unsupported lease in mapped case: {other:?}"),
        };
        request["arguments"] = json!({});
    }
    let mut host = asset(
        target,
        "workstation",
        now,
        &case.scenario["criticality"],
        json!([
            {"name":"isolation_supported","value":true,"source":"source:fixture-edr","confirmed":now,"fresh_for":"1h"},
            {"name":"incident_urgent","value":aegis::policy()["incident_severity"] == "high","source":"source:fixture-edr","confirmed":now,"fresh_for":"1h"},
            {"name":"isolated","value":false,"source":"source:fixture-edr","confirmed":now,"fresh_for":"1h"}
        ]),
    );
    match case.scenario["dependency_read"].as_str().unwrap() {
        "healthy" => {}
        "failed" | "unreadable" => host["dependents"] = json!(["host:unresolved-dependent"]),
        other => panic!("unsupported dependency scenario: {other}"),
    }
    let mut findings = Vec::new();
    let mut producers = Vec::new();
    let mut estate = vec![host];
    if case.scenario["dependency_read"] == "unreadable" {
        let mut dependent = asset(
            &json!("host:unresolved-dependent"),
            "workstation",
            now,
            &json!(1),
            json!([]),
        );
        dependent["confirmed"] = json!("2026-01-01T00:00:00Z");
        estate.push(dependent);
    }
    assert_eq!(case.scenario["evidence_strength"], "corroborated");
    for (index, source) in ["source:fixture-edr", "source:fixture-proxy"]
        .into_iter()
        .enumerate()
    {
        let producer = format!("rule:fixture-{}", index + 1);
        let finding = if index == 0 {
            request["findings"][0].clone()
        } else {
            json!("fixture-corroboration")
        };
        if index != 0 {
            request["findings"]
                .as_array_mut()
                .unwrap()
                .push(finding.clone());
        }
        producers.push(json!({"id":producer,"deterministic":false}));
        estate.push(asset(&json!(source), "source", now, &json!(1), json!([])));
        findings.push(json!({
            "kind":"finding","spec":"adf/0.1","id":finding,"class":"fixture.intrusion",
            "subject":target,"assets":[],"property":null,"produced_by":producer,"sources":[source],
            "observed":now,"evidence_ref":sha256(source.as_bytes())
        }));
    }
    json!({
        "catalog":catalog, "defaults":defaults, "grants":[], "estate":estate,
        "finding_classes":[{
            "kind":"finding_class","spec":"adf/0.1","id":"fixture.intrusion",
            "subject":["host"],"producers":producers,"replaces":null
        }],
        "findings":findings, "request":request, "state":{
            "now":now, "pause":false, "rechecks":{},
            "rate_limit_counts":{request["action_type"].as_str().unwrap():case.scenario["prior_actions"]}
        }
    })
}

fn evaluate(vector: &Value) -> Value {
    let inputs: Inputs = serde_json::from_value(vector.clone()).unwrap();
    let decision = Replay::new(&inputs).run::<false>(decisions::id(0), None);
    decisions::assert_decision(&decision);
    decision
}

fn normalize(decision: &Value) -> Outcome {
    let lease_seconds = match decision["lease"].as_str() {
        None => None,
        Some("10m") => Some(600),
        other => panic!("unexpected lease: {other:?}"),
    };
    match decision["outcome"].as_str().unwrap() {
        "allow" => Outcome::Allow {
            lease_seconds,
            relied_on_approval: !decision["approvals"].as_array().unwrap().is_empty(),
        },
        "advise" => Outcome::Advise,
        "refuse" => Outcome::Refuse,
        "require_approval" => {
            let approval = &decision["approval"];
            assert_eq!(approval["deadline"], "30m");
            Outcome::RequireApproval {
                terms: ApprovalTerms {
                    approvers: serde_json::from_value(approval["approvers"].clone()).unwrap(),
                    needed: approval["needed"].as_u64().unwrap().try_into().unwrap(),
                    // This comparison binds a synthetic agent and a named human.
                    ..terms()
                },
                lease_seconds,
            }
        }
        other => panic!("unexpected decision: {other}"),
    }
}

struct Homefield<'a> {
    vectors: &'a Value,
    translation: &'a Translation,
}

impl DecisionSource for Homefield<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let mut policy_digest = None;
        let rows = cases
            .iter()
            .map(|case| {
                if let Some(reason) = self.vectors["unsupported"][&case.id].as_str() {
                    return row(case, unsupported(reason), BTreeSet::new(), reason);
                }
                let vector = core_vector(case, self.translation);
                let decision = evaluate(&vector);
                if decision["outcome"] != "refuse" {
                    assert_eq!(decision["computed"]["strength"], "corroborated");
                }
                assert_eq!(
                    decision["outcome"], self.vectors["initial"][&case.id],
                    "{}",
                    case.id
                );
                let digest = decision["policy_digest"].as_str().unwrap();
                assert_eq!(policy_digest.get_or_insert(digest.to_owned()), digest);
                let rules = ["raised_by", "lowered_by"]
                    .into_iter()
                    .flat_map(|field| decision[field].as_array().unwrap())
                    .flat_map(|entry| entry.as_object().unwrap())
                    .filter(|(key, _)| !matches!(key.as_str(), "highest" | "level" | "forbids"))
                    .map(|(key, value)| format!("{key}:{}", value.as_str().unwrap()))
                    .collect();
                row(
                    case,
                    normalize(&decision),
                    rules,
                    &format!(
                        "Homefield gate returned {}.",
                        decision["outcome"].as_str().unwrap()
                    ),
                )
            })
            .collect();
        Ok(Decisions {
            provenance: Provenance::HomefieldEvaluation,
            policy_digest: policy_digest.ok_or("no core decisions evaluated")?,
            rows,
        })
    }
}

#[test]
fn compares_pinned_aegis_policy_offline() {
    let corpus = Corpus::frozen().unwrap();
    let policy = aegis::policy();
    assert_eq!(policy["isolation_tier"], "gated");
    assert_eq!(policy["bounded_seconds"], 600);
    assert_eq!(
        policy["approval_deadline_seconds"],
        terms().deadline_seconds
    );
    assert_eq!(
        policy["approval"],
        json!({"four_eyes":true,"humans_only":true})
    );
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let translator = Aegis(|value| sign(&fixture_key(1), value));
    let first = translator.translate(&SOURCE).unwrap();
    let second = translator.translate(&SOURCE).unwrap();
    assert_eq!(first.gaps, second.gaps);
    assert_eq!(first.documents.len(), second.documents.len());
    for (left, right) in first.documents.iter().zip(&second.documents) {
        assert_eq!(left.document().value(), right.document().value());
        assert_eq!(left.source_rules(), right.source_rules());
    }
    assert!(
        translator
            .translate(&PolicyInput {
                policy_bytes: b"changed",
                ..SOURCE
            })
            .is_err()
    );
    let explanations = BTreeMap::from([
        (
            "isolate-critical".into(),
            "Core grades the critical target high and requires approval.".into(),
        ),
        (
            "isolate-dependency-fails".into(),
            "Core cannot establish reach from the failed dependency observation.".into(),
        ),
        (
            "isolate-dependency-unreadable".into(),
            "Core cannot establish reach from the unreadable dependency observation.".into(),
        ),
        (
            "isolate-rate-limit".into(),
            "Core caps the synthetic type at A1 after 20 actions in an hour.".into(),
        ),
    ]);
    let run = |translation| {
        compare(
            &SOURCE,
            &corpus,
            &Expected(&vectors),
            &Homefield {
                vectors: &vectors,
                translation,
            },
            &explanations,
        )
        .unwrap()
    };
    let report = run(&first);
    let report_value = serde_json::to_value(&report).unwrap();
    let rate_limited = report_value["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["request_id"] == "isolate-rate-limit")
        .unwrap();
    assert!(
        rate_limited["translated"]["matched_rules"]
            .as_array()
            .unwrap()
            .contains(&json!("rate_limit:isolate_host_10m"))
    );
    let serialized = serde_json::to_string_pretty(&report).unwrap();
    assert_eq!(
        serialized,
        serde_json::to_string_pretty(&run(&second)).unwrap()
    );
    assert!(
        report
            .require_native(|_, _| panic!("fixture reached range verifier"))
            .is_err()
    );
    if std::env::var_os("HOMEFIELD_PRINT_AEGIS_REPORT").is_some() {
        println!("{serialized}");
    } else {
        assert_eq!(
            serialized,
            include_str!("../../tools/translators/aegis/report.json").trim_end()
        );
    }
}

#[test]
fn previews_and_rechecks_without_estate_effects() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../tools/translators/requests.json")).unwrap();
    let translation = Aegis(|value| sign(&fixture_key(1), value))
        .translate(&SOURCE)
        .unwrap();
    let load = |id| {
        core_vector(
            cases.iter().find(|case| case.id == id).unwrap(),
            &translation,
        )
    };

    let mut timed = load("isolate-dispatch-tightened");
    let original_estate = timed["estate"].clone();
    let first = evaluate(&timed);
    assert_eq!(first["outcome"], "allow");
    assert_eq!(first["lease"], "10m");
    assert!(
        cases
            .iter()
            .find(|case| case.id == "isolate-dispatch-tightened")
            .unwrap()
            .scenario["policy_changed_at_dispatch"]
            == true
    );
    timed["state"]["now"] = json!("2026-01-05T12:00:01Z");
    timed["state"]["pause"] = json!(true);
    let dispatch = evaluate(&timed);
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    assert_eq!(
        dispatch["outcome"],
        vectors["lifecycle"]["isolate-dispatch-tightened"]["homefield"]
    );
    assert_eq!(dispatch["lease"], Value::Null);
    assert_eq!(timed["estate"], original_estate);

    let mut unresolved = load("isolate-bounded");
    unresolved["estate"][0]["facts"]
        .as_array_mut()
        .unwrap()
        .retain(|fact| fact["name"] != "incident_urgent");
    assert_eq!(evaluate(&unresolved)["outcome"], "refuse");

    let mut preview = load("isolate-bounded");
    preview["request"]["action_type"] = json!("preview_isolation");
    let estate = preview["estate"].clone();
    assert_eq!(evaluate(&preview)["outcome"], "allow");
    assert_eq!(preview["estate"], estate);
    let declared = translation
        .documents
        .iter()
        .find(|doc| doc.source_rules()["document"].contains(DRY_RUN))
        .unwrap();
    assert_eq!(declared.document().value()["changes_state"], false);

    let permanent = load("isolate-permanent");
    let asking = evaluate(&permanent);
    assert_eq!(asking["outcome"], "require_approval");
    assert_eq!(asking["lease"], Value::Null);
    let mut approved = permanent.clone();
    let asking_hash = document_hash(&asking).unwrap();
    approved["state"]["asking_decision"] = json!(asking_hash);
    approved["state"]["approvals"] = json!([{
        "kind":"approval","spec":"adf/0.1","decision":asking_hash,
        "request_hash":request_hash(&permanent["request"]).unwrap(),
        "approver":"person:owner","answer":"approve","decided":"2026-01-05T12:00:00Z"
    }]);
    let replay = |raw| {
        let inputs: Inputs = serde_json::from_value(raw).unwrap();
        decisions::replay_vector(&inputs, decisions::id(1))
    };
    let allowed = replay(approved.clone());
    assert_eq!(allowed["outcome"], "allow");
    assert_eq!(allowed["autonomy"], "A1");
    assert_eq!(allowed["lease"], Value::Null);
    let mut changed = approved.clone();
    changed["state"]["now"] = json!("2026-01-05T12:00:01Z");
    changed["state"]["pause"] = json!(true);
    assert_eq!(replay(changed)["outcome"], "advise");
    let mut wrong_request = approved.clone();
    wrong_request["state"]["approvals"][0]["request_hash"] = json!(sha256(b"another request"));
    assert_eq!(replay(wrong_request)["outcome"], "require_approval");
    // Replay supplies evidence already screened for consumption.
    approved["state"]["approvals"] = json!([]);
    assert_eq!(replay(approved)["outcome"], "require_approval");

    let human = load("isolate-human-edit");
    let decision = evaluate(&human);
    assert_eq!(decision["lease"], "10m");
    let expiry = &vectors["lifecycle"]["isolate-human-edit"];
    assert!(
        cases
            .iter()
            .find(|case| case.id == "isolate-human-edit")
            .unwrap()
            .scenario["target_changed_before_expiry"]
            == true
    );
    let dispatched = human["state"]["now"]
        .as_str()
        .unwrap()
        .parse::<chrono::DateTime<chrono::Utc>>()
        .unwrap();
    let expires = dispatched + chrono::Duration::minutes(10);
    assert_eq!(
        expiry["at_expiry"],
        expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_ne!(expiry["applied"], expiry["observed"]);
    assert_eq!(
        expiry["expected"],
        json!({"undo_runs":false,"result":"left","verified":true})
    );
}
