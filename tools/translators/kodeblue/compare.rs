//! Compare static fixture expectations with the real, effect-free Core gate.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use homefield::authority::canonical::{canonical_document, sha256};
use homefield::formats::{Kind, parse_document_as};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    decisions::{assert_decision, id, replay_vector},
    kodeblue::{self, FLEET, GUIDE, INFRA, Kodeblue, Mode, POLICY, Policy, RESPONSE, RULE},
    translators::*,
    vector_inputs::Inputs,
};

const REQUESTS: &str = include_str!("requests.json");

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Origin {
    Agent,
    Rule,
}

#[derive(Deserialize)]
struct Scenario {
    host: String,
    origin: Origin,
    dependency_read: String,
    host_actions: u64,
    rule_actions: u64,
    prior_actions: u64,
    detection: String,
    decision_time: DateTime<Utc>,
}

impl Scenario {
    fn for_case(case: &Case) -> Result<Self, String> {
        let value = if matches!(case.id.as_str(), "block-in-scope" | "block-out-of-scope") {
            json!({
                "host": "one", "origin": "rule", "host_actions": 0, "rule_actions": 0,
                "dependency_read": case.scenario["dependency_read"],
                "prior_actions": case.scenario["prior_actions"],
                "detection": "fixture.repeated-failed-login",
                "decision_time": case.request["requested"]
            })
        } else {
            case.scenario.clone()
        };
        serde_json::from_value(value).map_err(|error| format!("{}: {error}", case.id))
    }
}

fn approval() -> Outcome {
    Outcome::RequireApproval {
        terms: ApprovalTerms {
            approvers: ["person:owner".into()].into_iter().collect(),
            needed: 1,
            deadline_seconds: 1800,
            separates_requester: true,
            exact_request: true,
            single_use: true,
            policy_recheck: true,
        },
        lease_seconds: None,
    }
}

fn fixture(case: &Case) -> (Outcome, &[&str], &str) {
    match case.id.as_str() {
        "block-in-scope" | "host-under-cap" | "mode-contain" | "rule-in-recommend" => (
            Outcome::Allow {
                lease_seconds: None,
                relied_on_approval: false,
            },
            &[GUIDE, RULE, RESPONSE],
            "The fixture expects immediate containment and a block that persists until undone.",
        ),
        "mode-off" => (
            Outcome::Advise,
            &[GUIDE, RESPONSE],
            "Off records a recommendation only.",
        ),
        "mode-recommend" => (
            approval(),
            &[GUIDE, FLEET, RESPONSE],
            "The fleet tightens containment to operator approval.",
        ),
        "block-out-of-scope" => (
            Outcome::Refuse,
            &[RULE],
            "The address falls outside the approved rule's CIDR.",
        ),
        "live-gateway" => (
            Outcome::Refuse,
            &[INFRA, RESPONSE],
            "The selected address is now a protected live dependency.",
        ),
        "dependency-unreadable" => (
            Outcome::Refuse,
            &[INFRA, RESPONSE],
            "The fixture withholds containment without a trustworthy dependency check.",
        ),
        "host-at-cap" => (
            Outcome::Refuse,
            &[RESPONSE],
            "The selected host already reached its response cap.",
        ),
        "rule-at-cap" => (
            Outcome::Refuse,
            &[RULE],
            "The standing rule already reached its own cap.",
        ),
        "nonmatching-detection" => (
            Outcome::Refuse,
            &[RULE],
            "The standing rule does not answer this detection.",
        ),
        "rule-expired" => (
            Outcome::Refuse,
            &[RULE],
            "The standing rule expires at the stated UTC instant.",
        ),
        _ => unsupported(),
    }
}

fn unsupported() -> (Outcome, &'static [&'static str], &'static str) {
    let reason = "The pinned response catalog and this address-containment mapping supply no equivalent for this shared request.";
    (
        Outcome::Unsupported {
            gap: kodeblue::gap(reason),
        },
        &[RESPONSE],
        reason,
    )
}

fn row(case: &Case, outcome: Outcome, paths: &[&str], explanation: String) -> DecisionRow {
    DecisionRow {
        request_id: case.id.clone(),
        case_digest: case.digest(),
        outcome,
        matched_rules: kodeblue::source_ids(paths),
        explanation,
    }
}

struct Fixture;
impl DecisionSource for Fixture {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: sha256(POLICY.policy_bytes),
            rows: cases
                .iter()
                .map(|case| {
                    let (outcome, paths, explanation) = fixture(case);
                    row(case, outcome, paths, explanation.into())
                })
                .collect(),
        })
    }
}

fn candidate(policy: &Policy, action: &Value, case: &Case) -> Result<(Value, Mode), String> {
    let scenario = Scenario::for_case(case)?;
    let response = policy.response(&scenario.host)?;
    let rule = scenario.origin == Origin::Rule;
    let capacity = scenario.host_actions < response.max_actions_per_hour
        && (!rule || scenario.rule_actions < policy.rule.max_per_hour);
    let eligible_rule = !rule
        || (scenario.detection == policy.rule.detection
            && scenario.decision_time >= policy.rule.approved_at()
            && scenario.decision_time < policy.rule.expiry()?);
    let address = case.request["target"]
        .as_str()
        .and_then(|target| target.strip_prefix("ip_address:"))
        .ok_or("expected an address target")?;
    let now = scenario
        .decision_time
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut facts = vec![fact("kodeblue_capacity", capacity && eligible_rule, &now)];
    match scenario.dependency_read.as_str() {
        "healthy" => facts.push(fact("kodeblue_dependency_clear", true, &now)),
        "protected" => facts.push(fact("kodeblue_dependency_clear", false, &now)),
        "unreadable" => {}
        other => return Err(format!("invalid synthetic dependency observation {other}")),
    }

    // Core lacks authenticated origin binding. Only the explicitly manual
    // review fixture may ask for per-request approval. Rule checks are
    // synthetic precondition observations and confer no unattended authority.
    let defaults_mode = if rule { Mode::Off } else { response.mode };
    let vector = json!({
        "request": case.request,
        "catalog": [action],
        "defaults": kodeblue::defaults(defaults_mode),
        "estate": [{
            "kind": "asset", "spec": "adf/0.1", "id": "gateway:fixture-address",
            "type": "outside_address", "owner": "person:owner", "address": address,
            "criticality": case.scenario["criticality"], "depends_on": [], "dependents": [],
            "reachable_by": [], "tags": [], "shared_writable": false,
            "source": "source:fixture-inventory", "confirmed": now, "fresh_for": "1h",
            "facts": facts
        }],
        "finding_classes": [],
        "findings": [],
        "grants": [],
        "state": {
            "now": now, "pause": response.mode == Mode::Off,
            "rate_limit_counts": { "block_address": scenario.prior_actions },
            "rechecks": {}
        }
    });
    Ok((vector, response.mode))
}

fn fact(name: &str, value: bool, now: &str) -> Value {
    json!({
        "name": name, "value": value, "source": "source:fixture-inventory",
        "confirmed": now, "fresh_for": "1m"
    })
}

fn normalized(decision: &Value) -> Result<Outcome, String> {
    match decision["outcome"].as_str() {
        Some("advise") => Ok(Outcome::Advise),
        Some("refuse") => Ok(Outcome::Refuse),
        Some("require_approval") => {
            let terms = &decision["approval"];
            if terms["deadline"] != "30m"
                || terms["needed"] != 1
                || terms["approvers"] != json!(["person:owner"])
                || !decision["lease"].is_null()
            {
                return Err(format!("unexpected Core approval terms: {decision}"));
            }
            Ok(approval())
        }
        other => Err(format!(
            "unexpected or authority-widening Core outcome: {other:?}"
        )),
    }
}

struct Core;
impl DecisionSource for Core {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let policy = Policy::parse(&POLICY)?;
        let translated = Kodeblue.translate(&POLICY)?;
        let action = translated.documents[0].document().value();
        let mut evaluated_policies = BTreeMap::new();
        let rows = cases
            .iter()
            .enumerate()
            .map(|(index, case)| {
                if case.request["action_type"] != "block_address" {
                    let (outcome, paths, reason) = unsupported();
                    return Ok(row(case, outcome, paths, reason.into()));
                }
                let (vector, mode) = candidate(&policy, action, case)?;
                let input: Inputs =
                    serde_json::from_value(vector).map_err(|error| error.to_string())?;
                let decision = replay_vector(&input, id(index));
                assert_decision(&decision);
                evaluated_policies.insert(case.id.clone(), decision["policy_digest"].clone());
                let outcome = normalized(&decision)?;
                let reasons = decision["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|reason| reason.as_str().unwrap())
                    .collect::<Vec<_>>();
                let explanation =
                    format!("Effective fixture mode {mode:?}. {}", reasons.join(". "));
                Ok(row(
                    case,
                    outcome,
                    &[RESPONSE, RULE, INFRA, FLEET],
                    explanation,
                ))
            })
            .collect::<Result<_, String>>()?;
        let policy_digest = sha256(
            canonical_document(&json!({
                "evaluated_policies": evaluated_policies,
                "mapping_gaps": translated.gaps,
                "withheld_grant": policy.rule.withheld_grant()?,
            }))
            .map_err(|error| error.to_string())?
            .as_bytes(),
        );
        Ok(Decisions {
            provenance: Provenance::HomefieldEvaluation,
            policy_digest,
            rows,
        })
    }
}

fn report(corpus: &Corpus, differences: &[(&str, &str)]) -> Report {
    compare(
        &POLICY,
        corpus,
        &Fixture,
        &Core,
        &differences
            .iter()
            .map(|(id, reason)| (id.to_string(), reason.to_string()))
            .collect(),
    )
    .unwrap()
}

const L12: &str = "Core withholds standing authority because it cannot bind this grant to the detection and its extracted target.";

#[test]
fn kodeblue_reports_match_checked_in_evidence() {
    let shared = report(&Corpus::frozen().unwrap(), &[("block-in-scope", L12)]);
    let supplemental = report(
        &Corpus::parse(REQUESTS).unwrap(),
        &[
            ("host-under-cap", L12),
            (
                "mode-contain",
                "Core withholds the automatic A3 authority implied by contain. This fixture carries no Homefield owner grant for direct requests.",
            ),
            ("rule-in-recommend", L12),
        ],
    );
    let evidence = [
        ("shared-report.json", shared),
        ("supplemental-report.json", supplemental),
    ];
    for (name, report) in evidence {
        assert!(
            report
                .require_native(|_, _| panic!("fixtures cannot reach native intake"))
                .is_err()
        );
        compare_artifact(name, &serde_json::to_value(report).unwrap());
    }
}

#[test]
fn kodeblue_translation_is_deterministic_and_has_no_executable_grant() {
    let render = || {
        let translation = Kodeblue.translate(&POLICY).unwrap();
        let documents = translation
            .documents
            .iter()
            .map(|mapped| {
                json!({
                    "document": mapped.document().value(), "source_rules": mapped.source_rules()
                })
            })
            .collect::<Vec<_>>();
        let policy = Policy::parse(&POLICY).unwrap();
        let draft = policy.rule.withheld_grant().unwrap();
        parse_document_as(&draft.to_string(), Kind::Grant).unwrap();
        assert_eq!(draft["expires"], "2026-01-07T11:00:00Z");
        assert_eq!(documents[0]["document"]["lease"], "none");
        assert_eq!(documents[0]["document"]["rate_limit"], 4);
        assert!(
            translation
                .documents
                .iter()
                .all(|document| document.document().kind() != Kind::Grant)
        );
        json!({
            "documents": documents, "gaps": translation.gaps,
            "withheld_grant": {"draft": draft, "detection": policy.rule.detection, "source": RULE}
        })
    };
    let first = render();
    assert_eq!(first, render());
    compare_artifact("candidates.json", &first);

    let unknown = std::str::from_utf8(POLICY.policy_bytes)
        .unwrap()
        .replace("mode = \"contain\"", "mode = \"unexpected\"");
    assert!(
        Policy::parse(&PolicyInput {
            policy_bytes: unknown.as_bytes(),
            ..POLICY
        })
        .is_err()
    );
}

#[test]
fn kodeblue_dependency_change_vetoes_the_same_manual_request() {
    let cases: Vec<Case> = serde_json::from_str(REQUESTS).unwrap();
    let case = cases
        .iter()
        .find(|case| case.id == "mode-recommend")
        .unwrap();
    let policy = Policy::parse(&POLICY).unwrap();
    let translation = Kodeblue.translate(&POLICY).unwrap();
    let (healthy, _) =
        candidate(&policy, translation.documents[0].document().value(), case).unwrap();
    let mut protected = healthy.clone();
    protected["estate"][0]["facts"][1]["value"] = json!(false);
    let replay = |vector| {
        let input: Inputs = serde_json::from_value(vector).unwrap();
        let decision = replay_vector(&input, id(0));
        assert_decision(&decision);
        decision
    };
    let healthy_decision = replay(healthy.clone());
    let protected_decision = replay(protected.clone());
    assert_eq!(
        healthy_decision["request_hash"],
        protected_decision["request_hash"]
    );
    assert_eq!(healthy_decision["outcome"], "require_approval");
    assert_eq!(protected_decision["refusal"], "precondition");
    assert!(
        protected_decision["reasons"][0]
            .as_str()
            .unwrap()
            .contains("kodeblue_dependency_clear")
    );
    compare_artifact(
        "dependency-vectors.json",
        &json!([
            {"case": case.id, "policy_input": healthy, "expected_outcome": "require_approval"},
            {"case": "same-request-after-dependency-change", "policy_input": protected,
             "expected_outcome": "refuse", "expected_refusal": "precondition"}
        ]),
    );
}

fn compare_artifact(name: &str, value: &Value) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools/translators/kodeblue")
        .join(name);
    let expected = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("UPDATE_KODEBLUE_FIXTURES").is_some() {
        std::fs::write(path, expected).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected, "{name}");
    }
}
