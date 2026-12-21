#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "../tools/translators/mod.rs"]
mod translators;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;
#[path = "../tools/translators/vigil/mod.rs"]
mod vigil;

use std::collections::{BTreeMap, BTreeSet};

use decisions::{assert_decision, id, replay_vector};
use homefield::{
    authority::canonical::{document_hash, sha256},
    formats::Kind,
};
use serde_json::{Value, json};
use translators::*;
use vector_inputs::Inputs;
use vigil::{POLICY, RELEASE_POLICY, REVISION, Vigil, gap};

const EXPECTATIONS: &str = include_str!("../tools/translators/vigil/expectations.json");
const REPORT: &str = include_str!("../tools/translators/vigil/report.json");
const VECTORS: &str = include_str!("../tools/translators/vigil/vectors.json");

fn source(policy: &str) -> PolicyInput<'_> {
    PolicyInput {
        project: "Vigil",
        revision: REVISION,
        policy_bytes: policy.as_bytes(),
    }
}

fn approval(native_terms: bool) -> Outcome {
    Outcome::RequireApproval {
        terms: ApprovalTerms {
            approvers: BTreeSet::from(["person:owner".into()]),
            needed: 1,
            deadline_seconds: 1800,
            separates_requester: true,
            exact_request: true,
            single_use: true,
            policy_recheck: !native_terms,
        },
        lease_seconds: None,
    }
}

fn allowed() -> Outcome {
    Outcome::Allow {
        lease_seconds: None,
        relied_on_approval: false,
    }
}

fn unsupported(case: &Case) -> Outcome {
    let reason = match case.id.as_str() {
        "isolate-bounded" | "isolate-critical" => {
            "The fixture has no duration-preserving Vigil isolation binding."
        }
        "isolate-dependency-fails" | "isolate-dependency-unreadable" => {
            "No common connector dependency read is available."
        }
        "isolate-rate-limit" => {
            "This isolation case has no classified proposal stream or source release history."
        }
        "isolate-approved-once"
        | "isolate-approved-twice"
        | "isolate-approval-reused"
        | "isolate-approval-wrong-request"
        | "isolate-approval-expired"
        | "isolate-requester-approved" => {
            "A native approval row, exact tool binding and principal are unavailable in this synthetic input."
        }
        "isolate-dispatch-tightened" => {
            "The separate proposal and call checks need execution-time evidence."
        }
        "isolate-human-edit" => "The post-action edit needs a lifecycle observation.",
        "block-in-scope" | "block-out-of-scope" => {
            "There is no reviewed address-tool binding for the shared CIDR."
        }
        "mailbox-single" | "mailbox-many" => {
            "There is no reviewed mailbox-tool binding or reach mapping."
        }
        "isolate-confidence-low" => {
            "A request confidence percentage cannot stand in for the workflow's proposal score."
        }
        "isolate-outside-hours" => "There is no equivalent reviewed schedule condition.",
        "isolate-agent-ceiling" | "isolate-fleet-tightening" => {
            "The corpus mode does not identify a Vigil workflow tier or a signed core successor."
        }
        _ => panic!("unclassified frozen corpus case {}", case.id),
    };
    Outcome::Unsupported { gap: gap(reason) }
}

fn vector(request: &Value, criticality: &Value, translation: &Translation, counts: Value) -> Value {
    let now = &request["requested"];
    let mut tags = vec!["vigil-fixture-eligible", "isolated", "capture-present"];
    if request["arguments"]["lease_seconds"] == 0 {
        tags.push("permanent-request");
    }
    let documents = |kind| {
        translation
            .documents
            .iter()
            .filter(move |doc| doc.document().kind() == kind)
            .map(|doc| {
                let mut value = doc.document().value().clone();
                value["signatures"] = json!([]);
                value
            })
    };
    json!({
        "catalog":documents(Kind::ActionType).collect::<Vec<_>>(),
        "defaults":documents(Kind::Defaults).next().unwrap(),
        "finding_classes":[],"grants":[],
        "estate":[{
            "kind":"asset","spec":"adf/0.1","id":request["target"],"type":"workstation",
            "owner":"person:owner","criticality":criticality,"depends_on":[],"dependents":[],
            "reachable_by":[],"tags":tags,"shared_writable":false,
            "source":"source:synthetic","confirmed":now,"fresh_for":"1h","facts":[]
        }],
        "findings":[],"request":request,
        "state":{"now":now,"pause":false,"rate_limit_counts":counts,"rechecks":{}}
    })
}

fn evaluate(vector: &Value) -> Value {
    let inputs: Inputs = serde_json::from_value(vector.clone()).unwrap();
    let decision = replay_vector(&inputs, id(0));
    assert_decision(&decision);
    decision
}

fn normalize(decision: &Value) -> Outcome {
    match decision["outcome"].as_str().unwrap() {
        "allow" => {
            assert!(decision["lease"].is_null());
            assert_eq!(decision["approvals"], json!([]));
            allowed()
        }
        "require_approval" => {
            assert!(decision["lease"].is_null());
            assert_eq!(
                decision["approval"],
                json!({"approvers":["person:owner"],"needed":1,"deadline":"30m","expires":"2026-01-05T12:30:00Z"})
            );
            approval(false)
        }
        "refuse" => Outcome::Refuse,
        other => panic!("unexpected outcome {other}"),
    }
}

fn corpus_cases() -> Vec<Case> {
    serde_json::from_str(include_str!("../tools/translators/requests.json")).unwrap()
}

fn shared_vector(case: &Case, translation: &Translation) -> Value {
    let action = case.request["action_type"].as_str().unwrap();
    vector(
        &case.request,
        &case.scenario["criticality"],
        translation,
        json!({action:case.scenario["prior_actions"]}),
    )
}

struct Fixture<'a> {
    digest: String,
    expectations: &'a BTreeMap<String, String>,
}

impl DecisionSource for Fixture<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let rows = cases.iter().map(|case| {
            let (outcome, rule, explanation) = match self.expectations.get(&case.id).map(String::as_str) {
                Some("read") => (allowed(), "core/response/ceiling.py#L1775-L1780", "Synthetic classified read."),
                Some("assist") => (approval(true), "core/response/containment.py#L859-L870", "Synthetic permanent proposal remains with a person."),
                Some("cap") => (approval(true), "core/response/containment.py#L944-L955", "Synthetic unattended proposal at the cap. The 60 prior rows are ceiling-approved and completed in the same hour and action stream."),
                Some("refuse") => (Outcome::Refuse, "core/response/ceiling.py#L1805-L1818", "Unclassified unattended tool."),
                None => (unsupported(case), "", "No fixture decision for this mapping gap."),
                Some(other) => panic!("unknown fixture expectation {other}"),
            };
            DecisionRow {
                request_id: case.id.clone(), case_digest: case.digest(), outcome,
                matched_rules: (!rule.is_empty()).then(|| rule.into()).into_iter().collect(),
                explanation: explanation.into(),
            }
        }).collect();
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: self.digest.clone(),
            rows,
        })
    }
}

struct Evaluation<'a> {
    translation: &'a Translation,
    cases: &'a BTreeMap<String, String>,
}

impl DecisionSource for Evaluation<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let rows = cases
            .iter()
            .map(|case| {
                let (outcome, matched_rules, explanation) = if self.cases.contains_key(&case.id) {
                    let decision = evaluate(&shared_vector(case, self.translation));
                    let rules = ["raised_by", "lowered_by"]
                        .into_iter()
                        .flat_map(|key| decision[key].as_array().into_iter().flatten())
                        .map(Value::to_string)
                        .chain(decision["refusal"].as_str().map(str::to_owned))
                        .collect();
                    let reasons = decision["reasons"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    (normalize(&decision), rules, reasons)
                } else {
                    (
                        unsupported(case),
                        BTreeSet::new(),
                        "Outside the reviewed candidate inputs.".into(),
                    )
                };
                DecisionRow {
                    request_id: case.id.clone(),
                    case_digest: case.digest(),
                    outcome,
                    matched_rules,
                    explanation,
                }
            })
            .collect();
        let hashes = self
            .translation
            .documents
            .iter()
            .map(|doc| document_hash(doc.document().value()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(Decisions {
            provenance: Provenance::HomefieldEvaluation,
            policy_digest: sha256(&serde_json::to_vec(&hashes).unwrap()),
            rows,
        })
    }
}

fn candidate(mut vector: Value, name: &str, expected: Value) -> Value {
    vector["kind"] = json!("vector");
    vector["spec"] = json!("adf/0.1");
    vector["uses"] = json!("core");
    vector["id"] = json!(format!("vigil-{name}"));
    vector["title"] = json!(format!("Vigil synthetic {name}"));
    vector["note"] = json!("Offline candidate with synthetic state and no actuator.");
    vector["expected"] = expected;
    vector
}

#[test]
fn compares_frozen_requests_against_fixture_expectations() {
    let input = source(RELEASE_POLICY);
    let translated = Vigil.translate(&input).unwrap();
    let expectations = serde_json::from_str::<BTreeMap<String, String>>(EXPECTATIONS).unwrap();
    let cases = corpus_cases();
    assert!(
        expectations
            .keys()
            .all(|name| cases.iter().any(|case| &case.id == name))
    );
    let explanations = ["isolate-permanent","release-unattended"].into_iter().map(|name|
        (name.into(),"Both queue work for a person. Core re-evaluates the signed policy and current approval terms on its second pass. The fixture records a Vigil pending proposal followed by a separately bound call, whose tool identity and execution checks are outside core.".into())
    ).collect();
    let report = compare(
        &input,
        &Corpus::frozen().unwrap(),
        &Fixture {
            digest: sha256(input.policy_bytes),
            expectations: &expectations,
        },
        &Evaluation {
            translation: &translated,
            cases: &expectations,
        },
        &explanations,
    )
    .unwrap();
    assert!(
        report
            .require_native(|_, _| panic!("fixture reached native verifier"))
            .is_err()
    );
    let report = serde_json::to_value(report).unwrap();
    let vectors = Value::Array(
        cases
            .iter()
            .filter_map(|case| {
                let (outcome, autonomy, refusal) = match expectations.get(&case.id)?.as_str() {
                    "read" => ("allow", Some("A3"), None),
                    "assist" | "cap" => ("require_approval", Some("A1"), None),
                    "refuse" => ("refuse", None, Some("unknown_action_type")),
                    other => panic!("unknown fixture expectation {other}"),
                };
                let vector = candidate(
                    shared_vector(case, &translated),
                    &case.id,
                    json!({"outcome":outcome,"autonomy":autonomy,"refusal":refusal,"lease":null}),
                );
                let actual = evaluate(&vector);
                for (field, expected) in vector["expected"].as_object().unwrap() {
                    assert_eq!(&actual[field], expected, "{} {field}", case.id);
                }
                Some(vector)
            })
            .collect(),
    );
    if std::env::var_os("HOMEFIELD_EMIT_VIGIL_EVIDENCE").is_some() {
        println!("REPORT {report}");
        println!("VECTORS {vectors}");
    } else {
        assert_eq!(report, serde_json::from_str::<Value>(REPORT).unwrap());
        assert_eq!(vectors, serde_json::from_str::<Value>(VECTORS).unwrap());
    }
}

fn control_request(action: &str) -> Value {
    let mut request = corpus_cases()
        .into_iter()
        .find(|case| case.id == "release-unattended")
        .unwrap()
        .request;
    request["action_type"] = json!(action);
    request
}

fn control(policy: &str, action: &str, count: Value) -> Value {
    let translation = Vigil.translate(&source(policy)).unwrap();
    evaluate(&vector(
        &control_request(action),
        &json!(1),
        &translation,
        json!({action:count}),
    ))
}

#[test]
fn independent_switches_and_intent_fail_closed() {
    for (action, switch, other) in [
        ("release_host", "act_reversible", "act_irreversible"),
        ("discard_capture", "act_irreversible", "act_reversible"),
    ] {
        let mut policy = json!({"single_stream":action,"released_per_hour":10});
        assert_eq!(
            control(&policy.to_string(), action, json!(0))["outcome"],
            "require_approval"
        );
        policy[other] = json!(true);
        assert_eq!(
            control(&policy.to_string(), action, json!(0))["outcome"],
            "require_approval"
        );
        policy[other] = json!(false);
        policy[switch] = json!(true);
        assert_eq!(
            control(&policy.to_string(), action, json!(0))["outcome"],
            "allow"
        );
        policy["intent"] = json!({"reversible":false,"irreversible":false});
        assert_eq!(
            control(&policy.to_string(), action, json!(0))["outcome"],
            "require_approval"
        );
    }
    for invalid in [
        r#"{"released_per_hour":1001}"#,
        r#"{"released_per_hour":10,"act_reversible":"true"}"#,
        r#"{"released_per_hour":10,"intent":{"workflow":"act"}}"#,
        r#"{"released_per_hour":10,"act_reversible":true,"intent":{"reversible":null}}"#,
        r#"{"released_per_hour":10,"single_stream":"unclassified"}"#,
    ] {
        assert!(Vigil.translate(&source(invalid)).is_err());
    }
    let translation = Vigil.translate(&source(POLICY)).unwrap();
    assert_eq!(
        translation
            .gaps
            .values()
            .filter_map(|gap| match gap {
                MappingGap::Extension { item, .. } => Some(item.as_str()),
                MappingGap::Unrepresentable { .. } => None,
            })
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["L1", "L2", "L4", "L9", "L10"])
    );
    let fingerprint = |translation: Translation| {
        (
            translation
                .documents
                .iter()
                .map(|doc| (doc.document().value().clone(), doc.source_rules().clone()))
                .collect::<Vec<_>>(),
            translation.gaps,
        )
    };
    assert_eq!(
        fingerprint(translation),
        fingerprint(Vigil.translate(&source(POLICY)).unwrap())
    );
}

#[test]
fn proposal_cap_accounts_for_pending_allows_and_approved_actions() {
    // (Ceiling releases, executions a person approved, pending valid core
    // allows, other proposal types). The first three columns are one stream.
    for (released, approved, pending, other_types, vigil_queues, core_queues) in [
        (9, 0, 0, 0, false, false),
        (10, 0, 0, 0, true, true),
        (9, 1, 0, 0, false, true),
        (9, 0, 1, 0, false, true),
        (9, 0, 0, 1, true, false),
    ] {
        assert_eq!(released + other_types >= 10, vigil_queues);
        let core_count = released + approved + pending;
        let result = control(RELEASE_POLICY, "release_host", json!(core_count));
        assert_eq!(result["outcome"] == "require_approval", core_queues);
        if core_queues {
            assert!(
                result["lowered_by"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|rule| rule["rate_limit"] == "release_host")
            );
        }
    }
    assert_eq!(
        control(RELEASE_POLICY, "release_host", json!("unreadable"))["outcome"],
        "require_approval"
    );
    assert_eq!(
        control(
            r#"{"act_reversible":true,"single_stream":"release_host","released_per_hour":0}"#,
            "release_host",
            json!(0)
        )["outcome"],
        "require_approval"
    );
}

#[test]
fn human_started_and_unattended_direct_calls_have_a_residual_gap() {
    // Original fixture expectations for a classified write under Assist.
    // Human-started calls can ask for approval. The unattended direct call
    // stops at the separate origin check. Neither runs without a person.
    let human_started = approval(true);
    let unattended = Outcome::Refuse;
    let translation = Vigil.translate(&source(POLICY)).unwrap();
    let request = control_request("release_host");
    let input = vector(&request, &json!(1), &translation, json!({"release_host":0}));
    let actual = normalize(&evaluate(&input));
    assert_eq!(actual, approval(false));
    assert_ne!(actual, human_started);
    assert_ne!(actual, unattended);

    let mut missing_context = input;
    missing_context["estate"][0]["tags"] = json!([]);
    assert_eq!(evaluate(&missing_context)["refusal"], "precondition");
}
