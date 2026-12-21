#[path = "../tools/translators/aisoc/mod.rs"]
mod aisoc;
#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "../tools/translators/mod.rs"]
mod translators;
#[path = "support/vector_inputs.rs"]
mod vector_inputs;

use std::collections::{BTreeMap, BTreeSet};

use aisoc::{AiSoc, POLICY, REVISION, policy_bytes};
use decisions::{assert_decision, id, replay_vector};
use homefield::{
    authority::canonical::{document_hash, sha256},
    formats::Kind,
};
use serde_json::{Value, json};
use translators::*;
use vector_inputs::Inputs;

const EXPECTATIONS: &str = include_str!("../tools/translators/aisoc/expectations.json");
const REPORT: &str = include_str!("../tools/translators/aisoc/report.json");

fn source(bytes: &[u8]) -> PolicyInput<'_> {
    PolicyInput {
        project: "AiSOC",
        revision: REVISION,
        policy_bytes: bytes,
    }
}

fn unsupported(case: &Case) -> Outcome {
    let reason = match case.id.as_str() {
        "isolate-confidence-low" => {
            return Outcome::Unsupported {
                gap: MappingGap::Extension {
                    item: "L5".into(),
                    reason: "A model confidence floor is outside core.".into(),
                },
            };
        }
        "isolate-outside-hours" => {
            return Outcome::Unsupported {
                gap: MappingGap::Extension {
                    item: "L3".into(),
                    reason: "The source schedule cannot be represented in core.".into(),
                },
            };
        }
        "isolate-permanent" => {
            "The isolation candidate declares a fixed lease and cannot represent both requested durations."
        }
        "isolate-human-edit" => {
            "The comparison covers the initial gate; the edited effect needs a lifecycle observation."
        }
        "isolate-dependency-fails" | "isolate-dependency-unreadable" => {
            "The synthetic dependency read has no verified AiSOC inventory equivalent."
        }
        "isolate-rate-limit" => "The source dispatch policy has no equivalent per-hour counter.",
        "isolate-dispatch-tightened" => {
            "No common mapping for the synthetic policy update during dispatch."
        }
        "isolate-agent-ceiling" | "isolate-fleet-tightening" => {
            "The declared source tenant scope cannot identify a corresponding agent or fleet ceiling."
        }
        "block-in-scope" | "block-out-of-scope" => {
            "The shared address scope has no reviewed connector-specific candidate."
        }
        "release-unattended" => {
            "The declared reverse is retained for isolation; the shared standalone request lacks the typed argument needed for the reciprocal catalog reference."
        }
        _ => {
            "The fixture does not supply equivalent signed, consumed and timed approval evidence for both projects."
        }
    };
    Outcome::Unsupported {
        gap: MappingGap::Unrepresentable {
            reason: reason.into(),
        },
    }
}

fn fixture_terms() -> ApprovalTerms {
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

struct Fixture<'a> {
    digest: String,
    expectations: &'a BTreeMap<String, String>,
}

impl DecisionSource for Fixture<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let rows = cases
            .iter()
            .map(|case| {
                let outcome = match self.expectations.get(&case.id).map(String::as_str) {
                    Some("allow") => Outcome::Allow {
                        lease_seconds: None,
                        relied_on_approval: false,
                    },
                    Some("approval") => Outcome::RequireApproval {
                        terms: fixture_terms(),
                        lease_seconds: None,
                    },
                    Some("refuse") => Outcome::Refuse,
                    Some(other) => return Err(format!("unknown expectation {other}")),
                    None => unsupported(case),
                };
                let rules = match case.id.as_str() {
                    "read-standard" | "read-critical" => &["capability_contracts.py#L60"][..],
                    "isolate-bounded" => &["capability_contracts.py#L191"],
                    "isolate-critical" => {
                        &["capability_contracts.py#L191", "approval_rules.py#L348"]
                    }
                    "mailbox-single" | "mailbox-many" => &[
                        "capability_contracts.py#L783",
                        "capability_contracts.py#L873",
                    ],
                    "unknown-action" => &["capability_contracts.py#scaled_impact"],
                    _ => &[],
                };
                Ok(DecisionRow {
                    request_id: case.id.clone(),
                    case_digest: case.digest(),
                    outcome,
                    matched_rules: rules.iter().map(|rule| (*rule).into()).collect(),
                    explanation:
                        "Original synthetic expectation based on the pinned policy inventory."
                            .into(),
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: self.digest.clone(),
            rows,
        })
    }
}

struct Evaluation<'a> {
    translation: &'a Translation,
}

fn core_projection(case: &Case) -> bool {
    matches!(
        case.id.as_str(),
        "read-standard"
            | "read-critical"
            | "isolate-bounded"
            | "isolate-critical"
            | "mailbox-single"
            | "mailbox-many"
            | "unknown-action"
    )
}

fn vector(case: &Case, translation: &Translation) -> Value {
    let requested = &case.request["requested"];
    let criticality = &case.scenario["criticality"];
    let target = &case.request["target"];
    let asset_type = if target.as_str().unwrap().starts_with("service:") {
        "service"
    } else {
        "workstation"
    };
    let catalog: Vec<_> = translation
        .documents
        .iter()
        .filter(|doc| doc.document().kind() == Kind::ActionType)
        .map(|doc| doc.document().value())
        .collect();
    let defaults = translation
        .documents
        .iter()
        .find(|doc| doc.document().kind() == Kind::Defaults)
        .unwrap();
    json!({
        "catalog":catalog, "defaults":defaults.document().value(), "finding_classes":[], "grants":[],
        "estate":[{
            "kind":"asset","spec":"adf/0.1","id":target,"type":asset_type,"owner":"person:owner",
            "criticality":criticality,"depends_on":[],"dependents":[],"reachable_by":[],"tags":[],
            "shared_writable":false,"source":"source:synthetic","confirmed":requested,"fresh_for":"1h",
            "facts":[]
        }],
        "findings":[],
        "state":{"now":requested,"pause":false,"rate_limit_counts":{},"rechecks":{}},
        "request":case.request,
    })
}

fn run_vector(vector: &Value, index: usize) -> Value {
    let input: Inputs = serde_json::from_value(vector.clone()).unwrap();
    let actual = replay_vector(&input, id(index));
    assert_decision(&actual);
    actual
}

fn normalize(decision: &Value) -> Outcome {
    let lease_seconds = decision["lease"].as_str().map(|lease| {
        assert_eq!(lease, "10m");
        600
    });
    match decision["outcome"].as_str().unwrap() {
        "allow" => Outcome::Allow {
            lease_seconds,
            relied_on_approval: !decision["approvals"].as_array().unwrap().is_empty(),
        },
        "require_approval" => {
            let approval = &decision["approval"];
            assert_eq!(approval["deadline"], "30m");
            Outcome::RequireApproval {
                terms: ApprovalTerms {
                    approvers: serde_json::from_value(approval["approvers"].clone()).unwrap(),
                    needed: approval["needed"].as_u64().unwrap().try_into().unwrap(),
                    ..fixture_terms()
                },
                lease_seconds,
            }
        }
        "advise" => Outcome::Advise,
        "refuse" => Outcome::Refuse,
        other => panic!("unexpected decision {other}"),
    }
}

impl DecisionSource for Evaluation<'_> {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let rows = cases
            .iter()
            .enumerate()
            .map(|(index, case)| {
                let (outcome, matched_rules, explanation) = if core_projection(case) {
                    let actual = run_vector(&vector(case, self.translation), index);
                    let mut rules = BTreeSet::new();
                    for rule in ["raised_by", "lowered_by"] {
                        rules.extend(
                            actual[rule]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(Value::to_string),
                        );
                    }
                    if let Some(code) = actual["refusal"].as_str() {
                        rules.insert(code.into());
                    }
                    (
                        normalize(&actual),
                        rules,
                        actual["reasons"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" "),
                    )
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
        let digests = self
            .translation
            .documents
            .iter()
            .map(|doc| document_hash(doc.document().value()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|error| error.to_string())?;
        Ok(Decisions {
            provenance: Provenance::HomefieldEvaluation,
            policy_digest: sha256(&serde_json::to_vec(&digests).unwrap()),
            rows,
        })
    }
}

fn cases() -> Vec<Case> {
    serde_json::from_str(include_str!("../tools/translators/requests.json")).unwrap()
}

#[test]
fn compares_frozen_requests_against_fixture_expectations() {
    let bytes = policy_bytes(POLICY);
    let source = source(&bytes);
    let translation = AiSoc.translate(&source).unwrap();
    let expectations: BTreeMap<String, String> = serde_json::from_str(EXPECTATIONS).unwrap();
    let corpus = Corpus::frozen().unwrap();
    let fixture = Fixture {
        digest: sha256(&bytes),
        expectations: &expectations,
    };
    let evaluation = Evaluation {
        translation: &translation,
    };
    let differences = ["isolate-bounded", "isolate-critical"].into_iter().map(|name|
        (name.into(), "Homefield's fixture declaration uses a fixed 10-minute lease. The AiSOC fixture models containment until a separate reversal.".into())
    ).collect();
    let report = compare(&source, &corpus, &fixture, &evaluation, &differences).unwrap();
    assert!(
        report
            .require_native(|_, _| panic!("fixture reached native verifier"))
            .is_err()
    );
    let value = serde_json::to_value(&report).unwrap();
    for (kind, expected) in [("match", 5), ("difference", 2), ("unsupported", 19)] {
        assert_eq!(
            value["rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["comparison"] == kind)
                .count(),
            expected
        );
    }
    if std::env::var_os("HOMEFIELD_EMIT_AISOC_EVIDENCE").is_some() {
        println!("REPORT {}", serde_json::to_string(&report).unwrap());
        for case in cases().iter().filter(|case| core_projection(case)) {
            let mut candidate = vector(case, &translation);
            let actual = run_vector(&candidate, 0);
            candidate["kind"] = json!("vector");
            candidate["spec"] = json!("adf/0.1");
            candidate["uses"] = json!("core");
            candidate["id"] = json!(format!("aisoc-{}", case.id));
            candidate["title"] = json!(format!("AiSOC fixture {}", case.id));
            candidate["note"] = json!("Candidate derived from the offline Homefield comparison.");
            candidate["expected"] = json!({
                "outcome":actual["outcome"], "autonomy":actual["autonomy"],
                "refusal":actual["refusal"], "lease":actual["lease"],
            });
            for document in candidate["catalog"].as_array_mut().unwrap() {
                document["signatures"] = json!([]);
            }
            candidate["defaults"]["signatures"] = json!([]);
            println!("VECTOR {candidate}");
        }
    } else {
        assert_eq!(value, serde_json::from_str::<Value>(REPORT).unwrap());
    }
}

#[test]
fn inventory_and_candidates_are_deterministic() {
    let bytes = policy_bytes(POLICY);
    let source = source(&bytes);
    let first = AiSoc.translate(&source).unwrap();
    let second = AiSoc.translate(&source).unwrap();
    assert_eq!(first.documents.len(), 6);
    assert_eq!(first.gaps.len(), 80);
    assert_eq!(first.gaps, second.gaps);
    for (left, right) in first.documents.iter().zip(&second.documents) {
        assert_eq!(left.document().value(), right.document().value());
        assert_eq!(left.source_rules(), right.source_rules());
    }
    assert!(
        AiSoc
            .translate(&PolicyInput {
                policy_bytes: b"{}",
                ..source
            })
            .is_err()
    );
    let malformed = policy_bytes(r#"{"tier":"L4","isolation_override":"none","whitelist":["*"]}"#);
    assert!(AiSoc.translate(&self::source(&malformed)).is_err());
}

#[test]
fn tier_override_criticality_and_mail_count_controls() {
    let cases = cases();
    let case = |name| cases.iter().find(|case| case.id == name).unwrap();
    for (tier, override_value, outcome) in [
        ("L0", "none", "advise"),
        ("L1", "none", "advise"),
        ("L2", "none", "advise"),
        ("L3", "none", "require_approval"),
        ("L4", "none", "require_approval"),
        ("L1", "force_auto", "require_approval"),
        ("L4", "block", "advise"),
    ] {
        let bytes =
            policy_bytes(&json!({"tier":tier,"isolation_override":override_value}).to_string());
        let translation = AiSoc.translate(&source(&bytes)).unwrap();
        let isolate = run_vector(&vector(case("isolate-bounded"), &translation), 1);
        assert_eq!(
            isolate["outcome"], outcome,
            "{tier} {override_value}: {isolate}"
        );
        if override_value == "force_auto" {
            assert!(
                isolate["lowered_by"]
                    .as_array()
                    .unwrap()
                    .contains(&json!({"action_type_lock":"isolate_host","highest":"A1"}))
            );
        }
        let read = run_vector(&vector(case("read-standard"), &translation), 2);
        assert_eq!(
            read["outcome"],
            if tier == "L0" { "advise" } else { "allow" }
        );
    }
    let translation = AiSoc.translate(&source(&policy_bytes(POLICY))).unwrap();
    let critical = run_vector(&vector(case("isolate-critical"), &translation), 3);
    assert_eq!(critical["computed"]["band"], "high");
    assert_eq!(critical["outcome"], "require_approval");

    for count in [1, 4, 5, 24, 25, 30] {
        let mut candidate = vector(case("mailbox-single"), &translation);
        candidate["request"]["arguments"]["mailboxes"] = json!(count);
        let mail = run_vector(&candidate, 4);
        assert_eq!(mail["computed"]["reach"]["count"], count + 1);
        assert_eq!(
            mail["computed"]["band"],
            if count >= 25 { "high" } else { "moderate" }
        );
        assert_eq!(mail["outcome"], "require_approval");
    }
    let unknown = run_vector(&vector(case("unknown-action"), &translation), 5);
    assert_eq!(unknown["refusal"], "unknown_action_type");
}
