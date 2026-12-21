#[path = "../tools/translators/mod.rs"]
mod translators;

use std::collections::{BTreeMap, BTreeSet};

use homefield::authority::canonical::{canonical_document, document_hash, sha256};
use serde_json::{Value, json};
use ssh_key::{PublicKey, SshSig};
use translators::*;

const SOURCE: PolicyInput<'_> = PolicyInput {
    project: "synthetic",
    revision: "fixture-v1",
    policy_bytes: b"fixture-read=review; fixture-producer=deterministic",
};

struct FixtureTranslator;

impl Translator for FixtureTranslator {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        if input.revision != SOURCE.revision || input.policy_bytes != SOURCE.policy_bytes {
            return Err("unexpected fixture revision or bytes".into());
        }
        let documents = [
            (
                "fixture-producer",
                include_str!("../tools/translators/fixtures/finding-class.json"),
            ),
            (
                "fixture-producer",
                include_str!("../tools/translators/fixtures/replacement.json"),
            ),
            (
                "fixture-read",
                include_str!("../tools/translators/fixtures/grant.json"),
            ),
        ]
        .into_iter()
        .map(|(rule, yaml)| {
            MappedDocument::parse(
                yaml,
                BTreeMap::from([("document".into(), BTreeSet::from([rule.into()]))]),
            )
        })
        .collect::<Result<_, _>>()?;
        Ok(Translation {
            documents,
            gaps: BTreeMap::from([(
                "fixture-business-hours".into(),
                MappingGap::Extension {
                    item: "L3".into(),
                    reason: "Time-of-day condition".into(),
                },
            )]),
        })
    }
}

#[test]
fn fixture_translation_retains_rule_ids_and_complete_signed_versions() {
    let translation = FixtureTranslator.translate(&SOURCE).unwrap();
    let first = translation.documents[0].document().value();
    let replacement = &translation.documents[1];
    assert!(first["replaces"].is_null());
    assert_eq!(
        replacement.document().value()["replaces"],
        document_hash(first).unwrap()
    );
    assert!(replacement.source_rules()["document"].contains("fixture-producer"));
    assert!(matches!(
        translation.gaps["fixture-business-hours"],
        MappingGap::Extension { .. }
    ));
    let key =
        PublicKey::from_openssh(include_str!("../tools/translators/fixtures/owner.pub").trim())
            .unwrap();
    for mapped in &translation.documents {
        let doc = mapped.document().value();
        assert_eq!(doc["spec"], "adf/0.1");
        let signature =
            SshSig::from_pem(doc["signatures"][0]["signature"].as_str().unwrap()).unwrap();
        key.verify(
            "adf",
            canonical_document(doc).unwrap().as_bytes(),
            &signature,
        )
        .unwrap();
    }
    assert!(
        translation.documents[2]
            .document()
            .value()
            .get("replaces")
            .is_none()
    );
    let mut draft = replacement.document().value().clone();
    draft["signatures"] = json!([]);
    assert!(MappedDocument::parse(&draft.to_string(), replacement.source_rules().clone()).is_err());
    let mut draft = replacement.document().value().clone();
    draft.as_object_mut().unwrap().remove("replaces");
    assert!(MappedDocument::parse(&draft.to_string(), replacement.source_rules().clone()).is_err());
    assert!(
        MappedDocument::parse(&replacement.document().value().to_string(), BTreeMap::new())
            .is_err()
    );
}

#[derive(Clone, Copy)]
enum Change {
    None,
    Missing,
    Duplicate,
    ChangedCase,
    Approval,
    Unsupported,
}

struct Fixture {
    original: bool,
    change: Change,
}

impl DecisionSource for Fixture {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let mut rows: Vec<_> = cases
            .iter()
            .map(|case| {
                let outcome = match case.request["action_type"].as_str().unwrap() {
                    "unlisted_operation" => Outcome::Refuse,
                    "inspect_host" => Outcome::Allow {
                        lease_seconds: None,
                        relied_on_approval: false,
                    },
                    "release_host" => Outcome::Advise,
                    _ => Outcome::RequireApproval {
                        terms: ApprovalTerms {
                            approvers: BTreeSet::from([
                                "person:fixture-owner".into(),
                                "person:fixture-second".into(),
                            ]),
                            needed: 1,
                            deadline_seconds: 1800,
                            separates_requester: true,
                            exact_request: true,
                            single_use: true,
                            policy_recheck: true,
                        },
                        lease_seconds: case.request["arguments"]["lease_seconds"]
                            .as_u64()
                            .filter(|&seconds| seconds > 0),
                    },
                };
                DecisionRow {
                    request_id: case.id.clone(),
                    case_digest: case.digest(),
                    outcome,
                    matched_rules: BTreeSet::from([if self.original {
                        "fixture-rule"
                    } else {
                        "translated-rule"
                    }
                    .into()]),
                    explanation: "Fixed test vector.".into(),
                }
            })
            .collect();
        match self.change {
            Change::None => {}
            Change::Missing => {
                rows.pop();
            }
            Change::Duplicate => rows.push(DecisionRow {
                request_id: rows[0].request_id.clone(),
                case_digest: rows[0].case_digest.clone(),
                outcome: rows[0].outcome.clone(),
                matched_rules: rows[0].matched_rules.clone(),
                explanation: rows[0].explanation.clone(),
            }),
            Change::ChangedCase => rows[0].case_digest = sha256(b"different case"),
            Change::Approval => {
                let row = rows
                    .iter_mut()
                    .find(|row| row.request_id == "isolate-bounded")
                    .unwrap();
                let Outcome::RequireApproval { terms, .. } = &mut row.outcome else {
                    unreachable!()
                };
                terms.needed = 2;
            }
            Change::Unsupported => {
                rows[0].outcome = Outcome::Unsupported {
                    gap: MappingGap::Unrepresentable {
                        reason: "Source policy uses an unrestricted predicate.".into(),
                    },
                }
            }
        }
        if !self.original {
            rows.reverse();
        }
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: sha256(if self.original {
                SOURCE.policy_bytes
            } else {
                b"translated fixture"
            }),
            rows,
        })
    }
}

fn run(change: Change, explanations: &BTreeMap<String, String>) -> Result<Report, String> {
    compare(
        &SOURCE,
        &Corpus::frozen().unwrap(),
        &Fixture {
            original: true,
            change: Change::None,
        },
        &Fixture {
            original: false,
            change,
        },
        explanations,
    )
}

#[test]
fn fixed_sources_share_cases_and_produce_reproducible_reports() {
    let first = run(Change::None, &BTreeMap::new()).unwrap();
    let second = run(Change::None, &BTreeMap::new()).unwrap();
    let bytes = serde_json::to_vec(&first).unwrap();
    assert_eq!(bytes, serde_json::to_vec(&second).unwrap());
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        report["original_policy_digest"],
        sha256(SOURCE.policy_bytes)
    );
    assert_eq!(report["project_revision"], SOURCE.revision);
    assert_eq!(
        report["corpus_digest"],
        "sha256:b5a3321e694005d513030dc824ebb55fef6cf2381c9b2498aeaedaf6b6e94ace"
    );
    let rows = report["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 26);
    assert!(rows.iter().all(|row| {
        row["comparison"] == "match"
            && row["case_digest"] == row["original"]["case_digest"]
            && row["case_digest"] == row["translated"]["case_digest"]
            && row["request_id"] == row["original"]["request_id"]
            && row["request_id"] == row["translated"]["request_id"]
    }));
    assert!(
        first
            .require_native(|_, _| panic!("fixture reached the observation verifier"))
            .is_err()
    );
}

#[test]
fn rejects_missing_duplicate_and_changed_decision_rows() {
    for (change, expected) in [
        (Change::Missing, "missing decision"),
        (Change::Duplicate, "duplicate decision"),
        (Change::ChangedCase, "case digest differs"),
    ] {
        assert!(
            run(change, &BTreeMap::new())
                .unwrap_err()
                .contains(expected)
        );
    }
}

#[test]
fn explained_approval_difference_remains_visible() {
    assert!(
        run(Change::Approval, &BTreeMap::new())
            .unwrap_err()
            .contains("unexplained difference")
    );
    let reason = "The translated policy requires a second approver.";
    assert!(
        run(
            Change::None,
            &BTreeMap::from([("isolate-bounded".into(), reason.into())])
        )
        .unwrap_err()
        .contains("explanation supplied for a match")
    );
    let report = run(
        Change::Approval,
        &BTreeMap::from([("isolate-bounded".into(), reason.into())]),
    )
    .unwrap();
    let report = serde_json::to_value(report).unwrap();
    let row = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["request_id"] == "isolate-bounded")
        .unwrap();
    assert_eq!(row["comparison"], "difference");
    assert_eq!(row["explanation"], reason);
    assert_eq!(row["original"]["outcome"]["terms"]["needed"], 1);
    assert_eq!(row["translated"]["outcome"]["terms"]["needed"], 2);
}

#[test]
fn unsupported_cases_stay_in_the_report() {
    let report = serde_json::to_value(run(Change::Unsupported, &BTreeMap::new()).unwrap()).unwrap();
    let row = &report["rows"][0];
    assert_eq!(row["comparison"], "unsupported");
    assert_eq!(
        row["translated"]["outcome"]["gap"]["kind"],
        "unrepresentable"
    );
}

#[path = "../tools/translators/aegis/mod.rs"]
mod aegis;
#[path = "support/aegis_translation.rs"]
mod aegis_translation;
#[allow(dead_code)]
#[path = "support/decisions.rs"]
mod decisions;
#[path = "../tools/translators/kodeblue/mod.rs"]
mod kodeblue;
#[path = "../tools/translators/kodeblue/compare.rs"]
mod kodeblue_comparison;
#[allow(dead_code)]
#[path = "support/vector_inputs.rs"]
mod vector_inputs;

#[path = "../tools/translators/wazuh/mod.rs"]
mod wazuh;
#[path = "../tools/translators/wazuh/compare.rs"]
mod wazuh_comparison;
