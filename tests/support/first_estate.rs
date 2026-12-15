use std::sync::Arc;

use homefield::{
    catalog::Recheck,
    gate::decide::{DecisionId, DecisionInput, RequestInput, RuntimeSnapshot, decide_with_sensing},
    properties::{checks, first_estate},
};
use serde::Deserialize;

use super::*;

const PASSING: &str = include_str!("../../examples/properties/passing.yaml");
const FAILING: &str = include_str!("../../examples/properties/failing.yaml");
const READ_VECTOR: &str = "read-on-critical-host";

#[derive(Deserialize)]
struct Case {
    property: String,
    subject: String,
    #[serde(flatten)]
    change: Change,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Change {
    Fact {
        asset: String,
        name: String,
        value: Value,
    },
    Credential {
        workload: String,
        local_id: u64,
    },
}

impl Case {
    fn violate(&self, snapshot: &mut Value) {
        match &self.change {
            Change::Fact { asset, name, value } => {
                fact_record(snapshot, asset, name)["value"] = value.clone();
            }
            Change::Credential { workload, local_id } => {
                let grants = snapshot["write_access"][&self.subject]["grants"]
                    .as_array_mut()
                    .unwrap();
                let grant = grants
                    .iter_mut()
                    .find(|grant| grant["workload"] == *workload);
                grant.unwrap()["credential_id"] = json!(local_id);
            }
        }
    }

    fn stale(&self, snapshot: &mut Value) {
        let record = match &self.change {
            Change::Fact { asset, name, .. } => fact_record(snapshot, asset, name),
            Change::Credential { .. } => &mut snapshot["write_access"][&self.subject],
        };
        record["confirmed"] = json!(at(-3 * 86400));
    }

    fn clean_selected(&self) -> usize {
        match self.property.as_str() {
            "agent-assigned-identity" | "agent-privilege-bounds" | "agent-network-reach" => 2,
            "nonhuman-owner-and-expiry" => 3,
            _ => 1,
        }
    }
}

fn fact_record<'a>(snapshot: &'a mut Value, id: &str, name: &str) -> &'a mut Value {
    let asset = snapshot["assets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|asset| asset["id"] == id)
        .unwrap();
    asset["facts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|fact| fact["name"] == name)
        .unwrap()
}

fn arrange(snapshot: &mut Value, reverse: bool) {
    if !reverse {
        return;
    }
    let assets = snapshot["assets"].as_array_mut().unwrap();
    assets.reverse();
    for asset in assets {
        asset["facts"].as_array_mut().unwrap().reverse();
        if asset["id"] == "identity:helpdesk" {
            asset["facts"][0]["value"].as_array_mut().unwrap().reverse();
        }
    }
    if let Some(stores) = snapshot["write_access"].as_object_mut() {
        for store in stores.values_mut() {
            store["grants"].as_array_mut().unwrap().reverse();
        }
    }
}

struct Pack {
    fixture: Fixture,
    authority: AuthorityStore,
    cases: Vec<Case>,
    schema: Arc<FactSchema>,
}

impl Pack {
    fn new() -> Self {
        let schema = Arc::new(first_estate::fact_schema().unwrap());
        let fixture = Fixture::with_schema(first_estate::fact_schema().unwrap());
        let cases: Vec<Case> =
            serde_json::from_value(decode_signing_draft(FAILING).unwrap()).unwrap();
        assert_eq!(cases.len(), 10);
        let mut authority = fixture.ready();
        let proposals = decode_signing_draft(first_estate::PROPOSALS).unwrap();
        let mut installed = std::collections::BTreeSet::new();
        for value in proposals.as_array().unwrap() {
            assert_eq!(value["signatures"], json!([]));
            let kind = value["kind"].as_str().unwrap().parse().unwrap();
            let draft = parse_document_as(&value.to_string(), kind).unwrap();
            assert!(
                authority
                    .activate_version(&schema, &draft, at(0), &[])
                    .is_err(),
                "unsigned proposal took effect: {}",
                value["id"]
            );
            let signed = sign(value.clone(), kind);
            authority
                .activate_version(&schema, &signed, at(0), &[])
                .unwrap();
            if kind == Kind::Property {
                assert_eq!(value["owner"], OWNER);
                assert!(installed.insert(value["id"].as_str().unwrap()));
            }
        }
        assert_eq!(
            installed,
            cases.iter().map(|case| case.property.as_str()).collect()
        );

        let vector = fs::read_to_string(format!(
            ".adf-spec/spec/conformance/core/{READ_VECTOR}.yaml"
        ))
        .unwrap();
        let vector = decode_signing_draft(&vector).unwrap();
        for prefix in ["identity", "ip_address", "service", "store"] {
            let mut action = vector["catalog"][0].clone();
            action["id"] = json!(format!("read_{prefix}"));
            action["target"] = json!(prefix);
            let action = sign(action, Kind::ActionType);
            authority
                .activate_version(&schema, &action, at(0), &[])
                .unwrap();
        }

        Self {
            fixture,
            authority,
            cases,
            schema,
        }
    }

    fn run(
        &self,
        name: &str,
        snapshot: &Value,
    ) -> (EstateStore, Scheduler<impl Fn() -> DateTime<Utc> + '_>) {
        let directory = self.fixture.root.path().join(name);
        let estate = EstateStore::open(directory.join("estate")).unwrap();
        estate.import(&snapshot.to_string()).unwrap();
        let mut scheduler = Scheduler::open(&directory.join("verification"), INVENTORY, || {
            self.fixture.clock.get()
        })
        .unwrap();
        assert_eq!(
            scheduler
                .tick(&self.authority, &self.schema, &estate)
                .unwrap(),
            self.cases.len()
        );
        (estate, scheduler)
    }

    fn decision_strength(
        &self,
        estate: &EstateStore,
        subject: &str,
        evidence: &[Finding],
        expected_recheck: Recheck,
    ) -> Value {
        let now = self.fixture.clock.get();
        let snapshot = Arc::new(estate.snapshot_at(now).unwrap().unwrap().1);
        let policy = self.authority.compile(&self.schema, now).unwrap();
        let target = if subject.starts_with("agent:") {
            // A.1 accepts an IP address that resolves to the workload.
            let asset = snapshot.asset(subject, now).unwrap();
            format!(
                "ip_address:{}",
                asset.attribute("address").unwrap().as_str().unwrap()
            )
        } else {
            subject.to_owned()
        };
        let registry = checks(
            policy.catalog(),
            Arc::clone(&self.schema),
            Arc::clone(&snapshot),
            now,
            evidence,
        );
        let findings: Vec<_> = evidence
            .iter()
            .map(|entry| entry.document().unwrap())
            .collect();
        for finding in &findings {
            let bound = policy.catalog().bind_finding(finding, PRODUCER).unwrap();
            assert_eq!(
                registry.recheck(&bound, &target, Some(subject)),
                expected_recheck
            );
        }
        let (prefix, _) = target.split_once(':').unwrap();
        let request = json!({
            "kind": "action_request", "spec": "adf/0.1",
            "action_type": format!("read_{prefix}"), "target": target, "arguments": {},
            "requested_by": "agent:planner", "requested": now,
            "findings": findings.iter().map(|f| &f.value()["id"]).collect::<Vec<_>>(),
        });
        let decision = decide_with_sensing(
            DecisionInput {
                id: DecisionId::new("first-estate-test".into()).unwrap(),
                now,
                policy: Ok(&policy),
                request: RequestInput::Decoded(&request),
                runtime: RuntimeSnapshot {
                    pause: Some(false),
                    hourly_count: Some(0),
                    ledger_writable: true,
                    rechecks: &BTreeMap::new(),
                },
            },
            None,
            || Ok(Some(snapshot.as_ref())),
            |id| {
                findings
                    .iter()
                    .find(|f| f.value()["id"] == id)
                    .map(|f| (f, PRODUCER))
            },
            &registry,
        );
        assert!(decision["refusal"].is_null(), "{decision}");
        decision["computed"]["strength"].clone()
    }
}

#[test]
fn signed_pack_reports_each_broken_property_and_finishes_on_repair() {
    let pack = Pack::new();
    let clean = decode_signing_draft(PASSING).unwrap();
    let mut normal_findings = BTreeMap::new();
    for reverse in [false, true] {
        pack.fixture.clock.set(at(0));
        let mut repaired = clean.clone();
        arrange(&mut repaired, reverse);
        let (_, scheduler) = pack.run(&format!("clean-{reverse}"), &repaired);
        for case in &pack.cases {
            let report = scheduler.last_report(&case.property).unwrap();
            assert_eq!(
                report.status(at(0)),
                PropertyStatus::True,
                "{}",
                case.property
            );
            assert_eq!(
                report.selected_count,
                Some(case.clean_selected()),
                "{}",
                case.property
            );
            assert!(report.findings.is_empty());
        }
        assert_eq!(scheduler.work().count(), 0);

        for case in &pack.cases {
            pack.fixture.clock.set(at(0));
            let mut broken = clean.clone();
            case.violate(&mut broken);
            arrange(&mut broken, reverse);
            let (estate, mut scheduler) =
                pack.run(&format!("{}-{reverse}", case.property), &broken);
            for other in &pack.cases {
                let report = scheduler.last_report(&other.property).unwrap();
                assert_eq!(report.selected_count, Some(other.clean_selected()));
                if other.property != case.property {
                    assert_eq!(
                        report.status(at(0)),
                        PropertyStatus::True,
                        "{} while breaking {}",
                        other.property,
                        case.property
                    );
                    assert!(report.findings.is_empty());
                }
            }
            let report = scheduler.last_report(&case.property).unwrap();
            assert_eq!(
                report.status(at(0)),
                PropertyStatus::Violated,
                "{}",
                case.property
            );
            assert_eq!(
                report.assets[&case.subject],
                AssetResult::Checked(CheckResult::Failed)
            );
            let [finding] = report.findings.as_slice() else {
                panic!(
                    "expected one finding for {}: {:?}",
                    case.property, report.findings
                );
            };
            assert_eq!(finding.outcome, FindingOutcome::Violation);
            assert_eq!(finding.owner, OWNER);
            assert_eq!(finding.subject, case.subject);
            let document = finding.document().unwrap();
            assert_eq!(document.value()["produced_by"], PRODUCER);
            assert_eq!(document.value()["property"], case.property);
            if case.property == "no-shared-agent-credentials" {
                assert_eq!(
                    document.value()["assets"],
                    json!(["store:artifacts", "agent:build", "agent:review"])
                );
                let evidence: Value = serde_json::from_slice(&finding.evidence_bytes()).unwrap();
                assert_eq!(
                    evidence["related_assets"],
                    json!(["agent:build", "agent:review"])
                );
                assert!(
                    !finding
                        .evidence_bytes()
                        .windows(13)
                        .any(|part| part == b"credential_id")
                );
            } else {
                assert_eq!(document.value()["assets"], json!([case.subject]));
            }
            if reverse {
                assert_eq!(&normal_findings[&case.property], document.value());
            } else {
                normal_findings.insert(case.property.clone(), document.value().clone());
            }
            let evidence = std::slice::from_ref(finding);
            assert_eq!(
                pack.decision_strength(&estate, &case.subject, evidence, Recheck::Holds),
                "mechanical"
            );
            if case.property == "no-public-management" {
                assert_eq!(
                    pack.decision_strength(&estate, "service:website", evidence, Recheck::NoAnswer),
                    "single"
                );
            }
            let mut stale = broken;
            stale["observed"] = json!(at(1));
            case.stale(&mut stale);
            estate.import(&stale.to_string()).unwrap();
            pack.fixture.clock.set(at(1));
            assert_eq!(
                pack.decision_strength(&estate, &case.subject, evidence, Recheck::NoAnswer),
                "single"
            );

            assert_eq!(scheduler.work().count(), 1);
            let original = scheduler.work().next().unwrap().clone();
            let repair_time = at(86400);
            pack.fixture.clock.set(repair_time);
            repaired["observed"] = json!(repair_time);
            estate.import(&repaired.to_string()).unwrap();
            assert_eq!(
                scheduler
                    .tick(&pack.authority, &pack.schema, &estate)
                    .unwrap(),
                pack.cases.len()
            );
            let report = scheduler.last_report(&case.property).unwrap();
            assert_eq!(report.status(repair_time), PropertyStatus::True);
            assert_eq!(
                report.assets[&case.subject],
                AssetResult::Checked(CheckResult::Passed)
            );
            let work: Vec<_> = scheduler.work().collect();
            assert_eq!(work.len(), 1);
            assert_eq!(work[0].id, original.id);
            assert_eq!(work[0].closed_at, Some(repair_time));
            assert_eq!(
                pack.decision_strength(&estate, &case.subject, &[original.finding], Recheck::Fails),
                "single"
            );
        }
    }
}

#[test]
fn signed_pack_reports_stale_values_and_missing_enumeration() {
    let pack = Pack::new();
    let clean = decode_signing_draft(PASSING).unwrap();
    let mut forward = BTreeMap::new();
    for reverse in [false, true] {
        let mut stale = clean.clone();
        for case in &pack.cases {
            case.stale(&mut stale);
        }
        arrange(&mut stale, reverse);
        let (estate, scheduler) = pack.run(&format!("stale-{reverse}"), &stale);
        for case in &pack.cases {
            let report = scheduler.last_report(&case.property).unwrap();
            assert_eq!(
                report.status(at(0)),
                PropertyStatus::Unverified,
                "{}",
                case.property
            );
            let [finding] = report.findings.as_slice() else {
                panic!(
                    "expected one evidence gap for {}: {:?}",
                    case.property, report.findings
                );
            };
            assert_eq!(finding.subject, case.subject);
            assert!(matches!(finding.outcome, FindingOutcome::Unverified(_)));
            let expected_count = if case.subject == "store:artifacts" {
                0
            } else {
                case.clean_selected()
            };
            assert_eq!(
                report.selected_count,
                Some(expected_count),
                "{}",
                case.property
            );
            let document = finding.document().unwrap();
            if reverse {
                assert_eq!(&forward[&case.property], document.value());
            } else {
                forward.insert(case.property.clone(), document.value().clone());
            }
            assert_eq!(
                pack.decision_strength(
                    &estate,
                    &case.subject,
                    std::slice::from_ref(finding),
                    Recheck::NoAnswer
                ),
                "single"
            );
        }
    }

    let empty = json!({"format": 1, "observed": at(0), "assets": []});
    let (_, scheduler) = pack.run("empty", &empty);
    for case in &pack.cases {
        let report = scheduler.last_report(&case.property).unwrap();
        assert_eq!(report.status(at(0)), PropertyStatus::True);
        assert_eq!(report.selected_count, Some(0));
        assert!(report.findings.is_empty());
    }

    let mut scheduler = pack.fixture.scheduler();
    assert_eq!(
        scheduler
            .tick(&pack.authority, &pack.schema, &pack.fixture.estate)
            .unwrap(),
        pack.cases.len()
    );
    let mut findings = Vec::new();
    for case in &pack.cases {
        let report = scheduler.last_report(&case.property).unwrap();
        assert_eq!(report.status(at(0)), PropertyStatus::Unverified);
        assert_eq!(report.selected_count, None);
        assert!(report.assets.is_empty());
        let [finding] = report.findings.as_slice() else {
            panic!("expected one property finding for {}", case.property);
        };
        assert_eq!(
            finding.outcome,
            FindingOutcome::Unverified(Gap::InventoryMissing)
        );
        let document = finding.document().unwrap();
        assert_eq!(
            document.value()["subject"],
            format!("property:{}", case.property)
        );
        assert_eq!(document.value()["property"], case.property);
        assert_eq!(document.value()["assets"], json!([]));
        findings.push(finding.clone());
    }
    // The request can read a target again, but the earlier property-subject
    // findings still cannot count. Use a presently violated target.
    let mut broken = clean;
    pack.cases
        .iter()
        .find(|case| case.property == "no-public-management")
        .unwrap()
        .violate(&mut broken);
    let (estate, _) = pack.run("after-enumeration-recovers", &broken);
    assert_eq!(
        pack.decision_strength(&estate, "service:management", &findings, Recheck::NoAnswer),
        "single"
    );
}

#[test]
fn missing_delegation_is_unknown_and_replaced_policy_cannot_recheck_old_evidence() {
    let mut pack = Pack::new();
    let mut observation = decode_signing_draft(PASSING).unwrap();
    let root = "identity:workstation";
    let property = "workstation-admin-distance";
    let delegates = fact_record(&mut observation, "identity:helpdesk", "access_delegates");
    delegates["value"] = json!(["identity:unlisted"]);
    let (_, scheduler) = pack.run("unknown-delegation", &observation);
    let report = scheduler.last_report(property).unwrap();
    assert_eq!(report.status(at(0)), PropertyStatus::Unverified);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].subject, root);
    drop(scheduler);

    let delegates = fact_record(&mut observation, "identity:helpdesk", "access_delegates");
    delegates["value"] = json!(["identity:unlisted", "identity:admin"]);
    let (estate, scheduler) = pack.run("confirmed-short-path", &observation);
    let report = scheduler.last_report(property).unwrap();
    assert_eq!(report.status(at(0)), PropertyStatus::Violated);
    assert_eq!(report.findings.len(), 1);
    let evidence = report.findings.clone();
    assert_eq!(
        pack.decision_strength(&estate, root, &evidence, Recheck::Holds),
        "mechanical"
    );
    drop(scheduler);

    let drafts = decode_signing_draft(first_estate::PROPOSALS).unwrap();
    let mut draft = drafts
        .as_array()
        .unwrap()
        .iter()
        .find(|draft| draft["id"] == property)
        .unwrap()
        .clone();
    draft["replaces"] = json!(evidence[0].version);
    draft["statement"] =
        json!("Keep administrator roles at least three steps from workstation identities.");
    let replacement = sign(draft, Kind::Property);
    pack.authority
        .activate_version(&pack.schema, &replacement, at(1), &[])
        .unwrap();
    pack.fixture.clock.set(at(1));
    assert_eq!(
        pack.decision_strength(&estate, root, &evidence, Recheck::NoAnswer),
        "single"
    );
}
