use std::{cell::Cell, collections::BTreeMap, fs, io};

use chrono::{DateTime, TimeDelta, Utc};
use homefield::{
    authority::{
        canonical::{canonical_document, document_hash, sha256},
        signatures::LedgerKey,
        store::AuthorityStore,
    },
    catalog::{Catalog, SensingChecks},
    estate::{snapshot::ResolvedTarget, store::EstateStore},
    formats::{Document, Kind, Value, decode_signing_draft, parse_document_as},
    gate::{
        facts::{FactSchema, FactType},
        strength::{Strength, count_findings},
    },
    properties::{
        AssetResult, CheckResult, Finding, FindingOutcome, Gap, PRODUCER, PropertyStatus, Scheduler,
    },
};
use serde_json::json;
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

#[path = "support/first_estate.rs"]
mod first_estate;

const OWNER: &str = "person:owner";
const PROPERTY: &str = "no-unmanaged-workstations";
const SUBJECT: &str = "property:no-unmanaged-workstations";
const INVENTORY: &str = "source:inventory";
const NOW: &str = "2026-12-12T14:31:07Z";

fn at(seconds: i64) -> DateTime<Utc> {
    NOW.parse::<DateTime<Utc>>().unwrap() + TimeDelta::seconds(seconds)
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn sign(mut value: Value, kind: Kind) -> Document {
    let signature = key(1)
        .sign(
            "adf",
            HashAlg::Sha512,
            canonical_document(&value).unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    value["signatures"] = json!([{"signer": OWNER, "signature": signature}]);
    parse_document_as(&value.to_string(), kind).unwrap()
}

fn property(scope: &str, check: &str) -> Value {
    json!({
        "kind": "property", "spec": "adf/0.1", "id": PROPERTY, "owner": OWNER,
        "statement": "Selected workstations are managed.", "scope": scope, "check": check,
        "verify_every": "10s", "severity": "high", "finding_class": "property.violated",
        "replaces": null, "signatures": []
    })
}

fn host(id: &str, kind: &str, facts: &[Value]) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": id, "type": kind, "owner": OWNER,
        "criticality": 1, "tags": [], "depends_on": [], "dependents": [], "reachable_by": [],
        "shared_writable": false, "source": INVENTORY, "confirmed": at(0),
        "fresh_for": "1h", "facts": facts,
    })
}

fn fact(name: &str, value: bool, fresh_for: &str) -> Value {
    json!({
        "name": name, "value": value, "source": "source:edr",
        "confirmed": at(0), "fresh_for": fresh_for
    })
}

struct Fixture {
    root: tempfile::TempDir,
    estate: EstateStore,
    vector: Value,
    schema: FactSchema,
    clock: Cell<DateTime<Utc>>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_schema(
            FactSchema::new([("enrolled", FactType::Bool), ("managed", FactType::Bool)]).unwrap(),
        )
    }

    fn with_schema(schema: FactSchema) -> Self {
        let root = tempfile::tempdir_in("target").unwrap();
        let estate = EstateStore::open(root.path().join("estate")).unwrap();
        let vector = decode_signing_draft(
            &fs::read_to_string(".adf-spec/spec/conformance/core/finding-about-a-property.yaml")
                .unwrap(),
        )
        .unwrap();
        Self {
            root,
            estate,
            vector,
            schema,
            clock: Cell::new(at(0)),
        }
    }

    fn authority(&self) -> AuthorityStore {
        let ledger = key(2);
        let public = LedgerKey::from_openssh(&ledger.public_key().to_openssh().unwrap()).unwrap();
        let directory = self.root.path().join("authority");
        fs::create_dir_all(&directory).unwrap();
        AuthorityStore::open(&directory, OWNER, [], &public, ledger).unwrap()
    }

    fn ready(&self) -> AuthorityStore {
        let mut authority = self.authority();
        let signers = sign(
            json!({
                "kind": "signers", "spec": "adf/0.1", "replaces": null,
                "people": [{"id": OWNER, "key": key(1).public_key().to_openssh().unwrap(),
                            "signs": ["rules", "approvals"]}]
            }),
            Kind::Signers,
        );
        authority.bootstrap(&self.schema, &signers, at(0)).unwrap();
        let defaults = sign(self.vector["defaults"].clone(), Kind::Defaults);
        authority
            .activate_version(&self.schema, &defaults, at(0), &[])
            .unwrap();
        for value in self.vector["finding_classes"].as_array().unwrap() {
            let class = sign(value.clone(), Kind::FindingClass);
            authority
                .activate_version(&self.schema, &class, at(0), &[])
                .unwrap();
        }
        authority
    }

    fn activate(&self, authority: &mut AuthorityStore, value: Value) -> String {
        let document = sign(value, Kind::Property);
        authority
            .activate_version(&self.schema, &document, self.clock.get(), &[])
            .unwrap();
        document_hash(document.value()).unwrap()
    }

    fn scheduler(&self) -> Scheduler<impl Fn() -> DateTime<Utc> + '_> {
        Scheduler::open(&self.root.path().join("properties"), INVENTORY, || {
            self.clock.get()
        })
        .unwrap()
    }

    fn import(&self, seconds: i64, assets: &[Value]) {
        self.estate
            .import(&json!({"format": 1, "observed": at(seconds), "assets": assets}).to_string())
            .unwrap();
    }
}

#[test]
fn unreadable_inventory_produces_the_pinned_property_finding_and_recovers() {
    let f = Fixture::new();
    let mut authority = f.ready();
    let version = f.activate(
        &mut authority,
        property(r#"resource.type == "workstation""#, "resource.managed"),
    );
    let broken = f.root.path().join("estate").join(format!("{NOW}.json"));
    fs::write(&broken, "unreadable observation").unwrap();

    let mut scheduler = f.scheduler();
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert_eq!(report.status(at(0)), PropertyStatus::Unverified);
    assert_eq!(report.selected_count, None);
    assert_eq!(report.inventory_gap, Some(Gap::InventoryUnreadable));
    assert!(report.assets.is_empty());
    let [finding] = report.findings.as_slice() else {
        panic!("expected one property finding");
    };
    assert_eq!(finding.version, version);
    assert_eq!(finding.owner, OWNER);
    assert_eq!(
        finding.outcome,
        FindingOutcome::Unverified(Gap::InventoryUnreadable)
    );
    let document = finding.document().unwrap();
    let value = document.value();
    let expected = &f.vector["findings"][0];
    assert_eq!(
        value.as_object().unwrap().keys().collect::<Vec<_>>(),
        expected.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    for field in [
        "kind",
        "spec",
        "class",
        "subject",
        "assets",
        "property",
        "produced_by",
        "sources",
        "observed",
    ] {
        assert_eq!(value[field], expected[field], "{field}");
    }
    assert_eq!(value["evidence_ref"], sha256(&finding.evidence_bytes()));

    let catalog = Catalog::from_authenticated(
        f.vector["finding_classes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| parse_document_as(&value.to_string(), Kind::FindingClass).unwrap()),
    )
    .unwrap();
    let other = parse_document_as(&f.vector["findings"][1].to_string(), Kind::Finding).unwrap();
    let mut request = f.vector["request"].clone();
    request["findings"][0] = value["id"].clone();
    let request = parse_document_as(&request.to_string(), Kind::ActionRequest).unwrap();
    // Only request target resolution is needed. A property ID must never
    // be sent to a sensing check or looked up as an estate subject.
    let counted = count_findings(&catalog, &request, ResolvedTarget::Unknown, |id| {
        if value["id"] == id {
            Some((&document, PRODUCER))
        } else if other.value()["id"] == id {
            Some((&other, "agent:proxy-reader"))
        } else {
            None
        }
    });
    let mut sensing = SensingChecks::default();
    sensing.register("property.violated", PRODUCER, |_| {
        panic!("property subject lookup")
    });
    assert!(counted.collect_rechecks(&sensing).is_empty());
    assert_eq!(counted.documents().collect::<Vec<_>>(), [&other]);
    let forged = BTreeMap::from([(
        value["id"].as_str().unwrap().to_owned(),
        homefield::catalog::Recheck::Holds,
    )]);
    assert_eq!(counted.strength(None, at(0), &forged), Strength::Single);

    let item = scheduler.work().next().unwrap();
    let id = item.id.clone();
    assert_eq!(item.finding.subject, SUBJECT);
    assert_eq!(item.closed_at, None);
    drop(scheduler);

    f.clock.set(at(10));
    let mut scheduler = f.scheduler();
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    let work: Vec<_> = scheduler.work().collect();
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].id, id);
    assert_eq!(work[0].opened_at, at(0));
    assert_eq!(work[0].finding.observed, at(10));

    f.import(
        20,
        &[host(
            "host:ws-0412",
            "workstation",
            &[fact("managed", false, "1h")],
        )],
    );
    f.clock.set(at(20));
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    assert_eq!(
        scheduler.last_report(PROPERTY).unwrap().status(at(20)),
        PropertyStatus::Violated
    );
    assert_eq!(
        scheduler
            .work()
            .find(|item| item.id == id)
            .unwrap()
            .closed_at,
        None
    );

    f.import(
        30,
        &[host(
            "host:ws-0412",
            "workstation",
            &[fact("managed", true, "1h")],
        )],
    );
    f.clock.set(at(30));
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert_eq!(report.status(at(30)), PropertyStatus::True);
    assert_eq!(report.selected_count, Some(1));
    assert_eq!(
        report.assets["host:ws-0412"],
        AssetResult::Checked(CheckResult::Passed)
    );
    assert!(scheduler.work().all(|item| item.closed_at == Some(at(30))));
    assert_eq!(
        fs::read_to_string(&broken).unwrap(),
        "unreadable observation"
    );
}

#[test]
fn false_dominates_scope_and_staleness_gaps_and_work_remains_bounded() {
    let f = Fixture::new();
    let mut authority = f.ready();
    f.activate(
        &mut authority,
        property(
            r#"resource.type == "workstation" && resource.enrolled"#,
            "resource.managed",
        ),
    );
    let enrolled = fact("enrolled", true, "1h");
    f.import(
        0,
        &[
            host(
                "host:false",
                "workstation",
                &[enrolled.clone(), fact("managed", false, "1h")],
            ),
            host("host:unknown", "workstation", &[]),
            host(
                "host:stale",
                "workstation",
                &[enrolled.clone(), fact("managed", true, "1s")],
            ),
            host(
                "host:pass",
                "workstation",
                &[enrolled, fact("managed", true, "1h")],
            ),
            host("host:excluded", "server", &[]),
        ],
    );
    f.clock.set(at(2));
    let mut scheduler = f.scheduler();
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert_eq!(report.status(at(2)), PropertyStatus::Violated);
    assert_eq!(report.selected_count, Some(3));
    assert_eq!(
        report.assets,
        BTreeMap::from([
            ("host:excluded".into(), AssetResult::Excluded),
            (
                "host:false".into(),
                AssetResult::Checked(CheckResult::Failed)
            ),
            (
                "host:pass".into(),
                AssetResult::Checked(CheckResult::Passed)
            ),
            (
                "host:stale".into(),
                AssetResult::Checked(CheckResult::Unverified(Gap::StaleFact("managed".into())))
            ),
            (
                "host:unknown".into(),
                AssetResult::ScopeUnverified(Gap::MissingFact("enrolled".into()))
            ),
        ])
    );
    assert_eq!(
        report
            .findings
            .iter()
            .map(|item| (item.subject.as_str(), &item.outcome))
            .collect::<Vec<_>>(),
        [
            ("host:false", &FindingOutcome::Violation),
            (
                "host:stale",
                &FindingOutcome::Unverified(Gap::StaleFact("managed".into()))
            ),
            (
                "host:unknown",
                &FindingOutcome::Unverified(Gap::MissingFact("enrolled".into()))
            )
        ]
    );
    assert_eq!(
        report.findings[0].document().unwrap().value()["assets"],
        json!(["host:false"])
    );
    assert_eq!(
        report.findings[0].document().unwrap().value()["sources"],
        json!(["source:edr", INVENTORY])
    );
    let ids: Vec<_> = scheduler.work().map(|item| item.id.clone()).collect();

    f.clock.set(at(11));
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 0);
    f.clock.set(at(12));
    assert_eq!(
        scheduler.last_report(PROPERTY).unwrap().status(at(12)),
        PropertyStatus::Violated
    );
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    assert_eq!(
        scheduler
            .work()
            .map(|item| item.id.clone())
            .collect::<Vec<_>>(),
        ids
    );
    assert!(scheduler.work().all(|item| item.opened_at == at(2)
        && item.closed_at.is_none()
        && item.finding.observed == at(12)));

    f.import(22, &[host("host:unknown", "workstation", &[])]);
    f.clock.set(at(22));
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert_eq!(report.status(at(22)), PropertyStatus::Unverified);
    assert_eq!(report.selected_count, Some(0));
    assert_eq!(report.findings.len(), 1);
    assert!(scheduler.work().all(|item| item.closed_at.is_none()));
}

#[test]
fn readable_empty_report_expires_across_restart() {
    let f = Fixture::new();
    let mut authority = f.ready();
    f.activate(&mut authority, property("true", "resource.managed"));
    f.import(0, &[]);
    let mut scheduler = f.scheduler();
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert_eq!(report.selected_count, Some(0));
    assert_eq!(report.status(at(9)), PropertyStatus::True);
    assert!(report.findings.is_empty());
    assert_eq!(scheduler.work().count(), 0);
    assert_eq!(
        Scheduler::open(&f.root.path().join("properties"), INVENTORY, || at(0))
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    drop(scheduler);

    f.clock.set(at(10));
    let mut scheduler = f.scheduler();
    let report = scheduler.last_report(PROPERTY).unwrap();
    assert!(report.overdue(f.clock.get()));
    assert_eq!(report.status(f.clock.get()), PropertyStatus::Unverified);
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    assert_eq!(
        scheduler.last_report(PROPERTY).unwrap().status(at(10)),
        PropertyStatus::True
    );
    assert_eq!(scheduler.work().count(), 0);
}

#[test]
fn policy_admission_and_original_check_control_closure_after_a_restart() {
    let f = Fixture::new();
    let mut authority = f.ready();
    let mut original = property("true", "resource.managed");
    let unsigned = parse_document_as(&original.to_string(), Kind::Property).unwrap();
    assert!(
        authority
            .activate_version(&f.schema, &unsigned, at(0), &[])
            .is_err()
    );
    let mut scheduler = f.scheduler();
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 0);

    let subject = "host:ws-0412";
    let off = host(subject, "workstation", &[fact("managed", false, "1h")]);
    let version = f.activate(&mut authority, original.clone());
    f.import(0, &[off]);
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    assert_eq!(scheduler.work().next().unwrap().finding.version, version);

    f.clock.set(at(1));
    original["check"] = json!("true");
    let wrong_predecessor = sign(original.clone(), Kind::Property);
    assert!(
        authority
            .activate_version(&f.schema, &wrong_predecessor, at(1), &[])
            .is_err()
    );
    original["replaces"] = json!(version);
    let next = f.activate(&mut authority, original);
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    assert_eq!(scheduler.last_report(PROPERTY).unwrap().version, next);
    assert_eq!(
        scheduler.last_report(PROPERTY).unwrap().status(at(1)),
        PropertyStatus::True
    );
    let item = scheduler.work().next().unwrap();
    let id = item.id.clone();
    assert_eq!(item.closed_at, None);
    drop(scheduler);
    drop(authority);

    f.clock.set(at(11));
    f.import(11, &[]);
    let authority = f.authority();
    let mut scheduler = f.scheduler();
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    assert_eq!(scheduler.work().next().unwrap().closed_at, None);
    f.clock.set(at(21));
    f.import(
        21,
        &[host(subject, "workstation", &[fact("managed", true, "1h")])],
    );
    scheduler.tick(&authority, &f.schema, &f.estate).unwrap();
    let work: Vec<_> = scheduler.work().collect();
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].id, id);
    assert_eq!(work[0].finding.version, version);
    assert_eq!(work[0].closed_at, Some(at(21)));
}

#[test]
fn due_properties_commit_together_and_recur_in_the_same_work_slot() {
    let f = Fixture::new();
    let mut authority = f.ready();
    f.activate(&mut authority, property("true", "resource.managed"));
    let mut slower = property("true", "true");
    slower["id"] = json!("slower");
    slower["verify_every"] = json!("30s");
    f.activate(&mut authority, slower);

    let subject = "host:ws-0412";
    let failed = host(subject, "workstation", &[fact("managed", false, "1h")]);
    f.import(0, std::slice::from_ref(&failed));
    let mut scheduler = f.scheduler();

    let state = f.root.path().join("properties/state.json");
    fs::create_dir(&state).unwrap();
    assert!(scheduler.tick(&authority, &f.schema, &f.estate).is_err());
    assert!(scheduler.last_report(PROPERTY).is_none());
    assert!(scheduler.last_report("slower").is_none());
    assert_eq!(scheduler.work().count(), 0);
    fs::remove_dir(&state).unwrap();

    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 2);
    let id = scheduler.work().next().unwrap().id.clone();
    f.clock.set(at(10));
    f.import(
        10,
        &[host(subject, "workstation", &[fact("managed", true, "1h")])],
    );
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    assert_eq!(scheduler.last_report("slower").unwrap().checked_at, at(0));
    assert_eq!(scheduler.work().next().unwrap().closed_at, Some(at(10)));

    f.clock.set(at(20));
    f.import(20, &[failed]);
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 1);
    let work: Vec<_> = scheduler.work().collect();
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].id, id);
    assert_eq!(work[0].opened_at, at(20));
    assert_eq!(work[0].closed_at, None);

    f.clock.set(at(30));
    assert_eq!(scheduler.tick(&authority, &f.schema, &f.estate).unwrap(), 2);
}
