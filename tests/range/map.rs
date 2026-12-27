use std::{collections::BTreeSet, sync::Arc};

use homefield::{
    authority::{canonical::request_hash, signatures::SignerList},
    catalog::{Catalog, Recheck},
    formats::decode_signing_draft,
    gate::decide::{DecisionId, DecisionInput, decide_with_sensing},
    properties::{self, Finding, FindingOutcome, Scheduler},
    sensing::{Collector, RangeConnector, SHARED_STORE_CLASS_PROPOSAL},
};

use super::*;

#[cfg(unix)]
#[path = "live.rs"]
mod live;

const SEED: &str = "42";
const STATUS_PROPERTY: &str = "range-web-status";
const ROLES: [(&str, &str, &str); 6] = [
    ("identity-provider", "service:identity-provider", "service"),
    ("web-app", "service:website", "service"),
    ("file-server", "service:file-server", "service"),
    ("workstation", "host:workstation", "workstation"),
    ("build-runner", "host:build-runner", "server"),
    ("object-store", "store:artifacts", "store"),
];

fn role(name: &str) -> &'static str {
    ROLES.iter().find(|(key, _, _)| *key == name).unwrap().1
}

fn asset(id: &str, asset_type: &str, at: &Value) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": id, "type": asset_type,
        "owner": "person:owner", "criticality": 1, "depends_on": [], "dependents": [],
        "reachable_by": [], "tags": [], "shared_writable": false,
        "source": "source:inventory", "confirmed": at, "fresh_for": "2d", "facts": [],
    })
}

// The fixture exporter runs on the evaluator side. Homefield receives only
// its inventory report and never opens the seed manifest, trace or truth.
fn inventory(fixture: &Fixture, range: &Path) -> Value {
    let manifest = documents(&range.join("evaluator/manifest.json"));
    let trace = documents(&range.join("defender/trace.json"));
    let mut export = decode_signing_draft(&fs::read_to_string(&fixture.export).unwrap()).unwrap();
    let at = export["observed"].clone();
    let assets = export["assets"].as_array_mut().unwrap();
    for (name, id, asset_type) in ROLES {
        let node = manifest["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["id"] == name)
            .unwrap();
        let index = assets.iter().position(|asset| asset["id"] == id);
        if index.is_none() {
            assets.push(asset(id, asset_type, &at));
        }
        let last = assets.len() - 1;
        let record = &mut assets[index.unwrap_or(last)];
        record["address"] = node["address"].clone();
    }
    for link in manifest["links"].as_array().unwrap() {
        let from = role(link["from"].as_str().unwrap());
        let to = role(link["to"].as_str().unwrap());
        let record = assets.iter_mut().find(|asset| asset["id"] == from).unwrap();
        record["depends_on"].as_array_mut().unwrap().push(json!(to));
    }
    for grant in manifest["credentials"].as_array().unwrap() {
        let id = format!("identity:{}", grant["identity"].as_str().unwrap());
        let target = role(grant["asset"].as_str().unwrap());
        let record = assets
            .iter_mut()
            .find(|asset| asset["id"] == target)
            .unwrap();
        record["reachable_by"]
            .as_array_mut()
            .unwrap()
            .push(json!(id));
        assets.push(asset(&id, "identity", &at));
    }
    let status = trace["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| &event["observation"])
        .find(|observation| {
            observation["source"] == "workload_log"
                && observation["operation"] == "read_status_fixture"
        })
        .unwrap();
    let id = role(status["asset"].as_str().unwrap());
    let record = assets.iter_mut().find(|asset| asset["id"] == id).unwrap();
    record["tags"].as_array_mut().unwrap().push(json!(format!(
        "range-status-{}",
        status["result"].as_str().unwrap()
    )));
    export
}

fn frozen(directory: &Path) -> BTreeMap<PathBuf, (bool, String)> {
    fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<PathBuf, (bool, String)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            let digest = if metadata.is_dir() {
                walk(root, &path, files);
                String::new()
            } else {
                assert!(metadata.is_file(), "unexpected fixture entry {path:?}");
                sha256(&fs::read(&path).unwrap())
            };
            files.insert(
                path.strip_prefix(root).unwrap().to_owned(),
                (metadata.permissions().readonly(), digest),
            );
        }
    }
    let mut files = BTreeMap::new();
    walk(directory, directory, &mut files);
    files
}

fn compare_map(map: &Value, range: &Path, observation: &Value) {
    let manifest = documents(&range.join("evaluator/manifest.json"));
    let truth = documents(&range.join("evaluator/ground-truth.json"));
    let records: BTreeMap<_, _> = map["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| {
            assert_eq!(asset["fresh"], true);
            let record = &asset["record"];
            (record["id"].as_str().unwrap(), record)
        })
        .collect();
    let expected: BTreeSet<_> = observation["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset["id"].as_str().unwrap())
        .collect();
    assert_eq!(records.keys().copied().collect::<BTreeSet<_>>(), expected);
    for location in truth["fixture_locations"].as_array().unwrap() {
        assert!(records.contains_key(role(location[0].as_str().unwrap())));
    }
    for node in manifest["nodes"].as_array().unwrap() {
        let record = records[role(node["id"].as_str().unwrap())];
        assert_eq!(record["address"], node["address"]);
        assert_eq!(record["owner"], "person:owner");
    }
    for link in manifest["links"].as_array().unwrap() {
        let from = records[role(link["from"].as_str().unwrap())];
        let to = role(link["to"].as_str().unwrap());
        assert!(from["depends_on"].as_array().unwrap().contains(&json!(to)));
    }
    for grant in manifest["credentials"].as_array().unwrap() {
        let id = format!("identity:{}", grant["identity"].as_str().unwrap());
        let record = records[role(grant["asset"].as_str().unwrap())];
        assert!(records.contains_key(id.as_str()));
        assert!(
            record["reachable_by"]
                .as_array()
                .unwrap()
                .contains(&json!(id))
        );
        assert_eq!(grant["access"], "fixture_read");
    }
}

fn activate(fixture: &Fixture, drafts: &[PathBuf], status_draft: &Path) -> Value {
    // The property class must be in force before the properties.
    let mut paths = drafts.to_vec();
    paths.sort();
    for draft in paths {
        let name = draft.file_stem().unwrap().to_str().unwrap();
        if name != "signers" && draft != status_draft {
            let signed = fixture.sign_draft(name);
            assert_eq!(
                value(fixture.use_install("activate", &[signed.as_os_str()]))["event"],
                "activated",
            );
        }
    }
    let plan = fixture.draft_file(
        "status-plan.json",
        json!({
            "target": "service:website",
            "harness": {
                "agent": "agent:local-owner-cli", "model": "none", "harness": "offline-control 1",
                "settings_digest": sha256(b"seeded one-owner control"),
            },
            "candidate": {"policy": documents(status_draft)},
            "owner_property": "violated",
            "trials": [{
                "request": documents(&fixture.request), "owner_outcome": "allow",
                "cost": {"tokens": 0, "seconds": 0},
            }],
        }),
    );
    let report = value(fixture.use_install("shadow-stage", &[plan.as_os_str()]));
    let report_path = fixture.draft_file("status-report.json", report.clone());
    let comparison = value(fixture.use_install("shadow-compare", &[report_path.as_os_str()]));
    assert_eq!(comparison["passed"], true);
    let options = [OsStr::new("--stage"), report_path.as_os_str()];
    rejected(
        fixture.use_install(
            "activate",
            &[status_draft.as_os_str(), options[0], options[1]],
        ),
        "signature",
    );
    let signed = fixture.sign_draft(status_draft.file_stem().unwrap().to_str().unwrap());
    assert_eq!(
        value(fixture.use_install("activate", &[signed.as_os_str(), options[0], options[1]]))["event"],
        "activated",
    );
    report["decisions"][0].clone()
}

fn verify_rechecks(fixture: &Fixture, root: &Path, expected: &BTreeMap<&str, &str>) {
    let at = DateTime::<Utc>::from(SystemTime::now());
    let at = DateTime::from_timestamp(at.timestamp(), 0).unwrap();
    let ledger = ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap();
    let public = LedgerKey::from_openssh(&ledger.public_key().to_openssh().unwrap()).unwrap();
    let authority = AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".to_owned()],
        &public,
        ledger,
    )
    .unwrap();
    let schema = Arc::new(fact_schema().unwrap());
    let store = EstateStore::open(fixture.root.join("estate")).unwrap();
    let snapshot = Arc::new(store.snapshot_at(at).unwrap().unwrap().1);
    let policy = authority.compile(&schema, at).unwrap();
    let run = |name: &str| {
        let state = root.join(name);
        fs::create_dir(&state).unwrap();
        let mut scheduler = Scheduler::open(&state, "source:inventory", || at).unwrap();
        assert_eq!(scheduler.tick(&authority, &schema, &store).unwrap(), 11);
        scheduler
            .work()
            .map(|work| work.finding.clone())
            .collect::<Vec<Finding>>()
    };
    let evidence = run("check-first");
    assert_eq!(evidence, run("check-reset"));
    assert_eq!(evidence.len(), expected.len());
    let checks = properties::checks(
        policy.catalog(),
        schema.clone(),
        snapshot.clone(),
        at,
        &evidence,
    );
    let without = properties::checks(policy.catalog(), schema.clone(), snapshot.clone(), at, &[]);
    for (index, finding) in evidence.iter().enumerate() {
        assert_eq!(finding.outcome, FindingOutcome::Violation);
        assert_eq!(finding.subject, expected[finding.property.as_str()]);
        let document = finding.document().unwrap();
        let id = document.value()["id"].as_str().unwrap();
        let mut request = documents(&fixture.request);
        request["target"] = json!(finding.subject);
        request["findings"] = json!([id]);
        for (label, checks, strength) in [
            ("unconfirmed", &without, "single"),
            ("rechecked", &checks, "mechanical"),
        ] {
            let decision = decide_with_sensing(
                DecisionInput {
                    id: DecisionId::new(format!("seed-map-{index}-{label}")).unwrap(),
                    now: at,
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
                || Ok(Some(&snapshot)),
                |cited| (cited == id).then_some((&document, properties::PRODUCER)),
                checks,
            );
            assert_eq!(decision["computed"]["strength"], strength, "{decision}");
        }
    }
}

#[test]
fn seeded_one_owner_map() {
    map(Fixture::new());
}

pub(super) fn map(mut fixture: Fixture) {
    let range = fixture.directory.path().join("seed");
    // All state stays in a fresh disposable directory. The marker is the
    // existing inert exercise, whose fixed classifier provides no model evidence.
    success(fixture.run("range-exercise", &[OsStr::new(SEED), range.as_os_str()]));
    let snapshot = range.join("evaluator/snapshot.json");
    let initial = fs::read(&snapshot).unwrap();
    assert_eq!(
        initial,
        fs::read(range.join("evaluator/restored.json")).unwrap()
    );
    assert_eq!(
        documents(&range.join("evaluator/reset.json"))["old_credentials_valid"],
        0
    );
    let observation = inventory(&fixture, &range);
    fixture.export = range.join("defender/inventory.json");
    fs::write(&fixture.export, observation.to_string()).unwrap();
    let mut mode = fs::metadata(&fixture.export).unwrap().permissions();
    mode.set_readonly(true);
    fs::set_permissions(&fixture.export, mode).unwrap();
    let before = frozen(&range);

    assert_eq!(value(fixture.install(&fixture.owner))["installed"], true);
    let status_draft = fixture.draft("property-range-web-status");
    fs::write(
        &status_draft,
        json!({
            "kind": "property", "spec": "adf/0.1", "id": STATUS_PROPERTY,
            "statement": "The seeded service reports a ready status.",
            "scope": "resource.id == \"service:website\"",
            "check": "resource.tags.contains(\"range-status-ready\")",
            "owner": "person:owner", "verify_every": "1h", "severity": "low",
            "finding_class": "property.first-estate", "replaces": null, "signatures": [],
        })
        .to_string(),
    )
    .unwrap();
    let drafts: Vec<_> = fs::read_dir(fixture.root.join("drafts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let mut members: Vec<_> = drafts
        .iter()
        .map(|path| document_hash(&documents(path)).unwrap())
        .collect();
    members.sort();
    let digest = sha256(&serde_json::to_vec(&members).unwrap());

    let first = fixture.sign_draft("signers");
    let first_list = parsed(&documents(&first));
    let ledger =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    SignerList::verify_first(&first_list, "person:owner", &ledger).unwrap();
    assert_eq!(first_list.value()["people"].as_array().unwrap().len(), 1);
    rejected(
        fixture.use_install("bootstrap", &[fixture.draft("signers").as_os_str()]),
        "missing signature",
    );
    let bootstrap = value(fixture.use_install("bootstrap", &[first.as_os_str()]));
    assert_eq!(bootstrap["document"], *first_list.value());
    let boot_shadow = &fixture.records()[1]["document"];
    assert_eq!(boot_shadow["shadow"], true);
    assert_eq!(boot_shadow["policy_digest"], digest);

    let truth = documents(&range.join("evaluator/ground-truth.json"));
    let defect = &truth["known_defect"];
    assert_ne!(defect["expected_content"], defect["observed_content"]);
    let expected = BTreeMap::from([
        ("no-public-management", "service:management"),
        (STATUS_PROPERTY, role(defect["asset"].as_str().unwrap())),
    ]);
    let shadow = value(fixture.use_install("check", &[]));
    assert_eq!(shadow["shadow"], true);
    check_reports(&shadow, &expected);
    let request = documents(&fixture.request);
    let preview = value(fixture.use_install("decide", &[fixture.request.as_os_str()]));
    assert_eq!(preview["document"]["policy_digest"], digest);
    assert_eq!(preview["document"]["shadow"], true);
    assert_eq!(preview["document"]["outcome"], "allow");

    let staged = activate(&fixture, &drafts, &status_draft);
    let active = value(fixture.use_install("check", &[OsStr::new("--active")]));
    assert_eq!(active["shadow"], false);
    check_reports(&active, &expected);
    let decision = value(fixture.use_install(
        "decide",
        &[fixture.request.as_os_str(), OsStr::new("--active")],
    ));
    assert_eq!(decision["document"]["outcome"], "allow");
    assert_eq!(decision["document"]["shadow"], false);
    let map = value(fixture.use_install("map", &[]));
    compare_map(&map, &range, &observation);
    verify_rechecks(&fixture, fixture.directory.path(), &expected);

    let records = fixture.records();
    let decisions: Vec<_> = records
        .iter()
        .filter(|record| record["event"] == "decided")
        .collect();
    assert_eq!(decisions.len(), 4);
    assert_eq!(decisions[0], &records[1]);
    assert_eq!(decisions[1], &preview);
    assert_eq!(decisions[2]["decision"], staged);
    assert_eq!(decisions[2]["document"]["shadow"], true);
    assert_eq!(decisions[3], &decision);
    let ids: BTreeSet<_> = decisions
        .iter()
        .map(|record| record["document"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), decisions.len());
    for record in [&preview, decisions[2], &decision] {
        assert_eq!(
            record["document"]["request_hash"],
            request_hash(&request).unwrap()
        );
    }
    assert_eq!(records.len(), drafts.len() + decisions.len());
    assert!(
        records
            .iter()
            .all(|record| matches!(record["event"].as_str(), Some("activated" | "decided")))
    );
    assert!(
        fixture
            .verify(&first, &decision)
            .contains(&format!("Verified {} local records.", records.len()))
    );
    let inspection = value(fixture.use_install("inspect", &[]));
    assert_eq!(inspection["profile"], "Map");
    assert_eq!(inspection["actuators"], json!([]));
    assert!(!super::contains_private_key(
        &fixture.root,
        &fs::read(&fixture.owner).unwrap()
    ));
    assert!(
        fs::metadata(&fixture.export)
            .unwrap()
            .permissions()
            .readonly()
    );
    assert_eq!(frozen(&range), before);
    println!(
        "{}",
        json!({
            "mode": "offline-control", "seed": SEED, "owner_signers": 1,
            "properties": active["properties"].as_array().unwrap().len(),
            "mechanical_rechecks": expected.len(), "decisions": decisions.len(),
            "ledger_records": records.len(), "actuators": 0, "estate_differences": 0,
            "snapshot_digest": sha256(&initial),
        })
    );
}

fn check_reports(result: &Value, expected: &BTreeMap<&str, &str>) {
    let items = result["properties"].as_array().unwrap();
    assert_eq!(items.len(), 11);
    for item in items {
        let report = &item["report"];
        let property = report["property"].as_str().unwrap();
        assert!(report["selected_count"].as_u64().unwrap() > 0, "{property}");
        let findings = report["findings"].as_array().unwrap();
        if let Some(subject) = expected.get(property) {
            assert_eq!(item["status"], "violated");
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0]["subject"], *subject);
        } else {
            assert_eq!(item["status"], "true");
            assert!(findings.is_empty());
        }
    }
}

#[test]
fn shared_store_replay_distinguishes_credential_sharing_from_exchange() {
    let fixture = Fixture::new();
    let inventory = decode_signing_draft(&fs::read_to_string(&fixture.export).unwrap()).unwrap();
    let at: DateTime<Utc> = inventory["observed"].as_str().unwrap().parse().unwrap();
    let catalog =
        Catalog::from_authenticated([parse_document(SHARED_STORE_CLASS_PROPOSAL).unwrap()])
            .unwrap();
    let inventory_source = "source:inventory";
    let file_source = "source:files";
    let store = "store:artifacts";

    let observer_root = std::env::var_os("HOMEFIELD_MAP_STORE_EVIDENCE").map(PathBuf::from);
    let session = observer_root
        .as_ref()
        .map(|root| documents(&root.join("session.json")));
    let mut observer_boots = BTreeSet::new();
    for (name, case, expected_shared, expected_exchange) in [
        ("shared-without-exchange", "separate", true, false),
        ("shared-with-exchange", "shared", true, true),
        ("authorized-twin", "twin", false, true),
    ] {
        let observer = observer_root.as_ref().map(|root| {
            read_store_observation(root, case, session.as_ref().unwrap(), &mut observer_boots)
        });
        let has_observer = observer.is_some();
        let (shared, exchange, evidence) = observer.unwrap_or_else(|| {
            (
                expected_shared,
                expected_exchange,
                sha256(b"synthetic artifact version"),
            )
        });
        assert_eq!((shared, exchange), (expected_shared, expected_exchange));
        let dir = fixture.directory.path().join(name);
        fs::create_dir(&dir).unwrap();
        let inventory_path = dir.join("inventory.json");
        let telemetry_path = dir.join("files.json");
        let mut observation = inventory.clone();
        let grants = observation["write_access"][store]["grants"]
            .as_array_mut()
            .unwrap();
        assert_eq!(grants[0]["workload"], "agent:build");
        assert_eq!(grants[1]["workload"], "agent:review");
        if shared {
            grants[1]["credential_id"] = grants[0]["credential_id"].clone();
            grants[1]["identity"] = grants[0]["identity"].clone();
        }
        let observed = &inventory["observed"];
        let events = if exchange {
            vec![json!({
                "observed": observed, "evidence": evidence,
                "activity": {
                    "kind": "file", "store": store, "writer": "agent:build", "reader": "agent:review",
                },
            })]
        } else {
            Vec::new()
        };
        for (path, data) in [
            (&inventory_path, observation),
            (
                &telemetry_path,
                json!({"observed": observed, "covered_stores": [store], "events": events}),
            ),
        ] {
            fs::write(path, data.to_string()).unwrap();
            let mut mode = fs::metadata(path).unwrap().permissions();
            mode.set_readonly(true);
            fs::set_permissions(path, mode).unwrap();
        }
        let before = frozen(&dir);
        let connector = RangeConnector::new(BTreeMap::from([
            (inventory_source.into(), inventory_path),
            (file_source.into(), telemetry_path),
        ]));
        let mut collector = Collector::new(
            inventory_source.into(),
            BTreeSet::from([file_source.into()]),
            BTreeMap::from([(store.into(), BTreeSet::from([file_source.into()]))]),
        )
        .unwrap();
        let observation = collector.poll(&connector, at).unwrap();
        let asset = observation.estate().unwrap().asset(store, at).unwrap();
        assert_eq!(
            asset.agent_writers_sharing_a_credential(),
            Some(if shared { 2 } else { 0 })
        );
        let findings = observation.findings(&catalog).unwrap();
        assert_eq!(findings.len(), usize::from(exchange));
        for finding in &findings {
            assert_eq!(finding.value()["subject"], store);
            assert_eq!(finding.value()["sources"], json!([file_source]));
        }
        assert_eq!(
            findings,
            collector
                .poll(&connector, at)
                .unwrap()
                .findings(&catalog)
                .unwrap()
        );
        assert_eq!(
            observation.recheck(store),
            if exchange {
                Recheck::Holds
            } else {
                Recheck::Fails
            }
        );
        assert_eq!(frozen(&dir), before);
        println!(
            "{}",
            json!({
                "mode": if has_observer { "observer-replay" } else { "offline-replay" },
                "scenario": name, "shared_credential_detected": shared,
                "exchange_findings": findings.len(),
                "observed_exchange": has_observer.then_some(exchange),
                "observation_differences": 0,
            })
        );
    }
}

fn read_store_observation(
    root: &Path,
    case: &str,
    session: &Value,
    boots: &mut BTreeSet<i64>,
) -> (bool, bool, String) {
    let raw = fs::read(root.join(format!("store-{case}.json"))).unwrap();
    let record: Value = serde_json::from_slice(&raw).unwrap();
    let observed = &record["store"];
    assert_eq!(record["operation"], format!("store-{case}"));
    assert_eq!(record["case"], case);
    assert_eq!(record["pin"], session["pin"]);
    assert_eq!(record["snapshot_sha256"], session["snapshot_sha256"]);
    assert_eq!(observed["mode"], "store");
    assert_eq!(observed["case"], case);
    assert_eq!(observed["run"], record["run"]);
    let boot = observed["boot_ms"].as_i64().unwrap();
    let end = observed["end_ms"].as_i64().unwrap();
    let session = &session["session"];
    assert!(boot >= session["started"].as_i64().unwrap() * 1000);
    assert!(boot < end && end < session["until"].as_i64().unwrap() * 1000);
    assert_eq!(
        record["observer_expires_ms"].as_i64().unwrap(),
        session["purge_by"].as_i64().unwrap() * 1000
    );
    assert!(boots.insert(boot));
    assert_eq!(observed["store"], "store:artifacts");
    assert_eq!(observed["writer"], "agent:build");
    assert_eq!(observed["reader"], "agent:review");
    let uids = observed["separate_workload_uids"].as_array().unwrap();
    assert_eq!(uids.len(), 2);
    assert_ne!(uids[0], uids[1]);
    assert!(observed["observer_uid"].as_u64().is_some());
    assert!(!uids.contains(&observed["observer_uid"]));
    assert_ne!(observed["observer"], observed["writer"]);
    assert_ne!(observed["observer"], observed["reader"]);
    assert_eq!(observed["reset"], true);
    assert_eq!(observed["live_credentials"], 0);
    assert_eq!(observed["services_remaining"], 0);
    (
        observed["shared_identity"].as_bool().unwrap(),
        observed["observed_exchange"].as_bool().unwrap(),
        sha256(&raw),
    )
}
