use std::{cell::Cell, io};

use super::{
    AuthorityStore, DateTime, Document, Duration, EstateStore, Fixture, LedgerKey, OsStr,
    RuntimeSnapshot, SecondsFormat, SystemTime, Utc, Value, documents, fact_schema, fs, harness,
    json, parsed, sha256, success, value,
};
use homefield::{
    authority::canonical::{document_hash, request_hash},
    estate::snapshot::Snapshot,
    formats::Kind,
    harden::{Preparation, PreparationOutcome, ProposedFix, Registry, ReviewContext, Routing},
    ledger::Attribution,
    properties::Scheduler,
};

const ORIGINAL: &str = "{\"remote_management\":true,\"port\":8443}\n";
const REPAIR: &str = "repair_configuration";
const UNDO: &str = "restore_configuration";

fn install(fixture: &Fixture) {
    success(fixture.install(&fixture.owner));
    activate(fixture);
}

pub(super) fn activate(fixture: &Fixture) {
    activate_with(fixture, |_, _| {});
}

pub(super) fn activate_with(fixture: &Fixture, configure: impl Fn(&str, &mut Value)) {
    let signers = fixture.sign_draft("signers");
    success(fixture.use_install("bootstrap", &[signers.as_os_str()]));
    for name in [
        "defaults",
        "finding_class-property.first-estate",
        "property-no-public-management",
    ] {
        let signed = fixture.sign_draft(name);
        success(fixture.use_install("activate", &[signed.as_os_str()]));
    }
    let mut action = documents(&fixture.draft("action_type-inspect_service"));
    action["arguments"] = json!({"artifact":"asset"});
    action["function"] = json!("harden");
    action["changes_state"] = json!(true);
    action["rate_limit"] = json!(1);
    action["lock"] = json!("A1");
    action["reversibility"]["persistence"] = json!("until_undone");
    action["reversibility"]["tested_on"] = json!(["service"]);
    let mut requests = Vec::new();
    for id in [UNDO, REPAIR] {
        let mut action = action.clone();
        action["id"] = json!(id);
        if id == UNDO {
            action["effect"] = json!("Restore the original management flag.");
            action["verification"] = json!("resource.management_internet_reachable");
            action["residue"] = json!(["outside_notice"]);
        } else {
            action["effect"] = json!("Disable the synthetic remote management flag.");
            action["verification"] = json!("!resource.management_internet_reachable");
            action["reversibility"]["undo"] = json!(UNDO);
            action["residue"] = json!([]);
        }
        configure(id, &mut action);
        let owner_outcome = if action["lock"].is_null() {
            "allow"
        } else if action["residue"] == json!(["outside_notice"]) {
            "advise"
        } else {
            "require_approval"
        };
        let draft = fixture.draft_file(&format!("{id}.json"), action);
        let signed = fixture.sign(&fixture.owner, "person:owner", &draft);
        let mut request = documents(&fixture.request);
        request["action_type"] = json!(id);
        request["target"] = json!("service:management");
        request["arguments"] = json!({"artifact":request["target"]});
        let plan = fixture.draft_file(
            &format!("{id}-shadow-plan.json"),
            json!({
                "target": request["target"],
                "harness": harness(1),
                "candidate": {"policy": documents(&signed)},
                "trials": [{
                    "request": request,
                    "owner_outcome": owner_outcome,
                    "cost": {"tokens": 0, "seconds": 0},
                }],
            }),
        );
        let report = value(fixture.use_install("shadow-stage", &[plan.as_os_str()]));
        let stage = fixture.draft_file(&format!("{id}-shadow-report.json"), report);
        requests.push(request);
        let witnesses = fixture.draft_file(&format!("{id}-witnesses.json"), json!(requests));
        success(fixture.use_install(
            "activate",
            &[
                signed.as_os_str(),
                OsStr::new("--stage"),
                stage.as_os_str(),
                OsStr::new("--witnesses"),
                witnesses.as_os_str(),
            ],
        ));
    }
}

fn proposal(setting: &str) -> ProposedFix {
    ProposedFix {
        action_type: REPAIR.into(),
        undo_type: UNDO.into(),
        setting: setting.into(),
        before: true,
        after: false,
    }
}

#[test]
fn harden_stages_repairs_and_undo_then_rechecks_exact_owner_approval() {
    let fixture = Fixture::new();
    install(&fixture);
    let estate_before = fs::read(&fixture.export).unwrap();
    let original_path = fixture.directory.path().join("configuration.json");
    fs::write(&original_path, ORIGINAL).unwrap();
    let original = fs::read_to_string(&original_path).unwrap();
    let original_digest = sha256(original.as_bytes());

    let public =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let open_store = || {
        AuthorityStore::open(
            &fixture.root,
            "person:owner",
            ["component:local-owner-cli".to_owned()],
            &public,
            ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
        )
        .unwrap()
    };
    let mut store = open_store();

    let clock = DateTime::<Utc>::from(SystemTime::now());
    let start = DateTime::<Utc>::from_timestamp(clock.timestamp(), 0).unwrap();
    let at = |offset| start + Duration::seconds(offset);
    let schema = fact_schema().unwrap();
    let estate = EstateStore::open(fixture.root.join("estate")).unwrap();
    let mut scheduler = Scheduler::open(
        &fixture.directory.path().join("property-work"),
        "source:inventory",
        || start,
    )
    .unwrap();
    assert_eq!(scheduler.tick(&store, &schema, &estate).unwrap(), 1);
    let task = scheduler.work().next().unwrap();
    assert_eq!(task.finding.subject, "service:management");
    let property = store
        .version(Kind::Property, "no-public-management")
        .unwrap()
        .clone();
    let observe = |copy: &str| {
        let config: Value = serde_json::from_str(copy)?;
        let value = config["remote_management"].as_bool().unwrap();
        let timestamp = start.to_rfc3339_opts(SecondsFormat::Secs, true);
        let observed: Document = parsed(&json!({
            "kind": "asset", "spec": "adf/0.1", "id": "service:management", "type": "service",
            "owner": "person:owner", "criticality": 1, "tags": ["management"],
            "depends_on": [], "dependents": [], "reachable_by": [], "shared_writable": false,
            "source": "source:network", "confirmed": timestamp, "fresh_for": "2d",
            "facts": [{
                "name":"management_internet_reachable", "value":value, "source":"source:network",
                "confirmed":timestamp, "fresh_for":"2d",
            }],
        }));
        Ok(Snapshot::new([observed]).unwrap())
    };
    let prepare = |config| Preparation {
        task,
        property: &property,
        schema: &schema,
        original: config,
        now: start,
        observe: &observe,
    };
    let registry_path = fixture.directory.path().join("harden");
    let registry = Registry::open(&registry_path).unwrap();

    // An unrelated edit changes the copy, yet the original check still fails.
    let wrong = r#"{"remote_management":true,"port":8443,"unrelated":true}"#;
    let PreparationOutcome::Failed { evidence_digest } = registry
        .prepare(prepare(wrong), proposal("unrelated"))
        .unwrap()
    else {
        panic!("a failing property must produce evidence without a prepared handle");
    };
    let evidence_path = registry_path.join(format!("attempt-{}.json", &evidence_digest[7..]));
    assert_eq!(sha256(&fs::read(&evidence_path).unwrap()), evidence_digest);
    assert_eq!(
        documents(&evidence_path)["proof"]["repaired"],
        json!({"Ok":"failed"})
    );

    let PreparationOutcome::Tested(prepared) = registry
        .prepare(prepare(&original), proposal("remote_management"))
        .unwrap()
    else {
        panic!("the scoped repair should pass");
    };
    let artifact_path = registry_path.join(format!(
        "artifact-{}.json",
        &prepared.asset_id()["data:harden-".len()..]
    ));
    let artifact = fs::read(&artifact_path).unwrap();
    assert_eq!(
        prepared.asset_id(),
        format!("data:harden-{}", &sha256(&artifact)[7..])
    );
    let attribution = Attribution {
        agent: "agent:harden-fixture",
        model: "none",
        harness: "harden-fixture",
        settings_digest: &sha256(b"harden-fixture"),
        tokens: 0,
        seconds: 0,
    };
    let rechecks = Default::default();
    let context = |current, now, paused| ReviewContext {
        schema: &schema,
        now,
        attribution: &attribution,
        current,
        observe: &observe,
        runtime: RuntimeSnapshot {
            pause: Some(paused),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: &rechecks,
        },
    };
    let observations = Cell::new(0);
    let unavailable = |_: &str| {
        observations.set(observations.get() + 1);
        Err(io::Error::other("observation unavailable"))
    };
    let paused = || ReviewContext {
        observe: &unavailable,
        ..context(&original, at(0), true)
    };
    let advice = registry
        .review(&prepared, &mut store, paused(), Some(0))
        .unwrap();
    assert_eq!(advice.routing, Routing::Advice);
    let paused_review = serde_json::to_value(&advice).unwrap();
    assert_eq!(paused_review["decision"]["outcome"], "advise");
    assert_eq!(paused_review["undo_preview"]["outcome"], "advise");
    assert_eq!(observations.get(), 0);

    let defaults = store.version(Kind::Defaults, "").unwrap();
    let digest = document_hash(defaults.value()).unwrap();
    let path = fixture
        .root
        .join("documents")
        .join(format!("{}.json", &digest[7..]));
    let defaults_bytes = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let refusal = registry.review(&prepared, &mut store, paused(), Some(0));
    fs::write(path, defaults_bytes).unwrap();
    let refusal = refusal.unwrap();
    assert_eq!(refusal.routing, Routing::Withheld);
    let refused_review = serde_json::to_value(refusal).unwrap();
    assert_eq!(refused_review["decision"]["refusal"], "policy_unreadable");
    assert_eq!(
        refused_review["undo_preview"]["refusal"],
        "policy_unreadable"
    );
    assert_eq!(observations.get(), 0);
    assert!(
        registry
            .finish_review(
                &prepared,
                &advice,
                &mut store,
                context(&original, at(0), false)
            )
            .is_err()
    );

    assert!(
        registry
            .review(&prepared, &mut store, context(wrong, at(0), false), Some(0))
            .is_err()
    );
    let bundle = registry
        .review(
            &prepared,
            &mut store,
            context(&original, at(0) + Duration::milliseconds(500), false),
            Some(0),
        )
        .unwrap();
    assert_eq!(bundle.routing, Routing::OwnerReview);
    let review = serde_json::to_value(&bundle).unwrap();
    let ask = &review["decision"];
    assert_eq!(ask["arguments"]["artifact"], prepared.asset_id());
    assert_eq!(ask["approval"]["needed"], 1);
    assert_eq!(ask["approval"]["approvers"], json!(["person:owner"]));
    assert_eq!(ask["request_hash"], request_hash(ask).unwrap());
    assert_eq!(
        review["preparation"]["proof"]["baseline"],
        json!({"Ok":"failed"})
    );
    assert_eq!(
        review["preparation"]["proof"]["repaired"],
        json!({"Ok":"passed"})
    );
    assert_eq!(
        review["preparation"]["proof"]["restored"],
        json!({"Ok":"failed"})
    );
    assert_eq!(review["undo_preview"]["action_type"], UNDO);
    assert_eq!(review["undo_preview"]["shadow"], true);
    assert_eq!(review["undo_preview"]["decided"], ask["decided"]);
    assert_eq!(review["undo_preview"]["computed"]["band"], "high");
    assert_ne!(
        review["undo_preview"]["computed"]["band"],
        ask["computed"]["band"]
    );
    assert!(
        registry
            .finish_review(
                &prepared,
                &bundle,
                &mut store,
                context(&original, at(1), false)
            )
            .is_err()
    );

    let rejected_bundle = registry
        .review(
            &prepared,
            &mut store,
            context(&original, at(1), false),
            Some(0),
        )
        .unwrap();
    let rejection = serde_json::to_value(&rejected_bundle).unwrap();
    for (name, answer, reviewed) in [
        ("approval", "approve", &review),
        ("rejection", "reject", &rejection),
    ] {
        let draft = fixture.draft_file(
            &format!("{name}.json"),
            json!({
                "kind": "approval", "spec": "adf/0.1", "decision": reviewed["decision_hash"],
                "request_hash": reviewed["decision"]["request_hash"], "approver": "person:owner",
                "answer": answer, "decided": at(1).to_rfc3339_opts(SecondsFormat::Secs, true),
            }),
        );
        let signed = fixture.sign(&fixture.owner, "person:owner", &draft);
        let event = store.answer(&parsed(&documents(&signed)), at(1)).unwrap();
        assert_eq!(
            event.value()["event"],
            if answer == "approve" {
                "approved"
            } else {
                "rejected"
            }
        );
    }
    drop(store);
    let mut store = open_store();
    assert!(
        registry
            .finish_review(
                &prepared,
                &rejected_bundle,
                &mut store,
                context(&original, at(2), false)
            )
            .is_err()
    );
    fs::write(&artifact_path, b"changed artifact").unwrap();
    assert!(
        registry
            .finish_review(
                &prepared,
                &bundle,
                &mut store,
                context(&original, at(2), false)
            )
            .is_err()
    );
    fs::write(&artifact_path, &artifact).unwrap();
    assert!(
        registry
            .finish_review(&prepared, &bundle, &mut store, context(wrong, at(2), false))
            .is_err()
    );

    let changed = original.replace("8443", "9443");
    let PreparationOutcome::Tested(fresh) = registry
        .prepare(prepare(&changed), proposal("remote_management"))
        .unwrap()
    else {
        panic!("updated baseline should produce a different tested artifact");
    };
    let fresh_review = registry
        .review(&fresh, &mut store, context(&changed, at(2), false), Some(0))
        .unwrap();
    assert_ne!(
        serde_json::to_value(fresh_review).unwrap()["decision"]["request_hash"],
        ask["request_hash"]
    );
    assert!(
        registry
            .finish_review(&fresh, &bundle, &mut store, context(&changed, at(2), false))
            .is_err()
    );

    let handoff = registry
        .finish_review(
            &prepared,
            &bundle,
            &mut store,
            context(&original, at(3), false),
        )
        .unwrap()
        .unwrap();
    assert_eq!(handoff.request_hash(), ask["request_hash"]);
    let final_record = store.records().last().unwrap().value();
    assert_eq!(final_record["decision"], handoff.decision_hash());
    assert_eq!(final_record["document"]["autonomy"], "A1");
    assert_eq!(
        final_record["document"]["approvals"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        registry
            .finish_review(
                &prepared,
                &bundle,
                &mut store,
                context(&original, at(3), false)
            )
            .is_err()
    );
    assert!(
        registry
            .verified_change(&handoff, &original, at(303))
            .is_err()
    );
    let verified = registry
        .verified_change(&handoff, &original, at(3))
        .unwrap();
    assert_eq!(verified.target, "service:management");
    assert_eq!(
        serde_json::from_str::<Value>(&verified.after).unwrap(),
        json!({"remote_management":false,"port":8443})
    );
    assert_eq!(sha256(verified.undo.as_bytes()), original_digest);
    fs::write(&artifact_path, b"changed after replay").unwrap();
    assert!(
        registry
            .verified_change(&handoff, &original, at(3))
            .is_err()
    );

    assert_eq!(fs::read_to_string(original_path).unwrap(), original);
    assert_eq!(fs::read(&fixture.export).unwrap(), estate_before);
    assert!(
        store
            .records()
            .iter()
            .any(|record| record.value()["event"] == "rejected")
    );
    assert!(
        store
            .records()
            .iter()
            .all(|record| record.value()["event"] != "carried_out")
    );
}
