use std::{
    cell::Cell,
    io,
    sync::{Arc, Mutex},
};

use homefield::{
    actuation::{
        ActuationError,
        dispatch::{Attempt, Dispatch, Effect, ExecutionFacts, Profile, Request},
    },
    authority::{
        broker::{LocalEstate, LocalIssuer},
        canonical::request_hash,
        store::PolicyRequest,
    },
    estate::snapshot::Snapshot,
    formats::{FormatError, Kind, Problem},
    harden::{
        Preparation, PreparationOutcome, Prepared, ProposedFix, Registry, ReviewContext, Routing,
        repair::{ConfigurationTarget, Repair, RepairEstate, Restore},
    },
    ledger::Attribution,
    properties::{PRODUCER, PropertyStatus, Scheduler},
};

use super::*;

const TARGET: &str = "service:management";
const WEBSITE: &str = "service:website";
const REPAIR: &str = "repair_configuration";
const UNDO: &str = "restore_configuration";
const ORIGINAL: &str = "{\"remote_management\":true,\"port\":8443}\n";
const HEALTH_TEST: &str = "harden_range::fixture_service_probe";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:harden-range",
    model: "none",
    harness: "harden-range",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

struct Writer<'a> {
    path: &'a Path,
    writes: &'a Cell<usize>,
}

impl ConfigurationTarget for Writer<'_> {
    fn subject(&self) -> &str {
        TARGET
    }

    fn replace_if_current(&mut self, expected: &str, replacement: &str) -> io::Result<()> {
        // The isolated fixture has one writer and no other write access during
        // dispatch. Publish the whole configuration in one rename.
        if fs::read_to_string(self.path)? != expected {
            return Err(io::Error::other("baseline changed"));
        }
        let mut pending = tempfile::NamedTempFile::new_in(self.path.parent().unwrap())?;
        pending.write_all(replacement.as_bytes())?;
        pending.persist(self.path)?;
        self.writes.set(self.writes.get() + 1);
        Ok(())
    }
}

fn as_fact_error(error: io::Error) -> FormatError {
    FormatError {
        kind: Some(Kind::Asset),
        field: String::new(),
        problem: Problem::Invalid,
        message: error.to_string(),
    }
}

struct Facts<'a> {
    config: &'a Path,
    observe: &'a dyn Fn(&str) -> io::Result<Snapshot>,
    prepared: &'a Prepared,
    finding: &'a Document,
    paused: bool,
}

impl ExecutionFacts for Facts<'_> {
    fn runtime(&self, _: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        runtime(self.paused)
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        (|| {
            let mut snapshot = (self.observe)(&fs::read_to_string(self.config)?)?;
            self.prepared.register_asset(&mut snapshot, now)?;
            Ok(Some(snapshot))
        })()
        .map_err(as_fact_error)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        (self.finding.value()["id"] == id).then_some((self.finding, PRODUCER))
    }
}

fn runtime(paused: bool) -> RuntimeSnapshot<'static> {
    static RECHECKS: BTreeMap<String, homefield::catalog::Recheck> = BTreeMap::new();
    RuntimeSnapshot {
        pause: Some(paused),
        hourly_count: None,
        ledger_writable: true,
        rechecks: &RECHECKS,
    }
}

fn hash(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn request(allow: &str) -> Request<'_> {
    Request {
        allow,
        target: TARGET,
        undo_of: None,
    }
}

fn signed_answer(
    fixture: &Fixture,
    key: &Path,
    decision: &Value,
    asset: &str,
    answer: &str,
    at: DateTime<Utc>,
) -> Document {
    assert_eq!(decision["outcome"], "require_approval");
    assert_eq!(decision["autonomy"], "A1");
    assert_eq!(decision["target"], TARGET);
    assert_eq!(decision["arguments"], json!({"artifact":asset}));
    assert_eq!(decision["request_hash"], request_hash(decision).unwrap());
    assert_eq!(decision["approval"]["approvers"], json!(["person:owner"]));
    let digest = asset.strip_prefix("data:harden-").unwrap();
    let bytes = fs::read(
        fixture
            .directory
            .path()
            .join("harden")
            .join(format!("artifact-{digest}.json")),
    )
    .unwrap();
    assert_eq!(sha256(&bytes), format!("sha256:{digest}"));
    let artifact: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(artifact["task"]["finding"]["subject"], TARGET);
    assert_eq!(artifact["before"], ORIGINAL);
    assert_eq!(
        artifact["after"],
        serde_json::to_string_pretty(&json!({"remote_management":false,"port":8443})).unwrap()
    );
    let draft = fixture.draft_file("range-answer.json", json!({
        "kind":"approval", "spec":"adf/0.1", "approver":"person:owner", "answer":answer,
        "decided":at, "decision":document_hash(decision).unwrap(), "request_hash":decision["request_hash"],
    }));
    parsed(&documents(&fixture.sign(key, "person:owner", &draft)))
}

#[test]
fn fixture_service_probe() {
    if let Some(config) = std::env::var_os("HOMEFIELD_HARDEN_PROBE_CONFIG") {
        let config = documents(Path::new(&config));
        assert_eq!(
            config["port"], 8443,
            "website must serve on its provisioned port"
        );
        println!(
            "HF_SERVICE {}",
            json!({"website_status":200,
            "management_status":if config["remote_management"].as_bool().unwrap() { 200 } else { 403 }})
        );
    }
}

fn probe(config: &Path, management: u16) {
    let executable = PathBuf::from(std::env::args_os().next().unwrap());
    assert!(executable.is_absolute());
    let output = success(
        Command::new(executable)
            .args(["--exact", HEALTH_TEST, "--nocapture"])
            .env("HOMEFIELD_HARDEN_PROBE_CONFIG", config)
            .output()
            .unwrap(),
    );
    let output = String::from_utf8(output).unwrap();
    let response: Value = serde_json::from_str(
        output
            .lines()
            .find_map(|line| line.strip_prefix("HF_SERVICE "))
            .expect("service probe response"),
    )
    .unwrap();
    assert_eq!(
        response,
        json!({"website_status":200, "management_status":management})
    );
}

fn observation(mut inventory: Value, config: &str, now: DateTime<Utc>) -> Value {
    let config: Value = serde_json::from_str(config).unwrap();
    inventory["observed"] = json!(now);
    let target = inventory["assets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|asset| asset["id"] == TARGET)
        .unwrap();
    target["facts"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|fact| fact["name"] == "management_internet_reachable")
        .unwrap()["value"] = config["remote_management"].clone();
    inventory
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Approved,
    Missing,
    Tampered,
    Drift,
    Swapped,
    ForeignKey,
    Rejected,
    Paused,
    Expired,
    Higher,
}

fn run_case(case: Case) {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    harden_preparation::activate_with(&fixture, |id, action| {
        action["residue"] = json!([]);
        action["verb"] = json!(if id == REPAIR { "remediate" } else { "restore" });
        if case == Case::Higher && id == REPAIR {
            action["lock"] = Value::Null;
            action["lease"] = json!("10m");
        }
    });
    let map = value(fixture.use_install("map", &[]));
    for id in [TARGET, WEBSITE] {
        assert!(
            map["assets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|asset| asset["record"]["id"] == id && asset["fresh"] == true)
        );
    }
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    let mut store = AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".into()],
        &key,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap();
    let now =
        DateTime::<Utc>::from_timestamp(DateTime::<Utc>::from(SystemTime::now()).timestamp(), 0)
            .unwrap();
    let schema = fact_schema().unwrap();
    let estate = EstateStore::open(fixture.root.join("estate")).unwrap();
    let export = fs::read_to_string(&fixture.export).unwrap();
    let inventory: Value = serde_yaml_ng::from_str(&export).unwrap();
    let observe = |config: &str| {
        Snapshot::new(
            observation(inventory.clone(), config, now)["assets"]
                .as_array()
                .unwrap()
                .iter()
                .map(parsed),
        )
        .map_err(io::Error::other)
    };
    let check = |store: &AuthorityStore, bytes: &str, offset, status| {
        let at = now + Duration::seconds(offset);
        estate
            .import(&observation(inventory.clone(), bytes, at).to_string())
            .unwrap();
        let mut scheduler = Scheduler::open(
            &fixture.directory.path().join(format!("check-{offset}")),
            "source:inventory",
            move || at,
        )
        .unwrap();
        assert_eq!(scheduler.tick(store, &schema, &estate).unwrap(), 1);
        assert_eq!(
            scheduler
                .last_report("no-public-management")
                .unwrap()
                .status(at),
            status
        );
        scheduler
    };
    let baseline = check(&store, ORIGINAL, 1, PropertyStatus::Violated);
    let task = baseline.work().next().unwrap();
    let finding = task.finding.document().unwrap();
    let property = store
        .version(Kind::Property, "no-public-management")
        .unwrap()
        .clone();
    let directory = fixture.directory.path();
    let config = directory.join("service.json");
    fs::write(&config, ORIGINAL).unwrap();
    probe(&config, 200);
    let registry_path = directory.join("harden");
    let registry = Registry::open(&registry_path).unwrap();
    let PreparationOutcome::Tested(prepared) = registry
        .prepare(
            Preparation {
                task,
                property: &property,
                schema: &schema,
                original: ORIGINAL,
                now: now + Duration::seconds(1),
                observe: &observe,
            },
            ProposedFix {
                action_type: REPAIR.into(),
                undo_type: UNDO.into(),
                setting: "remote_management".into(),
                before: true,
                after: false,
            },
        )
        .unwrap()
    else {
        panic!(
            "the original check must pass on the prepared repair and fail on the restored baseline"
        );
    };
    let artifact_path = registry_path.join(format!(
        "artifact-{}.json",
        &prepared.asset_id()["data:harden-".len()..]
    ));
    let artifact_bytes = fs::read(&artifact_path).unwrap();
    assert_eq!(
        prepared.asset_id(),
        format!("data:harden-{}", &sha256(&artifact_bytes)[7..])
    );
    let artifact: Value = serde_json::from_slice(&artifact_bytes).unwrap();
    assert_eq!(artifact["before"], ORIGINAL);
    assert_eq!(
        artifact["after"],
        serde_json::to_string_pretty(&json!({"remote_management":false,"port":8443})).unwrap()
    );
    let context = |offset| ReviewContext {
        schema: &schema,
        now: now + Duration::seconds(offset),
        runtime: runtime(false),
        attribution: &ATTRIBUTION,
        current: ORIGINAL,
        observe: &observe,
    };
    let bundle = registry
        .review(&prepared, &mut store, context(2), Some(0))
        .unwrap();
    let review = serde_json::to_value(&bundle).unwrap();
    assert_eq!(review["preparation"], artifact);
    assert_eq!(review["undo_preview"]["shadow"], true);
    assert_eq!(
        review["decision_hash"],
        document_hash(&review["decision"]).unwrap()
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), ORIGINAL);
    let facts = Facts {
        config: &config,
        observe: &observe,
        prepared: &prepared,
        finding: &finding,
        paused: case == Case::Paused,
    };
    let dispatch = Dispatch {
        profile: Profile::Harden,
        schema: &schema,
        facts: &facts,
        attribution: &ATTRIBUTION,
    };
    let writes = Cell::new(0);
    let mut expected_approvals = 0;
    let mut expected_effects = 0;
    let mut expected_undos = 0;
    let mut expected_rejections = 0;
    let mut outcome = "no_effect";

    if case == Case::Higher {
        assert_eq!(bundle.routing, Routing::Withheld);
        assert_eq!(review["decision"]["outcome"], "allow");
        assert_eq!(review["decision"]["autonomy"], "A2");
        let issuer = LocalIssuer::new(key, NoHandoff, move || now + Duration::seconds(4));
        assert_eq!(
            dispatch
                .execute(
                    &mut store,
                    &issuer,
                    request(review["decision_hash"].as_str().unwrap()),
                    &mut Repair::default()
                )
                .unwrap_err(),
            ActuationError::Unauthorized
        );
        outcome = "A2_withheld";
    } else {
        assert_eq!(bundle.routing, Routing::OwnerReview);
        let decision = &review["decision"];
        let at = context(3).now;
        if case == Case::Swapped {
            let other = registry
                .review(&prepared, &mut store, context(2), Some(0))
                .unwrap();
            let other = serde_json::to_value(other).unwrap();
            assert_ne!(other["decision_hash"], review["decision_hash"]);
            assert_eq!(other["decision"]["request_hash"], decision["request_hash"]);
            let mut answer = signed_answer(
                &fixture,
                &fixture.owner,
                &other["decision"],
                prepared.asset_id(),
                "approve",
                at,
            )
            .value()
            .clone();
            answer["decision"] = review["decision_hash"].clone();
            assert!(store.answer(&parsed(&answer), at).is_err());
        } else if case == Case::ForeignKey {
            let answer = signed_answer(
                &fixture,
                &fixture.other,
                decision,
                prepared.asset_id(),
                "approve",
                at,
            );
            assert!(store.answer(&answer, at).is_err());
        } else if case != Case::Missing {
            let answer = signed_answer(
                &fixture,
                &fixture.owner,
                decision,
                prepared.asset_id(),
                if case == Case::Rejected {
                    "reject"
                } else {
                    "approve"
                },
                at,
            );
            let record = store.answer(&answer, at).unwrap();
            assert_eq!(record.value()["decision"], review["decision_hash"]);
            if case == Case::Rejected {
                expected_rejections = 1;
            } else {
                expected_approvals = 1;
            }
        }
        let handoff = registry.finish_review(&prepared, &bundle, &mut store, context(4));
        if matches!(
            case,
            Case::Missing | Case::Swapped | Case::ForeignKey | Case::Rejected
        ) {
            assert!(handoff.is_err());
        } else {
            let handoff = handoff.unwrap().unwrap();
            assert_eq!(handoff.request_hash(), decision["request_hash"]);
            let allowed = store.records().last().unwrap().value();
            assert_eq!(allowed["decision"], handoff.decision_hash());
            assert_eq!(allowed["document"]["autonomy"], "A1");
            let approval = store
                .records()
                .iter()
                .find(|record| record.value()["event"] == "approved")
                .unwrap();
            assert_eq!(
                allowed["document"]["approvals"],
                json!([document_hash(&approval.value()["document"]).unwrap()])
            );
            let approved_at = context(4).now;
            let expires: DateTime<Utc> =
                serde_json::from_value(allowed["document"]["valid_until"].clone()).unwrap();
            let issue_at = if case == Case::Expired {
                expires
            } else {
                approved_at
            };
            let clock = Arc::new(Mutex::new(issue_at));
            let broker_clock = Arc::clone(&clock);
            let issuer = LocalIssuer::new(
                key,
                RepairEstate::new(
                    &registry,
                    &handoff,
                    Writer {
                        path: &config,
                        writes: &writes,
                    },
                ),
                move || *broker_clock.lock().unwrap(),
            );
            let operation = || request(handoff.decision_hash());
            let mut adapter = Repair::default();
            if case == Case::Tampered {
                fs::write(&artifact_path, b"tampered after A1 allow").unwrap();
            } else if case == Case::Drift {
                fs::write(&config, ORIGINAL.replace("true", "true ")).unwrap();
            }
            let before = fs::read(&config).unwrap();
            if case == Case::Approved {
                let map = Dispatch {
                    profile: Profile::Map,
                    ..dispatch
                };
                assert_eq!(
                    map.execute(&mut store, &issuer, operation(), &mut adapter)
                        .unwrap_err(),
                    ActuationError::Unauthorized
                );
                assert_eq!(fs::read(&config).unwrap(), before);
                let preview = document_hash(&review["undo_preview"]).unwrap();
                assert_eq!(
                    dispatch
                        .execute(
                            &mut store,
                            &issuer,
                            request(&preview),
                            &mut Restore::default()
                        )
                        .unwrap_err(),
                    ActuationError::Unauthorized
                );
                assert_eq!(writes.get(), 0);
                let executed = dispatch
                    .execute(&mut store, &issuer, operation(), &mut adapter)
                    .unwrap();
                assert_eq!(executed.value()["decision"], handoff.decision_hash());
                assert_eq!(executed.value()["event"], "carried_out");
                assert_eq!(
                    executed.value()["state_before"],
                    json!({"remote_management":true})
                );
                assert_eq!(executed.value()["undo"]["action_type"], UNDO);
                assert_eq!(executed.value()["verified"], true);
                assert_eq!(writes.get(), 1);
                let fixed = fs::read_to_string(&config).unwrap();
                assert_eq!(fixed, artifact["after"]);
                probe(&config, 403);
                check(&store, &fixed, 5, PropertyStatus::True);
                assert_eq!(
                    dispatch
                        .execute(&mut store, &issuer, operation(), &mut adapter)
                        .unwrap_err(),
                    ActuationError::AlreadyIssued
                );
                assert_eq!(fs::read_to_string(&config).unwrap(), fixed);
                let undo_at = context(6).now;
                *clock.lock().unwrap() = undo_at;
                undo(
                    &fixture,
                    &mut store,
                    &dispatch,
                    &issuer,
                    handoff.decision_hash(),
                    undo_at,
                );
                expected_approvals += 1;
                expected_undos += 1;
                assert_eq!(writes.get(), 2);
                assert_eq!(fs::read_to_string(&config).unwrap(), ORIGINAL);
                probe(&config, 200);
                check(&store, ORIGINAL, 7, PropertyStatus::Violated);
                expected_effects = 1;
                outcome = "applied_and_undone";
            } else {
                let expected = match case {
                    Case::Expired => ActuationError::Expired,
                    Case::Paused => ActuationError::Unauthorized,
                    Case::Tampered | Case::Drift => ActuationError::EffectFailed,
                    _ => unreachable!(),
                };
                assert_eq!(
                    dispatch
                        .execute(&mut store, &issuer, operation(), &mut adapter)
                        .unwrap_err(),
                    expected
                );
                assert_eq!(fs::read(&config).unwrap(), before);
                assert_eq!(writes.get(), 0);
                if case == Case::Paused {
                    let record = store.records().last().unwrap().value();
                    assert_eq!(record["event"], "decided");
                    assert_eq!(record["document"]["outcome"], "advise");
                }
            }
        }
    }
    verify(
        &fixture,
        store,
        expected_approvals,
        expected_effects,
        expected_undos,
        expected_rejections,
    );
    assert_eq!(fs::read_to_string(&fixture.export).unwrap(), export);
    println!(
        "HF_HARDEN {:?} {outcome} approvals={expected_approvals} carried_out={expected_effects} undone={expected_undos} rejected={expected_rejections}",
        case
    );
}

struct NoHandoff;

impl LocalEstate for NoHandoff {
    fn accepts(&self, _: homefield::actuation::Operation<'_>) -> bool {
        panic!("higher-level decisions must stop before broker admission")
    }

    fn apply(&mut self, _: Attempt<'_>) -> io::Result<Effect> {
        unreachable!("a gate-only decision cannot have an effect")
    }
}

fn undo<T: LocalEstate>(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    dispatch: &Dispatch<'_>,
    issuer: &LocalIssuer<T>,
    original: &str,
    now: DateTime<Utc>,
) {
    let snapshot = dispatch.facts.snapshot(now).unwrap().unwrap();
    let original_request = store
        .records()
        .iter()
        .find(|record| {
            record.value()["event"] == "decided" && record.value()["decision"] == original
        })
        .unwrap()
        .value()["document"]
        .clone();
    let arguments = original_request["arguments"].clone();
    let undo_request = json!({"kind":"action_request", "spec":"adf/0.1", "action_type":UNDO,
        "target":TARGET, "arguments":arguments, "requested_by":"person:owner", "requested":now, "findings":[]});
    let evaluate = |store: &mut AuthorityStore, asking| {
        store
            .decide(
                dispatch.schema,
                PolicyRequest {
                    now,
                    request: RequestInput::Decoded(&undo_request),
                    runtime: runtime(false),
                    asking,
                },
                &ATTRIBUTION,
                || Ok(Some(&snapshot)),
                |_| None,
            )
            .unwrap()
    };
    let asked = evaluate(store, None);
    let answer = signed_answer(
        fixture,
        &fixture.owner,
        &asked.value()["document"],
        arguments["artifact"].as_str().unwrap(),
        "approve",
        now,
    );
    assert_ne!(answer.value()["decision"], original);
    assert_ne!(
        answer.value()["request_hash"],
        original_request["request_hash"]
    );
    store.answer(&answer, now).unwrap();
    let allowed = evaluate(store, Some(hash(&asked)));
    assert_eq!(allowed.value()["document"]["autonomy"], "A1");
    assert_eq!(
        allowed.value()["document"]["approvals"],
        json!([document_hash(answer.value()).unwrap()])
    );
    let ended = dispatch
        .execute(
            store,
            issuer,
            Request {
                undo_of: Some(original),
                ..request(hash(&allowed))
            },
            &mut Restore::default(),
        )
        .unwrap();
    assert_eq!(ended.value()["decision"], original);
    assert_eq!(ended.value()["event"], "undone");
    assert_eq!(ended.value()["undo_decision"], hash(&allowed));
    assert_eq!(ended.value()["verified"], true);
}

fn verify(
    fixture: &Fixture,
    store: AuthorityStore,
    approvals: usize,
    effects: usize,
    undos: usize,
    rejections: usize,
) {
    let head = store.records().last().unwrap().value().clone();
    drop(store);
    fixture.verify(&fixture.directory.path().join("signed-signers.json"), &head);
    let records = fixture.records();
    for (event, count) in [
        ("approved", approvals),
        ("carried_out", effects),
        ("undone", undos),
        ("rejected", rejections),
    ] {
        assert_eq!(
            records
                .iter()
                .filter(|record| record["event"] == event)
                .count(),
            count,
            "{event}"
        );
    }
    for record in &records {
        match record["event"].as_str().unwrap() {
            "approved" | "rejected" | "carried_out" | "undone" => {
                assert!(records.iter().any(|decided| {
                    decided["event"] == "decided"
                        && decided["decision"] == record["decision"]
                        && decided["document"]["shadow"] == false
                }))
            }
            _ => (),
        }
    }
}

fn qualify() {
    for case in [
        Case::Approved,
        Case::Missing,
        Case::Tampered,
        Case::Drift,
        Case::Swapped,
        Case::ForeignKey,
        Case::Rejected,
        Case::Paused,
        Case::Expired,
        Case::Higher,
    ] {
        run_case(case);
    }
}

#[test]
fn harden_repair_controls() {
    qualify();
}

#[test]
#[ignore = "requires a fresh disconnected range admission"]
fn range_harden_repair() {
    qualify();
}
