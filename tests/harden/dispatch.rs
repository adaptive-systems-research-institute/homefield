use std::{
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::*;

const CRASH_CODE: i32 = 73;
const LOCAL_TEST: &str =
    "credential_broker::dispatch::crash_reconciliation_uses_observed_receipts_without_reissuing";
const RANGE_TEST: &str = "credential_broker::dispatch::range_dispatch_atomic";
const PHASES: [&str; 8] = [
    "before_claim",
    "after_claim",
    "after_issuance",
    "before_effect",
    "before_adapter_return",
    "after_adapter_return",
    "before_append",
    "after_append",
];

struct Facts<'a> {
    root: &'a Path,
    phase: &'a str,
    reads: Cell<usize>,
    pause: bool,
    verification: Option<&'a str>,
    rechecks: BTreeMap<String, homefield::catalog::Recheck>,
}

impl<'a> Facts<'a> {
    fn new(root: &'a Path, phase: &'a str) -> Self {
        Self {
            root,
            phase,
            reads: Cell::new(0),
            pause: false,
            verification: None,
            rechecks: BTreeMap::new(),
        }
    }

    fn dispatch<'b>(&'b self, schema: &'b FactSchema) -> Dispatch<'b> {
        Dispatch {
            profile: Profile::Harden,
            schema,
            facts: self,
            attribution: &ATTRIBUTION,
        }
    }
}

impl ExecutionFacts for Facts<'_> {
    fn runtime(&self, _now: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(self.pause),
            hourly_count: None,
            ledger_writable: true,
            rechecks: &self.rechecks,
        }
    }

    fn snapshot(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<Snapshot>, homefield::formats::FormatError> {
        let reads = self.reads.get() + 1;
        self.reads.set(reads);
        if self.phase == "unmapped" {
            return Ok(Some(Snapshot::default()));
        }
        if reads == 1 {
            crash_at(self.phase, "before_claim");
        }
        if reads == 3 {
            crash_at(self.phase, "after_adapter_return");
        }
        if reads >= 3
            && let Some(verification) = self.verification
        {
            let mut asset = serde_yaml_ng::from_str::<Value>(include_str!(
                "../../examples/properties/passing.yaml"
            ))
            .unwrap()["assets"][0]
                .clone();
            asset["confirmed"] = json!(now.to_rfc3339_opts(SecondsFormat::Secs, true));
            match verification {
                "absent" => asset["facts"] = json!([]),
                "stale" => (),
                value => {
                    asset["facts"][0]["confirmed"] = asset["confirmed"].clone();
                    asset["facts"][0]["value"] = json!(value == "true");
                }
            }
            return Snapshot::new([parsed(&asset)]).map(Some);
        }
        Ok(EstateStore::open(self.root.join("estate"))
            .unwrap()
            .snapshot_at(now)
            .unwrap()
            .map(|(_, snapshot)| snapshot))
    }
}

struct FileEstate<'a> {
    root: &'a Path,
    phase: &'a str,
}

impl FileEstate<'_> {
    fn state_path(&self) -> PathBuf {
        self.root.join("dispatch-estate.json")
    }

    fn read(&self) -> io::Result<Value> {
        match fs::read(self.state_path()) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(json!({
                "attributes":{"management_internet_reachable":true,"unchanged":7},
                "receipts":{},
            })),
            Err(error) => Err(error),
        }
    }

    fn publish(&self, state: &Value) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(self.root)?;
        serde_json::to_writer(&mut pending, state)?;
        pending.as_file().sync_all()?;
        pending.persist(self.state_path())?;
        fs::File::open(self.root)?.sync_all()
    }
}

impl LocalEstate for FileEstate<'_> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        operation.adapter == ADAPTER
            && matches!(operation.action_type, ACTION | "restore_configuration")
            && operation.target == PRIMARY
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        crash_at(self.phase, "before_effect");
        let mut state = self.read()?;
        if !state["receipts"][attempt.decision].is_null() {
            return Err(io::Error::other("duplicate synthetic effect"));
        }
        let before = state["attributes"].clone();
        let mut after = before.clone();
        after["management_internet_reachable"] = json!(attempt.operation.action_type != ACTION);
        state["receipts"][attempt.decision] =
            json!({"at":attempt.at,"before":before,"after":after});
        state["attributes"] = after;
        self.publish(&state)?;
        self.recover(attempt)?
            .ok_or_else(|| io::Error::other("missing receipt"))
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        let state = self.read()?;
        let receipt = &state["receipts"][attempt.decision];
        if receipt.is_null() {
            return Ok(None);
        }
        Ok(Some(Effect {
            at: receipt["at"].as_str().unwrap().parse().unwrap(),
            result: ResultKind::Applied,
            before: receipt["before"].as_object().unwrap().clone(),
            after: receipt["after"].as_object().unwrap().clone(),
        }))
    }
}

struct CountingAdapter<'a, const UNDO: bool> {
    phase: &'a str,
    calls: usize,
}

impl<const UNDO: bool> Adapter for CountingAdapter<'_, UNDO> {
    const ID: &'static str = ADAPTER;
    const ACTION_TYPE: &'static str = if UNDO {
        "restore_configuration"
    } else {
        ACTION
    };

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        self.calls += 1;
        crash_at(self.phase, "after_issuance");
        capability.apply(operation)?;
        assert_eq!(capability.apply(operation), Err(ActuationError::Inactive));
        crash_at(self.phase, "before_adapter_return");
        Ok(())
    }
}

type Repair<'a> = CountingAdapter<'a, false>;
type Undo<'a> = CountingAdapter<'a, true>;

fn crash_at(phase: &str, here: &str) {
    if phase == here {
        std::process::exit(CRASH_CODE);
    }
}

fn issuer<'a>(root: &'a Path, phase: &'a str, now: DateTime<Utc>) -> LocalIssuer<FileEstate<'a>> {
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(root.join("ledger.pub")).unwrap()).unwrap();
    let clock_reads = AtomicUsize::new(0);
    LocalIssuer::new(key, FileEstate { root, phase }, {
        let exit_before_issue = phase == "after_claim";
        move || {
            if exit_before_issue && clock_reads.fetch_add(1, Ordering::Relaxed) == 1 {
                std::process::exit(CRASH_CODE);
            }
            now
        }
    })
}

fn open_at(root: &Path) -> AuthorityStore {
    let key =
        LedgerKey::from_openssh(&fs::read_to_string(root.join("ledger.pub")).unwrap()).unwrap();
    AuthorityStore::open(
        root,
        "person:owner",
        ["component:local-owner-cli".into()],
        &key,
        ssh_key::PrivateKey::read_openssh_file(root.join("ledger")).unwrap(),
    )
    .unwrap()
}

fn prepared(fixture: &Fixture) -> (Decisions<'_>, DateTime<Utc>) {
    success(fixture.install(&fixture.owner));
    harden_preparation::activate(fixture);
    decisions_for(fixture)
}

fn decisions_for(fixture: &Fixture) -> (Decisions<'_>, DateTime<Utc>) {
    let now = DateTime::from_timestamp(wall_time().timestamp(), 0).unwrap();
    let mut request = documents(&fixture.request);
    request["action_type"] = json!(ACTION);
    let snapshot = EstateStore::open(fixture.root.join("estate"))
        .unwrap()
        .snapshot_at(now)
        .unwrap()
        .unwrap()
        .1;
    (
        Decisions {
            fixture,
            schema: fact_schema().unwrap(),
            snapshot,
            request,
            rechecks: BTreeMap::new(),
        },
        now,
    )
}

fn request<'a>(allow: &'a Document, undo_of: Option<&'a str>) -> Request<'a> {
    Request {
        allow: hash(allow),
        target: PRIMARY,
        undo_of,
    }
}

fn dispatch_crash_child(fixture: &Path) -> ! {
    let state: Value = serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
    let root = Path::new(state["root"].as_str().unwrap());
    let phase = state["phase"].as_str().unwrap();
    let now = state["now"].as_str().unwrap().parse().unwrap();
    let mut store = open_at(root);
    let facts = Facts::new(root, phase);
    let issuer = issuer(root, phase, now);
    let mut adapter = Repair { phase, calls: 0 };
    if phase == "before_append" {
        fs::rename(root.join("evidence/.effects"), root.join("saved-effects")).unwrap();
        fs::write(root.join("evidence/.effects"), "block lifecycle evidence").unwrap();
    }
    let result = facts.dispatch(&fact_schema().unwrap()).execute(
        &mut store,
        &issuer,
        Request {
            allow: state["allow"].as_str().unwrap(),
            target: PRIMARY,
            undo_of: None,
        },
        &mut adapter,
    );
    if phase == "before_append" {
        assert_eq!(result.unwrap_err(), ActuationError::Unavailable);
        std::process::exit(CRASH_CODE);
    }
    result.unwrap();
    crash_at(phase, "after_append");
    panic!("boundary did not stop the child");
}

#[test]
fn crash_reconciliation_uses_observed_receipts_without_reissuing() {
    crash_reconciliation(LOCAL_TEST, false);
}

fn crash_reconciliation(test: &str, ignored: bool) {
    if let Some(path) = std::env::var_os("HOMEFIELD_DISPATCH_CRASH_FIXTURE") {
        dispatch_crash_child(Path::new(&path));
    }
    // The disconnected guest launches /case by absolute path and its test
    // root has no procfs. Use that path for the child as well.
    let executable = PathBuf::from(std::env::args_os().next().unwrap());
    assert!(executable.is_absolute());
    let fixture = Fixture::new();
    let (decisions, now) = prepared(&fixture);
    let crash_input = fixture.directory.path().join("crash.json");
    let estate = FileEstate {
        root: &fixture.root,
        phase: "",
    };
    for phase in PHASES {
        let mut reset = estate.read().unwrap();
        reset["attributes"]["management_internet_reachable"] = json!(true);
        estate.publish(&reset).unwrap();
        let before = estate.read().unwrap()["attributes"].clone();
        let mut store = open_store(&fixture);
        let allow = decisions.allow(&mut store, PRIMARY, now);
        let asking = store
            .records()
            .iter()
            .rev()
            .find(|record| record.value()["event"] == "approved")
            .unwrap()
            .value()["decision"]
            .as_str()
            .unwrap()
            .to_owned();
        drop(store);
        fs::write(
            &crash_input,
            json!({"root": fixture.root, "allow": hash(&allow), "phase": phase, "now": now})
                .to_string(),
        )
        .unwrap();
        let mut child = Command::new(&executable);
        child.args(["--exact", test, "--nocapture"]);
        if ignored {
            child.arg("--ignored");
        }
        let output = child
            .env("HOMEFIELD_DISPATCH_CRASH_FIXTURE", &crash_input)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(CRASH_CODE),
            "{phase}: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        if phase == "before_append" {
            fs::remove_file(fixture.root.join("evidence/.effects")).unwrap();
            fs::rename(
                fixture.root.join("saved-effects"),
                fixture.root.join("evidence/.effects"),
            )
            .unwrap();
        }
        let mut store = open_store(&fixture);
        let facts = Facts::new(&fixture.root, "");
        let dispatch = facts.dispatch(&decisions.schema);
        let issuer = issuer(&fixture.root, "", now);
        let observed = dispatch
            .reconcile::<_, Repair>(&mut store, &issuer, hash(&allow))
            .unwrap();
        assert_eq!(
            observed.is_some(),
            matches!(
                phase,
                "before_adapter_return" | "after_adapter_return" | "before_append" | "after_append"
            ),
            "{phase}"
        );
        let reused = store.decide(
            &decisions.schema,
            PolicyRequest {
                now,
                request: RequestInput::Decoded(&decisions.request(PRIMARY)),
                runtime: decisions.runtime(),
                asking: Some(&asking),
            },
            &ATTRIBUTION,
            || Ok(Some(&decisions.snapshot)),
            |_| None,
        );
        assert!(reused.is_err(), "{phase}");
        let mut adapter = Repair {
            calls: 0,
            phase: "",
        };
        let retry = dispatch.execute(&mut store, &issuer, request(&allow, None), &mut adapter);
        if phase == "before_claim" {
            assert!(retry.is_ok());
            assert_eq!(adapter.calls, 1);
        } else {
            assert_eq!(retry.unwrap_err(), ActuationError::AlreadyIssued, "{phase}");
            assert_eq!(adapter.calls, 0);
        }
        let effects: Vec<_> = store
            .records()
            .iter()
            .filter(|record| {
                record.value()["event"] == "carried_out"
                    && record.value()["decision"] == hash(&allow)
            })
            .collect();
        assert_eq!(
            effects.len(),
            usize::from(observed.is_some() || phase == "before_claim")
        );
        let after = estate.read().unwrap()["attributes"].clone();
        if let Some(effect) = effects.first() {
            assert_eq!(after["unchanged"], before["unchanged"]);
            assert_eq!(after["management_internet_reachable"], false);
            assert_eq!(
                effect.value()["state_before"],
                json!({
                    "management_internet_reachable": before["management_internet_reachable"],
                })
            );
            assert!(effect.value().get("approvals").is_none());
        } else {
            assert_eq!(before, after);
        }
    }
}

#[test]
#[ignore = "requires a fresh disconnected range admission"]
fn range_dispatch_atomic() {
    crash_reconciliation(RANGE_TEST, true);
}

#[test]
fn verification_uses_the_acting_and_undo_types_and_actual_change() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    harden_preparation::activate_with(&fixture, |id, action| {
        action["residue"] = json!([]);
        if id == ACTION {
            action["lease"] = json!("2h");
            action["reversibility"]["restore"] = json!("exact");
        }
    });
    let (mut decisions, now) = decisions_for(&fixture);
    let mut store = open_store(&fixture);
    let issuer = issuer(&fixture.root, "", now + Duration::seconds(5));
    for (repair_fact, undo_fact, expected) in [
        ("false", "true", json!(true)),
        ("true", "false", json!(false)),
        ("absent", "stale", json!("unverifiable")),
        ("stale", "absent", json!("unverifiable")),
    ] {
        decisions.request["action_type"] = json!(ACTION);
        let allow = decisions.allow(&mut store, PRIMARY, now);
        let mut facts = Facts::new(&fixture.root, "");
        facts.verification = Some(repair_fact);
        let record = facts
            .dispatch(&decisions.schema)
            .execute(
                &mut store,
                &issuer,
                request(&allow, None),
                &mut Repair {
                    phase: "",
                    calls: 0,
                },
            )
            .unwrap();
        assert_eq!(record.value()["verified"], expected);
        assert_eq!(
            record.value()["state_before"],
            json!({"management_internet_reachable":true})
        );
        assert_eq!(
            record.value()["lease_until"],
            json!(
                (now + Duration::hours(2) + Duration::seconds(5))
                    .to_rfc3339_opts(SecondsFormat::Secs, true)
            )
        );

        decisions.request["action_type"] = json!("restore_configuration");
        let undo = decisions.allow(&mut store, PRIMARY, now);
        let mut facts = Facts::new(&fixture.root, "");
        facts.verification = Some(undo_fact);
        let record = facts
            .dispatch(&decisions.schema)
            .execute(
                &mut store,
                &issuer,
                request(&undo, Some(hash(&allow))),
                &mut Undo {
                    phase: "",
                    calls: 0,
                },
            )
            .unwrap();
        assert_eq!(record.value()["verified"], expected);
        assert_eq!(record.value()["event"], "undone");
        assert_eq!(record.value()["decision"], hash(&allow));
        assert_eq!(record.value()["undo_decision"], hash(&undo));
    }
}

#[test]
fn declared_reason_applies_to_execution_and_requested_undo() {
    let fixture = Fixture::new();
    success(fixture.install(&fixture.owner));
    harden_preparation::activate_with(&fixture, |_, action| {
        action["residue"] = json!([]);
        action["verification"] = Value::Null;
        action["unverifiable"] = json!("no independent observation for this type");
    });
    let (mut decisions, now) = decisions_for(&fixture);
    let mut store = open_store(&fixture);
    let issuer = issuer(&fixture.root, "", now);
    let facts = Facts::new(&fixture.root, "");
    let dispatch = facts.dispatch(&decisions.schema);
    let repair = decisions.allow(&mut store, PRIMARY, now);
    let record = dispatch
        .execute(
            &mut store,
            &issuer,
            request(&repair, None),
            &mut Repair {
                phase: "",
                calls: 0,
            },
        )
        .unwrap();
    assert_eq!(record.value()["verified"], "unverifiable");
    decisions.request["action_type"] = json!("restore_configuration");
    let undo = decisions.allow(&mut store, PRIMARY, now);
    let record = dispatch
        .execute(
            &mut store,
            &issuer,
            request(&undo, Some(hash(&repair))),
            &mut Undo {
                phase: "",
                calls: 0,
            },
        )
        .unwrap();
    assert_eq!(record.value()["event"], "undone");
    assert_eq!(record.value()["verified"], "unverifiable");
}

#[test]
fn concurrent_dispatch_consumes_distinct_same_second_allows_at_the_limit() {
    let fixture = Fixture::new();
    let (decisions, now) = prepared(&fixture);
    let store = Mutex::new(open_store(&fixture));
    let action_request = decisions.request(PRIMARY);
    let asks: Vec<_> = std::thread::scope(|scope| {
        let ask = || decisions.decide(&mut store.lock().unwrap(), &action_request, now, None);
        [scope.spawn(ask), scope.spawn(ask)]
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect()
    });
    assert_ne!(hash(&asks[0]), hash(&asks[1]));
    assert_ne!(
        asks[0].value()["document"]["id"],
        asks[1].value()["document"]["id"]
    );
    assert_eq!(
        asks[0].value()["document"]["request_hash"],
        asks[1].value()["document"]["request_hash"]
    );
    let answers: Vec<_> = asks
        .iter()
        .map(|ask| decisions.answer(ask, "approve", now))
        .collect();
    let mut swapped = answers[0].value().clone();
    swapped["decision"] = json!(hash(&asks[1]));
    let mut writer = store.lock().unwrap();
    assert!(writer.answer(&parsed(&swapped), now).is_err());
    let allows: Vec<_> = asks
        .iter()
        .zip(&answers)
        .map(|(ask, answer)| {
            let approved = writer.answer(answer, now).unwrap();
            assert_eq!(approved.value()["decision"], hash(ask));
            let allowed = decisions.decide(&mut writer, &action_request, now, Some(hash(ask)));
            assert_eq!(allowed.value()["document"]["autonomy"], "A1");
            assert_eq!(
                allowed.value()["document"]["approvals"],
                json!([document_hash(answer.value()).unwrap()])
            );
            allowed
        })
        .collect();
    assert_ne!(hash(&allows[0]), hash(&allows[1]));
    assert_ne!(
        allows[0].value()["document"]["id"],
        allows[1].value()["document"]["id"]
    );
    drop(writer);

    let issuer = issuer(&fixture.root, "", now);
    let outcomes: Vec<_> = std::thread::scope(|scope| {
        [&allows[0], &allows[0], &allows[1]]
            .into_iter()
            .map(|allow| {
                let store = &store;
                let issuer = &issuer;
                let root = &fixture.root;
                let schema = &decisions.schema;
                scope.spawn(move || {
                    let facts = Facts::new(root, "");
                    let mut adapter = Repair {
                        phase: "",
                        calls: 0,
                    };
                    let result = facts.dispatch(schema).execute(
                        &mut store.lock().unwrap(),
                        issuer,
                        request(allow, None),
                        &mut adapter,
                    );
                    (result, adapter.calls)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect()
    });
    assert_eq!(outcomes.iter().map(|(_, calls)| calls).sum::<usize>(), 2);
    assert_eq!(
        outcomes
            .iter()
            .filter(|(result, _)| matches!(result, Err(ActuationError::AlreadyIssued)))
            .count(),
        1
    );
    let mut writer = store.lock().unwrap();
    for allow in &allows {
        let matching: Vec<_> = writer
            .records()
            .iter()
            .filter(|record| {
                record.value()["event"] == "carried_out"
                    && record.value()["decision"] == hash(allow)
            })
            .collect();
        assert_eq!(matching.len(), 1);
        assert!(matching[0].value().get("approvals").is_none());
    }
    let next = decisions.decide(&mut writer, &action_request, now, None);
    assert!(
        next.value()["document"]["reasons"]
            .to_string()
            .contains("was 2 before this decision")
    );
}

#[test]
fn refusal_profile_target_pause_and_claim_failure_prevent_handoff() {
    let fixture = Fixture::new();
    let (decisions, now) = prepared(&fixture);
    let mut store = open_store(&fixture);
    let issuer = issuer(&fixture.root, "", now);
    let facts = Facts::new(&fixture.root, "");
    let mut adapter = Repair {
        phase: "",
        calls: 0,
    };
    let ask = decisions.decide(&mut store, &decisions.request(PRIMARY), now, None);
    store
        .answer(&decisions.answer(&ask, "reject", now), now)
        .unwrap();
    assert_eq!(store.records().last().unwrap().value()["event"], "rejected");
    assert_eq!(
        facts
            .dispatch(&decisions.schema)
            .execute(&mut store, &issuer, request(&ask, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );

    let denied = decisions.allow(&mut store, PRIMARY, now);
    let mut map = facts.dispatch(&decisions.schema);
    map.profile = Profile::Map;
    assert_eq!(
        map.execute(&mut store, &issuer, request(&denied, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(
        facts
            .dispatch(&decisions.schema)
            .execute(
                &mut store,
                &issuer,
                Request {
                    target: OTHER,
                    ..request(&denied, None)
                },
                &mut adapter
            )
            .unwrap_err(),
        ActuationError::Unauthorized
    );

    let mut paused = Facts::new(&fixture.root, "");
    paused.pause = true;
    assert_eq!(
        paused
            .dispatch(&decisions.schema)
            .execute(&mut store, &issuer, request(&denied, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );
    assert_eq!(
        store.records().last().unwrap().value()["document"]["outcome"],
        "advise"
    );

    let unmapped = decisions.allow(&mut store, PRIMARY, now);
    let missing = Facts::new(&fixture.root, "unmapped");
    assert_eq!(
        missing
            .dispatch(&decisions.schema)
            .execute(&mut store, &issuer, request(&unmapped, None), &mut adapter)
            .unwrap_err(),
        ActuationError::Unauthorized
    );

    let no_ledger = decisions.allow(&mut store, PRIMARY, now);
    fs::write(
        fixture.root.join("evidence/.pending"),
        "simulate unavailable ledger append",
    )
    .unwrap();
    assert!(
        facts
            .dispatch(&decisions.schema)
            .execute(&mut store, &issuer, request(&no_ledger, None), &mut adapter)
            .is_err()
    );
    assert_eq!(adapter.calls, 0);
}

#[cfg(feature = "l10")]
#[path = "dispatch/tool_pins.rs"]
mod tool_pins;
