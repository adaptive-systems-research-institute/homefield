use std::process::{Command, Stdio};

use serde_json::Map;

use super::*;
use crate::actuation::leases::{
    self, EarlyEnd, ExpiryUndo, LeaseTarget, NoticeKind, OnFailure, UndoAttempt,
};

fn minutes(value: i64) -> TimeDelta {
    TimeDelta::minutes(value)
}

fn terms(fixture: &Fixture) -> Value {
    let mut defaults = fixture.input["defaults"].clone();
    defaults["approval"]["low"]["approvers"] = json!([OWNER, BACKUP]);
    defaults
}

fn activate_lease_types(
    ledger: &mut Ledger<'_>,
    signers: &SignerList,
    fixture: &Fixture,
    sign: impl Fn(Value) -> Document,
) {
    for value in std::iter::once(terms(fixture))
        .chain(fixture.input["catalog"].as_array().unwrap().iter().cloned())
    {
        let signed = sign(value);
        ledger
            .transition(
                Transition::Activated {
                    document: signers.authenticate_rules(&signed, None).unwrap(),
                    statement: None,
                },
                now(),
            )
            .unwrap();
    }
}

fn fixture(window: &str, lease: &str, verification: Option<&str>) -> Fixture {
    let mut fixture = Fixture::new();
    let action = &mut fixture.input["catalog"][0];
    action["lease"] = lease.into();
    action["reversibility"]["undo_window"] = window.into();
    let mut undo = action.clone();
    undo["id"] = "unblock_ip".into();
    undo["reversibility"]["undo"] = Value::Null;
    undo["function"] = "restore".into();
    undo["lease"] = "none".into();
    undo["verification"] = json!(verification);
    undo["unverifiable"] = if verification.is_none() {
        "no readback".into()
    } else {
        Value::Null
    };
    fixture.input["catalog"].as_array_mut().unwrap().push(undo);
    fixture
}

fn ledger<'a>(path: &Path, signers: &'a SignerList, fixture: &Fixture) -> Ledger<'a> {
    let mut ledger = Ledger::open(path, signers, key(2)).unwrap();
    activate_lease_types(&mut ledger, signers, fixture, |value| sign(&key(1), value));
    ledger
}

fn allow(ledger: &mut Ledger<'_>, signers: &SignerList, fixture: &Fixture, level: &str) -> String {
    allow_signed(ledger, signers, fixture, level, |value| {
        sign(&key(1), value)
    })
}

fn allow_signed(
    ledger: &mut Ledger<'_>,
    signers: &SignerList,
    fixture: &Fixture,
    level: &str,
    sign: impl Fn(Value) -> Document,
) -> String {
    let mut defaults = terms(fixture);
    for band in ["low", "moderate"] {
        defaults["matrix"][band]["mechanical"] = level.into();
    }
    let at = ledger
        .records()
        .last()
        .map_or_else(now, |record| time(&record.value()["recorded"]).unwrap());
    let policy = fixture.policy_signed::<false>(signers, defaults, None, at, &sign);
    let request = &fixture.input["request"];
    let input = || GateRequest {
        now: at,
        ..fixture.input(&policy, request)
    };
    let first = fixture.decide(ledger, input());
    let record = if level == "A1" {
        let mut fields = approval_fields(&first, "approve");
        fields["decided"] = timestamp(at).into();
        let approval = sign(fields);
        ledger
            .transition(Transition::Answer(&approval), at)
            .unwrap();
        fixture.decide(
            ledger,
            GateRequest {
                asking: Some(decision_hash(&first)),
                ..input()
            },
        )
    } else {
        first
    };
    assert_eq!(record.value()["document"]["outcome"], "allow");
    assert_eq!(record.value()["document"]["autonomy"], level);
    decision_hash(&record).into()
}

fn apply(ledger: &mut Ledger<'_>, allow: &str) -> DateTime<Utc> {
    let executed = now() + minutes(4);
    let mut effect = execution(executed);
    effect.before.insert("rule".into(), json!(0));
    effect.after.insert("rule".into(), json!(1));
    let evidence = ledger
        .record_execution(allow, &ATTRIBUTION, effect, executed)
        .unwrap();
    assert_eq!(
        evidence.value()["state_before"],
        json!({"blocked": false, "rule": 0})
    );
    assert!(evidence.value().get("state_after").is_none());
    executed
}

fn attributes(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

struct Target {
    values: Map<String, Value>,
    unreadable: bool,
    lack_facts: bool,
    failed_write: bool,
    concurrent_edit: bool,
    crash_after_apply: bool,
    calls: usize,
}

impl Target {
    fn applied() -> Self {
        Self {
            values: attributes(json!({"blocked": true, "rule": 1, "comment": "original"})),
            unreadable: false,
            lack_facts: false,
            failed_write: false,
            concurrent_edit: false,
            crash_after_apply: false,
            calls: 0,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Snapshot {
        if self.lack_facts {
            return Snapshot::default();
        }
        let mut asset = Fixture::new().input["estate"][0].clone();
        asset["address"] = "203.0.113.40".into();
        asset["confirmed"] = timestamp(now).into();
        asset["facts"] = json!([{
            "name": "blocked", "value": self.values["blocked"], "source": "source:inventory",
            "confirmed": timestamp(now), "fresh_for": "1h"
        }]);
        Snapshot::new([document(&asset)]).unwrap()
    }
}

impl LeaseTarget for Target {
    fn read(&mut self, _: &str, _: &Map<String, Value>) -> io::Result<Map<String, Value>> {
        if self.unreadable {
            return Err(io::Error::other("target unavailable"));
        }
        Ok(self.values.clone())
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        assert_eq!(undo.action_type, "unblock_ip");
        assert_eq!(undo.target, "ip_address:203.0.113.40");
        assert_eq!(undo.arguments, &json!({"where": "service:ssh-gateway"}));
        if self.concurrent_edit {
            self.values.insert("rule".into(), json!(2));
        }
        if ExpiryState::compare(undo.expected, Some(&self.values)) != ExpiryState::Unchanged {
            return Ok(UndoAttempt::Changed(self.values.clone()));
        }
        self.calls += 1;
        if self.failed_write {
            return Ok(UndoAttempt::Executed(ResultKind::Failed));
        }
        self.values.extend(undo.restore.clone());
        assert!(!self.crash_after_apply, "crash after the undo call");
        Ok(UndoAttempt::Executed(ResultKind::Applied))
    }

    fn observe(&mut self, _: &str, now: DateTime<Utc>) -> io::Result<Snapshot> {
        Ok(self.snapshot(now))
    }
}

#[test]
fn lease_and_window_start_at_execution_after_approval_or_automatic_allow() {
    for (level, window, delay) in [
        ("A1", "15m", 0),
        ("A2", "30m", 0),
        ("A3", "45m", 15),
        ("A3", "15m", 0),
    ] {
        let dir = directory();
        let signers = signers();
        let fixture = fixture(window, "1h", Some("!resource.blocked"));
        let mut ledger = ledger(dir.path(), &signers, &fixture);
        let allow = allow(&mut ledger, &signers, &fixture, level);
        assert!(ledger.lease_notices(now()).unwrap().is_empty());
        let executed = apply(&mut ledger, &allow);
        assert_eq!(
            ledger.lease_status(&allow).unwrap().lease_until,
            Some(executed + minutes(60))
        );
        assert_eq!(
            ledger.lease_status(&allow).unwrap().on_adf_failure,
            Some(OnFailure::Hold)
        );
        let prompt = executed + minutes(delay);
        assert!(
            ledger
                .lease_notices(prompt - TimeDelta::seconds(1))
                .unwrap()
                .is_empty()
        );
        let notices = ledger.lease_notices(prompt).unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].kind, NoticeKind::ConfirmOrUndo);
        assert_eq!(notices[0].approvers, [OWNER, BACKUP]);
        assert_eq!(notices[0].decision, allow);
        assert_eq!(
            notices[0].undo_window_until,
            Some(add_duration_for_test(executed, window))
        );
    }
}

fn add_duration_for_test(start: DateTime<Utc>, window: &str) -> DateTime<Utc> {
    start + minutes(window.strip_suffix('m').unwrap().parse().unwrap())
}

#[test]
fn confirmed_extended_and_intervening_ends_have_independent_evidence() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("15m", "10m", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let confirmed = allow(&mut ledger, &signers, &fixture, "A3");
    let executed = apply(&mut ledger, &confirmed);
    let event = ledger.confirm_lease(&confirmed, OWNER, executed).unwrap();
    assert_eq!(event.value()["decision"], confirmed);
    assert_eq!(event.value()["by"], OWNER);
    assert!(event.value()["lease_until"].is_null());

    let extended = allow(&mut ledger, &signers, &fixture, "A3");
    apply(&mut ledger, &extended);
    let event = ledger
        .extend_lease(&extended, BACKUP, "20m", executed)
        .unwrap();
    assert_eq!(event.value()["decision"], extended);
    assert_eq!(event.value()["by"], BACKUP);
    assert_eq!(
        event.value()["lease_until"],
        timestamp(executed + minutes(30))
    );
    assert!(ledger.extend_lease(&extended, OWNER, "", executed).is_err());
    assert!(
        ledger
            .confirm_lease(&extended, OWNER, executed + minutes(30))
            .is_err()
    );

    let mut adapter = Target::applied();
    assert!(
        leases::reconcile(
            &mut ledger,
            &mut adapter,
            &fixture.schema,
            executed + minutes(10)
        )
        .unwrap()
        .ends
        .is_empty()
    );
    let sweep = leases::reconcile(
        &mut ledger,
        &mut adapter,
        &fixture.schema,
        executed + minutes(30),
    )
    .unwrap();
    assert_eq!(sweep.ends.len(), 1);
    assert_eq!(sweep.ends[0].value()["decision"], extended);
    assert_eq!(sweep.ends[0].value()["result"], "applied");
    assert_eq!(sweep.ends[0].value()["verified"], true);
    assert_eq!(adapter.calls, 1);
    assert!(ledger.lease_status(&confirmed).unwrap().in_force);
    assert!(!ledger.lease_status(&extended).unwrap().in_force);
}

#[test]
fn finite_undo_window_can_be_confirmed_without_a_lease() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("15m", "none", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let allowed = allow(&mut ledger, &signers, &fixture, "A3");
    let executed = apply(&mut ledger, &allowed);
    let notices = ledger.lease_notices(executed).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].decision, allowed);
    assert_eq!(notices[0].kind, NoticeKind::ConfirmOrUndo);
    assert!(
        ledger
            .extend_lease(&allowed, OWNER, "20m", executed)
            .is_err()
    );
    assert!(
        ledger
            .confirm_lease(&allowed, OWNER, executed - TimeDelta::seconds(1))
            .is_err()
    );

    let event = ledger.confirm_lease(&allowed, OWNER, executed).unwrap();
    assert_eq!(event.value()["event"], "confirmed");
    assert_eq!(event.value()["decision"], allowed);
    assert_eq!(event.value()["by"], OWNER);
    assert!(event.value()["lease_until"].is_null());
    drop(ledger);

    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let status = ledger.lease_status(&allowed).unwrap();
    assert!(status.in_force);
    assert!(status.lease_until.is_none());
    assert_eq!(status.undo_window_until, Some(executed + minutes(15)));
    assert!(ledger.lease_notices(executed).unwrap().is_empty());
    assert!(ledger.confirm_lease(&allowed, OWNER, executed).is_err());
    let mut adapter = Target::applied();
    assert!(
        leases::reconcile(
            &mut ledger,
            &mut adapter,
            &fixture.schema,
            executed + minutes(16)
        )
        .unwrap()
        .ends
        .is_empty()
    );
    assert_eq!(adapter.calls, 0);
}

#[test]
fn no_lease_persists_until_a_person_or_verified_condition_ends_it() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("none", "none", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let human = allow(&mut ledger, &signers, &fixture, "A3");
    let executed = apply(&mut ledger, &human);
    let condition = allow(&mut ledger, &signers, &fixture, "A3");
    apply(&mut ledger, &condition);

    let mut adapter = Target::applied();
    let later = executed + minutes(200);
    assert!(
        leases::reconcile(&mut ledger, &mut adapter, &fixture.schema, later)
            .unwrap()
            .ends
            .is_empty()
    );
    assert!(ledger.lease_status(&human).unwrap().in_force);
    assert!(ledger.lease_status(&human).unwrap().lease_until.is_none());
    assert!(
        ledger
            .record_early_end(
                &condition,
                UndoBy::Condition,
                &fixture.schema,
                EarlyEnd {
                    result: ResultKind::Applied,
                    executed_at: later,
                    recorded_at: later,
                    observed: Some(&adapter.snapshot(later)),
                },
            )
            .is_err()
    );
    adapter.values.insert("blocked".into(), json!(false));
    let observed = adapter.snapshot(later);
    let evidence = || EarlyEnd {
        result: ResultKind::Applied,
        executed_at: later,
        recorded_at: later,
        observed: Some(&observed),
    };
    let event = ledger
        .record_early_end(&human, UndoBy::Person(OWNER), &fixture.schema, evidence())
        .unwrap();
    assert_eq!(event.value()["decision"], human);
    assert_eq!(event.value()["by"], OWNER);
    assert!(event.value()["undo_decision"].is_null());
    assert_eq!(event.value()["verified"], true);
    assert!(!ledger.lease_status(&human).unwrap().in_force);
    let ended = ledger
        .record_early_end(&condition, UndoBy::Condition, &fixture.schema, evidence())
        .unwrap();
    assert_eq!(ended.value()["decision"], condition);
    assert!(ended.value()["by"].is_null());
    assert!(ended.value()["undo_decision"].is_null());
    assert_eq!(ended.value()["verified"], true);
    assert!(!ledger.lease_status(&condition).unwrap().in_force);
}

fn pause(ledger: &mut Ledger<'_>, now: DateTime<Utc>) {
    let restriction = document(&json!({
        "kind": "restriction", "spec": "adf/0.1", "id": "pause-lease-fixture",
        "restricts": {"pause_switch": true}, "set_by": OWNER, "set": timestamp(now)
    }));
    ledger
        .transition(Transition::Restricted(&restriction), now)
        .unwrap();
}

#[test]
fn expiry_with_pause_and_overdue_restart_uses_original_allow_without_counting() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("5m", "10m", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let original = allow(&mut ledger, &signers, &fixture, "A3");
    let executed = apply(&mut ledger, &original);
    pause(&mut ledger, executed);
    let prior = ledger.records().len();
    let expiry = executed + minutes(11);
    assert_eq!(
        ledger.history.hourly_count("block_ip", expiry, None),
        Some(1)
    );
    assert_eq!(
        ledger.history.hourly_count("unblock_ip", expiry, None),
        Some(0)
    );
    drop(ledger);
    let mut adapter = Target::applied();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let sweep = leases::reconcile(&mut ledger, &mut adapter, &fixture.schema, expiry).unwrap();
    assert_eq!(sweep.ends.len(), 1);
    let end = sweep.ends[0].value();
    assert_eq!(end["decision"], original);
    assert_eq!(end["result"], "applied");
    assert_eq!(end["verified"], true);
    assert!(!ledger.lease_status(&original).unwrap().in_force);
    assert_eq!(adapter.calls, 1);
    assert_eq!(ledger.records().len(), prior + 1);
    assert_eq!(
        ledger.history.hourly_count("block_ip", expiry, None),
        Some(1)
    );
    assert_eq!(
        ledger.history.hourly_count("unblock_ip", expiry, None),
        Some(0)
    );
    assert_eq!(ledger.unresolved().count(), 0);
    drop(ledger);
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    assert!(
        leases::reconcile(&mut ledger, &mut adapter, &fixture.schema, expiry)
            .unwrap()
            .ends
            .is_empty()
    );
    assert_eq!(adapter.calls, 1);
}

#[test]
fn requested_undo_is_a_separately_graded_execution() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("none", "10m", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let original = allow(&mut ledger, &signers, &fixture, "A3");
    let at = apply(&mut ledger, &original) + TimeDelta::seconds(1);
    let mut request = fixture.input["request"].clone();
    request["action_type"] = "unblock_ip".into();
    let policy = fixture.policy::<false>(&signers, false, at);
    let mut input = fixture.input(&policy, &request);
    input.now = at;
    let prior = ledger.records().len();
    assert_eq!(ledger.history.hourly_count("unblock_ip", at, None), Some(0));
    let undo = fixture.decide(&mut ledger, input);
    assert_eq!(undo.value()["document"]["outcome"], "allow");
    assert_eq!(undo.value()["document"]["action_type"], "unblock_ip");
    assert_eq!(ledger.unresolved().count(), 1);
    assert_eq!(ledger.history.hourly_count("unblock_ip", at, None), Some(1));
    let deadline = time(&undo.value()["document"]["valid_until"]).unwrap();
    let executed = deadline - TimeDelta::seconds(1);
    let recorded = executed + minutes(1);
    let mut target = Target::applied();
    target.values.insert("blocked".into(), json!(false));
    let observed = target.snapshot(recorded);
    let evidence = |executed_at, recorded_at| EarlyEnd {
        result: ResultKind::Applied,
        executed_at,
        recorded_at,
        observed: Some(&observed),
    };
    let by = UndoBy::Decision(decision_hash(&undo));
    for invalid in [
        evidence(at - TimeDelta::seconds(1), recorded),
        evidence(deadline, recorded),
        evidence(executed, executed - TimeDelta::seconds(1)),
    ] {
        assert!(
            ledger
                .record_early_end(&original, by, &fixture.schema, invalid)
                .is_err()
        );
    }
    assert_eq!(ledger.records().len(), prior + 1);
    assert!(ledger.lease_status(&original).unwrap().in_force);
    let end = ledger
        .record_early_end(&original, by, &fixture.schema, evidence(executed, recorded))
        .unwrap();
    assert_eq!(end.value()["event"], "undone");
    assert_eq!(end.value()["recorded"], timestamp(executed));
    assert_eq!(end.value()["decision"], original);
    assert_eq!(end.value()["undo_decision"], decision_hash(&undo));
    assert_eq!(end.value()["verified"], true);
    assert!(end.value()["by"].is_null());
    assert_eq!(ledger.unresolved().count(), 0);
    assert_eq!(ledger.records().len(), prior + 2);
    assert_eq!(
        ledger.history.hourly_count("block_ip", recorded, None),
        Some(1)
    );
    assert_eq!(
        ledger.history.hourly_count("unblock_ip", recorded, None),
        Some(1)
    );
    assert_eq!(
        ledger
            .history
            .hourly_count("unblock_ip", executed + minutes(60), None),
        Some(0)
    );
    assert_eq!(target.calls, 0);
    assert!(
        leases::reconcile(&mut ledger, &mut target, &fixture.schema, at + minutes(10))
            .unwrap()
            .ends
            .is_empty()
    );
}

#[test]
fn expiry_compares_only_changed_attributes_and_verifies_the_inverse() {
    for scenario in [
        "same write",
        "restored",
        "unrelated",
        "human",
        "service",
        "concurrent",
        "unreadable",
        "partial read",
        "failed",
        "false",
        "reason",
        "missing fact",
    ] {
        let dir = directory();
        let signers = signers();
        let condition = match scenario {
            "false" => Some("resource.blocked"),
            "reason" => None,
            _ => Some("!resource.blocked"),
        };
        let fixture = fixture("none", "10m", condition);
        let mut ledger = ledger(dir.path(), &signers, &fixture);
        let original = allow(&mut ledger, &signers, &fixture, "A3");
        let expires = apply(&mut ledger, &original) + minutes(10);
        let mut target = Target::applied();
        match scenario {
            "same write" => {
                target.values.insert("rule".into(), json!(1));
            }
            "restored" => {
                target.values.insert("rule".into(), json!(2));
                target.values.insert("rule".into(), json!(1));
            }
            "unrelated" => {
                target.values.insert("comment".into(), json!("updated"));
            }
            "human" => {
                target.values.insert("rule".into(), json!(2));
            }
            "service" => {
                target.values.insert("rule".into(), json!(3));
            }
            "concurrent" => target.concurrent_edit = true,
            "unreadable" => target.unreadable = true,
            "partial read" => {
                target.values.remove("rule");
            }
            "failed" => target.failed_write = true,
            "missing fact" => target.lack_facts = true,
            _ => {}
        }
        let (result, verified, calls, in_force) = match scenario {
            "human" | "service" | "concurrent" => ("left", json!(true), 0, false),
            "unreadable" | "partial read" => ("failed", json!("unverifiable"), 0, true),
            "failed" => ("failed", json!(false), 1, true),
            "false" => ("applied", json!(false), 1, true),
            "reason" | "missing fact" => ("applied", json!("unverifiable"), 1, true),
            _ => ("applied", json!(true), 1, false),
        };
        let sweep = leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).unwrap();
        assert_eq!(sweep.ends.len(), 1, "{scenario}");
        let end = sweep.ends[0].value();
        assert_eq!(end["decision"], original);
        assert_eq!(end["result"], result, "{scenario}");
        assert_eq!(end["verified"], verified, "{scenario}");
        assert_eq!(target.calls, calls, "{scenario}");
        assert_eq!(
            ledger.lease_status(&original).unwrap().in_force,
            in_force,
            "{scenario}"
        );
        if scenario == "unrelated" {
            assert_eq!(target.values["comment"], "updated");
            assert_eq!(target.values["rule"], 0);
        }
        if scenario == "concurrent" {
            assert_eq!(target.values["rule"], 2);
            assert_eq!(target.values["blocked"], true);
        }
        drop(ledger);
        let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
        let restarted =
            leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).unwrap();
        assert!(restarted.ends.is_empty(), "{scenario}");
        assert_eq!(target.calls, calls, "{scenario}");
        assert_eq!(
            ledger.lease_status(&original).unwrap().in_force,
            in_force,
            "{scenario}"
        );
        assert_eq!(restarted.notices, sweep.notices, "{scenario}");
        assert_eq!(sweep.notices.len(), usize::from(in_force), "{scenario}");
        if let Some(notice) = sweep.notices.first() {
            assert_eq!(notice.kind, NoticeKind::EndNeedsAttention);
            assert_eq!(notice.approvers, [OWNER, BACKUP]);
        }
    }
}

#[test]
fn interrupted_expiry_never_repeats_an_uncertain_undo() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("none", "10m", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let allow = allow(&mut ledger, &signers, &fixture, "A3");
    let expires = apply(&mut ledger, &allow) + minutes(10);
    let mut target = Target::applied();
    target.crash_after_apply = true;
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).unwrap()
    }));
    assert!(crashed.is_err());
    drop(ledger);
    assert_eq!(target.calls, 1);
    assert_eq!(target.values["blocked"], false);
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let sweep = leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).unwrap();
    assert_eq!(sweep.ends.len(), 1);
    assert_eq!(sweep.ends[0].value()["result"], "failed");
    assert_eq!(sweep.ends[0].value()["verified"], "unverifiable");
    assert!(ledger.lease_status(&allow).unwrap().in_force);
    assert_eq!(sweep.notices.len(), 1);
    assert_eq!(target.calls, 1);
}

#[test]
fn externally_approved_action_prompts_at_execution() {
    let dir = directory();
    let key_dir = directory();
    let owner = key_dir.path().join("disposable-owner");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&owner)
            .status()
            .unwrap()
            .success()
    );
    let sign = |mut value: Value| {
        use std::io::Write;
        let mut process = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "adf", "-f"])
            .arg(&owner)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        process
            .stdin
            .take()
            .unwrap()
            .write_all(canonical_document(&value).unwrap().as_bytes())
            .unwrap();
        let output = process.wait_with_output().unwrap();
        assert!(output.status.success());
        let signature = String::from_utf8(output.stdout).unwrap();
        if value["kind"] == "approval" {
            value["signature"] = signature.into();
        } else {
            value["signatures"] = json!([{"signer": OWNER, "signature": signature}]);
        }
        document(&value)
    };
    let mut signer_list = signer_document().into_value();
    signer_list["people"][0]["key"] = fs::read_to_string(owner.with_extension("pub"))
        .unwrap()
        .trim()
        .into();
    let signers = SignerList::verify_first(&sign(signer_list), OWNER, &public_key(2)).unwrap();
    let fixture = fixture("15m", "10m", Some("!resource.blocked"));
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    activate_lease_types(&mut ledger, &signers, &fixture, sign);
    let allow = allow_signed(&mut ledger, &signers, &fixture, "A1", sign);
    let executed = apply(&mut ledger, &allow);
    let notices = ledger.lease_notices(executed).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].decision, allow);
    assert_eq!(notices[0].kind, NoticeKind::ConfirmOrUndo);
    assert_eq!(notices[0].undo_window_until, Some(executed + minutes(15)));
}

#[test]
fn saved_expiry_result_is_committed_after_an_evidence_write_failure() {
    let dir = directory();
    let signers = signers();
    let fixture = fixture("none", "10m", Some("!resource.blocked"));
    let mut ledger = ledger(dir.path(), &signers, &fixture);
    let allow = allow(&mut ledger, &signers, &fixture, "A3");
    let expires = apply(&mut ledger, &allow) + minutes(10);
    let mut target = Target::applied();
    ledger.storage.fail_at = Some(Fault::Write);
    assert!(leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).is_err());
    assert_eq!(target.calls, 1);
    drop(ledger);

    target.unreadable = true;
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let sweep = leases::reconcile(&mut ledger, &mut target, &fixture.schema, expires).unwrap();
    assert_eq!(sweep.ends.len(), 1);
    assert_eq!(sweep.ends[0].value()["result"], "applied");
    assert_eq!(sweep.ends[0].value()["verified"], true);
    assert_eq!(target.calls, 1);
    assert!(!ledger.lease_status(&allow).unwrap().in_force);
}
