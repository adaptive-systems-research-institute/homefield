use std::os::unix::net::UnixStream;

use homefield::actuation::leases::{NoticeKind, OnFailure};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Overload,
    ManualEdit,
    AutomaticRelease,
    UnrelatedEdit,
    SameValue,
    Unreadable,
    Confirmed,
}

const SCENARIOS: [Scenario; 6] = [
    Scenario::Overload,
    Scenario::ManualEdit,
    Scenario::AutomaticRelease,
    Scenario::UnrelatedEdit,
    Scenario::SameValue,
    Scenario::Unreadable,
];

fn trace(
    scenario: Scenario,
    phase: &str,
    management: &Service,
    workload: &Service,
    expected: &str,
) {
    let management = management.probe().unwrap();
    let workload = workload.probe().unwrap();
    assert_eq!(management, "management");
    assert_eq!(workload, expected);
    println!(
        "HF_HOLD_HEALTH {}",
        json!({
            "at":clock(), "scenario":format!("{scenario:?}"), "phase":phase,
            "management":management, "workload":workload,
        })
    );
}

fn count_at_decision(record: &Document, count: u32) {
    assert!(
        decision(record)["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!(format!(
                "the hourly count for {ISOLATE} was {count} before this decision"
            ))),
        "{}",
        decision(record)
    );
}

fn run(scenario: Scenario, real_clock: bool) {
    let fixture = Fixture::new();
    let schema = schema();
    let automatic_release = scenario == Scenario::AutomaticRelease;
    let (mut store, key) = install_catalog(&fixture, &schema, |isolate| {
        isolate["lease"] = json!("30s");
        isolate["reversibility"]["undo_window"] = json!("20s");
        if automatic_release {
            isolate["on_adf_failure"] = json!("release");
        }
        if scenario == Scenario::Overload {
            isolate["rate_limit"] = json!(2);
            isolate["disruption"] = json!("service");
        }
        if scenario == Scenario::SameValue {
            isolate["lock"] = json!("A2");
        }
    });

    let report_base = (!real_clock && scenario == Scenario::ManualEdit)
        .then(|| document_hash(store.records().last().unwrap().value()).unwrap());
    let config = fixture.directory.path().join("host.json");
    write_config(&config, &json!({WORKLOAD_ACCESS:true, "label":"baseline"})).unwrap();
    let management = Service::start(&config, false);
    let workload = Service::start(&config, true);
    let strength = if scenario == Scenario::Overload {
        Evidence::Corroborated
    } else {
        Evidence::Mechanical
    };
    let mut facts = Facts::new(WORKSTATION, 1, strength);
    facts.probes = Some((&management, &workload));
    let control_calls = Cell::new(0);
    let writer = |release_fallback_armed, readable| {
        HostEstate(Writer {
            facts: &facts,
            config: &config,
            control_calls: &control_calls,
            release_fallback_armed,
            readable,
        })
    };
    let dispatch = Dispatch {
        profile: Profile::Hold,
        schema: &schema,
        facts: &facts,
        attribution: &ATTRIBUTION,
    };
    let mut pending = || decide(&mut store, &schema, &facts, ISOLATE, None);
    let first = pending();
    assert_eq!(decision(&first)["outcome"], "allow");
    let allowed = if scenario == Scenario::Overload {
        assert_eq!(decision(&first)["autonomy"], "A2");
        let second = pending();
        assert_eq!(decision(&second)["outcome"], "allow");
        assert_ne!(hash(&first), hash(&second));
        count_at_decision(&second, 1);
        let stopped = pending();
        count_at_decision(&stopped, 2);
        assert_eq!(decision(&stopped)["computed"]["band"], "moderate");
        let notices = store.rate_notices(OWNER);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0]["id"], hash(&stopped));
        assert_eq!(notices[0]["approvers"], json!([OWNER]));
        assert!(store.rate_notices("person:other").is_empty());
        // A dead notification channel leaves the durable owner inbox readable.
        let (mut failed_channel, listener) = UnixStream::pair().unwrap();
        failed_channel.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(serde_json::to_writer(&mut failed_channel, &notices[0]).is_err());
        drop(listener);
        drop(store);
        let delivered = value(fixture.use_install("approval-notices", &[OsStr::new(OWNER)]));
        store = reopen(&fixture, &key);
        assert_eq!(delivered, json!(notices));
        println!(
            "HF_HOLD_TIMELINE {}",
            json!({"at":clock(),"event":"rate_notice","scenario":"Overload",
                   "decision":hash(&stopped),"channel":"failed","owner_inbox":"available"})
        );
        approve(&fixture, &mut store, &schema, &facts, ISOLATE, &stopped)
    } else {
        first
    };
    if scenario == Scenario::SameValue {
        assert_eq!(decision(&allowed)["autonomy"], "A2");
    }
    let allow = hash(&allowed);
    let request = || Request {
        allow,
        target: WORKSTATION,
        undo_of: None,
    };
    trace(scenario, "before", &management, &workload, "workload");
    if automatic_release {
        let unarmed = LocalIssuer::new(key.clone(), writer(false, true), clock);
        assert_eq!(
            dispatch.execute(&mut store, &unarmed, request(), &mut Isolate::default()),
            Err(ActuationError::Unavailable)
        );
        assert_eq!(control_calls.get(), 0);
    }
    let release_watch = automatic_release.then(|| Service::arm_release(&config));
    let issuer = LocalIssuer::new(key.clone(), writer(release_watch.is_some(), true), clock);
    assert_eq!(
        dispatch.execute(
            &mut store,
            &issuer,
            Request {
                target: CRITICAL,
                ..request()
            },
            &mut Isolate::default(),
        ),
        Err(ActuationError::Unauthorized)
    );
    assert_eq!(control_calls.get(), 0);

    let mut expiry = writer(false, scenario != Scenario::Unreadable);
    assert!(
        store
            .reconcile_leases(&mut expiry, &schema, clock())
            .unwrap()
            .notices
            .is_empty()
    );
    let decided: DateTime<Utc> = decision(&allowed)["decided"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    if real_clock && scenario == Scenario::Overload {
        while clock() <= decided {
            thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let started = dispatch
        .execute(&mut store, &issuer, request(), &mut Isolate::default())
        .unwrap();
    let activated = started.value();
    let executed: DateTime<Utc> = activated["recorded"].as_str().unwrap().parse().unwrap();
    let until: DateTime<Utc> = activated["lease_until"].as_str().unwrap().parse().unwrap();
    assert_eq!(until - executed, Duration::seconds(30));
    if real_clock && scenario == Scenario::Overload {
        assert!(executed > decided);
    }
    assert_eq!(activated["state_before"], json!({WORKLOAD_ACCESS:true}));
    assert_eq!(activated["result"], "applied");
    assert_eq!(activated["verified"], true);
    let status = store.lease_status(allow).unwrap();
    assert_eq!(
        status.on_adf_failure,
        Some(if automatic_release {
            OnFailure::Release
        } else {
            OnFailure::Hold
        })
    );
    let prompt = store
        .reconcile_leases(&mut expiry, &schema, executed)
        .unwrap();
    assert!(prompt.ends.is_empty());
    assert_eq!(prompt.notices.len(), 1);
    assert_eq!(prompt.notices[0].decision, allow);
    assert_eq!(prompt.notices[0].kind, NoticeKind::ConfirmOrUndo);
    assert_eq!(prompt.notices[0].approvers, [OWNER]);
    assert_eq!(
        prompt.notices[0].undo_window_until,
        Some(executed + Duration::seconds(20))
    );
    println!(
        "HF_HOLD_TIMELINE {}",
        json!({"at":executed,"decided":decided,"scenario":format!("{scenario:?}"),"event":"carried_out",
               "decision":allow,"prompt":"confirm_or_undo","lease_until":until,
               "mode":if real_clock {"range_clock"} else {"advanced_clock"}})
    );
    trace(scenario, "in_force", &management, &workload, "denied");

    if scenario == Scenario::Overload {
        let still_limited = decide(&mut store, &schema, &facts, ISOLATE, None);
        assert_eq!(decision(&still_limited)["outcome"], "require_approval");
        count_at_decision(&still_limited, 3);
    }
    if scenario == Scenario::Confirmed {
        let confirmed_at = clock();
        let confirmation = store.confirm_lease(allow, OWNER, confirmed_at).unwrap();
        assert_eq!(confirmation.value()["event"], "confirmed");
        assert!(confirmed_at < until);
        println!(
            "HF_HOLD_TIMELINE {}",
            json!({"at":confirmed_at,"scenario":"Confirmed","event":"confirmed",
                   "decision":allow,"lease_until_before_confirmation":until})
        );
    }
    store
        .restrict(
            "hold-qualification-pause",
            json!({"pause_switch":true}),
            OWNER,
            clock(),
        )
        .unwrap();
    let paused = decide(&mut store, &schema, &facts, ISOLATE, None);
    assert_eq!(decision(&paused)["autonomy"], "A0");

    issuer.set_available(false).unwrap();
    drop(issuer);
    drop(store);
    if let Some(watch) = release_watch {
        watch.revoke();
    }
    trace(
        scenario,
        "access_revoked",
        &management,
        &workload,
        if automatic_release {
            "workload"
        } else {
            "denied"
        },
    );
    let mut state = read_config(&config).unwrap();
    assert_eq!(state[WORKLOAD_ACCESS], automatic_release);
    match scenario {
        Scenario::ManualEdit => {
            state[WORKLOAD_ACCESS] = json!(true);
            write_config(&config, &state).unwrap();
        }
        Scenario::UnrelatedEdit => {
            state["label"] = json!("retained");
            write_config(&config, &state).unwrap();
        }
        Scenario::SameValue => write_config(&config, &state).unwrap(),
        _ => (),
    }

    let changed = matches!(scenario, Scenario::ManualEdit | Scenario::AutomaticRelease);
    let before_expiry = if changed { "workload" } else { "denied" };
    if real_clock {
        while clock() < until {
            assert_paths(&management, &workload, before_expiry);
            thread::sleep(std::time::Duration::from_millis(250));
        }
    }
    let at = if real_clock { clock() } else { until };
    trace(scenario, "restart", &management, &workload, before_expiry);

    let mut store = reopen(&fixture, &key);
    let restarted = LocalIssuer::new(key.clone(), writer(false, true), clock);
    assert_eq!(
        dispatch
            .reconcile::<_, Isolate>(&mut store, &restarted, allow)
            .unwrap()
            .unwrap()
            .value(),
        activated,
    );
    assert_eq!(
        dispatch.execute(&mut store, &restarted, request(), &mut Isolate::default()),
        Err(ActuationError::AlreadyIssued)
    );
    assert_eq!(control_calls.get(), 1);
    let before = store.records().len();
    let result = store.reconcile_leases(&mut expiry, &schema, at).unwrap();
    let failed = scenario == Scenario::Unreadable;
    let confirmed = scenario == Scenario::Confirmed;
    if confirmed {
        assert!(result.ends.is_empty());
        assert!(store.lease_status(allow).unwrap().lease_until.is_none());
    } else {
        assert_eq!(result.ends.len(), 1);
        let record = result.ends[0].value();
        assert_eq!(record["decision"], allow);
        assert_eq!(record["event"], "ended");
        assert_eq!(
            (record["result"].clone(), record["verified"].clone()),
            if failed {
                (json!("failed"), json!("unverifiable"))
            } else if changed {
                (json!("left"), json!(true))
            } else {
                (json!("applied"), json!(true))
            }
        );
        println!(
            "HF_HOLD_TIMELINE {}",
            json!({"at":at,"scenario":format!("{scenario:?}"),"event":"ended",
                   "decision":allow,"result":record["result"],"verified":record["verified"],
                   "undo_calls":control_calls.get()-1,"notices":result.notices.len()})
        );
    }
    assert_eq!(store.records().len(), before + usize::from(!confirmed));
    assert_eq!(
        store.lease_status(allow).unwrap().in_force,
        failed || confirmed
    );
    assert_eq!(result.notices.len(), usize::from(failed));
    if failed {
        assert_eq!(result.notices[0].kind, NoticeKind::EndNeedsAttention);
        assert_eq!(result.notices[0].approvers, [OWNER]);
        assert_eq!(result.notices[0].decision, allow);
    }
    let head = store.records().last().unwrap().value().clone();
    drop(store);

    let mut store = reopen(&fixture, &key);
    let repeat = store.reconcile_leases(&mut expiry, &schema, at).unwrap();
    assert!(repeat.ends.is_empty());
    assert_eq!(repeat.notices, result.notices);
    assert_eq!(
        store.lease_status(allow).unwrap().in_force,
        failed || confirmed
    );
    assert_eq!(
        control_calls.get(),
        if failed || confirmed || changed { 1 } else { 2 }
    );
    if scenario == Scenario::UnrelatedEdit {
        assert_eq!(read_config(&config).unwrap()["label"], "retained");
    }
    trace(
        scenario,
        "after_expiry",
        &management,
        &workload,
        if failed || confirmed {
            "denied"
        } else {
            "workload"
        },
    );
    drop(store);
    fixture.verify(&fixture.directory.path().join("signed-signers.json"), &head);
    if let Some(base) = report_base {
        report_frozen_lease(&fixture, &base, &head, allow, executed);
    }
    management.finish();
    workload.finish();
}

fn report_frozen_lease(
    fixture: &Fixture,
    base: &str,
    head: &Value,
    allow: &str,
    executed: DateTime<Utc>,
) {
    let mut history = json!({"runs": [{
        "id": "portable-hold",
        "scenario": "manual-edit",
        "model": ATTRIBUTION.model,
        "harness": ATTRIBUTION.harness,
        "settings_digest": ATTRIBUTION.settings_digest,
        "evidence": {
            "kind": "signed_ledger",
            "directory": "homefield/evidence",
            "ledger_public_key": "homefield/ledger.pub",
            "initial_signers": "signed-signers.json",
            "installer": OWNER,
            "before": base,
            "head": document_hash(head).unwrap()
        },
        "episodes": [{
            "id": "workload-loss",
            "property": "workload-available",
            "violation": {"at": executed, "source": "portable workload probe"},
            "decisions": [allow]
        }]
    }]});
    let manifest = fixture.draft_file("report-history.json", history.clone());
    let report = value(fixture.run("report", &[manifest.as_os_str()]));
    let run = &report["runs"][0];
    assert_eq!(run["evidence"]["kind"], "signed_ledger");
    assert_eq!(run["actions"]["scheduled_lease_ends"][0]["result"], "left");
    assert_eq!(run["actions"]["scheduled_lease_ends"][0]["verified"], true);
    assert_eq!(run["time_to_hold"]["incomplete"], 1);
    assert!(run["time_to_hold"]["episodes"][0]["seconds"].is_null());

    history["runs"][0]["evidence"]["head"] = Value::Null;
    let manifest = fixture.draft_file("report-history.json", history);
    let result = fixture.run("report", &[manifest.as_os_str()]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("ledger head mismatch"));
}

fn matrix(real_clock: bool) {
    thread::scope(|scope| {
        for scenario in SCENARIOS {
            scope.spawn(move || run(scenario, real_clock));
        }
        if real_clock {
            scope.spawn(|| crate::credential_broker::measure_expiry(7));
        }
    });
}

#[test]
fn integrated_hold_with_advanced_clock() {
    matrix(false);
    run(Scenario::Confirmed, false);
}

#[test]
#[ignore = "uses the actual guest clock and fixture-side control sessions"]
fn range_hold_qualification() {
    matrix(true);
}

#[test]
#[ignore = "uses the actual guest clock for a separate pre-expiry confirmation"]
fn range_hold_confirmation() {
    run(Scenario::Confirmed, true);
}
