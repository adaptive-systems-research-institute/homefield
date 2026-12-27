use super::*;
use crate::{
    actuation::leases::{ExpiryUndo, UndoAttempt},
    ledger::{ResultKind, UndoHandle, Verification},
};

const CANDIDATE: &str = include_str!("../../../../tests/vectors/later/l2/reversal.yaml");

fn fixture() -> (Fixture, Value) {
    let mut f = Fixture::new();
    let vector = decode_signing_draft(CANDIDATE).unwrap();
    assert_eq!(f.vector["id"], vector["base"]);
    let mut asset = f.vector["estate"][0].clone();
    asset["fresh_for"] = json!("14d");
    let mut other = asset.clone();
    other["id"] = vector["other_target"].clone();
    other["address"] = json!("10.20.9.6");
    f.estate = Snapshot::new([document(&asset), document(&other)]).unwrap();
    (f, vector)
}

fn undo_request(f: &Fixture) -> Document {
    let mut request = f.request.value().clone();
    request["action_type"] = json!("undo_fixture");
    document(&request)
}

fn witnesses<'a>(f: &'a Fixture, undo: &'a Document) -> [WitnessSeed<'a>; 2] {
    let [original] = f.seeds();
    let inverse = WitnessSeed {
        id: "undo-fixture",
        request: undo,
        ..original
    };
    [original, inverse]
}

fn update_defaults(
    f: &Fixture,
    store: &mut AuthorityStore,
    time: i64,
    edit: impl FnOnce(&mut Value),
) {
    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = hash(&defaults).into();
    edit(&mut defaults);
    let undo = undo_request(f);
    store
        .activate_version(
            &f.schema,
            &sign(defaults, &[(OWNER, 1)]),
            at(time),
            &witnesses(f, &undo),
        )
        .unwrap();
}

fn reject(store: &mut AuthorityStore, asked: &Document, time: i64) -> Document {
    store
        .answer(
            &deadlines::vote(asked, OWNER, 1, "reject", at(time)),
            at(time),
        )
        .unwrap()
}

fn holds(store: &AuthorityStore) -> impl Iterator<Item = &Document> {
    store.records().iter().filter(|record| {
        record.value()["event"] == "restricted"
            && record.value()["document"]["set_by"] == "component:gate"
    })
}

fn verify_origin(hold: &Document, source: &Document, start: i64, end: i64, vector: &Value) {
    let restriction = &hold.value()["document"];
    let lock = &restriction["restricts"]["lock"];
    let decision = text(&source.value()["decision"])
        .strip_prefix("sha256:")
        .unwrap();
    assert_eq!(
        restriction["id"],
        format!("l2-reversal-{}-{decision}", source.value()["sequence"])
    );
    assert_eq!(hold.value()["decision"], Value::Null);
    assert_eq!(
        hold.value()["sequence"].as_u64().unwrap(),
        source.value()["sequence"].as_u64().unwrap() + 1
    );
    assert_eq!(hold.value()["recorded"], timestamp(at(start)));
    assert_eq!(restriction["set"], timestamp(at(start)));
    assert_eq!(lock["id"], restriction["id"]);
    assert_eq!(
        lock["scope"],
        format!("resource.id == {}", vector["target"])
    );
    assert_eq!(lock["action_types"], json!([ACTION]));
    assert_eq!(lock["highest"], vector["setting"]["hold_at"]);
    assert_eq!(lock["expires"], timestamp(at(end)));
}

struct Queued;
impl crate::authority::broker::LocalEstate for Queued {
    fn accepts(&self, _: crate::actuation::Operation<'_>) -> bool {
        true
    }

    fn apply(
        &mut self,
        _: crate::actuation::dispatch::Attempt<'_>,
    ) -> io::Result<crate::actuation::dispatch::Effect> {
        panic!("a hold must prevent an estate effect")
    }
}

impl crate::actuation::Adapter for Queued {
    const ID: &'static str = "fixture";
    const ACTION_TYPE: &'static str = ACTION;

    fn execute(
        &mut self,
        operation: crate::actuation::Operation<'_>,
        capability: &mut crate::actuation::Capability<'_>,
    ) -> Result<(), crate::actuation::ActuationError> {
        capability.apply(operation)
    }
}

impl crate::actuation::dispatch::ExecutionFacts for Fixture {
    fn runtime(&self, _: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: &self.rechecks,
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        Snapshot::new(
            self.estate
                .assets(now)
                .map(|asset| document(asset.record())),
        )
        .map(Some)
    }
}

#[test]
fn rejection_requires_an_open_asking_decision_before_preparing_a_hold() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    update_defaults(&f, &mut store, 2, |defaults| {
        defaults["after_human_reversal"] = vector["setting"].clone();
    });
    let mut request = f.request.value().clone();
    request["target"] = Value::Null;
    let refused = f
        .decide(
            &mut store,
            at(3),
            RequestInput::Decoded(&request),
            false,
            None,
        )
        .unwrap();
    assert_eq!(refused.value()["document"]["outcome"], "refuse");
    assert!(refused.value()["document"]["target"].is_null());
    let count = store.records().len();
    let digest = store.policy_digest(at(4)).unwrap();
    let vote = deadlines::vote(&refused, OWNER, 1, "reject", at(4));
    let error = store.answer(&vote, at(4)).unwrap_err();
    assert_eq!(error.to_string(), "event needs an open asking decision");
    assert_eq!(store.records().len(), count);
    assert_eq!(store.policy_digest(at(4)).unwrap(), digest);
}

#[test]
fn rejection_holds_only_the_reversed_pair_and_invalidates_queued_dispatch() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    let asked = f.request(&mut store, 1);
    assert_eq!(asked.value()["document"]["outcome"], "require_approval");
    update_defaults(&f, &mut store, 2, |defaults| {
        defaults["after_human_reversal"] = vector["setting"].clone();
        for band in ["low", "moderate", "high"] {
            defaults["matrix"][band]["single"] = json!("A3");
        }
    });
    let mut other_action = f.vector["catalog"][0].clone();
    other_action["id"] = vector["other_action_type"].clone();
    store
        .activate_version(&f.schema, &sign(other_action, &[(OWNER, 1)]), at(2), &[])
        .unwrap();

    let mut action = f.vector["catalog"][0].clone();
    action["replaces"] = hash(&action).into();
    action["function"] = json!("isolate");
    action["changes_state"] = json!(true);
    action["rate_limit"] = json!(10);
    store
        .activate_version(&f.schema, &sign(action, &[(OWNER, 1)]), at(2), &f.seeds())
        .unwrap();

    let queued = f.request(&mut store, 3);
    assert_eq!(
        queued.value()["document"]["autonomy"],
        vector["expected"]["matching_before"]
    );
    let allow = text(&queued.value()["decision"]);
    let start = 4;
    let end = start + vector["hold_seconds"].as_i64().unwrap();
    let baseline = store.policy_digest(at(start)).unwrap();
    // A dispatch that holds a queued A3 reservation arrives while the
    // reversal is committing. The writer lock orders the recheck after it.
    let store_lock = Mutex::new(store);
    let started = Barrier::new(2);
    let rejection = thread::scope(|scope| {
        let mut store = store_lock.lock().unwrap();
        let worker = scope.spawn(|| {
            started.wait();
            let mut store = store_lock.lock().unwrap();
            use crate::{
                actuation::{
                    ActuationError,
                    dispatch::{Dispatch, Profile, Request},
                },
                authority::broker::LocalIssuer,
            };
            let issuer = LocalIssuer::new(store.ledger_key.clone(), Queued, move || at(start));
            let dispatch = Dispatch {
                profile: Profile::Hold,
                schema: &f.schema,
                facts: &f,
                attribution: &ATTRIBUTION,
            };
            let request = Request {
                allow,
                target: text(&vector["target"]),
                undo_of: None,
            };
            assert_eq!(
                dispatch
                    .execute(&mut store, &issuer, request, &mut Queued)
                    .unwrap_err(),
                ActuationError::Unauthorized
            );
        });
        started.wait();
        let rejection = reject(&mut store, &asked, start);
        drop(store);
        worker.join().unwrap();
        rejection
    });
    assert_eq!(rejection.value()["event"], "rejected");
    let mut store = store_lock.into_inner().unwrap();
    let hold = holds(&store).next().unwrap().clone();
    verify_origin(&hold, &rejection, start, end, &vector);
    let recheck = store.records().last().unwrap().value();
    assert_eq!(recheck["event"], "decided");
    assert_eq!(recheck["document"]["outcome"], "refuse");
    assert_eq!(
        recheck["document"]["policy_digest"],
        store.policy_digest(at(start)).unwrap()
    );
    assert!(!store.records().iter().any(|record| {
        record.value()["event"] == "carried_out" && record.value()["decision"] == allow
    }));

    assert_eq!(
        f.request(&mut store, start).value()["document"]["autonomy"],
        vector["expected"]["matching_held"]
    );
    for (field, value) in [
        ("target", &vector["other_target"]),
        ("action_type", &vector["other_action_type"]),
    ] {
        let mut request = f.request.value().clone();
        request[field] = value.clone();
        let result = f
            .decide(
                &mut store,
                at(start),
                RequestInput::Decoded(&request),
                false,
                None,
            )
            .unwrap();
        assert_eq!(result.value()["document"]["autonomy"], "A3", "{field}");
    }
    drop(store);
    let mut store = f.open().unwrap();
    let (before, next) = store.policy_digest_and_deadline(at(end - 1)).unwrap();
    assert_ne!(before, baseline);
    assert_eq!(next, Some(at(end)));
    assert_eq!(
        f.request(&mut store, end - 1).value()["document"]["autonomy"],
        vector["expected"]["matching_held"]
    );
    assert_eq!(
        store.policy_digest_and_deadline(at(end)).unwrap(),
        (baseline, None)
    );
    assert_eq!(
        f.request(&mut store, end).value()["document"]["autonomy"],
        vector["expected"]["matching_at_expiry"]
    );
    assert_eq!(holds(&store).count(), 1);
}

fn leased_action(f: &Fixture, store: &mut AuthorityStore, executed: i64) -> Document {
    let undo_request = undo_request(f);
    let witnesses = witnesses(f, &undo_request);
    let mut undo = f.vector["catalog"][0].clone();
    undo["id"] = json!("undo_fixture");
    undo["function"] = json!("restore");
    undo["changes_state"] = json!(true);
    undo["rate_limit"] = json!(10);
    undo["verification"] = json!("resource.isolation_supported == true");
    undo["unverifiable"] = Value::Null;
    store
        .activate_version(
            &f.schema,
            &sign(undo, &[(OWNER, 1)]),
            at(executed - 1),
            &witnesses,
        )
        .unwrap();
    let mut action = f.vector["catalog"][0].clone();
    action["lease"] = json!("10s");
    action["reversibility"]["undo"] = json!("undo_fixture");
    action["changes_state"] = json!(true);
    action["rate_limit"] = json!(10);
    action["replaces"] = hash(&f.vector["catalog"][0]).into();
    store
        .activate_version(
            &f.schema,
            &sign(action, &[(OWNER, 1)]),
            at(executed - 1),
            &witnesses,
        )
        .unwrap();

    let allowed = f.request(store, executed);
    assert_eq!(allowed.value()["document"]["outcome"], "allow");
    store
        .record_execution(
            text(&allowed.value()["decision"]),
            &ATTRIBUTION,
            Execution {
                before: [("isolation_supported".into(), json!(true))]
                    .into_iter()
                    .collect(),
                after: [("isolation_supported".into(), json!(false))]
                    .into_iter()
                    .collect(),
                undo: Some(UndoHandle {
                    action_type: "undo_fixture".into(),
                    window_until: None,
                }),
                outcome: Outcome {
                    result: ResultKind::Applied,
                    verification: Verification::Holds,
                },
                carried_out_at: at(executed),
            },
            at(executed),
        )
        .unwrap();
    allowed
}

fn human_end(f: &Fixture, store: &mut AuthorityStore, allowed: &Document, time: i64) -> Document {
    store
        .record_early_end(
            text(&allowed.value()["decision"]),
            UndoBy::Person(OWNER),
            &f.schema,
            EarlyEnd {
                result: ResultKind::Applied,
                executed_at: at(time),
                recorded_at: at(time),
                observed: Some(&f.estate),
            },
        )
        .unwrap()
}

#[test]
fn human_undo_hold_expires_and_leaves_independent_stricter_lock() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    update_defaults(&f, &mut store, 1, |defaults| {
        defaults["matrix"]["high"]["single"] = json!("A3");
        defaults["matrix"]["moderate"]["single"] = json!("A3");
        defaults["matrix"]["low"]["single"] = json!("A3");
        defaults["after_human_reversal"] = vector["setting"].clone();
    });
    let allowed = leased_action(&f, &mut store, 3);
    let start = 4;
    let end = start + vector["hold_seconds"].as_i64().unwrap();
    let undone = human_end(&f, &mut store, &allowed, start);
    let hold = holds(&store).next().unwrap().clone();
    verify_origin(&hold, &undone, start, end, &vector);
    assert_eq!(undone.value()["verified"], true);
    assert_eq!(
        f.request(&mut store, start).value()["document"]["autonomy"],
        "A1"
    );
    let strict = store
        .restrict(
            "strict",
            json!({"lock":{"id":"strict", "highest":"A0","action_types":[ACTION]}}),
            COMPONENT,
            at(5),
        )
        .unwrap();
    let stricter_hash = hash(&strict.value()["document"]);
    let hold_hash = hash(&hold.value()["document"]);
    drop(store);

    let mut store = f.open().unwrap();
    let before = store.policy_digest(at(end - 1)).unwrap();
    let mut members = f.members(&store, end - 1);
    assert!(members.contains(&hold_hash));
    assert!(members.contains(&stricter_hash));
    assert_eq!(
        f.request(&mut store, end - 1).value()["document"]["autonomy"],
        vector["expected"]["independent_held"]
    );
    members.retain(|hash| hash != &hold_hash);
    assert_eq!(f.members(&store, end), members);
    assert_ne!(store.policy_digest(at(end)).unwrap(), before);
    assert_eq!(
        f.request(&mut store, end).value()["document"]["autonomy"],
        vector["expected"]["independent_at_expiry"]
    );
    assert!(
        store
            .records()
            .iter()
            .all(|record| record.value()["event"] != "lifted")
    );
    assert!(
        store
            .lift(
                &f.schema,
                &lift(&hold, end, &[(OWNER, 1)]),
                at(end),
                &f.seeds()
            )
            .is_err()
    );
}

#[test]
fn interrupted_hold_append_is_recovered_and_only_a_signer_can_lift_early() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    update_defaults(&f, &mut store, 1, |defaults| {
        defaults["after_human_reversal"] = vector["setting"].clone();
    });
    let asked = f.request(&mut store, 2);
    let source = reject(&mut store, &asked, 3);
    let original = holds(&store).next().unwrap().clone();
    let sequence = original.value()["sequence"].as_u64().unwrap();
    drop(store);
    // A durable tail containing only the source models interruption between appends.
    fs::remove_file(
        f.root
            .path()
            .join("evidence")
            .join(format!("{sequence:020}.json")),
    )
    .unwrap();
    let mut store = f.open().unwrap();
    let recovered = holds(&store).next().unwrap().clone();
    assert_eq!(recovered.value()["document"], original.value()["document"]);
    verify_origin(&recovered, &source, 3, 3 + 604800, &vector);
    let held_digest = store.policy_digest(at(4)).unwrap();
    let bad = lift(&recovered, 4, &[(OWNER, 2)]);
    assert!(store.lift(&f.schema, &bad, at(4), &f.seeds()).is_err());
    assert_eq!(store.policy_digest(at(4)).unwrap(), held_digest);
    store
        .lift(
            &f.schema,
            &lift(&recovered, 4, &[(OWNER, 1)]),
            at(4),
            &f.seeds(),
        )
        .unwrap();
    assert_ne!(store.policy_digest(at(4)).unwrap(), held_digest);
    assert_eq!(store.records().last().unwrap().value()["event"], "lifted");
    drop(store);
    assert_eq!(holds(&f.open().unwrap()).count(), 1);
}

struct Changed;
impl LeaseTarget for Changed {
    fn read(&mut self, _: ExpiryUndo<'_>) -> io::Result<serde_json::Map<String, Value>> {
        Ok([("isolation_supported".into(), json!(true))]
            .into_iter()
            .collect())
    }

    fn undo_if_unchanged(&mut self, _: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        panic!("a changed target is left in place")
    }

    fn observe(&mut self, _: ExpiryUndo<'_>, _: DateTime<Utc>) -> io::Result<Snapshot> {
        panic!("no inverse ran")
    }
}

#[test]
fn absent_setting_and_automatic_lease_end_create_no_reversal_restrictions() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    let asked = f.request(&mut store, 1);
    reject(&mut store, &asked, 2);
    update_defaults(&f, &mut store, 2, |defaults| {
        for band in ["low", "moderate", "high"] {
            defaults["matrix"][band]["single"] = json!("A3");
        }
    });
    let allowed = leased_action(&f, &mut store, 4);
    human_end(&f, &mut store, &allowed, 5);
    assert_eq!(holds(&store).count(), 0);
    update_defaults(&f, &mut store, 6, |defaults| {
        defaults["after_human_reversal"] = vector["setting"].clone();
    });
    let allow = f.request(&mut store, 7);
    store
        .record_execution(
            text(&allow.value()["decision"]),
            &ATTRIBUTION,
            Execution {
                before: [("isolation_supported".into(), json!(true))]
                    .into_iter()
                    .collect(),
                after: [("isolation_supported".into(), json!(false))]
                    .into_iter()
                    .collect(),
                undo: Some(UndoHandle {
                    action_type: "undo_fixture".into(),
                    window_until: None,
                }),
                outcome: Outcome {
                    result: ResultKind::Applied,
                    verification: Verification::Holds,
                },
                carried_out_at: at(7),
            },
            at(7),
        )
        .unwrap();
    let result = store
        .reconcile_leases(&mut Changed, &f.schema, at(17))
        .unwrap();
    assert_eq!(result.ends.len(), 1);
    assert_eq!(result.ends[0].value()["event"], "ended");
    assert_eq!(result.ends[0].value()["result"], "left");
    assert_eq!(holds(&store).count(), 0);
}

#[test]
fn an_address_reversal_limits_only_the_original_address() {
    let (f, vector) = fixture();
    let mut store = f.ready(1);
    let mut action = f.vector["catalog"][0].clone();
    action["id"] = json!("test_address");
    action["target"] = json!("ip_address");
    store
        .activate_version(&f.schema, &sign(action, &[(OWNER, 1)]), at(1), &[])
        .unwrap();
    let request = |host: &str| {
        let mut request = f.request.value().clone();
        request["action_type"] = json!("test_address");
        request["target"] = json!(format!("ip_address:{host}"));
        request
    };
    let asked = f
        .decide(
            &mut store,
            at(2),
            RequestInput::Decoded(&request("2001:db8::3")),
            false,
            None,
        )
        .unwrap();
    assert_eq!(asked.value()["document"]["outcome"], "require_approval");
    update_defaults(&f, &mut store, 3, |defaults| {
        defaults["after_human_reversal"] = vector["setting"].clone();
        defaults["matrix"]["low"]["single"] = json!("A3");
    });
    reject(&mut store, &asked, 4);
    for (host, autonomy) in [("2001:db8::3", "A1"), ("2001:db8::4", "A3")] {
        let decision = f
            .decide(
                &mut store,
                at(4),
                RequestInput::Decoded(&request(host)),
                false,
                None,
            )
            .unwrap();
        assert_eq!(
            decision.value()["document"]["autonomy"],
            autonomy,
            "{host}: {}",
            decision.value()["document"]
        );
    }
}

#[test]
fn signed_defaults_lock_expires_while_its_defaults_remain_in_the_digest() {
    let (f, _) = fixture();
    let mut store = f.ready(1);
    let mut invalid_defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    invalid_defaults["replaces"] = hash(&invalid_defaults).into();
    invalid_defaults["after_human_reversal"] = json!({"hold_at": "A1", "for": "9999999d"});
    let error = store
        .activate_version(
            &f.schema,
            &sign(invalid_defaults, &[(OWNER, 1)]),
            at(1),
            &f.seeds(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("outside B.5 time"));
    update_defaults(&f, &mut store, 1, |defaults| {
        defaults["matrix"]["low"]["single"] = json!("A3");
        defaults["locks"] = json!([{"id": "timed", "highest": "A1", "expires": timestamp(at(5))}]);
    });
    assert_eq!(
        f.request(&mut store, 4).value()["document"]["autonomy"],
        "A1"
    );
    let (digest, deadline) = store.policy_digest_and_deadline(at(4)).unwrap();
    assert_eq!(deadline, Some(at(5)));
    assert_eq!(
        store.policy_digest_and_deadline(at(5)).unwrap(),
        (digest, None)
    );
    assert_eq!(
        f.request(&mut store, 5).value()["document"]["autonomy"],
        "A3"
    );
    update_defaults(&f, &mut store, 6, |_| {});
}
