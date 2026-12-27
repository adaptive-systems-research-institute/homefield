use super::*;

const FALLBACK: &str = "fallback_read";

fn witness<'a>(f: &'a Fixture, request: &'a Document) -> WitnessSeed<'a> {
    let [seed] = f.seeds();
    WitnessSeed { request, ..seed }
}

fn setup(f: &Fixture, needed: u64, subset: Value, cycle: bool) -> (AuthorityStore, Value) {
    let mut store = f.ready(needed);
    let signers = [(OWNER, 1), (SECOND, 2)];
    let signers = &signers[..needed as usize];
    if needed == 2 {
        let mut list = owners();
        list["replaces"] = hash(store.version(Kind::Signers, "").unwrap().value()).into();
        list["people"][1]["signs"] = json!(["rules", "approvals"]);
        store
            .activate_version(&f.schema, &sign(list, signers), at(1), &[])
            .unwrap();
    }
    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = hash(&defaults).into();
    defaults["matrix"]["high"]["single"] = json!("A1");
    defaults["approval"]["high"] = json!({
        "approvers": signers.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        "needed": needed,
        "deadline": "10s",
    });
    defaults["approval"]["low"]["deadline"] = json!("30s");
    store
        .activate_version(&f.schema, &sign(defaults, signers), at(1), &[])
        .unwrap();

    let mut primary = f.vector["catalog"][0].clone();
    let mut fallback = primary.clone();
    fallback["id"] = FALLBACK.into();
    fallback["arguments"] = subset;
    store
        .activate_version(&f.schema, &sign(fallback.clone(), signers), at(1), &[])
        .unwrap();
    primary["replaces"] = hash(&primary).into();
    primary["arguments"] = json!({
        "max": "count", "from": "asset", "window": "duration"
    });
    primary["changes_state"] = json!(true);
    primary["rate_limit"] = json!(10);
    primary["residue"] = json!(["outside_notice"]);
    primary["fallback"] = FALLBACK.into();
    let mut request = f.request.value().clone();
    request["arguments"] = json!({"max": 0, "from": "host:db-01", "window": "3s"});
    let request_doc = document(&request);
    let seeds = [witness(f, &request_doc)];
    store
        .activate_version(&f.schema, &sign(primary, signers), at(1), &seeds)
        .unwrap();
    if cycle {
        fallback["replaces"] = hash(&fallback).into();
        // Mutual references require identical argument declarations.
        fallback["fallback"] = ACTION.into();
        store
            .activate_version(&f.schema, &sign(fallback, signers), at(1), &seeds)
            .unwrap();
    }
    (store, request)
}

fn ask(f: &Fixture, store: &mut AuthorityStore, request: &Value) -> Document {
    let ask = f
        .decide(store, at(2), RequestInput::Decoded(request), false, None)
        .unwrap();
    assert_eq!(ask.value()["document"]["outcome"], "require_approval");
    assert_eq!(
        ask.value()["document"]["approval"]["expires"],
        timestamp(at(12))
    );
    ask
}

pub(super) fn vote(
    ask: &Document,
    person: &str,
    seed: u8,
    answer: &str,
    at: DateTime<Utc>,
) -> Document {
    let mut value = json!({
        "kind": "approval", "spec": "adf/0.1",
        "decision": ask.value()["decision"],
        "request_hash": ask.value()["document"]["request_hash"],
        "approver": person, "answer": answer, "decided": timestamp(at),
    });
    value["signature"] = signature(&value, seed);
    document(&value)
}

fn fallback(
    f: &Fixture,
    store: &mut AuthorityStore,
    parent: &str,
    request: &Value,
    time: DateTime<Utc>,
    estate: &Snapshot,
) -> Document {
    let policy = store.compile(&f.schema, time);
    let policy = match policy {
        Ok(ref policy) => Ok(policy),
        Err(error) => Err(error),
    };
    store
        .record_policy_decision(
            GateRequest {
                now: time,
                policy,
                request: RequestInput::Decoded(request),
                runtime: RuntimeSnapshot {
                    pause: Some(false),
                    hourly_count: Some(0),
                    ledger_writable: true,
                    rechecks: &f.rechecks,
                },
                asking: None,
            },
            &ATTRIBUTION,
            || Ok(Some(estate)),
            |_| None,
            Some(parent),
        )
        .unwrap()
}

#[test]
fn partial_vote_expires_at_boundary_and_fallback_recovers_once() {
    let f = Fixture::new();
    let (mut store, request) = setup(&f, 2, json!({"max":"count", "from":"asset"}), false);
    let primary = ask(&f, &mut store, &request);
    let parent = text(&primary.value()["decision"]);
    let timely = vote(&primary, OWNER, 1, "approve", at(11));
    let late = vote(&primary, SECOND, 2, "approve", at(12));

    assert!(store.deadline_work(at(11)).is_empty());
    assert_eq!(
        store.answer(&timely, at(11)).unwrap().value()["event"],
        "approved"
    );
    assert!(store.answer(&late, at(12)).is_err());
    assert_eq!(store.deadline_work(at(12)), [parent]);
    let projected = store.expire_approval(parent, at(12)).unwrap().unwrap();
    assert_eq!(
        projected["arguments"],
        json!({"max":0, "from":"host:db-01"})
    );
    for field in ["target", "findings", "requested_by"] {
        assert_eq!(projected[field], request[field]);
    }
    assert_eq!(store.records().last().unwrap().value()["event"], "expired");
    assert!(store.deadline_notices(OWNER).is_empty());
    drop(store);

    let mut store = f.open().unwrap();
    assert_eq!(store.deadline_work(at(12)), [parent]);
    assert!(store.answer(&late, at(12)).is_err());
    assert!(store.replay_request(parent, at(12)).is_err());
    let recovered = store.expire_approval(parent, at(12)).unwrap().unwrap();
    assert_eq!(projected, recovered);
    let result = fallback(&f, &mut store, parent, &recovered, at(12), &f.estate);
    let decision = &result.value()["document"];
    assert_eq!(decision["action_type"], FALLBACK);
    assert_eq!(decision["arguments"], recovered["arguments"]);
    assert_eq!(decision["approval"]["expires"], timestamp(at(42)));
    assert_eq!(decision["approvals"], json!([]));
    assert_ne!(result.value()["decision"], parent);
    drop(store);

    let mut store = f.open().unwrap();
    assert!(store.deadline_work(at(12)).is_empty());
    assert!(store.expire_approval(parent, at(12)).unwrap().is_none());
    let [notice]: [Value; 1] = store.deadline_notices(OWNER).try_into().unwrap();
    assert_eq!(notice["fallback_decision"], result.value()["decision"]);
    assert_eq!(notice["approvers"], json!([OWNER, SECOND]));
    assert_eq!(store.deadline_notices(SECOND), [notice]);
    assert!(store.deadline_notices(SUCCESSOR).is_empty());
    assert_eq!(
        store
            .records()
            .iter()
            .filter(|record| record.value()["event"] == "expired")
            .count(),
        1
    );
    assert_eq!(
        store
            .records()
            .iter()
            .filter(|record| record.value()["event"] == "decided")
            .count(),
        2
    );
    assert!(
        store
            .records()
            .iter()
            .all(|record| record.value()["event"] != "carried_out")
    );
}

#[test]
fn rejection_and_timely_quorum_never_schedule_a_fallback() {
    let f = Fixture::new();
    let (mut store, request) = setup(&f, 2, json!({}), false);
    for answer in ["reject", "approve"] {
        let primary = ask(&f, &mut store, &request);
        let parent = text(&primary.value()["decision"]);
        store
            .answer(&vote(&primary, OWNER, 1, "approve", at(10)), at(10))
            .unwrap();
        store
            .answer(&vote(&primary, SECOND, 2, answer, at(11)), at(11))
            .unwrap();
        assert!(store.deadline_work(at(12)).is_empty());
        assert!(store.expire_approval(parent, at(12)).unwrap().is_none());
        assert!(store.deadline_notices(OWNER).is_empty());
        if answer == "approve" {
            assert!(store.replay_request(parent, at(12)).unwrap().is_some());
            assert!(
                store
                    .ledger
                    .transition(Transition::Expired { asking: parent }, at(12))
                    .is_err()
            );
        } else {
            assert!(store.replay_request(parent, at(12)).is_err());
        }
    }
    assert!(
        store
            .records()
            .iter()
            .all(|record| record.value()["event"] != "expired")
    );
}

#[test]
fn unanswered_primary_without_a_fallback_waits_and_keeps_one_notice() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let ask = f.request(&mut store, 2);
    let parent = text(&ask.value()["decision"]);
    assert_eq!(store.deadline_work(at(1802)), [parent]);
    assert!(store.expire_approval(parent, at(1802)).unwrap().is_none());
    drop(store);
    let mut store = f.open().unwrap();
    assert!(store.deadline_work(at(1803)).is_empty());
    assert!(store.expire_approval(parent, at(1803)).unwrap().is_none());
    let [notice]: [Value; 1] = store.deadline_notices(OWNER).try_into().unwrap();
    assert_eq!(notice["id"], parent);
    assert!(notice["fallback_decision"].is_null());
    assert!(store.replay_request(parent, at(1803)).is_err());
}

#[test]
fn mutually_referring_fallbacks_stop_after_the_first_timeout() {
    let f = Fixture::new();
    let (mut store, request) = setup(
        &f,
        1,
        json!({"max":"count", "from":"asset", "window":"duration"}),
        true,
    );
    let primary = ask(&f, &mut store, &request);
    let parent = text(&primary.value()["decision"]);
    let projected = store.expire_approval(parent, at(12)).unwrap().unwrap();
    let result = fallback(&f, &mut store, parent, &projected, at(12), &f.estate);
    let fallback_hash = text(&result.value()["decision"]);
    assert_eq!(store.deadline_work(at(41)), Vec::<String>::new());
    assert_eq!(store.deadline_work(at(42)), [fallback_hash]);
    assert!(
        store
            .expire_approval(fallback_hash, at(42))
            .unwrap()
            .is_none()
    );
    drop(store);
    let store = f.open().unwrap();
    assert!(store.deadline_work(at(43)).is_empty());
    assert_eq!(store.deadline_notices(OWNER).len(), 1);
    assert_eq!(
        store.records().last().unwrap().value()["decision"],
        fallback_hash
    );
    assert_eq!(store.records().last().unwrap().value()["event"], "expired");
}

#[test]
fn empty_subset_uses_current_pause_protection_grants_and_estate() {
    for (change, outcome) in [
        ("pause", "advise"),
        ("protection", "require_approval"),
        ("grant", "advise"),
        ("absent_target", "require_approval"),
        ("unreadable_policy", "refuse"),
    ] {
        let f = Fixture::new();
        let (mut store, request) = setup(&f, 1, json!({}), false);
        let request_doc = document(&request);
        let seeds = [witness(&f, &request_doc)];
        if matches!(change, "protection" | "grant") {
            let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
            defaults["replaces"] = hash(&defaults).into();
            defaults["matrix"]["low"]["single"] = if change == "grant" {
                "A0".into()
            } else {
                "A2".into()
            };
            store
                .activate_version(&f.schema, &sign(defaults, &[(OWNER, 1)]), at(1), &seeds)
                .unwrap();
        }
        let primary = ask(&f, &mut store, &request);
        let parent = text(&primary.value()["decision"]);
        match change {
            "pause" => {
                store
                    .restrict("stop", json!({"pause_switch":true}), COMPONENT, at(3))
                    .unwrap();
            }
            "protection" => {
                store
                    .restrict(
                        "protect",
                        json!({"protected":"resource.criticality == 3"}),
                        COMPONENT,
                        at(3),
                    )
                    .unwrap();
            }
            "grant" => {
                let mut contents = grant("short", &[OWNER], 12);
                contents["action_types"] = json!([FALLBACK]);
                store
                    .submit_grant(
                        &f.schema,
                        &sign(contents, &[(OWNER, 1)]),
                        None,
                        at(3),
                        &seeds,
                    )
                    .unwrap();
                let mut probe = request.clone();
                probe["action_type"] = FALLBACK.into();
                probe["arguments"] = json!({});
                let before = f
                    .decide(
                        &mut store,
                        at(11),
                        RequestInput::Decoded(&probe),
                        false,
                        None,
                    )
                    .unwrap();
                assert_eq!(before.value()["document"]["outcome"], "allow");
            }
            "unreadable_policy" => {
                fs::remove_file(f.path(store.version(Kind::Defaults, "").unwrap().value()))
                    .unwrap();
            }
            _ => {}
        }
        let projected = store.expire_approval(parent, at(12)).unwrap().unwrap();
        assert_eq!(projected["arguments"], json!({}));
        let empty = Snapshot::new([]).unwrap();
        let estate = if change == "absent_target" {
            &empty
        } else {
            &f.estate
        };
        let result = fallback(&f, &mut store, parent, &projected, at(12), estate);
        assert_eq!(result.value()["document"]["outcome"], outcome, "{change}");
        if change == "unreadable_policy" {
            assert_eq!(result.value()["document"]["refusal"], "policy_unreadable");
        }
        if change == "absent_target" {
            assert_eq!(result.value()["document"]["target"], request["target"]);
            assert!(result.value()["document"]["computed"]["target"].is_null());
            assert_eq!(
                result.value()["document"]["computed"]["reach"]["count"],
                "unknown"
            );
        }
        assert_eq!(store.deadline_notices(OWNER).len(), 1);
    }
}
