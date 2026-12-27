use super::*;

fn asking_defaults(fixture: &Fixture) -> Value {
    let mut defaults = fixture.input["defaults"].clone();
    defaults["matrix"]["low"]["mechanical"] = "A1".into();
    defaults
}

fn submit(ledger: &mut Ledger<'_>, answer: &Document, at: DateTime<Utc>) -> io::Result<Document> {
    ledger.transition(Transition::Answer(answer), at)
}

fn pass(
    fixture: &Fixture,
    ledger: &mut Ledger<'_>,
    policy: &CompiledPolicy<'_>,
    asking: &str,
    at: DateTime<Utc>,
) -> io::Result<Document> {
    ledger.decide(
        GateRequest {
            now: at,
            asking: Some(asking),
            ..fixture.input(policy, &fixture.input["request"])
        },
        &ATTRIBUTION,
        || Ok(Some(&fixture.estate)),
        |id| fixture.find(id),
    )
}

#[test]
fn single_owner_uses_shipped_deadlines_in_every_band() {
    let mut signer_list = signer_document().value().clone();
    signer_list["people"].as_array_mut().unwrap().truncate(1);
    let signers =
        SignerList::verify_first(&sign(&key(1), signer_list), OWNER, &public_key(2)).unwrap();
    let shipped = decode_signing_draft(include_str!("../../cli/defaults.yaml")).unwrap();
    for (band, deadline) in [("low", 30), ("moderate", 30), ("high", 60)] {
        let mut fixture = Fixture::new();
        fixture.input["request"]["requested_by"] = OWNER.into();
        let mut defaults = shipped.clone();
        defaults["matrix"][band]["mechanical"] = "A1".into();
        match band {
            "moderate" => {
                defaults["bands"]["short_lease"] = "5m".into();
                fixture.input["catalog"][0]["destroys_value"] = true.into();
            }
            "high" => fixture.input["catalog"][0]["residue"] = json!(["outside_notice"]),
            _ => {}
        }
        let policy = fixture.policy_with::<false>(&signers, defaults.clone(), None, now());
        let directory = directory();
        let mut ledger = Ledger::open(directory.path(), &signers, key(2)).unwrap();
        let ask = fixture.decide(
            &mut ledger,
            fixture.input(&policy, &fixture.input["request"]),
        );
        let decision = &ask.value()["document"];
        assert_eq!(decision["requested_by"], OWNER);
        assert_eq!(decision["computed"]["band"], band);
        assert_eq!(decision["approval"]["needed"], 1);
        assert_eq!(decision["approval"]["approvers"], json!([OWNER]));
        assert_eq!(
            time(&decision["approval"]["expires"]).unwrap(),
            now() + TimeDelta::minutes(deadline)
        );
        let answer = answer(&ask, "approve");
        let recorded = submit(&mut ledger, &answer, now()).unwrap();
        assert_eq!(recorded.value()["event"], "approved");
        assert_eq!(recorded.value()["decision"], decision_hash(&ask));
        let replay_at = now() + TimeDelta::seconds(1);
        let policy = fixture.policy_with::<false>(&signers, defaults, None, replay_at);
        let allow = pass(
            &fixture,
            &mut ledger,
            &policy,
            decision_hash(&ask),
            replay_at,
        )
        .unwrap();
        let decision = &allow.value()["document"];
        assert_eq!(decision["autonomy"], "A1");
        assert_eq!(
            decision["approvals"],
            json!([document_hash(answer.value()).unwrap()])
        );
        assert_eq!(
            time(&decision["valid_until"]).unwrap(),
            replay_at + TimeDelta::minutes(5)
        );
    }
}

#[test]
fn answer_intake_checks_binding_role_identity_signature_and_time() {
    let fixture = Fixture::new();
    let mut list = signer_document().value().clone();
    list["people"].as_array_mut().unwrap().push(json!({
        "id": "person:rules-only", "key": key(4).public_key().to_openssh().unwrap(), "signs": ["rules"]
    }));
    let signers = SignerList::verify_first(&sign(&key(1), list), OWNER, &public_key(2)).unwrap();
    let mut defaults = asking_defaults(&fixture);
    defaults["approval"]["low"]["approvers"] = json!([OWNER, "person:rules-only"]);
    let policy = fixture.policy_with::<false>(&signers, defaults, None, now());
    let dir = directory();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let request = &fixture.input["request"];
    let ask = fixture.decide(&mut ledger, fixture.input(&policy, request));
    let identical = fixture.decide(&mut ledger, fixture.input(&policy, request));
    assert_ne!(decision_hash(&ask), decision_hash(&identical));
    let vote = answer(&ask, "approve");
    let initial_count = ledger.records().len();
    for (field, value, signer, re_sign) in [
        ("decision", json!(decision_hash(&identical)), 1, false),
        ("request_hash", json!(ATTRIBUTION.settings_digest), 1, true),
        ("answer", json!("reject"), 1, false),
        ("approver", json!("person:rules-only"), 4, true),
        ("approver", json!(BACKUP), 3, true),
        (
            "decided",
            json!(timestamp(now() - TimeDelta::seconds(1))),
            1,
            true,
        ),
        (
            "decided",
            json!(timestamp(now() + TimeDelta::seconds(1))),
            1,
            true,
        ),
        ("signature", signature(&key(3), vote.value()), 1, false),
    ] {
        let mut invalid = vote.value().clone();
        invalid[field] = value;
        let invalid = if re_sign {
            sign(&key(signer), invalid)
        } else {
            document(&invalid)
        };
        assert!(submit(&mut ledger, &invalid, now()).is_err(), "{field}");
    }
    let mut non_person = vote.value().clone();
    non_person["approver"] = "agent:responder-1".into();
    assert!(Document::from_value(non_person, Kind::Approval).is_err());
    let deadline = time(&ask.value()["document"]["approval"]["expires"]).unwrap();
    for at in [deadline, deadline + TimeDelta::seconds(1)] {
        assert!(submit(&mut ledger, &vote, at).is_err());
    }
    assert_eq!(ledger.records().len(), initial_count);
    submit(&mut ledger, &vote, now()).unwrap();
    assert!(submit(&mut ledger, &vote, now()).is_err());
    assert!(
        pass(
            &fixture,
            &mut ledger,
            &policy,
            decision_hash(&identical),
            now()
        )
        .is_err()
    );

    let no = answer(&identical, "reject");
    let rejected = submit(&mut ledger, &no, now()).unwrap();
    assert_eq!(rejected.value()["event"], "rejected");
    assert_eq!(rejected.value()["decision"], decision_hash(&identical));
    assert_eq!(
        document_hash(&rejected.value()["document"]).unwrap(),
        document_hash(no.value()).unwrap()
    );
    assert!(
        ledger
            .transition(
                Transition::Expired {
                    asking: decision_hash(&identical)
                },
                deadline
            )
            .is_err()
    );
}

#[test]
fn distinct_quorum_and_racing_writers_survive_restart() {
    let fixture = Fixture::new();
    let signers = signers();
    let mut defaults = asking_defaults(&fixture);
    defaults["approval"]["low"]["approvers"] = json!([OWNER, BACKUP]);
    defaults["approval"]["low"]["needed"] = json!(2);
    let policy = fixture.policy_with::<false>(&signers, defaults.clone(), None, now());
    let dir = directory();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let ask = fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    let asking = decision_hash(&ask);
    let owner = answer(&ask, "approve");
    submit(&mut ledger, &owner, now()).unwrap();
    let later = now() + TimeDelta::seconds(1);
    let mut repeat = owner.value().clone();
    repeat["decided"] = timestamp(later).into();
    submit(&mut ledger, &sign(&key(1), repeat), later).unwrap();
    assert!(ledger.replay_request(asking, later).unwrap().is_none());
    let updated_policy = fixture.policy_with::<false>(&signers, defaults.clone(), None, later);

    assert!(pass(&fixture, &mut ledger, &updated_policy, asking, later).is_err());
    let mut backup = owner.value().clone();
    backup["approver"] = BACKUP.into();
    let backup = sign(&key(3), backup);
    submit(&mut ledger, &backup, later).unwrap();
    drop(ledger);

    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let run = || {
            let policy = fixture.policy_with::<false>(&signers, defaults.clone(), None, later);
            barrier.wait();
            match Ledger::open(dir.path(), &signers, key(2)) {
                Ok(mut ledger) => pass(&fixture, &mut ledger, &policy, asking, later).ok(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
                Err(error) => panic!("{error}"),
            }
        };
        let first = scope.spawn(run);
        let second = scope.spawn(run);
        let results = [first.join().unwrap(), second.join().unwrap()];
        let [result]: [Document; 1] = results
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        assert_eq!(result.value()["document"]["autonomy"], "A1");
        assert_eq!(
            result.value()["document"]["approvals"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    });

    let policy = fixture.policy_with::<false>(&signers, defaults, None, later);
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    assert!(pass(&fixture, &mut ledger, &policy, asking, later).is_err());
    assert!(submit(&mut ledger, &backup, later).is_err());
    assert_eq!(ledger.unresolved().count(), 1);
}

#[test]
fn replay_consumes_old_answers_on_every_result_under_current_terms() {
    let signers = signers();
    let fixture = Fixture::new();
    for change in [
        "approvers",
        "count",
        "band",
        "grant",
        "autonomous",
        "refusal",
    ] {
        let mut defaults = asking_defaults(&fixture);
        defaults["approval"]["high"]["approvers"] = json!([BACKUP]);
        let first = fixture.policy_with::<false>(&signers, defaults.clone(), None, now());
        let dir = directory();
        let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
        let request = &fixture.input["request"];
        let ask = fixture.decide(&mut ledger, fixture.input(&first, request));
        let asking = decision_hash(&ask);
        let vote = answer(&ask, "approve");
        submit(&mut ledger, &vote, now()).unwrap();
        let replay_at = now() + TimeDelta::seconds(1);
        let mut current = defaults.clone();
        let mut current_facts = Fixture::new();
        let mut grant = None;
        let expected = match change {
            "approvers" => {
                current["approval"]["low"]["approvers"] = json!([BACKUP]);
                "require_approval"
            }
            "count" => {
                current["approval"]["low"]["approvers"] = json!([OWNER, BACKUP]);
                current["approval"]["low"]["needed"] = 2.into();
                "require_approval"
            }
            "band" => {
                // Register the former outside address on a critical asset
                // in the fresh snapshot. Both bands retain their signed terms.
                let mut assets = current_facts.input["estate"].as_array().unwrap().clone();
                let mut gateway = assets[0].clone();
                gateway["id"] = "gateway:new".into();
                gateway["type"] = "outside_address".into();
                gateway["address"] = "203.0.113.40".into();
                gateway["criticality"] = 3.into();
                assets.push(gateway);
                current_facts.estate =
                    Snapshot::new(assets.iter().map(document).collect::<Vec<_>>()).unwrap();
                "require_approval"
            }
            "grant" => {
                grant = Some(json!({
                    "kind": "grant", "spec": "adf/0.1", "id": "approved-grant",
                    "state": "proposed", "signers": [OWNER], "signatures": [],
                    "expires": "2099-01-01T00:00:00Z", "scope": "true", "level": "A3",
                    "action_types": ["block_ip"],
                }));
                "allow"
            }
            "autonomous" => {
                current["matrix"]["low"]["mechanical"] = "A2".into();
                current["approval"]["low"]["approvers"] = json!([BACKUP]);
                "allow"
            }
            "refusal" => "refuse",
            _ => unreachable!(),
        };
        let policy = current_facts.policy_with::<false>(&signers, current, grant, replay_at);
        let replay = if change == "refusal" {
            ledger
                .decide(
                    GateRequest {
                        now: replay_at,
                        policy: Err(PolicyUnavailable::Defaults),
                        asking: Some(asking),
                        ..fixture.input(&first, request)
                    },
                    &ATTRIBUTION,
                    || panic!("unreadable policy must refuse before reading facts"),
                    |_| panic!("unreadable policy must refuse before reading findings"),
                )
                .unwrap()
        } else {
            pass(&current_facts, &mut ledger, &policy, asking, replay_at).unwrap()
        };
        let decision = &replay.value()["document"];
        assert_eq!(decision["outcome"], expected, "{change}");
        match change {
            "band" => assert_eq!(decision["computed"]["band"], "high"),
            "grant" => {
                let automatic = fixture.decide(
                    &mut ledger,
                    GateRequest {
                        now: replay_at,
                        ..fixture.input(&policy, request)
                    },
                );
                assert_eq!(automatic.value()["document"]["autonomy"], "A3");
                assert_eq!(decision["autonomy"], "A1");
                assert_eq!(
                    decision["approvals"],
                    json!([document_hash(vote.value()).unwrap()])
                );
            }
            "autonomous" => assert_eq!(decision["autonomy"], "A2"),
            _ => {}
        }
        if change != "grant" {
            assert_eq!(decision["approvals"], json!([]));
        }
        drop(ledger);
        let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
        assert!(pass(&fixture, &mut ledger, &first, asking, now()).is_err());
        if expected == "require_approval" {
            let renewed = decision_hash(&replay);
            assert_ne!(renewed, asking);
            assert_eq!(
                decision["request_hash"],
                ask.value()["document"]["request_hash"]
            );
            assert_eq!(
                time(&decision["approval"]["expires"]).unwrap(),
                replay_at + TimeDelta::minutes(if change == "band" { 60 } else { 30 })
            );
            assert!(ledger.replay_request(renewed, replay_at).unwrap().is_none());
            assert!(submit(&mut ledger, &vote, replay_at).is_err());
        }
    }
}

#[cfg(feature = "l4")]
#[test]
fn approvals_and_request_hashes_bind_their_respective_fields() {
    use crate::later::l4::Origin;

    let fixture = Fixture::new();
    let signers = signers();
    let now = now();
    let policy = fixture.policy_with::<false>(&signers, asking_defaults(&fixture), None, now);
    let dir = directory();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let raw = &fixture.input["request"];
    let evaluate = |ledger: &mut Ledger<'_>, origin, asking| {
        ledger.decide(
            GateRequest {
                asking,
                request: RequestInput::bind(raw, Some(origin)),
                ..fixture.input(&policy, raw)
            },
            &ATTRIBUTION,
            || Ok(Some(&fixture.estate)),
            |id| fixture.find(id),
        )
    };
    let ask = evaluate(&mut ledger, Origin::PersonStarted, None).unwrap();
    let other = evaluate(&mut ledger, Origin::UnattendedAgent, None).unwrap();
    let decision = &ask.value()["document"];
    let mut other_decision = other.value()["document"].clone();
    assert_ne!(decision["id"], other_decision["id"]);
    other_decision["id"] = decision["id"].clone();
    assert_eq!(decision["request_hash"], other_decision["request_hash"]);
    assert_ne!(
        document_hash(decision).unwrap(),
        document_hash(&other_decision).unwrap()
    );
    other_decision["origin"] = decision["origin"].clone();
    assert_eq!(*decision, other_decision);

    let mut payload_claim = raw.clone();
    payload_claim["origin"] = json!("person_started");
    let rejected = fixture.decide(&mut ledger, fixture.input(&policy, &payload_claim));
    assert_eq!(rejected.value()["document"]["refusal"], "invalid_request");
    assert!(rejected.value()["document"].get("origin").is_none());

    let asking = decision_hash(&ask);
    let vote = answer(&ask, "approve");
    submit(&mut ledger, &vote, now).unwrap();
    let count = ledger.records().len();
    assert!(evaluate(&mut ledger, Origin::UnattendedAgent, Some(asking)).is_err());
    assert_eq!(count, ledger.records().len());
    let unreadable = ledger
        .decide(
            GateRequest {
                policy: Err(PolicyUnavailable::Defaults),
                asking: Some(asking),
                request: RequestInput::bind(raw, Some(Origin::UnattendedAgent)),
                ..fixture.input(&policy, raw)
            },
            &ATTRIBUTION,
            || panic!("unreadable policy stops before facts"),
            |_| None,
        )
        .unwrap();
    assert_eq!(
        unreadable.value()["document"]["refusal"],
        "policy_unreadable"
    );

    let replay = ledger.replay_request(asking, now).unwrap().unwrap();
    let allowed = fixture.decide(
        &mut ledger,
        GateRequest {
            asking: Some(asking),
            request: RequestInput::from_record(&replay, decision),
            ..fixture.input(&policy, &replay)
        },
    );
    assert_eq!(allowed.value()["document"]["outcome"], "allow");
    assert_eq!(allowed.value()["document"]["origin"], "person_started");
    assert_eq!(
        allowed.value()["document"]["approvals"],
        json!([document_hash(vote.value()).unwrap()])
    );
}
