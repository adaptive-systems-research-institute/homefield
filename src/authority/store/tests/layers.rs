use super::*;

const FLEET: (&str, u8) = ("person:fleet", 10);
const SITE: (&str, u8) = ("person:site", 11);
const DESK: (&str, u8) = ("person:desk", 12);
const OVERLAP: (&str, u8) = ("person:overlap", 13);
const DESK_PEER: (&str, u8) = ("person:desk-peer", 14);
const ROTATED: (&str, u8) = (DESK.0, 15);
const SCOPE_CASES: &str = include_str!("../../../../tests/vectors/later/l7/scopes.json");
const LAYER_FORMAT: &str = include_str!("../../../../tests/vectors/later/l7/layer.json");

fn layer(id: &str, parent: Option<&str>, signer: (&str, u8)) -> Value {
    let mut layer: Value = serde_json::from_str(LAYER_FORMAT).unwrap();
    layer["id"] = json!(id);
    layer["parent"] = json!(parent);
    layer["signers"] = json!([signer.0]);
    layer["scope"] = json!(format!("resource.tags.contains({})", json!(id)));
    layer
}

fn signed_fixture() -> (Fixture, AuthorityStore) {
    let mut fixture = Fixture::new();
    estate(&mut fixture, &json!(["fleet", "site", "desk", "overlap"]));
    let mut store = fixture.open().unwrap();
    let mut list = owners();
    list["people"]
        .as_array_mut()
        .unwrap()
        .extend([FLEET, SITE, DESK, OVERLAP, DESK_PEER].map(|(id, seed)| person(id, seed, &[])));
    store
        .bootstrap(&fixture.schema, &sign(list, &[(OWNER, 1)]), at(0))
        .unwrap();
    for value in [&fixture.vector["catalog"][0], &fixture.vector["defaults"]] {
        let mut value = value.clone();
        if value["kind"] == "defaults" {
            value["matrix"]["low"]["single"] = json!("A1");
        }
        activate(&fixture, &mut store, value, &[(OWNER, 1)]).unwrap();
    }
    (fixture, store)
}

fn estate(fixture: &mut Fixture, tags: &Value) {
    fixture.vector["estate"][0]["tags"] = tags.clone();
    fixture.estate = Snapshot::new(
        fixture.vector["estate"]
            .as_array()
            .unwrap()
            .iter()
            .map(document),
    )
    .unwrap();
}

fn activate(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    value: Value,
    signers: &[(&str, u8)],
) -> Result<ActivationReceipt, StoreError> {
    store.activate_version(
        &fixture.schema,
        &sign(value, signers),
        at(1),
        &fixture.seeds(),
    )
}

fn chain(fixture: &Fixture, store: &mut AuthorityStore, lock: bool) {
    let mut fleet = layer("fleet", None, FLEET);
    if lock {
        fleet["locks"] = json!([{"id":"query", "highest":"A2"}]);
    }
    activate(fixture, store, fleet, &[(OWNER, 1)]).unwrap();
    activate(fixture, store, layer("site", Some("fleet"), SITE), &[FLEET]).unwrap();
    activate(fixture, store, layer("desk", Some("site"), DESK), &[SITE]).unwrap();
}

fn submit(
    fixture: &Fixture,
    store: &mut AuthorityStore,
    id: &str,
    names: &[&str],
    signatures: &[(&str, u8)],
) -> Result<GrantSubmission, StoreError> {
    store.submit_grant(
        &fixture.schema,
        &sign(grant(id, names, 120), signatures),
        None,
        at(2),
        &fixture.seeds(),
    )
}

fn revision(store: &AuthorityStore, id: &str) -> Value {
    let mut value = store.version(Kind::Layer, id).unwrap().value().clone();
    value["replaces"] = hash(&value).into();
    value
}

fn raised(decision: &Document, grant: &str) -> bool {
    decision.value()["document"]["raised_by"]
        .as_array()
        .unwrap_or_else(|| panic!("{}", decision.value()))
        .iter()
        .any(|rule| rule["grant"] == grant)
}

#[test]
fn shadow_grant_respects_the_signed_authority_before_using_draft_scope() {
    use crate::gate::decide::{DecisionId, DecisionInput, decide};

    let (mut fixture, mut store) = signed_fixture();
    estate(&mut fixture, &json!(["site"]));
    activate(
        &fixture,
        &mut store,
        layer("fleet", None, (OWNER, 1)),
        &[(OWNER, 1)],
    )
    .unwrap();
    activate(
        &fixture,
        &mut store,
        layer("site", None, SITE),
        &[(OWNER, 1)],
    )
    .unwrap();
    activate(
        &fixture,
        &mut store,
        layer("overlap", None, OVERLAP),
        &[(OWNER, 1)],
    )
    .unwrap();
    let draft = grant("root-grant", &[OWNER], 120);
    let signed = sign(draft.clone(), &[(OWNER, 1)]);
    let evaluate = |grant: &Document| {
        let policy = store
            .compile_shadow(&fixture.schema, at(2), &[grant])
            .unwrap();
        decide(
            DecisionInput {
                id: DecisionId::new("shadow-decision".into()).unwrap(),
                now: at(2),
                policy: Ok(&policy),
                request: RequestInput::Decoded(fixture.request.value()),
                runtime: RuntimeSnapshot {
                    pause: Some(false),
                    hourly_count: Some(0),
                    ledger_writable: true,
                    rechecks: &fixture.rechecks,
                },
            },
            || Ok(Some(&fixture.estate)),
            |_| None,
        )
    };
    assert_eq!(evaluate(&document(&draft))["autonomy"], "A1");
    let shadow = evaluate(&signed);
    assert_eq!(shadow["autonomy"], "A3", "{shadow}");
    let delegated = grant("layer-grant", &[SITE.0, OVERLAP.0], 120);
    assert_eq!(evaluate(&document(&delegated))["autonomy"], "A1");
    assert_eq!(
        evaluate(&sign(delegated.clone(), &[SITE]))["autonomy"],
        "A3"
    );
    let ambiguous = sign(delegated, &[SITE, OVERLAP]);
    assert!(
        store
            .compile_shadow(&fixture.schema, at(2), &[&ambiguous])
            .unwrap_err()
            .reason()
            .contains("more than one layer quorum")
    );
    assert!(matches!(
        store
            .submit_grant(&fixture.schema, &signed, None, at(2), &fixture.seeds())
            .unwrap(),
        GrantSubmission::Activated(_),
    ));
    let live = fixture.request(&mut store, 2);
    assert_eq!(shadow["autonomy"], live.value()["document"]["autonomy"]);
}

#[test]
fn layer_schema_requires_explicit_parent_and_rejects_defaults() {
    let layer = layer("fleet", None, FLEET);
    assert_eq!(document(&layer).kind(), Kind::Layer);
    for changes in [
        json!({"parent": true}),
        json!({"parent": "person:owner"}),
        json!({"matrix": {}}),
    ] {
        let mut invalid = layer.clone();
        invalid
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        assert!(Document::from_value(invalid, Kind::Layer).is_err());
    }
    let mut missing = layer;
    missing.as_object_mut().unwrap().remove("parent");
    assert_eq!(
        Document::from_value(missing, Kind::Layer)
            .unwrap_err()
            .field,
        "/parent"
    );
}

#[test]
fn named_parent_requires_its_own_authority_and_a_complete_chain() {
    let (fixture, mut store) = signed_fixture();
    chain(&fixture, &mut store, false);
    activate(
        &fixture,
        &mut store,
        layer("overlap", None, OVERLAP),
        &[(OWNER, 1)],
    )
    .unwrap();
    let mut candidate = layer("child", Some("site"), DESK);
    candidate["scope"] = "true".into();
    let before = store.records().len();
    assert!(activate(&fixture, &mut store, candidate.clone(), &[OVERLAP]).is_err());
    // The signature stays from the same person. Only the named parent changes.
    candidate["parent"] = "overlap".into();
    activate(&fixture, &mut store, candidate.clone(), &[OVERLAP]).unwrap();
    candidate["id"] = "unknown".into();
    candidate["parent"] = "absent".into();
    assert!(
        activate(&fixture, &mut store, candidate, &[OVERLAP])
            .unwrap_err()
            .to_string()
            .contains("unknown parent")
    );
    let mut cycle = revision(&store, "fleet");
    cycle["parent"] = "desk".into();
    assert!(
        activate(&fixture, &mut store, cycle, &[DESK])
            .unwrap_err()
            .to_string()
            .contains("cyclic")
    );
    let mut takeover = revision(&store, "desk");
    takeover["parent"] = "overlap".into();
    assert!(activate(&fixture, &mut store, takeover, &[OVERLAP]).is_err());
    assert_eq!(store.records().len(), before + 1);
    assert_eq!(
        store.version(Kind::Layer, "desk").unwrap().value()["parent"],
        "site"
    );
}

#[test]
fn inherited_and_overlapping_ceilings_limit_the_same_grant_after_reopen() {
    let (mut fixture, mut store) = signed_fixture();
    chain(&fixture, &mut store, true);
    let mut sibling = layer("overlap", None, OVERLAP);
    sibling["locks"] = json!([{"id":"query", "highest":"A0"}]);
    sibling["protected"] = json!(["true"]);
    activate(&fixture, &mut store, sibling, &[(OWNER, 1)]).unwrap();
    assert!(
        submit(
            &fixture,
            &mut store,
            "child-grant",
            &[DESK.0],
            &[(DESK.0, SITE.1)]
        )
        .is_err()
    );
    assert!(submit(&fixture, &mut store, "unlisted", &[SITE.0], &[DESK]).is_err());
    let GrantSubmission::Activated(receipt) =
        submit(&fixture, &mut store, "child-grant", &[DESK.0], &[DESK]).unwrap()
    else {
        panic!("expected an activated layer grant")
    };
    assert_eq!(receipt.checks.witnesses.len(), 3);
    assert_eq!(
        receipt
            .checks
            .witnesses
            .iter()
            .filter(|w| w.rule_id.starts_with("layer_lock:"))
            .count(),
        2
    );
    drop(store);
    let mut store = fixture.open().unwrap();

    let vectors: Vec<Value> = serde_json::from_str(SCOPE_CASES).unwrap();
    let mut ids = std::collections::BTreeSet::new();
    for case in &vectors {
        estate(&mut fixture, &case["tags"]);
        let decision = fixture.request(&mut store, 3);
        assert_eq!(
            decision.value()["document"]["autonomy"],
            case["level"],
            "{}: {}",
            case["id"],
            decision.value()
        );
        assert_eq!(
            raised(&decision, "child-grant"),
            case["raised"].as_bool().unwrap(),
            "{}",
            case["id"]
        );
        assert!(
            ids.insert(
                decision.value()["document"]["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            )
        );
    }
    println!(
        "{}/{} proposed L7 scope vectors; live decision IDs distinct",
        vectors.len(),
        vectors.len()
    );

    estate(&mut fixture, &json!(["fleet", "site", "desk"]));
    let before = fixture.request(&mut store, 3);
    let old = hash(store.version(Kind::Layer, "fleet").unwrap().value());
    let mut fleet = revision(&store, "fleet");
    estate(&mut fixture, &json!(["fleet", "site", "desk", "overlap"]));
    let mut rejected = fleet.clone();
    rejected["locks"] = json!([{"id":"no-witness", "scope":"false", "highest":"A0"}]);
    assert!(matches!(
        activate(&fixture, &mut store, rejected, &[(OWNER, 1)]),
        Err(StoreError::Candidate(error)) if matches!(*error, CandidateRejection::Checks { .. })
    ));
    assert_eq!(
        hash(store.version(Kind::Layer, "fleet").unwrap().value()),
        old
    );
    assert_eq!(
        fixture.request(&mut store, 3).value()["document"]["policy_digest"],
        before.value()["document"]["policy_digest"]
    );

    // Change only the grandparent's scope. Supply an independent witness in its new scope.
    estate(
        &mut fixture,
        &json!(["new-fleet", "site", "desk", "overlap"]),
    );
    fleet["scope"] = r#"resource.tags.contains("new-fleet")"#.into();
    let next = hash(&fleet);
    activate(&fixture, &mut store, fleet, &[(OWNER, 1)]).unwrap();
    assert!(fixture.members(&store, 3).contains(&next));
    assert!(!fixture.members(&store, 3).contains(&old));
    estate(&mut fixture, &json!(["fleet", "site", "desk"]));
    let after = fixture.request(&mut store, 3);
    assert_ne!(
        after.value()["document"]["policy_digest"],
        before.value()["document"]["policy_digest"]
    );
    assert!(!raised(&after, "child-grant"));
}

#[cfg(feature = "l2")]
#[test]
fn timed_layer_lock_expires_with_its_signed_layer_still_in_force() {
    let (fixture, mut store) = signed_fixture();
    let mut fleet = layer("fleet", None, FLEET);
    fleet["locks"] = json!([
        {"id": "timed", "highest": "A1", "expires": timestamp(at(4))},
        {"id": "standing", "highest": "A2"}
    ]);
    activate(&fixture, &mut store, fleet, &[(OWNER, 1)]).unwrap();
    assert!(matches!(
        submit(&fixture, &mut store, "first", &[FLEET.0], &[FLEET]).unwrap(),
        GrantSubmission::Activated(_)
    ));

    let (digest, deadline) = store.policy_digest_and_deadline(at(3)).unwrap();
    assert_eq!(deadline, Some(at(4)));
    let before = fixture.request(&mut store, 3);
    assert_eq!(before.value()["document"]["autonomy"], "A1");
    assert_eq!(
        store.policy_digest_and_deadline(at(4)).unwrap(),
        (digest, Some(at(120)))
    );
    let after = fixture.request(&mut store, 4);
    assert_eq!(after.value()["document"]["autonomy"], "A2");

    let GrantSubmission::Activated(receipt) = store
        .submit_grant(
            &fixture.schema,
            &sign(grant("second", &[FLEET.0], 120), &[FLEET]),
            None,
            at(4),
            &fixture.seeds(),
        )
        .unwrap()
    else {
        panic!("expected a grant under the standing layer lock");
    };
    assert_eq!(
        receipt
            .checks
            .witnesses
            .iter()
            .filter(|witness| witness.rule_id.starts_with("layer_lock:"))
            .count(),
        1
    );
}

#[test]
fn stale_or_missing_membership_withholds_layer_raise_and_retains_ceiling() {
    let (mut fixture, mut store) = signed_fixture();
    let mut fleet = layer("fleet", None, FLEET);
    fleet["scope"] = "resource.isolation_supported".into();
    fleet["locks"] = json!([{"id":"limited", "highest":"A1"}]);
    activate(&fixture, &mut store, fleet, &[(OWNER, 1)]).unwrap();
    assert!(matches!(
        submit(&fixture, &mut store, "fleet-grant", &[FLEET.0], &[FLEET]).unwrap(),
        GrantSubmission::Activated(_)
    ));
    let receipt = submit(&fixture, &mut store, "owner-grant", &[OWNER], &[(OWNER, 1)]).unwrap();
    assert!(matches!(receipt, GrantSubmission::Activated(_)));
    let initial = fixture.request(&mut store, 3);
    assert!(raised(&initial, "fleet-grant"));
    assert_eq!(initial.value()["document"]["autonomy"], "A1");

    for (facts, error) in [
        (json!([]), "missing_fact"),
        (
            json!([{"name":"isolation_supported","value":true,"source":"source:edr","confirmed":"2026-12-12T13:05:00Z","fresh_for":"1m"}]),
            "stale_fact",
        ),
    ] {
        fixture.vector["estate"][0]["facts"] = facts;
        estate(&mut fixture, &json!(["fleet"]));
        let decision = fixture.request(&mut store, 3);
        assert!(!raised(&decision, "fleet-grant"));
        assert!(raised(&decision, "owner-grant"));
        assert_eq!(decision.value()["document"]["autonomy"], "A1");
        assert!(
            decision.value()["document"]["errors"]
                .as_array()
                .unwrap()
                .contains(&json!({"grant":"fleet-grant","error":error}))
        );
    }
}

#[test]
fn quorum_counts_only_named_current_keys_of_one_authority() {
    let (fixture, mut store) = signed_fixture();
    chain(&fixture, &mut store, false);
    let mut desk = revision(&store, "desk");
    desk["signers"] = json!([DESK.0, DESK_PEER.0]);
    activate(&fixture, &mut store, desk, &[SITE]).unwrap();
    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = hash(&defaults).into();
    defaults["signatures_needed"] = 2.into();
    activate(&fixture, &mut store, defaults, &[(OWNER, 1)]).unwrap();

    let names = [DESK.0, DESK_PEER.0, OWNER];
    assert!(matches!(
        submit(&fixture, &mut store, "pending", &names, &[DESK, (OWNER, 1)]).unwrap(),
        GrantSubmission::Proposed {
            valid: 1,
            needed: 2
        }
    ));
    let mut list = store.version(Kind::Signers, "").unwrap().value().clone();
    list["replaces"] = hash(&list).into();
    for person_entry in list["people"].as_array_mut().unwrap() {
        if person_entry["id"] == DESK.0 {
            *person_entry = person(ROTATED.0, ROTATED.1, &[]);
        }
    }
    activate(&fixture, &mut store, list, &[(OWNER, 1), (SECOND, 2)]).unwrap();
    assert!(matches!(
        submit(&fixture, &mut store, "pending", &names, &[DESK_PEER]).unwrap(),
        GrantSubmission::Proposed {
            valid: 1,
            needed: 2
        }
    ));
    let GrantSubmission::Activated(receipt) =
        submit(&fixture, &mut store, "pending", &names, &[ROTATED]).unwrap()
    else {
        panic!("expected a complete layer quorum")
    };
    let admitted = receipt.evidence.value()["document"]["signatures"]
        .as_array()
        .unwrap();
    assert_eq!(admitted.len(), 2);
    assert!(
        admitted
            .iter()
            .all(|signature| signature["signer"] != OWNER)
    );
}

#[test]
fn unreadable_active_layer_refuses_before_request_validation_or_pause() {
    let (fixture, mut store) = signed_fixture();
    chain(&fixture, &mut store, true);
    let layer = store.version(Kind::Layer, "fleet").unwrap();
    fs::remove_file(fixture.path(layer.value())).unwrap();
    for pause in [false, true] {
        let evidence = fixture
            .decide(&mut store, at(3), RequestInput::Yaml("["), pause, None)
            .unwrap();
        let decision = &evidence.value()["document"];
        assert_eq!(decision["refusal"], "policy_unreadable");
        assert!(decision["policy_digest"].is_null());
        assert!(decision["compiled_digest"].is_null());
    }
}

#[test]
fn fleet_tightening_matches_the_kodeblue_fixture() {
    // The pinned translator separately verifies the effective fleet mode and
    // host cap. This comparison exercises the mode ceiling through L7.
    let policy: toml::Value = toml::from_str(include_str!(
        "../../../../tools/translators/kodeblue/policy.toml"
    ))
    .unwrap();
    let mode = |source: &toml::Value| match source["mode"].as_str().unwrap() {
        "off" => "A0",
        "recommend" => "A1",
        "contain" => "A3",
        other => panic!("unknown kodeblue mode {other}"),
    };
    let host_mode = mode(&policy["hosts"]["review"]["response"]);
    let fleet_mode = mode(&policy["fleet"]["review"]);
    let (mut fixture, mut store) = signed_fixture();
    estate(&mut fixture, &json!(["review"]));
    submit(
        &fixture,
        &mut store,
        "local-policy",
        &[OWNER],
        &[(OWNER, 1)],
    )
    .unwrap();
    assert_eq!(
        fixture.request(&mut store, 3).value()["document"]["autonomy"],
        host_mode
    );
    let mut fleet = layer("review", None, FLEET);
    fleet["locks"] = json!([{"id":"fleet-mode", "highest":fleet_mode}]);
    activate(&fixture, &mut store, fleet, &[(OWNER, 1)]).unwrap();
    assert_eq!(
        fixture.request(&mut store, 3).value()["document"]["autonomy"],
        host_mode.min(fleet_mode)
    );
    estate(&mut fixture, &json!(["one"]));
    assert_eq!(
        fixture.request(&mut store, 3).value()["document"]["autonomy"],
        host_mode
    );
}
