use super::*;

fn hours() -> Value {
    json!({"zone":"Europe/Madrid","days":["sat"],"from":"09:00","to":"18:00"})
}

#[cfg(feature = "l3")]
#[test]
fn l3_schema_rejects_unknown_conditions_and_invalid_local_schedules() {
    let mut grant = grant("scheduled", &[OWNER], 300);
    grant["conditions"] = json!(["working_hours", "outside_hours"]);
    let error = Document::from_value(grant, Kind::Grant).unwrap_err();
    assert_eq!(error.field, "/conditions/1");

    let fixture = Fixture::new();
    let mut defaults = fixture.vector["defaults"].clone();
    for (field, value) in [
        ("zone", json!("Madrid")),
        ("days", json!(["saturday"])),
        ("from", json!("9:00")),
        ("to", json!("08:00")),
        ("to", json!("24:00")),
    ] {
        defaults["working_hours"] = hours();
        defaults["working_hours"][field] = value;
        let error = Document::from_value(defaults.clone(), Kind::Defaults).unwrap_err();
        assert!(error.field.starts_with(&format!("/working_hours/{field}")));
    }
}

#[cfg(feature = "l3")]
#[test]
fn l3_execution_reloads_the_required_facts_and_enforces_freshness() {
    use crate::estate::store::EstateStore;

    let cases = [
        ("someone_on_call", json!(false), 0, None),
        ("change_freeze", json!(true), 0, None),
        ("someone_on_call", json!(true), -30, Some("stale_fact")),
        ("change_freeze", json!(false), -30, Some("stale_fact")),
        (
            "someone_on_call",
            json!("unreadable"),
            0,
            Some("evaluation"),
        ),
        ("change_freeze", Value::Null, 0, Some("missing_fact")),
        ("working_hours", Value::Null, 0, None),
    ];
    for (changed_fact, changed_value, refreshed, error) in cases {
        let fixture = Fixture::new();
        let mut store = fixture.ready(1);
        let estate = EstateStore::open(fixture.root.path().join("estate-fixture")).unwrap();
        let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
        defaults["replaces"] = json!(hash(&defaults));
        defaults["working_hours"] = hours();
        let (decided, executed) = if changed_fact == "working_hours" {
            defaults["working_hours"]["to"] = json!("15:32");
            (50, 51) // 15:31:59 then 15:32:00 Madrid time.
        } else {
            (2, 3)
        };
        store
            .activate_version(&fixture.schema, &sign(defaults, &[(OWNER, 1)]), at(1), &[])
            .unwrap();
        let mut conditional = grant("scheduled", &[OWNER], 300);
        conditional["conditions"] = json!(["working_hours", "someone_on_call", "no_change_freeze"]);
        store
            .submit_grant(
                &fixture.schema,
                &sign(conditional, &[(OWNER, 1)]),
                None,
                at(1),
                &[],
            )
            .unwrap();

        let import = |seconds: i64, changed: bool| {
            let mut assets = fixture.vector["estate"].as_array().unwrap().clone();
            for (name, id, initial) in [
                ("someone_on_call", "source:on-call", true),
                ("change_freeze", "source:change-freeze", false),
            ] {
                let affected = changed && name == changed_fact;
                if affected && changed_value.is_null() {
                    continue;
                }
                let (value, confirmed) = if affected {
                    (changed_value.clone(), at(refreshed))
                } else {
                    (json!(initial), at(seconds - 1))
                };
                assets.push(json!({
                    "kind":"asset", "spec":"adf/0.1", "id":id, "type":"source",
                    "owner":OWNER, "criticality":1, "depends_on":[], "dependents":[], "reachable_by":[],
                    "tags":[], "shared_writable":false, "source":"source:inventory",
                    "confirmed":timestamp(at(seconds)), "fresh_for":"1m", "facts":[{
                        "name":name, "source":id, "value":value,
                        "confirmed":timestamp(confirmed), "fresh_for":"30s"
                    }]
                }));
            }
            estate
                .import(
                    &json!({
                        "format":1, "observed":timestamp(at(seconds)), "assets":assets
                    })
                    .to_string(),
                )
                .unwrap();
        };
        let runtime = || RuntimeSnapshot {
            pause: Some(false),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: &fixture.rechecks,
        };
        import(decided, false);
        let (_, snapshot) = estate.snapshot_at(at(decided)).unwrap().unwrap();
        let decision = store
            .decide(
                &fixture.schema,
                PolicyRequest {
                    now: at(decided),
                    request: RequestInput::Decoded(fixture.request.value()),
                    asking: None,
                    runtime: runtime(),
                },
                &ATTRIBUTION,
                || Ok(Some(&snapshot)),
                |_| None,
            )
            .unwrap();
        assert_eq!(decision.value()["document"]["autonomy"], "A3");
        let allow = text(&decision.value()["decision"]);
        assert!(
            store
                .recheck_allow(
                    &fixture.schema,
                    allow,
                    ExecutionRecheck {
                        now: at(decided),
                        runtime: runtime()
                    },
                    &ATTRIBUTION,
                    || Ok(Some(&snapshot)),
                    |_| None,
                )
                .unwrap()
        );

        import(executed, true);
        let (_, snapshot) = estate.snapshot_at(at(executed)).unwrap().unwrap();
        assert!(
            !store
                .recheck_allow(
                    &fixture.schema,
                    allow,
                    ExecutionRecheck {
                        now: at(executed),
                        runtime: runtime()
                    },
                    &ATTRIBUTION,
                    || Ok(Some(&snapshot)),
                    |_| None,
                )
                .unwrap(),
            "{changed_fact}: {changed_value}"
        );
        let record = store.records().last().unwrap().value();
        assert_eq!(record["document"]["outcome"], "refuse");
        assert_eq!(record["document"]["autonomy"], Value::Null);
        assert_eq!(
            record["document"]["errors"],
            match error {
                Some(error) => json!([{"grant":"scheduled", "error":error}]),
                None => json!([]),
            }
        );
    }
}

#[cfg(all(feature = "l3", feature = "l4"))]
#[test]
fn schedule_and_authenticated_origin_must_both_match() {
    use crate::later::l4::Origin;

    let fixture = Fixture::new();
    let mut store = fixture.ready(1);
    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = json!(hash(&defaults));
    defaults["working_hours"] = hours();
    defaults["working_hours"]["to"] = json!("15:32");
    store
        .activate_version(&fixture.schema, &sign(defaults, &[(OWNER, 1)]), at(1), &[])
        .unwrap();

    let mut grant = grant("scheduled", &[OWNER], 300);
    grant["conditions"] = json!(["working_hours"]);
    grant["origins"] = json!(["person_started"]);
    store
        .submit_grant(
            &fixture.schema,
            &sign(grant, &[(OWNER, 1)]),
            None,
            at(1),
            &[],
        )
        .unwrap();

    for (seconds, origin, expected) in [
        (50, Some(Origin::PersonStarted), "A3"),
        (50, Some(Origin::UnattendedAgent), "A1"),
        (50, None, "A1"),
        (51, Some(Origin::PersonStarted), "A1"),
        (51, Some(Origin::UnattendedAgent), "A1"),
    ] {
        let result = fixture
            .decide(
                &mut store,
                at(seconds),
                RequestInput::bind(fixture.request.value(), origin),
                false,
                None,
            )
            .unwrap();
        assert_eq!(
            result.value()["document"]["autonomy"],
            expected,
            "seconds={seconds}, origin={origin:?}"
        );
    }
}

#[cfg(not(feature = "l3"))]
#[test]
fn disabled_l3_retains_signed_history_and_applies_b6_by_kind() {
    let fixture = Fixture::new();
    let mut store = fixture.ready(1);
    // Write signed historical activations as a previously enabled build would.
    // The ordinary operational parser rejects the same inputs.
    let archive = |store: &mut AuthorityStore, kind, mut value: Value, now| {
        value["signatures"] = json!([{"signer":OWNER,"signature":signature(&value, 1)}]);
        let error = Document::from_value(value.clone(), kind).unwrap_err();
        assert_eq!(error.problem, crate::formats::Problem::Unsupported);
        let document = Document::from_recorded(value, kind).unwrap();
        let change = store
            .state
            .activation(document.clone(), OWNER, &store.ledger_key, now)
            .unwrap();
        store.files.stage(change.activated_document()).unwrap();
        store
            .ledger
            .transition(
                Transition::Activated {
                    document: AuthenticatedDocument::from_store(&document),
                    statement: None,
                },
                now,
            )
            .unwrap();
        store.state.apply(change);
    };

    let mut grant = grant("scheduled", &[OWNER], 30);
    grant["conditions"] = json!(["working_hours"]);
    archive(&mut store, Kind::Grant, grant, at(1));
    drop(store);
    let mut store = fixture.open().unwrap();
    let decision = fixture.request(&mut store, 2);
    assert_eq!(decision.value()["document"]["outcome"], "require_approval");
    assert_eq!(
        decision.value()["document"]["raised_by"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = json!(hash(&defaults));
    defaults["working_hours"] = hours();
    archive(&mut store, Kind::Defaults, defaults, at(3));
    drop(store);
    let mut store = fixture.open().unwrap();
    let refused = fixture
        .decide(
            &mut store,
            at(4),
            RequestInput::Yaml("malformed: ["),
            true,
            None,
        )
        .unwrap();
    let refused = &refused.value()["document"];
    assert_eq!(refused["refusal"], "policy_unreadable");
    assert_eq!(refused["policy_digest"], Value::Null);
}
