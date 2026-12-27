use super::*;

#[cfg(not(feature = "l12"))]
#[test]
fn core_only_reopens_history_but_ignores_the_l12_grant() {
    let fixture = Fixture::new();
    let mut store = fixture.ready(1);
    let class = sign(
        json!({
            "kind": "finding_class", "spec": "adf/0.1", "id": "auth.bruteforce",
            "subject": ["host"], "producers": [
                {"id": "rule:fixture-detection", "deterministic": true}
            ], "replaces": null,
        }),
        &[(OWNER, 1)],
    );
    store
        .activate_version(&fixture.schema, &class, at(0), &[])
        .unwrap();
    let mut raw = grant("archived-l12", &[OWNER], 300);
    raw["finding_classes"] = json!(["auth.bruteforce"]);
    raw["signatures"] = json!([{"signer": OWNER, "signature": signature(&raw, 1)}]);
    let error = parse_document(&raw.to_string()).unwrap_err();
    assert_eq!(error.kind, Some(Kind::Grant));
    assert_eq!(error.field, "/finding_classes");
    assert_eq!(error.problem, crate::formats::Problem::Unsupported);

    // This simulates an activation already committed by an L12 build. The
    // record and its signatures go through the ordinary ledger recovery.
    let archived = Document::from_activated_value(raw, Kind::Grant).unwrap();
    let change = store
        .state
        .activation(archived.clone(), &store.installer, &store.ledger_key, at(1))
        .unwrap();
    store.files.stage(change.activated_document()).unwrap();
    store
        .ledger
        .transition(
            Transition::Activated {
                document: AuthenticatedDocument::from_store(&archived),
                statement: None,
            },
            at(1),
        )
        .unwrap();
    drop(store);
    let mut store = fixture.open().unwrap();
    let decision = fixture.request(&mut store, 2);
    assert_eq!(
        decision.value()["document"]["raised_by"],
        json!([{"default": "low.single", "level": "A1"}])
    );
    assert!(!fixture.members(&store, 2).contains(&hash(archived.value())));
}

#[cfg(feature = "l12")]
#[test]
fn externally_signed_spec_grant_activates_against_the_signed_catalog() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let fixture = Fixture::new();
    let owner_path = fixture.root.path().join("l12-owner");
    let generated = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&owner_path)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let sign_external = |mut raw: Value| {
        let mut child = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "adf", "-f"])
            .arg(&owner_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(canonical_document(&raw).unwrap().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        raw["signatures"] =
            json!([{"signer": OWNER, "signature": String::from_utf8(output.stdout).unwrap()}]);
        document(&raw)
    };

    let mut store = fixture.open().unwrap();
    let vector = decode_signing_draft(
        &fs::read_to_string(".adf-spec/spec/conformance/core/ban-unregistered-address.yaml")
            .unwrap(),
    )
    .unwrap();
    let now = text(&vector["state"]["now"])
        .parse::<DateTime<Utc>>()
        .unwrap();
    let schema = FactSchema::new([("blocked", FactType::Bool)]).unwrap();
    store
        .bootstrap(
            &schema,
            &sign_external(json!({
                "kind": "signers", "spec": "adf/0.1", "replaces": null,
                "people": [{"id": OWNER, "signs": ["rules", "approvals"],
                    "key": fs::read_to_string(owner_path.with_extension("pub")).unwrap().trim()}]
            })),
            now,
        )
        .unwrap();
    let mut defaults = vector["defaults"].clone();
    defaults["matrix"]["moderate"]["mechanical"] = json!("A1");
    store
        .activate_version(&schema, &sign_external(defaults), now, &[])
        .unwrap();
    let class = sign_external(vector["finding_classes"][0].clone());
    store.activate_version(&schema, &class, now, &[]).unwrap();

    let request = document(&vector["request"]);
    let estate = Snapshot::new(vector["estate"].as_array().unwrap().iter().map(document)).unwrap();
    let finding = document(&vector["findings"][0]);
    let producer = text(&finding.value()["produced_by"]);
    let rechecks = BTreeMap::from([("f-3001".into(), Recheck::Holds)]);
    let cited = [crate::authority::candidate::WitnessFinding {
        document: &finding,
        authenticated_producer: producer,
    }];
    let seeds = [WitnessSeed {
        id: "spec-cited-detection",
        request: &request,
        estate: Some(&estate),
        findings: &cited,
        rechecks: &rechecks,
    }];
    let mut action = vector["catalog"][0].clone();
    action["reversibility"]["undo"] = Value::Null;
    action["lease"] = json!("none");
    store
        .activate_version(&schema, &sign_external(action), now, &seeds)
        .unwrap();

    let raw = decode_signing_draft(include_str!(
        "../../../../tests/vectors/later/l12/spec-grant.yaml"
    ))
    .unwrap();
    let mut unknown = raw.clone();
    unknown["finding_classes"] = json!(["auth.bruteforce", "auth.unregistered"]);
    let error = store
        .submit_grant(&schema, &sign_external(unknown), None, now, &seeds)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unknown grant finding class auth.unregistered")
    );

    let grant = sign_external(raw);
    assert_eq!(grant.value()["expires"], "2027-06-30T00:00:00Z");
    assert!(matches!(
        store
            .submit_grant(&schema, &grant, None, now, &seeds)
            .unwrap(),
        GrantSubmission::Activated(_)
    ));
    drop(store);
    let mut store = fixture.open().unwrap();
    let record = store
        .decide(
            &schema,
            PolicyRequest {
                now,
                request: RequestInput::Decoded(request.value()),
                asking: None,
                runtime: RuntimeSnapshot {
                    pause: Some(false),
                    hourly_count: Some(0),
                    ledger_writable: true,
                    rechecks: &rechecks,
                },
            },
            &ATTRIBUTION,
            || Ok(Some(&estate)),
            |id| (finding.value()["id"] == id).then_some((&finding, producer)),
        )
        .unwrap();
    let result = &record.value()["document"];
    assert_eq!(result["outcome"], "allow");
    assert_eq!(result["autonomy"], "A3");
    assert!(
        result["raised_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"grant": "block-ssh-bruteforce", "level": "A3"}))
    );
    let expired = "2027-06-30T00:00:00Z".parse().unwrap();
    assert!(
        !store
            .compile(&schema, expired)
            .unwrap()
            .rule_index()
            .contains_key("grant:block-ssh-bruteforce")
    );
}
