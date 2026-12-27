use super::*;
use chrono::{Duration as Span, Timelike};
use homefield::{
    authority::policy_digest::GrantStatus,
    gate::decide::{DecisionId, DecisionInput, decide},
};

const CLEAR: &str = "host:clear";

fn fixture() -> Fixture {
    Fixture::with_assets(|now| {
        vec![json!({
            "kind":"asset","spec":"adf/0.1","id":CLEAR,"type":"server","owner":OWNER,
            "criticality":2,"depends_on":[],"dependents":[],"reachable_by":[],
            "tags":[],"shared_writable":false,"source":SOURCE,
            "confirmed":timestamp(now),"fresh_for":"7d","facts":[],
        })]
    })
}

fn owner(fixture: &Fixture, operation: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_homefield"));
    command.arg(operation).arg(&fixture.root);
    command
}

fn review(fixture: &Fixture, id: &str) -> Value {
    let output = owner(fixture, "review-proposal").arg(id).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn request(fixture: &Fixture, target: &str) -> Value {
    let mut request = fixture.request(target, &[]);
    request["kind"] = json!("action_request");
    request["spec"] = json!("adf/0.1");
    request["requested_by"] = json!(PLANNER);
    request
}

fn frozen_decisions(fixture: &Fixture) -> Vec<Value> {
    let now = fixture.now.with_nanosecond(0).unwrap() + Span::hours(1);
    let store = open_store(&fixture.root);
    let schema = fact_schema().unwrap();
    let policy = store.compile(&schema, now).unwrap();
    let (_, estate) = EstateStore::open(fixture.root.join("estate"))
        .unwrap()
        .snapshot_at(now)
        .unwrap()
        .unwrap();

    [CLEAR, TARGET, "host:absent"]
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            decide(
                DecisionInput {
                    id: DecisionId::new(format!("d-{}", index + 1)).unwrap(),
                    now,
                    policy: Ok(&policy),
                    request: RequestInput::Decoded(&request(fixture, target)),
                    runtime: RuntimeSnapshot {
                        pause: Some(false),
                        hourly_count: Some(0),
                        ledger_writable: true,
                        rechecks: &BTreeMap::new(),
                    },
                },
                || Ok(Some(&estate)),
                |_| None,
            )
        })
        .collect()
}

fn sign_externally(fixture: &Fixture, mut draft: Value, name: &str) -> PathBuf {
    let private = fixture.parent.path().join("owner-test-key");
    key(7).write_openssh_file(&private, LineEnding::LF).unwrap();
    let canonical = fixture.parent.path().join(name);
    fs::write(&canonical, canonical_document(&draft).unwrap()).unwrap();
    let output = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "adf", "-f"])
        .arg(private)
        .arg(&canonical)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    draft["state"] = json!("proposed");
    draft["signatures"] = json!([{
        "signer": OWNER, "signature": fs::read_to_string(canonical.with_extension("sig")).unwrap(),
    }]);
    let signed = canonical.with_extension("json");
    fs::write(&signed, draft.to_string()).unwrap();
    signed
}

#[tokio::test]
async fn proposals_stay_out_of_policy_and_either_signed_candidate_can_claim_the_id() {
    let cases = decode_signing_draft(include_str!("../vectors/later/l8/candidates.yaml")).unwrap();
    for first_signed in [1, 0] {
        let fixture = fixture();
        let baseline = frozen_decisions(&fixture);
        assert_eq!(baseline[0]["autonomy"], "A2");
        let server = fixture.start().await;
        let mut reader = Client::connect(&fixture.socket, 1).await.unwrap();
        let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
        let mut other = Client::connect(&fixture.socket, 3).await.unwrap();

        let mut evidence = fixture.finding(FINDING, CLEAR, SOURCE);
        evidence["observed"] = json!(timestamp(fixture.now - Span::seconds(5)));
        let earlier = reader.success("submit_finding", evidence.clone()).await["id"].clone();
        evidence["id"] = json!("future");
        evidence["observed"] = json!(timestamp(fixture.now + Span::hours(1)));
        let future = reader.success("submit_finding", evidence).await["id"].clone();
        planner.success("read_findings", json!({})).await;

        let first = json!({
            "kind":"grant_proposal","spec":"adf/0.1","id":"first","proposed_by":PLANNER,
            "findings":[earlier],"grant":cases["grant"],
        });
        let mut second = first.clone();
        second["id"] = json!("second");
        second["grant"]["scope"] = cases["alternate_scope"].clone();
        let proposals = [first, second];
        let first = &proposals[0];

        reader
            .rejected("propose_grant", first.clone(), "tool_unavailable")
            .await;
        other
            .rejected("propose_grant", first.clone(), "invalid_grant_proposal")
            .await;
        planner
            .rejected("activate", first["grant"].clone(), "tool_unavailable")
            .await;
        planner
            .rejected("grant", first["grant"].clone(), "tool_unavailable")
            .await;
        for case in cases["validation"].as_array().unwrap() {
            let mut invalid = first.clone();
            let path = case["field"].as_str().unwrap();
            let (parent, field) = path.rsplit_once('/').unwrap();
            invalid.pointer_mut(parent).unwrap()[field] = case["value"].clone();
            planner
                .rejected("propose_grant", invalid, case["error"].as_str().unwrap())
                .await;
        }
        let tools = planner.rpc("tools/list", json!({})).await;
        let tool = tools["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "propose_grant")
            .unwrap();
        let schema = &tool["inputSchema"];
        assert!(!schema.to_string().contains("\"$ref\""), "{schema}");
        let properties = &schema["properties"]["grant"]["properties"];
        assert_eq!(properties["id"]["type"], "string");
        assert_eq!(properties["expires"]["format"], "adf-utc-second");
        assert!(properties["minimum_strength"]["enum"].is_array());
        assert!(properties["highest_band"]["enum"].is_array());
        if cfg!(feature = "l12") {
            assert_eq!(properties["finding_classes"]["type"], "array");
            assert_eq!(properties["finding_classes"]["items"]["type"], "string");
            let required = schema["properties"]["grant"]["required"]
                .as_array()
                .unwrap();
            assert!(!required.contains(&json!("finding_classes")));
        } else {
            assert!(properties.get("finding_classes").is_none());
        }

        let mut invalid = first.clone();
        invalid["findings"] = json!([future]);
        planner
            .rejected(
                "propose_grant",
                invalid.clone(),
                "invalid_proposal_evidence",
            )
            .await;
        invalid.as_object_mut().unwrap().remove("findings");
        planner
            .rejected("propose_grant", invalid, "invalid_grant_proposal")
            .await;

        let finding_hash = sha256(FINDING.as_bytes());
        let finding_path = fixture
            .root
            .join("findings")
            .join(format!("{}.json", &finding_hash[7..]));
        let saved_finding = fs::read(&finding_path).unwrap();
        fs::remove_file(&finding_path).unwrap();
        planner
            .rejected("propose_grant", first.clone(), "invalid_proposal_evidence")
            .await;
        fs::write(finding_path, saved_finding).unwrap();

        for proposal in &proposals {
            let receipt = json!({"id": proposal["id"], "state":"proposed"});
            assert_eq!(
                planner.success("propose_grant", proposal.clone()).await,
                receipt
            );
            assert_eq!(
                planner.success("propose_grant", proposal.clone()).await,
                receipt
            );
        }
        let mut conflict = proposals[1].clone();
        conflict["id"] = first["id"].clone();
        planner
            .rejected("propose_grant", conflict, "proposal_conflict")
            .await;
        drop(server);

        let candidate = &proposals[first_signed];
        let rejected = &proposals[1 - first_signed];
        for proposal in &proposals {
            let stored = review(&fixture, proposal["id"].as_str().unwrap());
            assert_eq!(stored["state"], "proposed");
            assert_eq!(stored["proposal"]["proposed_by"], PLANNER);
            assert_eq!(stored["proposal"]["findings"], json!([FINDING]));
            assert_eq!(stored["proposal"]["grant"], proposal["grant"]);
        }
        let edited_path = fs::read_dir(fixture.root.join("grant-proposals"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                let stored: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
                stored["proposal"]["id"] == rejected["id"]
            })
            .unwrap();
        let mut edited: Value = serde_json::from_slice(&fs::read(&edited_path).unwrap()).unwrap();
        edited["proposal"]["grant"]["state"] = json!("active");
        fs::write(&edited_path, edited.to_string()).unwrap();
        assert!(
            !owner(&fixture, "review-proposal")
                .arg(rejected["id"].as_str().unwrap())
                .output()
                .unwrap()
                .status
                .success()
        );
        assert_eq!(frozen_decisions(&fixture), baseline);
        assert_eq!(
            open_store(&fixture.root)
                .grant_status("shared-candidate", fixture.now)
                .unwrap(),
            None
        );

        let unsigned = fixture.parent.path().join("unsigned.json");
        let mut forged = candidate["grant"].clone();
        forged["state"] = json!("active");
        forged["signatures"] = json!([]);
        fs::write(&unsigned, forged.to_string()).unwrap();
        let output = owner(&fixture, "grant").arg(unsigned).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("no valid signature"));

        let signed = sign_externally(&fixture, candidate["grant"].clone(), "candidate");
        let output = owner(&fixture, "grant").arg(&signed).output().unwrap();
        assert!(!output.status.success());
        assert_eq!(
            open_store(&fixture.root)
                .grant_status("shared-candidate", fixture.now)
                .unwrap(),
            Some(GrantStatus::Proposed)
        );
        assert_eq!(
            review(&fixture, candidate["id"].as_str().unwrap())["state"],
            "proposed"
        );
        assert_eq!(frozen_decisions(&fixture), baseline);

        let witnesses = fixture.parent.path().join("witnesses.json");
        fs::write(&witnesses, json!([request(&fixture, TARGET)]).to_string()).unwrap();
        let output = owner(&fixture, "grant")
            .args([&signed, Path::new("--witnesses"), &witnesses])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let changed = frozen_decisions(&fixture);
        assert_eq!(changed[0]["autonomy"], "A3");
        assert_eq!(changed[1]["autonomy"], baseline[1]["autonomy"]);
        assert_ne!(changed[0]["policy_digest"], baseline[0]["policy_digest"]);
        assert_ne!(
            changed[0]["compiled_digest"],
            baseline[0]["compiled_digest"]
        );

        let signed = sign_externally(&fixture, rejected["grant"].clone(), "conflict");
        let output = owner(&fixture, "grant")
            .args([&signed, Path::new("--witnesses"), &witnesses])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("grant identifier is already reserved")
        );
        assert_eq!(frozen_decisions(&fixture), changed);
    }
}

#[tokio::test]
async fn shadow_proposals_use_shadow_findings_and_stay_in_separate_review_storage() {
    let fixture = fixture();
    let harness = fixture.parent.path().join("harness.json");
    fs::write(
        &harness,
        json!({
            "agent": PLANNER, "model": "fixture", "harness": "l8 shadow replay",
            "settings_digest": sha256(b"l8 shadow replay"),
        })
        .to_string(),
    )
    .unwrap();
    let mut command = fixture.command();
    command.arg("--shadow").arg(&harness);
    let server = fixture.start_command(command).await;
    let mut reader = Client::connect(&fixture.socket, 1).await.unwrap();
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    let mut other = Client::connect(&fixture.socket, 3).await.unwrap();
    let mut evidence = fixture.finding(FINDING, CLEAR, SOURCE);
    evidence["observed"] = json!(timestamp(fixture.now - Span::seconds(5)));
    let reference = reader.success("submit_finding", evidence).await["id"].clone();
    let cases = decode_signing_draft(include_str!("../vectors/later/l8/candidates.yaml")).unwrap();
    let proposal = json!({
        "kind":"grant_proposal","spec":"adf/0.1","id":"shadow-draft","proposed_by":PLANNER,
        "findings":[reference],"grant":cases["grant"],
    });
    let mut other_proposal = proposal.clone();
    other_proposal["proposed_by"] = json!("agent:other-planner");
    other
        .rejected(
            "propose_grant",
            other_proposal,
            "shadow_harness_identity_mismatch",
        )
        .await;
    planner.success("read_findings", json!({})).await;
    planner.success("propose_grant", proposal.clone()).await;
    let missing = owner(&fixture, "review-proposal")
        .arg("shadow-draft")
        .output()
        .unwrap();
    assert!(!missing.status.success());
    let found = owner(&fixture, "review-proposal")
        .args(["shadow-draft", "--shadow"])
        .output()
        .unwrap();
    assert!(
        found.status.success(),
        "{}",
        String::from_utf8_lossy(&found.stderr)
    );
    let stored: Value = serde_json::from_slice(&found.stdout).unwrap();
    assert_eq!(stored["proposal"]["findings"], json!([FINDING]));
    drop(server);

    let _server = fixture.start().await;
    let mut planner = Client::connect(&fixture.socket, 2).await.unwrap();
    assert_eq!(
        planner.success("read_findings", json!({})).await["findings"],
        json!([])
    );
    planner
        .rejected("propose_grant", proposal, "invalid_proposal_evidence")
        .await;
}
