use super::*;

#[test]
fn published_second_pass_decisions() {
    let mut passed = 0;
    for vector in cases() {
        let Pass::Second {
            asking_decision,
            approvals,
        } = &vector.inputs.state.pass
        else {
            continue;
        };
        // Appendix C supplies signature, approval-key and timing evidence.
        // The asking document and its expiry are absent from the vector.
        let evidence = approvals
            .iter()
            .map(|document| ApprovalEvidence {
                document,
                signature_verified: true,
                before_asking_deadline: true,
            })
            .collect::<Vec<_>>();
        vector
            .check(|input| {
                Ok::<_, Infallible>(
                    Replay::new(input)
                        .with_approval_pass(ApprovalPass {
                            asking_decision,
                            approvals: &evidence,
                        })
                        .run::<false>(id(passed), None),
                )
            })
            .unwrap_or_else(|error| panic!("{error}"));
        passed += 1;
    }
    assert_eq!(passed, 5);
}

fn ask(input: &Inputs) -> Value {
    let decision = Replay::new(input).run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["outcome"], "require_approval");
    assert_eq!(decision["computed"]["band"], "moderate");
    decision
}

fn answer(asking: &Value, approver: &str, decided: &str) -> Value {
    json!({
        "kind": "approval",
        "spec": "adf/0.1",
        "decision": document_hash(asking).unwrap(),
        "request_hash": asking["request_hash"],
        "approver": approver,
        "answer": "approve",
        "decided": decided
    })
}

fn verified<'a>(asking: &Value, document: &'a Value) -> ApprovalEvidence<'a> {
    let decided = DateTime::parse_from_rfc3339(document["decided"].as_str().unwrap()).unwrap();
    let expiry =
        DateTime::parse_from_rfc3339(asking["approval"]["expires"].as_str().unwrap()).unwrap();
    ApprovalEvidence {
        document,
        signature_verified: true,
        before_asking_deadline: decided < expiry,
    }
}

fn decide_again(input: &Inputs, asking: &Value, approvals: &[ApprovalEvidence<'_>]) -> Value {
    let decision = Replay::new(input)
        .with_approval_pass(ApprovalPass {
            asking_decision: &document_hash(asking).unwrap(),
            approvals,
        })
        .run::<false>(id(1), None);
    assert_decision(&decision);
    assert_ne!(decision["id"], asking["id"]);
    assert_eq!(decision["request_hash"], asking["request_hash"]);
    decision
}

#[test]
fn current_grant_and_reached_limit_both_allow_at_a1_with_approvals() {
    let mut input = inputs("approved-request-allowed");
    let asking = ask(&input);
    let approval = answer(&asking, OWNER, "2026-12-12T14:55:00Z");
    let hash = document_hash(&approval).unwrap();
    // The approval arrived before the original 30m deadline. The new 2m
    // approval deadline is irrelevant to that arrival.
    input.state.now = "2026-12-12T15:05:00Z".into();
    input.grants = inputs("two-grants-highest-level").grants;
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults["approval"]["moderate"]["deadline"] = json!("2m");
    defaults.insert("decision_valid_for".into(), json!("12m"));

    for count in [0, 20] {
        input.state.rate_limit_counts =
            Read::Readable([("isolate_host".into(), Read::Readable(count))].into());
        let ordinary = decide_again(&input, &asking, &[]);
        if count == 0 {
            assert_eq!(ordinary["outcome"], "allow");
            assert_eq!(ordinary["autonomy"], "A3");
        } else {
            assert_eq!(ordinary["outcome"], "require_approval");
            assert_eq!(
                ordinary["lowered_by"],
                json!([
                    {"rate_limit": "isolate_host", "highest": "A1"}
                ])
            );
        }
        assert_eq!(ordinary["approvals"], json!([]));

        let allowed = decide_again(&input, &asking, &[verified(&asking, &approval)]);
        assert_eq!(allowed["outcome"], "allow");
        assert_eq!(allowed["autonomy"], "A1");
        assert_eq!(allowed["raised_by"], ordinary["raised_by"]);
        assert_eq!(allowed["lowered_by"], ordinary["lowered_by"]);
        assert_eq!(allowed["lease"], "1h");
        assert_eq!(allowed["valid_until"], "2026-12-12T15:17:00Z");
        assert!(allowed["approval"].is_null());
        assert_eq!(allowed["approvals"], json!([hash]));
    }
}

#[test]
fn changed_facts_select_the_current_bands_approvers() {
    let mut input = inputs("approved-request-allowed");
    let asking = ask(&input);
    let owner = answer(&asking, OWNER, "2026-12-12T14:34:00Z");
    let backup = answer(&asking, BACKUP, "2026-12-12T14:35:00Z");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["criticality"] = json!(3);
    input.state.now = "2026-12-12T14:36:00Z".into();
    let advice = decide_again(&input, &asking, &[verified(&asking, &owner)]);
    assert_eq!(advice["computed"]["band"], "high");
    assert_eq!(advice["outcome"], "advise");
    assert_eq!(advice["autonomy"], "A0");
    assert_eq!(advice["approvals"], json!([]));

    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    grants.push(json!({
        "kind": "grant", "spec": "adf/0.1", "id": "allow-preparation",
        "state": "active", "signers": [OWNER], "expires": "2027-06-30T00:00:00Z",
        "scope": "true", "action_types": ["isolate_host"], "level": "A1",
        "minimum_strength": "single", "highest_band": "high"
    }));
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults["approval"]["high"] = json!({"approvers": [BACKUP], "needed": 1, "deadline": "8m"});

    let asking_again = decide_again(&input, &asking, &[verified(&asking, &owner)]);
    let asking_again_hash = document_hash(&asking_again).unwrap();
    assert_ne!(asking_again_hash, document_hash(&asking).unwrap());
    assert_eq!(asking_again["outcome"], "require_approval");
    assert_eq!(asking_again["computed"]["band"], "high");
    assert_eq!(
        asking_again["approval"],
        json!({
            "approvers": [BACKUP], "needed": 1, "deadline": "8m", "expires": "2026-12-12T14:44:00Z"
        })
    );
    assert_eq!(asking_again["approvals"], json!([]));
    let still_asking = Replay::new(&input)
        .with_approval_pass(ApprovalPass {
            asking_decision: &asking_again_hash,
            approvals: &[verified(&asking_again, &backup)],
        })
        .run::<false>(id(2), None);
    assert_decision(&still_asking);
    assert_eq!(still_asking["outcome"], "require_approval");
    assert_eq!(still_asking["approvals"], json!([]));

    let allowed = decide_again(&input, &asking, &[verified(&asking, &backup)]);
    assert_eq!(allowed["outcome"], "allow");
    assert_eq!(
        allowed["approvals"],
        json!([document_hash(&backup).unwrap()])
    );
}

#[test]
fn approval_filter_checks_bindings_answer_identity_verification_and_deadline() {
    let mut input = inputs("approved-request-allowed");
    let asking = ask(&input);
    input.state.now = "2026-12-12T15:02:00Z".into();
    let owner = answer(&asking, OWNER, "2026-12-12T14:34:00Z");
    let mut wrong_request = owner.clone();
    wrong_request["request_hash"] = json!(document_hash(&json!({})).unwrap());
    let mut rejection = owner.clone();
    rejection["answer"] = json!("reject");
    let mut late = owner.clone();
    late["decided"] = asking["approval"]["expires"].clone();
    let unlisted = answer(&asking, BACKUP, "2026-12-12T14:34:00Z");
    let mut unverified = verified(&asking, &owner);
    unverified.signature_verified = false;

    let approvals = [
        verified(&asking, &wrong_request),
        verified(&asking, &rejection),
        verified(&asking, &late),
        verified(&asking, &unlisted),
        unverified,
    ];
    let result = decide_again(&input, &asking, &approvals);
    assert_eq!(result["outcome"], "require_approval");
    assert_eq!(result["approvals"], json!([]));
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["lease"] = json!("15m");
    let independently_allowed = decide_again(&input, &asking, &approvals);
    assert_eq!(independently_allowed["computed"]["band"], "low");
    assert_eq!(independently_allowed["outcome"], "allow");
    assert_eq!(independently_allowed["autonomy"], "A2");
    assert_eq!(independently_allowed["approvals"], json!([]));
}

#[test]
fn repeated_votes_count_once_under_a_changed_quorum() {
    let mut input = inputs("approved-request-allowed");
    let asking = ask(&input);
    let owner = answer(&asking, OWNER, "2026-12-12T14:34:00Z");
    let repeated = answer(&asking, OWNER, "2026-12-12T14:35:00Z");
    let backup = answer(&asking, BACKUP, "2026-12-12T14:36:00Z");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults["approval"]["moderate"]["approvers"] = json!([OWNER, BACKUP]);
    defaults["approval"]["moderate"]["needed"] = json!(2);
    input.state.now = "2026-12-12T14:37:00Z".into();

    let unique_hash = document_hash(&owner)
        .unwrap()
        .min(document_hash(&repeated).unwrap());
    let expected = json!([document_hash(&backup).unwrap(), unique_hash]);
    let mut approvals = [&owner, &repeated, &backup].map(|vote| verified(&asking, vote));
    let insufficient = decide_again(&input, &asking, &approvals[..2]);
    assert_eq!(insufficient["outcome"], "require_approval");
    assert_eq!(insufficient["approval"]["needed"], 2);
    assert_eq!(insufficient["approvals"], json!([]));
    let allowed = decide_again(&input, &asking, &approvals);
    assert_eq!(allowed["outcome"], "allow");
    assert_eq!(allowed["autonomy"], "A1");
    assert_eq!(allowed["approvals"], expected);
    approvals.reverse();
    assert_eq!(decide_again(&input, &asking, &approvals), allowed);
}

#[test]
fn mandatory_reads_and_early_exits_take_precedence_over_approval() {
    let mut input = inputs("approved-request-allowed");
    let asking = ask(&input);
    let asking_hash = document_hash(&asking).unwrap();
    let owner = answer(&asking, OWNER, "2026-12-12T14:34:00Z");
    let approvals = [verified(&asking, &owner)];
    let pass = ApprovalPass {
        asking_decision: &asking_hash,
        approvals: &approvals,
    };
    input.state.now = "2026-12-12T14:35:00Z".into();

    for pause in [false, true] {
        input.state.pause = Read::Readable(pause);
        let replay = Replay::new(&input).with_approval_pass(pass);
        for component in [
            PolicyUnavailable::Catalog,
            PolicyUnavailable::Defaults,
            PolicyUnavailable::Locks,
            PolicyUnavailable::Signers,
        ] {
            let refused = replay.run::<false>(id(1), Some(component));
            check_refusal(&refused, "policy_unreadable");
            assert!(refused["policy_digest"].is_null());
            assert!(refused["compiled_digest"].is_null());
        }
        assert_eq!(replay.estate_reads.get(), 0);
        assert_eq!(replay.findings_reads.get(), 0);
        let restored = replay.run::<false>(id(1), None);
        assert_decision(&restored);
        assert_eq!(restored["outcome"], if pause { "advise" } else { "allow" });
        if pause {
            assert_eq!(restored["approvals"], json!([]));
            assert_eq!(replay.estate_reads.get(), 0);
            assert_eq!(replay.findings_reads.get(), 0);
            let invalid = replay.run_request::<false>(id(2), RequestInput::Yaml("["), None);
            check_refusal(&invalid, "invalid_request");
        }
    }

    input.state.pause = Read::Readable(false);
    let mut replay = Replay::new(&input).with_approval_pass(pass);
    replay.ledger_writable = false;
    check_refusal(&replay.run::<false>(id(1), None), "ledger");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["facts"][0]["value"] = json!(false);
    let refused = decide_again(&input, &asking, &approvals);
    check_refusal(&refused, "precondition");
}
