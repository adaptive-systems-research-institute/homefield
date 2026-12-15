use super::*;
use homefield::authority::candidate::{
    Activation, CandidateRejection, PolicyRevision, WitnessSeed, prepare,
};
use std::collections::BTreeSet;

fn replacement(owner: &Owner, prior: &Document, edit: impl FnOnce(&mut Value)) -> Document {
    let mut value = prior.value().clone();
    value["replaces"] = json!(document_hash(prior.value()).unwrap());
    edit(&mut value);
    owner.sign(value)
}

fn write_action(owner: &Owner) -> Document {
    let mut action = vector("read-on-critical-host")["catalog"][0].clone();
    action["id"] = json!(WRITE);
    action["changes_state"] = json!(true);
    action["rate_limit"] = json!(10);
    action["lock"] = json!("A2");
    owner.sign(action)
}

fn lift(owner: &Owner, restriction: &Document) -> Document {
    owner.sign(json!({
        "kind":"lift", "spec":"adf/0.1",
        "lifts":document_hash(restriction.value()).unwrap(),
        "signed":NOW
    }))
}

#[test]
fn witnesses_cover_each_source_and_boundary_after_lift() {
    let owner = Owner::new();
    let raw = vector("read-on-critical-host");
    let action = write_action(&owner);
    let mut raw_defaults = defaults(1);
    raw_defaults["locks"] = json!([{
        "id":"signed", "highest":"A0", "action_types":[WRITE],
        "scope": r#"resource.tags.contains("database")"#
    }]);
    raw_defaults["protected"] = json!([r#"resource.criticality == 3"#]);
    let defaults = owner.sign(raw_defaults);
    let versions = owner.versions(&defaults, &[&action]);
    let rate = restriction(
        "rate",
        json!({"rate_limit":{"action_type":WRITE,"limit":2}}),
        NOW,
    );
    let lock = restriction(
        "lock",
        json!({"lock":{"id":"local","highest":"A1","band":"high","strength":"single"}}),
        NOW,
    );
    let protect = restriction(
        "protect",
        json!({"protected":r#"resource.type == "server""#}),
        NOW,
    );
    let restrictions = [&rate, &lock, &protect].map(|document| Restriction {
        document,
        lifted: None,
    });
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let mut request = raw["request"].clone();
    request["action_type"] = json!(WRITE);
    let request = document(&request);
    let rechecks = Default::default();
    let seed = WitnessSeed {
        id: "database-write",
        request: &request,
        estate: Some(&estate),
        findings: &[],
        rechecks: &rechecks,
    };
    let grant = owner.sign(grant_doc("proposed", WRITE));
    let grants = [owner.grant(&grant, GrantStatus::Proposed)];
    let now = at(NOW);
    let current = PolicyRevision {
        generation: 42,
        inputs: PolicyInputs {
            versions: &versions,
            grants: &grants,
            restrictions: &restrictions,
        },
    };
    let base = compile(&schema, &current.inputs, now).unwrap();
    let checked = prepare(
        &schema,
        &current,
        &owner.signers,
        &grant,
        now,
        std::slice::from_ref(&seed),
    )
    .unwrap();
    let Activation {
        policy, receipt, ..
    } = checked.for_activation(&current, now).unwrap();
    assert_eq!(receipt.binding.current_policy_digest, base.policy_digest());
    assert_eq!(
        receipt.binding.resulting_policy_digest,
        policy.policy_digest()
    );
    assert_eq!(
        receipt.binding.document_hash,
        document_hash(grant.value()).unwrap()
    );
    assert_eq!(receipt.compiled_digest, policy.compiled_digest());
    assert_eq!(receipt.binding.checked_at, now);
    let ids: BTreeSet<_> = receipt
        .witnesses
        .iter()
        .map(|witness| witness.rule_id.as_str())
        .collect();
    assert_eq!(
        ids,
        BTreeSet::from([
            "lock:signed",
            "action_lock:isolate_host",
            "rate_limit:isolate_host",
            "restriction:rate",
            "restriction:lock",
            "restriction:protect",
            &format!("protected:{}", sha256(b"resource.criticality == 3")),
        ])
    );
    for (rule, counts) in [
        (
            "rate_limit:isolate_host",
            [Some(9), Some(10), Some(11), None],
        ),
        ("restriction:rate", [Some(1), Some(2), Some(3), None]),
    ] {
        let witnesses: Vec<_> = receipt
            .witnesses
            .iter()
            .filter(|witness| witness.rule_id == rule)
            .collect();
        assert_eq!(
            witnesses
                .iter()
                .map(|witness| witness.hourly_count)
                .collect::<Vec<_>>(),
            counts
        );
        assert_eq!(
            witnesses[0].allowed_levels,
            [Level::A1, Level::A2, Level::A3]
        );
        assert!(
            witnesses[1..]
                .iter()
                .all(|witness| witness.allowed_levels == [Level::A1])
        );
    }

    let change = lift(&owner, &protect);
    let checked = prepare(
        &schema,
        &current,
        &owner.signers,
        &change,
        now,
        std::slice::from_ref(&seed),
    )
    .unwrap();
    let Activation {
        policy: lifted,
        receipt,
        ..
    } = checked.for_activation(&current, now).unwrap();
    assert!(!lifted.rule_index().contains_key("restriction:protect"));
    assert!(lifted.rule_index().contains_key("restriction:rate"));
    assert!(
        receipt
            .witnesses
            .iter()
            .any(|witness| witness.rule_id == "restriction:rate")
    );
    assert!(
        !receipt
            .witnesses
            .iter()
            .any(|witness| witness.rule_id == "restriction:protect")
    );

    // A lift removes one restriction. An unwitnessable survivor still blocks it.
    let unreachable = restriction("unreachable", json!({"protected":"false"}), NOW);
    let all = [&rate, &protect, &unreachable].map(|document| Restriction {
        document,
        lifted: None,
    });
    let current = PolicyRevision {
        generation: 43,
        inputs: PolicyInputs {
            restrictions: &all,
            ..current.inputs
        },
    };
    let CandidateRejection::Checks { failures, .. } =
        prepare(&schema, &current, &owner.signers, &change, now, &[seed]).unwrap_err()
    else {
        panic!("expected lock check rejection")
    };
    assert!(failures.iter().any(|failure| {
        failure
            .rule
            .as_ref()
            .is_some_and(|rule| rule.id == "restriction:unreachable")
            && failure.reason.contains("no matching request")
    }));
    assert!(all.iter().all(|restriction| restriction.lifted.is_none()));
}

#[test]
fn unwitnessable_protection_and_schema_failure_keep_grant_proposed() {
    let owner = Owner::new();
    let action = owner.sign(vector("read-on-critical-host")["catalog"][0].clone());
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let request = document(&vector("read-on-critical-host")["request"]);
    let rechecks = Default::default();
    let seeds = [WitnessSeed {
        id: "db",
        request: &request,
        estate: Some(&estate),
        findings: &[],
        rechecks: &rechecks,
    }];
    let grant = owner.sign(grant_doc("proposed", READ));
    let grants = [owner.grant(&grant, GrantStatus::Proposed)];
    for (scope, expected) in [
        ("false", "no matching request"),
        ("resource.isolation_supported > 0", "type"),
    ] {
        let mut raw = defaults(1);
        raw["protected"] = json!([scope]);
        let defaults = owner.sign(raw);
        let versions = owner.versions(&defaults, &[&action]);
        let now = at(NOW);
        let current = PolicyRevision {
            generation: 1,
            inputs: PolicyInputs {
                versions: &versions,
                grants: &grants,
                restrictions: &[],
            },
        };
        let result = prepare(&schema, &current, &owner.signers, &grant, now, &seeds);
        let CandidateRejection::Checks { binding, failures } = result.unwrap_err() else {
            panic!("expected checks rejection for {scope}");
        };
        assert_ne!(
            binding.current_policy_digest,
            binding.resulting_policy_digest
        );
        assert_eq!(binding.document_hash, document_hash(grant.value()).unwrap());
        let failure = failures
            .iter()
            .find(|failure| failure.reason.contains(expected))
            .unwrap_or_else(|| panic!("{failures:?}"));
        let source = failure.rule.as_ref().expect("exact source");
        assert_eq!(source.value, scope);
        assert_eq!(source.path, "/protected/0");
        assert_eq!(
            source.document_hash,
            document_hash(defaults.value()).unwrap()
        );
        assert_eq!(grants[0].status, GrantStatus::Proposed);
        if scope == "false" {
            let unchanged = compile(&schema, &current.inputs, now).unwrap();
            assert_eq!(unchanged.policy_digest(), binding.current_policy_digest);
            assert!(!unchanged.rule_index().contains_key("grant:proposed"));
        }
    }
}

#[test]
fn signed_fallback_subset_and_revision_race() {
    let owner = Owner::new();
    let schema = FactSchema::new(Vec::<(&str, FactType)>::new()).unwrap();
    let defaults = owner.sign(defaults(1));
    let mut primary = vector("read-on-critical-host")["catalog"][0].clone();
    primary["arguments"] = json!({"batch":"count","window":"duration"});
    let mut fallback = primary.clone();
    fallback["id"] = json!("fallback_read");
    fallback["arguments"] = json!({"batch":"count"});
    let primary = owner.sign(primary);
    let fallback = owner.sign(fallback);
    let versions = owner.versions(&defaults, &[&primary, &fallback]);
    let current = PolicyRevision {
        generation: 7,
        inputs: PolicyInputs {
            versions: &versions,
            grants: &[],
            restrictions: &[],
        },
    };
    let now = at(NOW);
    let referring = replacement(&owner, &primary, |value| {
        value["fallback"] = json!("fallback_read")
    });
    let unrelated = replacement(&owner, &defaults, |value| {
        value["decision_valid_for"] = json!("4m")
    });
    let first = prepare(&schema, &current, &owner.signers, &referring, now, &[]).unwrap();
    let second = prepare(&schema, &current, &owner.signers, &unrelated, now, &[]).unwrap();
    let Activation {
        policy: active,
        receipt,
        ..
    } = first.for_activation(&current, now).unwrap();
    assert_eq!(
        active.policy_digest(),
        receipt.binding.resulting_policy_digest
    );
    let versions = owner.versions(&defaults, &[&referring, &fallback]);
    let current = PolicyRevision {
        generation: 8,
        inputs: PolicyInputs {
            versions: &versions,
            ..current.inputs
        },
    };
    assert!(matches!(
        second.for_activation(&current, now),
        Err(CandidateRejection::Checks { .. })
    ));
    assert_eq!(
        compile(&schema, &current.inputs, now)
            .unwrap()
            .policy_digest(),
        receipt.binding.resulting_policy_digest
    );
    for endpoint in [&referring, &fallback] {
        let incompatible = replacement(&owner, endpoint, |value| {
            value["arguments"]["batch"] = json!("duration")
        });
        assert!(
            owner
                .signers
                .verify_rules(&incompatible, Some(&defaults))
                .is_ok()
        );
        let CandidateRejection::Checks { binding, failures } =
            prepare(&schema, &current, &owner.signers, &incompatible, now, &[]).unwrap_err()
        else {
            panic!("expected catalog rejection")
        };
        assert_eq!(binding.current_policy_digest, active.policy_digest());
        assert!(
            failures[0]
                .reason
                .contains("must declare fallback_read's argument batch")
        );
    }
}

#[test]
fn bootstrap_checks_first_signers_before_defaults_take_effect() {
    use homefield::{
        authority::candidate::prepare_initial_signers,
        gate::decide::{DecisionId, DecisionInput, RequestInput, RuntimeSnapshot, decide},
    };

    let owner = Owner::new();
    let temp = disposable();
    let ledger_key = ledger(&Key::generate(temp.path(), "bootstrap-ledger", "ed25519"));
    let signed_list = owner.signers.authenticated_document().document();
    let current = PolicyRevision {
        generation: 0,
        inputs: PolicyInputs {
            versions: &[],
            grants: &[],
            restrictions: &[],
        },
    };
    let schema = FactSchema::new(Vec::<(&str, FactType)>::new()).unwrap();
    let now = at(NOW);
    let first =
        prepare_initial_signers(&schema, &current, OWNER, &ledger_key, signed_list, now).unwrap();
    let activation = first.for_activation(&current, now).unwrap();
    assert_eq!(activation.document.value(), signed_list.value());
    assert!(activation.receipt.witnesses.is_empty());
    let output = decide(
        DecisionInput {
            id: DecisionId::new("bootstrap".into()).unwrap(),
            now,
            policy: Ok(&activation.policy),
            request: RequestInput::Yaml("invalid"),
            runtime: RuntimeSnapshot {
                pause: Some(true),
                hourly_count: None,
                ledger_writable: true,
                rechecks: &Default::default(),
            },
        },
        || panic!("unreadable policy cannot read the map"),
        |_| panic!("unreadable policy cannot read findings"),
    );
    assert_eq!(output["refusal"], "policy_unreadable");
    assert!(output["policy_digest"].is_null());

    let versions = [Version {
        document: owner.signers.authenticated_document(),
        current: true,
    }];
    let current = PolicyRevision {
        generation: 1,
        inputs: PolicyInputs {
            versions: &versions,
            ..current.inputs
        },
    };
    assert!(
        prepare_initial_signers(&schema, &current, OWNER, &ledger_key, signed_list, now).is_err()
    );
    let first_defaults = owner.sign(defaults(1));
    let verified = prepare(&schema, &current, &owner.signers, &first_defaults, now, &[]).unwrap();
    let activation = verified.for_activation(&current, now).unwrap();
    assert_eq!(activation.document.value(), first_defaults.value());
    assert_eq!(
        activation.receipt.binding.current_policy_digest,
        sha256(
            canonical_hash_list([document_hash(signed_list.value()).unwrap().as_str()]).as_bytes()
        )
    );
}

#[test]
fn conditions_are_typed_without_any_ceiling_witnesses() {
    let owner = Owner::new();
    let action = owner.sign(vector("read-on-critical-host")["catalog"][0].clone());
    let defaults = owner.sign(defaults(1));
    let class = owner.sign(json!({
        "kind":"finding_class", "spec":"adf/0.1", "id":"property.violated",
        "subject":["property"], "producers":[{"id":"check:property", "deterministic":true}],
        "replaces":null
    }));
    let versions = owner.versions(&defaults, &[&action, &class]);
    let current = PolicyRevision {
        generation: 1,
        inputs: PolicyInputs {
            versions: &versions,
            grants: &[],
            restrictions: &[],
        },
    };
    let schema = FactSchema::new(Vec::<(&str, FactType)>::new()).unwrap();
    let now = at(NOW);
    let declared = replacement(&owner, &action, |value| {
        value["preconditions"] = json!([r#"resource.criticality > 0"#]);
    });
    assert!(prepare(&schema, &current, &owner.signers, &declared, now, &[]).is_ok());

    let invalid = r#"resource.criticality > "high""#;
    let precondition = replacement(&owner, &action, |value| {
        value["preconditions"] = json!([invalid]);
    });
    let verification = replacement(&owner, &action, |value| {
        value["verification"] = json!(invalid);
        value["unverifiable"] = Value::Null;
    });
    let property = |scope: &str, check: &str| {
        owner.sign(json!({
            "kind":"property","spec":"adf/0.1","id":"synthetic-property",
            "statement":"Check a field on a synthetic asset.",
            "scope":scope,"check":check,"owner":OWNER,"verify_every":"1h","severity":"high",
            "finding_class":"property.violated","replaces":null
        }))
    };
    assert!(
        prepare(
            &schema,
            &current,
            &owner.signers,
            &property("true", "true"),
            now,
            &[]
        )
        .is_ok()
    );

    for (candidate, path) in [
        (precondition, "/preconditions/0"),
        (verification, "/verification"),
        (property(invalid, "true"), "/scope"),
        (property("true", invalid), "/check"),
    ] {
        let CandidateRejection::Checks { binding, failures } =
            prepare(&schema, &current, &owner.signers, &candidate, now, &[]).unwrap_err()
        else {
            panic!("expected schema rejection")
        };
        assert_eq!(
            binding.document_hash,
            document_hash(candidate.value()).unwrap()
        );
        assert_eq!(failures.len(), 1);
        let rule = failures[0].rule.as_ref().expect("source condition");
        assert_eq!(rule.path, path);
        assert_eq!(rule.document_hash, binding.document_hash);
        assert_eq!(rule.value, invalid);
    }
}
