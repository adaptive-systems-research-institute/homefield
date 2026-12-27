use super::*;

use cedar_policy::Decision;
use chrono::{DateTime, TimeDelta, Utc};
use homefield::{
    authority::{
        canonical::sha256,
        policy_digest::{GrantStatus, canonical_hash_list},
    },
    catalog::Restore,
    estate::snapshot::Snapshot,
    gate::{
        compiler::{
            CompiledPolicy, Grant, PolicyFacts, PolicyInputs, Restriction, RuleKind, Version,
            compile, compile_shadow,
        },
        conditions::Level,
        facts::{FactSchema, FactSnapshot, FactType},
        regret::Band,
    },
};

const READ: &str = "collect_process_list";
const WRITE: &str = "isolate_host";
const NOW: &str = "2026-12-12T14:31:09Z";
const END: &str = "2026-12-12T15:00:00Z";

struct Owner {
    _dir: TempDir,
    first: Key,
    second: Key,
    signers: SignerList,
}

impl Owner {
    fn new() -> Self {
        let dir = disposable();
        let first = Key::generate(dir.path(), "owner", "ed25519");
        let second = Key::generate(dir.path(), "second", "ed25519");
        let ledger = ledger(&Key::generate(dir.path(), "ledger", "ed25519"));
        let mut list = signer_document(vec![
            first.person(OWNER, &["rules", "approvals"]),
            second.person(SECOND, &["rules"]),
        ]);
        list["signatures"] = json!([first.entry(OWNER, &list)]);
        let signers = SignerList::verify_first(&document(&list), OWNER, &ledger).unwrap();
        Self {
            _dir: dir,
            first,
            second,
            signers,
        }
    }

    fn sign(&self, mut value: Value) -> Document {
        value["signatures"] = json!([
            self.first.entry(OWNER, &value),
            self.second.entry(SECOND, &value)
        ]);
        document(&value)
    }

    fn versions<'a>(
        &'a self,
        defaults: &'a Document,
        catalog: &[&'a Document],
    ) -> Vec<Version<'a>> {
        let defaults = self.signers.authenticate_rules(defaults, None).unwrap();
        let mut versions = vec![
            Version {
                document: self.signers.authenticated_document(),
                current: true,
            },
            Version {
                document: defaults,
                current: true,
            },
        ];
        versions.extend(catalog.iter().map(|doc| {
            Version {
                document: self
                    .signers
                    .authenticate_rules(doc, Some(defaults))
                    .unwrap(),
                current: true,
            }
        }));
        versions
    }

    fn grant<'a>(&self, doc: &'a Document, status: GrantStatus) -> Grant<'a> {
        Grant {
            document: self.signers.authenticate_rules(doc, None).unwrap(),
            status,
        }
    }
}

fn at(time: &str) -> DateTime<Utc> {
    time.parse().unwrap()
}

fn vector(name: &str) -> Value {
    let content =
        fs::read_to_string(format!(".adf-spec/spec/conformance/core/{name}.yaml")).unwrap();
    decode_signing_draft(&content).unwrap()
}

fn grant_doc(id: &str, action: &str) -> Value {
    let mut value = grant(&[OWNER]);
    value["id"] = json!(id);
    value["state"] = json!("active");
    value["expires"] = json!(END);
    value["scope"] = json!(r#"resource.type == "server""#);
    value["action_types"] = json!([action]);
    value["level"] = json!("A3");
    value
}

fn restriction(id: &str, restricts: Value, set: &str) -> Document {
    document(&json!({
        "kind": "restriction", "spec": "adf/0.1",
        "id": id, "restricts": restricts,
        "set_by": "component:verifier", "set": set
    }))
}

fn snapshot() -> Snapshot {
    let read = vector("read-on-critical-host");
    Snapshot::new(read["estate"].as_array().unwrap().iter().map(document)).unwrap()
}

fn read_facts(band: Band, strength: Strength) -> PolicyFacts<'static> {
    PolicyFacts {
        action_type: READ,
        band,
        strength,
        reach_known: true,
        #[cfg(feature = "l4")]
        origin: None,
        #[cfg(feature = "l5")]
        lowest_confidence: None,
        hourly_count: None,
        #[cfg(feature = "l6")]
        position: Default::default(),
        #[cfg(feature = "l12")]
        cited_finding_classes: None,
    }
}

fn allowed<const SHADOW: bool>(
    policy: &CompiledPolicy<'_, SHADOW>,
    target: &FactSnapshot<'_>,
    facts: &PolicyFacts<'_>,
    level: Level,
) -> bool {
    let response = policy.evaluate_candidate(target, facts, level).unwrap();
    assert_eq!(response.diagnostics().errors().count(), 0, "{response:?}");
    response.decision() == Decision::Allow
}

fn members<const SHADOW: bool>(policy: &CompiledPolicy<'_, SHADOW>, documents: &[&Document]) {
    let mut hashes: Vec<_> = documents
        .iter()
        .map(|doc| document_hash(doc.value()).unwrap())
        .collect();
    hashes.sort_unstable();
    assert_eq!(policy.member_hashes(), hashes);
    assert_eq!(
        policy.policy_digest(),
        sha256(canonical_hash_list(hashes.iter().map(String::as_str)).as_bytes())
    );
    assert_eq!(policy.compiled_digest(), sha256(policy.source().as_bytes()));
    assert_ne!(policy.policy_digest(), policy.compiled_digest());
}

#[test]
fn shipped_matrix_and_read_on_critical_host() {
    let owner = Owner::new();
    let read = vector("read-on-critical-host");
    let defaults = owner.sign(read["defaults"].clone());
    let action = owner.sign(read["catalog"][0].clone());
    let class = owner.sign(read["finding_classes"][0].clone());
    let versions = owner.versions(&defaults, &[&action, &class]);
    let inputs = PolicyInputs {
        versions: &versions,
        grants: &[],
        restrictions: &[],
    };
    let facts = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let target = facts
        .snapshot(estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let policy = compile(&facts, &inputs, at(NOW)).unwrap();
    assert_eq!(policy.rule_index().len(), 9);
    assert!(
        policy
            .rule_index()
            .values()
            .all(|entry| entry.kind == RuleKind::Default)
    );
    members(
        &policy,
        &[
            &defaults,
            &action,
            &class,
            owner.signers.authenticated_document().document(),
        ],
    );

    use Level::*;
    for (band, row) in [
        (Band::Low, [A3, A2, A2]),
        (Band::Moderate, [A2, A2, A1]),
        (Band::High, [A1, A1, A0]),
    ] {
        for (strength, ceiling) in [
            Strength::Mechanical,
            Strength::Corroborated,
            Strength::Single,
        ]
        .into_iter()
        .zip(row)
        {
            let input = read_facts(band, strength);
            for candidate in [A1, A2, A3] {
                assert_eq!(
                    allowed(&policy, &target, &input, candidate),
                    candidate as u8 <= ceiling as u8
                );
            }
        }
    }
}

#[cfg(all(feature = "l4", feature = "l12"))]
#[test]
fn grant_requires_both_origin_and_finding_classes() {
    use homefield::later::l4::Origin;

    let owner = Owner::new();
    let read = vector("read-on-critical-host");
    let defaults = owner.sign(read["defaults"].clone());
    let action = owner.sign(read["catalog"][0].clone());
    let class = owner.sign(read["finding_classes"][0].clone());
    let class_id = class.value()["id"].as_str().unwrap();
    let versions = owner.versions(&defaults, &[&action, &class]);
    let mut grant = grant_doc("origin-and-class", READ);
    grant["origins"] = json!(["person_started"]);
    grant["finding_classes"] = json!([class_id]);
    let grant = owner.sign(grant);
    let grants = [owner.grant(&grant, GrantStatus::Active)];
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let target = schema
        .snapshot(estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let policy = compile(
        &schema,
        &PolicyInputs {
            versions: &versions,
            grants: &grants,
            restrictions: &[],
        },
        at(NOW),
    )
    .unwrap();

    let mut facts = read_facts(Band::Moderate, Strength::Mechanical);
    facts.origin = Some(Origin::PersonStarted);
    assert!(!allowed(&policy, &target, &facts, Level::A3));
    facts.cited_finding_classes = Some([class_id].into_iter().collect());
    assert!(allowed(&policy, &target, &facts, Level::A3));
    facts.origin = Some(Origin::Rule);
    assert!(!allowed(&policy, &target, &facts, Level::A3));
}

#[test]
fn grants_enforce_signatures_band_strength_scope_action_and_reach() {
    let owner = Owner::new();
    let read = vector("read-on-critical-host");
    let defaults = owner.sign(defaults(2));
    let action = owner.sign(read["catalog"][0].clone());
    let versions = owner.versions(&defaults, &[&action]);
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let target = schema
        .snapshot(snapshot().resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let quorum = Some(versions[1].document);

    let unsigned = document(&grant_doc("unsigned", READ));
    assert!(matches!(
        owner.signers.authenticate_rules(&unsigned, quorum),
        Err(SignatureError::BelowThreshold {
            valid: 0,
            needed: 2
        })
    ));
    let mut proposal = grant_doc("under-quorum", READ);
    proposal["state"] = json!("proposed");
    let proposal = owner.sign(proposal);
    assert!(matches!(
        owner.signers.authenticate_rules(&proposal, quorum),
        Err(SignatureError::BelowThreshold {
            valid: 1,
            needed: 2
        })
    ));
    assert_eq!(proposal.value()["signatures"].as_array().unwrap().len(), 2);

    let mut value = grant_doc("qualified", READ);
    value["signers"] = json!([OWNER, SECOND]);
    let active = owner.sign(value.clone());
    let verified = owner.signers.authenticate_rules(&active, quorum).unwrap();
    let granted = [Grant {
        document: verified,
        status: GrantStatus::Active,
    }];
    let inputs = PolicyInputs {
        versions: &versions,
        grants: &granted,
        restrictions: &[],
    };
    let policy = compile(&schema, &inputs, at(NOW)).unwrap();
    use Level::{A2, A3};
    for (band, strength, allowed_at_a3) in [
        (Band::Low, Strength::Single, true),
        (Band::Moderate, Strength::Single, false),
        (Band::Moderate, Strength::Corroborated, true),
        (Band::Moderate, Strength::Mechanical, true),
        (Band::High, Strength::Mechanical, false),
    ] {
        assert_eq!(
            allowed(&policy, &target, &read_facts(band, strength), A3),
            allowed_at_a3
        );
    }
    let mut request = read_facts(Band::Moderate, Strength::Mechanical);
    request.reach_known = false;
    assert!(!allowed(&policy, &target, &request, A3));
    assert!(allowed(&policy, &target, &request, A2));
    let outside = schema
        .snapshot(ResolvedTarget::UnregisteredAddress(
            "203.0.113.4".parse().unwrap(),
        ))
        .unwrap();
    assert!(!allowed(
        &policy,
        &outside,
        &read_facts(Band::Moderate, Strength::Mechanical),
        A3
    ));
    value["action_types"] = json!([WRITE]);
    let other = owner.sign(value);
    let grants = [Grant {
        document: owner.signers.authenticate_rules(&other, quorum).unwrap(),
        status: GrantStatus::Active,
    }];
    let other_policy = compile(
        &schema,
        &PolicyInputs {
            grants: &grants,
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    assert!(!allowed(
        &other_policy,
        &target,
        &read_facts(Band::Moderate, Strength::Mechanical),
        A3
    ));

    let mut tampered = active.value().clone();
    tampered["highest_band"] = json!("high");
    let tampered = document(&tampered);
    assert!(matches!(
        owner.signers.authenticate_rules(&tampered, quorum),
        Err(SignatureError::BelowThreshold {
            valid: 0,
            needed: 2
        })
    ));
}

#[test]
fn restrictions_expiry_replacement_and_shadow_select_exact_members() {
    let owner = Owner::new();
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let target = schema
        .snapshot(snapshot().resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let read = vector("read-on-critical-host");
    let defaults = owner.sign(defaults(1));
    let action = owner.sign(read["catalog"][0].clone());
    let versions = owner.versions(&defaults, &[&action]);
    let signers = owner.signers.authenticated_document().document();
    let active = owner.sign(grant_doc("live", READ));
    let other = owner.sign(grant_doc("second-live", READ));
    let proposal = owner.sign(grant_doc("candidate", READ));
    let mut pending_defaults = defaults.value().clone();
    pending_defaults["matrix"]["high"]["single"] = json!("A1");
    pending_defaults["replaces"] = json!(document_hash(defaults.value()).unwrap());
    let replacement = owner.sign(pending_defaults);
    let replacement_version = owner
        .signers
        .authenticate_rules(&replacement, Some(versions[1].document))
        .unwrap();
    let pause = restriction("pause-live", json!({"grant":"live","effect":"pause"}), NOW);
    let revoke = restriction(
        "revoke-live",
        json!({"grant":"live","effect":"revoke"}),
        NOW,
    );
    let lock = restriction(
        "lock-high",
        json!({"lock":{"id":"high","band":"high","highest":"A1"}}),
        NOW,
    );
    let grants = [
        owner.grant(&active, GrantStatus::Active),
        owner.grant(&other, GrantStatus::Active),
        owner.grant(&proposal, GrantStatus::Proposed),
    ];
    let input = PolicyInputs {
        versions: &versions,
        grants: &grants,
        restrictions: &[],
    };
    let base = compile(&schema, &input, at(NOW)).unwrap();
    members(&base, &[signers, &defaults, &action, &active, &other]);
    assert!(!base.rule_index().contains_key("grant:candidate"));
    let reordered = [
        owner.grant(&proposal, GrantStatus::Proposed),
        owner.grant(&other, GrantStatus::Active),
        owner.grant(&active, GrantStatus::Active),
    ];
    let reorder = compile(
        &schema,
        &PolicyInputs {
            grants: &reordered,
            ..input
        },
        at(NOW),
    )
    .unwrap();
    assert_eq!(reorder.source(), base.source());
    assert_eq!(reorder.policy_digest(), base.policy_digest());

    let lifted = at(NOW) + TimeDelta::seconds(5);
    let restrictions = [
        Restriction {
            document: &pause,
            lifted: Some(lifted),
        },
        Restriction {
            document: &lock,
            lifted: None,
        },
    ];
    let restricted = PolicyInputs {
        restrictions: &restrictions,
        ..input
    };
    let before = compile(&schema, &restricted, at(NOW) - TimeDelta::seconds(1)).unwrap();
    assert_eq!(before.source(), base.source());
    let paused = compile(&schema, &restricted, at(NOW)).unwrap();
    members(
        &paused,
        &[signers, &defaults, &action, &active, &other, &pause, &lock],
    );
    assert!(!paused.rule_index().contains_key("grant:live"));
    assert!(paused.rule_index().contains_key("restriction:lock-high"));
    assert_ne!(paused.compiled_digest(), base.compiled_digest());
    let after_lift = compile(&schema, &restricted, lifted).unwrap();
    members(
        &after_lift,
        &[signers, &defaults, &action, &active, &other, &lock],
    );
    assert!(after_lift.rule_index().contains_key("grant:live"));

    let through_expiry = [Restriction {
        document: &pause,
        lifted: None,
    }];
    for (time, selected) in [
        (
            at(END) - TimeDelta::seconds(1),
            vec![signers, &defaults, &action, &active, &other, &pause],
        ),
        (at(END), vec![signers, &defaults, &action]),
        (
            at(END) + TimeDelta::seconds(1),
            vec![signers, &defaults, &action],
        ),
    ] {
        let compiled = compile(
            &schema,
            &PolicyInputs {
                restrictions: &through_expiry,
                ..input
            },
            time,
        )
        .unwrap();
        members(&compiled, &selected);
        assert!(!compiled.rule_index().contains_key("grant:live"));
        assert_eq!(
            compiled.rule_index().contains_key("grant:second-live"),
            time < at(END)
        );
    }

    let revoked = [
        Restriction {
            document: &pause,
            lifted: None,
        },
        Restriction {
            document: &revoke,
            lifted: None,
        },
    ];
    let revoked = compile(
        &schema,
        &PolicyInputs {
            restrictions: &revoked,
            ..input
        },
        at(NOW),
    )
    .unwrap();
    members(&revoked, &[signers, &defaults, &action, &other]);
    assert!(!revoked.rule_index().contains_key("grant:live"));

    let mut version_history = owner.versions(&defaults, &[&action]);
    version_history.push(Version {
        document: replacement_version,
        current: false,
    });
    let pending = compile(
        &schema,
        &PolicyInputs {
            versions: &version_history,
            ..input
        },
        at(NOW),
    )
    .unwrap();
    assert_eq!(pending.source(), base.source());
    version_history[1].current = false;
    version_history[3].current = true;
    let replaced = compile(
        &schema,
        &PolicyInputs {
            versions: &version_history,
            ..input
        },
        at(NOW),
    )
    .unwrap();
    members(
        &replaced,
        &[signers, &replacement, &action, &active, &other],
    );
    assert_ne!(replaced.policy_digest(), base.policy_digest());
    assert_ne!(replaced.compiled_digest(), base.compiled_digest());

    let mut hypothetical = grant_doc("shadow-high", READ);
    hypothetical["highest_band"] = json!("high");
    hypothetical["minimum_strength"] = json!("single");
    let hypothetical = document(&hypothetical);
    let shadow = compile_shadow(&schema, &input, at(NOW), &[&replacement, &hypothetical]).unwrap();
    members(
        &shadow,
        &[
            signers,
            &defaults,
            &replacement,
            &action,
            &active,
            &other,
            &hypothetical,
        ],
    );
    assert!(shadow.rule_index().contains_key("grant:shadow-high"));
    let facts = read_facts(Band::High, Strength::Single);
    assert!(allowed(&shadow, &target, &facts, Level::A3));
    assert!(!allowed(&base, &target, &facts, Level::A3));
}

#[test]
fn locks_protections_and_limits_lower_only_where_applicable() {
    use Level::{A1, A2, A3};

    let owner = Owner::new();
    let read = vector("read-on-critical-host");
    let read_action = owner.sign(read["catalog"][0].clone());
    let mut write = vector("isolate-workstation-mechanical")["catalog"][0].clone();
    assert_eq!(write["id"], WRITE);
    write["lock"] = json!("A2");
    write["rate_limit"] = json!(10);
    let write_action = owner.sign(write);
    let mut defaults = defaults(1);
    defaults["locks"] = json!([{
        "id": "conjunction", "band": "low", "strength": "mechanical",
        "action_types": [READ], "scope": r#"resource.type == "server""#, "highest": "A1"
    }]);
    defaults["protected"] = json!([r#"resource.tags.contains("protected")"#]);
    let defaults = owner.sign(defaults);
    let versions = owner.versions(&defaults, &[&read_action, &write_action]);
    let rate = restriction(
        "tighten-rate",
        json!({"rate_limit":{"action_type":WRITE,"limit":2}}),
        NOW,
    );
    let protect = restriction(
        "protect-critical",
        json!({"protected":"resource.criticality == 3"}),
        NOW,
    );
    let restrictions = [Restriction {
        document: &rate,
        lifted: None,
    }];
    let inputs = PolicyInputs {
        versions: &versions,
        grants: &[],
        restrictions: &restrictions,
    };
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let critical = schema
        .snapshot(estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let mut other = read["estate"][0].clone();
    other["type"] = json!("workstation");
    other["criticality"] = json!(1);
    let other_estate = Snapshot::new([document(&other)]).unwrap();
    let outside = schema
        .snapshot(other_estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();
    let policy = compile(&schema, &inputs, at(NOW)).unwrap();
    let low_mechanical = read_facts(Band::Low, Strength::Mechanical);
    assert!(!allowed(&policy, &critical, &low_mechanical, A2));
    assert!(allowed(&policy, &critical, &low_mechanical, A1));
    assert!(allowed(&policy, &outside, &low_mechanical, A3));
    assert!(allowed(
        &policy,
        &critical,
        &read_facts(Band::Low, Strength::Corroborated),
        A2
    ));
    assert!(allowed(
        &policy,
        &critical,
        &read_facts(Band::Moderate, Strength::Mechanical),
        A2
    ));

    let mut write = PolicyFacts {
        action_type: WRITE,
        hourly_count: Some(1),
        ..low_mechanical
    };
    assert!(allowed(&policy, &critical, &write, A2));
    assert!(!allowed(&policy, &critical, &write, A3));
    write.hourly_count = Some(2);
    assert!(!allowed(&policy, &critical, &write, A2));
    assert!(allowed(&policy, &critical, &write, A1));
    write.hourly_count = None;
    assert!(!allowed(&policy, &critical, &write, A2));
    let ordinary_limit = compile(
        &schema,
        &PolicyInputs {
            restrictions: &[],
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    write.hourly_count = Some(9);
    assert!(allowed(&ordinary_limit, &critical, &write, A2));
    write.hourly_count = Some(10);
    assert!(!allowed(&ordinary_limit, &critical, &write, A2));

    other["tags"] = json!(["protected"]);
    let protected_estate = Snapshot::new([document(&other)]).unwrap();
    let protected = schema
        .snapshot(protected_estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();
    assert!(!allowed(
        &policy,
        &protected,
        &read_facts(Band::Low, Strength::Mechanical),
        A3
    ));
    let restrictions = [Restriction {
        document: &protect,
        lifted: None,
    }];
    let restricted = compile(
        &schema,
        &PolicyInputs {
            restrictions: &restrictions,
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    let moderate = read_facts(Band::Moderate, Strength::Mechanical);
    assert!(!allowed(&restricted, &critical, &moderate, A2));
    assert!(allowed(&restricted, &outside, &moderate, A2));

    // An accepted restriction survives a catalog replacement that omits
    // the declared limit. The effective limit still comes from the gate.
    let rate = restriction(
        "keep-read-limit",
        json!({"rate_limit": {"action_type": READ, "limit": 2}}),
        NOW,
    );
    let restrictions = [Restriction {
        document: &rate,
        lifted: None,
    }];
    let restricted = compile(
        &schema,
        &PolicyInputs {
            restrictions: &restrictions,
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    let mut moderate = moderate;
    moderate.hourly_count = Some(1);
    assert!(allowed(&restricted, &outside, &moderate, A2));
    moderate.hourly_count = Some(2);
    assert!(!allowed(&restricted, &outside, &moderate, A2));
}

#[test]
fn a2_exclusion_uses_declared_lease_and_restore() {
    let owner = Owner::new();
    let mut raw = vector("isolate-workstation-mechanical")["catalog"][0].clone();
    raw["reversibility"]["restore"] = json!("partial");
    raw["reversibility"]["tested_on"] = json!(["workstation"]);
    raw.as_object_mut().unwrap().remove("lock");
    let action = owner.sign(raw.clone());
    assert_ne!(action.value()["lease"], "none");
    let defaults = owner.sign(defaults(1));
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let estate = snapshot();
    let target = estate.resolve_target("host:db-01", at(NOW));
    let typed = ActionType::from_authenticated(action.clone()).unwrap();
    let catalog = Catalog::default();
    let read = vector("read-on-critical-host");
    let request = document(&read["request"]);
    let counted = count_findings(&catalog, &request, target, |_| None);
    let reach = Reach::Known {
        count: 1u32.into(),
        highest_criticality: 3,
    };
    let thresholds = BandThresholds::from_authenticated_defaults(&defaults).unwrap();
    let computed = grade_regret(
        &typed,
        target,
        &reach,
        &counted,
        Strength::Mechanical,
        &thresholds,
    );
    assert_eq!(computed.reversibility.restore, Restore::None);
    let target = schema.snapshot(target).unwrap();

    let mut grant = grant_doc("high-band", WRITE);
    grant["highest_band"] = json!("high");
    let grant = owner.sign(grant);
    let grants = [owner.grant(&grant, GrantStatus::Active)];
    let facts = PolicyFacts {
        action_type: WRITE,
        band: Band::High,
        strength: Strength::Mechanical,
        reach_known: true,
        #[cfg(feature = "l4")]
        origin: None,
        #[cfg(feature = "l5")]
        lowest_confidence: None,
        hourly_count: Some(0),
        #[cfg(feature = "l6")]
        position: Default::default(),
        #[cfg(feature = "l12")]
        cited_finding_classes: None,
    };
    let leased = owner.versions(&defaults, &[&action]);
    let inputs = PolicyInputs {
        versions: &leased,
        grants: &grants,
        restrictions: &[],
    };
    let leased_policy = compile(&schema, &inputs, at(NOW)).unwrap();
    assert!(allowed(&leased_policy, &target, &facts, Level::A2));

    raw["lease"] = json!("none");
    raw["reversibility"]["restore"] = json!("none");
    let unleased = owner.sign(raw);
    let versions = owner.versions(&defaults, &[&unleased]);
    let unleased_policy = compile(
        &schema,
        &PolicyInputs {
            versions: &versions,
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    assert!(!allowed(&unleased_policy, &target, &facts, Level::A2));
    assert!(allowed(&unleased_policy, &target, &facts, Level::A3));
    assert!(allowed(&unleased_policy, &target, &facts, Level::A1));
    assert_eq!(
        unleased_policy.rule_index()["no_end_at_expiry:isolate_host"].kind,
        RuleKind::NoEndAtExpiry
    );
}

#[test]
fn strict_validation_preserves_scoped_diagnostic_and_selector_order() {
    let owner = Owner::new();
    let read = vector("read-on-critical-host");
    let action = owner.sign(read["catalog"][0].clone());
    let defaults = owner.sign(defaults(1));
    let versions = owner.versions(&defaults, &[&action]);
    let facts = FactSchema::new([
        ("isolation_supported", FactType::Bool),
        ("optional", FactType::Bool),
    ])
    .unwrap();
    let estate = snapshot();
    let target = facts
        .snapshot(estate.resolve_target("host:db-01", at(NOW)))
        .unwrap();

    let mut bad = grant_doc("bad", WRITE);
    bad["scope"] = json!("false && resource.optional > 0");
    let bad = owner.sign(bad);
    let grants = [owner.grant(&bad, GrantStatus::Active)];
    let inputs = PolicyInputs {
        versions: &versions,
        grants: &grants,
        restrictions: &[],
    };
    assert!(compile(&facts, &inputs, at(NOW)).is_err());

    let mut good = grant_doc("reads-optional", READ);
    good["scope"] = json!("resource.optional");
    let good = owner.sign(good);
    let grants = [owner.grant(&good, GrantStatus::Active)];
    let lock = restriction(
        "optional-lock",
        json!({"lock":{"id":"optional","strength":"mechanical","scope":"resource.optional","highest":"A1"}}),
        NOW,
    );
    let restrictions = [Restriction {
        document: &lock,
        lifted: None,
    }];
    let policy = compile(
        &facts,
        &PolicyInputs {
            grants: &grants,
            restrictions: &restrictions,
            ..inputs
        },
        at(NOW),
    )
    .unwrap();
    let request = read_facts(Band::Low, Strength::Mechanical);
    let response = policy
        .evaluate_candidate(&target, &request, Level::A2)
        .unwrap();
    let errors: Vec<_> = response.diagnostics().errors().collect();
    assert_eq!(errors.len(), 2, "{errors:?}");
    let errors = format!("{errors:?}");
    assert!(errors.contains("grant:reads-optional"), "{errors}");
    assert!(errors.contains("restriction:optional-lock"), "{errors}");
    let mut request = request;
    request.reach_known = false;
    assert!(allowed(&policy, &target, &request, Level::A1));
    request.strength = Strength::Corroborated;
    assert!(allowed(&policy, &target, &request, Level::A2));
}

#[path = "candidates.rs"]
mod candidates;
