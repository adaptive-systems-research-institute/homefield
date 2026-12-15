use super::*;

use homefield::{
    authority::{
        canonical::{canonical_document, document_hash},
        policy_digest::GrantStatus,
        signatures::{LedgerKey, SignerList},
    },
    gate::{
        compiler::{Grant, PolicyInputs, Restriction, Version, compile, compile_shadow},
        decide::{
            ApprovalEvidence, ApprovalPass, DecisionId, DecisionInput, PolicyUnavailable,
            RequestInput, RuntimeSnapshot, decide, decide_with_approvals,
        },
        facts::{FactSchema, FactType},
    },
};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

const OWNER: &str = "person:owner";
const BACKUP: &str = "person:backup";

#[path = "approval_pass.rs"]
mod approval_pass;

fn fixture_key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn sign(key: &PrivateKey, mut value: Value) -> Document {
    let canonical = canonical_document(&value).unwrap();
    let signature = key
        .sign("adf", HashAlg::Sha512, canonical.as_bytes())
        .unwrap();
    value["signatures"] =
        json!([{"signer": OWNER, "signature": signature.to_pem(LineEnding::LF).unwrap()}]);
    homefield::formats::parse_document(&value.to_string()).unwrap()
}

fn assert_decision(value: &Value) {
    parse_document_as(&value.to_string(), Kind::Decision)
        .unwrap_or_else(|error| panic!("{error}: {value}"));
}

fn id(sequence: usize) -> DecisionId {
    DecisionId::new(format!("d-{sequence}")).unwrap()
}

fn readable<T>(value: &Read<T>) -> &T {
    let Read::Readable(value) = value else {
        panic!("expected a readable fixture");
    };
    value
}

struct Replay<'a> {
    input: &'a Inputs,
    estate_reads: Cell<usize>,
    findings_reads: Cell<usize>,
    ledger_writable: bool,
    restrictions: Vec<Document>,
    approval_pass: Option<ApprovalPass<'a>>,
}

impl<'a> Replay<'a> {
    fn new(input: &'a Inputs) -> Self {
        Self {
            input,
            estate_reads: Cell::new(0),
            findings_reads: Cell::new(0),
            ledger_writable: true,
            restrictions: Vec::new(),
            approval_pass: None,
        }
    }

    fn with_approval_pass(mut self, pass: ApprovalPass<'a>) -> Self {
        self.approval_pass = Some(pass);
        self
    }

    fn evaluate<'b, const SHADOW: bool>(
        &self,
        input: DecisionInput<'b, SHADOW>,
        read_estate: impl FnOnce() -> Result<Option<&'b Snapshot>, homefield::formats::FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'b Document, &'b str)>,
    ) -> Value {
        match self.approval_pass {
            Some(pass) => decide_with_approvals(input, pass, read_estate, read_finding),
            None => decide(input, read_estate, read_finding),
        }
    }

    fn run<const SHADOW: bool>(
        &self,
        id: DecisionId,
        unreadable: Option<PolicyUnavailable>,
    ) -> Value {
        self.run_request::<SHADOW>(id, RequestInput::Decoded(&self.input.request), unreadable)
    }

    fn run_request<const SHADOW: bool>(
        &self,
        id: DecisionId,
        request: RequestInput<'_>,
        unreadable: Option<PolicyUnavailable>,
    ) -> Value {
        let input = self.input;
        let now = input.state.now.parse().unwrap();
        let rechecks = recheck_answers(&input.state);
        let pause = match input.state.pause {
            Read::Readable(pause) => Some(pause),
            Read::Unreadable => None,
        };
        let hourly_count = match &input.state.rate_limit_counts {
            Read::Readable(counts) => match input.request["action_type"]
                .as_str()
                .and_then(|id| counts.get(id))
            {
                Some(Read::Readable(count)) => Some(*count),
                Some(Read::Unreadable) => None,
                None => Some(0),
            },
            Read::Unreadable => None,
        };
        let runtime = RuntimeSnapshot {
            pause,
            hourly_count,
            ledger_writable: self.ledger_writable,
            rechecks: &rechecks,
        };

        let unreadable = unreadable.or_else(|| {
            matches!(input.defaults, Read::Unreadable).then_some(PolicyUnavailable::Defaults)
        });
        if let Some(error) = unreadable {
            return self.evaluate(
                DecisionInput::<SHADOW> {
                    id,
                    now,
                    policy: Err(error),
                    request,
                    runtime,
                },
                || panic!("policy read failure must bypass estate reads"),
                |_| panic!("policy read failure must bypass finding reads"),
            );
        }

        let owner = fixture_key(1);
        let ledger =
            LedgerKey::from_openssh(&fixture_key(2).public_key().to_openssh().unwrap()).unwrap();
        let signers = sign(
            &owner,
            json!({
                "kind": "signers",
                "spec": "adf/0.1",
                "people": [
                    {"id": OWNER, "key": owner.public_key().to_openssh().unwrap(), "signs": ["rules", "approvals"]},
                    {"id": BACKUP, "key": fixture_key(3).public_key().to_openssh().unwrap(), "signs": ["approvals"]}
                ],
                "replaces": null,
            }),
        );
        let signers = SignerList::verify_first(&signers, OWNER, &ledger).unwrap();
        let defaults = sign(&owner, json!(readable(&input.defaults)));
        let defaults = signers.authenticate_rules(&defaults, None).unwrap();
        let declarations = readable(&input.catalog)
            .iter()
            .chain(readable(&input.finding_classes))
            .map(|value| sign(&owner, value.clone()))
            .collect::<Vec<_>>();
        let versions = [signers.authenticated_document(), defaults]
            .into_iter()
            .chain(declarations.iter().map(|document| {
                signers
                    .authenticate_rules(document, Some(defaults))
                    .unwrap()
            }))
            .map(|document| Version {
                document,
                current: true,
            })
            .collect::<Vec<_>>();
        let signed_grants = readable(&input.grants)
            .iter()
            .map(|value| sign(&owner, value.clone()))
            .collect::<Vec<_>>();
        let grants = signed_grants
            .iter()
            .map(|doc| {
                let status = match doc.value()["state"].as_str().unwrap() {
                    "active" => GrantStatus::Active,
                    "proposed" => GrantStatus::Proposed,
                    "paused" => GrantStatus::Paused,
                    "revoked" => GrantStatus::Revoked,
                    "expired" => GrantStatus::Expired,
                    state => panic!("unknown fixture grant state {state}"),
                };
                Grant {
                    document: signers.authenticate_rules(doc, Some(defaults)).unwrap(),
                    status,
                }
            })
            .collect::<Vec<_>>();
        let restrictions = self
            .restrictions
            .iter()
            .map(|document| Restriction {
                document,
                lifted: None,
            })
            .collect::<Vec<_>>();
        let policy = PolicyInputs {
            versions: &versions,
            grants: &grants,
            restrictions: &restrictions,
        };
        let schema = FactSchema::new(
            [
                "blocked",
                "handles_card_data",
                "image_matches_baseline",
                "isolated",
                "isolation_supported",
                "managed_by_it",
                "message_absent",
            ]
            .map(|name| (name, FactType::Bool)),
        )
        .unwrap();

        let estate = match &input.estate {
            Read::Readable(assets) => assets
                .iter()
                .map(|value| parse_document_as(&value.to_string(), Kind::Asset))
                .collect::<Result<Vec<_>, _>>()
                .and_then(Snapshot::new)
                .map(Some),
            Read::Unreadable => Ok(None),
        };
        let findings = match &input.findings {
            Read::Readable(findings) => findings
                .iter()
                .map(|value| {
                    let doc = parse_document_as(&value.to_string(), Kind::Finding).unwrap();
                    (value["id"].as_str().unwrap(), doc)
                })
                .collect::<BTreeMap<_, _>>(),
            Read::Unreadable => BTreeMap::new(),
        };
        let read_estate = || {
            self.estate_reads.set(self.estate_reads.get() + 1);
            estate.as_ref().map(Option::as_ref).map_err(Clone::clone)
        };
        let read_finding = |id: &str| {
            self.findings_reads.set(self.findings_reads.get() + 1);
            let finding = findings.get(id)?;
            Some((finding, finding.value()["produced_by"].as_str().unwrap()))
        };
        // The live and shadow policies have distinct types, so this replay
        // selects their entry points just as the external caller does.
        if SHADOW {
            let compiled = compile_shadow(&schema, &policy, now, &[]).unwrap();
            self.evaluate(
                DecisionInput {
                    id,
                    now,
                    policy: Ok(&compiled),
                    request,
                    runtime,
                },
                read_estate,
                read_finding,
            )
        } else {
            let compiled = compile(&schema, &policy, now).unwrap();
            self.evaluate(
                DecisionInput {
                    id,
                    now,
                    policy: Ok(&compiled),
                    request,
                    runtime,
                },
                read_estate,
                read_finding,
            )
        }
    }
}

fn inputs(name: &str) -> Inputs {
    serde_json::from_value(published(name)).unwrap()
}

fn check_refusal(decision: &Value, code: &str) {
    assert_decision(decision);
    assert_eq!(decision["outcome"], "refuse", "{decision}");
    assert_eq!(decision["refusal"], code, "{decision}");
    for field in ["computed", "autonomy", "approval", "valid_until", "lease"] {
        assert!(decision[field].is_null(), "{field}: {decision}");
    }
    for field in ["raised_by", "lowered_by", "approvals"] {
        assert_eq!(decision[field], json!([]), "{field}: {decision}");
    }
}

#[test]
fn published_first_pass_decisions() {
    let mut passed = 0;
    let mut second_pass = 0;
    for vector in cases() {
        if matches!(vector.inputs.state.pass, Pass::Second { .. }) {
            second_pass += 1;
            continue;
        }
        vector
            .check(|input| Ok::<_, Infallible>(Replay::new(input).run::<false>(id(passed), None)))
            .unwrap_or_else(|error| panic!("{error}"));
        passed += 1;
    }
    assert_eq!((passed, second_pass), (44, 5));
}

#[test]
fn all_nine_matrix_cells_through_decide() {
    for (band, criticality, lease, levels) in [
        ("low", 1, "15m", ["A2", "A2", "A3"]),
        ("moderate", 2, "1h", ["A1", "A2", "A2"]),
        ("high", 3, "1h", ["A0", "A1", "A1"]),
    ] {
        for (strength, level) in ["single", "corroborated", "mechanical"]
            .into_iter()
            .zip(levels)
        {
            let mut input = inputs(&format!("isolate-workstation-{strength}"));
            let Read::Readable(catalog) = &mut input.catalog else {
                unreachable!()
            };
            catalog[0]["lease"] = json!(lease);
            let Read::Readable(estate) = &mut input.estate else {
                unreachable!()
            };
            estate[0]["criticality"] = json!(criticality);
            let decision = Replay::new(&input).run::<false>(id(0), None);
            assert_decision(&decision);
            assert_eq!(decision["computed"]["band"], band, "{decision}");
            assert_eq!(decision["computed"]["strength"], strength, "{decision}");
            assert_eq!(decision["autonomy"], level, "{decision}");
            assert_eq!(
                decision["raised_by"],
                json!([{"default": format!("{band}.{strength}"), "level": level}])
            );
        }
    }
}

#[test]
fn unreadable_policy_precedes_validation_pause_and_estate() {
    for pause in [false, true] {
        for validity in ["valid", "unknown", "malformed"] {
            let mut input = inputs("isolate-workstation-single");
            input.state.pause = Read::Readable(pause);
            if validity != "valid" {
                input.request["action_type"] = json!("unlisted");
            }
            if validity == "malformed" {
                input.request["requested"] = json!("invalid time");
            }
            let replay = Replay::new(&input);
            for component in [
                PolicyUnavailable::Catalog,
                PolicyUnavailable::Defaults,
                PolicyUnavailable::Locks,
                PolicyUnavailable::Signers,
            ] {
                let decision = replay.run::<false>(id(0), Some(component));
                check_refusal(&decision, "policy_unreadable");
                assert_eq!(decision["errors"], json!([]));
                assert_eq!(decision["policy_digest"], Value::Null);
                assert_eq!(decision["compiled_digest"], Value::Null);
            }
            let readable = replay.run::<false>(id(1), None);
            assert!(readable["policy_digest"].is_string());
            assert!(readable["compiled_digest"].is_string());
            match validity {
                "malformed" => check_refusal(&readable, "invalid_request"),
                "unknown" => check_refusal(&readable, "unknown_action_type"),
                _ if pause => assert_eq!(readable["outcome"], "advise"),
                _ => assert_eq!(readable["outcome"], "require_approval"),
            }
        }
    }

    let input = inputs("isolate-workstation-single");
    let replay = Replay::new(&input);
    let bad_yaml = RequestInput::Yaml("arguments: [");
    let decision = replay.run_request::<false>(id(0), bad_yaml, Some(PolicyUnavailable::Defaults));
    check_refusal(&decision, "policy_unreadable");
    let decision = replay.run_request::<false>(id(1), RequestInput::Yaml("arguments: ["), None);
    check_refusal(&decision, "invalid_request");
    assert_eq!(replay.estate_reads.get(), 0);
    assert_eq!(replay.findings_reads.get(), 0);
}

#[test]
fn repeated_fields_and_request_time_are_projected_correctly() {
    let fields = [
        "action_type",
        "target",
        "arguments",
        "findings",
        "requested_by",
    ];
    for omitted in fields {
        let mut input = inputs("isolate-workstation-single");
        input.request.as_object_mut().unwrap().remove(omitted);
        let replay = Replay::new(&input);
        let decision = replay.run::<false>(id(0), None);
        check_refusal(&decision, "invalid_request");
        for field in fields {
            assert_eq!(
                decision[field], input.request[field],
                "{omitted} omitted, {field}"
            );
        }
        assert_eq!(replay.estate_reads.get(), 0);
        assert_eq!(replay.findings_reads.get(), 0);
        assert!(!decision.as_object().unwrap().contains_key("requested"));
    }

    for name in [
        "isolate-workstation-single",
        "isolate-workstation-mechanical",
    ] {
        let mut input = inputs(name);
        let replay = Replay::new(&input);
        let first = replay.run::<false>(id(0), None);
        let second = replay.run::<false>(id(1), None);
        assert_ne!(first["id"], second["id"]);
        assert_ne!(
            document_hash(&first).unwrap(),
            document_hash(&second).unwrap()
        );
        let mut renamed = second;
        renamed["id"] = first["id"].clone();
        assert_eq!(first, renamed);
        input.request["requested"] = json!("2027-12-12T14:21:00Z");
        let shifted = Replay::new(&input).run::<false>(id(0), None);
        assert_eq!(first, shifted);
    }
}

#[test]
fn pause_validation_schema_and_ledger_fail_closed() {
    for (name, refusal) in [
        ("invalid-request-while-paused", "unknown_action_type"),
        ("count-argument-negative", "invalid_request"),
        ("declared-argument-missing", "invalid_request"),
        ("argument-asset-not-in-map", "facts"),
        ("fact-named-like-a-field", "facts"),
        ("precondition-false", "precondition"),
        ("target-not-in-map", "precondition"),
    ] {
        let input = inputs(name);
        let decision = Replay::new(&input).run::<false>(id(0), None);
        check_refusal(&decision, refusal);
    }

    for (name, field, value) in [
        (
            "isolate-workstation-single",
            "target",
            json!("service:gateway"),
        ),
        (
            "isolate-workstation-single",
            "arguments",
            json!({"unexpected": 1}),
        ),
        (
            "argument-asset-not-in-map",
            "arguments",
            json!({"where": 1}),
        ),
    ] {
        let mut input = inputs(name);
        input.state.pause = Read::Readable(true);
        input.request[field] = value;
        let replay = Replay::new(&input);
        check_refusal(&replay.run::<false>(id(0), None), "invalid_request");
        assert_eq!(replay.estate_reads.get(), 0);
    }

    let mut input = inputs("isolate-workstation-mechanical");
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0].as_object_mut().unwrap().remove("criticality");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!(["resource.criticality == 3"]));
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["preconditions"] = json!(["false"]);
    let replay = Replay::new(&input);
    let decision = replay.run::<false>(id(0), None);
    check_refusal(&decision, "facts");
    assert!(
        decision["reasons"][0]
            .as_str()
            .unwrap()
            .contains("criticality")
    );

    for name in [
        "pause-switch-on",
        "pause-switch-unreadable",
        "argument-asset-not-in-map-while-paused",
    ] {
        let input = inputs(name);
        let replay = Replay::new(&input);
        let decision = replay.run::<true>(id(0), None);
        assert_decision(&decision);
        assert_eq!(decision["outcome"], "advise");
        assert_eq!(decision["shadow"], true);
        assert_eq!(
            decision["lowered_by"],
            json!([{"pause_switch": true, "highest": "A0"}])
        );
        assert_eq!(decision["computed"], Value::Null);
        assert_eq!(decision["raised_by"], json!([]));
        assert_eq!(replay.estate_reads.get(), 0, "{name}");
        assert_eq!(replay.findings_reads.get(), 0, "{name}");
    }

    for (name, outcome) in [
        ("isolate-workstation-mechanical", "refuse"),
        ("read-on-critical-host", "allow"),
    ] {
        let input = inputs(name);
        let mut replay = Replay::new(&input);
        replay.ledger_writable = false;
        let decision = replay.run::<false>(id(0), None);
        assert_decision(&decision);
        assert_eq!(decision["outcome"], outcome);
        if outcome == "refuse" {
            check_refusal(&decision, "ledger");
        }
    }
}

#[test]
fn active_pause_restriction_stops_before_reading_the_estate() {
    let input = inputs("isolate-workstation-mechanical");
    let mut replay = Replay::new(&input);
    replay.restrictions.push(
        homefield::formats::parse_document(
            &json!({
                "kind": "restriction", "spec": "adf/0.1", "id": "emergency-pause",
                "restricts": {"pause_switch": true},
                "set_by": "component:verifier", "set": "2026-12-12T14:00:00Z"
            })
            .to_string(),
        )
        .unwrap(),
    );
    let decision = replay.run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["outcome"], "advise");
    assert_eq!(
        decision["lowered_by"],
        json!([{"pause_switch": true, "highest": "A0"}])
    );
    assert_eq!(decision["computed"], Value::Null);
    assert_eq!(replay.estate_reads.get(), 0);
    assert_eq!(replay.findings_reads.get(), 0);
}

#[test]
fn records_failed_permits_and_forbids_alongside_every_ceiling() {
    let mut input = inputs("two-grants-highest-level");
    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    grants[0]["scope"] = json!("resource has criticality && resource.managed_by_it");
    let Read::Readable(defaults) = &mut input.defaults else {
        unreachable!()
    };
    defaults.insert("protected".into(), json!(["resource.handles_card_data"]));
    defaults.insert(
        "locks".into(),
        json!([
            {"id": "full-ceiling", "band": "moderate", "highest": "A3"},
            {"id": "stale-lock", "scope": "resource has criticality && resource[\"isolation_supported\"]", "highest": "A2"}
        ]),
    );
    let Read::Readable(catalog) = &mut input.catalog else {
        unreachable!()
    };
    catalog[0]["lock"] = json!("A2");
    catalog[0]["preconditions"] = json!([]);
    let Read::Readable(estate) = &mut input.estate else {
        unreachable!()
    };
    estate[0]["facts"][0]["confirmed"] = json!("2026-12-01T13:00:00Z");
    let mut replay = Replay::new(&input);
    replay.restrictions.push(
        homefield::formats::parse_document(
            &json!({
                "kind": "restriction", "spec": "adf/0.1", "id": "tightened-rate",
                "restricts": {"rate_limit": {"action_type": "isolate_host", "limit": 0}},
                "set_by": "component:verifier", "set": "2026-12-12T14:00:00Z"
            })
            .to_string(),
        )
        .unwrap(),
    );
    let decision = replay.run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(decision["autonomy"], "A1");
    assert_eq!(
        decision["raised_by"],
        json!([
            {"default": "moderate.single", "level": "A1"},
            {"grant": "isolate-ws-b", "level": "A3"}
        ])
    );
    assert_eq!(
        decision["lowered_by"],
        json!([
            {"action_type_lock": "isolate_host", "highest": "A2"},
            {"lock": "full-ceiling", "highest": "A3"},
            {"lock": "stale-lock", "highest": "A2"},
            {"protected": "resource.handles_card_data", "highest": "A1"},
            {"restriction": "tightened-rate", "highest": "A1"}
        ])
    );
    assert_eq!(
        decision["errors"],
        json!([
            {"grant": "isolate-ws-a", "error": "missing_fact"},
            {"lock": "stale-lock", "error": "stale_fact"},
            {"protected": "resource.handles_card_data", "error": "missing_fact"}
        ])
    );
}

#[test]
fn unknown_dependent_excludes_a_grant_that_would_cover_high() {
    let mut input = inputs("dependent-not-in-map");
    let Read::Readable(grants) = &mut input.grants else {
        unreachable!()
    };
    grants.push(json!({
        "kind": "grant", "spec": "adf/0.1", "id": "otherwise-matches",
        "state": "active", "signers": [OWNER], "expires": "2027-06-30T00:00:00Z",
        "scope": "true", "action_types": ["isolate_host"], "level": "A3",
        "minimum_strength": "single", "highest_band": "high"
    }));
    let decision = Replay::new(&input).run::<false>(id(0), None);
    assert_decision(&decision);
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count": "unknown", "highest_criticality": 3})
    );
    assert_eq!(
        decision["raised_by"],
        json!([{"default": "high.corroborated", "level": "A1"}])
    );
    assert_eq!(decision["errors"], json!([]));
}
