use std::{collections::BTreeSet, fs};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::json;

use crate::authority::{
    canonical::{
        CanonicalError, canonical_document, canonical_request, document_hash, request_hash, sha256,
    },
    policy_digest::{
        GrantState, GrantStatus, PolicyMember, PolicyState, RestrictionTarget, canonical_hash_list,
        policy_digest, shadow_policy_digest,
    },
};

use super::{
    Document, FormatError, Kind, Problem, Value, parse, parse_document, parse_document_as,
    schema::{Mode, validate_document},
};

const TIME: &str = "2026-12-12T14:31:09Z";
const ABBREVIATED: &str = "-----BEGIN SSH SIGNATURE----- ...";
const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pinned(path: &str) -> String {
    // Cargo may reuse an integration test executable across checkouts.
    fs::read_to_string(format!(".adf-spec/{path}")).unwrap_or_else(|error| {
        panic!("{path}: {error}. Run scripts/fetch-spec.sh from the checkout root.")
    })
}

fn examples() -> Vec<Document> {
    let core = pinned("spec/core.md");
    let (_, rest) = core
        .split_once("\n## Appendix A. ")
        .expect("Appendix A heading");
    let (appendix, _) = rest
        .split_once("\n## Appendix B. ")
        .expect("Appendix B heading");
    appendix
        .split("\n```yaml\n")
        .skip(1)
        .map(|block| {
            let (yaml, _) = block.split_once("\n```").expect("end of fenced YAML");
            parse(yaml, None, Mode::Illustration).unwrap_or_else(|error| panic!("{error}\n{yaml}"))
        })
        .collect()
}

fn example(kind: Kind) -> Value {
    examples()
        .into_iter()
        .find(|doc| doc.kind() == kind)
        .expect("kind illustration")
        .into_value()
}

fn assert_error(error: FormatError, kind: Kind, field: &str, problem: Problem) {
    assert_eq!(
        (error.kind, error.field.as_str(), error.problem),
        (Some(kind), field, problem),
        "{error}"
    );
}

fn validate_example(value: &Value, kind: Kind) -> Result<Kind, FormatError> {
    validate_document(value, Some(kind), "", Mode::Illustration)
}

fn ssh_string(bytes: &mut Vec<u8>, field: &[u8]) {
    bytes.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(field);
}

fn armored_signature() -> String {
    // Syntactically framed data. No cryptographic claim is made by this fixture.
    let mut signature = b"SSHSIG\0\0\0\x01".to_vec();
    for field in [
        b"public key".as_slice(),
        b"adf",
        b"",
        b"sha512",
        b"signature",
    ] {
        ssh_string(&mut signature, field);
    }
    format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        STANDARD.encode(signature)
    )
}

fn public_key() -> String {
    let mut key = Vec::new();
    ssh_string(&mut key, b"ssh-ed25519");
    ssh_string(&mut key, &[0u8; 32]);
    format!("ssh-ed25519 {}", STANDARD.encode(key))
}

#[test]
fn seventeen_appendix_blocks_round_trip() {
    let examples = examples();
    assert_eq!(examples.len(), 17);
    let kinds: BTreeSet<_> = examples
        .iter()
        .map(|example| example.kind().as_str())
        .collect();
    assert_eq!(kinds, Kind::ALL.map(Kind::as_str).into_iter().collect());
    for example in &examples {
        // JSON is a YAML 1.2 flow form. This round trip retains data, including
        // string types that would require quoting in plain-scalar YAML.
        let yaml = serde_json::to_string(example.value()).unwrap();
        assert_eq!(parse(&yaml, None, Mode::Illustration).unwrap(), *example);
    }
    let defaults: Vec<_> = examples
        .into_iter()
        .filter(|doc| doc.kind() == Kind::Defaults)
        .collect();
    assert_eq!(defaults.len(), 2);
    assert!(defaults[0].value()["replaces"].is_null());
    assert!(defaults[1].value()["replaces"].is_string());
    for document in defaults {
        let mut incomplete = document.into_value();
        for name in [
            "signatures_needed",
            "decision_valid_for",
            "bands",
            "matrix",
            "approval",
            "record_copy",
            "locks",
            "protected",
            "replaces",
            "signatures",
        ] {
            let value = incomplete.as_object_mut().unwrap().remove(name).unwrap();
            assert_error(
                validate_example(&incomplete, Kind::Defaults).unwrap_err(),
                Kind::Defaults,
                &format!("/{name}"),
                Problem::Missing,
            );
            incomplete[name] = value;
        }
    }
}

#[derive(Deserialize)]
struct HashAnswers {
    kind: String,
    spec: String,
    answers: Vec<HashAnswer>,
}

#[derive(Deserialize)]
struct HashAnswer {
    name: String,
    of: String,
    input: Value,
    canonical: String,
    hash: String,
}

fn hash_answers() -> HashAnswers {
    // Only the trusted fixture wrapper uses an alias-expanding reader.
    serde_yaml_ng::from_str(&pinned("spec/conformance/hashes.yaml")).unwrap()
}

#[test]
fn twelve_hash_answer_inputs_keep_their_data() {
    let fixture = hash_answers();
    assert_eq!(fixture.kind, "hash_answers");
    assert_eq!(fixture.spec, "adf/0.1");
    let answers = fixture.answers;
    let get = |name| answers.iter().find(|answer| answer.name == name).unwrap();
    assert_eq!(answers.len(), 12);
    assert_eq!(
        answers
            .iter()
            .filter(|answer| answer.of == "tool_definition")
            .count(),
        1
    );
    for answer in &answers {
        let canonical: Value = serde_json::from_str(&answer.canonical).unwrap();
        assert!(super::scalars::matches(
            "adf-sha256",
            &answer.hash,
            Mode::Operational
        ));
        let decoded = answer.input.clone();
        match answer.of.as_str() {
            "document" | "request_hash" => {
                let doc = validate_document(&decoded, None, "", Mode::Illustration).unwrap();
                assert_eq!(decoded["kind"], doc.as_str());
            }
            "policy_digest" => {
                for hash in decoded.as_array().unwrap() {
                    assert!(super::scalars::matches(
                        "adf-sha256",
                        hash.as_str().unwrap(),
                        Mode::Operational
                    ));
                }
            }
            "policy_digest_membership" => {
                for entry in decoded.as_array().unwrap() {
                    assert!(entry["case"].is_string());
                    assert!(entry["in_digest"].is_boolean());
                    assert!(super::scalars::matches(
                        "adf-sha256",
                        entry["hash"].as_str().unwrap(),
                        Mode::Operational
                    ));
                }
            }
            "tool_definition" => assert_eq!(decoded, canonical),
            _ => panic!("unknown fixture type {}", answer.of),
        }
        let serialized = serde_json::to_string(&decoded).unwrap();
        assert_eq!(super::yaml::parse(&serialized, None).unwrap(), decoded);
    }
    let property = &get("property").input;
    assert!(property["replaces"].is_null());
    assert_eq!(
        property["statement"],
        "Every store tagged \"finance\" encrypts its backups, including the copy in São Paulo."
    );
    assert_eq!(
        get("decision").input["findings"],
        json!(["f-4001", "f-4002"])
    );
    assert_ne!(
        get("decision").input["id"],
        get("decision-same-second").input["id"]
    );
    assert_eq!(
        get("evidence-approved").input["document"],
        get("approval").input
    );
    assert_eq!(
        get("evidence-approved").input["document"]["signature"],
        ABBREVIATED
    );
    let mut ended = get("evidence-ended-left").input.clone();
    assert_eq!(ended.as_object().unwrap().len(), 10);
    assert_eq!(ended["result"], "left");
    assert_eq!(ended["verified"], true);
    ended["verified"] = false.into();
    assert_error(
        validate_example(&ended, Kind::Evidence).unwrap_err(),
        Kind::Evidence,
        "/verified",
        Problem::Invalid,
    );
}

#[test]
fn appendix_documents_have_stable_canonical_forms_and_hashes() {
    let documents = examples();
    assert_eq!(documents.len(), 17);
    for document in &documents {
        let value = document.value();
        let first = canonical_document(value).unwrap();
        let hash = document_hash(value).unwrap();
        assert_eq!(
            first,
            canonical_document(value).unwrap(),
            "{}",
            document.kind()
        );
        assert_eq!(hash, document_hash(value).unwrap(), "{}", document.kind());
    }
}

#[test]
fn eleven_core_known_answers_match_exact_bytes_and_digests_twice() {
    let fixture = hash_answers();
    let mut checked = 0;
    for answer in &fixture.answers {
        let input = &answer.input;
        for reverse in [false, true] {
            let canonical = match answer.of.as_str() {
                "document" | "request_hash" => {
                    let reordered;
                    let input = if reverse {
                        let entries = input
                            .as_object()
                            .unwrap()
                            .iter()
                            .rev()
                            .map(|(key, value)| format!("{}:{value}", json!(key)))
                            .collect::<Vec<_>>();
                        reordered = super::yaml::parse(&format!("{{{}}}", entries.join(",")), None)
                            .unwrap();
                        &reordered
                    } else {
                        input
                    };
                    if answer.of == "document" {
                        canonical_document(input).unwrap()
                    } else {
                        canonical_request(input).unwrap()
                    }
                }
                "policy_digest" | "policy_digest_membership" => {
                    let mut hashes = if answer.of == "policy_digest" {
                        input
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|hash| hash.as_str().unwrap())
                            .collect()
                    } else {
                        let members = membership_fixture(answer);
                        members
                            .iter()
                            .filter(|member| member.state.in_force_at(instant(TIME)))
                            .map(|member| member.hash)
                            .collect::<Vec<_>>()
                    };
                    if reverse {
                        hashes.reverse();
                    }
                    canonical_hash_list(hashes)
                }
                "tool_definition" => continue,
                _ => panic!("unknown fixture type {}", answer.of),
            };
            assert_eq!(
                canonical.as_bytes(),
                answer.canonical.as_bytes(),
                "{}",
                answer.name
            );
            assert_eq!(sha256(canonical.as_bytes()), answer.hash, "{}", answer.name);
        }
        checked += usize::from(answer.of != "tool_definition");
    }
    assert_eq!(checked, 11);
}

fn instant(text: &str) -> chrono::DateTime<chrono::Utc> {
    text.parse().unwrap()
}

fn membership_fixture(answer: &HashAnswer) -> Vec<PolicyMember<'_>> {
    use GrantStatus::{Active, Paused, Proposed, Revoked};
    let set = instant("2026-12-12T14:31:00Z");
    let later = instant("2026-12-12T15:00:00Z");
    let grant = |status, expires| GrantState { status, expires };
    let pause = |state| PolicyState::Restriction {
        set,
        lifted: None,
        target: RestrictionTarget::Grant(Some(state)),
    };
    let rows = answer.input.as_array().unwrap();
    assert_eq!(rows.len(), 15);
    rows.iter()
        .map(|row| {
            let name = row["case"].as_str().unwrap();
            let state = match name {
                "defaults, the version in force" | "list of signers, the version in force" => {
                    PolicyState::Version { current: true }
                }
                "defaults, the version it replaced"
                | "action type, a new version that has not taken effect" => {
                    PolicyState::Version { current: false }
                }
                "grant, active" => PolicyState::Grant(grant(Active, later)),
                "grant, paused" => PolicyState::Grant(grant(Paused, later)),
                "restriction that pauses that grant" => pause(grant(Paused, later)),
                "grant, proposed" => PolicyState::Grant(grant(Proposed, later)),
                "grant, expired at the time decided" => {
                    PolicyState::Grant(grant(Active, instant(TIME)))
                }
                "restriction that paused the expired grant" => pause(grant(Paused, instant(TIME))),
                "grant, revoked" => PolicyState::Grant(grant(Revoked, later)),
                "restriction that revoked it" => pause(grant(Revoked, later)),
                "restriction that adds a lock" => PolicyState::Restriction {
                    set,
                    lifted: None,
                    target: RestrictionTarget::Other,
                },
                "restriction that a lift ended" => PolicyState::Restriction {
                    set,
                    lifted: Some(instant(TIME)),
                    target: RestrictionTarget::Other,
                },
                "the lift that ended it" => PolicyState::Lift,
                _ => panic!("unknown membership fixture {name}"),
            };
            assert_eq!(
                state.in_force_at(instant(TIME)),
                row["in_digest"].as_bool().unwrap(),
                "{name}"
            );
            PolicyMember {
                hash: row["hash"].as_str().unwrap(),
                state,
            }
        })
        .collect()
}

#[test]
fn policy_digest_uses_gate_state_and_decision_time() {
    let fixture = hash_answers();
    let answer = fixture
        .answers
        .iter()
        .find(|answer| answer.name == "policy-digest-membership")
        .unwrap();
    let mut members = membership_fixture(answer);
    let now = instant(TIME);
    assert_eq!(
        members
            .iter()
            .filter(|member| member.state.in_force_at(now))
            .count(),
        6
    );
    assert_eq!(policy_digest(&members, now), answer.hash);
    members.reverse();
    assert_eq!(policy_digest(&members, now), answer.hash);

    let proposal = members
        .iter()
        .find(|member| {
            matches!(
                member.state,
                PolicyState::Grant(GrantState {
                    status: GrantStatus::Proposed,
                    ..
                })
            )
        })
        .unwrap();
    let evaluated = [proposal.hash];
    let expected = canonical_hash_list(
        members
            .iter()
            .filter(|member| member.state.in_force_at(now))
            .map(|member| member.hash)
            .chain(evaluated),
    );
    assert_eq!(
        shadow_policy_digest(&members, now, evaluated),
        sha256(expected.as_bytes())
    );
    let immediately_before = now - chrono::TimeDelta::seconds(1);
    assert_eq!(
        members
            .iter()
            .filter(|member| member.state.in_force_at(immediately_before))
            .count(),
        9
    );
    assert_eq!(
        members
            .iter()
            .filter(|member| member.state.in_force_at(instant("2026-12-12T15:00:00Z")))
            .count(),
        3
    );
}

#[test]
fn canonical_projections_bind_only_the_specified_content() {
    let fixture = hash_answers();
    let get = |name| {
        fixture
            .answers
            .iter()
            .find(|answer| answer.name == name)
            .unwrap()
    };
    let decision = get("decision");
    let same_second = get("decision-same-second");
    assert_ne!(decision.hash, same_second.hash);
    assert_ne!(decision.input["id"], same_second.input["id"]);
    let mut changed = decision.input.clone();
    changed["id"] = same_second.input["id"].clone();
    assert_eq!(changed, same_second.input);
    assert_eq!(document_hash(&changed).unwrap(), same_second.hash);

    let evidence = get("evidence-approved");
    for field in ["signature", "signatures", "state"] {
        let mut changed = evidence.input.clone();
        changed[field] = json!("outer");
        assert_eq!(document_hash(&changed).unwrap(), evidence.hash);
        changed["document"][field] = json!("inner");
        assert_ne!(document_hash(&changed).unwrap(), evidence.hash, "{field}");
    }

    let ended = get("evidence-ended-left");
    let canonical: Value =
        serde_json::from_str(&canonical_document(&ended.input).unwrap()).unwrap();
    assert_eq!(canonical["result"], "left");
    assert_eq!(canonical["verified"], true);
    let mut changed = ended.input.clone();
    changed["signature"] = json!("another signature");
    assert_eq!(document_hash(&changed).unwrap(), ended.hash);
    changed["verified"] = json!(false);
    assert_ne!(document_hash(&changed).unwrap(), ended.hash);

    let request = get("request");
    for (field, replacement) in [
        ("action_type", json!("other")),
        ("target", json!("ip_address:203.0.113.7")),
        ("arguments", json!({"where": "service:new"})),
        ("findings", json!(["another-finding"])),
    ] {
        let mut changed = request.input.clone();
        changed[field] = replacement;
        assert_ne!(request_hash(&changed).unwrap(), request.hash, "{field}");
    }
    let mut changed = request.input.clone();
    changed["requested_by"] = json!("person:someone-else");
    changed["requested"] = json!("2026-12-14T10:00:00Z");
    assert_eq!(request_hash(&changed).unwrap(), request.hash);
    changed.as_object_mut().unwrap().remove("findings");
    assert_eq!(
        request_hash(&changed),
        Err(CanonicalError::MissingRequestField("findings"))
    );

    let mut changed = decision.input.clone();
    changed["findings"].as_array_mut().unwrap().reverse();
    assert_ne!(document_hash(&changed).unwrap(), decision.hash);
}

#[test]
fn canonical_json_uses_utf16_order_and_preserves_integers_and_strings() {
    let input = super::yaml::parse(
        "{\"\u{e000}\":\"\\u000f/é\",\"\u{10000}\":1000000000000000000000,\"number\":9007199254740992}",
        None,
    ).unwrap();
    assert_eq!(
        canonical_document(&input).unwrap(),
        "{\"number\":9007199254740992,\"\u{10000}\":1e+21,\"\u{e000}\":\"\\u000f/é\"}"
    );
    let lossy = super::yaml::parse("{number: 9007199254740993}", None).unwrap();
    assert_eq!(
        canonical_document(&lossy),
        Err(CanonicalError::UnrepresentableInteger)
    );
    assert_eq!(
        canonical_document(&json!({"number":1.5})),
        Err(CanonicalError::UnrepresentableInteger)
    );
}

#[test]
fn every_decision_field_is_required_even_when_null_or_empty() {
    let value = example(Kind::Decision);
    let mut refusal = value.clone();
    for field in [
        "action_type",
        "arguments",
        "findings",
        "requested_by",
        "target",
        "request_hash",
        "computed",
        "autonomy",
        "lease",
        "valid_until",
        "policy_digest",
        "compiled_digest",
    ] {
        refusal[field] = Value::Null;
    }
    refusal["outcome"] = "refuse".into();
    refusal["refusal"] = "policy_unreadable".into();
    refusal["raised_by"] = json!([]);
    validate_example(&refusal, Kind::Decision).unwrap();
    for valid in [value, refusal.clone()] {
        for field in valid.as_object().unwrap().keys() {
            let mut incomplete = valid.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            assert_error(
                validate_example(&incomplete, Kind::Decision).unwrap_err(),
                Kind::Decision,
                &format!("/{field}"),
                Problem::Missing,
            );
        }
    }
    // A.4 retains the request's original malformed values where it had any.
    refusal["action_type"] = 27.into();
    refusal["target"] = "untyped target".into();
    refusal["arguments"] = json!(["unexpected array"]);
    refusal["findings"] = false.into();
    refusal["requested_by"] = json!({"not": "an ID"});
    validate_example(&refusal, Kind::Decision).unwrap();
    for field in ["request", "requested"] {
        let mut extra = refusal.clone();
        extra[field] = example(Kind::ActionRequest);
        assert_error(
            validate_example(&extra, Kind::Decision).unwrap_err(),
            Kind::Decision,
            &format!("/{field}"),
            Problem::Unsupported,
        );
    }
}

#[test]
fn decision_policy_digests_follow_policy_readability() {
    let mut decision = example(Kind::Decision);
    decision["compiled_digest"] = Value::Null;
    validate_example(&decision, Kind::Decision).unwrap();

    decision["policy_digest"] = Value::Null;
    assert_error(
        validate_example(&decision, Kind::Decision).unwrap_err(),
        Kind::Decision,
        "/policy_digest",
        Problem::Invalid,
    );
    let event = evidence_variants()
        .into_iter()
        .find(|(event, _)| *event == "decided")
        .unwrap()
        .1;
    let mut record = evidence("decided", event);
    record["document"] = decision.clone();
    assert_error(
        validate_example(&record, Kind::Evidence).unwrap_err(),
        Kind::Decision,
        "/document/policy_digest",
        Problem::Invalid,
    );

    decision["outcome"] = "refuse".into();
    decision["refusal"] = "policy_unreadable".into();
    decision["raised_by"] = json!([]);
    for field in ["autonomy", "computed", "lease", "valid_until"] {
        decision[field] = Value::Null;
    }
    validate_example(&decision, Kind::Decision).unwrap();
    for field in ["compiled_digest", "policy_digest"] {
        let mut invalid = decision.clone();
        invalid[field] = HASH.into();
        assert_error(
            validate_example(&invalid, Kind::Decision).unwrap_err(),
            Kind::Decision,
            &format!("/{field}"),
            Problem::Invalid,
        );
    }
}

fn evidence_variants() -> Vec<(&'static str, Value)> {
    let approved = example(Kind::Approval);
    let mut rejected = approved.clone();
    rejected["answer"] = "reject".into();
    let agent = json!({"id":"agent:responder","model":"model","harness":"harness 1","settings_digest":HASH});
    let cost = json!({"tokens":12,"seconds":1});
    vec![
        (
            "decided",
            json!({"document":example(Kind::Decision),"agent":agent,"cost":cost}),
        ),
        ("approved", json!({"document":approved})),
        ("rejected", json!({"document":rejected})),
        ("expired", json!({})),
        (
            "carried_out",
            json!({"state_before":{},"result":"applied","verified":true,
            "undo":null,"lease_until":null,"agent":agent,"cost":cost}),
        ),
        ("confirmed", json!({"by":"person:owner","lease_until":null})),
        ("extended", json!({"by":"person:owner","lease_until":TIME})),
        ("ended", json!({"result":"left","verified":true})),
        (
            "undone",
            json!({"by":null,"undo_decision":HASH,"result":"failed","verified":"unverifiable"}),
        ),
        ("restricted", json!({"document":example(Kind::Restriction)})),
        ("lifted", json!({"document":example(Kind::Lift)})),
        (
            "activated",
            json!({"document":example(Kind::Grant),"statement":null}),
        ),
    ]
}

fn evidence(event: &str, extra: Value) -> Value {
    let decision = if matches!(event, "restricted" | "lifted" | "activated") {
        Value::Null
    } else {
        HASH.into()
    };
    let mut record = json!({"kind":"evidence","spec":"adf/0.1","sequence":2,"previous":HASH,
        "event":event,"decision":decision,"recorded":TIME,"signature":ABBREVIATED});
    record
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    record
}

#[test]
fn all_twelve_evidence_events_have_exact_payloads() {
    let cases = evidence_variants();
    assert_eq!(cases.len(), 12);
    for (event, extra_fields) in cases {
        let record = evidence(event, extra_fields);
        validate_example(&record, Kind::Evidence)
            .unwrap_or_else(|error| panic!("{event}: {error}"));
        for field in record.as_object().unwrap().keys() {
            let mut missing = record.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert_error(
                validate_example(&missing, Kind::Evidence).unwrap_err(),
                Kind::Evidence,
                &format!("/{field}"),
                Problem::Missing,
            );
        }
        for field in ["approvals", "request", "requested"] {
            let mut extra = record.clone();
            extra[field] = Value::Null;
            assert_error(
                validate_example(&extra, Kind::Evidence).unwrap_err(),
                Kind::Evidence,
                &format!("/{field}"),
                Problem::Unsupported,
            );
        }
        if event == "activated" {
            let mut high = record.clone();
            high["document"]["highest_band"] = "high".into();
            validate_example(&high, Kind::Evidence).unwrap();
            high["statement"] = "The operations team accepts the stated loss.".into();
            validate_example(&high, Kind::Evidence).unwrap();
            high["document"]
                .as_object_mut()
                .unwrap()
                .remove("signatures");
            assert_error(
                validate_example(&high, Kind::Evidence).unwrap_err(),
                Kind::Grant,
                "/document/signatures",
                Problem::Missing,
            );
        }
    }
    let mut approved = example(Kind::Evidence);
    approved["event"] = "made_up".into();
    assert_error(
        validate_example(&approved, Kind::Evidence).unwrap_err(),
        Kind::Evidence,
        "/event",
        Problem::Invalid,
    );
}

#[test]
fn finding_classes_is_an_l12_grant_field() {
    let mut grant = example(Kind::Grant);
    grant["finding_classes"] = json!(["auth.bruteforce"]);
    #[cfg(not(feature = "l12"))]
    assert_error(
        validate_example(&grant, Kind::Grant).unwrap_err(),
        Kind::Grant,
        "/finding_classes",
        Problem::Unsupported,
    );
    #[cfg(feature = "l12")]
    {
        validate_example(&grant, Kind::Grant).unwrap();
        grant["finding_classes"] = json!([]);
        validate_example(&grant, Kind::Grant).unwrap();
        for (bad, path) in [
            (Value::Null, "/finding_classes"),
            (json!("auth.bruteforce"), "/finding_classes"),
            (json!([17]), "/finding_classes/0"),
            (json!(["not an identifier"]), "/finding_classes/0"),
        ] {
            grant["finding_classes"] = bad;
            assert_error(
                validate_example(&grant, Kind::Grant).unwrap_err(),
                Kind::Grant,
                path,
                Problem::Invalid,
            );
        }
    }
    let mut request = example(Kind::ActionRequest);
    request["finding_classes"] = json!(["auth.bruteforce"]);
    assert_error(
        validate_example(&request, Kind::ActionRequest).unwrap_err(),
        Kind::ActionRequest,
        "/finding_classes",
        Problem::Unsupported,
    );
}

#[test]
fn unsupported_additions_fail_by_containing_kind() {
    for kind in Kind::ALL {
        let mut value = example(kind);
        value["later_field"] = true.into();
        assert_error(
            validate_example(&value, kind).unwrap_err(),
            kind,
            "/later_field",
            Problem::Unsupported,
        );
        value.as_object_mut().unwrap().remove("later_field");
        value["spec"] = "adf/0.2".into();
        assert_error(
            validate_example(&value, kind).unwrap_err(),
            kind,
            "/spec",
            Problem::Invalid,
        );
    }
    let mut approved = examples()
        .into_iter()
        .find(|doc| doc.value()["event"] == "approved")
        .unwrap()
        .into_value();
    approved["document"]["extra"] = true.into();
    assert_error(
        validate_example(&approved, Kind::Evidence).unwrap_err(),
        Kind::Approval,
        "/document/extra",
        Problem::Unsupported,
    );
}

#[test]
fn reversal_lock_fields_follow_l2_support() {
    let mut defaults = example(Kind::Defaults);
    defaults["after_human_reversal"] = json!({"hold_at": "A1", "for": "7d"});
    let mut restriction = example(Kind::Restriction);
    restriction["restricts"] = json!({"lock": {
        "id": "temporary", "highest": "A1", "expires": TIME
    }});

    #[cfg(not(feature = "l2"))]
    {
        assert_error(
            validate_example(&defaults, Kind::Defaults).unwrap_err(),
            Kind::Defaults,
            "/after_human_reversal",
            Problem::Unsupported,
        );
        assert_error(
            validate_example(&restriction, Kind::Restriction).unwrap_err(),
            Kind::Restriction,
            "/restricts/lock/expires",
            Problem::Unsupported,
        );
    }
    #[cfg(feature = "l2")]
    {
        validate_example(&defaults, Kind::Defaults).unwrap();
        validate_example(&restriction, Kind::Restriction).unwrap();
        defaults["locks"] = json!([restriction["restricts"]["lock"].clone()]);
        validate_example(&defaults, Kind::Defaults).unwrap();
        defaults["after_human_reversal"] = json!({"hold_at": "A1"});
        assert_error(
            validate_example(&defaults, Kind::Defaults).unwrap_err(),
            Kind::Defaults,
            "/after_human_reversal/for",
            Problem::Missing,
        );
        restriction["restricts"]["lock"]["expires"] = json!("7d");
        assert!(validate_example(&restriction, Kind::Restriction).is_err());
    }
}

#[test]
fn l6_fields_respect_the_build_boundary() {
    for (kind, pointer, good, bad, invalid_pointer) in [
        (
            Kind::ActionType,
            "/visibility",
            json!(true),
            json!("visible"),
            "/visibility",
        ),
        (
            Kind::FindingClass,
            "/position",
            json!("foothold"),
            json!("unknown"),
            "/position",
        ),
        (
            Kind::Finding,
            "/scoped",
            json!("person:owner"),
            json!(true),
            "/scoped",
        ),
        (
            Kind::Grant,
            "/positions",
            json!(["outside"]),
            json!(["unknown"]),
            "/positions/0",
        ),
        (
            Kind::Defaults,
            "/locks",
            json!([{"id": "scoping", "highest": "A1", "positions": ["established"]}]),
            json!([{"id": "scoping", "highest": "A1", "positions": null}]),
            "/locks/0/positions",
        ),
        (
            Kind::Restriction,
            "/restricts",
            json!({"lock": {"id": "scoping", "highest": "A1", "positions": ["foothold"]}}),
            json!({"lock": {"id": "scoping", "highest": "A1", "positions": "foothold"}}),
            "/restricts/lock/positions",
        ),
    ] {
        let mut document = example(kind);
        let field = pointer.trim_start_matches('/');
        document[field] = good;
        if cfg!(feature = "l6") {
            validate_example(&document, kind).unwrap();
            document[field] = bad;
            assert_error(
                validate_example(&document, kind).unwrap_err(),
                kind,
                invalid_pointer,
                Problem::Invalid,
            );
        } else {
            assert_error(
                validate_example(&document, kind).unwrap_err(),
                kind,
                invalid_pointer.trim_end_matches("/0"),
                Problem::Unsupported,
            );
        }
    }
}

#[cfg(feature = "l6")]
#[test]
fn l6_observable_action_examples_validate() {
    let examples = include_str!("../../examples/catalogs/l6/observable.yaml");
    for (example, id) in examples
        .split("\n---\n")
        .zip(["isolate_host", "revoke_sessions"])
    {
        let action = parse_document_as(example, Kind::ActionType).unwrap();
        assert_eq!(action.value()["id"], id);
        assert_eq!(action.value()["visibility"], true);
    }
}

#[test]
fn other_invalid_values_are_rejected_by_kind_and_field() {
    for (kind, path, bad) in [
        (Kind::ActionType, "/changes_state", "yes"),
        (Kind::Grant, "/expires", "2027-01-01"),
        (Kind::Defaults, "/replaces", "sha256:1234"),
        (Kind::Decision, "/id", "Bad Decision"),
        (Kind::Asset, "/address", "192.0.2.1000"),
        (Kind::Property, "/verify_every", "1.5h"),
        (Kind::FindingClass, "/producers/0/id", "untyped"),
        (Kind::Finding, "/observed", "2026-12-12T14:31:09.002Z"),
        (Kind::ActionRequest, "/requested", "2026-02-29T14:31:09Z"),
        (Kind::Approval, "/approver", "agent:owner"),
        (Kind::Evidence, "/recorded", "2026-12-12T14:31:09-03:00"),
        (Kind::Signers, "/people/0/id", "owner"),
        (Kind::Restriction, "/set_by", "agent:responder"),
        (
            Kind::Lift,
            "/lifts",
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF",
        ),
    ] {
        let mut value = example(kind);
        *value.pointer_mut(path).unwrap() = bad.into();
        assert_error(
            validate_example(&value, kind).unwrap_err(),
            kind,
            path,
            Problem::Invalid,
        );
    }
    let mut asset = example(Kind::Asset);
    let fact = asset["facts"][0].clone();
    asset["facts"].as_array_mut().unwrap().push(fact);
    assert_error(
        validate_example(&asset, Kind::Asset).unwrap_err(),
        Kind::Asset,
        "/facts/1/name",
        Problem::Invalid,
    );
    for field in ["kind", "spec", "facts", "criticality"] {
        let mut asset = example(Kind::Asset);
        asset["facts"][0]["name"] = field.into();
        assert_error(
            validate_example(&asset, Kind::Asset).unwrap_err(),
            Kind::Asset,
            "/facts/0/name",
            Problem::Invalid,
        );
    }
}

#[test]
fn request_validation_matches_the_declared_argument_contract() {
    let mut catalog = example(Kind::ActionType);
    catalog["id"] = "block_ip".into();
    catalog["target"] = "ip_address".into();
    catalog["arguments"] =
        json!({"where":"asset","address":"address","count":"count","duration":"duration"});
    let action = parse(&catalog.to_string(), None, Mode::Illustration).unwrap();
    let mut request = example(Kind::ActionRequest);
    request["arguments"] = json!({"where":"service:ssh-gateway","address":"ip_address:2001:db8::10","count":0,"duration":"1d"});

    let check =
        |value: &Value| parse_document(&value.to_string())?.validate_request_against(&action);
    check(&request).unwrap();
    for ip in [
        "ip_address:203.0.113.40",
        "ip_address:2001:db8::1",
        "ip_address:::ffff:192.0.2.1",
    ] {
        request["target"] = ip.into();
        check(&request).unwrap();
    }
    for ip in [
        "ip_address:2001:0DB8::01",
        "ip_address:300.1.1.1",
        "host:ssh-gateway",
    ] {
        let mut invalid = request.clone();
        invalid["target"] = ip.into();
        assert_error(
            check(&invalid).unwrap_err(),
            Kind::ActionRequest,
            "/target",
            Problem::Invalid,
        );
    }
    for (field, bad) in [
        ("where", json!("10h")),
        ("address", json!("host:example")),
        ("count", json!("1")),
        ("count", json!(-1)),
        ("duration", json!(1)),
    ] {
        let mut invalid = request.clone();
        invalid["arguments"][field] = bad;
        let error = check(&invalid).unwrap_err();
        assert_error(
            error,
            Kind::ActionRequest,
            &format!("/arguments/{field}"),
            Problem::Invalid,
        );
    }
    let mut missing = request.clone();
    missing["arguments"]
        .as_object_mut()
        .unwrap()
        .remove("count");
    assert_error(
        check(&missing).unwrap_err(),
        Kind::ActionRequest,
        "/arguments/count",
        Problem::Missing,
    );
    let mut extra = request.clone();
    extra["arguments"]["unexpected/~"] = 0.into();
    assert_error(
        check(&extra).unwrap_err(),
        Kind::ActionRequest,
        "/arguments/unexpected~1~0",
        Problem::Unsupported,
    );
    for time in [
        "2026-12-12",
        "2026-12-12T14:31:09.0Z",
        "2026-02-29T14:31:09Z",
    ] {
        let mut bad = request.clone();
        bad["requested"] = time.into();
        assert_error(
            check(&bad).unwrap_err(),
            Kind::ActionRequest,
            "/requested",
            Problem::Invalid,
        );
    }
}

#[test]
fn yaml_core_scalars_preserve_values_and_forbid_extra_constructs() {
    let input = r#"kind: asset
facts: [{value: [null, Null, ~, TRUE, False, On, yes, +011, 0o17, 0xFF,
  -0, 184467440737095516160, "2.5", "São Paulo \"✓\"", 1_000, 2026-12-14]}]
literal: "a & b ! c * d"
"#;
    let parsed = super::yaml::parse(input, None).unwrap();
    assert_eq!(
        parsed["facts"][0]["value"].to_string(),
        r#"[null,null,null,true,false,"On","yes",11,15,255,0,184467440737095516160,"2.5","São Paulo \"✓\"","1_000","2026-12-14"]"#
    );
    assert_eq!(parsed["literal"], "a & b ! c * d");
    for (value, path) in [
        ("&x value", "/a"),
        ("[&x {}, *x]", "/a/0"),
        ("*missing", "/a"),
        ("!!str value", "/a"),
        ("! value", "/a"),
        ("!custom []", "/a"),
        ("!custom {}", "/a"),
        ("[.NaN]", "/a/0"),
        ("+.INF", "/a"),
        ("8E4000", "/a"),
        (".5", "/a"),
        ("1.", "/a"),
        ("{a: 1, 'a': 2}", "/a/a"),
        ("{true: 1}", "/a"),
    ] {
        let input = format!("kind: asset\na: {value}\n");
        assert_error(
            super::yaml::parse(&input, None).unwrap_err(),
            Kind::Asset,
            path,
            Problem::Yaml,
        );
    }
    for input in [
        "kind: asset\nkind: grant\n",
        "kind: asset\n---\nkind: asset\n",
        "",
    ] {
        assert!(parse_document(input).is_err(), "{input:?}");
    }
    let bad_policy = parse_document_as("kind: [broken", Kind::Defaults).unwrap_err();
    assert_eq!(bad_policy.kind, Some(Kind::Defaults));
}

#[test]
fn operational_intake_requires_full_signature_key_and_hash_shapes() {
    let mut approval = example(Kind::Approval);
    approval["decision"] = HASH.into();
    approval["request_hash"] = HASH.into();
    for signature in [
        ABBREVIATED,
        "-----BEGIN SSH SIGNATURE-----\nc2hvcnQ=\n-----END SSH SIGNATURE-----",
    ] {
        approval["signature"] = signature.into();
        assert_error(
            parse_document(&approval.to_string()).unwrap_err(),
            Kind::Approval,
            "/signature",
            Problem::Invalid,
        );
    }
    approval["signature"] = armored_signature().into();
    parse_document(&approval.to_string()).unwrap();

    let mut signers = example(Kind::Signers);
    signers["signatures"][0]["signature"] = armored_signature().into();
    assert_error(
        parse_document(&signers.to_string()).unwrap_err(),
        Kind::Signers,
        "/people/0/key",
        Problem::Invalid,
    );
    signers["people"][0]["key"] = public_key().into();
    parse_document(&signers.to_string()).unwrap();
    signers["signatures"][0]["unexpected"] = true.into();
    assert_error(
        parse_document(&signers.to_string()).unwrap_err(),
        Kind::Signers,
        "/signatures/0/unexpected",
        Problem::Unsupported,
    );

    let mut lift = example(Kind::Lift);
    lift["signatures"][0]["signature"] = armored_signature().into();
    assert_error(
        parse_document(&lift.to_string()).unwrap_err(),
        Kind::Lift,
        "/lifts",
        Problem::Invalid,
    );
    lift["lifts"] = HASH.into();
    parse_document(&lift.to_string()).unwrap();
}

#[test]
fn l4_fields_are_readable_only_with_the_feature() {
    for (kind, field, valid, invalid) in [
        (Kind::ActionRequest, "origin", json!("rule"), json!(null)),
        (
            Kind::Decision,
            "origin",
            json!("person_started"),
            json!("human"),
        ),
        (
            Kind::Grant,
            "origins",
            json!(["operator_playbook"]),
            json!(["unknown"]),
        ),
    ] {
        let mut document = example(kind);
        document[field] = valid;
        if cfg!(feature = "l4") {
            validate_example(&document, kind).unwrap();
            document[field] = invalid;
            let error = validate_example(&document, kind).unwrap_err();
            assert_eq!((error.kind, error.problem), (Some(kind), Problem::Invalid));
        } else {
            assert_error(
                validate_example(&document, kind).unwrap_err(),
                kind,
                &format!("/{field}"),
                Problem::Unsupported,
            );
        }
    }
}

#[test]
#[cfg(not(feature = "l7"))]
fn l7_layer_is_an_unsupported_policy_input_without_the_feature() {
    let source = include_str!("../../tests/vectors/later/l7/layer.json");
    let error = parse_document(source).unwrap_err();
    assert_eq!(error.field, "/kind");
    assert_eq!(error.problem, Problem::Unsupported);
}

#[cfg(not(feature = "l9"))]
#[test]
fn l9_fields_are_unreadable_in_their_containing_action_type() {
    for (field, value) in [
        ("keeps_expiry", json!(true)),
        ("closes", json!(["host.intrusion"])),
    ] {
        let mut action = example(Kind::ActionType);
        action[field] = value;
        assert_error(
            validate_example(&action, Kind::ActionType).unwrap_err(),
            Kind::ActionType,
            &format!("/{field}"),
            Problem::Unsupported,
        );
    }
}
