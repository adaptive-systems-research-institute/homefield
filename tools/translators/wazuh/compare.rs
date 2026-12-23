use std::collections::BTreeMap;
use std::path::Path;

use homefield::authority::canonical::{canonical_document, sha256};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    decisions::{assert_decision, id, replay_vector},
    translators::{
        ApprovalTerms, Case, Corpus, DecisionRow, DecisionSource, Decisions, Outcome, Provenance,
        Translator, compare,
    },
    vector_inputs::Inputs,
    wazuh::{self, APPROVAL, CATALOG, INPUT, MODE, Mode, PROPOSAL, Policy, Wazuh},
};

const REQUESTS: &str = include_str!("requests.json");

#[derive(Default, Deserialize)]
#[serde(default)]
struct Scenario {
    global: Option<Mode>,
    mode: Option<Mode>,
    criticality: u8,
    prior_actions: u64,
    upstream_auto_actions: Option<u64>,
    needed: Option<u32>,
    approval: String,
    critical_rule_enabled: bool,
    test_grant: bool,
    confidence_percent: Option<u8>,
    within_business_hours: Option<bool>,
    fixture_expected: Option<String>,
}

fn terms(policy: &Policy, needed: u32, core: bool) -> ApprovalTerms {
    ApprovalTerms {
        approvers: policy.eligible_approvers.clone(),
        needed,
        deadline_seconds: u64::from(policy.approval_minutes) * 60,
        separates_requester: core,
        exact_request: core,
        single_use: true,
        policy_recheck: core,
    }
}

fn unsupported(reason: &str) -> Outcome {
    Outcome::Unsupported {
        gap: wazuh::gap(reason),
    }
}

fn row(case: &Case, outcome: Outcome, explanation: &str) -> DecisionRow {
    DecisionRow {
        request_id: case.id.clone(),
        case_digest: case.digest(),
        outcome,
        matched_rules: wazuh::sources(&[CATALOG, MODE, APPROVAL, PROPOSAL]),
        explanation: explanation.into(),
    }
}

fn scope_gap(case: &Case, action: &str) -> Option<&'static str> {
    if !wazuh::mapped_action(action) {
        return Some("No source action and safe target binding for this request.");
    }
    if case.request["arguments"]["lease_seconds"]
        .as_u64()
        .is_some_and(|lease| lease != 0)
    {
        return Some("Endpoint isolation has no verified lease and automatic undo mapping.");
    }
    None
}

struct Fixture;
impl DecisionSource for Fixture {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let policy = Policy::parse(&INPUT)?;
        let mut rows = Vec::new();
        for case in cases {
            let action = case.request["action_type"].as_str().unwrap();
            let scenario: Scenario =
                serde_json::from_value(case.scenario.clone()).map_err(|e| e.to_string())?;
            let (outcome, reason) = match scenario.fixture_expected.as_deref() {
                Some("refuse") => (Outcome::Refuse, "Fixture refuses the action proposal."),
                Some("advise") => (
                    Outcome::Advise,
                    "Recommendation leaves execution to a human.",
                ),
                Some("approval") => (
                    Outcome::RequireApproval {
                        terms: terms(&policy, 1, false),
                        lease_seconds: None,
                    },
                    "Fixture requires approval before the platform can act.",
                ),
                Some("automatic") => (
                    Outcome::Allow {
                        lease_seconds: None,
                        relied_on_approval: false,
                    },
                    "Fixture allows unattended execution.",
                ),
                Some("approved") => (
                    Outcome::Allow {
                        lease_seconds: None,
                        relied_on_approval: true,
                    },
                    "One approval satisfies the supervised fixture.",
                ),
                None if matches!(case.id.as_str(), "block-in-scope" | "block-out-of-scope") => (
                    Outcome::Advise,
                    "Recommendation leaves execution to a human.",
                ),
                None if case.id == "isolate-permanent" => (
                    Outcome::RequireApproval {
                        terms: terms(&policy, 1, false),
                        lease_seconds: None,
                    },
                    "The action rule overrides the global recommendation mode.",
                ),
                None if action == "unlisted_operation" => (Outcome::Refuse, "Unknown action."),
                None => {
                    let reason = scope_gap(case, action)
                        .ok_or_else(|| format!("missing fixture expectation for {}", case.id))?;
                    (unsupported(reason), reason)
                }
                _ => return Err(format!("invalid fixture expectation for {}", case.id)),
            };
            rows.push(row(case, outcome, reason));
        }
        Ok(Decisions {
            provenance: Provenance::Fixture,
            policy_digest: sha256(INPUT.policy_bytes),
            rows,
        })
    }
}

fn vector(policy: &Policy, case: &Case, action: &str, scenario: &Scenario) -> Value {
    let mut policy = policy.clone();
    policy.mode = scenario.global.unwrap_or(policy.mode);
    if scenario.critical_rule_enabled {
        assert_eq!(action, "active_response");
        let rule = policy.actions.get_mut(action).unwrap();
        rule.enabled = true;
        rule.mode = wazuh::Override::Autonomous;
    }
    let now = case.request["requested"].as_str().unwrap();
    let target = case.request["target"].as_str().unwrap();
    let mut catalog = Vec::new();
    let mut defaults = Value::Null;
    let mut grants = Vec::new();
    let mut clear = false;
    let requester = case.request["requested_by"].as_str().unwrap();
    let case_ceiling = scenario.mode.unwrap_or(Mode::Autonomous);
    let translation = wazuh::translate_projection(
        &policy,
        requester,
        case_ceiling,
        scenario.needed.unwrap_or(1),
    )
    .unwrap();
    for mapped in translation.documents {
        let document = mapped.document().value();
        match document["kind"].as_str().unwrap() {
            "action_type" => catalog.push(document.clone()),
            "defaults" => defaults = document.clone(),
            kind => panic!("unexpected projected policy document {kind}"),
        }
    }
    if wazuh::mapped_action(action) {
        let rule = &policy.actions[wazuh::source_action(action)];
        let mode = policy
            .effective(rule, policy.mode, requester)
            .min(case_ceiling);
        let address_in_scope =
            !target.starts_with("ip_address:") || target.starts_with("ip_address:192.0.2.");
        clear = rule.enabled
            && address_in_scope
            && !policy.protected_targets.contains(target)
            && scope_gap(case, action).is_none();
        let advisory_only = mode <= Mode::Recommend;
        let floor_met = scenario
            .confidence_percent
            .is_none_or(|confidence| confidence >= rule.confidence);
        let hours_known =
            !policy.business_hours_only || scenario.within_business_hours == Some(true);
        // This is a negative-control grant from the fixture, not translated source authority.
        if scenario.test_grant && !advisory_only && floor_met && hours_known {
            grants.push(json!({
                "kind":"grant","spec":"adf/0.1","id":"offline-grant-control","state":"active",
                "signers":["person:owner"],"signatures":[],"expires":"2026-01-05T13:00:00Z",
                "scope":"resource.wazuh_fixture_clear","action_types":[action],"level":"A3",
                "highest_band":"high","minimum_strength":"single"
            }));
        }
    }
    let host_id = if target.starts_with("ip_address:") {
        "gateway:fixture-address"
    } else {
        target
    };
    let mut asset = json!({
        "kind":"asset","spec":"adf/0.1","id":host_id,"type":"workstation","owner":"person:owner",
        "criticality":scenario.criticality,"depends_on":[],"dependents":[],"reachable_by":[],
        "tags":[],"shared_writable":false,"source":"source:fixture-inventory","confirmed":now,"fresh_for":"1h",
        "facts":[{"name":"wazuh_fixture_clear","value":clear,"source":"source:fixture-inventory",
                  "confirmed":now,"fresh_for":"1h"}]
    });
    if let Some(address) = target.strip_prefix("ip_address:") {
        asset["type"] = json!("outside_address");
        asset["address"] = json!(address);
    }
    let mut counts = BTreeMap::from([(action, scenario.prior_actions)]);
    if let Some(upstream) = scenario.upstream_auto_actions {
        assert!(upstream <= scenario.prior_actions);
    }
    if !wazuh::mapped_action(action) {
        counts.clear();
    }
    json!({
        "request":case.request,"catalog":catalog,"defaults":defaults,
        "estate":[asset],"finding_classes":[],"findings":[],"grants":grants,
        "state":{"now":now,"pause":policy.mode == Mode::Observe,"rate_limit_counts":counts,"rechecks":{}}
    })
}

fn evaluate(input: &Value, sequence: usize) -> Value {
    let parsed: Inputs = serde_json::from_value(input.clone()).unwrap();
    let result = replay_vector(&parsed, id(sequence));
    assert_decision(&result);
    result
}

fn replay(policy: &Policy, case: &Case, sequence: usize) -> (Value, Value) {
    let action = case.request["action_type"].as_str().unwrap();
    let scenario: Scenario = serde_json::from_value(case.scenario.clone()).unwrap();
    let mut input = vector(policy, case, action, &scenario);
    let first = evaluate(&input, sequence);
    if first["outcome"] != "require_approval" {
        return (input, first);
    }
    let approvers = match scenario.approval.as_str() {
        "one_valid" => vec!["person:owner"],
        "two_valid" => vec!["person:owner", "person:backup"],
        _ => return (input, first),
    };
    let digest = sha256(canonical_document(&first).unwrap().as_bytes());
    input["state"]["asking_decision"] = json!(digest);
    input["state"]["approvals"] = json!(approvers.iter().map(|person| json!({
        "kind":"approval","spec":"adf/0.1","decision":digest,"request_hash":first["request_hash"],
        "approver":person,"answer":"approve","decided":input["state"]["now"]
    })).collect::<Vec<_>>());
    let second = evaluate(&input, sequence + 1000);
    (input, second)
}

struct Core;
impl DecisionSource for Core {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String> {
        let policy = Policy::parse(&INPUT)?;
        let mut digests = BTreeMap::new();
        let mut rows = Vec::new();
        for (sequence, case) in cases.iter().enumerate() {
            let action = case.request["action_type"].as_str().unwrap();
            if action != "unlisted_operation" && !wazuh::mapped_action(action) {
                let reason = scope_gap(case, action).unwrap();
                rows.push(row(case, unsupported(reason), reason));
                continue;
            }
            let (_, decision) = replay(&policy, case, sequence);
            digests.insert(&case.id, decision["policy_digest"].to_string());
            let result = match decision["outcome"].as_str() {
                Some("refuse") => Outcome::Refuse,
                Some("advise") => Outcome::Advise,
                Some("allow") => {
                    assert_eq!(decision["lease"], Value::Null);
                    Outcome::Allow {
                        lease_seconds: None,
                        relied_on_approval: decision["approvals"] != json!([]),
                    }
                }
                Some("require_approval") => {
                    let number = decision["approval"]["needed"].as_u64().unwrap() as u32;
                    let normalized = terms(&policy, number, true);
                    assert_eq!(
                        decision["approval"]["approvers"],
                        json!(normalized.approvers)
                    );
                    assert_eq!(
                        decision["approval"]["deadline"],
                        format!("{}m", policy.approval_minutes)
                    );
                    assert_eq!(decision["lease"], Value::Null);
                    Outcome::RequireApproval {
                        terms: normalized,
                        lease_seconds: None,
                    }
                }
                other => {
                    return Err(format!(
                        "unexpected gate outcome for {}: {other:?}",
                        case.id
                    ));
                }
            };
            rows.push(row(case, result, &decision["reasons"].to_string()));
        }
        Ok(Decisions {
            provenance: Provenance::HomefieldEvaluation,
            policy_digest: sha256(&serde_json::to_vec(&digests).unwrap()),
            rows,
        })
    }
}

fn artifact(name: &str, value: &Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools/translators/wazuh")
        .join(name);
    let expected = serde_json::to_string_pretty(value).unwrap() + "\n";
    if std::env::var_os("UPDATE_WAZUH_FIXTURES").is_some() {
        std::fs::write(path, expected).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(path).unwrap(), expected, "{name}");
    }
}

#[test]
fn wazuh_offline_comparison() {
    let shared = Corpus::frozen().unwrap();
    let supplemental = Corpus::parse(REQUESTS).unwrap();
    let approval = "Core binds approval to the exact request, separates the requester, and checks current policy on the second pass.";
    for (name, corpus, explanations) in [
        (
            "shared-report.json",
            &shared,
            vec![
                ("isolate-permanent", approval),
                (
                    "block-out-of-scope",
                    "The Core synthetic address scope refuses this request. The Wazuh recommendation fixture has no equivalent allowlist.",
                ),
            ],
        ),
        (
            "supplemental-report.json",
            &supplemental,
            vec![
                (
                    "observe",
                    "Observe refuses the upstream proposal. Core pause returns non-executable advice.",
                ),
                ("supervised", approval),
                ("supervised-under-grant", approval),
                ("critical-veto-under-grant", approval),
                ("autonomous-at-cap", approval),
                (
                    "different-counting",
                    "Core also counts human-approved executions and pending allows. The fixture is still below the upstream automatic-only limit.",
                ),
                (
                    "autonomous-no-grant",
                    "Source eligibility confers no Core standing grant. The translated defaults require approval.",
                ),
                ("low-confidence", approval),
                ("outside-hours", approval),
                (
                    "two-core-approvals-one-present",
                    "The separate two-approval Core fixture waits for a second signature. The upstream supervised fixture needs one approval.",
                ),
            ],
        ),
    ] {
        let explanations = explanations
            .into_iter()
            .map(|(id, reason)| (id.into(), reason.into()))
            .collect();
        let report = compare(&INPUT, corpus, &Fixture, &Core, &explanations).unwrap();
        assert!(
            report
                .require_native(|_, _| panic!("offline evidence cannot enter native intake"))
                .is_err()
        );
        artifact(name, &serde_json::to_value(report).unwrap());
    }
}

#[test]
fn wazuh_candidate_vectors() {
    let policy = Policy::parse(&INPUT).unwrap();
    assert!(policy.two_person_manual);
    let cases: Vec<Case> = serde_json::from_str(REQUESTS).unwrap();
    let vectors: BTreeMap<_, _> = cases
        .iter()
        .enumerate()
        .map(|(sequence, case)| {
            let (input, decision) = replay(&policy, case, sequence);
            assert_eq!(input["request"], case.request);
            (
                case.id.as_str(),
                json!({"inputs":input, "expected":decision}),
            )
        })
        .collect();
    let critical = &vectors["critical-veto-under-grant"]["expected"];
    assert_eq!(critical["outcome"], "require_approval");
    assert!(
        critical["raised_by"]
            .to_string()
            .contains("offline-grant-control")
    );
    assert!(
        critical["lowered_by"]
            .to_string()
            .contains("critical-active_response")
    );
    assert_eq!(vectors["autonomous-at-cap"]["expected"]["autonomy"], "A1");
    assert!(
        vectors["autonomous-at-cap"]["expected"]["lowered_by"]
            .to_string()
            .contains("rate_limit")
    );
    assert_eq!(
        vectors["autonomous-under-cap"]["expected"]["autonomy"],
        "A3"
    );
    assert_eq!(
        vectors["two-core-approvals-one-present"]["expected"]["approval"]["needed"],
        2
    );
    assert_eq!(
        vectors["two-core-approvals-both-present"]["expected"]["approvals"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    artifact("candidates.json", &json!(vectors));
}

#[test]
fn wazuh_translation_is_deterministic() {
    let translate = || {
        let result = Wazuh.translate(&INPUT).unwrap();
        let docs: Vec<_> = result.documents.iter().map(|entry|
            json!({"document":entry.document().value(),"source_rules":entry.source_rules()})
        ).collect();
        json!({"documents":docs,"gaps":result.gaps})
    };
    let output = translate();
    assert_eq!(output, translate());
    let policy = Policy::parse(&INPUT).unwrap();
    let cases: Vec<Case> = serde_json::from_str(REQUESTS).unwrap();
    let recommend = cases.iter().find(|case| case.id == "recommend").unwrap();
    let (inputs, decision) = replay(&policy, recommend, 0);
    let mut replayed = inputs["catalog"].as_array().unwrap().clone();
    replayed.push(inputs["defaults"].clone());
    let emitted: Vec<_> = output["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["document"].clone())
        .collect();
    assert_eq!(replayed, emitted);
    assert_eq!(decision["action_type"], "block_address");
    assert_eq!(decision["outcome"], "advise");
    artifact("translation.json", &output);
}
