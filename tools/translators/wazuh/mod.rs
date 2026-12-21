//! Offline translation of a synthetic Wazuh-Autopilot policy.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::decisions::{fixture_key, sign};
use crate::translators::{MappedDocument, MappingGap, PolicyInput, Translation, Translator};

pub const REVISION: &str = "07da85f90cf7696f0e4783d5302980e12b268e59";
pub const INPUT: PolicyInput<'_> = PolicyInput {
    project: "Wazuh-Autopilot",
    revision: REVISION,
    policy_bytes: include_bytes!("policy.json"),
};
pub const CATALOG: &str = "backend/app/catalog.py#L7-L61";
pub const MODE: &str = "backend/app/policy.py#L83-L128";
pub const PROTECTED: &str = "backend/app/policy.py#L47-L76";
pub const SETTINGS: &str = "backend/app/settings_store.py#L78-L83";
pub const APPROVAL: &str = "backend/app/api/ops.py#L238-L294";
pub const PROPOSAL: &str = "backend/app/swarm/tools.py#L325-L350";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Observe,
    Recommend,
    Supervised,
    Autonomous,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Override {
    Inherit,
    Recommend,
    Supervised,
    Autonomous,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub mode: Override,
    pub risk: Risk,
    pub limit: u64,
    pub confidence: u8,
    pub enabled: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    pub agent_caps: BTreeMap<String, Mode>,
    pub eligible_approvers: BTreeSet<String>,
    pub approval_minutes: u32,
    pub two_person_manual: bool,
    pub business_hours_only: bool,
    pub protected_targets: BTreeSet<String>,
    pub actions: BTreeMap<String, Rule>,
}

const ACTIONS: [&str; 9] = [
    "active_response",
    "block_ip",
    "disable_user",
    "firewall_drop",
    "host_deny",
    "isolate_host",
    "kill_process",
    "quarantine_file",
    "restart_wazuh",
];

impl Policy {
    pub fn parse(input: &PolicyInput<'_>) -> Result<Self, String> {
        if input.project != INPUT.project || input.revision != REVISION {
            return Err("expected the pinned Wazuh-Autopilot revision".into());
        }
        let policy: Self = serde_json::from_slice(input.policy_bytes).map_err(|e| e.to_string())?;
        if !policy.actions.keys().map(String::as_str).eq(ACTIONS)
            || policy.actions["active_response"].risk != Risk::Critical
            || policy.actions.values().any(|rule| rule.confidence > 100)
            || policy.approval_minutes == 0
            || policy.eligible_approvers.is_empty()
        {
            return Err("invalid Wazuh fixture action rules or approval terms".into());
        }
        Ok(policy)
    }

    pub fn effective(&self, rule: &Rule, global: Mode, agent: &str) -> Mode {
        if global == Mode::Observe {
            return Mode::Observe;
        }
        let mode = match rule.mode {
            Override::Inherit => global,
            Override::Recommend => Mode::Recommend,
            Override::Supervised => Mode::Supervised,
            Override::Autonomous => Mode::Autonomous,
        };
        let cap = self
            .agent_caps
            .get(agent)
            .copied()
            .unwrap_or(Mode::Recommend);
        mode.min(cap.max(Mode::Recommend))
    }

    pub fn defaults(&self, locks: Vec<Value>, needed: u32) -> Value {
        let mut defaults: Value =
            serde_json::from_str(include_str!("../kodeblue/defaults.json")).unwrap();
        // Standing authority must come from an independently authorized owner grant.
        let cell = json!({"mechanical":"A1", "corroborated":"A1", "single":"A1"});
        let approval = json!({
            "approvers":self.eligible_approvers, "needed":needed,
            "deadline":format!("{}m", self.approval_minutes)
        });
        defaults["matrix"] = json!({"low":cell, "moderate":cell, "high":cell});
        defaults["approval"] = json!({"low":approval, "moderate":approval, "high":approval});
        defaults["locks"] = json!(locks);
        defaults
    }
}

pub fn source_action(action: &str) -> &str {
    if action == "block_address" {
        "block_ip"
    } else {
        action
    }
}

pub fn mapped_action(action: &str) -> bool {
    matches!(
        action,
        "block_address" | "firewall_drop" | "host_deny" | "isolate_host" | "active_response"
    )
}

fn action_document(action: &str, rule: &Rule) -> Value {
    let mut value: Value = serde_json::from_str(include_str!("../kodeblue/action.json")).unwrap();
    value["id"] = json!(action);
    value["rate_limit"] = json!(rule.limit);
    value["preconditions"] = json!(["resource.wazuh_fixture_clear"]);
    value["unverifiable"] = json!("Offline candidate. No Wazuh verification binding.");
    value["reversibility"]["undo"] = Value::Null;
    match action {
        "isolate_host" => {
            value["target"] = json!("host");
            value["arguments"] = json!({"lease_seconds":"count"});
            value["verb"] = json!("contain");
            value["technique"] = json!("Network Isolation");
            value["effect"] = json!("Restrict endpoint network access to its manager.");
            value["loss_while_in_force"] =
                json!("The endpoint's network services are unavailable.");
            value["disruption"] = json!("one");
            value["reach"] = json!("dependents");
        }
        "active_response" => {
            value["target"] = json!("host");
            value["technique"] = json!("Custom active response");
            value["effect"] = json!("Exercise the critical-action ceiling in an offline fixture.");
            value["loss_while_in_force"] =
                json!("Effect and loss depend on the selected response.");
            value["disruption"] = json!("one");
            value["reversibility"] = json!({
                "restore":"none","persistence":"until_undone","undo":null,
                "undo_effort":"coordination","undo_window":"none","tested_on":[]
            });
        }
        _ => {}
    }
    value
}

fn lock(action: &str, highest: &str, id: &str) -> Value {
    json!({"id":id, "action_types":[action], "highest":highest})
}

fn locks(action: &str, rule: &Rule, mode: Mode) -> Vec<Value> {
    let mut locks = Vec::new();
    if rule.risk == Risk::Critical {
        locks.push(lock(action, "A1", &format!("critical-{action}")));
    }
    match mode {
        Mode::Observe | Mode::Recommend => {
            locks.push(lock(action, "A0", &format!("advice-{action}")))
        }
        Mode::Supervised => locks.push(lock(action, "A1", &format!("supervised-{action}"))),
        Mode::Autonomous => {}
    }
    locks
}

pub fn gap(reason: &str) -> MappingGap {
    MappingGap::Unrepresentable {
        reason: reason.into(),
    }
}

pub fn extension(item: &str, reason: &str) -> MappingGap {
    MappingGap::Extension {
        item: item.into(),
        reason: reason.into(),
    }
}

pub struct Wazuh;

impl Translator for Wazuh {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        let policy = Policy::parse(input)?;
        translate_projection(&policy, "agent:fixture-reader", Mode::Autonomous, 1)
    }
}

pub fn translate_projection(
    policy: &Policy,
    agent: &str,
    case_ceiling: Mode,
    approval_count: u32,
) -> Result<Translation, String> {
    let key = fixture_key(1);
    let mut documents = Vec::new();
    let mut gaps = BTreeMap::from([
        (
            format!("{MODE}:confidence"),
            extension(
                "L5",
                "No standing grant is emitted without the source confidence floor.",
            ),
        ),
        (
            format!("{MODE}:hours"),
            extension(
                "L3",
                "No standing grant is emitted without a schedule binding.",
            ),
        ),
        (
            format!("{MODE}:count"),
            gap(
                "Core counts all executions and pending allows. The upstream counter counts auto-approved records.",
            ),
        ),
        (
            format!("{PROTECTED}:operands"),
            gap(
                "Native string matching includes command arguments. Only a synthetic fail-closed target observation is bound here.",
            ),
        ),
        (
            format!("{APPROVAL}:manual"),
            gap(
                "Core advice leaves execution to people. Two-person manual separation is not two Core approvals.",
            ),
        ),
        (
            format!("{PROPOSAL}:agent"),
            gap(
                "Agent caps are projected for the fixture identity. Issuing live defaults requires a verified roster and scope.",
            ),
        ),
    ]);
    let mut default_locks = Vec::new();
    for (source, rule) in &policy.actions {
        // Use one Core type for the source block rule and its shared-corpus
        // name, so the alias cannot get a separate hourly counter.
        let action = if source == "block_ip" {
            "block_address"
        } else {
            source
        };
        if !mapped_action(action) {
            gaps.insert(format!("{CATALOG}:{action}"), gap(
                    "Target, arguments, adapter effects and verification need qualification; action is omitted from the candidate catalog.",
                ));
            continue;
        }
        let candidate = sign(&key, action_document(action, rule));
        documents.push(MappedDocument::parse(
            &candidate.value().to_string(),
            BTreeMap::from([(action.to_owned(), sources(&[CATALOG, MODE, PROTECTED]))]),
        )?);
        default_locks.extend(locks(
            action,
            rule,
            policy.effective(rule, policy.mode, agent).min(case_ceiling),
        ));
        if !rule.enabled {
            default_locks.push(lock(action, "A0", &format!("disabled-{action}")));
        }
    }
    let defaults = sign(&key, policy.defaults(default_locks, approval_count));
    documents.push(MappedDocument::parse(
        &defaults.value().to_string(),
        BTreeMap::from([(
            "defaults".into(),
            sources(&[CATALOG, MODE, SETTINGS, APPROVAL, PROPOSAL]),
        )]),
    )?);
    Ok(Translation { documents, gaps })
}

pub fn sources(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}
