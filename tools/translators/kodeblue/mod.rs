//! Offline translation of a deliberately small, synthetic kodeblue policy.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use chrono::{DateTime, Days, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{MappedDocument, MappingGap, PolicyInput, Translation, Translator};
use crate::decisions::{fixture_key, sign};

pub const REVISION: &str = "0ec16f805d9420b5ae170a363d4bfd644f9c63ef";
pub const POLICY: PolicyInput<'_> = PolicyInput {
    project: "kodeblue",
    revision: REVISION,
    policy_bytes: include_bytes!("policy.toml"),
};

pub const RESPONSE: &str = "internal/blue/respond/respond.go";
pub const RULE: &str = "internal/blue/respond/rules.go";
pub const INFRA: &str = "internal/blue/respond/infra.go";
pub const GUIDE: &str = "docs/kodeblue.md";
pub const FLEET: &str = "docs/hub.md";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Off,
    Recommend,
    Contain,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Host {
    response: Response,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub mode: Mode,
    pub max_actions_per_hour: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    action: String,
    pub detection: String,
    cidr: String,
    approved_at: DateTime<Utc>,
    days: u64,
    pub max_per_hour: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Core {
    block_address_per_hour: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    hosts: BTreeMap<String, Host>,
    fleet: BTreeMap<String, Response>,
    pub rule: Rule,
    core: Core,
}

impl Policy {
    pub fn parse(input: &PolicyInput<'_>) -> Result<Self, String> {
        if input.project != POLICY.project || input.revision != REVISION {
            return Err("expected the pinned kodeblue revision".into());
        }
        let policy: Self =
            toml::from_str(std::str::from_utf8(input.policy_bytes).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        let rule = &policy.rule;
        let (address, prefix) = rule.cidr.split_once('/').ok_or("missing CIDR prefix")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid CIDR address")?;
        let prefix: u8 = prefix.parse().map_err(|_| "invalid CIDR prefix")?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err("CIDR prefix exceeds the address width".into());
        }
        if rule.action != "block_ip"
            || !(1..=60).contains(&rule.max_per_hour)
            || !(1..=90).contains(&rule.days)
            || rule.id.trim().is_empty()
            || rule.detection.trim().is_empty()
            || rule.approved_at.timestamp_subsec_nanos() != 0
            || policy.hosts.is_empty()
            || policy.core.block_address_per_hour == 0
            || policy
                .hosts
                .values()
                .any(|host| host.response.max_actions_per_hour == 0)
            || policy.fleet.iter().any(|(name, row)| {
                row.max_actions_per_hour == 0 || !policy.hosts.contains_key(name)
            })
        {
            return Err("fixture policy has an unsupported action, expiry or cap".into());
        }
        rule.expiry()?;
        Ok(policy)
    }

    pub fn response(&self, host: &str) -> Result<Response, String> {
        let local = self
            .hosts
            .get(host)
            .ok_or_else(|| format!("unknown fixture host {host}"))?
            .response;
        Ok(match self.fleet.get(host) {
            Some(fleet) => Response {
                mode: local.mode.min(fleet.mode),
                max_actions_per_hour: local.max_actions_per_hour.min(fleet.max_actions_per_hour),
            },
            None => local,
        })
    }

    fn action(&self) -> Value {
        let mut action: Value = serde_json::from_str(include_str!("action.json")).unwrap();
        action["preconditions"] = json!([
            self.rule.scope(),
            "resource.kodeblue_dependency_clear",
            "resource.kodeblue_capacity"
        ]);
        action["rate_limit"] = json!(self.core.block_address_per_hour);
        action
    }
}

impl Rule {
    pub fn approved_at(&self) -> DateTime<Utc> {
        self.approved_at
    }
    pub fn scope(&self) -> String {
        format!("resource.address.isInRange(ip({:?}))", self.cidr)
    }

    pub fn expiry(&self) -> Result<DateTime<Utc>, String> {
        self.approved_at
            .checked_add_days(Days::new(self.days))
            .ok_or("rule expiry overflow".into())
    }

    pub fn withheld_grant(&self) -> Result<Value, String> {
        Ok(json!({
            "kind": "grant", "spec": "adf/0.1", "id": self.id,
            "state": "proposed", "signers": ["person:owner"], "signatures": [],
            "expires": self.expiry()?.to_rfc3339_opts(SecondsFormat::Secs, true),
            "scope": self.scope(), "action_types": ["block_address"], "level": "A3",
            "highest_band": "moderate"
        }))
    }
}

/// Only the action and conservative defaults are signed with the disposable
/// replay key. The grant draft retains shape and expiry for the later handoff.
pub struct Kodeblue;

#[cfg(feature = "l12")]
impl Kodeblue {
    /// Translate the standing rule for an estate with L12 support. The grant
    /// is an unsigned owner draft, and the core comparison uses its own mapping.
    pub fn translate_l12(
        &self,
        input: &PolicyInput<'_>,
    ) -> Result<(Translation, homefield::formats::Document), String> {
        let policy = Policy::parse(input)?;
        let class = match policy.rule.detection.as_str() {
            "fixture.repeated-failed-login" => "auth.bruteforce",
            detection => return Err(format!("no finding class mapped for {detection}")),
        };
        let mut translation = self.translate(input)?;
        let mut action = policy.action();
        action["rate_limit"] = json!(
            policy
                .core
                .block_address_per_hour
                .min(policy.rule.max_per_hour)
        );
        action["preconditions"] =
            json!([policy.rule.scope(), "resource.kodeblue_dependency_clear"]);
        translation.documents[0] = mapped(
            sign(&fixture_key(1), action).value(),
            [RESPONSE, RULE, INFRA],
        )?;
        let mut grant = policy.rule.withheld_grant()?;
        grant["finding_classes"] = json!([class]);
        let grant = homefield::formats::parse_document_as(
            &grant.to_string(),
            homefield::formats::Kind::Grant,
        )
        .map_err(|error| error.to_string())?;
        translation.gaps.remove("detection-filter");
        Ok((translation, grant))
    }
}

impl Translator for Kodeblue {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        let policy = Policy::parse(input)?;
        let key = fixture_key(1);
        let mut documents = vec![mapped(
            sign(&key, policy.action()).value(),
            [RESPONSE, RULE, INFRA],
        )?];
        for effective_mode in [Mode::Off, Mode::Recommend, Mode::Contain] {
            documents.push(mapped(
                sign(&key, defaults(effective_mode)).value(),
                [RESPONSE, FLEET, RULE],
            )?);
        }
        Ok(Translation {
            documents,
            gaps: gaps(),
        })
    }
}

fn mapped<const N: usize>(value: &Value, sources: [&str; N]) -> Result<MappedDocument, String> {
    MappedDocument::parse(
        &value.to_string(),
        BTreeMap::from([(
            "document".into(),
            sources.into_iter().map(str::to_owned).collect(),
        )]),
    )
}

pub fn defaults(mode: Mode) -> Value {
    // A separately approved request is the highest authority in this Core
    // translation. Rule-origin requests have no offer of approval or execution.
    let level = if mode == Mode::Recommend { "A1" } else { "A0" };
    let cell = json!({ "mechanical": level, "corroborated": level, "single": level });
    let mut defaults: Value = serde_json::from_str(include_str!("defaults.json")).unwrap();
    defaults["matrix"] = json!({ "low": cell, "moderate": cell, "high": cell });
    defaults
}

pub fn gap(reason: &str) -> MappingGap {
    MappingGap::Unrepresentable {
        reason: reason.into(),
    }
}

pub fn gaps() -> BTreeMap<String, MappingGap> {
    let mut gaps = BTreeMap::from([
        (
            "host-and-rule-caps".into(),
            gap(
                "Core counts each action type across the estate. The source counts all actions per host and counts each standing rule separately.",
            ),
        ),
        (
            "quarantine_file".into(),
            gap(
                "Requires path containment, safe path resolution and administrator-key protection. The Core fact model does not verify these filesystem checks.",
            ),
        ),
        (
            "kill_process".into(),
            gap(
                "Requires live process identity and binary preservation. This mapping supplies no process action.",
            ),
        ),
        (
            "disable_ssh_key".into(),
            gap(
                "Requires local account and protected-key checks. This mapping supplies no SSH key action.",
            ),
        ),
        (
            "lock_user".into(),
            gap(
                "Requires guarded local account resolution. This mapping supplies no account action.",
            ),
        ),
        (
            "stop_unit".into(),
            gap(
                "Requires normalized unit names and protected-unit matching. This mapping supplies no unit action.",
            ),
        ),
    ]);
    for (id, item, reason) in [
        (
            "fleet-layers",
            "L7",
            "Flatten a reviewed host and fleet snapshot. Core has no source layering or hub delegation.",
        ),
        (
            "proposal",
            "L8",
            "Incident citations and approval of a proposed rule need proposal state and provenance.",
        ),
        (
            "origin",
            "L4",
            "Core cannot use verified monitor, rule or agent dispatch origin as a condition.",
        ),
        (
            "disposition",
            "L9",
            "Closing contained findings or expiring benign allow rules requires disposition policy.",
        ),
        (
            "detection-filter",
            "L12",
            "Keep the source detection and withhold the unattended grant until its detection and target binding can be verified.",
        ),
    ] {
        gaps.insert(
            id.into(),
            MappingGap::Extension {
                item: item.into(),
                reason: reason.into(),
            },
        );
    }
    gaps
}

pub fn source_ids(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).into()).collect()
}
