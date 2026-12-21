//! Offline translation of a reviewed AiSOC rule inventory into fixture policy.

use std::collections::{BTreeMap, BTreeSet};

use homefield::authority::canonical::canonical_document;
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

use super::{MappedDocument, MappingGap, PolicyInput, Translation, Translator};

pub const REVISION: &str = "2400daa9e047438b7f71260556e2cbebab23a4b5";
pub const INVENTORY: &str = include_str!("contracts.tsv");
pub const POLICY: &str = include_str!("policy.json");
const CONTRACTS: &str = "services/actions/app/live_actions/capability_contracts.py";
const MATRIX: &str = "services/actions/app/live_actions/approval_rules.py";
const DISPATCH: &str = "services/actions/app/live_actions/dispatcher.py";
const POSTURE: &str = "services/actions/app/services/autonomy_safety.py";
const TENANT: &str = "services/actions/app/services/tenant_policy.py";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
enum Tier {
    L0,
    L1,
    L2,
    L3,
    L4,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Override {
    None,
    Block,
    ForceAuto,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tenant {
    tier: Tier,
    isolation_override: Override,
}

struct Contract<'a> {
    name: &'a str,
    line: u32,
    impact: &'a str,
    approval: &'a str,
    reversal: &'a str,
    reverse: &'a str,
    probe: &'a str,
    permission: &'a str,
}

impl Contract<'_> {
    fn source(&self) -> String {
        format!("{CONTRACTS}#L{}", self.line)
    }

    fn ceiling(&self) -> Result<&'static str, String> {
        match (self.impact, self.approval) {
            ("irreversible", _) | (_, "prohibited") => Ok("A0"),
            ("severe", _) | (_, "mandatory_human" | "analyst") => Ok("A1"),
            ("read_only", "automatic") => Ok("A2"),
            ("low" | "moderate" | "high", "automatic") => Ok("A1"),
            _ => Err(format!("unrecognized contract floor for {}", self.name)),
        }
    }

    fn reversal_limit(&self) -> Result<&'static str, String> {
        match self.reversal {
            "not_applicable" => Ok("a read has no undo or enduring effect"),
            "platform" => Ok(
                "the reverse verb alone does not establish exact restoration, test coverage or an undo window",
            ),
            "self_healing" => Ok(
                "ends_by_itself describes persistence; recovery does not restore interrupted state",
            ),
            "manual_only" => Ok(
                "until_undone with procedure or coordination requires a reviewed restore profile",
            ),
            "none" => Ok("restore none and no undo; execution must remain unavailable"),
            _ => Err(format!("unrecognized reversal for {}", self.name)),
        }
    }
}

fn contracts() -> Result<Vec<Contract<'static>>, String> {
    let mut names = BTreeSet::new();
    let contracts = INVENTORY
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            let [
                name,
                line,
                impact,
                approval,
                reversal,
                reverse,
                probe,
                permission,
            ] = fields[..]
            else {
                return Err("expected eight inventory fields".into());
            };
            let record = Contract {
                name,
                line: line.parse::<u32>().map_err(|error| error.to_string())?,
                impact,
                approval,
                reversal,
                reverse,
                probe,
                permission,
            };
            if !names.insert(name)
                || !matches!(probe, "present" | "absent")
                || permission.is_empty()
            {
                return Err(format!("invalid inventory row for {name}"));
            }
            record.ceiling()?;
            record.reversal_limit()?;
            Ok(record)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if contracts.len() != 76 {
        return Err("expected all 76 pinned contracts".into());
    }
    Ok(contracts)
}

/// Bind the reviewed observations and the exact synthetic tenant input.
pub fn policy_bytes(tenant: &str) -> Vec<u8> {
    [INVENTORY.as_bytes(), tenant.as_bytes()].concat()
}

pub struct AiSoc;

impl Translator for AiSoc {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        if input.project != "AiSOC" || input.revision != REVISION {
            return Err("expected the pinned AiSOC revision".into());
        }
        let tenant: Tenant = serde_json::from_slice(
            input
                .policy_bytes
                .strip_prefix(INVENTORY.as_bytes())
                .ok_or("unreviewed inventory")?,
        )
        .map_err(|error| error.to_string())?;
        let contracts = contracts()?;
        let mut documents = Vec::new();
        let mut gaps = policy_gaps();
        for contract in &contracts {
            if let Some(action) = candidate(contract)? {
                let mut sources = BTreeSet::from([contract.source(), format!("{MATRIX}#evaluate")]);
                if contract.name == "purge_email" {
                    sources.insert(format!("{CONTRACTS}#L873"));
                }
                documents.push(signed(
                    action,
                    BTreeMap::from([("document".into(), sources)]),
                )?);
            } else {
                let verification = if contract.probe == "present" {
                    "probe needs an independently specified target predicate"
                } else {
                    "there is no declared verification probe"
                };
                gaps.insert(contract.source(), MappingGap::Unrepresentable {
                    reason: format!(
                        "{} omitted from the fixture catalog. Permission {} has no source connector or authenticated scope here; candidate ceiling {}; {}; {}; reverse reference {}.",
                        contract.name, contract.permission, contract.ceiling()?, contract.reversal_limit()?, verification, contract.reverse
                    ),
                });
            }
        }
        documents.push(defaults(&tenant)?);
        Ok(Translation { documents, gaps })
    }
}

fn candidate(contract: &Contract<'_>) -> Result<Option<Value>, String> {
    let (id, target, verb, effect, arguments, verification, unverifiable, undo) =
        match contract.name {
            "get_host" => (
                "inspect_host",
                "host",
                "query",
                "Read the synthetic host status.",
                json!({}),
                None,
                Some("A read has no persistent effect to verify."),
                None,
            ),
            "isolate_host" => (
                "isolate_host",
                "host",
                "contain",
                "Limit synthetic host connectivity.",
                json!({"lease_seconds":"count"}),
                Some("resource.isolated"),
                None,
                Some("release_host"),
            ),
            "unisolate_host" => (
                "release_host",
                "host",
                "restore",
                "Restore synthetic host connectivity.",
                json!({"lease_seconds":"count"}),
                None,
                Some("The reverse lacks a verification probe in the pinned contract."),
                Some("isolate_host"),
            ),
            "purge_email" => (
                "quarantine_message",
                "service",
                "contain",
                "Move synthetic messages to recoverable storage.",
                json!({"mailboxes":"count"}),
                Some("resource.message_absent"),
                None,
                Some("restore_message"),
            ),
            "restore_email" => (
                "restore_message",
                "service",
                "restore",
                "Return synthetic messages to the mailbox.",
                json!({"mailboxes":"count"}),
                Some("!resource.message_absent"),
                None,
                Some("quarantine_message"),
            ),
            _ => return Ok(None),
        };
    let read = contract.reversal == "not_applicable";
    let function = match id {
        "inspect_host" => "detect",
        "isolate_host" => "isolate",
        "quarantine_message" => "evict",
        _ => "restore",
    };
    Ok(Some(json!({
        "kind":"action_type", "spec":"adf/0.1", "id":id, "verb":verb,
        "target":target, "arguments":arguments, "function":function, "technique":null,
        "preconditions":[], "effect":effect, "changes_state":!read,
        "reversibility":{
            "restore": if read {"none"} else {"exact"},
            "persistence":if read {"ends_by_itself"} else {"until_undone"},
            "undo":undo, "undo_effort":"automatic", "undo_window":"none",
            "tested_on": []
        },
        "preparation":[], "disruption":if read {"none"} else {"one"},
        "destroys_value":false, "no_value_for":[],
        "loss_while_in_force":if read {""} else {"The fixture models an interruption until restoration."},
        "residue":[], "reach":"target", "reach_count":if id == "quarantine_message" {Some("mailboxes")} else {None},
        "verification":verification, "unverifiable":unverifiable,
        "lease":if id == "isolate_host" {"10m"} else {"none"},
        "rate_limit":if read {None} else {Some(1)}, "fallback":null, "on_adf_failure":"hold", "lock":contract.ceiling()?,
        "replaces":null,
    })))
}

fn defaults(tenant: &Tenant) -> Result<MappedDocument, String> {
    let mut locks = Vec::new();
    let mut sources = BTreeMap::from([(
        "document".into(),
        BTreeSet::from([format!("{MATRIX}#L184"), format!("{POSTURE}#decide")]),
    )]);
    if tenant.tier == Tier::L0 {
        locks.push(json!({"id":"observe-only","highest":"A0"}));
        sources.insert(
            "observe-only".into(),
            BTreeSet::from([format!("{POSTURE}#L146")]),
        );
    }
    for action in [
        "isolate_host",
        "quarantine_message",
        "release_host",
        "restore_message",
    ] {
        let isolation = action == "isolate_host";
        let blocked = isolation && tenant.isolation_override == Override::Block;
        let force_auto = isolation && tenant.isolation_override == Override::ForceAuto;
        if blocked || (!force_auto && matches!(tenant.tier, Tier::L1 | Tier::L2)) {
            let rule = format!("tenant-{action}");
            locks.push(json!({"id":rule,"action_types":[action],"highest":"A0"}));
            sources.insert(
                rule,
                BTreeSet::from([format!("{DISPATCH}#L155"), format!("{POSTURE}#L174")]),
            );
        }
    }
    // Keep writes at most A1, with a ceiling even in the high regret band.
    // The declaration locks still bind if a tenant permits a higher tier.
    let terms = json!({"approvers":["person:owner"],"needed":1,"deadline":"30m"});
    signed(
        json!({
            "kind":"defaults", "spec":"adf/0.1", "signatures_needed":1,
            "decision_valid_for":"5m", "bands":{"short_lease":"15m","small_reach":1,"wide_reach":25},
            "matrix":{
                "low":{"mechanical":"A2","corroborated":"A2","single":"A2"},
                "moderate":{"mechanical":"A2","corroborated":"A2","single":"A2"},
                "high":{"mechanical":"A2","corroborated":"A2","single":"A2"}
            },
            "approval":{"low":terms,"moderate":terms,"high":terms},
            "record_copy":null,"protected":[],"locks":locks,"replaces":null
        }),
        sources,
    )
}

fn signed(
    mut value: Value,
    sources: BTreeMap<String, BTreeSet<String>>,
) -> Result<MappedDocument, String> {
    // Disposable fixture key. No operational signer or credential is used.
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "").unwrap();
    let canonical = canonical_document(&value).map_err(|error| error.to_string())?;
    let signature = key
        .sign("adf", HashAlg::Sha512, canonical.as_bytes())
        .map_err(|error| error.to_string())?;
    value["signatures"] = json!([{"signer":"person:owner","signature":signature.to_pem(LineEnding::LF).map_err(|error| error.to_string())?}]);
    MappedDocument::parse(&value.to_string(), sources)
}

fn policy_gaps() -> BTreeMap<String, MappingGap> {
    let mut gaps = BTreeMap::new();
    for (rule, item, reason) in [
        (
            format!("{DISPATCH}#L189"),
            "L1",
            "Earned grants may raise the tenant ceiling. The fixture issues no earned grants.",
        ),
        (
            format!("{MATRIX}#apply_schedule"),
            "L3",
            "Schedule-based tightening is outside core. Scheduled cases are unsupported.",
        ),
        (
            format!("{MATRIX}#L305"),
            "L5",
            "Core findings do not stand in for model confidence. Writes retain an approval ceiling.",
        ),
        (
            "services/agents/app/closure/policy.py".into(),
            "L9",
            "Suppression requires a human-confirmed prior. No suppression is emitted.",
        ),
    ] {
        gaps.insert(
            rule,
            MappingGap::Extension {
                item: item.into(),
                reason: reason.into(),
            },
        );
    }
    for (rule, reason) in [
        (
            format!("{TENANT}#L97"),
            "Expiring allow-list matches can lift the legacy high-blast ceiling only with L4 and break-glass. Do not synthesize a widening grant.",
        ),
        (
            format!("{TENANT}#resolve_tenant_policy"),
            "Database and environment policy resolution is outside the single synthetic tenant snapshot.",
        ),
        (
            format!("{DISPATCH}#L155"),
            "Use A0 advice for a supported blocked verb. Force-auto removes only the preview ceiling. L0 stays advice in core.",
        ),
        (
            format!("{MATRIX}#L348"),
            "Core computes regret from the estate. Critical scope raises write regret to high without claiming identical source impact classes.",
        ),
        (
            format!("{CONTRACTS}#L873"),
            "Core reach carries the mailbox count. Source changes impact at 5 and 25; core has no intermediate count tier and retains approval across both source boundaries.",
        ),
    ] {
        gaps.insert(
            rule,
            MappingGap::Unrepresentable {
                reason: reason.into(),
            },
        );
    }
    gaps
}
