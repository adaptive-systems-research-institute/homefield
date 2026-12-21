//! Fixed, offline mapping of reviewed aegis policy inputs.

use std::collections::{BTreeMap, BTreeSet};

use homefield::formats::Document;
use serde_json::{Value, json};

use super::{MappedDocument, PolicyInput, Translation, Translator};

pub const SOURCE: PolicyInput<'_> = PolicyInput {
    project: "aegis",
    revision: "5d976be5328e50fe6f5f38c6681b0f7f1f21fc30",
    policy_bytes: include_bytes!("upstream.tsv"),
};

pub const TIMED: &str = "policies/examples/contain_first_with_timed_revert.rego#contain_first";
pub const GATED: &str = "policies/default.rego#gated";
pub const DENY: &str = "policies/default.rego#default";
pub const DRY_RUN: &str = "policies/default.rego#dry_run";
pub const REVERT: &str = "policies/examples/contain_first_with_timed_revert.rego#timed_revert";

pub fn policy() -> Value {
    serde_json::from_str(include_str!("policy.json")).expect("checked-in aegis fixture")
}

pub struct Aegis(pub fn(Value) -> Document);

impl Translator for Aegis {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        if input.project != SOURCE.project
            || input.revision != SOURCE.revision
            || input.policy_bytes != SOURCE.policy_bytes
        {
            return Err("aegis translation requires the exact reviewed input manifest".into());
        }
        let policy = policy();
        let mut timed = policy["isolation"].clone();
        timed["preconditions"] =
            json!(["resource.isolation_supported", "resource.incident_urgent"]);
        let mut permanent = timed.clone();
        permanent["preconditions"] = policy["isolation"]["preconditions"].clone();
        permanent["id"] = json!("isolate_host_permanent");
        permanent["lock"] = json!("A1");
        permanent["lease"] = json!("none");

        let mut revert = permanent.clone();
        revert["id"] = json!("release_host");
        revert["verb"] = json!("restore");
        revert["function"] = json!("restore");
        revert["technique"] = Value::Null;
        revert["effect"] = json!("Clear the isolation flag on a synthetic workstation.");
        revert["loss_while_in_force"] = json!("");
        revert["verification"] = json!("!resource.isolated");
        revert["reversibility"]["undo"] = json!("isolate_host_permanent");

        let mut preview = timed.clone();
        preview["id"] = json!("preview_isolation");
        preview["verb"] = json!("query");
        preview["function"] = json!("detect");
        preview["technique"] = Value::Null;
        preview["preconditions"] = json!([]);
        preview["effect"] = json!("Read the proposed isolation without changing the workstation.");
        preview["changes_state"] = json!(false);
        preview["reversibility"]["undo"] = Value::Null;
        preview["reversibility"]["persistence"] = json!("ends_by_itself");
        preview["disruption"] = json!("none");
        preview["loss_while_in_force"] = json!("");
        preview["reach"] = json!("target");
        preview["verification"] = Value::Null;
        preview["unverifiable"] = json!("The preview leaves no estate effect to verify.");
        preview["lease"] = json!("none");
        preview["rate_limit"] = Value::Null;

        let documents = [
            (
                policy["defaults"].clone(),
                &[
                    GATED,
                    DENY,
                    "deploy/compose/aegis.toml#approval.humans_only",
                    "examples/offline-demo/aegis.toml#approval.humans_only",
                ][..],
            ),
            (timed, &[TIMED][..]),
            (permanent, &[GATED][..]),
            (revert, &[REVERT, GATED][..]),
            (preview, &[DRY_RUN][..]),
        ]
        .into_iter()
        .map(|(draft, rules)| {
            let signed = (self.0)(draft);
            let ids = rules
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect::<BTreeSet<_>>();
            MappedDocument::parse(
                &signed.value().to_string(),
                BTreeMap::from([("document".into(), ids)]),
            )
        })
        .collect::<Result<_, _>>()?;
        let gaps = serde_json::from_str(include_str!("rule-limits.json"))
            .map_err(|error| error.to_string())?;
        Ok(Translation { documents, gaps })
    }
}
