use std::collections::{BTreeMap, BTreeSet};

use homefield::authority::canonical::canonical_document;
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

use super::{MappedDocument, MappingGap, PolicyInput, Translation, Translator};

pub const REVISION: &str = "877f00b79ccc813893247afcea42346e586d867c";
pub const POLICY: &str = include_str!("policy.json");
pub const RELEASE_POLICY: &str = include_str!("release-policy.json");
const LIMITS: &str = include_str!("limits.json");
const FLAGS: &str = "core/response/ceiling.py#L79-L104";
const ACT: &str = "core/response/ceiling.py#L266-L292";
const CLASSES: &str = "core/response/effect_classes.py#L10-L14";
const INTENT: &str = "core/intent.py#L95-L105";
const COUNT: &str = "core/response/containment.py#L1045-L1063";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Intent {
    reversible: bool,
    irreversible: bool,
}

impl Default for Intent {
    fn default() -> Self {
        Self {
            reversible: true,
            irreversible: true,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    single_stream: Option<Stream>,
    #[serde(default)]
    act_reversible: bool,
    #[serde(default)]
    act_irreversible: bool,
    #[serde(default)]
    intent: Intent,
    released_per_hour: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stream {
    ReleaseHost,
    DiscardCapture,
}

pub struct Vigil;

impl Translator for Vigil {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String> {
        if input.project != "Vigil" || input.revision != REVISION {
            return Err("unexpected Vigil revision".into());
        }
        let policy: Policy =
            serde_json::from_slice(input.policy_bytes).map_err(|e| e.to_string())?;
        if policy.released_per_hour > 1000 {
            return Err("release cap is outside 0..=1000".into());
        }

        let terms = json!({"approvers":["person:owner"],"needed":1,"deadline":"30m"});
        let cell = json!({"mechanical":"A3","corroborated":"A3","single":"A3"});
        let defaults = signed(
            json!({
                "kind":"defaults","spec":"adf/0.1","signatures_needed":1,
                "decision_valid_for":"5m","bands":{"short_lease":"15m","small_reach":1,"wide_reach":25},
                "matrix":{"low":cell,"moderate":cell,"high":cell},
                "approval":{"low":terms,"moderate":terms,"high":terms},
                "record_copy":null,"protected":[],"locks":[],"replaces":null
            }),
            BTreeMap::from([("document".into(), sources(&[FLAGS, ACT]))]),
        )?;

        let reversible = policy.act_reversible && policy.intent.reversible;
        let irreversible = policy.act_irreversible && policy.intent.irreversible;
        let documents = vec![
            defaults,
            action("inspect_host", Effect::Read, true, 0)?,
            action(
                "release_host",
                Effect::Reversible,
                reversible && policy.single_stream == Some(Stream::ReleaseHost),
                policy.released_per_hour,
            )?,
            action(
                "isolate_host",
                Effect::Reversible,
                false,
                policy.released_per_hour,
            )?,
            action(
                "discard_capture",
                Effect::Irreversible,
                irreversible && policy.single_stream == Some(Stream::DiscardCapture),
                policy.released_per_hour,
            )?,
        ];
        Ok(Translation {
            documents,
            gaps: serde_json::from_str(LIMITS).map_err(|e| e.to_string())?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Read,
    Reversible,
    Irreversible,
}

fn action(id: &str, effect: Effect, acting: bool, cap: u64) -> Result<MappedDocument, String> {
    let read = effect == Effect::Read;
    let (verb, function, description, undo, verification) = match id {
        "inspect_host" => (
            "query",
            "detect",
            "Read the synthetic host status.",
            None,
            None,
        ),
        "release_host" => (
            "restore",
            "restore",
            "Reconnect the synthetic host.",
            Some("isolate_host"),
            Some(r#"!resource.tags.contains("isolated")"#),
        ),
        "isolate_host" => (
            "contain",
            "isolate",
            "Isolate the synthetic host.",
            Some("release_host"),
            Some(r#"resource.tags.contains("isolated")"#),
        ),
        "discard_capture" => (
            "delete",
            "evict",
            "Discard the synthetic capture.",
            None,
            Some(r#"!resource.tags.contains("capture-present")"#),
        ),
        _ => unreachable!("fixture catalog"),
    };
    // Core cannot model the origin or proof of an eligible proposal. The
    // candidate applies only to the original synthetic snapshot for this branch.
    let eligible = r#"resource.id == "host:fixture-worker" && resource.tags.contains("vigil-fixture-eligible")"#;
    let preconditions = match id {
        "inspect_host" => json!([]),
        "isolate_host" => json!([eligible, r#"resource.tags.contains("permanent-request")"#]),
        _ => json!([eligible]),
    };
    let args = if id == "isolate_host" {
        json!({"lease_seconds":"count"})
    } else {
        json!({})
    };
    signed(
        json!({
            "kind":"action_type","spec":"adf/0.1","id":id,"verb":verb,"target":"host",
            "arguments":args,"function":function,"technique":null,"preconditions":preconditions,
            "effect":description,"changes_state":!read,
            "reversibility":{
                "restore":if undo.is_some() {"exact"} else {"none"},
                "persistence":if read {"ends_by_itself"} else {"until_undone"},
                "undo":undo,"undo_effort":if undo.is_some() {"automatic"} else {"procedure"},
                "undo_window":"none","tested_on":[]
            },
            "preparation":[],"disruption":if read {"none"} else {"one"},
            "destroys_value":effect == Effect::Irreversible,"no_value_for":[],
            "loss_while_in_force":"","residue":[],"reach":"target","reach_count":null,
            "verification":verification,
            "unverifiable":read.then_some("The read leaves no persistent effect."),
            "lease":"none","rate_limit":(!read).then_some(cap),"fallback":null,
            "on_adf_failure":"hold","lock":if acting {"A3"} else {"A1"},"replaces":null
        }),
        if read {
            BTreeMap::from([("document".into(), sources(&[CLASSES]))])
        } else {
            BTreeMap::from([
                ("document".into(), sources(&[CLASSES, ACT])),
                ("lock".into(), sources(&[FLAGS, ACT, INTENT])),
                ("rate_limit".into(), sources(&[COUNT])),
            ])
        },
    )
}

fn sources(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).into()).collect()
}

fn signed(
    mut value: Value,
    rules: BTreeMap<String, BTreeSet<String>>,
) -> Result<MappedDocument, String> {
    // Disposable key for these offline documents. The conformance runner
    // supplies its own fixture signer when replaying a vector.
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "").unwrap();
    let bytes = canonical_document(&value).map_err(|error| error.to_string())?;
    let signature = key
        .sign("adf", HashAlg::Sha512, bytes.as_bytes())
        .map_err(|error| error.to_string())?;
    value["signatures"] = json!([{
        "signer":"person:owner",
        "signature":signature.to_pem(LineEnding::LF).map_err(|error| error.to_string())?
    }]);
    MappedDocument::parse(&value.to_string(), rules)
}

pub fn gap(reason: &str) -> MappingGap {
    MappingGap::Unrepresentable {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homefield::{
        authority::signatures::{LedgerKey, SignerList},
        formats::parse_document,
    };

    #[test]
    fn service_key_cannot_install_a_looser_successor() {
        let owner = PrivateKey::new(Ed25519Keypair::from_seed(&[1; 32]).into(), "").unwrap();
        let service = PrivateKey::new(Ed25519Keypair::from_seed(&[12; 32]).into(), "").unwrap();
        let ledger = LedgerKey::from_openssh(&service.public_key().to_openssh().unwrap()).unwrap();
        let signer_list = signed(json!({
            "kind":"signers","spec":"adf/0.1","replaces":null,
            "people":[{"id":"person:owner","key":owner.public_key().to_openssh().unwrap(),"signs":["rules","approvals"]}]
        }), BTreeMap::from([("document".into(), sources(&[ACT]))])).unwrap();
        let signers =
            SignerList::verify_first(signer_list.document(), "person:owner", &ledger).unwrap();
        let closed = action("release_host", Effect::Reversible, false, 10).unwrap();
        let defaults = Vigil
            .translate(&PolicyInput {
                project: "Vigil",
                revision: REVISION,
                policy_bytes: POLICY.as_bytes(),
            })
            .unwrap();
        let defaults = defaults.documents[0].document();
        let mut successor = closed.document().value().clone();
        successor["lock"] = json!("A3");
        successor["replaces"] = json!(
            homefield::authority::canonical::document_hash(closed.document().value()).unwrap()
        );
        let bytes = canonical_document(&successor).unwrap();
        let signature = service
            .sign("adf", HashAlg::Sha512, bytes.as_bytes())
            .unwrap();
        successor["signatures"] = json!([{"signer":"person:owner","signature":signature.to_pem(LineEnding::LF).unwrap()}]);
        let spoofed = parse_document(&successor.to_string()).unwrap();
        assert_eq!(signers.count_rule_signatures(&spoofed).unwrap(), 0);
        assert!(signers.verify_rules(&spoofed, Some(defaults)).is_err());
        let authorized = signed(successor, closed.source_rules().clone()).unwrap();
        signers
            .verify_rules(authorized.document(), Some(defaults))
            .unwrap();
    }
}
