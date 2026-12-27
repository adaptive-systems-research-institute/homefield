use super::*;

use crate::{
    formats::decode_signing_draft,
    gate::{
        compiler::{PolicyProjection, compile_projection},
        facts::{FactSchema, FactType},
    },
};
use serde_json::json;

#[test]
fn independent_inventory_and_unmasked_probe_reject_mutated_compilation() {
    let vector = decode_signing_draft(
        &std::fs::read_to_string(".adf-spec/spec/conformance/core/read-on-critical-host.yaml")
            .unwrap(),
    )
    .unwrap();
    let mut defaults = vector["defaults"].clone();
    defaults["locks"] = json!([
        {"id":"outer","highest":"A0"},
        {"id":"signed","highest":"A1","scope":r#"resource.type == "server""#}
    ]);
    let defaults = Document::from_value(defaults, Kind::Defaults).unwrap();
    let action = Document::from_value(vector["catalog"][0].clone(), Kind::ActionType).unwrap();
    let signers = Document::from_value(
        json!({"kind":"signers","spec":"adf/0.1","people":[],"replaces":null,"signatures":[]}),
        Kind::Signers,
    )
    .unwrap();
    let now = vector["state"]["now"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    let restriction = Document::from_value(json!({
        "kind":"restriction","spec":"adf/0.1","id":"ceiling",
        "restricts":{"protected": "resource.criticality == 3"},
        "set_by":"component:verifier","set":now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }), Kind::Restriction).unwrap();
    let documents = BTreeMap::from([
        (("defaults", ""), &defaults),
        (
            ("action_type", action.value()["id"].as_str().unwrap()),
            &action,
        ),
        (("signers", ""), &signers),
        (("restriction", "ceiling"), &restriction),
    ]);
    let inventory = source_rules(documents.values().copied(), now);
    let projection = PolicyProjection {
        member_hashes: documents
            .values()
            .map(|doc| document_hash(doc.value()).unwrap())
            .collect(),
        digest: sha256(b"synthetic compilation"),
        next_change: None,
        #[cfg(feature = "l7")]
        grant_layers: BTreeMap::new(),
        #[cfg(feature = "l7")]
        shadow_grants: Default::default(),
        documents,
    };
    let schema = FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap();
    let request = Document::from_value(vector["request"].clone(), Kind::ActionRequest).unwrap();
    let estate = Snapshot::new(
        vector["estate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|asset| Document::from_value(asset.clone(), Kind::Asset).unwrap()),
    )
    .unwrap();
    let rechecks = BTreeMap::new();
    let seeds = [WitnessSeed {
        id: "signed-ceiling",
        request: &request,
        estate: Some(&estate),
        findings: &[],
        rechecks: &rechecks,
    }];

    let mut policy = compile_projection(&schema, &projection, now).unwrap();
    assert_eq!(verify(&policy, &inventory, &seeds).unwrap().len(), 3);

    let restriction_id = PolicyId::new("restriction:ceiling");
    let removed = policy
        .test_policies_mut()
        .remove_static(restriction_id)
        .unwrap();
    let failures = verify(&policy, &inventory, &seeds).unwrap_err();
    assert_eq!(failures.len(), 1);
    let source = failures[0].rule.as_ref().unwrap();
    assert_eq!(source.id, "restriction:ceiling");
    assert_eq!(source.path, "/restricts/protected");
    assert_eq!(source.value, "resource.criticality == 3");
    assert_eq!(failures[0].reason, "compiled forbid is missing");

    let policies = policy.test_policies_mut();
    policies.add(removed).unwrap();
    let signed_id = PolicyId::new("lock:signed");
    policies.remove_static(signed_id.clone()).unwrap();
    let weakened = format!(
        r#"
        @document({})
        forbid(principal, action == Action::"policy", resource)
        when {{ context.level > 2 }} when {{ resource.type == "server" }};
    "#,
        json!(document_hash(defaults.value()).unwrap())
    );
    policies
        .add(Policy::parse(Some(signed_id), &weakened).unwrap())
        .unwrap();
    let failures = verify(&policy, &inventory, &seeds).unwrap_err();
    assert_eq!(failures.len(), 1);
    let source = failures[0].rule.as_ref().unwrap();
    assert_eq!(source.id, "lock:signed");
    assert_eq!(source.value, defaults.value()["locks"][1]);
    let witness = failures[0].witness.as_ref().unwrap();
    assert_eq!(witness.allowed_levels, [Level::A1, Level::A2]);
    assert_eq!(witness.seed, seeds[0].id);
    assert!(failures[0].reason.contains("level 2"));
}
