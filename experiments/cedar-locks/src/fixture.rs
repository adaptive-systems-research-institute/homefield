use std::{collections::BTreeMap, fs};

use cedar_policy::Decision;
use homefield::{
    authority::{
        canonical::{canonical_document, document_hash},
        policy_digest::GrantStatus,
        signatures::{LedgerKey, SignerList},
    },
    estate::snapshot::Snapshot,
    formats::{Document, decode_signing_draft, parse_document},
    gate::{
        compiler::{
            CompiledPolicy, Grant, PolicyFacts, PolicyInputs, Restriction, Version, compile,
        },
        conditions::Level,
        decide::{DecisionId, DecisionInput, RequestInput, RuntimeSnapshot, decide},
        facts::{FactSchema, FactType},
        regret::Band,
        strength::Strength,
    },
};
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

const VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../.adf-spec/spec/conformance/core/rebuild-lab-host-high-band-locked.yaml"
);
const OWNER: &str = "person:owner";

pub struct Fixture {
    vector: Value,
    schema: FactSchema,
    estate: Snapshot,
    findings: BTreeMap<String, Document>,
}

impl Fixture {
    pub fn load() -> Self {
        let vector = decode_signing_draft(&fs::read_to_string(VECTOR).expect("fetch the ADF pin"))
            .expect("parse pinned vector");
        let estate = Snapshot::new(vector["estate"].as_array().unwrap().iter().map(document))
            .expect("validate fixture estate");
        let findings = vector["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| (finding["id"].as_str().unwrap().into(), document(finding)))
            .collect();
        Self {
            vector,
            schema: FactSchema::new([("image_matches_baseline", FactType::Bool)]).unwrap(),
            estate,
            findings,
        }
    }

    pub fn compile(&self, restriction: bool, drop_lock: bool) -> (CompiledPolicy<'_>, String) {
        let now = self.vector["state"]["now"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let owner = test_key(1);
        let ledger =
            LedgerKey::from_openssh(&test_key(2).public_key().to_openssh().unwrap()).unwrap();
        let signer_doc = sign(
            &owner,
            json!({
                "spec": "adf/0.1", "kind": "signers", "replaces": null,
                "people": [{"id": OWNER, "key": owner.public_key().to_openssh().unwrap(),
                            "signs": ["rules", "approvals"]}]
            }),
        );
        let signers = SignerList::verify_first(&signer_doc, OWNER, &ledger).unwrap();

        let mut defaults = self.vector["defaults"].clone();
        let lock = defaults["locks"][0].clone();
        if restriction || drop_lock {
            defaults["locks"] = json!([]);
        }
        let defaults = sign(&owner, defaults);
        let defaults = signers.authenticate_rules(&defaults, None).unwrap();
        let declarations: Vec<_> = ["catalog", "finding_classes"]
            .iter()
            .flat_map(|key| self.vector[key].as_array().unwrap())
            .map(|value| sign(&owner, value.clone()))
            .collect();
        let versions: Vec<_> = [signers.authenticated_document(), defaults]
            .into_iter()
            .chain(
                declarations
                    .iter()
                    .map(|doc| signers.authenticate_rules(doc, Some(defaults)).unwrap()),
            )
            .map(|document| Version {
                document,
                current: true,
            })
            .collect();
        let grant = sign(&owner, self.vector["grants"][0].clone());
        let grants = [Grant {
            document: signers.authenticate_rules(&grant, Some(defaults)).unwrap(),
            status: GrantStatus::Active,
        }];

        let restriction_doc = document(&json!({
            "spec": "adf/0.1", "kind": "restriction", "id": "lab-ceiling",
            "set_by": "component:verifier", "set": self.vector["state"]["now"],
            "restricts": {"lock": {
                "id": lock["id"], "band": lock["band"], "highest": lock["highest"],
                "action_types": ["rebuild_host"], "strength": "corroborated",
                "scope": "resource.criticality == 0"
            }}
        }));
        let active_restriction = [Restriction {
            document: &restriction_doc,
            lifted: None,
        }];
        let source = if restriction {
            &restriction_doc
        } else {
            defaults.document()
        };
        let source_hash = document_hash(source.value()).unwrap();
        let inputs = PolicyInputs {
            versions: &versions,
            grants: &grants,
            restrictions: if restriction && !drop_lock {
                &active_restriction
            } else {
                &[]
            },
        };
        (
            compile(&self.schema, &inputs, now).expect("compile pinned fixture"),
            source_hash,
        )
    }

    pub fn replay(&self, policy: &CompiledPolicy<'_>, level: Level) -> (Decision, Value) {
        let now = self.vector["state"]["now"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let request = &self.vector["request"];
        let action_type = request["action_type"].as_str().unwrap();
        let target = self
            .schema
            .snapshot(
                self.estate
                    .resolve_target(request["target"].as_str().unwrap(), now),
            )
            .unwrap();
        let count = self.vector["state"]["rate_limit_counts"][action_type].as_u64();
        let candidate = policy
            .evaluate_candidate(
                &target,
                &PolicyFacts {
                    action_type,
                    band: Band::High,
                    strength: Strength::Corroborated,
                    reach_known: true,
                    hourly_count: count,
                },
                level,
            )
            .unwrap();
        assert_eq!(candidate.diagnostics().errors().count(), 0);

        let decision = decide(
            DecisionInput {
                id: DecisionId::new("d-cedar-locks".into()).unwrap(),
                now,
                policy: Ok(policy),
                request: RequestInput::Decoded(request),
                runtime: RuntimeSnapshot {
                    pause: self.vector["state"]["pause"].as_bool(),
                    hourly_count: count,
                    ledger_writable: true,
                    rechecks: &BTreeMap::new(),
                },
            },
            || Ok(Some(&self.estate)),
            |id| {
                let doc = self.findings.get(id)?;
                Some((doc, doc.value()["produced_by"].as_str().unwrap()))
            },
        );
        assert_eq!(decision["computed"]["band"], "high");
        assert_eq!(decision["computed"]["strength"], "corroborated");
        assert_eq!(decision["errors"], json!([]), "{decision}");
        (candidate.decision(), decision)
    }
}

fn test_key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn document(value: &Value) -> Document {
    parse_document(&value.to_string()).expect("parse fixture document")
}

fn sign(key: &PrivateKey, mut value: Value) -> Document {
    let canonical = canonical_document(&value).unwrap();
    let signature = key
        .sign("adf", HashAlg::Sha512, canonical.as_bytes())
        .unwrap();
    value["signatures"] = json!([{
        "signer": OWNER, "signature": signature.to_pem(LineEnding::LF).unwrap()
    }]);
    document(&value)
}
