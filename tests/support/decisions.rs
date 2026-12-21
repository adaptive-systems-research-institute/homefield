use std::{cell::Cell, collections::BTreeMap, fs, path::Path};

use homefield::{
    authority::{
        canonical::canonical_document,
        policy_digest::GrantStatus,
        signatures::{LedgerKey, SignerList},
    },
    catalog::{Recheck as SensingAnswer, SensingChecks},
    estate::snapshot::Snapshot,
    formats::{Document, Kind, decode_signing_draft, parse_document_as},
    gate::{
        compiler::{Grant, PolicyInputs, Restriction, Version, compile, compile_shadow},
        decide::{
            ApprovalEvidence, ApprovalPass, DecisionId, DecisionInput, PolicyUnavailable,
            RequestInput, RuntimeSnapshot, decide, decide_with_approvals, decide_with_sensing,
        },
        facts::{FactSchema, FactType},
    },
};
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, private::Ed25519Keypair};

use super::vector_inputs::{Assumptions, Inputs, Pass, Read, Recheck, State};

pub const OWNER: &str = "person:owner";
pub const BACKUP: &str = "person:backup";
pub const CONFORMANCE: &str = ".adf-spec/spec/conformance";

pub fn published(name: &str) -> Value {
    let path = Path::new(CONFORMANCE)
        .join("core")
        .join(format!("{name}.yaml"));
    decode_signing_draft(&fs::read_to_string(path).unwrap()).unwrap()
}

pub fn recheck_answers(state: &State) -> BTreeMap<String, SensingAnswer> {
    let Read::Readable(answers) = &state.rechecks else {
        return BTreeMap::new();
    };
    answers
        .iter()
        .map(|(id, answer)| {
            let answer = match answer {
                Read::Readable(Recheck::Holds) => SensingAnswer::Holds,
                Read::Readable(Recheck::Fails) => SensingAnswer::Fails,
                Read::Readable(Recheck::NoAnswer) | Read::Unreadable => SensingAnswer::NoAnswer,
            };
            (id.clone(), answer)
        })
        .collect()
}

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

pub fn assert_decision(value: &Value) {
    parse_document_as(&value.to_string(), Kind::Decision)
        .unwrap_or_else(|error| panic!("{error}: {value}"));
}

pub fn id(sequence: usize) -> DecisionId {
    DecisionId::new(format!("d-{sequence}")).unwrap()
}

fn readable<T>(value: &Read<T>) -> &T {
    let Read::Readable(value) = value else {
        panic!("expected a readable fixture");
    };
    value
}

pub struct Replay<'a> {
    input: &'a Inputs,
    pub estate_reads: Cell<usize>,
    pub findings_reads: Cell<usize>,
    pub ledger_writable: bool,
    pub restrictions: Vec<Document>,
    approval_pass: Option<ApprovalPass<'a>>,
    estate_override: Option<&'a Snapshot>,
    pub sensing: Option<&'a SensingChecks>,
}

impl<'a> Replay<'a> {
    pub fn new(input: &'a Inputs) -> Self {
        Self {
            input,
            estate_reads: Cell::new(0),
            findings_reads: Cell::new(0),
            ledger_writable: true,
            restrictions: Vec::new(),
            approval_pass: None,
            estate_override: None,
            sensing: None,
        }
    }

    pub fn with_approval_pass(mut self, pass: ApprovalPass<'a>) -> Self {
        self.approval_pass = Some(pass);
        self
    }

    pub fn with_estate(mut self, snapshot: &'a Snapshot) -> Self {
        self.estate_override = Some(snapshot);
        self
    }

    fn evaluate<'b, const SHADOW: bool>(
        &self,
        input: DecisionInput<'b, SHADOW>,
        read_estate: impl FnOnce() -> Result<Option<&'b Snapshot>, homefield::formats::FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'b Document, &'b str)>,
    ) -> Value {
        if let Some(checks) = self.sensing {
            return decide_with_sensing(
                input,
                self.approval_pass,
                read_estate,
                read_finding,
                checks,
            );
        }
        match self.approval_pass {
            Some(pass) => decide_with_approvals(input, pass, read_estate, read_finding),
            None => decide(input, read_estate, read_finding),
        }
    }

    pub fn run<const SHADOW: bool>(
        &self,
        id: DecisionId,
        unreadable: Option<PolicyUnavailable>,
    ) -> Value {
        self.run_request::<SHADOW>(id, RequestInput::Decoded(&self.input.request), unreadable)
    }

    pub fn run_request<const SHADOW: bool>(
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

        let unreadable = unreadable.or(match (&input.catalog, &input.defaults) {
            (Read::Unreadable, _) => Some(PolicyUnavailable::Catalog),
            (_, Read::Unreadable) => Some(PolicyUnavailable::Defaults),
            _ => None,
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
        let grant_values = match &input.grants {
            Read::Readable(grants) => grants.as_slice(),
            Read::Unreadable => &[],
        };
        let signed_grants = grant_values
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
                "incident_urgent",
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
            if let Some(snapshot) = self.estate_override {
                return Ok(Some(snapshot));
            }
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

pub fn replay_vector(input: &Inputs, id: DecisionId) -> Value {
    assert_eq!(input.assumptions, Assumptions::default());
    match &input.state.pass {
        Pass::First => Replay::new(input).run::<false>(id, None),
        Pass::Second {
            asking_decision,
            approvals,
        } => {
            // Appendix C supplies signature, approval-key and timing evidence.
            // The asking decision and its deadline are absent.
            let evidence = approvals
                .iter()
                .map(|document| ApprovalEvidence {
                    document,
                    signature_verified: true,
                    before_asking_deadline: true,
                })
                .collect::<Vec<_>>();
            Replay::new(input)
                .with_approval_pass(ApprovalPass {
                    asking_decision,
                    approvals: &evidence,
                })
                .run::<false>(id, None)
        }
    }
}

pub fn check_refusal(decision: &Value, code: &str) {
    assert_decision(decision);
    assert_eq!(decision["outcome"], "refuse", "{decision}");
    assert_eq!(decision["refusal"], code, "{decision}");
    for field in ["computed", "autonomy", "approval", "valid_until", "lease"] {
        assert_eq!(
            decision.get(field),
            Some(&Value::Null),
            "{field}: {decision}"
        );
    }
    for field in ["raised_by", "lowered_by", "approvals"] {
        assert_eq!(decision[field], json!([]), "{field}: {decision}");
    }
}

#[allow(dead_code)] // Used by the translation integration target.
pub fn sign_fixture_document(value: Value) -> Document {
    sign(&fixture_key(1), value)
}
