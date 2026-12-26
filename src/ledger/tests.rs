use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::{Barrier, Mutex},
    thread,
};

use ssh_key::{HashAlg, LineEnding, private::Ed25519Keypair};
use tempfile::TempDir;

use crate::{
    authority::{canonical::canonical_document, signatures::LedgerKey},
    catalog::Recheck,
    formats::{decode_signing_draft, parse_document_as},
    gate::{
        compiler::{PolicyInputs, Version, compile, compile_shadow},
        facts::{FactSchema, FactType},
    },
};

use super::{storage::Fault, *};

mod approvals;
mod leases;
mod limits;
mod verification;

const NOW: &str = "2026-12-12T14:31:09Z";
const OWNER: &str = "person:owner";
const BACKUP: &str = "person:backup";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:responder-1",
    model: "model",
    harness: "harness 1.0",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 12,
    seconds: 1,
};
const APPLIED: Outcome = Outcome {
    result: ResultKind::Applied,
    verification: Verification::Holds,
};

fn key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn signature(key: &PrivateKey, value: &Value) -> Value {
    key.sign(
        "adf",
        HashAlg::Sha512,
        canonical_document(value).unwrap().as_bytes(),
    )
    .unwrap()
    .to_pem(LineEnding::LF)
    .unwrap()
    .into()
}

fn sign(owner: &PrivateKey, mut value: Value) -> Document {
    let signer = signature(owner, &value);
    if value["kind"] == "approval" {
        value["signature"] = signer;
    } else {
        value["signatures"] = json!([{"signer": OWNER, "signature": signer}]);
    }
    document(&value)
}

fn document(value: &Value) -> Document {
    crate::formats::parse_document(&value.to_string()).unwrap()
}

fn signer_document() -> Document {
    sign(
        &key(1),
        json!({
            "kind": "signers", "spec": "adf/0.1", "replaces": null,
            "people": [
                {"id": OWNER, "key": key(1).public_key().to_openssh().unwrap(), "signs": ["rules", "approvals"]},
                {"id": BACKUP, "key": key(3).public_key().to_openssh().unwrap(), "signs": ["approvals"]}
            ]
        }),
    )
}

fn signers() -> SignerList {
    SignerList::verify_first(&signer_document(), OWNER, &public_key(2)).unwrap()
}

fn public_key(seed: u8) -> LedgerKey {
    LedgerKey::from_openssh(&key(seed).public_key().to_openssh().unwrap()).unwrap()
}

fn directory() -> TempDir {
    tempfile::tempdir_in("target").unwrap()
}

fn now() -> DateTime<Utc> {
    NOW.parse().unwrap()
}

fn runtime(rechecks: &BTreeMap<String, Recheck>) -> RuntimeSnapshot<'_> {
    RuntimeSnapshot {
        pause: Some(false),
        hourly_count: Some(0),
        ledger_writable: true,
        rechecks,
    }
}

struct Fixture {
    input: Value,
    schema: FactSchema,
    estate: Snapshot,
    finding: Document,
    rechecks: BTreeMap<String, Recheck>,
}

impl Fixture {
    fn new() -> Self {
        let fixture =
            fs::read_to_string(".adf-spec/spec/conformance/core/ban-unregistered-address.yaml")
                .unwrap();
        let input = decode_signing_draft(&fixture).unwrap();
        let assets: Vec<_> = input["estate"]
            .as_array()
            .unwrap()
            .iter()
            .map(document)
            .collect();
        Self {
            schema: FactSchema::new([("blocked", FactType::Bool)]).unwrap(),
            estate: Snapshot::new(assets).unwrap(),
            finding: document(&input["findings"][0]),
            rechecks: BTreeMap::from([("f-3001".to_owned(), Recheck::Holds)]),
            input,
        }
    }

    fn policy<const SHADOW: bool>(
        &self,
        signers: &SignerList,
        ask: bool,
        at: DateTime<Utc>,
    ) -> CompiledPolicy<'_, SHADOW>
    where
        PolicyCompiler: Compile<SHADOW>,
    {
        let mut defaults = self.input["defaults"].clone();
        if ask {
            defaults["matrix"]["low"]["mechanical"] = "A1".into();
        }
        self.policy_with::<SHADOW>(signers, defaults, None, at)
    }

    fn policy_with<const SHADOW: bool>(
        &self,
        signers: &SignerList,
        defaults: Value,
        grant: Option<Value>,
        at: DateTime<Utc>,
    ) -> CompiledPolicy<'_, SHADOW>
    where
        PolicyCompiler: Compile<SHADOW>,
    {
        self.policy_signed(signers, defaults, grant, at, |value| sign(&key(1), value))
    }

    fn policy_signed<const SHADOW: bool>(
        &self,
        signers: &SignerList,
        defaults: Value,
        grant: Option<Value>,
        at: DateTime<Utc>,
        sign: impl Fn(Value) -> Document,
    ) -> CompiledPolicy<'_, SHADOW>
    where
        PolicyCompiler: Compile<SHADOW>,
    {
        let defaults = sign(defaults);
        let authorized_defaults = signers.authenticate_rules(&defaults, None).unwrap();
        let action = self.input["catalog"][0].clone();
        let mut undo = action.clone();
        undo["id"] = "unblock_ip".into();
        undo["reversibility"]["undo"] = Value::Null;
        undo["function"] = "restore".into();
        let undo = self.input["catalog"].get(1).cloned().unwrap_or(undo);
        let documents = [action, undo, self.input["finding_classes"][0].clone()].map(&sign);
        let versions: Vec<_> = [signers.authenticated_document(), authorized_defaults]
            .into_iter()
            .chain(documents.iter().map(|doc| {
                signers
                    .authenticate_rules(doc, Some(authorized_defaults))
                    .unwrap()
            }))
            .map(|document| Version {
                document,
                current: true,
            })
            .collect();
        let grant = grant.map(sign);
        let grants: Vec<_> = grant
            .iter()
            .map(|grant| crate::gate::compiler::Grant {
                document: signers
                    .authenticate_rules(grant, Some(authorized_defaults))
                    .unwrap(),
                status: crate::authority::policy_digest::GrantStatus::Active,
            })
            .collect();
        PolicyCompiler::run(
            &self.schema,
            &PolicyInputs {
                versions: &versions,
                grants: &grants,
                restrictions: &[],
            },
            at,
        )
    }

    fn input<'a, const SHADOW: bool>(
        &'a self,
        policy: &'a CompiledPolicy<'_, SHADOW>,
        request: &'a Value,
    ) -> GateRequest<'a, SHADOW> {
        GateRequest {
            now: now(),
            policy: Ok(policy),
            request: RequestInput::Decoded(request),
            runtime: runtime(&self.rechecks),
            asking: None,
        }
    }

    fn decide<const SHADOW: bool>(
        &self,
        ledger: &mut Ledger<'_>,
        input: GateRequest<'_, SHADOW>,
    ) -> Document {
        ledger
            .decide(
                input,
                &ATTRIBUTION,
                || Ok(Some(&self.estate)),
                |id| self.find(id),
            )
            .unwrap()
    }

    fn find(&self, id: &str) -> Option<(&Document, &str)> {
        (self.finding.value()["id"] == id)
            .then_some((&self.finding, "rule:failed-logins-threshold"))
    }
}

struct PolicyCompiler;
trait Compile<const SHADOW: bool> {
    fn run<'a>(
        schema: &'a FactSchema,
        inputs: &PolicyInputs<'_>,
        now: DateTime<Utc>,
    ) -> CompiledPolicy<'a, SHADOW>;
}

impl Compile<false> for PolicyCompiler {
    fn run<'a>(
        schema: &'a FactSchema,
        inputs: &PolicyInputs<'_>,
        now: DateTime<Utc>,
    ) -> CompiledPolicy<'a> {
        compile(schema, inputs, now).unwrap()
    }
}

impl Compile<true> for PolicyCompiler {
    fn run<'a>(
        schema: &'a FactSchema,
        inputs: &PolicyInputs<'_>,
        now: DateTime<Utc>,
    ) -> CompiledPolicy<'a, true> {
        compile_shadow(schema, inputs, now, &[]).unwrap()
    }
}

fn decision_hash(record: &Document) -> &str {
    string(&record.value()["decision"])
}

fn execution(carried_out_at: DateTime<Utc>) -> Execution {
    Execution {
        before: json!({"blocked": false, "unchanged": 1})
            .as_object()
            .unwrap()
            .clone(),
        after: json!({"blocked": true, "unchanged": 1})
            .as_object()
            .unwrap()
            .clone(),
        outcome: APPLIED,
        undo: Some(UndoHandle {
            action_type: "unblock_ip".into(),
            window_until: None,
        }),
        carried_out_at,
    }
}

#[test]
fn request_projection_and_unreadable_policy_are_durable() {
    let dir = directory();
    let signers = signers();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let fixture = Fixture::new();
    let mut request = fixture.input["request"].clone();
    let mut decide = |request: &Value| {
        ledger
            .decide(
                GateRequest::<false> {
                    now: now(),
                    request: RequestInput::Decoded(request),
                    policy: Err(PolicyUnavailable::Defaults),
                    runtime: RuntimeSnapshot {
                        pause: Some(true),
                        ..runtime(&fixture.rechecks)
                    },
                    asking: None,
                },
                &ATTRIBUTION,
                || panic!("mandatory policy precedes estate reads"),
                |_| panic!("mandatory policy precedes finding reads"),
            )
            .unwrap()
    };

    let first = decide(&request);
    request["requested"] = "2026-12-01T00:00:00Z".into();
    let changed_time = decide(&request);
    request["requested_by"] = "person:owner".into();
    let changed_requester = decide(&request);
    let decision = &first.value()["document"];
    for record in [&first, &changed_time, &changed_requester] {
        let document = &record.value()["document"];
        assert_eq!(document["refusal"], "policy_unreadable");
        assert_eq!(document["policy_digest"], Value::Null);
        assert_eq!(document["compiled_digest"], Value::Null);
        assert_eq!(
            document["reasons"],
            json!(["the defaults could not be read"])
        );
        assert!(document.get("requested").is_none());
        assert!(record.value().get("request").is_none());
        assert_eq!(document["request_hash"], decision["request_hash"]);
        assert_eq!(document["findings"], json!(["f-3001"]));
    }
    assert_eq!(changed_requester.value()["document"]["requested_by"], OWNER);
    assert_eq!(
        fixture.find("f-3001").unwrap().0.value()["property"],
        Value::Null
    );

    request.as_object_mut().unwrap().remove("target");
    request["findings"] = json!([fixture.finding.value()]);
    let invalid = decide(&request);
    assert!(invalid.value()["document"]["target"].is_null());
    assert!(invalid.value()["document"]["findings"].is_null());
    assert_eq!(
        invalid.value()["document"]["request_hash"],
        request_hash(&invalid.value()["document"]).unwrap()
    );
    drop(ledger);
    assert_eq!(
        Ledger::open(dir.path(), &signers, key(2))
            .unwrap()
            .records()
            .len(),
        4
    );
}

#[test]
fn concurrent_passes_in_one_second_have_distinct_ordered_ids() {
    let dir = directory();
    let signers = signers();
    let ledger = Mutex::new(Ledger::open(dir.path(), &signers, key(2)).unwrap());
    assert!(Ledger::open(dir.path(), &signers, key(2)).is_err());
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let ready = Barrier::new(8);
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                ready.wait();
                fixture.decide(
                    &mut ledger.lock().unwrap(),
                    fixture.input(&policy, &fixture.input["request"]),
                );
            });
        }
    });
    let ledger = ledger.into_inner().unwrap();
    let mut ids = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    for (i, record) in ledger.records().iter().enumerate() {
        assert_eq!(record.value()["sequence"], i as u64 + 1);
        assert_eq!(record.value()["recorded"], NOW);
        assert_eq!(record.value()["document"]["outcome"], "allow");
        assert!(ids.insert(string(&record.value()["document"]["id"])));
        assert!(hashes.insert(decision_hash(record)));
        let previous = i
            .checked_sub(1)
            .map(|i| document_hash(ledger.records()[i].value()).unwrap());
        assert_eq!(record.value()["previous"], json!(previous));
    }
}

#[test]
fn shadow_allow_has_no_execution_path() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<true>(&signers, false, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let record = fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    assert_eq!(record.value()["document"]["outcome"], "allow");
    assert_eq!(record.value()["document"]["shadow"], true);
    assert!(
        ledger
            .execute(decision_hash(&record), &ATTRIBUTION, now, |_| {
                panic!("a shadow allow reached the credential broker or adapter")
            })
            .is_err()
    );
    assert!(
        ledger
            .record_execution(
                decision_hash(&record),
                &ATTRIBUTION,
                execution(now()),
                now()
            )
            .is_err()
    );
    assert_eq!(ledger.records().len(), 1);
    assert_eq!(ledger.unresolved().count(), 0);
}

pub(crate) fn telemetry_fixture() -> Vec<Document> {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<true>(&signers, false, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    ledger
        .record_shadow(
            fixture.input(&policy, &fixture.input["request"]),
            &ATTRIBUTION,
            || Ok(Some(&fixture.estate)),
            |id| fixture.find(id),
            Some(ACTION_PREVIEW_REASON),
        )
        .unwrap();
    for _ in 0..2 {
        fixture.decide(
            &mut ledger,
            fixture.input(&policy, &fixture.input["request"]),
        );
    }
    let first = document_hash(ledger.records()[0].value()).unwrap();
    let head = document_hash(ledger.records()[2].value()).unwrap();
    drop(ledger);
    assert!(telemetry_records(dir.path(), &signers, None, Some(&first)).is_err());
    assert_eq!(
        telemetry_records(dir.path(), &signers, Some(&first), Some(&head))
            .unwrap()
            .len(),
        2
    );
    telemetry_records(dir.path(), &signers, None, Some(&head)).unwrap()
}

#[test]
fn write_and_sync_failures_prevent_effects() {
    for fault in [Fault::Write, Fault::FileSync, Fault::DirectorySync] {
        let dir = directory();
        let signers = signers();
        let fixture = Fixture::new();
        let policy = fixture.policy::<false>(&signers, false, now());
        let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
        // Preserve an existing record while the next append is interrupted.
        let first = fixture.decide(
            &mut ledger,
            fixture.input(&policy, &fixture.input["request"]),
        );
        ledger.storage.fail_at = Some(fault);
        let error = ledger
            .decide_and_execute(
                fixture.input(&policy, &fixture.input["request"]),
                &ATTRIBUTION,
                || Ok(Some(&fixture.estate)),
                |id| fixture.find(id),
                |_| panic!("effect ran after a failed append"),
            )
            .unwrap_err();
        assert!(error.to_string().contains("injected"), "{fault:?}: {error}");
        assert_eq!(ledger.records().len(), 1);
        assert!(ledger.require_writable().is_err());
        drop(ledger);
        let ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
        let survives = usize::from(fault == Fault::DirectorySync);
        assert_eq!(ledger.records().len(), 1 + survives);
        assert_eq!(ledger.records()[0].value(), first.value());
        assert_eq!(ledger.unresolved().count(), 1 + survives);
    }
}

#[test]
fn restarting_after_an_effect_without_result_leaves_an_unresolved_allow() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let request = &fixture.input["request"];
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let finished = fixture.decide(&mut ledger, fixture.input(&policy, request));
    let deadline = time(&finished.value()["document"]["valid_until"]).unwrap();
    assert!(
        ledger
            .execute(
                decision_hash(&finished),
                &ATTRIBUTION,
                || deadline,
                |_| { panic!("an expired allow reached the effect") }
            )
            .is_err()
    );
    ledger
        .execute(decision_hash(&finished), &ATTRIBUTION, now, |_| {
            Ok(execution(now()))
        })
        .unwrap();
    let interrupted = fixture.decide(&mut ledger, fixture.input(&policy, request));
    ledger.storage.fail_at = Some(Fault::FileSync);
    assert!(
        ledger
            .execute(decision_hash(&interrupted), &ATTRIBUTION, now, |decision| {
                let path = dir.path().join("00000000000000000003.json");
                let committed = fs::read_to_string(path)?;
                let record = parse_document_as(&committed, Kind::Evidence).unwrap();
                signers.ledger_key().verify_evidence(&record).unwrap();
                assert_eq!(&record.value()["document"], decision);
                Ok(execution(now()))
            })
            .is_err()
    );
    drop(ledger);
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    assert_eq!(ledger.records().len(), 3);
    assert_eq!(
        ledger.unresolved().map(decision_hash).collect::<Vec<_>>(),
        [decision_hash(&interrupted)]
    );
    assert!(
        ledger
            .execute(decision_hash(&finished), &ATTRIBUTION, now, |_| panic!(
                "duplicate effect"
            ))
            .is_err()
    );
    ledger
        .record_execution(
            decision_hash(&interrupted),
            &ATTRIBUTION,
            execution(now()),
            now(),
        )
        .unwrap();
    assert_eq!(ledger.unresolved().count(), 0);
}

#[test]
fn live_boundary_runs_one_effect_after_decision_sync() {
    let dir = directory();
    let signers = signers();
    let mut fixture = Fixture::new();
    let current = DateTime::<Utc>::from(SystemTime::now());
    fixture.estate = Snapshot::new(
        fixture.input["estate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|asset| {
                let mut asset = asset.clone();
                asset["confirmed"] = timestamp(current).into();
                document(&asset)
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut finding = fixture.finding.value().clone();
    finding["observed"] = timestamp(current).into();
    fixture.finding = document(&finding);
    let policy = fixture.policy::<false>(&signers, false, current);
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let input = GateRequest {
        now: current,
        ..fixture.input(&policy, &fixture.input["request"])
    };
    let record = ledger
        .decide_and_execute(
            input,
            &ATTRIBUTION,
            || Ok(Some(&fixture.estate)),
            |id| fixture.find(id),
            |decision| {
                let committed = fs::read_to_string(dir.path().join("00000000000000000001.json"))?;
                let record = parse_document_as(&committed, Kind::Evidence).unwrap();
                assert_eq!(&record.value()["document"], decision);
                Ok(execution(current))
            },
        )
        .unwrap();
    assert_eq!(
        ledger.records()[1].value()["decision"],
        decision_hash(&record)
    );
    assert_eq!(ledger.unresolved().count(), 0);
}

fn answer(asked: &Document, answer: &str) -> Document {
    sign(&key(1), approval_fields(asked, answer))
}

fn approval_fields(asked: &Document, answer: &str) -> Value {
    json!({
        "kind": "approval", "spec": "adf/0.1", "decision": decision_hash(asked),
        "request_hash": asked.value()["document"]["request_hash"],
        "approver": OWNER, "decided": NOW, "answer": answer,
    })
}

fn verify_event_shapes(records: &[Document], key: &LedgerKey) {
    let mut variants = BTreeSet::new();
    for record in records {
        let value = record.value();
        variants.insert(string(&value["event"]));
        let parsed = parse_document_as(&value.to_string(), Kind::Evidence).unwrap();
        key.verify_evidence(&parsed).unwrap();
        assert_eq!(parsed.value(), value);
        if value["event"] == "decided" {
            let decision = &value["document"];
            assert_eq!(request_hash(decision).unwrap(), decision["request_hash"]);
            assert_eq!(document_hash(decision).unwrap(), value["decision"]);
            for (field, extra) in [
                ("request", json!({"kind": "action_request"})),
                ("requested", NOW.into()),
            ] {
                let mut duplicate = value.clone();
                duplicate["document"][field] = extra;
                assert!(parse_document_as(&duplicate.to_string(), Kind::Evidence).is_err());
            }
            let mut finding = value.clone();
            finding["document"]["findings"] = json!([{"kind": "finding", "id": "f-3001"}]);
            assert!(parse_document_as(&finding.to_string(), Kind::Evidence).is_err());
        }
        for field in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                parse_document_as(&missing.to_string(), Kind::Evidence).is_err(),
                "{} accepted without {field}",
                value["event"]
            );
        }
        let mut extra = value.clone();
        let extra_field = if value["event"] == "carried_out" {
            "approvals"
        } else {
            "unexpected"
        };
        extra[extra_field] = json!([]);
        assert!(
            parse_document_as(&extra.to_string(), Kind::Evidence).is_err(),
            "{} accepted {extra_field}",
            value["event"]
        );
    }
    assert_eq!(variants.len(), 12);
}

#[test]
fn all_transitions_round_trip_and_link_to_durable_authority() {
    let dir = directory();
    let copy = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let request = &fixture.input["request"];
    let ask = fixture.policy::<false>(&signers, true, now());
    let auto = fixture.policy::<false>(&signers, false, now());
    let defaults = copy_defaults(&fixture, &copy.path().canonicalize().unwrap());
    let mut ledger = Ledger::open_with_defaults(
        dir.path(),
        &signers,
        key(2),
        signers.authenticate_rules(&defaults, None).unwrap(),
    )
    .unwrap();
    let action = sign(&key(1), fixture.input["catalog"][0].clone());
    ledger
        .transition(
            Transition::Activated {
                document: signers.authenticate_rules(&action, None).unwrap(),
                statement: None,
            },
            now(),
        )
        .unwrap();

    let asked = fixture.decide(&mut ledger, fixture.input(&ask, request));
    assert_eq!(asked.value()["document"]["outcome"], "require_approval");
    let review = ledger
        .review_approval(decision_hash(&asked), now())
        .unwrap();
    assert_eq!(review["undo"], "unblock_ip");
    assert_eq!(review["decision"]["findings"], json!(["f-3001"]));
    let approval = answer(&asked, "approve");
    let approved = ledger
        .transition(Transition::Answer(&approval), now())
        .unwrap();
    assert_eq!(approved.value()["document"], *approval.value());
    assert_eq!(approved.value()["decision"], decision_hash(&asked));
    let second_pass = || GateRequest {
        asking: Some(decision_hash(&asked)),
        ..fixture.input(&ask, request)
    };
    let allowed = fixture.decide(&mut ledger, second_pass());
    assert_eq!(allowed.value()["document"]["outcome"], "allow");
    let approval_hash = document_hash(approval.value()).unwrap();
    assert_eq!(
        allowed.value()["document"]["approvals"],
        json!([approval_hash])
    );
    assert_ne!(decision_hash(&allowed), decision_hash(&asked));
    assert!(
        ledger
            .decide(
                second_pass(),
                &ATTRIBUTION,
                || Ok(Some(&fixture.estate)),
                |id| fixture.find(id)
            )
            .is_err()
    );
    let consumed = fixture.decide(&mut ledger, fixture.input(&ask, request));

    let rejected = answer(&consumed, "reject");
    let rejected_record = ledger
        .transition(Transition::Answer(&rejected), now())
        .unwrap();
    assert_eq!(rejected_record.value()["document"], *rejected.value());
    assert_eq!(
        rejected_record.value()["decision"],
        decision_hash(&consumed)
    );
    let unanswered = fixture.decide(&mut ledger, fixture.input(&ask, request));
    let deadline = time(&unanswered.value()["document"]["approval"]["expires"]).unwrap();
    assert!(
        ledger
            .transition(
                Transition::Expired {
                    asking: decision_hash(&unanswered)
                },
                now()
            )
            .is_err()
    );
    let expired = ledger
        .transition(
            Transition::Expired {
                asking: decision_hash(&unanswered),
            },
            deadline,
        )
        .unwrap();
    assert_eq!(expired.value()["decision"], decision_hash(&unanswered));

    let allow = decision_hash(&allowed);
    let effect_at = now();
    let carried = ledger
        .record_execution(allow, &ATTRIBUTION, execution(effect_at), effect_at)
        .unwrap();
    assert!(
        ledger
            .record_execution(allow, &ATTRIBUTION, execution(effect_at), effect_at)
            .is_err()
    );
    assert_eq!(carried.value()["decision"], allow);
    assert_eq!(carried.value()["state_before"], json!({"blocked": false}));
    assert_eq!(
        carried.value()["lease_until"],
        timestamp(effect_at + TimeDelta::minutes(10))
    );
    assert!(carried.value().get("approvals").is_none());

    let lease_until = effect_at + TimeDelta::minutes(20);
    let extend = ledger
        .transition(
            Transition::Extended {
                allow,
                by: OWNER,
                lease_until,
            },
            effect_at,
        )
        .unwrap();
    assert_eq!(extend.value()["decision"], allow);
    assert_eq!(extend.value()["lease_until"], timestamp(lease_until));
    assert_eq!(extend.value()["by"], OWNER);
    let confirm = ledger
        .transition(Transition::Confirmed { allow, by: OWNER }, effect_at)
        .unwrap();
    assert_eq!(confirm.value()["decision"], allow);
    assert_eq!(confirm.value()["by"], OWNER);
    assert!(confirm.value()["lease_until"].is_null());

    let by_person = ledger
        .transition(
            Transition::Undone {
                allow,
                by: UndoBy::Person(OWNER),
                outcome: APPLIED,
            },
            effect_at,
        )
        .unwrap();
    assert_eq!(by_person.value()["decision"], allow);
    assert_eq!(by_person.value()["by"], OWNER);
    assert!(by_person.value()["undo_decision"].is_null());

    let original = fixture.decide(&mut ledger, fixture.input(&auto, request));
    let original = decision_hash(&original);
    ledger
        .record_execution(original, &ATTRIBUTION, execution(effect_at), effect_at)
        .unwrap();
    let mut undo_request = request.clone();
    undo_request["action_type"] = "unblock_ip".into();
    let undo = fixture.decide(&mut ledger, fixture.input(&auto, &undo_request));
    assert_eq!(undo.value()["document"]["outcome"], "allow");
    assert!(
        ledger
            .transition(
                Transition::Undone {
                    allow: original,
                    by: UndoBy::Decision(allow),
                    outcome: APPLIED
                },
                effect_at,
            )
            .is_err()
    );
    let by_request = ledger
        .transition(
            Transition::Undone {
                allow: original,
                by: UndoBy::Decision(decision_hash(&undo)),
                outcome: APPLIED,
            },
            effect_at,
        )
        .unwrap();
    assert_eq!(by_request.value()["decision"], original);
    assert!(by_request.value()["by"].is_null());
    assert_eq!(by_request.value()["undo_decision"], decision_hash(&undo));
    assert_eq!(
        ledger
            .history
            .hourly_count("unblock_ip", effect_at + TimeDelta::minutes(5), None),
        Some(1)
    );

    let values_set = json!({"blocked": true});
    let values_set = values_set.as_object().unwrap();
    let overwritten = json!({"blocked": false, "other": 1});
    let unchanged = json!({"blocked": true, "other": 2});
    assert_eq!(
        ExpiryState::compare(values_set, unchanged.as_object()),
        ExpiryState::Unchanged
    );
    for (observed, undo, result, verified) in [
        (overwritten.as_object(), None, "left", json!(true)),
        (None, None, "failed", json!("unverifiable")),
        (unchanged.as_object(), Some(APPLIED), "applied", json!(true)),
    ] {
        let allowed = fixture.decide(&mut ledger, fixture.input(&auto, request));
        let carried = ledger
            .record_execution(
                decision_hash(&allowed),
                &ATTRIBUTION,
                execution(effect_at),
                effect_at,
            )
            .unwrap();
        let expired = time(&carried.value()["lease_until"]).unwrap();
        assert!(
            ledger
                .transition(
                    Transition::Ended {
                        allow: decision_hash(&allowed),
                        values_set,
                        observed,
                        undo
                    },
                    expired - TimeDelta::seconds(1)
                )
                .is_err()
        );
        let end = ledger
            .transition(
                Transition::Ended {
                    allow: decision_hash(&allowed),
                    values_set,
                    observed,
                    undo,
                },
                expired,
            )
            .unwrap();
        assert_eq!(end.value()["decision"], decision_hash(&allowed));
        assert_eq!(end.value()["result"], result);
        assert_eq!(end.value()["verified"], verified);
        assert_eq!(end.value().as_object().unwrap().len(), 10);
    }

    let restriction = document(&json!({
        "kind": "restriction", "spec": "adf/0.1", "id": "r-0031",
        "restricts": {"pause_switch": true}, "set_by": "component:verifier", "set": NOW
    }));
    let restricted = ledger
        .transition(Transition::Restricted(&restriction), now())
        .unwrap();
    assert!(restricted.value()["decision"].is_null());
    assert_eq!(restricted.value()["document"], *restriction.value());
    let lift = sign(
        &key(1),
        json!({
            "kind": "lift", "spec": "adf/0.1", "lifts": document_hash(restriction.value()).unwrap(),
            "signed": NOW
        }),
    );
    let lifted = ledger
        .transition(
            Transition::Lifted(signers.authenticate_rules(&lift, None).unwrap()),
            now(),
        )
        .unwrap();
    assert!(lifted.value()["decision"].is_null());
    assert_eq!(lifted.value()["document"], *lift.value());

    for statement in [
        None,
        Some("The lab image can be replaced from its baseline."),
    ] {
        let mut grant = json!({
            "kind": "grant", "spec": "adf/0.1",
            "id": if statement.is_some() { "lab-high" } else { "lab" }, "state": "active",
            "signers": [OWNER], "expires": "2026-12-16T00:00:00Z",
            "scope": "resource.type == \"ip_address\"", "action_types": ["block_ip"],
            "level": "A3"
        });
        if statement.is_some() {
            grant["highest_band"] = "high".into();
        }
        let grant = sign(&key(1), grant);
        let activated = ledger
            .transition(
                Transition::Activated {
                    document: signers.authenticate_rules(&grant, None).unwrap(),
                    statement,
                },
                now(),
            )
            .unwrap();
        assert!(activated.value()["decision"].is_null());
        assert_eq!(activated.value()["document"], *grant.value());
        assert_eq!(activated.value()["statement"], json!(statement));
    }

    verify_event_shapes(ledger.records(), signers.ledger_key());
    let expected: Vec<_> = ledger
        .records()
        .iter()
        .map(|doc| doc.value().clone())
        .collect();
    assert_eq!(ledger.copy_status().unwrap().delivered, expected.len());
    drop(ledger);
    verification::assert_exact_copy(dir.path(), copy.path(), expected.len());
    assert_eq!(
        verify_ledger(dir.path(), &signers, Checkpoint::Copy(copy.path()))
            .unwrap()
            .comparison,
        HeadComparison::Match,
    );

    let mut a9 = Vec::new();
    export_a9(dir.path(), signers.ledger_key(), &mut a9).unwrap();
    let a9: Vec<Value> = std::str::from_utf8(&a9)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(a9, expected);

    let mut ocsf = Vec::new();
    export_ocsf(
        dir.path(),
        signers.ledger_key(),
        |action_type| match action_type {
            "unblock_ip" => Some(D3fendTactic::Restore),
            _ => None,
        },
        &mut ocsf,
    )
    .unwrap();
    let ocsf: Vec<Value> = std::str::from_utf8(&ocsf)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(ocsf.len(), 10);
    let first = &ocsf[0];
    assert_eq!(first["class_uid"], 7001);
    assert_eq!(first["activity_id"], 1);
    assert_eq!(first["type_uid"], 700101);
    assert_eq!(first["command_uid"], allowed.value()["document"]["id"]);
    assert_eq!(
        first["unmapped"]["adf"]["approvals"],
        json!([approval_hash])
    );
    assert_eq!(
        first["unmapped"]["adf"]["record_hash"],
        document_hash(carried.value()).unwrap()
    );
    assert!(first.get("signature").is_none());

    for (index, original) in expected.iter().enumerate() {
        let path = dir.path().join(format!("{:020}.json", index + 1));
        let mut corrupted = original.clone();
        corrupted["signature"] = signature(&key(3), original);
        fs::write(&path, corrupted.to_string()).unwrap();
        assert!(
            verify_ledger(dir.path(), &signers, Checkpoint::None)
                .unwrap_err()
                .to_string()
                .contains("signature")
        );
        fs::write(&path, original.to_string()).unwrap();
    }

    let mut tampered = approved.into_value();
    tampered["document"]["signature"] = signature(&key(3), approval.value());
    let sequence = tampered["sequence"].as_u64().unwrap();
    assert_eq!(document_hash(&tampered["document"]).unwrap(), approval_hash);
    assert_ne!(
        document_hash(&tampered).unwrap(),
        document_hash(&expected[sequence as usize - 1]).unwrap()
    );
    fs::write(
        dir.path().join(format!("{sequence:020}.json")),
        tampered.to_string(),
    )
    .unwrap();
    assert!(
        verify_ledger(dir.path(), &signers, Checkpoint::None)
            .unwrap_err()
            .to_string()
            .contains("signature")
    );
    assert!(Ledger::open(dir.path(), &signers, key(2)).is_err());
}

fn copy_defaults(fixture: &Fixture, path: &Path) -> Document {
    let mut defaults = fixture.input["defaults"].clone();
    defaults["record_copy"] = path.to_str().unwrap().into();
    sign(&key(1), defaults)
}

#[test]
fn a_signed_allow_must_name_an_earlier_counted_approval() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, true, now());
    let request = &fixture.input["request"];
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let asked = fixture.decide(&mut ledger, fixture.input(&policy, request));
    let approval = answer(&asked, "approve");
    ledger
        .transition(Transition::Answer(&approval), now())
        .unwrap();
    let allow = fixture.decide(
        &mut ledger,
        GateRequest {
            asking: Some(decision_hash(&asked)),
            ..fixture.input(&policy, request)
        },
    );
    assert_eq!(allow.value()["document"]["outcome"], "allow");
    drop(ledger);

    let mut wrong = allow.into_value();
    wrong["document"]["approvals"][0] = document_hash(asked.value()).unwrap().into();
    wrong["decision"] = document_hash(&wrong["document"]).unwrap().into();
    wrong["signature"] = signature(&key(2), &wrong);
    let sequence = wrong["sequence"].as_u64().unwrap();
    fs::write(
        dir.path().join(format!("{sequence:020}.json")),
        wrong.to_string(),
    )
    .unwrap();
    assert!(Ledger::open(dir.path(), &signers, key(2)).is_err());
}

#[test]
fn ledger_signing_cannot_use_the_owner_or_any_authorized_signer() {
    let dir = directory();
    let list = signer_document();
    let signers = signers();
    for seed in [1, 3] {
        assert!(SignerList::verify_first(&list, OWNER, &public_key(seed)).is_err());
        assert!(Ledger::open(dir.path(), &signers, key(seed)).is_err());
    }
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[test]
fn recompute_the_two_pinned_evidence_known_answers() {
    let pinned = fs::read_to_string(".adf-spec/spec/conformance/hashes.yaml").unwrap();
    let pinned: Value = serde_yaml_ng::from_str(&pinned).unwrap();
    let cases = pinned["answers"].as_array().unwrap();
    for name in ["evidence-approved", "evidence-ended-left"] {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        assert_eq!(
            canonical_document(&case["input"]).unwrap(),
            case["canonical"]
        );
        assert_eq!(document_hash(&case["input"]).unwrap(), case["hash"]);
    }
}

#[test]
fn second_pass_records_unreadable_policy_before_checking_the_asking_reference() {
    let dir = directory();
    let signers = signers();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, true, now());
    let ask = fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    let unknown = ATTRIBUTION.settings_digest;

    for asking in [unknown, decision_hash(&ask)] {
        let record = ledger
            .decide(
                GateRequest::<true> {
                    now: now(),
                    policy: Err(PolicyUnavailable::Defaults),
                    request: RequestInput::Yaml("kind: [malformed"),
                    runtime: RuntimeSnapshot {
                        pause: Some(true),
                        ..runtime(&fixture.rechecks)
                    },
                    asking: Some(asking),
                },
                &ATTRIBUTION,
                || panic!("unreadable policy must bypass estate reads"),
                |_| panic!("unreadable policy must bypass finding reads"),
            )
            .unwrap();
        let decision = &record.value()["document"];
        assert_eq!(decision["refusal"], "policy_unreadable");
        assert_eq!(decision["policy_digest"], Value::Null);
        assert_eq!(decision["compiled_digest"], Value::Null);
        assert_eq!(
            decision["reasons"],
            json!(["the defaults could not be read"])
        );
    }
    assert_eq!(ledger.records().len(), 3);
}

#[test]
fn rejected_uncanonical_numbers_cannot_prevent_a_durable_decision() {
    let dir = directory();
    let signers = signers();
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let yaml = r#"kind: action_request
spec: adf/0.1
action_type: block_ip
target: ip_address:203.0.113.40
arguments: {where: "service:ssh-gateway", count: 9007199254740993}
findings: [f-3001]
requested_by: agent:responder-1
requested: 2026-12-12T14:30:00Z
"#;
    for (policy, refusal) in [
        (Err(PolicyUnavailable::Defaults), "policy_unreadable"),
        (Ok(&policy), "invalid_request"),
    ] {
        let record = ledger
            .decide(
                GateRequest {
                    now: now(),
                    policy,
                    request: RequestInput::Yaml(yaml),
                    runtime: RuntimeSnapshot {
                        pause: Some(true),
                        ..runtime(&fixture.rechecks)
                    },
                    asking: None,
                },
                &ATTRIBUTION,
                || panic!("the refusal must bypass estate reads"),
                |_| panic!("the refusal must bypass finding reads"),
            )
            .unwrap();
        let decision = &record.value()["document"];
        assert_eq!(decision["refusal"], refusal);
        assert_eq!(
            decision["arguments"],
            json!({"where": "service:ssh-gateway", "count": null})
        );
        assert_eq!(decision["request_hash"], request_hash(decision).unwrap());
        assert!(
            decision["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| { string(reason).contains("exact canonical representation") })
        );
        if refusal == "policy_unreadable" {
            assert_eq!(decision["policy_digest"], Value::Null);
            assert_eq!(decision["compiled_digest"], Value::Null);
        }
    }
    drop(ledger);
    assert_eq!(
        Ledger::open(dir.path(), &signers, key(2))
            .unwrap()
            .records()
            .len(),
        2
    );
}
