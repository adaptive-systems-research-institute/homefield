use super::*;
use crate::{
    actuation::{
        dispatch::{Dispatch, ExecutionFacts, Profile, Request},
        leases::EarlyEnd,
    },
    later::l9::{Confirmation, LocalDispositions, View},
    ledger::{ResultKind, UndoBy},
};

const TARGET: &str = "host:ws-0412";
const SOURCE: &str = "agent:proxy-reader";
const CATALOG: &str = include_str!("../../../../examples/catalogs/dispositions.yaml");

struct Facts {
    asset: Document,
    original: Document,
    rechecks: BTreeMap<String, Recheck>,
}

impl Facts {
    fn new() -> Self {
        let vector = decode_signing_draft(
            &fs::read_to_string(".adf-spec/spec/conformance/core/isolate-workstation-single.yaml")
                .unwrap(),
        )
        .unwrap();
        let mut asset = vector["estate"][0].clone();
        asset["facts"] = json!([]);
        let mut finding = vector["findings"][0].clone();
        finding["property"] = json!("host-integrity");
        Self {
            original: document(&finding),
            asset: document(&asset),
            rechecks: BTreeMap::new(),
        }
    }

    fn finding_at(&self, id: &str, seconds: i64, producer: &str) -> Document {
        let mut finding = self.original.value().clone();
        finding["id"] = json!(id);
        finding["observed"] = json!(timestamp(at(seconds)));
        finding["produced_by"] = json!(producer);
        document(&finding)
    }

    fn request(&self, action: &str) -> Document {
        document(&json!({
            "kind": "action_request", "spec": "adf/0.1",
            "action_type": action, "target": TARGET,
            "arguments": {}, "findings": [self.original.value()["id"]],
            "requested_by": "agent:responder-1", "requested": timestamp(at(1))
        }))
    }

    fn decide(
        &self,
        store: &mut AuthorityStore,
        schema: &FactSchema,
        action: &str,
        seconds: i64,
        asking: Option<&str>,
    ) -> Document {
        let now = at(seconds);
        let request = self.request(action);
        let snapshot = self.snapshot(now).unwrap();
        store
            .decide(
                schema,
                PolicyRequest {
                    now,
                    request: RequestInput::Decoded(request.value()),
                    runtime: self.runtime(now),
                    asking,
                },
                &ATTRIBUTION,
                || Ok(snapshot.as_ref()),
                |id| self.finding(id),
            )
            .unwrap()
    }

    fn execute(
        &self,
        store: &mut AuthorityStore,
        schema: &FactSchema,
        backend: &LocalDispositions,
        allow: &str,
        second: i64,
    ) -> Document {
        backend
            .execute(
                store,
                &Dispatch {
                    profile: Profile::Respond,
                    schema,
                    facts: self,
                    attribution: &ATTRIBUTION,
                },
                Request {
                    allow,
                    target: TARGET,
                    undo_of: None,
                },
                move || at(second),
            )
            .unwrap()
    }

    fn hidden(&self, store: &AuthorityStore, finding: &Document, now: i64) -> bool {
        View::new(store.records(), at(now)).hides(finding, |id| {
            (self.original.value()["id"] == id).then(|| self.original.clone())
        })
    }
}

impl ExecutionFacts for Facts {
    fn runtime(&self, _now: DateTime<Utc>) -> RuntimeSnapshot<'_> {
        RuntimeSnapshot {
            pause: Some(false),
            ledger_writable: true,
            hourly_count: None,
            rechecks: &self.rechecks,
        }
    }

    fn snapshot(&self, _now: DateTime<Utc>) -> Result<Option<Snapshot>, FormatError> {
        Snapshot::new([self.asset.clone()]).map(Some)
    }

    fn finding(&self, id: &str) -> Option<(&Document, &str)> {
        (self.original.value()["id"] == id).then_some((&self.original, SOURCE))
    }
}

fn setup(fixture: &Fixture, schema: &FactSchema, facts: &Facts) -> AuthorityStore {
    let mut store = fixture.ready(1);
    let mut defaults = fixture.vector["defaults"].clone();
    defaults["replaces"] = json!(hash(store.version(Kind::Defaults, "").unwrap().value()));
    store
        .activate_version(schema, &sign(defaults, &[(OWNER, 1)]), at(0), &[])
        .unwrap();
    let class = document(&json!({
        "kind": "finding_class", "spec": "adf/0.1", "id": "host.intrusion", "subject": ["host", "property"],
        "producers": [
            {"id": SOURCE, "deterministic": false},
            {"id": "check:property-verifier", "deterministic": true}
        ],
        "replaces": null, "signatures": [],
    }));
    store
        .activate_version(schema, &sign(class.into_value(), &[(OWNER, 1)]), at(0), &[])
        .unwrap();
    let actions = CATALOG
        .split("\n---\n")
        .map(|doc| parse_document(doc).unwrap())
        .collect::<Vec<_>>();
    let requests = actions
        .iter()
        .map(|action| facts.request(action.value()["id"].as_str().unwrap()))
        .collect::<Vec<_>>();
    let snapshot = facts.snapshot(at(0)).unwrap();
    let citations = [candidate::WitnessFinding {
        document: &facts.original,
        authenticated_producer: SOURCE,
    }];
    let witnesses = requests
        .iter()
        .map(|request| WitnessSeed {
            id: request.value()["action_type"].as_str().unwrap(),
            request,
            estate: snapshot.as_ref(),
            findings: &citations,
            rechecks: &facts.rechecks,
        })
        .collect::<Vec<_>>();
    for index in [3, 0, 1, 2] {
        store
            .activate_version(
                schema,
                &sign(actions[index].value().clone(), &[(OWNER, 1)]),
                at(0),
                &witnesses,
            )
            .unwrap();
    }
    store
}

fn confirmation(allow: &str, person: &str, end: DateTime<Utc>, signer: u8) -> Confirmation {
    let mut confirmation = Confirmation {
        estate: key(33)
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string(),
        decision: allow.to_owned(),
        person: person.to_owned(),
        lease_until: end,
        signature: String::new(),
    };
    confirmation.signature = key(signer)
        .sign(
            "adf",
            HashAlg::Sha512,
            confirmation.signing_text().unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    confirmation
}

#[test]
fn signed_confirmations_extend_both_exceptions_and_expiry_reopens_evaluation() {
    let fixture = Fixture::new();
    let schema = FactSchema::new([("disposition_active", FactType::Bool)]).unwrap();
    let facts = Facts::new();
    let mut store = setup(&fixture, &schema, &facts);
    let mut backend = LocalDispositions::open(fixture.root.path()).unwrap();

    for (offset, action, length) in [
        (0, "suppress_detection", 600),
        (4000, "add_allow_list_entry", 900),
    ] {
        let verdicts: Vec<_> = (1..=3)
            .map(|second| facts.decide(&mut store, &schema, action, offset + second, None))
            .collect();
        assert!(
            verdicts
                .iter()
                .all(|event| event.value()["document"]["outcome"] == "allow")
        );
        assert_eq!(
            verdicts
                .iter()
                .map(|event| event.value()["document"]["id"].as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            3
        );
        let allow = verdicts[0].value()["decision"].as_str().unwrap();
        let executed = facts.execute(&mut store, &schema, &backend, allow, offset + 4);
        assert_eq!(executed.value()["verified"], true, "{executed:?}");
        let first_end = at(offset + 4 + length);
        assert_eq!(
            store.lease_status(allow).unwrap().lease_until,
            Some(first_end)
        );
        let before_confirmation = facts.finding_at("f-before-confirmation", offset + 7, SOURCE);
        assert!(!facts.hidden(&store, &before_confirmation, offset + 7));

        let agent = confirmation(allow, "agent:responder-1", first_end, 1);
        let wrong_key = confirmation(allow, OWNER, first_end, 3);
        assert!(store.confirm_disposition(&agent, at(offset + 8)).is_err());
        assert!(
            store
                .confirm_disposition(&wrong_key, at(offset + 8))
                .is_err()
        );
        assert!(store.confirm_lease(allow, OWNER, at(offset + 8)).is_err());
        assert!(
            store
                .ledger()
                .extend_lease(allow, OWNER, "40d", at(offset + 8))
                .is_err()
        );
        assert!(!facts.hidden(&store, &before_confirmation, offset + 8));

        let first = confirmation(allow, OWNER, first_end, 1);
        let first_extension = store.confirm_disposition(&first, at(offset + 9)).unwrap();
        let second_end = first_end + TimeDelta::seconds(length);
        assert_eq!(
            first_extension.value()["lease_until"],
            timestamp(second_end)
        );
        drop(store);
        store = fixture.open().unwrap();
        assert!(store.confirm_disposition(&first, at(offset + 10)).is_err());
        assert!(!facts.hidden(&store, &before_confirmation, offset + 10));
        let repeat = facts.finding_at("f-repeat", offset + 10, SOURCE);
        assert!(facts.hidden(&store, &repeat, offset + 10));
        assert!(!facts.hidden(&store, &facts.original, offset + 10));
        let other_producer = facts.finding_at("f-another", offset + 8, "rule:unrelated");
        assert!(!facts.hidden(&store, &other_producer, offset + 10));

        let second = confirmation(allow, OWNER, second_end, 1);
        let second_extension = store
            .confirm_disposition(&second, at(offset + length + 5))
            .unwrap();
        let last_end = offset + 4 + 3 * length;
        assert_eq!(
            second_extension.value()["lease_until"],
            timestamp(at(last_end))
        );
        assert!(facts.hidden(&store, &repeat, last_end - 1));
        assert!(!facts.hidden(&store, &repeat, last_end));
        assert!(
            backend
                .expire(&mut store, &schema, at(last_end - 1))
                .unwrap()
                .ends
                .is_empty()
        );
        let result = backend.expire(&mut store, &schema, at(last_end)).unwrap();
        assert_eq!(result.ends.len(), 1);
        let end = result.ends[0].value();
        assert_eq!(
            (end["event"].as_str(), end["decision"].as_str()),
            (Some("ended"), Some(allow))
        );
        assert_eq!(end["result"], "applied");
        assert_eq!(end["verified"], true);
        assert!(!store.lease_status(allow).unwrap().in_force);
        assert!(
            backend
                .expire(&mut store, &schema, at(last_end + 1))
                .unwrap()
                .ends
                .is_empty()
        );
    }
}

#[test]
fn failed_or_unverified_undo_preserves_a_confirmed_disposition() {
    let fixture = Fixture::new();
    let schema = FactSchema::new([("disposition_active", FactType::Bool)]).unwrap();
    let facts = Facts::new();
    let mut store = setup(&fixture, &schema, &facts);
    let backend = LocalDispositions::open(fixture.root.path()).unwrap();
    let decision = facts.decide(&mut store, &schema, "suppress_detection", 1, None);
    let allow = decision.value()["decision"].as_str().unwrap();
    let executed = facts.execute(&mut store, &schema, &backend, allow, 2);
    assert_eq!(executed.value()["verified"], true);
    let end = store.lease_status(allow).unwrap().lease_until.unwrap();
    store
        .confirm_disposition(&confirmation(allow, OWNER, end, 1), at(3))
        .unwrap();
    let repeat = facts.finding_at("f-after-confirmation", 4, SOURCE);
    assert!(facts.hidden(&store, &repeat, 4));

    let mut asset = facts.asset.value().clone();
    asset["facts"] = json!([{
        "name": "disposition_active", "value": false, "source": "source:local-dispositions",
        "confirmed": timestamp(at(5)), "fresh_for": "1m",
    }]);
    let observed = Snapshot::new([document(&asset)]).unwrap();
    for (second, result, snapshot, verified, in_force) in [
        (5, ResultKind::Failed, Some(&observed), json!(true), true),
        (6, ResultKind::Applied, None, json!("unverifiable"), true),
        (7, ResultKind::Applied, Some(&observed), json!(true), false),
    ] {
        let undo = store
            .ledger()
            .record_early_end(
                allow,
                UndoBy::Person(OWNER),
                &schema,
                EarlyEnd {
                    result,
                    executed_at: at(second),
                    recorded_at: at(second),
                    observed: snapshot,
                },
            )
            .unwrap();
        assert_eq!(undo.value()["event"], "undone");
        assert_eq!(undo.value()["verified"], verified);
        assert_eq!(store.lease_status(allow).unwrap().in_force, in_force);
        assert_eq!(facts.hidden(&store, &repeat, second), in_force, "{undo:?}");
    }
}

#[test]
fn protected_closure_uses_a_signed_second_pass_and_keeps_its_observation() {
    let fixture = Fixture::new();
    let schema = FactSchema::new([
        ("disposition_active", FactType::Bool),
        ("integrity_verified", FactType::Bool),
    ])
    .unwrap();
    let facts = Facts::new();
    let mut store = setup(&fixture, &schema, &facts);
    let action = "close_finding";
    let mut high = grant("close-grant", &[OWNER], 1000);
    high["action_types"] = json!([action]);
    high["highest_band"] = json!("high");
    high["minimum_strength"] = json!("single");
    let requests = [
        "close_finding",
        "remove_disposition",
        "suppress_detection",
        "add_allow_list_entry",
    ]
    .map(|action| facts.request(action));
    let snapshot = facts.snapshot(at(0)).unwrap();
    let citations = [candidate::WitnessFinding {
        document: &facts.original,
        authenticated_producer: SOURCE,
    }];
    let witnesses = requests
        .iter()
        .map(|request| WitnessSeed {
            id: request.value()["action_type"].as_str().unwrap(),
            request,
            estate: snapshot.as_ref(),
            findings: &citations,
            rechecks: &facts.rechecks,
        })
        .collect::<Vec<_>>();
    let property = sign(
        json!({
            "kind": "property", "spec": "adf/0.1", "id": "host-integrity", "owner": OWNER,
            "statement": "The enrolled host passes its integrity check.", "severity": "moderate",
            "scope": "resource.id == \"host:ws-0412\"", "check": "resource.integrity_verified",
            "verify_every": "5m", "finding_class": "host.intrusion", "replaces": null
        }),
        &[(OWNER, 1)],
    );
    store
        .activate_version(&schema, &property, at(0), &witnesses)
        .unwrap();
    let property_status = |store: &AuthorityStore, now| {
        let compiled = store.compile(&schema, now).unwrap();
        crate::properties::preview_asset(
            compiled.catalog(),
            &schema,
            snapshot.as_ref().unwrap(),
            &property,
            TARGET,
            now,
        )
        .unwrap()
        .status(now)
    };
    assert_eq!(
        property_status(&store, at(0)),
        crate::properties::PropertyStatus::Unverified
    );
    store
        .submit_grant(
            &schema,
            &sign(high, &[(OWNER, 1)]),
            Some("The owner accepts the stated loss."),
            at(0),
            &witnesses,
        )
        .unwrap();

    let asked = facts.decide(&mut store, &schema, action, 1, None);
    assert_eq!(asked.value()["document"]["outcome"], "require_approval");
    assert_eq!(asked.value()["document"]["autonomy"], "A1");
    let asking = asked.value()["decision"].as_str().unwrap();
    let mut answer = json!({
        "kind":"approval", "spec":"adf/0.1", "decision":asking,
        "request_hash":asked.value()["document"]["request_hash"],
        "approver":OWNER, "answer":"approve", "decided":timestamp(at(2)),
    });
    answer["signature"] = signature(&answer, 1);
    store.answer(&document(&answer), at(2)).unwrap();
    let allowed = facts.decide(&mut store, &schema, action, 3, Some(asking));
    let decision = &allowed.value()["document"];
    assert_eq!(decision["outcome"], "allow", "{decision}");
    assert_eq!(decision["autonomy"], "A1");
    let backend = LocalDispositions::open(fixture.root.path()).unwrap();
    let result = facts.execute(
        &mut store,
        &schema,
        &backend,
        allowed.value()["decision"].as_str().unwrap(),
        4,
    );
    assert_eq!(result.value()["verified"], true);
    assert!(facts.hidden(&store, &facts.original, 5));
    assert_eq!(facts.original.value()["property"], "host-integrity");
    assert_eq!(
        property_status(&store, at(5)),
        crate::properties::PropertyStatus::Unverified
    );
    assert!(!facts.hidden(&store, &facts.finding_at("f-recurs", 5, SOURCE), 5));
}
