use std::{
    collections::BTreeMap,
    fs,
    sync::{Barrier, Mutex},
    thread,
};

use chrono::TimeDelta;
use ssh_key::{HashAlg, LineEnding, private::Ed25519Keypair};

use crate::{
    authority::canonical::document_hash,
    catalog::Recheck,
    formats::{decode_signing_draft, parse_document},
    gate::facts::FactType,
};

use super::*;

mod deadlines;
mod l12;
mod l3;
#[cfg(feature = "l7")]
mod layers;
#[cfg(feature = "l1")]
mod promotions;
#[cfg(feature = "l2")]
mod reversal;

const OWNER: &str = "person:owner";
const SECOND: &str = "person:second";
const SUCCESSOR: &str = "person:successor";
const COMPONENT: &str = "component:verifier";
const ACTION: &str = "collect_process_list";
const NOW: &str = "2026-12-12T14:31:09Z";
const ATTRIBUTION: Attribution<'static> = Attribution {
    agent: "agent:responder-1",
    model: "test",
    harness: "fixture",
    settings_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    tokens: 0,
    seconds: 0,
};

fn at(seconds: i64) -> DateTime<Utc> {
    NOW.parse::<DateTime<Utc>>().unwrap() + TimeDelta::seconds(seconds)
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::new(Ed25519Keypair::from_seed(&[seed; 32]).into(), "").unwrap()
}

fn signature(value: &Value, seed: u8) -> Value {
    key(seed)
        .sign(
            "adf",
            HashAlg::Sha512,
            canonical_document(value).unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into()
}

fn document(value: &Value) -> Document {
    parse_document(&value.to_string()).unwrap()
}

fn sign(mut value: Value, signers: &[(&str, u8)]) -> Document {
    value["signatures"] = json!(
        signers
            .iter()
            .map(|(id, seed)| { json!({"signer":id, "signature":signature(&value, *seed)}) })
            .collect::<Vec<_>>()
    );
    document(&value)
}

fn person(id: &str, seed: u8, roles: &[&str]) -> Value {
    json!({"id": id, "key": key(seed).public_key().to_openssh().unwrap(), "signs": roles})
}

fn owners() -> Value {
    json!({
        "kind":"signers", "spec":"adf/0.1", "replaces":null,
        "people":[person(OWNER, 1, &["rules", "approvals"]), person(SECOND, 2, &["rules"])]
    })
}

fn grant(id: &str, names: &[&str], expires: i64) -> Value {
    json!({
        "kind":"grant", "spec":"adf/0.1", "id":id, "state":"active",
        "signers":names, "expires":timestamp(at(expires)), "scope": "true",
        "action_types":[ACTION], "level":"A3", "signatures":[]
    })
}

fn hash(document: &Value) -> String {
    document_hash(document).unwrap()
}

fn lift(stop: &Document, seconds: i64, signers: &[(&str, u8)]) -> Document {
    sign(
        json!({
            "kind":"lift", "spec":"adf/0.1", "signed":timestamp(at(seconds)),
            "lifts":hash(&stop.value()["document"])
        }),
        signers,
    )
}

struct Fixture {
    root: tempfile::TempDir,
    vector: Value,
    schema: FactSchema,
    estate: Snapshot,
    request: Document,
    rechecks: BTreeMap<String, Recheck>,
}

impl Fixture {
    fn new() -> Self {
        let vector = decode_signing_draft(
            &fs::read_to_string(".adf-spec/spec/conformance/core/read-on-critical-host.yaml")
                .unwrap(),
        )
        .unwrap();
        Self {
            root: tempfile::tempdir_in("target").unwrap(),
            schema: FactSchema::new([("isolation_supported", FactType::Bool)]).unwrap(),
            estate: Snapshot::new(vector["estate"].as_array().unwrap().iter().map(document))
                .unwrap(),
            request: document(&vector["request"]),
            rechecks: BTreeMap::new(),
            vector,
        }
    }

    fn open(&self) -> io::Result<AuthorityStore> {
        let ledger = key(33);
        let public = LedgerKey::from_openssh(&ledger.public_key().to_openssh().unwrap()).unwrap();
        AuthorityStore::open(
            self.root.path(),
            OWNER,
            [COMPONENT.to_owned()],
            &public,
            ledger,
        )
    }

    fn ready(&self, needed: u64) -> AuthorityStore {
        let mut store = self.open().unwrap();
        let mut list = owners();
        if needed == 1 {
            list["people"].as_array_mut().unwrap().truncate(1);
        }
        store
            .bootstrap(&self.schema, &sign(list, &[(OWNER, 1)]), at(0))
            .unwrap();
        store
            .activate_version(
                &self.schema,
                &sign(self.vector["catalog"][0].clone(), &[(OWNER, 1)]),
                at(0),
                &[],
            )
            .unwrap();
        let mut defaults = self.vector["defaults"].clone();
        defaults["signatures_needed"] = json!(needed);
        defaults["matrix"]["low"]["single"] = json!("A1");
        store
            .activate_version(&self.schema, &sign(defaults, &[(OWNER, 1)]), at(0), &[])
            .unwrap();
        store
    }

    fn decide(
        &self,
        store: &mut AuthorityStore,
        now: DateTime<Utc>,
        request: RequestInput<'_>,
        pause: bool,
        asking: Option<&str>,
    ) -> io::Result<Document> {
        store.decide(
            &self.schema,
            PolicyRequest {
                now,
                request,
                asking,
                runtime: RuntimeSnapshot {
                    pause: Some(pause),
                    hourly_count: Some(0),
                    ledger_writable: true,
                    rechecks: &self.rechecks,
                },
            },
            &ATTRIBUTION,
            || Ok(Some(&self.estate)),
            |_| None,
        )
    }

    fn request(&self, store: &mut AuthorityStore, seconds: i64) -> Document {
        self.decide(
            store,
            at(seconds),
            RequestInput::Decoded(self.request.value()),
            false,
            None,
        )
        .unwrap()
    }

    fn path(&self, value: &Value) -> std::path::PathBuf {
        self.root
            .path()
            .join("documents")
            .join(format!("{}.json", &hash(value)[7..]))
    }

    fn members(&self, store: &AuthorityStore, seconds: i64) -> Vec<String> {
        store
            .compile(&self.schema, at(seconds))
            .unwrap()
            .member_hashes()
            .to_vec()
    }

    fn seeds(&self) -> [WitnessSeed<'_>; 1] {
        [WitnessSeed {
            id: "critical-host",
            request: &self.request,
            estate: Some(&self.estate),
            findings: &[],
            rechecks: &self.rechecks,
        }]
    }
}

#[test]
fn reopens_the_configured_record_copy_from_committed_defaults() {
    let fixture = Fixture::new();
    let independent = tempfile::tempdir_in("target").unwrap();
    let destination = independent.path().canonicalize().unwrap().join("copy");
    let mut store = fixture.ready(1);
    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = hash(&defaults).into();
    defaults["record_copy"] = destination.to_str().unwrap().into();
    store
        .activate_version(&fixture.schema, &sign(defaults, &[(OWNER, 1)]), at(1), &[])
        .unwrap();
    fixture.request(&mut store, 2);
    let pending = store.copy_status().unwrap();
    assert_eq!(pending.pending, store.records().len());
    assert!(pending.error.is_some());
    drop(store);

    fs::create_dir(&destination).unwrap();
    let mut store = fixture.open().unwrap();
    assert_eq!(store.copy_status().unwrap().pending, 0);
    fixture.request(&mut store, 3);
    assert_eq!(
        store.retry_record_copies().unwrap().delivered,
        store.records().len()
    );
    let local = fixture.root.path().join("evidence");
    for sequence in 1..=store.records().len() {
        let file = format!("{sequence:020}.json");
        assert_eq!(
            fs::read(local.join(&file)).unwrap(),
            fs::read(destination.join(&file)).unwrap()
        );
    }

    let initial = store.records()[0].value()["document"].clone();
    let signers = SignerList::verify_first(&document(&initial), OWNER, &store.ledger_key).unwrap();
    drop(store);
    let verified = crate::ledger::verify_ledger(
        &local,
        &signers,
        crate::ledger::Checkpoint::Copy(&destination),
    )
    .unwrap();
    assert_eq!(verified.comparison, crate::ledger::HeadComparison::Match);
}

#[test]
fn installs_only_from_the_installer_and_checks_the_predecessor_for_rotation() {
    let f = Fixture::new();
    let mut empty = f.open().unwrap();
    let forged = sign(owners(), &[(OWNER, 3)]);
    assert!(empty.bootstrap(&f.schema, &forged, at(0)).is_err());
    assert!(empty.records().is_empty());
    drop(empty);

    let mut store = f.ready(2);
    let first = store.version(Kind::Signers, "").unwrap().clone();
    let mut next = owners();
    next["people"] = json!([person(SUCCESSOR, 3, &["rules", "approvals"])]);
    next["replaces"] = hash(first.value()).into();
    for signatures in [&[(SUCCESSOR, 3)][..], &[(OWNER, 1), (SUCCESSOR, 3)][..]] {
        assert!(
            store
                .activate_version(&f.schema, &sign(next.clone(), signatures), at(1), &[])
                .is_err()
        );
        assert_eq!(store.version(Kind::Signers, ""), Some(&first));
    }
    let next = sign(next, &[(OWNER, 1), (SECOND, 2)]);
    let receipt = store
        .activate_version(&f.schema, &next, at(1), &[])
        .unwrap();
    assert_eq!(receipt.evidence.value()["document"], *next.value());
    assert_eq!(receipt.evidence.value()["statement"], Value::Null);
    drop(store);
    let store = f.open().unwrap();
    assert_eq!(store.version(Kind::Signers, ""), Some(&next));
}

#[test]
fn grants_bind_only_with_an_eligible_signature_and_named_people_supply_distinct_votes() {
    let f = Fixture::new();
    let mut store = f.ready(2);
    let first = grant("held", &[OWNER], 30);
    let mut other = first.clone();
    other["level"] = json!("A2");
    for invalid in [
        document(&other),
        sign(other.clone(), &[(OWNER, 3)]),
        sign(other, &[(SECOND, 2)]),
    ] {
        assert!(
            store
                .submit_grant(&f.schema, &invalid, None, at(1), &[])
                .is_err()
        );
        assert_eq!(store.grant_status("held", at(1)).unwrap(), None);
    }

    for signatures in [&[(OWNER, 1), (SECOND, 2)][..], &[(OWNER, 1)][..]] {
        assert!(matches!(
            store
                .submit_grant(
                    &f.schema,
                    &sign(first.clone(), signatures),
                    None,
                    at(1),
                    &[]
                )
                .unwrap(),
            GrantSubmission::Proposed {
                valid: 1,
                needed: 2
            }
        ));
    }
    let expanded = grant("held", &[OWNER, SECOND], 30);
    assert!(
        store
            .submit_grant(
                &f.schema,
                &sign(expanded, &[(OWNER, 1), (SECOND, 2)]),
                None,
                at(1),
                &[]
            )
            .is_err()
    );

    let mut high = grant("joint", &[OWNER, SECOND], 30);
    high["highest_band"] = json!("high");
    let solo = sign(high.clone(), &[(OWNER, 1), (SUCCESSOR, 3)]);
    assert!(matches!(
        store
            .submit_grant(&f.schema, &solo, None, at(2), &[])
            .unwrap(),
        GrantSubmission::Proposed {
            valid: 1,
            needed: 2
        }
    ));
    drop(store);

    let proposed_path = f.root.path().join("proposals/joint.json");
    let mut edited: Value = serde_json::from_slice(&fs::read(&proposed_path).unwrap()).unwrap();
    edited["state"] = json!("active");
    fs::write(&proposed_path, edited.to_string()).unwrap();
    let mut store = f.open().unwrap();
    assert_eq!(
        store.grant_status("joint", at(3)).unwrap(),
        Some(GrantStatus::Proposed)
    );
    assert_eq!(
        f.request(&mut store, 3).value()["document"]["outcome"],
        "require_approval"
    );

    let statement = "The fixture reads one host's process list during triage.";
    let GrantSubmission::Activated(receipt) = store
        .submit_grant(
            &f.schema,
            &sign(high, &[(SECOND, 2)]),
            Some(statement),
            at(4),
            &[],
        )
        .unwrap()
    else {
        panic!("joint grant should activate")
    };
    let evidence = receipt.evidence.value();
    assert_eq!(evidence["event"], "activated");
    assert_eq!(evidence["decision"], Value::Null);
    assert_eq!(evidence["statement"], statement);
    assert_eq!(evidence["document"]["state"], "active");
    assert_eq!(
        evidence["document"]["signatures"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        f.request(&mut store, 4).value()["document"]["autonomy"],
        "A3"
    );
}

#[test]
fn resubmission_rechecks_rotated_keys_and_retains_a_grant_that_fails_lock_checks() {
    let f = Fixture::new();
    let mut store = f.ready(2);
    let contents = grant("pending", &[OWNER, SECOND], 40);
    let old = sign(contents.clone(), &[(OWNER, 1)]);
    assert!(matches!(
        store
            .submit_grant(&f.schema, &old, None, at(1), &[])
            .unwrap(),
        GrantSubmission::Proposed {
            valid: 1,
            needed: 2
        }
    ));
    let defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    let mut locked = defaults.clone();
    locked["replaces"] = hash(&defaults).into();
    locked["locks"] = json!([{"id":"limit", "highest":"A1"}]);
    let locked = sign(locked, &[(OWNER, 1), (SECOND, 2)]);
    store
        .activate_version(&f.schema, &locked, at(2), &f.seeds())
        .unwrap();

    let mut revision = owners();
    revision["replaces"] = hash(store.version(Kind::Signers, "").unwrap().value()).into();
    revision["people"][0] = person(OWNER, 4, &["rules", "approvals"]);
    store
        .activate_version(
            &f.schema,
            &sign(revision, &[(OWNER, 1), (SECOND, 2)]),
            at(3),
            &f.seeds(),
        )
        .unwrap();
    drop(store);

    let mut store = f.open().unwrap();
    let second = sign(contents.clone(), &[(SECOND, 2)]);
    assert!(matches!(
        store
            .submit_grant(&f.schema, &second, None, at(4), &f.seeds())
            .unwrap(),
        GrantSubmission::Proposed {
            valid: 1,
            needed: 2
        }
    ));
    let current = sign(contents, &[(OWNER, 4)]);
    let before = f.members(&store, 5);
    assert!(matches!(
        store.submit_grant(&f.schema, &current, None, at(5), &[]),
        Err(StoreError::Candidate(_))
    ));
    assert_eq!(
        store.grant_status("pending", at(5)).unwrap(),
        Some(GrantStatus::Proposed)
    );
    assert_eq!(f.members(&store, 5), before);
    drop(store);

    let mut store = f.open().unwrap();
    let GrantSubmission::Activated(receipt) = store
        .submit_grant(
            &f.schema,
            &current,
            Some("ordinary grants record a null statement"),
            at(6),
            &f.seeds(),
        )
        .unwrap()
    else {
        panic!("witnessed candidate should activate")
    };
    assert_eq!(receipt.evidence.value()["statement"], Value::Null);
    assert!(
        receipt
            .checks
            .witnesses
            .iter()
            .any(|w| w.rule_id == "lock:limit")
    );
    assert_eq!(
        f.request(&mut store, 6).value()["document"]["autonomy"],
        "A1"
    );

    let mut replacement = defaults;
    replacement["replaces"] = hash(locked.value()).into();
    let replaced = sign(replacement, &[(OWNER, 4), (SECOND, 2)]);
    store
        .activate_version(&f.schema, &replaced, at(7), &[])
        .unwrap();
    assert_eq!(store.version(Kind::Defaults, ""), Some(&replaced));
    assert_eq!(
        f.request(&mut store, 7).value()["document"]["autonomy"],
        "A3"
    );
}

#[test]
fn fallback_changes_are_checked_in_both_directions_against_the_current_revision() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let primary = f.vector["catalog"][0].clone();
    let mut fallback = primary.clone();
    fallback["id"] = json!("fallback");
    let fallback = sign(fallback, &[(OWNER, 1)]);
    store
        .activate_version(&f.schema, &fallback, at(1), &[])
        .unwrap();
    let mut primary_with_fallback = primary.clone();
    primary_with_fallback["replaces"] = hash(&primary).into();
    primary_with_fallback["fallback"] = json!("fallback");
    primary_with_fallback["arguments"] = json!({"budget":"count"});
    let new_primary = sign(primary_with_fallback, &[(OWNER, 1)]);
    store
        .activate_version(&f.schema, &new_primary, at(2), &[])
        .unwrap();

    let mut replacement = fallback.value().clone();
    replacement["replaces"] = hash(fallback.value()).into();
    replacement["arguments"] = json!({"budget":"count"});
    let new_fallback = sign(replacement, &[(OWNER, 1)]);
    store
        .activate_version(&f.schema, &new_fallback, at(3), &[])
        .unwrap();

    let before = f.members(&store, 4);
    let mut bad_primary = new_primary.value().clone();
    bad_primary["replaces"] = hash(new_primary.value()).into();
    bad_primary["arguments"] = json!({});
    let mut bad_fallback = new_fallback.value().clone();
    bad_fallback["replaces"] = hash(new_fallback.value()).into();
    bad_fallback["target"] = json!("ip_address");
    for bad in [
        bad_primary,
        bad_fallback,
        new_primary.value().clone(),
        primary,
    ] {
        assert!(
            store
                .activate_version(&f.schema, &sign(bad, &[(OWNER, 1)]), at(4), &[])
                .is_err()
        );
        assert_eq!(f.members(&store, 4), before);
    }
    drop(store);
    let store = f.open().unwrap();
    assert_eq!(store.version(Kind::ActionType, ACTION), Some(&new_primary));
    assert_eq!(
        store.version(Kind::ActionType, "fallback"),
        Some(&new_fallback)
    );
}

#[test]
fn grant_and_pause_leave_the_sorted_membership_at_expiry_or_revocation() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let baseline = f.members(&store, 0);
    let contents = grant("short", &[OWNER], 10);
    let signed = sign(contents.clone(), &[(OWNER, 1)]);
    store
        .submit_grant(&f.schema, &signed, None, at(1), &[])
        .unwrap();
    let mut active = baseline.clone();
    active.push(hash(signed.value()));
    active.sort();
    assert_eq!(f.members(&store, 1), active);
    assert_eq!(
        store.grant_status("short", at(1)).unwrap(),
        Some(GrantStatus::Active)
    );

    let mut other = contents;
    other["level"] = json!("A2");
    let other = sign(other, &[(OWNER, 1)]);
    assert!(
        store
            .submit_grant(&f.schema, &other, None, at(1), &[])
            .is_err()
    );
    let pause = store
        .restrict(
            "pause-1",
            json!({"grant":"short", "effect":"pause"}),
            COMPONENT,
            at(2),
        )
        .unwrap();
    assert_eq!(pause.value()["event"], "restricted");
    assert_eq!(pause.value()["decision"], Value::Null);
    assert_eq!(
        pause.value()["document"],
        json!({
            "kind":"restriction", "spec":"adf/0.1", "id":"pause-1", "set":timestamp(at(2)),
            "set_by":COMPONENT, "restricts":{"grant":"short","effect":"pause"}
        })
    );
    let mut paused = active.clone();
    paused.push(hash(&pause.value()["document"]));
    paused.sort();
    assert_eq!(f.members(&store, 2), paused);
    assert_eq!(
        store.grant_status("short", at(2)).unwrap(),
        Some(GrantStatus::Paused)
    );
    assert!(
        store
            .submit_grant(&f.schema, &other, None, at(2), &[])
            .is_err()
    );
    drop(store);

    let mut store = f.open().unwrap();
    assert_eq!(f.members(&store, 3), paused);
    assert_eq!(
        f.request(&mut store, 3).value()["document"]["autonomy"],
        "A1"
    );
    let signed_lift = lift(&pause, 4, &[(OWNER, 1)]);
    let receipt = store.lift(&f.schema, &signed_lift, at(4), &[]).unwrap();
    assert_eq!(receipt.evidence.value()["event"], "lifted");
    assert_eq!(receipt.evidence.value()["decision"], Value::Null);
    assert_eq!(receipt.evidence.value()["document"], *signed_lift.value());
    assert_eq!(f.members(&store, 4), active);

    let pause = store
        .restrict(
            "pause-2",
            json!({"grant":"short", "effect":"pause"}),
            OWNER,
            at(5),
        )
        .unwrap();
    let mut paused = active;
    paused.push(hash(&pause.value()["document"]));
    paused.sort();
    assert_eq!(f.members(&store, 9), paused);
    assert_eq!(f.members(&store, 10), baseline);
    assert_eq!(
        store.grant_status("short", at(10)).unwrap(),
        Some(GrantStatus::Expired)
    );
    drop(store);

    let mut store = f.open().unwrap();
    assert!(matches!(
        store
            .submit_grant(&f.schema, &signed, None, at(10), &[])
            .unwrap(),
        GrantSubmission::Unchanged(GrantStatus::Expired)
    ));
    assert!(
        store
            .submit_grant(&f.schema, &other, None, at(10), &[])
            .is_err()
    );
    let contents = grant("revoked", &[OWNER], 30);
    let revoked = sign(contents.clone(), &[(OWNER, 1)]);
    store
        .submit_grant(&f.schema, &revoked, None, at(11), &[])
        .unwrap();
    store
        .restrict(
            "paused-first",
            json!({"grant":"revoked","effect":"pause"}),
            OWNER,
            at(12),
        )
        .unwrap();
    assert_eq!(f.members(&store, 12).len(), baseline.len() + 2);
    let revoke = store
        .restrict(
            "revocation",
            json!({"grant":"revoked","effect":"revoke"}),
            OWNER,
            at(13),
        )
        .unwrap();
    assert_eq!(f.members(&store, 13), baseline);
    assert!(
        store
            .lift(&f.schema, &lift(&revoke, 13, &[(OWNER, 1)]), at(13), &[])
            .is_err()
    );
    drop(store);

    let mut store = f.open().unwrap();
    assert_eq!(
        store.grant_status("revoked", at(14)).unwrap(),
        Some(GrantStatus::Revoked)
    );
    assert!(matches!(
        store
            .submit_grant(&f.schema, &revoked, None, at(14), &[])
            .unwrap(),
        GrantSubmission::Unchanged(GrantStatus::Revoked)
    ));
    let mut other = contents;
    other["level"] = json!("A2");
    assert!(
        store
            .submit_grant(&f.schema, &sign(other, &[(OWNER, 1)]), None, at(14), &[])
            .is_err()
    );
}

#[test]
fn global_pause_lift_requires_a_fresh_decision_and_refuses_unregistered_issuers() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let pause_switch = json!({"pause_switch":true});
    assert!(
        store
            .restrict(
                "unregistered",
                pause_switch.clone(),
                "component:unknown",
                at(1)
            )
            .is_err()
    );
    let asked = f.request(&mut store, 1);
    let asking = text(&asked.value()["decision"]);
    let mut answer = json!({
        "kind":"approval", "spec":"adf/0.1",
        "decision":asking, "request_hash":asked.value()["document"]["request_hash"],
        "approver":OWNER, "answer":"approve", "decided":timestamp(at(2))
    });
    answer["signature"] = signature(&answer, 1);
    store.answer(&document(&answer), at(2)).unwrap();

    let pause = store
        .restrict("pause", pause_switch, COMPONENT, at(3))
        .unwrap();
    let paused_again = f
        .decide(
            &mut store,
            at(3),
            RequestInput::Decoded(f.request.value()),
            false,
            Some(asking),
        )
        .unwrap();
    assert_eq!(paused_again.value()["document"]["outcome"], "advise");
    let paused = f.request(&mut store, 3);
    assert_eq!(paused.value()["document"]["outcome"], "advise");
    drop(store);

    let mut store = f.open().unwrap();
    assert_eq!(
        f.request(&mut store, 4).value()["document"]["outcome"],
        "advise"
    );
    let n = store.records().len();
    let signed = lift(&pause, 5, &[(OWNER, 1)]);
    store.lift(&f.schema, &signed, at(5), &[]).unwrap();
    assert_eq!(store.records().len(), n + 1);
    for ended in [asking, text(&paused.value()["decision"])] {
        assert!(
            f.decide(
                &mut store,
                at(5),
                RequestInput::Decoded(f.request.value()),
                false,
                Some(ended)
            )
            .is_err()
        );
    }
    assert_eq!(
        f.request(&mut store, 5).value()["document"]["outcome"],
        "require_approval"
    );
}

#[test]
fn unreadable_mandatory_policy_precedes_validation_and_pause_on_both_passes() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let asked = f.request(&mut store, 0);
    let asking = text(&asked.value()["decision"]);
    let signed = sign(grant("only-grant", &[OWNER], 30), &[(OWNER, 1)]);
    store
        .submit_grant(&f.schema, &signed, None, at(1), &[])
        .unwrap();
    for (kind, id, broken_locks, reason) in [
        (Kind::ActionType, ACTION, false, "catalog"),
        (Kind::Defaults, "", false, "defaults"),
        (Kind::Defaults, "", true, "locks"),
        (Kind::Signers, "", false, "signer list"),
    ] {
        let document = store.version(kind, id).unwrap().value().clone();
        let path = f.path(&document);
        if broken_locks {
            let mut invalid = document.clone();
            invalid["locks"] = Value::Null;
            fs::write(&path, invalid.to_string()).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        for (switch, second_pass) in [(false, None), (true, Some(asking))] {
            let recorded = f
                .decide(
                    &mut store,
                    at(2),
                    RequestInput::Yaml("malformed: ["),
                    switch,
                    second_pass,
                )
                .unwrap();
            let decision = &recorded.value()["document"];
            assert_eq!(decision["refusal"], "policy_unreadable");
            assert_eq!(decision["policy_digest"], Value::Null);
            assert_eq!(decision["compiled_digest"], Value::Null);
            assert!(decision["reasons"].to_string().contains(reason));
        }
        fs::write(path, document.to_string()).unwrap();
    }
    assert_eq!(
        f.request(&mut store, 3).value()["document"]["autonomy"],
        "A3"
    );
    fs::remove_file(f.path(signed.value())).unwrap();
    drop(store);

    let mut store = f.open().unwrap();
    let decision = f.request(&mut store, 4);
    assert_eq!(decision.value()["document"]["outcome"], "require_approval");
    assert!(decision.value()["document"]["policy_digest"].is_string());
    assert!(!f.members(&store, 4).contains(&hash(signed.value())));
}

#[test]
#[cfg(feature = "l5")]
fn l5_grant_survives_signed_activation_and_replay() {
    let fixture = Fixture::new();
    let mut store = fixture.ready(1);
    let mut value = grant("confidence-grant", &[OWNER], 30);
    value["minimum_confidence"] = json!(0);
    let signed = sign(value, &[(OWNER, 1)]);
    store
        .submit_grant(&fixture.schema, &signed, None, at(1), &[])
        .unwrap();
    drop(store);

    let mut reopened = fixture.open().unwrap();
    assert!(
        fixture
            .members(&reopened, 2)
            .contains(&hash(signed.value()))
    );
    let decision = fixture.request(&mut reopened, 2);
    assert_eq!(decision.value()["document"]["outcome"], "require_approval");
}

#[test]
fn unsupported_policy_fields_have_unreadable_outcomes() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let asked = f.request(&mut store, 0);
    let asking = text(&asked.value()["decision"]);
    let grant = sign(grant("only-grant", &[OWNER], 30), &[(OWNER, 1)]);
    store
        .submit_grant(&f.schema, &grant, None, at(1), &[])
        .unwrap();
    assert_eq!(
        f.request(&mut store, 2).value()["document"]["autonomy"],
        "A3"
    );

    for (kind, id, field, value) in [
        (Kind::ActionType, ACTION, "later_field", json!(true)),
        (Kind::Defaults, "", "later_field", json!(true)),
        (Kind::Signers, "", "later_field", json!(true)),
        #[cfg(not(feature = "l6"))]
        (Kind::ActionType, ACTION, "visibility", json!(true)),
        #[cfg(not(feature = "l6"))]
        (
            Kind::Defaults,
            "",
            "locks",
            json!([{
                "id": "scoping", "highest": "A1", "positions": ["established"]
            }]),
        ),
        #[cfg(not(feature = "l9"))]
        (Kind::ActionType, ACTION, "keeps_expiry", json!(true)),
        #[cfg(not(feature = "l9"))]
        (
            Kind::ActionType,
            ACTION,
            "closes",
            json!(["host.intrusion"]),
        ),
    ] {
        let original = store.version(kind, id).unwrap().value().clone();
        let path = f.path(&original);
        let mut unsupported = original.clone();
        unsupported[field] = value;
        fs::write(&path, unsupported.to_string()).unwrap();
        for pass in [None, Some(asking)] {
            let refused = f
                .decide(
                    &mut store,
                    at(3),
                    RequestInput::Yaml("malformed: ["),
                    true,
                    pass,
                )
                .unwrap();
            let decision = &refused.value()["document"];
            assert_eq!(decision["refusal"], "policy_unreadable", "{kind}");
            assert_eq!(decision["policy_digest"], Value::Null, "{kind}");
            assert_eq!(decision["compiled_digest"], Value::Null, "{kind}");
        }
        fs::write(&path, original.to_string()).unwrap();
    }

    drop(store);
    let unsupported_fields = [
        #[cfg(not(feature = "l4"))]
        ("origins", json!(["person_started"])),
        #[cfg(not(feature = "l5"))]
        ("minimum_confidence", json!(0)),
        #[cfg(not(feature = "l6"))]
        ("positions", json!(["outside"])),
        #[cfg(all(feature = "l4", feature = "l5", feature = "l6"))]
        ("later_field", json!(true)),
    ];
    for (field, value) in unsupported_fields {
        let mut unsupported = grant.value().clone();
        unsupported[field] = value;
        let error = parse_document(&unsupported.to_string()).unwrap_err();
        assert_eq!(error.problem, crate::formats::Problem::Unsupported);
        assert_eq!(error.field, format!("/{field}"));
        fs::write(f.path(grant.value()), unsupported.to_string()).unwrap();
        let mut reopened = f.open().unwrap();
        let decision = f.request(&mut reopened, 4);
        assert_eq!(decision.value()["document"]["outcome"], "require_approval");
        assert!(decision.value()["document"]["policy_digest"].is_string());
        assert!(!f.members(&reopened, 4).contains(&hash(grant.value())));
        drop(reopened);
        fs::write(f.path(grant.value()), grant.value().to_string()).unwrap();
    }

    let mut store = f.open().unwrap();
    let mut request = f.request.value().clone();
    request["origin"] = json!("person_started");
    let rejected = f
        .decide(
            &mut store,
            at(5),
            RequestInput::Decoded(&request),
            false,
            None,
        )
        .unwrap();
    assert_eq!(rejected.value()["document"]["refusal"], "invalid_request");
}

#[cfg(not(feature = "l2"))]
#[test]
fn unsupported_l2_defaults_trigger_b6_before_request_and_pause() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let original = store.version(Kind::Defaults, "").unwrap().value().clone();
    let path = f.path(&original);
    for (field, value) in [
        (
            "after_human_reversal",
            json!({"hold_at": "A1", "for": "7d"}),
        ),
        (
            "locks",
            json!([{"id": "temporary", "highest": "A1", "expires": NOW}]),
        ),
    ] {
        let mut unsupported = original.clone();
        unsupported[field] = value;
        fs::write(&path, unsupported.to_string()).unwrap();
        let record = f
            .decide(
                &mut store,
                at(2),
                RequestInput::Yaml("malformed: ["),
                true,
                None,
            )
            .unwrap();
        assert_eq!(record.value()["document"]["refusal"], "policy_unreadable");
        assert_eq!(record.value()["document"]["policy_digest"], Value::Null);
    }
}

#[cfg(not(feature = "l11"))]
#[test]
fn disabled_l11_recovers_signed_history_and_refuses_unreadable_catalog() {
    let declarations: Vec<Value> =
        serde_yaml_ng::from_str(include_str!("../../later/l11/actions.yaml")).unwrap();
    assert_disabled_action_history(declarations);
}

#[cfg(not(feature = "l9"))]
#[test]
fn disabled_l9_recovers_signed_history_and_refuses_unreadable_catalog() {
    let declarations = include_str!("../../../examples/catalogs/dispositions.yaml")
        .split("\n---\n")
        .map(|source| decode_signing_draft(source).unwrap());
    assert_disabled_action_history(declarations);
}

#[cfg(any(not(feature = "l9"), not(feature = "l11")))]
fn assert_disabled_action_history(declarations: impl IntoIterator<Item = Value>) {
    let fixture = Fixture::new();
    let mut store = fixture.ready(1);
    let asked = fixture.request(&mut store, 0);
    let asking = text(&asked.value()["decision"]);
    let mut ids = Vec::new();

    for mut declaration in declarations {
        let now = at(1);
        declaration["signatures"] =
            json!([{"signer": OWNER, "signature": signature(&declaration, 1)}]);
        let error = Document::from_value(declaration.clone(), Kind::ActionType).unwrap_err();
        assert_eq!(error.problem, crate::formats::Problem::Unsupported);
        let document = Document::from_recorded(declaration, Kind::ActionType).unwrap();
        assert!(!document.supported_policy_fields());
        ids.push(text(&document.value()["id"]).to_owned());
        let change = store
            .state
            .activation(document.clone(), OWNER, &store.ledger_key, now)
            .unwrap();
        store.files.stage(change.activated_document()).unwrap();
        store
            .ledger
            .transition(
                Transition::Activated {
                    document: AuthenticatedDocument::from_store(&document),
                    statement: None,
                },
                now,
            )
            .unwrap();
        store.state.apply(change);
    }
    drop(store);

    let mut store = fixture.open().unwrap();
    for id in ids {
        assert!(store.version(Kind::ActionType, &id).is_some(), "{id}");
    }
    for pass in [None, Some(asking)] {
        let recorded = fixture
            .decide(
                &mut store,
                at(2),
                RequestInput::Yaml("malformed: ["),
                true,
                pass,
            )
            .unwrap();
        let decision = &recorded.value()["document"];
        assert_eq!(decision["refusal"], "policy_unreadable");
        assert_eq!(decision["policy_digest"], Value::Null);
        assert_eq!(decision["compiled_digest"], Value::Null);
        assert_eq!(
            decision["reasons"],
            json!(["the catalog could not be read"])
        );
    }
}

#[cfg(feature = "l6")]
#[test]
fn position_lock_witnesses_distinguish_unknown_unscoped_and_scoped() {
    use crate::authority::candidate::WitnessFinding;
    use crate::gate::conditions::Level;

    let f = Fixture::new();
    let mut store = f.ready(1);
    let class = sign(
        json!({
            "kind":"finding_class", "spec":"adf/0.1", "id":"intruder",
            "subject":["host"], "producers":[{"id": OWNER, "deterministic": false}],
            "position":"foothold", "replaces":null,
        }),
        &[(OWNER, 1)],
    );
    store
        .activate_version(&f.schema, &class, at(1), &[])
        .unwrap();
    let finding = json!({
        "kind":"finding", "spec":"adf/0.1", "id":"f-intruder", "class":"intruder",
        "subject":f.request.value()["target"], "assets":[], "property":null,
        "produced_by":OWNER, "sources":[], "observed":NOW,
        "evidence_ref":hash(&json!({"synthetic": "intruder"})),
    });
    let unscoped = document(&finding);
    let mut scoped = finding;
    scoped["scoped"] = json!(OWNER);
    let scoped = document(&scoped);
    let mut request = f.request.value().clone();
    request["findings"] = json!(["f-intruder"]);
    let request = document(&request);
    let unscoped = [WitnessFinding {
        document: &unscoped,
        authenticated_producer: OWNER,
    }];
    let scoped = [WitnessFinding {
        document: &scoped,
        authenticated_producer: OWNER,
    }];
    let seed = |id, findings| WitnessSeed {
        id,
        request: &request,
        estate: Some(&f.estate),
        findings,
        rechecks: &f.rechecks,
    };
    let seeds = [
        seed("scoped", &scoped),
        seed("unscoped", &unscoped),
        seed("unknown", &[]),
    ];

    let mut defaults = store.version(Kind::Defaults, "").unwrap().value().clone();
    defaults["replaces"] = hash(&defaults).into();
    defaults["locks"] = json!([{
        "id":"scoping", "positions":["foothold"], "action_types":[ACTION], "highest":"A1",
    }]);
    let defaults = sign(defaults, &[(OWNER, 1)]);
    assert!(matches!(
        store.activate_version(&f.schema, &defaults, at(2), &seeds[..1]),
        Err(StoreError::Candidate(_))
    ));
    let receipt = store
        .activate_version(&f.schema, &defaults, at(2), &seeds)
        .unwrap();
    let witnesses = receipt
        .checks
        .witnesses
        .iter()
        .filter(|witness| witness.rule_id == "lock:scoping")
        .collect::<Vec<_>>();
    assert_eq!(witnesses.len(), 3);
    assert_eq!(witnesses[0].seed, "scoped");
    assert!(witnesses[0].position.all_deepest_scoped());
    assert_eq!(
        witnesses[0].allowed_levels,
        [Level::A1, Level::A2, Level::A3]
    );
    assert_eq!(witnesses[1].seed, "unknown");
    assert_eq!(witnesses[1].position.position(), None);
    assert_eq!(witnesses[1].allowed_levels, [Level::A1]);
    assert_eq!(witnesses[2].seed, "unscoped");
    assert_eq!(witnesses[2].position.position(), Some("foothold"));
    assert_eq!(witnesses[2].allowed_levels, [Level::A1]);
}

#[test]
fn restricts_with_locks_protections_and_lower_limits_before_signed_changes() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let mut action = f.vector["catalog"][0].clone();
    action["replaces"] = hash(&action).into();
    action["changes_state"] = json!(true);
    action["rate_limit"] = json!(10);
    store
        .activate_version(&f.schema, &sign(action, &[(OWNER, 1)]), at(1), &f.seeds())
        .unwrap();
    let mut grant = grant("open", &[OWNER], 30);
    grant["highest_band"] = json!("high");
    grant["minimum_strength"] = json!("single");
    let signed = sign(grant, &[(OWNER, 1)]);
    store
        .submit_grant(&f.schema, &signed, None, at(1), &f.seeds())
        .unwrap();

    let raised = json!({"rate_limit":{"action_type":ACTION, "limit":11}});
    assert!(store.restrict("raises", raised, COMPONENT, at(2)).is_err());
    let lower = json!({"rate_limit":{"action_type":ACTION, "limit":2}});
    let rate = store.restrict("lower", lower, COMPONENT, at(2)).unwrap();
    let lock = store
        .restrict(
            "limit",
            json!({"lock":{"id":"strict","highest":"A1"}}),
            OWNER,
            at(2),
        )
        .unwrap();
    let protected = store
        .restrict(
            "protect",
            json!({"protected":"resource.criticality == 3"}),
            COMPONENT,
            at(2),
        )
        .unwrap();
    drop(store);
    let mut store = f.open().unwrap();
    let policy = store.compile(&f.schema, at(3)).unwrap();
    for stop in [&rate, &lock, &protected] {
        assert!(
            policy
                .member_hashes()
                .contains(&hash(&stop.value()["document"]))
        );
    }
    assert_eq!(
        policy.rate_limit("restriction:lower").unwrap().1,
        &BigUint::from(2u8)
    );
    assert_eq!(
        f.request(&mut store, 3).value()["document"]["autonomy"],
        "A1"
    );
    store
        .lift(&f.schema, &lift(&lock, 4, &[(OWNER, 1)]), at(4), &f.seeds())
        .unwrap();
    assert_eq!(
        f.request(&mut store, 4).value()["document"]["autonomy"],
        "A1"
    );
    store
        .lift(
            &f.schema,
            &lift(&protected, 5, &[(OWNER, 1)]),
            at(5),
            &f.seeds(),
        )
        .unwrap();
    assert_eq!(
        f.request(&mut store, 5).value()["document"]["autonomy"],
        "A3"
    );
}

#[test]
fn concurrent_submissions_create_one_binding_and_one_activation() {
    let f = Fixture::new();
    let store = Mutex::new(f.ready(2));
    assert_eq!(f.open().err().unwrap().kind(), io::ErrorKind::WouldBlock);
    let candidate = grant("race", &[OWNER, SECOND], 30);
    let mut alternative = candidate.clone();
    alternative["level"] = json!("A2");
    let variants = [candidate, alternative];
    let barrier = Barrier::new(4);
    thread::scope(|scope| {
        let tasks = [0, 0, 1, 1]
            .into_iter()
            .enumerate()
            .map(|(index, variant)| {
                let barrier = &barrier;
                let store = &store;
                let schema = &f.schema;
                let candidate = variants[variant].clone();
                scope.spawn(move || {
                    let signer = if index % 2 == 0 {
                        (OWNER, 1)
                    } else {
                        (SECOND, 2)
                    };
                    let signed = sign(candidate, &[signer]);
                    barrier.wait();
                    store
                        .lock()
                        .unwrap()
                        .submit_grant(schema, &signed, None, at(1), &[])
                })
            })
            .collect::<Vec<_>>();
        let results: Vec<_> = tasks.into_iter().map(|task| task.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(GrantSubmission::Activated(_))))
                .count(),
            1
        );
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 2);
    });
    drop(store);
    let store = f.open().unwrap();
    assert_eq!(
        store.grant_status("race", at(2)).unwrap(),
        Some(GrantStatus::Active)
    );
    assert_eq!(
        store
            .records()
            .iter()
            .filter(|record| record.value()["document"]["id"] == "race")
            .count(),
        1
    );
}

#[test]
fn staged_documents_and_proposed_bindings_recover_after_a_failed_ledger_append() {
    let f = Fixture::new();
    let mut store = f.ready(1);
    let before = f.members(&store, 1);
    let grant = sign(grant("crash", &[OWNER], 30), &[(OWNER, 1)]);
    let blocked = f.root.path().join("evidence/.pending");
    fs::write(&blocked, "simulate a write interruption before commit").unwrap();
    assert!(
        store
            .submit_grant(&f.schema, &grant, None, at(1), &[])
            .is_err()
    );
    assert!(f.path(grant.value()).is_file());
    assert_eq!(f.members(&store, 1), before);
    assert_eq!(
        store.grant_status("crash", at(1)).unwrap(),
        Some(GrantStatus::Proposed)
    );
    drop(store);

    let mut store = f.open().unwrap();
    assert!(!blocked.exists());
    assert_eq!(f.members(&store, 2), before);
    assert_eq!(
        store.grant_status("crash", at(2)).unwrap(),
        Some(GrantStatus::Proposed)
    );
    store
        .submit_grant(&f.schema, &grant, None, at(2), &[])
        .unwrap();
    drop(store);

    let mut store = f.open().unwrap();
    assert_eq!(
        store.grant_status("crash", at(3)).unwrap(),
        Some(GrantStatus::Active)
    );
    assert_eq!(
        f.request(&mut store, 3).value()["document"]["autonomy"],
        "A3"
    );

    // As in the ledger's append tests, a published record may survive an
    // ambiguous directory sync. The writer cannot decide until reopened.
    store.ledger.fail_directory_sync();
    assert!(
        store
            .restrict(
                "committed-stop",
                json!({"grant":"crash", "effect":"revoke"}),
                OWNER,
                at(4)
            )
            .is_err()
    );
    assert!(
        f.decide(
            &mut store,
            at(4),
            RequestInput::Decoded(f.request.value()),
            false,
            None
        )
        .is_err()
    );
    drop(store);
    let mut store = f.open().unwrap();
    assert_eq!(
        store.grant_status("crash", at(5)).unwrap(),
        Some(GrantStatus::Revoked)
    );
    assert_eq!(
        f.request(&mut store, 5).value()["document"]["autonomy"],
        "A1"
    );
}

#[cfg(feature = "l9")]
mod dispositions;
