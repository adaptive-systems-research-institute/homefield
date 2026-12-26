use std::{
    sync::{Barrier, Mutex},
    thread,
};

use homefield::{
    authority::{candidate::WitnessSeed, store::PolicyRequest},
    ledger::{Execution, ExecutionRecheck, Outcome, ResultKind, Verification},
};

use super::*;

fn store(fixture: &Fixture) -> AuthorityStore {
    let public =
        LedgerKey::from_openssh(&fs::read_to_string(fixture.root.join("ledger.pub")).unwrap())
            .unwrap();
    AuthorityStore::open(
        &fixture.root,
        "person:owner",
        ["component:local-owner-cli".into()],
        &public,
        ssh_key::PrivateKey::read_openssh_file(fixture.root.join("ledger")).unwrap(),
    )
    .unwrap()
}

fn restrict(store: &mut AuthorityStore, limit: u64, at: DateTime<Utc>) -> Document {
    store
        .restrict(
            &format!("rate-{limit}"),
            json!({"rate_limit": {"action_type": "inspect_service", "limit": limit}}),
            "component:local-owner-cli",
            at,
        )
        .unwrap()
}

fn execution(at: DateTime<Utc>) -> Execution {
    Execution {
        before: serde_json::Map::new(),
        after: serde_json::Map::new(),
        undo: None,
        outcome: Outcome {
            result: ResultKind::Applied,
            verification: Verification::Unverifiable,
        },
        carried_out_at: at,
    }
}

fn hash_of(record: &Document) -> &str {
    record.value()["decision"].as_str().unwrap()
}

fn count(record: &Document, count: u64) {
    assert!(
        record.value()["document"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!(format!(
                "the hourly count for inspect_service was {count} before this decision"
            ))),
        "{:?}",
        record.value()["document"],
    );
}

#[test]
fn parallel_targets_and_same_second_approvals_share_the_estate_count() {
    for executed_approvals in [1, 2] {
        let f = Fixture::new();
        let request = install_limited_action(&f);
        let startup = f.records().last().unwrap()["recorded"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap();
        let time = |seconds| startup + Duration::seconds(seconds);
        let (_, snapshot) = EstateStore::open(f.root.join("estate"))
            .unwrap()
            .snapshot_at(startup)
            .unwrap()
            .unwrap();
        let schema = fact_schema().unwrap();
        let rechecks = BTreeMap::new();
        let runtime = || RuntimeSnapshot {
            pause: Some(false),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: &rechecks,
        };
        let harness: Harness = serde_json::from_value(harness(1)).unwrap();
        let attribution = harness.attribution(Cost {
            tokens: 0,
            seconds: 0,
        });
        let decide = |authority: &mut AuthorityStore, request, now, asking| {
            authority
                .decide(
                    &schema,
                    PolicyRequest {
                        now,
                        request: RequestInput::Decoded(request),
                        runtime: runtime(),
                        asking,
                    },
                    &attribution,
                    || Ok(Some(&snapshot)),
                    |_| None,
                )
                .unwrap()
        };
        let recheck = |authority: &mut AuthorityStore, hash, now| {
            authority
                .recheck_allow(
                    &schema,
                    hash,
                    ExecutionRecheck {
                        now,
                        runtime: runtime(),
                    },
                    &attribution,
                    || Ok(Some(&snapshot)),
                    |_| None,
                )
                .unwrap()
        };
        let request_doc = parsed(&request);
        let lift = |authority: &mut AuthorityStore, restriction: &Document, now: DateTime<Utc>| {
            let draft = f.draft_file(
                "lift-tightening.json",
                json!({
                    "kind": "lift", "spec": "adf/0.1",
                    "lifts": document_hash(&restriction.value()["document"]).unwrap(),
                    "signed": now.to_rfc3339_opts(SecondsFormat::Secs, true),
                    "signatures": [],
                }),
            );
            let signed = f.sign(&f.owner, "person:owner", &draft);
            authority
                .lift(
                    &schema,
                    &parsed(&documents(&signed)),
                    now,
                    &[WitnessSeed {
                        id: "inspect-service",
                        request: &request_doc,
                        estate: Some(&snapshot),
                        findings: &[],
                        rechecks: &rechecks,
                    }],
                )
                .unwrap();
        };

        let mut authority = store(&f);
        let boundary = restrict(&mut authority, 1, startup);
        let shared = Mutex::new(authority);
        let ready = Barrier::new(2);
        let mut other = request.clone();
        other["target"] = "service:management".into();
        let (first, second) = thread::scope(|scope| {
            let peer = scope.spawn(|| {
                ready.wait();
                decide(&mut shared.lock().unwrap(), &other, time(1), None)
            });
            ready.wait();
            let first = decide(&mut shared.lock().unwrap(), &request, time(1), None);
            (first, peer.join().unwrap())
        });
        let (allowed, asked) = if first.value()["document"]["outcome"] == "allow" {
            (&first, &second)
        } else {
            (&second, &first)
        };
        assert_eq!(allowed.value()["document"]["outcome"], "allow");
        assert_eq!(asked.value()["document"]["outcome"], "require_approval");
        count(asked, 1);
        let mut authority = shared.into_inner().unwrap();
        assert!(recheck(&mut authority, hash_of(allowed), time(1)));

        // A backwards clock makes the live count unreadable for this type.
        let unreadable = decide(&mut authority, &request, startup, None);
        assert_eq!(
            unreadable.value()["document"]["outcome"],
            "require_approval"
        );
        assert_eq!(
            unreadable.value()["document"]["errors"],
            json!([
                {"input":"rate_limit_count", "error":"unreadable"}
            ])
        );
        authority
            .record_execution(hash_of(allowed), &attribution, execution(time(2)), time(2))
            .unwrap();
        drop(authority);
        let mut authority = store(&f);
        let notices = authority.rate_notices("person:owner");
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0]["id"], hash_of(asked));
        assert_eq!(notices[1]["id"], hash_of(&unreadable));
        assert_eq!(notices[1]["count"], "unreadable");
        assert!(authority.rate_notices("person:other").is_empty());

        let asks = [
            decide(&mut authority, &request, time(3), None),
            decide(&mut authority, &request, time(3), None),
        ];
        assert_ne!(hash_of(&asks[0]), hash_of(&asks[1]));
        assert_ne!(
            asks[0].value()["document"]["id"],
            asks[1].value()["document"]["id"]
        );
        let mut allows = Vec::new();
        for (index, asking) in asks.iter().enumerate() {
            count(asking, 1);
            let draft = f.draft_file(
                &format!("rate-vote-{index}.json"),
                json!({
                    "kind": "approval", "spec": "adf/0.1", "decision": hash_of(asking),
                    "request_hash": asking.value()["document"]["request_hash"],
                    "approver": "person:owner", "answer": "approve",
                    "decided": time(4).to_rfc3339_opts(SecondsFormat::Secs, true),
                }),
            );
            let signed = f.sign(&f.owner, "person:owner", &draft);
            let answer = parsed(&documents(&signed));
            authority.answer(&answer, time(4)).unwrap();
            let allow = decide(&mut authority, &request, time(4), Some(hash_of(asking)));
            assert_eq!(allow.value()["document"]["autonomy"], "A1");
            assert_eq!(allow.value()["document"]["outcome"], "allow");
            assert_eq!(
                allow.value()["document"]["approvals"],
                json!([document_hash(answer.value()).unwrap()])
            );
            allows.push(allow);
        }
        assert_ne!(hash_of(&allows[0]), hash_of(&allows[1]));
        assert_eq!(
            allows[0].value()["document"]["request_hash"],
            allows[1].value()["document"]["request_hash"]
        );
        for allow in allows.iter().take(executed_approvals) {
            let hash = hash_of(allow);
            assert!(recheck(&mut authority, hash, time(5)));
            authority
                .record_execution(hash, &attribution, execution(time(5)), time(5))
                .unwrap();
            assert!(
                authority
                    .record_execution(hash, &attribution, execution(time(5)), time(5))
                    .is_err()
            );
        }
        let after_expiry = decide(&mut authority, &request, time(304), None);
        count(&after_expiry, 1 + executed_approvals as u64);

        // Preserve the normal notice CLI entry point across process restart.
        let notices = authority.rate_notices("person:owner");
        drop(authority);
        assert_eq!(
            value(f.use_install("approval-notices", &[OsStr::new("person:owner")])),
            json!(notices)
        );
        let mut authority = store(&f);
        let original = decide(&mut authority, &request, time(3700), None);
        count(&original, 0);
        assert_eq!(original.value()["document"]["outcome"], "allow");
        let tightening = restrict(&mut authority, 0, time(3701));
        assert!(!recheck(&mut authority, hash_of(&original), time(3701)));
        let refusal = authority.records().last().unwrap();
        assert_eq!(refusal.value()["document"]["outcome"], "refuse");
        assert!(refusal.value()["document"]["approval"].is_null());
        let recheck_hash = hash_of(refusal).to_owned();
        lift(&mut authority, &tightening, time(3702));
        drop(authority);
        let mut authority = store(&f);
        let notices = authority.rate_notices("person:owner");
        let notice = notices.last().unwrap();
        assert_eq!(notice["id"], recheck_hash);
        assert_eq!(notice["count"], "reached");
        assert_eq!(notice["approvers"], json!(["person:owner"]));
        let fresh = decide(&mut authority, &request, time(3703), None);
        count(&fresh, 0);
        assert_eq!(fresh.value()["document"]["outcome"], "allow");

        lift(&mut authority, &boundary, time(3704));
        let later = decide(&mut authority, &request, time(3705), None);
        authority
            .record_execution(
                hash_of(&later),
                &attribution,
                execution(time(3705)),
                time(3705),
            )
            .unwrap();
        assert!(!recheck(&mut authority, hash_of(&fresh), time(3704)));
        let refusal = authority.records().last().unwrap();
        assert_eq!(refusal.value()["document"]["outcome"], "refuse");
        assert!(refusal.value()["document"]["approval"].is_null());
        assert_eq!(
            refusal.value()["document"]["errors"],
            json!([
                {"input": "rate_limit_count", "error": "unreadable"}
            ])
        );
        let recheck_hash = hash_of(refusal).to_owned();
        drop(authority);
        let notices = value(f.use_install("approval-notices", &[OsStr::new("person:owner")]));
        let notice = notices.as_array().unwrap().last().unwrap();
        assert_eq!(notice["id"], recheck_hash);
        assert_eq!(notice["count"], "unreadable");
        assert_eq!(notice["approvers"], json!(["person:owner"]));
    }
}
