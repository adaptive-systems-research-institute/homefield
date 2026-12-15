use std::path::PathBuf;

use super::*;

fn file(dir: &Path, sequence: u64) -> PathBuf {
    dir.join(format!("{sequence:020}.json"))
}

pub(super) fn assert_exact_copy(local: &Path, copy: &Path, count: usize) {
    for sequence in 1..=count as u64 {
        assert_eq!(
            fs::read(file(local, sequence)).unwrap(),
            fs::read(file(copy, sequence)).unwrap()
        );
    }
    assert!(!file(copy, count as u64 + 1).exists());
}

#[test]
fn distinguishes_interior_damage_missing_suffix_and_unanchored_history() {
    let local = directory();
    let copy = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let mut ledger = Ledger::open(local.path(), &signers, key(2)).unwrap();
    let records: Vec<_> = (0..3)
        .map(|_| {
            fixture.decide(
                &mut ledger,
                fixture.input(&policy, &fixture.input["request"]),
            )
        })
        .collect();
    drop(ledger);
    let head = document_hash(records.last().unwrap().value()).unwrap();
    let verify = |checkpoint| verify_ledger(local.path(), &signers, checkpoint);
    assert_eq!(
        verify(Checkpoint::Hash(&head)).unwrap().comparison,
        HeadComparison::Match
    );
    for (index, record) in records.iter().enumerate() {
        let path = file(local.path(), index as u64 + 1);
        fs::copy(&path, file(copy.path(), index as u64 + 1)).unwrap();
        let mut corrupt = record.value().clone();
        corrupt["cost"]["seconds"] = 123.into();
        fs::write(&path, corrupt.to_string()).unwrap();
        assert!(
            verify(Checkpoint::None)
                .unwrap_err()
                .to_string()
                .contains("signature")
        );
        fs::write(&path, record.value().to_string()).unwrap();
    }

    fs::write(file(local.path(), 2), records[2].value().to_string()).unwrap();
    fs::write(file(local.path(), 3), records[1].value().to_string()).unwrap();
    assert!(verify(Checkpoint::Hash(&head)).is_err());
    fs::remove_file(file(local.path(), 2)).unwrap();
    assert!(
        verify(Checkpoint::None)
            .unwrap_err()
            .to_string()
            .contains("sequence gap")
    );
    fs::copy(file(copy.path(), 2), file(local.path(), 2)).unwrap();
    fs::copy(file(copy.path(), 3), file(local.path(), 3)).unwrap();

    let mut branches = records[1..].iter().map(|record| record.value().clone());
    let mut second = branches.next().unwrap();
    let mut third = branches.next().unwrap();
    assert_eq!(second["recorded"], third["recorded"]);
    std::mem::swap(&mut second["previous"], &mut third["previous"]);
    for modified in [&mut second, &mut third] {
        modified["signature"] = signature(&key(2), modified);
    }
    fs::write(file(local.path(), 2), second.to_string()).unwrap();
    fs::write(file(local.path(), 3), third.to_string()).unwrap();
    assert!(
        verify(Checkpoint::None)
            .unwrap_err()
            .to_string()
            .contains("previous hash")
    );
    fs::copy(file(copy.path(), 2), file(local.path(), 2)).unwrap();
    fs::copy(file(copy.path(), 3), file(local.path(), 3)).unwrap();

    for sequence in (1..=3).rev() {
        let checkpoint = document_hash(records[sequence as usize - 1].value()).unwrap();
        fs::remove_file(file(local.path(), sequence)).unwrap();
        let unanchored = verify(Checkpoint::None).unwrap();
        assert_eq!(unanchored.records, sequence as usize - 1);
        assert_eq!(unanchored.comparison, HeadComparison::Unanchored);
        assert_eq!(
            verify_ledger(local.path(), &signers, Checkpoint::Hash(&checkpoint))
                .unwrap()
                .comparison,
            HeadComparison::HashAbsent
        );
        assert_eq!(
            verify(Checkpoint::Copy(copy.path())).unwrap().comparison,
            HeadComparison::LocalBehind { records: 3 }
        );
    }
}

#[test]
fn retries_and_recovers_exact_records_after_copy_outages() {
    let dir = directory();
    let local = dir.path().join("local");
    let destination = dir.path().canonicalize().unwrap().join("destination");
    let offline = dir.path().join("offline");
    fs::create_dir(&local).unwrap();
    fs::create_dir(&destination).unwrap();
    let owner = sign(
        &key(1),
        json!({
            "kind": "signers", "spec": "adf/0.1", "replaces": null,
            "people": [{"id": OWNER, "key": key(1).public_key().to_openssh().unwrap(), "signs": ["rules", "approvals"]}]
        }),
    );
    let signers = SignerList::verify_first(&owner, OWNER, &public_key(2)).unwrap();
    let fixture = Fixture::new();
    let defaults = copy_defaults(&fixture, &destination);
    let defaults = signers.authenticate_rules(&defaults, None).unwrap();
    let policy = fixture.policy::<false>(&signers, false, now());
    let open = || Ledger::open_with_defaults(&local, &signers, key(2), defaults).unwrap();
    let mut ledger = Ledger::open(&local, &signers, key(2)).unwrap();
    let decide = |ledger: &mut Ledger<'_>| {
        fixture.decide(ledger, fixture.input(&policy, &fixture.input["request"]));
    };
    decide(&mut ledger);
    assert!(ledger.copy_status().is_none());
    ledger
        .transition(
            Transition::Activated {
                document: defaults,
                statement: None,
            },
            now(),
        )
        .unwrap();
    assert_exact_copy(&local, &destination, 2);

    fs::rename(&destination, &offline).unwrap();
    decide(&mut ledger);
    let pending = ledger.copy_status().unwrap();
    assert_eq!((pending.delivered, pending.pending), (2, 1));
    assert!(pending.error.is_some());
    drop(ledger);
    assert!(verify_ledger(&local, &signers, Checkpoint::Copy(&destination)).is_err());
    assert_eq!(
        verify_ledger(&local, &signers, Checkpoint::Copy(&offline))
            .unwrap()
            .comparison,
        HeadComparison::CheckpointBehind { records: 2 }
    );

    let mut ledger = open();
    assert!(ledger.copy_status().unwrap().error.is_some());
    fs::rename(&offline, &destination).unwrap();
    assert_eq!(
        ledger.retry_record_copies().unwrap(),
        CopyStatus {
            delivered: 3,
            pending: 0,
            error: None
        }
    );
    assert_exact_copy(&local, &destination, 3);

    // An interruption can leave a pending file after the receiver published
    // the complete entry. Restart must accept it once and recover the tail.
    fs::hard_link(file(&destination, 3), destination.join(".pending")).unwrap();
    decide(&mut ledger);
    assert_eq!(ledger.copy_status().unwrap().pending, 1);
    assert!(ledger.copy_status().unwrap().error.is_some());
    drop(ledger);
    let ledger = open();
    assert_eq!(
        ledger.copy_status().unwrap(),
        CopyStatus {
            delivered: 4,
            pending: 0,
            error: None
        }
    );
    drop(ledger);
    assert_exact_copy(&local, &destination, 4);
    assert_eq!(
        verify_ledger(&local, &signers, Checkpoint::Copy(&destination))
            .unwrap()
            .comparison,
        HeadComparison::Match
    );
}

#[test]
fn rejects_aliases_and_never_overwrites_an_independent_copy() {
    let local = directory();
    let independent = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let open = |path: &Path| {
        let defaults = copy_defaults(&fixture, path);
        Ledger::open_with_defaults(
            local.path(),
            &signers,
            key(2),
            signers.authenticate_rules(&defaults, None).unwrap(),
        )
    };
    assert!(open(&local.path().canonicalize().unwrap()).is_err());
    #[cfg(unix)]
    {
        let other = directory();
        let alias = other.path().canonicalize().unwrap().join("alias");
        std::os::unix::fs::symlink(local.path().canonicalize().unwrap(), &alias).unwrap();
        assert!(open(&alias).is_err());
    }
    let mut ledger = open(&independent.path().canonicalize().unwrap()).unwrap();
    fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    drop(ledger);
    let original = fs::read(file(independent.path(), 1)).unwrap();
    fs::remove_file(file(local.path(), 1)).unwrap();
    let ledger = open(&independent.path().canonicalize().unwrap()).unwrap();
    assert!(ledger.copy_status().unwrap().error.is_some());
    drop(ledger);
    assert_eq!(fs::read(file(independent.path(), 1)).unwrap(), original);

    let mut ledger = Ledger::open(local.path(), &signers, key(2)).unwrap();
    let mut request = fixture.input["request"].clone();
    request["requested_by"] = "agent:other".into();
    fixture.decide(&mut ledger, fixture.input(&policy, &request));
    drop(ledger);
    assert_eq!(
        verify_ledger(local.path(), &signers, Checkpoint::Copy(independent.path()))
            .unwrap()
            .comparison,
        HeadComparison::Diverged
    );
}

#[test]
fn checks_human_approval_even_if_the_outer_record_has_a_valid_signature() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, true, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let request = &fixture.input["request"];
    let first_ask = fixture.decide(&mut ledger, fixture.input(&policy, request));
    let second_ask = fixture.decide(&mut ledger, fixture.input(&policy, request));
    let answer = answer(&first_ask, "approve");
    let record = ledger
        .transition(Transition::Answer(&answer), now())
        .unwrap()
        .into_value();
    drop(ledger);
    let verify = || verify_ledger(dir.path(), &signers, Checkpoint::None);
    assert_eq!(verify().unwrap().records, 3);

    let mut wrong_link = record.clone();
    wrong_link["decision"] = decision_hash(&second_ask).into();
    wrong_link["signature"] = signature(&key(2), &wrong_link);
    fs::write(file(dir.path(), 3), wrong_link.to_string()).unwrap();
    assert!(
        verify()
            .unwrap_err()
            .to_string()
            .contains("answer does not bind")
    );

    let mut wrong_key = record;
    wrong_key["document"]["signature"] = signature(&key(3), answer.value());
    wrong_key["signature"] = signature(&key(2), &wrong_key);
    fs::write(file(dir.path(), 3), wrong_key.to_string()).unwrap();
    assert!(
        verify()
            .unwrap_err()
            .to_string()
            .contains("signature did not verify")
    );
}

#[test]
fn binds_the_embedded_request_and_requester_without_an_external_document() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let decision = fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    let record = decision.value();
    let embedded = &record["document"];
    assert!(record["previous"].is_null());
    assert_eq!(
        embedded["request_hash"],
        request_hash(&fixture.input["request"]).unwrap()
    );
    assert_eq!(
        embedded["requested_by"],
        fixture.input["request"]["requested_by"]
    );
    assert!(embedded.get("requested").is_none());
    assert!(record.get("request").is_none());
    drop(ledger);
    let verify = || verify_ledger(dir.path(), &signers, Checkpoint::None);
    assert_eq!(verify().unwrap().records, 1);
    for (field, value) in [
        ("action_type", json!("unblock_ip")),
        ("target", json!("ip_address:192.0.2.10")),
        ("arguments", json!({"changed": "host:other"})),
        ("findings", json!(["other-finding"])),
        ("requested_by", json!("agent:other")),
    ] {
        let mut changed = record.clone();
        changed["document"][field] = value;
        if field != "requested_by" {
            changed["decision"] = document_hash(&changed["document"]).unwrap().into();
        }
        changed["signature"] = signature(&key(2), &changed);
        fs::write(file(dir.path(), 1), changed.to_string()).unwrap();
        let error = verify().unwrap_err().to_string();
        assert!(
            error.contains(if field == "requested_by" {
                "decision hash"
            } else {
                "embedded request"
            }),
            "{field}: {error}"
        );
    }

    let mut invalid_genesis = record.clone();
    invalid_genesis["previous"] = document_hash(record).unwrap().into();
    invalid_genesis["signature"] = signature(&key(2), &invalid_genesis);
    fs::write(file(dir.path(), 1), invalid_genesis.to_string()).unwrap();
    assert!(verify().unwrap_err().to_string().contains("previous hash"));
}

#[test]
fn verifies_ended_left_payload_without_inference_about_remaining_effect() {
    let dir = directory();
    let signers = signers();
    let fixture = Fixture::new();
    let policy = fixture.policy::<false>(&signers, false, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let allowed = fixture.decide(
        &mut ledger,
        fixture.input(&policy, &fixture.input["request"]),
    );
    let allow = decision_hash(&allowed);
    let mut execution = execution(now());
    execution.before.insert("note".into(), json!("before"));
    execution.after.insert("note".into(), json!("after"));
    let mut values_set = execution.after.clone();
    values_set.remove("unchanged");
    let carried = ledger
        .record_execution(allow, &ATTRIBUTION, execution, now())
        .unwrap();
    let mut observed = values_set.clone();
    observed["note"] = json!("edited");
    assert_eq!(observed["blocked"], true);
    let ended = ledger
        .transition(
            Transition::Ended {
                allow,
                values_set: &values_set,
                observed: Some(&observed),
                undo: None,
            },
            time(&carried.value()["lease_until"]).unwrap(),
        )
        .unwrap();
    drop(ledger);

    let pinned: Value = serde_yaml_ng::from_str(
        &fs::read_to_string(".adf-spec/spec/conformance/hashes.yaml").unwrap(),
    )
    .unwrap();
    let pinned = pinned["answers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|answer| answer["name"] == "evidence-ended-left")
        .unwrap();
    let record = ended.value();
    let expected_fields = pinned["input"].as_object().unwrap();
    let actual_fields = record.as_object().unwrap();
    assert_eq!(actual_fields.len(), expected_fields.len());
    assert!(
        actual_fields
            .keys()
            .all(|field| expected_fields.contains_key(field))
    );
    for field in ["kind", "spec", "event", "result", "verified"] {
        assert_eq!(record[field], pinned["input"][field]);
    }
    let verify = || verify_ledger(dir.path(), &signers, Checkpoint::None);
    assert_eq!(verify().unwrap().records, 3);
    for (field, value) in [
        ("verified", json!(false)),
        ("verified", json!("unverifiable")),
        ("undo", Value::Null),
    ] {
        let mut illegal = record.clone();
        illegal[field] = value;
        illegal["signature"] = signature(&key(2), &illegal);
        fs::write(file(dir.path(), 3), illegal.to_string()).unwrap();
        assert!(verify().unwrap_err().to_string().contains(field));
    }
}
