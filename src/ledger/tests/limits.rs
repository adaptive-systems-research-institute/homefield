use super::*;

#[test]
fn live_decisions_see_the_previous_allow_before_execution() {
    let f = Fixture::new();
    let dir = directory();
    let signers = signers();
    let policy = f.policy::<false>(&signers, false, now());
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let request = &f.input["request"];
    let first = f.decide(&mut ledger, f.input(&policy, request));
    assert_eq!(first.value()["document"]["outcome"], "allow");
    let second = f.decide(&mut ledger, f.input(&policy, request));
    assert!(
        second.value()["document"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!(
                "the hourly count for block_ip was 1 before this decision"
            ))
    );
}

#[test]
fn accounting_survives_restart_and_uses_the_exclusive_hour_boundary() {
    let f = Fixture::new();
    let dir = directory();
    let signers = signers();
    let policy = f.policy::<false>(&signers, false, now());
    let request = &f.input["request"];
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let first = f.decide(&mut ledger, f.input(&policy, request));
    let second = f.decide(&mut ledger, f.input(&policy, request));
    assert_ne!(decision_hash(&first), decision_hash(&second));
    assert_eq!(
        ledger.history.hourly_count("block_ip", now(), None),
        Some(2)
    );

    let occurred = now() + TimeDelta::seconds(1);
    let reconcile = occurred + TimeDelta::seconds(30);
    ledger
        .record_execution(
            decision_hash(&first),
            &ATTRIBUTION,
            execution(occurred),
            reconcile,
        )
        .unwrap();
    assert_eq!(
        ledger.history.hourly_count("block_ip", reconcile, None),
        Some(2)
    );
    drop(ledger);
    let ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    assert_eq!(
        ledger
            .history
            .hourly_count("block_ip", now() + TimeDelta::minutes(5), None),
        Some(1)
    );
    assert_eq!(
        ledger
            .history
            .hourly_count("block_ip", occurred + TimeDelta::seconds(3599), None),
        Some(1)
    );
    assert_eq!(
        ledger
            .history
            .hourly_count("block_ip", occurred + TimeDelta::hours(1), None),
        Some(0)
    );
}

#[test]
fn pause_discards_pending_allows_but_the_lease_end_never_takes_a_slot() {
    let f = Fixture::new();
    let dir = directory();
    let signers = signers();
    let policy = f.policy::<false>(&signers, false, now());
    let request = &f.input["request"];
    let mut ledger = Ledger::open(dir.path(), &signers, key(2)).unwrap();
    let carried = f.decide(&mut ledger, f.input(&policy, request));
    let pending = f.decide(&mut ledger, f.input(&policy, request));
    let allow = decision_hash(&carried);
    ledger
        .record_execution(allow, &ATTRIBUTION, execution(now()), now())
        .unwrap();
    let stop = document(&json!({
        "kind": "restriction", "spec": "adf/0.1", "id": "hold",
        "restricts": {"pause_switch": true}, "set_by": "component:verifier", "set": NOW
    }));
    ledger
        .transition(Transition::Restricted(&stop), now())
        .unwrap();
    assert_eq!(
        ledger.history.hourly_count("block_ip", now(), None),
        Some(1)
    );
    assert!(
        ledger
            .history
            .pending_allow(decision_hash(&pending), now())
            .is_err()
    );
    let values = serde_json::Map::from_iter([("blocked".into(), json!(true))]);
    let lease_end = now() + TimeDelta::minutes(10);
    ledger
        .transition(
            Transition::Ended {
                allow,
                values_set: &values,
                observed: Some(&values),
                undo: Some(APPLIED),
            },
            lease_end,
        )
        .unwrap();
    assert_eq!(
        ledger.history.hourly_count("block_ip", lease_end, None),
        Some(1)
    );
    assert_eq!(
        ledger.history.hourly_count("unblock_ip", lease_end, None),
        Some(0)
    );
}
