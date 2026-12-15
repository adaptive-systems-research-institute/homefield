use std::{collections::BTreeSet, io::ErrorKind};

use chrono::{DateTime, Utc};
use homefield::{
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{decode_signing_draft, parse_document},
    gate::{
        conditions::{ConditionUse, ConditionValue, Level},
        facts::FactSchema,
    },
};
use serde_json::{Value, json};

use super::{Replay, check_refusal, id, inputs};

const FIXTURE: &str = include_str!("../fixtures/estate/versioned.yaml");
const START: &str = "2026-12-12T13:00:00Z";
const FRESH: &str = "2026-12-12T13:10:00Z";
const AFTER_EXPIRY: &str = "2026-12-12T13:10:01Z";
const REFRESHED: &str = "2026-12-12T13:15:00Z";
const GATEWAY: &str = "gateway:partner-billing";
const PARTNER_IP: &str = "ip_address:198.51.100.7";
const HOST: &str = "host:ws-0412";

fn time(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn store() -> (tempfile::TempDir, EstateStore) {
    let directory = tempfile::tempdir().unwrap();
    let store = EstateStore::open(directory.path()).unwrap();
    (directory, store)
}

fn asset<'a>(observation: &'a mut Value, id: &str) -> &'a mut Value {
    observation["assets"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|record| record["id"] == id)
        .unwrap()
}

fn reach(map: &Snapshot, at: &str) -> Value {
    let mut input = inputs("block-registered-partner-address-unprotected");
    input.state.now = at.into();
    input.request["arguments"]["where"] = json!("gateway:vpn");
    Replay::new(&input)
        .with_estate(map)
        .run::<false>(id(0), None)["computed"]["reach"]
        .clone()
}

#[test]
fn imports_out_of_order_and_replays_revisions_across_edge_changes_and_expiry() {
    let (directory, store) = store();
    let mut revision = decode_signing_draft(FIXTURE).unwrap();
    revision["observed"] = json!(REFRESHED);
    asset(&mut revision, GATEWAY)["dependents"] = json!([]);
    asset(&mut revision, "service:billing")["depends_on"] = json!([GATEWAY]);
    let second = store.import(&revision.to_string()).unwrap();
    let first = store.import(FIXTURE).unwrap();
    assert_eq!(first, time(START));
    assert_eq!(second, time(REFRESHED));
    assert!(
        store
            .snapshot_at(time("2026-12-12T12:59:59Z"))
            .unwrap()
            .is_none()
    );
    assert_eq!(store.import(FIXTURE).unwrap(), first);

    // Reopen from disk. The only dependent is billing, which has unknown
    // criticality. Both edge declarations must produce the same reach.
    let store = EstateStore::open(directory.path()).unwrap();
    let (key, old) = store.snapshot_at(time(FRESH)).unwrap().unwrap();
    assert_eq!(key, first);
    let (key, reverse) = store.snapshot_at(time(REFRESHED)).unwrap().unwrap();
    assert_eq!(key, second);
    assert_eq!(
        reach(&old, FRESH),
        json!({"count": 2, "highest_criticality": 3})
    );
    assert_eq!(reach(&reverse, REFRESHED), reach(&old, FRESH));
    for map in [&old, &reverse] {
        assert_eq!(
            map.dependency_ids("service:billing").collect::<Vec<_>>(),
            [GATEWAY]
        );
        assert_eq!(
            map.dependent_ids(GATEWAY).collect::<Vec<_>>(),
            ["service:billing"]
        );
        assert_eq!(
            map.asset(GATEWAY, time(REFRESHED))
                .unwrap()
                .dependent_count(),
            Some(1)
        );
    }

    let expired = "2026-12-12T13:30:01Z";
    assert_eq!(reach(&reverse, expired)["count"], "unknown");
    assert_eq!(
        reverse
            .asset(GATEWAY, time(expired))
            .unwrap()
            .dependent_count(),
        None
    );

    revision["observed"] = json!(expired);
    asset(&mut revision, "service:billing")["depends_on"] = json!([]);
    let third = store.import(&revision.to_string()).unwrap();
    let map = store.snapshot(third).unwrap().unwrap();
    assert_eq!(
        map.asset(GATEWAY, third).unwrap().dependent_count(),
        Some(0)
    );
    assert_eq!(
        reach(&map, expired),
        json!({"count": 1, "highest_criticality": 2})
    );
    assert_eq!(
        reach(&store.snapshot(first).unwrap().unwrap(), FRESH),
        reach(&old, FRESH)
    );

    revision["observed"] = json!(START);
    assert_eq!(
        store.import(&revision.to_string()).unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        reach(&store.snapshot(first).unwrap().unwrap(), FRESH)["count"],
        2
    );
}

#[test]
fn concurrent_imports_publish_one_immutable_revision() {
    let (_directory, store) = store();
    let mut alternate = decode_signing_draft(FIXTURE).unwrap();
    asset(&mut alternate, GATEWAY)["dependents"] = json!([]);
    let alternate = alternate.to_string();
    let barrier = std::sync::Barrier::new(2);
    let (original, changed) = std::thread::scope(|scope| {
        let original = scope.spawn(|| {
            barrier.wait();
            store.import(FIXTURE)
        });
        let changed = scope.spawn(|| {
            barrier.wait();
            store.import(&alternate)
        });
        (original.join().unwrap(), changed.join().unwrap())
    });
    let original_won = original.is_ok();
    let rejected = if original_won { changed } else { original };
    assert_eq!(rejected.unwrap_err().kind(), ErrorKind::AlreadyExists);
    let map = store.snapshot(time(START)).unwrap().unwrap();
    assert_eq!(
        map.asset(GATEWAY, time(START)).unwrap().dependent_count(),
        Some(usize::from(original_won))
    );
}

#[test]
fn freshness_keeps_isolation_separate_and_null_criticality_unknown() {
    let (_directory, store) = store();
    let version = store.import(FIXTURE).unwrap();
    let map = store.snapshot(version).unwrap().unwrap();
    let at = time("2026-12-12T14:00:01Z");
    let host = map.asset(HOST, at).unwrap();
    assert!(!host.is_fresh());
    assert_eq!(host.attribute("source"), None);
    assert_eq!(
        host.fact("isolation_supported").unwrap()["source"],
        "source:edr"
    );
    assert_eq!(host.attribute("isolation_supported"), Some(&json!(true)));

    let billing = map.asset("service:billing", time(FRESH)).unwrap();
    assert_eq!(billing.criticality(), None);
    assert_eq!(billing.attribute("criticality"), Some(&Value::Null));
    assert_eq!(
        map.indexed_assets("criticality", &Value::Null, time(FRESH))
            .map(|asset| asset.id())
            .collect::<Vec<_>>(),
        ["service:billing"]
    );
    assert_eq!(
        map.resolve_target("ip_address:2001:db8::8", at)
            .resolved_asset(),
        Some("gateway:vpn")
    );

    let mut input = inputs("isolate-workstation-corroborated");
    input.state.now = at.to_rfc3339();
    let decision = Replay::new(&input)
        .with_estate(&map)
        .run::<false>(id(0), None);
    assert_eq!(
        decision["computed"]["reach"],
        json!({"count": "unknown", "highest_criticality": 3})
    );
}

#[test]
fn deep_source_freshness_controls_corroboration() {
    let (_directory, store) = store();
    let first = store.import(FIXTURE).unwrap();
    let map = store.snapshot(first).unwrap().unwrap();
    let mut input = inputs("isolate-workstation-corroborated");
    let strength = |input: &mut super::Inputs, map: &Snapshot, at: &str| {
        input.state.now = at.into();
        Replay::new(input)
            .with_estate(map)
            .run::<false>(id(0), None)["computed"]["strength"]
            .clone()
    };
    assert!(
        map.asset("source:edr", time(AFTER_EXPIRY))
            .unwrap()
            .is_fresh()
    );
    assert!(
        map.asset("source:collector", time(AFTER_EXPIRY))
            .unwrap()
            .is_fresh()
    );
    assert_eq!(strength(&mut input, &map, FRESH), "corroborated");
    assert_eq!(strength(&mut input, &map, AFTER_EXPIRY), "single");

    let mut refreshed = decode_signing_draft(FIXTURE).unwrap();
    refreshed["observed"] = json!(REFRESHED);
    asset(&mut refreshed, "source:origin")["confirmed"] = json!(REFRESHED);
    let second = store.import(&refreshed.to_string()).unwrap();
    let map = store.snapshot(second).unwrap().unwrap();
    assert_eq!(strength(&mut input, &map, REFRESHED), "corroborated");
    assert_eq!(
        strength(
            &mut input,
            &store.snapshot(first).unwrap().unwrap(),
            REFRESHED
        ),
        "single"
    );

    // Remove the reverse declaration and put the old input on the other
    // finding's path. The refreshed record is still fresh, but common ancestry
    // prevents the two findings from corroborating.
    let shared = "2026-12-12T13:16:00Z";
    refreshed["observed"] = json!(shared);
    asset(&mut refreshed, "source:collector")["depends_on"] = json!(["source:origin"]);
    asset(&mut refreshed, "source:origin")["dependents"] = json!([]);
    asset(&mut refreshed, "source:proxy-log")["depends_on"] = json!(["source:origin"]);
    let third = store.import(&refreshed.to_string()).unwrap();
    assert_eq!(
        strength(&mut input, &store.snapshot(third).unwrap().unwrap(), shared),
        "single"
    );

    let missing = "2026-12-12T13:17:00Z";
    refreshed["observed"] = json!(missing);
    refreshed["assets"]
        .as_array_mut()
        .unwrap()
        .retain(|record| record["id"] != "source:origin");
    let fourth = store.import(&refreshed.to_string()).unwrap();
    assert_eq!(
        strength(
            &mut input,
            &store.snapshot(fourth).unwrap().unwrap(),
            missing
        ),
        "single"
    );
}

#[test]
fn writer_indexes_and_cedar_use_fresh_complete_inventory() {
    let (_directory, store) = store();
    let first = store.import(FIXTURE).unwrap();
    let map = store.snapshot(first).unwrap().unwrap();
    let at = time(FRESH);
    let stores = [
        "store:dataset",
        "store:object-store",
        "store:package-proxy",
        "store:repository",
    ];
    assert_eq!(
        map.shared_writable_stores(at)
            .map(|asset| asset.id())
            .collect::<Vec<_>>(),
        stores
    );
    for id in stores {
        let store = map.asset(id, at).unwrap();
        assert_eq!(
            store.writers().unwrap(),
            BTreeSet::from(["agent:reader", "agent:writer"])
        );
        assert_eq!(
            store.write_grants().unwrap()[0].identity(),
            "identity:automation"
        );
        assert_eq!(
            store.agent_writers_sharing_a_credential(),
            Some(if id == "store:package-proxy" { 0 } else { 2 })
        );
    }

    for (field, value, expected) in [
        ("owner", "person:owner", 15),
        ("type", "agent", 2),
        ("tags", "partner", 1),
        ("reachable_by", "identity:automation", 1),
        ("identities", "identity:automation", 1),
        ("privileges", "read_inventory", 1),
    ] {
        assert_eq!(
            map.indexed_assets(field, &json!(value), at).count(),
            expected,
            "{field}"
        );
    }
    let privilege_expired = time("2026-12-12T13:15:01Z");
    assert_eq!(
        map.indexed_assets("privileges", &json!("read_inventory"), privilege_expired)
            .count(),
        0
    );

    let schema = FactSchema::new([] as [(&str, _); 0]).unwrap();
    let check = |source, target, at| {
        let snapshot = schema
            .snapshot(map.resolve_target(target, time(at)))
            .unwrap();
        schema
            .compile(source, ConditionUse::Property)
            .unwrap()
            .evaluate(&snapshot, Level::A0)
            .unwrap()
            .value
    };
    let policy = "resource.shared_writable && resource.agent_writers_sharing_a_credential == 2 && resource.writers.contains(\"agent:reader\")";
    assert_eq!(
        check(policy, "store:repository", FRESH),
        ConditionValue::True
    );
    assert_eq!(
        check("resource.dependent_count == 1", PARTNER_IP, FRESH),
        ConditionValue::True
    );
    let expired = "2026-12-12T13:20:01Z";
    assert_eq!(
        check(policy, "store:repository", expired),
        ConditionValue::Unverified
    );
    assert_eq!(
        check("resource has shared_writable", "store:repository", expired),
        ConditionValue::False
    );
    assert_eq!(map.shared_writable_stores(time(expired)).count(), 0);

    // Secret-bearing strings and extra grant fields are rejected without
    // copying their supplied values into diagnostics.
    let mut invalid = decode_signing_draft(FIXTURE).unwrap();
    invalid["observed"] = json!(REFRESHED);
    invalid["write_access"]["store:dataset"]["grants"][0]["credential_id"] =
        json!("fixture-secret");
    let error = store.import(&invalid.to_string()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    assert!(!error.to_string().contains("fixture-secret"));
    assert!(store.snapshot(time(REFRESHED)).unwrap().is_none());
}

#[test]
fn colliding_records_survive_import_and_refuse_dependent_requests_at_facts() {
    let (_directory, store) = store();
    let mut input = inputs("isolate-workstation-corroborated");
    input.state.now = FRESH.into();
    for (instant, name) in [(START, "criticality"), (FRESH, "isolation_supported")] {
        let mut observation = decode_signing_draft(FIXTURE).unwrap();
        observation["observed"] = json!(instant);
        let record = asset(&mut observation, HOST);
        let mut fact = record["facts"][0].clone();
        fact["name"] = json!(name);
        fact["value"] = json!(false);
        record["facts"].as_array_mut().unwrap().push(fact);
        assert!(parse_document(&record.to_string()).is_err());
        let version = store.import(&observation.to_string()).unwrap();
        let map = store.snapshot(version).unwrap().unwrap();
        let target = map.asset(HOST, time(FRESH)).unwrap();
        assert_eq!(target.validation_error().unwrap().field, "/facts/1/name");
        assert_eq!(target.attribute(name), None);
        assert_eq!(
            map.resolve_target("ip_address:192.0.2.10", time(FRESH))
                .resolved_asset(),
            Some(HOST)
        );

        let decision = Replay::new(&input)
            .with_estate(&map)
            .run::<false>(id(0), None);
        check_refusal(&decision, "facts");
        assert!(
            decision["reasons"][0]
                .as_str()
                .unwrap()
                .contains("/facts/1/name")
        );
        assert_eq!(reach(&map, FRESH)["count"], 2);
    }

    let mut observation = decode_signing_draft(FIXTURE).unwrap();
    observation["observed"] = json!(REFRESHED);
    asset(&mut observation, "service:billing")["facts"] = json!([{
        "name": "criticality", "value": 0, "source": "source:inventory",
        "confirmed": REFRESHED, "fresh_for": "1d"
    }]);
    let version = store.import(&observation.to_string()).unwrap();
    let map = store.snapshot(version).unwrap().unwrap();
    let mut input = inputs("block-registered-partner-address-unprotected");
    input.state.now = REFRESHED.into();
    input.request["arguments"]["where"] = json!("gateway:vpn");
    check_refusal(
        &Replay::new(&input)
            .with_estate(&map)
            .run::<false>(id(0), None),
        "facts",
    );
}
