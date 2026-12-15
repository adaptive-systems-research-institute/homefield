use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use chrono::{DateTime, Utc};
use homefield::{
    catalog::{Catalog, Recheck, SensingChecks},
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, Kind, Value, decode_signing_draft, parse_document_as},
    gate::strength::{CountedFindings, Strength, count_findings},
};
use serde_json::json;

const NOW: &str = "2026-12-12T14:00:00Z";
const SUBJECT: &str = "identity:service-account";
const ADDRESS: &str = "192.0.2.10";
const RULE: &str = "rule:observe";
const READER: &str = "agent:reader";

fn clock() -> DateTime<Utc> {
    NOW.parse().unwrap()
}

fn fixture() -> Value {
    decode_signing_draft(include_str!("fixtures/estate/provenance.yaml")).unwrap()
}

fn document(value: &Value, kind: Kind) -> Document {
    parse_document_as(&value.to_string(), kind).unwrap()
}

fn catalog(fixture: &Value) -> Catalog {
    Catalog::from_authenticated([document(&fixture["class"], Kind::FindingClass)]).unwrap()
}

fn snapshot(sources: &[Value]) -> Snapshot {
    let sources = sources.iter().map(|source| {
        let mut value = asset(source["id"].as_str().unwrap(), "source");
        value
            .as_object_mut()
            .unwrap()
            .extend(source.as_object().unwrap().clone());
        document(&value, Kind::Asset)
    });
    let mut subject = asset(SUBJECT, "identity");
    subject["address"] = json!(ADDRESS);
    Snapshot::new(sources.chain([document(&subject, Kind::Asset)])).unwrap()
}

fn asset(id: &str, kind: &str) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": id, "type": kind,
        "owner": "person:owner", "criticality": 1,
        "depends_on": [], "dependents": [], "reachable_by": [],
        "tags": [], "shared_writable": false,
        "source": "source:inventory", "confirmed": NOW, "fresh_for": "1d", "facts": [],
    })
}

fn request(target: &str, findings: &[&str]) -> Document {
    document(
        &json!({
            "kind": "action_request", "spec": "adf/0.1", "action_type": "test_action",
            "target": target, "arguments": {}, "findings": findings,
            "requested_by": "person:owner", "requested": NOW,
        }),
        Kind::ActionRequest,
    )
}

fn finding(id: &str, subject: &str, producer: &str, sources: &[&str]) -> Document {
    let property = subject.strip_prefix("property:");
    document(
        &json!({
            "kind": "finding", "spec": "adf/0.1", "id": id, "class": "activity.observed",
            "subject": subject, "assets": if property.is_some() { vec![] } else { vec![SUBJECT] },
            "property": property, "produced_by": producer, "sources": sources,
            "observed": NOW, "evidence_ref": format!("sha256:{}", "0".repeat(64)),
        }),
        Kind::Finding,
    )
}

fn counted_ids<'a>(counted: &CountedFindings<'a>) -> Vec<&'a str> {
    counted
        .documents()
        .map(|document| document.value()["id"].as_str().unwrap())
        .collect()
}

#[test]
fn counts_only_readable_citations_bound_to_the_target_and_catalog() {
    let fixture = fixture();
    let catalog = catalog(&fixture);
    let snapshot = snapshot(fixture["sources"].as_array().unwrap());
    let alias = format!("ip_address:{ADDRESS}");
    let local = finding("local", SUBJECT, RULE, &["source:edr"]);
    let address = finding("address", &alias, READER, &["source:proxy"]);
    let unrelated = finding("unrelated", "identity:other", RULE, &["source:audit"]);
    let property = finding("property", "property:inventory", RULE, &["source:audit"]);
    let unlisted = finding("unlisted", SUBJECT, "rule:unlisted", &["source:audit"]);
    let forged = finding("forged", SUBJECT, RULE, &["source:audit"]);
    let uncited = finding("uncited", SUBJECT, RULE, &["source:audit"]);
    let mut malformed = local.value().clone();
    malformed["id"] = json!("unreadable");
    malformed["strength"] = json!("mechanical");
    let unreadable = parse_document_as(&malformed.to_string(), Kind::Finding).ok();
    assert!(unreadable.is_none());
    let intake = BTreeMap::from([
        ("local", (&local, RULE)),
        ("address", (&address, READER)),
        ("unrelated", (&unrelated, RULE)),
        ("property", (&property, RULE)),
        ("unlisted", (&unlisted, "rule:unlisted")),
        ("forged", (&forged, READER)),
        ("wrong-id", (&local, RULE)),
        ("uncited", (&uncited, RULE)),
    ]);
    let read = |id: &str| {
        if id == "unreadable" {
            return unreadable.as_ref().map(|finding| (finding, RULE));
        }
        intake.get(id).copied()
    };
    let mut citations = [
        "local",
        "address",
        "unrelated",
        "property",
        "unlisted",
        "forged",
        "wrong-id",
        "missing",
        "unreadable",
        "local",
    ];
    let answers = [
        "unrelated",
        "property",
        "unlisted",
        "forged",
        "wrong-id",
        "missing",
        "unreadable",
        "uncited",
        "address",
    ]
    .map(|id| (id.to_owned(), Recheck::Holds))
    .into();
    for _ in 0..2 {
        let counted = count_findings(
            &catalog,
            &request(&alias, &citations),
            snapshot.resolve_target(&alias, clock()),
            read,
        );
        assert_eq!(counted_ids(&counted), ["address", "local"]);
        assert_eq!(counted.documents().nth(1).unwrap().value(), local.value());
        assert_eq!(
            counted.strength(Some(&snapshot), clock(), &answers),
            Strength::Corroborated
        );
        citations.reverse();
    }

    let unresolved = count_findings(
        &catalog,
        &request(&alias, &citations),
        ResolvedTarget::Unknown,
        read,
    );
    assert_eq!(counted_ids(&unresolved), ["address"]);
    assert_eq!(
        unresolved.strength(None, clock(), &answers),
        Strength::Single
    );

    let mut restricted = fixture;
    restricted["class"]["subject"] = json!(["host"]);
    let restricted_catalog =
        Catalog::from_authenticated([document(&restricted["class"], Kind::FindingClass)]).unwrap();
    let none = count_findings(
        &restricted_catalog,
        &request(SUBJECT, &citations),
        snapshot.resolve_target(SUBJECT, clock()),
        read,
    );
    assert_eq!(none.documents().count(), 0);
    assert_eq!(
        none.strength(Some(&snapshot), clock(), &answers),
        Strength::Single
    );
}

#[test]
fn checks_only_counted_deterministic_producers_on_each_pass() {
    let fixture = fixture();
    let catalog = catalog(&fixture);
    let snapshot = snapshot(fixture["sources"].as_array().unwrap());
    let target = format!("ip_address:{ADDRESS}");
    let local = finding("local", SUBJECT, RULE, &["source:edr"]);
    let model = finding("model", SUBJECT, READER, &["source:proxy"]);
    let unrelated = finding("unrelated", "identity:other", RULE, &["source:audit"]);
    let intake = BTreeMap::from([
        ("local", (&local, RULE)),
        ("model", (&model, READER)),
        ("unrelated", (&unrelated, RULE)),
    ]);
    let counted = count_findings(
        &catalog,
        &request(&target, &["unrelated", "model", "local", "local"]),
        snapshot.resolve_target(&target, clock()),
        |id| intake.get(id).copied(),
    );
    let calls = Arc::new(Mutex::new(Vec::new()));
    let calls_for_check = Arc::clone(&calls);
    let mut sensing = SensingChecks::default();
    assert_eq!(
        counted.collect_rechecks(&sensing),
        BTreeMap::from([("local".to_owned(), Recheck::NoAnswer)])
    );
    sensing.register("activity.observed", RULE, move |subject| {
        let mut calls = calls_for_check.lock().unwrap();
        let answer = [Recheck::Holds, Recheck::Fails, Recheck::NoAnswer][calls.len()];
        calls.push(subject.to_owned());
        answer
    });
    sensing.register("activity.observed", READER, |_| {
        panic!("ran the model producer")
    });

    for (answer, strength) in [
        (Recheck::Holds, Strength::Mechanical),
        (Recheck::Fails, Strength::Corroborated),
        (Recheck::NoAnswer, Strength::Corroborated),
    ] {
        let answers = counted.collect_rechecks(&sensing);
        assert_eq!(answers, BTreeMap::from([("local".to_owned(), answer)]));
        assert_eq!(
            counted.strength(Some(&snapshot), clock(), &answers),
            strength
        );
    }
    assert_eq!(*calls.lock().unwrap(), [SUBJECT; 3]);
    assert_eq!(
        counted.strength(Some(&snapshot), clock(), &BTreeMap::new()),
        Strength::Corroborated
    );
}

#[test]
fn independence_requires_disjoint_complete_lineages() {
    let fixture = fixture();
    let catalog = catalog(&fixture);
    let sources = fixture["sources"].as_array().unwrap();

    let grade = |records: &[Value], left_sources: &[&str], right_sources: &[&str]| {
        let map = snapshot(records);
        let left = finding("left", SUBJECT, READER, left_sources);
        let right = finding("right", SUBJECT, READER, right_sources);
        let inputs = BTreeMap::from([("left", &left), ("right", &right)]);
        count_findings(
            &catalog,
            &request(SUBJECT, &["right", "left"]),
            map.resolve_target(SUBJECT, clock()),
            |id| inputs.get(id).map(|&finding| (finding, READER)),
        )
        .strength(Some(&map), clock(), &BTreeMap::new())
    };

    let edr = ["source:edr"];
    let proxy = ["source:proxy"];
    let audit = ["source:audit"];
    let origin = ["source:origin"];
    assert_eq!(grade(sources, &edr, &proxy), Strength::Corroborated);
    for overlapping in [&edr, &["source:collector"], &origin] {
        assert_eq!(grade(sources, &edr, overlapping), Strength::Single);
        assert_eq!(grade(sources, overlapping, &edr), Strength::Single);
    }
    assert_eq!(
        grade(sources, &["source:edr", "source:proxy"], &proxy),
        Strength::Single
    );
    assert_eq!(grade(sources, &[], &proxy), Strength::Single);

    let mut changed = sources.clone();
    changed[4]["depends_on"] = json!(origin);
    assert_eq!(grade(&changed, &edr, &proxy), Strength::Single);
    changed[4] = sources[4].clone();
    changed[3]["depends_on"] = json!(edr);
    assert_eq!(grade(&changed, &edr, &proxy), Strength::Corroborated);
    assert_eq!(grade(&changed, &["source:relay"], &edr), Strength::Single);

    changed[3]["confirmed"] = json!("2026-12-10T14:00:00Z");
    assert_eq!(grade(&changed, &edr, &proxy), Strength::Single);
    assert_eq!(grade(&changed, &proxy, &audit), Strength::Corroborated);

    changed[2]["depends_on"] = json!(origin);
    changed.retain(|record| record["id"] != origin[0]);
    assert_eq!(grade(&changed, &edr, &proxy), Strength::Single);
    assert_eq!(
        grade(&changed, &["source:edr", "source:audit"], &proxy),
        Strength::Single
    );
    assert_eq!(grade(&changed, &proxy, &audit), Strength::Corroborated);
}
