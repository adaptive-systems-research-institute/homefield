use std::{fs, path::Path};

use chrono::{DateTime, Utc};
use homefield::{
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, decode_signing_draft, parse_document},
    gate::{
        conditions::{ConditionFailure, ConditionUse, ConditionValue, Level},
        facts::{FactError, FactSchema, FactSnapshot, FactType},
    },
};
use serde_json::{Value, json};

const NOW: &str = "2026-12-12T14:00:00Z";
const FRESH: &str = "2026-12-12T13:00:00Z";
const STALE: &str = "2026-12-12T12:59:59Z";

fn now() -> DateTime<Utc> {
    NOW.parse().unwrap()
}

fn asset(facts: Vec<Value>) -> Value {
    json!({
        "kind": "asset", "spec": "adf/0.1", "id": "host:synthetic", "type": "workstation",
        "owner": "person:owner", "criticality": 1, "depends_on": [], "dependents": [],
        "reachable_by": ["identity:operator"], "tags": ["finance", "laptop"],
        "shared_writable": false, "source": "source:inventory", "confirmed": FRESH,
        "fresh_for": "7d", "facts": facts
    })
}

fn fact(name: &str, value: Value, confirmed: &str) -> Value {
    json!({"name": name, "value": value, "source": "source:edr",
           "confirmed": confirmed, "fresh_for": "1h"})
}

fn parse(asset: &Value) -> Document {
    parse_document(&asset.to_string()).unwrap()
}

fn admit<'schema>(
    schema: &'schema FactSchema,
    record: Document,
    at: DateTime<Utc>,
) -> Result<FactSnapshot<'schema>, FactError> {
    let target = record.value()["id"].as_str().unwrap().to_owned();
    let estate = Snapshot::new([record]).unwrap();
    schema.snapshot(estate.resolve_target(&target, at))
}

#[test]
fn one_truth_table_covers_every_use() {
    use ConditionValue::{False, True, Unverified};

    let schema = FactSchema::new([("ready", FactType::Bool)]).unwrap();
    let uses = [
        (
            ConditionUse::Grant {
                id: "grant-1".into(),
            },
            False,
            Some(("grant", "grant-1")),
        ),
        (
            ConditionUse::Lock {
                id: "lock-1".into(),
                ceiling: Level::A1,
            },
            True,
            Some(("lock", "lock-1")),
        ),
        (
            ConditionUse::Protection { ceiling: Level::A1 },
            True,
            Some(("protected", "resource.ready")),
        ),
        (ConditionUse::Precondition, False, None),
        (ConditionUse::Property, Unverified, None),
        (ConditionUse::Verification, Unverified, None),
    ];
    let facts = [
        (vec![fact("ready", json!(true), FRESH)], True, None),
        (vec![fact("ready", json!(false), FRESH)], False, None),
        (
            vec![fact("ready", json!(true), STALE)],
            False,
            Some(ConditionFailure::StaleFact {
                name: "ready".into(),
            }),
        ),
        (
            vec![],
            False,
            Some(ConditionFailure::MissingFact {
                name: "ready".into(),
            }),
        ),
    ];
    for (usage, failed_value, attribution) in uses {
        let direct = schema.compile("resource.ready", usage.clone()).unwrap();
        let guarded = schema
            .compile("resource has ready && resource.ready", usage.clone())
            .unwrap();
        let presence = schema.compile("resource has ready", usage.clone()).unwrap();
        for (facts, expected, failure) in &facts {
            let record = parse(&asset(facts.clone()));
            let snapshot = admit(&schema, record, now()).unwrap();
            let direct_result = direct.evaluate(&snapshot, Level::A3).unwrap();
            assert_eq!(direct_result.failure, *failure, "{usage:?} {facts:?}");
            assert_eq!(
                direct_result.value,
                failure.as_ref().map_or(*expected, |_| failed_value)
            );
            assert_eq!(
                direct_result.decision_error,
                failure.as_ref().and_then(|failure| {
                    attribution.map(|(key, subject)| json!({key: subject, "error": failure.code()}))
                })
            );
            let guarded_result = guarded.evaluate(&snapshot, Level::A3).unwrap();
            assert_eq!(guarded_result.value, *expected);
            assert_eq!(guarded_result.failure, None);
            assert_eq!(guarded_result.decision_error, None);
            let presence_result = presence.evaluate(&snapshot, Level::A3).unwrap();
            let held = if failure.is_some() { False } else { True };
            assert_eq!(presence_result.value, held);
            assert_eq!(presence_result.failure, None);
            if usage == ConditionUse::Verification {
                let expected = match (*expected, failure) {
                    (_, Some(_)) => json!("unverifiable"),
                    (True, None) => json!(true),
                    (False, None) => json!(false),
                    (Unverified, None) => unreachable!(),
                };
                assert_eq!(direct_result.value.verification_value(), expected);
            }
        }

        for confirmed in [FRESH, STALE] {
            let invalid = parse(&asset(vec![fact("ready", json!("true"), confirmed)]));
            assert!(
                admit(&schema, invalid, now()).is_err(),
                "{usage:?} {confirmed}"
            );
        }
    }
}

#[test]
fn branch_order_and_forbid_ceiling_control_if_a_read_is_attempted() {
    let schema =
        FactSchema::new([("missing", FactType::Bool), ("past.flag", FactType::Bool)]).unwrap();
    let record = parse(&asset(vec![fact("past.flag", json!(true), STALE)]));
    let snapshot = admit(&schema, record, now()).unwrap();
    let missing = ConditionFailure::MissingFact {
        name: "missing".into(),
    };
    let stale = ConditionFailure::StaleFact {
        name: "past.flag".into(),
    };

    for (source, failure, value) in [
        (
            r#"resource.missing || resource["past.flag"]"#,
            Some(missing),
            ConditionValue::False,
        ),
        (
            r#"resource["past.flag"] || resource.missing"#,
            Some(stale.clone()),
            ConditionValue::False,
        ),
        (
            "// keep this comment\n  resource.type == \"workstation\" || resource.missing // and this",
            None,
            ConditionValue::True,
        ),
        (
            r#"!(resource has "past.flag") || resource["past.flag"]"#,
            None,
            ConditionValue::True,
        ),
    ] {
        let condition = schema.compile(source, ConditionUse::Precondition).unwrap();
        let result = condition.evaluate(&snapshot, Level::A3).unwrap();
        assert_eq!(condition.source(), source);
        assert_eq!(result.failure, failure, "{source}");
        assert_eq!(result.value, value, "{source}");
    }

    let source = r#"resource["past.flag"]"#;
    for usage in [
        ConditionUse::Lock {
            id: "lock-1".into(),
            ceiling: Level::A1,
        },
        ConditionUse::Protection { ceiling: Level::A1 },
    ] {
        let condition = schema.compile(source, usage).unwrap();
        for level in [Level::A0, Level::A1] {
            let result = condition.evaluate(&snapshot, level).unwrap();
            assert_eq!(result.value, ConditionValue::False);
            assert_eq!(result.failure, None);
            assert_eq!(result.decision_error, None);
        }
        for level in [Level::A2, Level::A3] {
            let result = condition.evaluate(&snapshot, level).unwrap();
            assert_eq!(result.value, ConditionValue::True);
            assert_eq!(result.failure, Some(stale.clone()));
            assert!(result.decision_error.is_some());
        }
    }
}

#[test]
fn only_b1_operators_and_declared_typed_attributes_compile() {
    let schema = FactSchema::new([("rank", FactType::Long), ("ready", FactType::Bool)]).unwrap();
    let mut target = asset(vec![
        fact("rank", json!(3), FRESH),
        fact("ready", json!(true), FRESH),
    ]);
    target["address"] = json!("2001:db8::1");
    let estate = Snapshot::new([parse(&target)]).unwrap();
    let snapshot = schema
        .snapshot(estate.resolve_target("ip_address:2001:db8::1", now()))
        .unwrap();
    for source in [
        r#"resource.type == "workstation" && resource.kind != "source""#,
        "resource.rank > 2 && resource.rank >= 3 && resource.rank < 4 && resource.rank <= 3",
        "resource.rank > -1 && !false && (false || resource.ready)",
        r#"resource.id like "host:*" && resource has "address""#,
        r#"resource.tags.contains("finance") && resource.tags.containsAll(["finance", "laptop"])"#,
        r#"resource.tags.containsAny(["partner", "laptop"]) && !resource.tags.containsAny(["lab"])"#,
        r#"resource.address.isInRange(ip("2001:db8::/32"))"#,
        r#"!resource.address.isInRange(ip("2001:db9::/32"))"#,
        r#"ip("10.1.2.3").isInRange(ip("10.0.0.0/8"))"#,
        "resource has facts",
    ] {
        let compiled = schema
            .compile(source, ConditionUse::Precondition)
            .unwrap_or_else(|error| panic!("{source}: {error}"));
        let result = compiled.evaluate(&snapshot, Level::A3).unwrap();
        assert_eq!(result.failure, None, "{source}");
        assert_eq!(result.value, ConditionValue::True, "{source}");
    }

    for source in [
        "1",
        "resource.rank",
        "resource.owner",
        "resource",
        "principal has ready",
        "context.level > 0",
        r#"action == Action::"evaluate""#,
        "resource has invented",
        "false && resource.invented",
        "if resource.ready then true else false",
        "resource.rank + 1 == 4",
        "resource has ready; true",
        "true } unless { false",
        "true }; permit(principal, action, resource) when { true",
        "resource.owner.contains(\"person\")",
        "resource.ready.isEmpty()",
        "resource.ready.getTag(\"approved\")",
        "resource.ready == decimal(\"1.0\")",
        "resource.address.isInRange(ip(\"not-an-address\"))",
        "resource has rank && resource.rank",
        "resource has rank || resource.rank",
        "false && resource.rank",
        "resource.owner < 1",
    ] {
        assert!(
            schema.compile(source, ConditionUse::Precondition).is_err(),
            "accepted {source}"
        );
    }
}

#[test]
fn validate_types_names_and_expiry_before_evaluation() {
    let schema = FactSchema::new([
        ("ready", FactType::Bool),
        ("ip_fact", FactType::Ip),
        ("ports", FactType::Set(Box::new(FactType::Long))),
    ])
    .unwrap();

    let duplicate = asset(vec![
        fact("ready", json!(true), FRESH),
        fact("ready", json!(false), STALE),
    ]);
    let reserved = asset(vec![fact("address", json!("10.20.4.12"), STALE)]);
    for (record, path) in [(&duplicate, "/facts/1/name"), (&reserved, "/facts/0/name")] {
        assert!(
            parse_document(&record.to_string())
                .unwrap_err()
                .to_string()
                .contains(path)
        );
    }
    for name in [
        "kind",
        "spec",
        "id",
        "type",
        "address",
        "criticality",
        "facts",
    ] {
        assert!(FactSchema::new([(name, FactType::Bool)]).is_err(), "{name}");
    }
    assert!(FactSchema::new([("ready", FactType::Bool), ("ready", FactType::String)]).is_err());

    for (name, value) in [
        ("unknown", json!(true)),
        ("ready", Value::Null),
        ("ip_fact", json!("invalid")),
        ("ip_fact", json!({"__extn":{"fn":"ip","arg":"10.0.0.1"}})),
        ("ports", json!([443, "80"])),
        ("ports", json!([u64::MAX])),
    ] {
        let invalid = parse(&asset(vec![fact(name, value, STALE)]));
        assert!(admit(&schema, invalid, now()).is_err(), "{name}");
    }

    let mut expired_asset = asset(vec![fact("ready", json!(true), FRESH)]);
    expired_asset["confirmed"] = json!("2026-12-01T13:00:00Z");
    let snapshot = admit(&schema, parse(&expired_asset), now()).unwrap();
    let guarded = schema
        .compile(
            "!(resource has type) && resource.ready",
            ConditionUse::Property,
        )
        .unwrap();
    assert_eq!(
        guarded.evaluate(&snapshot, Level::A3).unwrap().value,
        ConditionValue::True
    );
    let direct = schema
        .compile(r#"resource.type == "workstation""#, ConditionUse::Property)
        .unwrap();
    assert_eq!(
        direct.evaluate(&snapshot, Level::A3).unwrap().failure,
        Some(ConditionFailure::StaleFact {
            name: "type".into()
        })
    );

    let unresolved = schema.snapshot(ResolvedTarget::Unknown).unwrap();
    let presence = schema
        .compile("resource has type", ConditionUse::Precondition)
        .unwrap();
    assert_eq!(
        presence.evaluate(&unresolved, Level::A3).unwrap().value,
        ConditionValue::False
    );
    let estate = Snapshot::default();
    let outside = schema
        .snapshot(estate.resolve_target("ip_address:10.20.4.12", now()))
        .unwrap();
    let b1_outside = schema
        .compile(
            r#"resource.type == "ip_address" && resource.address.isInRange(ip("10.0.0.0/8"))
        && resource.criticality == 0 && !(resource.tags.contains("partner")) && !(resource has ready)"#,
            ConditionUse::Precondition,
        )
        .unwrap();
    assert_eq!(
        b1_outside.evaluate(&outside, Level::A3).unwrap().value,
        ConditionValue::True
    );
    let other = FactSchema::new([("type_marker", FactType::String)]).unwrap();
    assert!(
        presence
            .evaluate(&other.snapshot(ResolvedTarget::Unknown).unwrap(), Level::A3)
            .is_err()
    );
}

fn vector(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".adf-spec/spec/conformance/core")
        .join(format!("{name}.yaml"));
    let text =
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    decode_signing_draft(&text).unwrap()
}

#[test]
fn pinned_vectors_supply_missing_reads_and_schema_refusals() {
    let schema = FactSchema::new([
        ("isolation_supported", FactType::Bool),
        ("managed_by_it", FactType::Bool),
        ("handles_card_data", FactType::Bool),
    ])
    .unwrap();
    for name in [
        "grant-scope-reads-missing-fact",
        "protected-rule-reads-missing-fact",
    ] {
        let data = vector(name);
        let grant = &data["grants"][0];
        let (source, usage, applies) = if let Some(source) = grant["scope"].as_str() {
            (
                source,
                ConditionUse::Grant {
                    id: grant["id"].as_str().unwrap().into(),
                },
                ConditionValue::False,
            )
        } else {
            (
                data["defaults"]["protected"][0].as_str().unwrap(),
                ConditionUse::Protection { ceiling: Level::A1 },
                ConditionValue::True,
            )
        };
        let snapshot = admit(
            &schema,
            parse(&data["estate"][0]),
            data["state"]["now"].as_str().unwrap().parse().unwrap(),
        )
        .unwrap();
        let evaluated = schema
            .compile(source, usage)
            .unwrap()
            .evaluate(&snapshot, Level::A2)
            .unwrap();
        assert_eq!(evaluated.value, applies);
        assert_eq!(
            evaluated.decision_error.unwrap(),
            data["expected"]["errors"][0]
        );
    }
    for name in ["facts-do-not-conform", "fact-named-like-a-field"] {
        let data = vector(name);
        assert_eq!(data["expected"]["refusal"], "facts");
        assert!(
            parse_document(&data["estate"][0].to_string()).is_err(),
            "{name}"
        );
    }

    let data = vector("precondition-false");
    let snapshot = admit(
        &schema,
        parse(&data["estate"][0]),
        data["state"]["now"].as_str().unwrap().parse().unwrap(),
    )
    .unwrap();
    let precondition = schema
        .compile(
            data["catalog"][0]["preconditions"][0].as_str().unwrap(),
            ConditionUse::Precondition,
        )
        .unwrap()
        .evaluate(&snapshot, Level::A2)
        .unwrap();
    assert_eq!(precondition.value, ConditionValue::False);
    assert_eq!(precondition.failure, None);
    assert_eq!(data["expected"]["refusal"], "precondition");
}
