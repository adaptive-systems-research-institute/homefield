use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use homefield::{
    catalog::{Catalog, Recheck, Restore, SensingChecks},
    formats::{Document, FormatError, Problem, Value, parse_document},
};
use serde_json::json;

const BLOCK: &str = include_str!("../examples/catalogs/block.yaml");
const REVOKE: &str = include_str!("../examples/catalogs/revocation.yaml");
const ISOLATE: &str = include_str!("../examples/catalogs/isolation.yaml");
const REBUILD: &str = include_str!("../examples/catalogs/rebuild.yaml");

fn documents(yaml: &str) -> impl Iterator<Item = Document> + '_ {
    yaml.split("\n---\n")
        .map(|part| parse_document(part).unwrap_or_else(|error| panic!("{error}\n{part}")))
}

fn document(value: &Value) -> Result<Document, FormatError> {
    parse_document(&value.to_string())
}

fn vector(name: &str) -> Value {
    let path = format!(".adf-spec/spec/conformance/core/{name}.yaml");
    let yaml = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    serde_yaml_ng::from_str(&yaml).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn error_field<T: std::fmt::Debug>(result: Result<T, FormatError>, field: &str) -> FormatError {
    let error = result.expect_err("invalid catalog input was accepted");
    assert_eq!(error.field, field, "{error}");
    error
}

#[test]
fn published_requests_match_the_five_example_catalogs() {
    for (name, yaml) in [
        ("block-registered-partner-address", BLOCK),
        ("revoke-public-credential", REVOKE),
        ("isolate-workstation-mechanical", ISOLATE),
        ("isolate-critical-host", ISOLATE),
        ("rebuild-host-single", REBUILD),
    ] {
        let vector = vector(name);
        let catalog = Catalog::from_authenticated(documents(yaml)).unwrap();
        let request = document(&vector["request"]).unwrap();
        let id = request.value()["action_type"].as_str().unwrap();
        let action = catalog.action(id).unwrap();
        action.validate_request(&request).unwrap();
        for field in [
            "function",
            "technique",
            "preconditions",
            "changes_state",
            "reversibility",
            "preparation",
            "destroys_value",
            "no_value_for",
            "residue",
            "reach",
            "reach_count",
            "verification",
            "lease",
            "rate_limit",
            "fallback",
            "on_adf_failure",
            "lock",
        ] {
            assert_eq!(
                action.document().value()[field],
                vector["catalog"][0][field],
                "{name}: {field}"
            );
        }
        for entry in vector["findings"].as_array().unwrap() {
            let finding = document(entry).unwrap();
            catalog
                .bind_finding(&finding, finding.value()["produced_by"].as_str().unwrap())
                .unwrap();
        }
    }
}

#[test]
fn decision_only_input_can_omit_undo_and_read_can_omit_limit() {
    let block = vector("block-registered-partner-address");
    let action = document(&block["catalog"][0]).unwrap();
    document(&block["request"])
        .unwrap()
        .validate_request_against(&action)
        .unwrap();
    error_field(Catalog::from_authenticated([action]), "/reversibility/undo");

    let complete = Catalog::from_authenticated(documents(BLOCK)).unwrap();
    let undo = complete.action("unblock_ip").unwrap();
    assert_eq!(undo.document().value()["lock"], "A1");

    let read = vector("read-on-critical-host");
    let mut declaration = read["catalog"][0].clone();
    assert_eq!(declaration["changes_state"], false);
    assert_eq!(declaration["lease"], "none");
    declaration.as_object_mut().unwrap().remove("rate_limit");
    let catalog = Catalog::from_authenticated([document(&declaration).unwrap()]).unwrap();
    catalog
        .action("collect_process_list")
        .unwrap()
        .validate_request(&document(&read["request"]).unwrap())
        .unwrap();
}

#[test]
fn inverse_requires_a_compatible_write_in_the_active_catalog() {
    let mut catalog = Catalog::from_authenticated(documents(BLOCK)).unwrap();
    let inverse = catalog
        .action("unblock_ip")
        .unwrap()
        .document()
        .value()
        .clone();

    for (field, value) in [
        ("target", json!("host")),
        ("arguments", json!({"firewall": "asset"})),
        ("arguments", json!({"where": "address"})),
        ("changes_state", json!(false)),
    ] {
        let mut changed = inverse.clone();
        changed[field] = value;
        error_field(
            catalog.activate_authenticated(document(&changed).unwrap()),
            "/reversibility/undo",
        );
        assert_eq!(
            catalog.action("unblock_ip").unwrap().document().value(),
            &inverse
        );
    }

    let mut primary = catalog
        .action("block_ip")
        .unwrap()
        .document()
        .value()
        .clone();
    primary["reversibility"]["undo"] = Value::Null;
    error_field(
        catalog.activate_authenticated(document(&primary).unwrap()),
        "/reversibility/undo",
    );
}

#[test]
fn published_missing_and_negative_counts_fail_and_zero_passes() {
    let missing = vector("declared-argument-missing");
    let action = document(&missing["catalog"][0]).unwrap();
    let request = document(&missing["request"]).unwrap();
    assert_eq!(
        error_field(
            request.validate_request_against(&action),
            "/arguments/mailboxes"
        )
        .problem,
        Problem::Missing
    );

    let negative = vector("count-argument-negative");
    assert_eq!(
        error_field(document(&negative["request"]), "/arguments/mailboxes").problem,
        Problem::Invalid
    );

    let mut control = negative["request"].clone();
    control["arguments"]["mailboxes"] = json!(0);
    document(&control)
        .unwrap()
        .validate_request_against(&action)
        .unwrap();
    control["arguments"]["unspecified"] = json!(0);
    assert_eq!(
        error_field(
            document(&control)
                .unwrap()
                .validate_request_against(&action),
            "/arguments/unspecified"
        )
        .problem,
        Problem::Unsupported
    );
}

#[test]
fn all_argument_kinds_and_request_target_match_exactly() {
    let block = vector("block-registered-partner-address");
    let mut action = block["catalog"][0].clone();
    action["arguments"] =
        json!({"where": "asset", "peer": "address", "duration": "duration", "count": "count"});
    let action = document(&action).unwrap();
    let mut request = block["request"].clone();
    request["arguments"] = json!({"where": "gateway:edge", "peer": "ip_address:2001:db8::1",
                                 "duration": "1d", "count": 0});
    document(&request)
        .unwrap()
        .validate_request_against(&action)
        .unwrap();

    for (field, wrong) in [
        ("where", json!("1h")),
        ("peer", json!("host:peer")),
        ("duration", json!(3600)),
        ("count", json!("0s")),
    ] {
        let mut bad = request.clone();
        bad["arguments"][field] = wrong;
        error_field(
            document(&bad).unwrap().validate_request_against(&action),
            &format!("/arguments/{field}"),
        );
    }
    request["target"] = json!("host:edge");
    error_field(
        document(&request)
            .unwrap()
            .validate_request_against(&action),
        "/target",
    );

    for kind in ["grant", "action_request"] {
        let baseline = if kind == "grant" {
            vector("expired-grant-ignored")["grants"][0].clone()
        } else {
            block["request"].clone()
        };
        document(&baseline).unwrap();
        for field in ["lease", "rate_limit", "fallback"] {
            let mut changed = baseline.clone();
            changed[field] = Value::Null;
            let error = error_field(document(&changed), &format!("/{field}"));
            assert_eq!(error.problem, Problem::Unsupported);
        }
    }
}

#[test]
fn invalid_declarations_identify_the_field() {
    let action = vector("block-registered-partner-address")["catalog"][0].clone();
    for (key, value) in [
        ("target", json!("property")),
        ("changes_state", json!("true")),
        ("arguments", json!({"where":"string"})),
        ("rate_limit", Value::Null),
        ("destroys_value", json!(["credential.public"])),
        ("no_value_for", json!([true])),
        ("reach", json!("all")),
        ("reach_count", json!("where")),
    ] {
        let mut invalid = action.clone();
        invalid[key] = value;
        let field = match key {
            "arguments" => "/arguments/where",
            "no_value_for" => "/no_value_for/0",
            _ => &format!("/{key}"),
        };
        error_field(document(&invalid), field);
    }

    let mut irreversible = documents(REVOKE).next().unwrap().into_value();
    irreversible["lease"] = json!("10m");
    error_field(document(&irreversible), "/lease");
    error_field(
        parse_document(include_str!("fixtures/catalog/invalid-class.yaml")),
        "/producers/1/id",
    );
    error_field(
        parse_document(include_str!("fixtures/catalog/invalid-verification.yaml")),
        "/verification",
    );

    let class = vector("block-registered-partner-address")["finding_classes"][0].clone();
    for (key, value, field) in [
        ("subject", json!(["ip_address:198.51.100.7"]), "/subject/0"),
        (
            "producers",
            json!([{"id":"unprefixed", "deterministic":true}]),
            "/producers/0/id",
        ),
        (
            "producers",
            json!([{"id":"rule:test", "deterministic":"true"}]),
            "/producers/0/deterministic",
        ),
    ] {
        let mut invalid = class.clone();
        invalid[key] = value;
        error_field(document(&invalid), field);
    }
}

#[test]
fn preconditions_and_verification_follow_b1() {
    let mut action = vector("block-registered-partner-address")["catalog"][0].clone();
    for expression in [
        "principal.admin",
        "action == resource",
        "context.ok",
        "resource.count + 1 > 2",
        "if resource.available then true else false",
        "check(resource.ready)",
        "resource.tags.isEmpty()",
        "true && 2",
        "2",
        "resource.",
        "true } when { true",
    ] {
        action["preconditions"] = json!([expression]);
        error_field(document(&action), "/preconditions/0");
    }
    let source = r#"resource has address && ip(resource.address).isInRange(ip("192.0.2.0/24"))
        && resource.name like "edge-*" && resource.tags.containsAll(["test"])
        && resource.tags.containsAny(["allowed"]) && !resource.tags.contains("denied")
        && resource.count >= -1"#;
    action["preconditions"] = json!([source]);
    assert_eq!(
        document(&action).unwrap().value()["preconditions"][0],
        source
    );
    action["unverifiable"] = json!("The service exposes no readback.");
    error_field(document(&action), "/verification");
    action["verification"] = Value::Null;
    document(&action).unwrap();
    action["unverifiable"] = json!(" ");
    error_field(document(&action), "/unverifiable");
    action["unverifiable"] = Value::Null;
    error_field(document(&action), "/verification");
}

#[test]
fn preparation_requires_fresh_true_facts_and_only_improves_restore() {
    let mut rebuild = documents(REBUILD).next().unwrap().into_value();
    let mut invalid = rebuild.clone();
    invalid["preparation"][0]["confirmed_by"] = json!("criticality");
    error_field(document(&invalid), "/preparation/0/confirmed_by");
    invalid["preparation"][0]["confirmed_by"] = json!(true);
    error_field(document(&invalid), "/preparation/0/confirmed_by");
    rebuild["preparation"]
        .as_array_mut()
        .unwrap()
        .push(json!({"confirmed_by":"snapshot_verified","restore":"exact"}));
    let catalog = Catalog::from_authenticated([document(&rebuild).unwrap()]).unwrap();
    let action = catalog.action("rebuild_host").unwrap();
    for value in [json!(false), json!("true"), json!(1), Value::Null] {
        assert_eq!(action.prepared_restore(|_| Some(&value)), Restore::None);
    }
    assert_eq!(action.prepared_restore(|_| None), Restore::None);
    let confirmed = json!(true);
    assert_eq!(
        action.prepared_restore(|name| (name == "forensic_image_verified").then_some(&confirmed)),
        Restore::Partial
    );
    assert_eq!(
        action.prepared_restore(|_| Some(&confirmed)),
        Restore::Exact
    );
    assert_eq!(action.document().value()["lease"], "none");
    assert_eq!(
        action.document().value()["reversibility"]["restore"],
        "none"
    );
}

#[test]
fn replacing_either_fallback_endpoint_revalidates_the_whole_contract() {
    let read = vector("read-on-critical-host")["catalog"][0].clone();
    let mut first = read.clone();
    first["id"] = json!("primary");
    first["fallback"] = json!("fallback");
    first["arguments"] = json!({"window":"duration", "max":"count"});
    let mut second = read;
    second["id"] = json!("fallback");
    second["arguments"] = json!({"max":"count"});
    let mut catalog =
        Catalog::from_authenticated([document(&first).unwrap(), document(&second).unwrap()])
            .unwrap();

    for (original, key, value) in [
        (&first, "target", json!("identity")),
        (&second, "target", json!("identity")),
        (&first, "arguments", json!({"window":"duration"})),
        (
            &second,
            "arguments",
            json!({"max":"count", "where":"asset"}),
        ),
        (&first, "arguments", json!({"max":"asset"})),
        (&second, "arguments", json!({"max":"asset"})),
        (&first, "fallback", json!("unknown")),
    ] {
        let mut changed = original.clone();
        changed[key] = value;
        error_field(
            catalog.activate_authenticated(document(&changed).unwrap()),
            "/fallback",
        );
        assert_eq!(
            catalog.action("primary").unwrap().document().value(),
            &first
        );
        assert_eq!(
            catalog.action("fallback").unwrap().document().value(),
            &second
        );
    }

    second["arguments"] = json!({});
    catalog
        .activate_authenticated(document(&second).unwrap())
        .unwrap();
    first["arguments"] = json!({});
    catalog
        .activate_authenticated(document(&first).unwrap())
        .unwrap();
    assert_eq!(
        catalog.action("fallback").unwrap().document().value(),
        &second
    );
    assert_eq!(
        catalog.action("primary").unwrap().document().value(),
        &first
    );
}

#[test]
fn authenticated_producer_and_fresh_recheck_are_both_required() {
    let vector = vector("isolate-workstation-mechanical");
    let finding = document(&vector["findings"][0]).unwrap();
    let mut catalog = Catalog::from_authenticated(documents(ISOLATE)).unwrap();
    let producer = "check:known-bad-hash";
    let subject = "host:ws-0412";
    let class = "malware.known_hash";
    error_field(
        catalog.bind_finding(&finding, "agent:triage"),
        "/produced_by",
    );

    let mut wrong = finding.value().clone();
    wrong["produced_by"] = json!("check:unlisted");
    error_field(
        catalog.bind_finding(&document(&wrong).unwrap(), "check:unlisted"),
        "/produced_by",
    );
    wrong = finding.value().clone();
    wrong["subject"] = json!("identity:key");
    error_field(
        catalog.bind_finding(&document(&wrong).unwrap(), producer),
        "/subject",
    );
    wrong = finding.value().clone();
    wrong["strength"] = json!("mechanical");
    assert_eq!(
        error_field(document(&wrong), "/strength").problem,
        Problem::Unsupported
    );

    let mut registry = SensingChecks::default();
    let bound = catalog.bind_finding(&finding, producer).unwrap();
    assert!(bound.counts_for(subject, None));
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::NoAnswer);
    registry.register("host.intrusion", producer, |_| Recheck::Holds);
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::NoAnswer);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    registry.register(class, producer, move |observed| {
        assert_eq!(observed, subject);
        match counter.fetch_add(1, Ordering::Relaxed) {
            0 => Recheck::Holds,
            1 => Recheck::Fails,
            _ => Recheck::NoAnswer,
        }
    });
    assert_eq!(
        registry.recheck(&bound, "host:other", None),
        Recheck::NoAnswer
    );
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::Holds);
    assert_eq!(
        registry.recheck(&bound, "ip_address:192.0.2.1", Some(subject)),
        Recheck::Fails
    );
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::NoAnswer);
    assert_eq!(calls.load(Ordering::Relaxed), 3);

    let mut nonmechanical = vector["finding_classes"][1].clone();
    nonmechanical["producers"][0]["deterministic"] = json!(false);
    catalog
        .activate_authenticated(document(&nonmechanical).unwrap())
        .unwrap();
    let bound = catalog.bind_finding(&finding, producer).unwrap();
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::NoAnswer);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[test]
fn property_class_must_admit_property_subjects_at_every_activation() {
    let fixture = vector("finding-about-a-property");
    let class = fixture["finding_classes"][1].clone();
    let finding_value = fixture["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["class"] == class["id"])
        .unwrap();
    let finding = document(finding_value).unwrap();
    let property = document(&json!({
        "kind": "property", "spec": "adf/0.1", "id": finding_value["property"],
        "statement": "Only managed hosts may connect", "scope": "resource.type == \"server\"",
        "check": "resource.managed", "owner": "person:owner", "verify_every": "1h", "severity": "high",
        "finding_class": class["id"], "replaces": null, "signatures": []
    })).unwrap();

    error_field(
        Catalog::from_authenticated([property.clone()]),
        "/finding_class",
    );
    let mut catalog = Catalog::from_authenticated([property, document(&class).unwrap()]).unwrap();
    let mut changed = class;
    changed["subject"] = json!(["host"]);
    error_field(
        catalog.activate_authenticated(document(&changed).unwrap()),
        "/finding_class",
    );

    let producer = finding_value["produced_by"].as_str().unwrap();
    let bound = catalog.bind_finding(&finding, producer).unwrap();
    let subject = finding_value["subject"].as_str().unwrap();
    assert!(!bound.counts_for(subject, None));
    let mut registry = SensingChecks::default();
    registry.register("property.violated", producer, |_| {
        panic!("property findings never count")
    });
    assert_eq!(registry.recheck(&bound, subject, None), Recheck::NoAnswer);
}
