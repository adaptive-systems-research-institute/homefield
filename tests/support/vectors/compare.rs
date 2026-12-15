use std::{collections::BTreeSet, fmt::Write};

use serde_json::{Map, Value};

pub(super) fn decision(expected: &Map<String, Value>, actual: &Value) -> Result<(), String> {
    let actual = actual
        .as_object()
        .ok_or_else(|| format!("/: expected a decision map, got {actual}"))?;
    let refusal = match expected.get("outcome").and_then(Value::as_str) {
        Some("refuse") => true,
        Some("allow" | "require_approval" | "advise") => false,
        _ => return Err("/outcome: invalid or missing outcome in expected decision".into()),
    };
    let mut differences = String::new();
    for (field, expected) in expected {
        if matches!(
            field.as_str(),
            "id" | "request_hash" | "policy_digest" | "compiled_digest" | "decided" | "reasons"
        ) || refusal && !matches!(field.as_str(), "outcome" | "autonomy" | "refusal")
        {
            continue;
        }
        let actual = actual.get(field).unwrap_or(&Value::Null);
        let pointer = child("", field);
        if matches!(
            field.as_str(),
            "raised_by" | "lowered_by" | "errors" | "approvals"
        ) {
            if !equal_as_sets(expected, actual) {
                record(&mut differences, &pointer, expected, actual);
            }
        } else {
            compare_value(expected, actual, &pointer, &mut differences);
        }
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(differences)
    }
}

fn equal_as_sets(expected: &Value, actual: &Value) -> bool {
    match (expected.as_array(), actual.as_array()) {
        (Some(expected), Some(actual)) => {
            expected.iter().all(|value| actual.contains(value))
                && actual.iter().all(|value| expected.contains(value))
        }
        _ => expected == actual,
    }
}

fn compare_value(expected: &Value, actual: &Value, pointer: &str, differences: &mut String) {
    if expected == actual {
        return;
    }
    if let (Some(expected), Some(actual)) = (expected.as_object(), actual.as_object()) {
        let keys: BTreeSet<_> = expected.keys().chain(actual.keys()).collect();
        for key in keys {
            compare_value(
                expected.get(key).unwrap_or(&Value::Null),
                actual.get(key).unwrap_or(&Value::Null),
                &child(pointer, key),
                differences,
            );
        }
    } else {
        record(differences, pointer, expected, actual);
    }
}

fn child(pointer: &str, field: &str) -> String {
    format!("{pointer}/{}", field.replace('~', "~0").replace('/', "~1"))
}

fn record(differences: &mut String, pointer: &str, expected: &Value, actual: &Value) {
    if !differences.is_empty() {
        differences.push('\n');
    }
    write!(differences, "{pointer}: expected {expected}, got {actual}").unwrap();
}

#[test]
fn changing_any_excluded_field_preserves_equality() {
    use serde_json::json;

    for field in [
        "id",
        "request_hash",
        "policy_digest",
        "compiled_digest",
        "decided",
        "reasons",
    ] {
        let mut expected = json!({"outcome": "allow"});
        expected[field] = json!("original");
        let mut actual = expected.clone();
        actual[field] = json!("changed");
        decision(expected.as_object().unwrap(), &actual).unwrap();
    }
}

#[test]
fn reordering_every_set_preserves_equality() {
    use serde_json::json;

    let expected = json!({
        "outcome": "allow",
        "raised_by": [{"grant": "one", "level": "A2"}, {"default": "moderate.single", "level": "A1"}],
        "lowered_by": [{"lock": "one", "highest": "A1"}, {"lock": "two", "highest": "A2"}],
        "errors": [{"grant": "two", "error": "missing_fact"}, {"lock": "one", "error": "stale_fact"}],
        "approvals": ["sha256:one", "sha256:two"],
        "findings": ["f-one", "f-two"]
    });
    let mut actual = expected.clone();
    for field in ["raised_by", "lowered_by", "errors", "approvals"] {
        actual[field].as_array_mut().unwrap().reverse();
    }
    decision(expected.as_object().unwrap(), &actual).unwrap();

    actual["findings"].as_array_mut().unwrap().reverse();
    let error = decision(expected.as_object().unwrap(), &actual).unwrap_err();
    assert!(error.starts_with("/findings:"), "{error}");
}
