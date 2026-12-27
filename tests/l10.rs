use homefield::formats::{Problem, parse_document};
use serde_json::{Value, json};

fn pin() -> Value {
    json!({
        "kind": "tool_pin", "spec": "adf/0.1", "id": "fixture-pin", "adapter": "adapter:fixture",
        "tool": "repair_fixture", "definition_hash": format!("sha256:{}", "1".repeat(64)),
        "replaces": null, "signatures": []
    })
}

#[cfg(not(feature = "l10"))]
#[test]
fn b6_tool_pin_is_unreadable_without_l10() {
    let error = parse_document(&pin().to_string()).unwrap_err();
    assert_eq!(error.problem, Problem::Unsupported);
    assert_eq!(error.field, "/kind");
}

#[cfg(feature = "l10")]
#[test]
fn proposal_tool_pin_schema_is_closed_and_checks_required_fields() {
    let valid = pin();
    assert_eq!(
        parse_document(&valid.to_string()).unwrap().kind().as_str(),
        "tool_pin"
    );
    for field in [
        "id",
        "adapter",
        "tool",
        "definition_hash",
        "replaces",
        "signatures",
    ] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        let error = parse_document(&missing.to_string()).unwrap_err();
        assert_eq!(error.problem, Problem::Missing, "{error}");
        assert_eq!(error.field, format!("/{field}"));
    }
    for (field, invalid) in [
        ("tool", json!("")),
        ("adapter", json!("untyped")),
        ("definition_hash", json!("sha256:bad")),
        ("replaces", json!(true)),
        ("signatures", json!({})),
        ("unknown", json!(true)),
    ] {
        let mut rejected = valid.clone();
        rejected[field] = invalid;
        assert_eq!(
            parse_document(&rejected.to_string()).unwrap_err().field,
            format!("/{field}")
        );
    }
}

#[cfg(feature = "l10")]
#[test]
fn proposal_tool_definition_changes_cover_all_projected_values() {
    use homefield::later::l10::{canonical_definition, definition_hash};

    let source = include_str!("vectors/later/l10/definition.json");
    let definition: Value = serde_json::from_str(source).unwrap();
    let canonical = canonical_definition(&definition).unwrap();
    let digest = definition_hash(&definition).unwrap();
    assert!(source.find("\"name\"").unwrap() < source.find("\"description\"").unwrap());
    assert!(canonical.find("\"description\"").unwrap() < canonical.find("\"name\"").unwrap());
    let reordered: Value = serde_json::from_str(&canonical).unwrap();
    assert_eq!(definition_hash(&reordered).unwrap(), digest);
    let mut hint = definition.clone();
    hint["annotations"] = json!({"readOnlyHint": true});
    assert_eq!(definition_hash(&hint).unwrap(), digest);

    let replacement: Value =
        serde_json::from_str(include_str!("vectors/later/l10/replacement.json")).unwrap();
    assert_ne!(definition_hash(&replacement).unwrap(), digest);
    for (path, change) in [
        ("/name", json!("different_tool")),
        ("/description", json!("Other description")),
        ("/inputSchema/type", json!("array")),
        ("/inputSchema/properties/signature/type", json!("number")),
        ("/inputSchema/properties/signatures/type", json!("object")),
    ] {
        let mut changed = definition.clone();
        *changed.pointer_mut(path).unwrap() = change;
        assert_ne!(definition_hash(&changed).unwrap(), digest, "{path}");
    }
    let mut absent = definition.clone();
    absent.as_object_mut().unwrap().remove("description");
    let mut explicit_null = absent.clone();
    explicit_null["description"] = Value::Null;
    assert_eq!(
        canonical_definition(&absent).unwrap(),
        canonical_definition(&explicit_null).unwrap()
    );

    let numeric: Value = serde_json::from_str(
        r#"{"name":"numeric","inputSchema":{"multipleOf":5e-1,"minimum":-0.0}}"#,
    )
    .unwrap();
    assert_eq!(
        canonical_definition(&numeric).unwrap(),
        r#"{"description":null,"inputSchema":{"minimum":0,"multipleOf":0.5},"name":"numeric"}"#
    );
}
