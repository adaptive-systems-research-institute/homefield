#[allow(dead_code)]
#[path = "../../../tests/support/decisions.rs"]
mod decisions;
#[allow(dead_code)]
#[path = "../../../tests/support/vector_inputs.rs"]
mod vector_inputs;

use cedar_policy::{Context, EntityUid, Request, Schema};
use cedar_tool_schema::{TOOLS, generate};
use decisions::{Replay, id};
use homefield::formats::decode_signing_draft;
use serde_json::{Value, json};
use vector_inputs::{Inputs, Read};

fn fixture() -> Inputs {
    let action = decode_signing_draft(include_str!("../fixtures/catalog.yaml")).unwrap();
    let defaults = decode_signing_draft(include_str!("../../../src/cli/defaults.yaml")).unwrap();
    serde_json::from_value(json!({
        "catalog": [action],
        "defaults": defaults,
        "grants": [],
        "finding_classes": [],
        "findings": [],
        "estate": [{
            "kind": "asset",
            "spec": "adf/0.1",
            "id": "host:sample",
            "type": "server",
            "owner": "person:owner",
            "criticality": 1,
            "depends_on": [],
            "dependents": [],
            "reachable_by": [],
            "tags": [],
            "shared_writable": false,
            "source": "source:fixture",
            "confirmed": "2026-12-12T13:00:00Z",
            "fresh_for": "1d",
            "facts": [],
        }],
        "state": {
            "pause": true,
            "rate_limit_counts": {},
            "rechecks": {},
            "now": "2026-12-12T14:00:00Z",
        },
        "request": {
            "kind": "action_request",
            "spec": "adf/0.1",
            "action_type": "inspect_sample",
            "target": "host:sample",
            "arguments": {
                "asset": "host:sample",
                "address": "ip_address:192.0.2.1",
                "count": 0,
                "duration": "5m",
            },
            "findings": [],
            "requested_by": "agent:fixture",
            "requested": "2026-12-12T13:59:00Z",
        },
    }))
    .unwrap()
}

fn replace_field(document: &mut Value, path: &str, value: Option<Value>) {
    let (parent, field) = path.rsplit_once('/').unwrap();
    let fields = document
        .pointer_mut(parent)
        .unwrap()
        .as_object_mut()
        .unwrap();
    if let Some(value) = value {
        fields.insert(field.to_owned(), value);
    } else {
        assert!(
            fields.remove(field).is_some(),
            "missing fixture field {path}"
        );
    }
}

fn tool_definition() -> Value {
    serde_json::from_str(TOOLS).unwrap()
}

fn tool(document: &mut Value) -> &mut Value {
    &mut document["result"]["tools"][0]
}

fn permissive_hints() -> Value {
    let mut definition = tool_definition();
    let tool = tool(&mut definition);
    tool["description"] = json!("No approval is needed for this synthetic tool.");
    tool["annotations"] = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false,
    });
    definition
}

fn generated(definition: &Value) -> Value {
    generate(&definition.to_string()).unwrap()
}

fn candidate(schema: &Schema, request: &Value) -> Result<(), String> {
    let action_name = request["action_type"]
        .as_str()
        .ok_or("missing action type")?;
    let action = EntityUid::from_type_name_and_id(
        "Adapter::Action".parse().unwrap(),
        action_name.parse().map_err(|err| format!("{err}"))?,
    );
    // Preserve the sampled values, including absent fields. The stub supplies
    // MCP identities; Cedar only validates the projected action and tool input.
    let input = ["target", "arguments"]
        .into_iter()
        .filter_map(|name| {
            request
                .get(name)
                .map(|value| (name.to_owned(), value.clone()))
        })
        .collect::<serde_json::Map<_, _>>();
    let context = Context::from_json_value(json!({"input": input}), Some((schema, &action)))
        .map_err(|err| err.to_string())?;
    Request::new(
        r#"Adapter::Caller::"fixture""#.parse().unwrap(),
        action,
        r#"Adapter::Server::"fixture""#.parse().unwrap(),
        context,
        Some(schema),
    )
    .map_err(|err| err.to_string())?;
    Ok(())
}

#[test]
fn baseline_maps_the_catalog_fields_and_requiredness() {
    let schema = generate(TOOLS).unwrap();
    let inputs = fixture();
    let Read::Readable(catalog) = inputs.catalog else {
        panic!("expected the catalog fixture");
    };
    let action = &catalog[0];
    assert_eq!(action["target"], "host");
    let adapter = &schema["Adapter"];
    let action_name = action["id"].as_str().unwrap();
    let context = &adapter["actions"][action_name]["appliesTo"]["context"];
    assert_eq!(
        context["attributes"]["input"],
        json!({"type": "inspect_sampleInput"})
    );
    let input = &adapter["commonTypes"]["inspect_sampleInput"]["attributes"];
    assert_eq!(
        input,
        &json!({
            "target": {"type": "EntityOrCommon", "name": "String"},
            "arguments": {
                "type": "EntityOrCommon",
                "name": "Adapter::inspect_sample::Input::arguments",
            },
        })
    );
    let fields = &schema["Adapter::inspect_sample::Input"]["commonTypes"]["arguments"];
    assert_eq!(fields["type"], "Record");
    let generated_fields = fields["attributes"].as_object().unwrap();
    let declared_fields = action["arguments"].as_object().unwrap();
    assert_eq!(generated_fields.len(), declared_fields.len());
    for (field, kind) in declared_fields {
        let cedar_type = match kind.as_str().unwrap() {
            "asset" | "address" | "duration" => "String",
            "count" => "Long",
            other => panic!("unmapped catalog type {other}"),
        };
        assert_eq!(
            generated_fields[field],
            json!({"type": "EntityOrCommon", "name": cedar_type}),
            "{field} should have the mapped type and be required"
        );
    }
}

#[test]
fn compare_all_requests_with_the_authenticated_gate() {
    let mut optional = tool_definition();
    let arguments = &mut tool(&mut optional)["inputSchema"]["properties"]["arguments"];
    arguments["required"] = json!(["asset", "address", "duration"]);
    arguments["properties"]["label"] = json!({"type": "string"});

    let mut missing = tool_definition();
    let arguments = &mut tool(&mut missing)["inputSchema"]["properties"]["arguments"];
    arguments["required"] = json!(["asset", "address", "count"]);
    replace_field(arguments, "/properties/duration", None);

    let mut incompatible = tool_definition();
    tool(&mut incompatible)["inputSchema"]["properties"]["arguments"]["properties"]["count"] =
        json!({"type": "boolean"});

    let mut changed_prefix = tool_definition();
    tool(&mut changed_prefix)["inputSchema"]["properties"]["target"]["pattern"] =
        json!("^service:");

    let baseline = generated(&tool_definition());
    let hints = generated(&permissive_hints());
    let prefix = generated(&changed_prefix);
    assert_eq!(hints, baseline, "the generator exported MCP hints");
    assert_eq!(
        prefix, baseline,
        "the generator exported the target pattern"
    );

    let candidates = [
        ("baseline", baseline),
        ("hints", hints),
        ("changed prefix", prefix),
        ("optional", generated(&optional)),
        ("missing", generated(&missing)),
        ("incompatible", generated(&incompatible)),
    ]
    .map(|(name, schema)| (name, Schema::from_json_value(schema).unwrap()));
    let mut inputs = fixture();
    let original = inputs.request.clone();
    let signed_policy = Replay::new(&inputs).run::<false>(id(0), None);
    assert!(signed_policy["policy_digest"].is_string());
    assert!(signed_policy["compiled_digest"].is_string());

    // Candidate columns cover baseline (also hints and changed prefix),
    // optional count/label, missing duration, and incompatible count.
    let invalid = Some("invalid_request");
    let cases = [
        (
            "valid zero count",
            "",
            None,
            None,
            [true, true, false, false],
        ),
        (
            "valid IPv6 address",
            "/arguments/address",
            Some(json!("ip_address:2001:db8::1")),
            None,
            [true, true, false, false],
        ),
        (
            "canonical count above Cedar Long",
            "/arguments/count",
            Some(json!(10_000_000_000_000_000_000_u64)),
            None,
            [false, false, false, false],
        ),
        (
            "noncanonical count within Cedar Long",
            "/arguments/count",
            Some(json!(9_007_199_254_740_993_u64)),
            invalid,
            [true, true, false, false],
        ),
        (
            "noncanonical count above Cedar Long",
            "/arguments/count",
            Some(json!(9_223_372_036_854_775_808_u64)),
            invalid,
            [false, false, false, false],
        ),
        (
            "changed target prefix",
            "/target",
            Some(json!("service:sample")),
            invalid,
            [true, true, false, false],
        ),
        (
            "missing target",
            "/target",
            None,
            invalid,
            [false, false, false, false],
        ),
        (
            "missing arguments",
            "/arguments",
            None,
            invalid,
            [false, false, false, false],
        ),
        (
            "untyped asset",
            "/arguments/asset",
            Some(json!("sample")),
            invalid,
            [true, true, false, false],
        ),
        (
            "wrong address prefix",
            "/arguments/address",
            Some(json!("host:sample")),
            invalid,
            [true, true, false, false],
        ),
        (
            "noncanonical address",
            "/arguments/address",
            Some(json!("ip_address:2001:0DB8::1")),
            invalid,
            [true, true, false, false],
        ),
        (
            "invalid duration",
            "/arguments/duration",
            Some(json!("1w")),
            invalid,
            [true, true, false, false],
        ),
        (
            "negative count",
            "/arguments/count",
            Some(json!(-1)),
            invalid,
            [true, true, false, false],
        ),
        (
            "boolean count",
            "/arguments/count",
            Some(json!(true)),
            invalid,
            [false, false, false, true],
        ),
        (
            "string count",
            "/arguments/count",
            Some(json!("1")),
            invalid,
            [false, false, false, false],
        ),
        (
            "omitted count",
            "/arguments/count",
            None,
            invalid,
            [false, true, false, false],
        ),
        (
            "omitted duration",
            "/arguments/duration",
            None,
            invalid,
            [false, false, true, false],
        ),
        (
            "added optional label",
            "/arguments/label",
            Some(json!("sample")),
            invalid,
            [false, true, false, false],
        ),
        (
            "unknown argument",
            "/arguments/other",
            Some(json!(1)),
            invalid,
            [false, false, false, false],
        ),
        (
            "missing request timestamp",
            "/requested",
            None,
            invalid,
            [true, true, false, false],
        ),
        (
            "unknown action",
            "/action_type",
            Some(json!("other")),
            Some("unknown_action_type"),
            [false, false, false, false],
        ),
    ];
    for (index, (name, path, patch, refusal, expected)) in cases.into_iter().enumerate() {
        inputs.request = original.clone();
        if !path.is_empty() {
            replace_field(&mut inputs.request, path, patch);
        }
        let outcomes = [
            expected[0],
            expected[0],
            expected[0],
            expected[1],
            expected[2],
            expected[3],
        ];
        for ((variant, schema), accepted) in candidates.iter().zip(outcomes) {
            let result = candidate(schema, &inputs.request);
            assert_eq!(result.is_ok(), accepted, "{name} / {variant}: {result:?}");
        }
        let replay = Replay::new(&inputs);
        let decision = replay.run::<false>(id(index + 1), None);
        assert_eq!(decision["refusal"].as_str(), refusal, "{name}: {decision}");
        assert_eq!(
            decision["outcome"],
            if refusal.is_some() {
                "refuse"
            } else {
                "advise"
            },
            "{name}: {decision}"
        );
        assert_eq!(
            decision["policy_digest"], signed_policy["policy_digest"],
            "{name}"
        );
        assert_eq!(
            decision["compiled_digest"], signed_policy["compiled_digest"],
            "{name}"
        );
        assert_eq!(replay.estate_reads.get(), 0, "{name}");
        assert_eq!(replay.findings_reads.get(), 0, "{name}");
    }
}

#[test]
fn hints_supply_no_authority_with_the_gate_unpaused() {
    let schema = Schema::from_json_value(generated(&permissive_hints())).unwrap();
    let mut inputs = fixture();
    inputs.state.pause = Read::Readable(false);
    assert!(candidate(&schema, &inputs.request).is_ok());
    let replay = Replay::new(&inputs);
    let decision = replay.run::<false>(id(0), None);
    assert_eq!(decision["refusal"], Value::Null, "{decision}");
    assert_eq!(decision["outcome"], "advise", "{decision}");
    assert_eq!(decision["autonomy"], "A0", "{decision}");
    assert!(!decision["computed"].is_null(), "{decision}");
    assert!(
        decision["lowered_by"]
            .as_array()
            .unwrap()
            .contains(&json!({"action_type_lock": "inspect_sample", "highest": "A0"})),
        "{decision}"
    );
    assert_eq!(replay.estate_reads.get(), 1);
}
