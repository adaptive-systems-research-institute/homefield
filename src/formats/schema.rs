use std::{collections::BTreeSet, sync::LazyLock};

use regex::Regex;
use serde_json::Map;

use super::{FormatError, Kind, L12_GRANT_FIELD, Problem, Value, child, scalars};

static SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    let schema: Value =
        serde_json::from_str(include_str!("../../schemas/core/documents.schema.json"))
            .expect("built-in Appendix A schema");
    #[cfg(feature = "l1")]
    let schema = {
        let mut schema = schema;
        let l1: Value =
            serde_json::from_str(include_str!("../../schemas/later/promotion.schema.json"))
                .expect("built-in promotion schema");
        schema["$defs"]
            .as_object_mut()
            .expect("core definitions")
            .extend(l1["$defs"].as_object().expect("L1 definitions").clone());
        schema["$defs"]["evidence_activated"]["properties"]["document"]["anyOf"]
            .as_array_mut()
            .expect("activation document kinds")
            .push(serde_json::json!({"$ref": "#/$defs/promotion"}));
        schema
    };
    #[cfg(feature = "l2")]
    let schema = {
        let mut schema = schema;
        let extensions: Map<String, Value> =
            serde_json::from_str(include_str!("../../schemas/later/l2.properties.json"))
                .expect("built-in L2 schema extensions");
        for (definition, properties) in extensions {
            let fields = schema["$defs"][definition]["properties"]
                .as_object_mut()
                .expect("core object definition");
            for (field, shape) in properties.as_object().expect("additional properties") {
                assert!(fields.insert(field.clone(), shape.clone()).is_none());
            }
        }
        schema
    };
    #[cfg(feature = "l4")]
    let schema = {
        let mut schema = schema;
        crate::later::l4::extend_schema(&mut schema);
        schema
    };
    #[cfg(feature = "l5")]
    let schema = {
        let mut schema = schema;
        crate::later::l5::extend_schema(&mut schema);
        schema
    };
    #[cfg(feature = "l6")]
    let schema = {
        let mut schema = schema;
        crate::later::l6::extend_document_schema(&mut schema);
        schema
    };
    #[cfg(feature = "l7")]
    let schema = {
        let mut schema = schema;
        schema["$defs"]["layer"] =
            serde_json::from_str(include_str!("../../schemas/later/l7/layer.schema.json"))
                .expect("built-in L7 schema");
        schema["$defs"]["evidence_activated"]["properties"]["document"]["anyOf"]
            .as_array_mut()
            .expect("activated document kinds")
            .push(serde_json::json!({"$ref": "#/$defs/layer"}));
        schema
    };
    #[cfg(feature = "l11")]
    let schema = {
        let mut schema = schema;
        schema["$defs"]["asset"]["properties"]["decoy"] =
            serde_json::from_str(include_str!("../../schemas/later/l11/decoy.schema.json"))
                .expect("built-in L11 asset field schema");
        schema
    };
    #[cfg(feature = "l10")]
    let schema = with_tool_pins(schema);
    schema
});

#[cfg(feature = "l10")]
fn with_tool_pins(mut schema: Value) -> Value {
    // Resolve the standalone optional schema against the core definitions.
    let source = include_str!("../../schemas/later/l10/tool-pin.schema.json");
    let pin = serde_json::from_str(&source.replace("../../core/documents.schema.json#", "#"))
        .expect("built-in tool pin schema");
    let defs = &mut schema["$defs"];
    defs["tool_pin"] = pin;
    defs["evidence_activated"]["properties"]["document"]["anyOf"]
        .as_array_mut()
        .expect("activation schema lists document kinds")
        .push(serde_json::json!({"$ref": "#/$defs/tool_pin"}));
    schema
}

static DECOY_ACTIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../schemas/later/l11/actions.schema.json"))
        .expect("built-in L11 action schema")
});

static L9_ACTION_FIELDS: LazyLock<Map<String, Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../schemas/later/l9/action-type-fields.json"
    ))
    .expect("built-in L9 action type fields")
});

static L12_GRANT_FIELD_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../schemas/later/l12/finding_classes.json"))
        .expect("built-in L12 grant field schema")
});

static L3_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../schemas/later/l3/extensions.json"))
        .expect("built-in L3 schema extensions")
});

pub(super) fn supported_policy_fields(kind: Kind, value: &Value) -> bool {
    if !cfg!(feature = "l11") && kind == Kind::ActionType && l11_action_field(value).is_some() {
        return false;
    }
    if !cfg!(feature = "l9")
        && kind == Kind::ActionType
        && (is_l9_verb(&value["verb"])
            || L9_ACTION_FIELDS
                .keys()
                .any(|name| value.get(name).is_some()))
    {
        return false;
    }
    cfg!(feature = "l3")
        || L3_SCHEMA[kind.as_str()]
            .as_object()
            .is_none_or(|fields| fields.keys().all(|name| value.get(name).is_none()))
}

fn is_l9_verb(verb: &Value) -> bool {
    matches!(
        verb.as_str(),
        Some(
            "close_finding" | "suppress_detection" | "add_allow_list_entry" | "remove_disposition"
        )
    )
}

fn l11_action_field(value: &Value) -> Option<&'static str> {
    if matches!(value["id"].as_str(), Some("place_decoy" | "remove_decoy")) {
        Some("id")
    } else if value["function"] == "deceive" {
        Some("function")
    } else {
        None
    }
}

#[cfg(feature = "l8")]
static GRANT_PROPOSAL: LazyLock<Value> = LazyLock::new(|| {
    let schema: Value = serde_json::from_str(include_str!(
        "../../schemas/later/l8/grant-proposal.schema.json"
    ))
    .expect("built-in L8 schema");
    #[cfg(feature = "l12")]
    let schema = {
        let mut schema = schema;
        schema["properties"]["grant"]["properties"][L12_GRANT_FIELD] =
            L12_GRANT_FIELD_SCHEMA.clone();
        schema
    };
    schema
});

#[cfg(all(unix, feature = "l8"))]
pub(crate) fn grant_proposal_tool_schema() -> Map<String, Value> {
    fn expand(schema: &Value) -> Value {
        match resolve(schema) {
            Value::Object(fields) => Value::Object(
                fields
                    .iter()
                    .map(|(key, value)| (key.clone(), expand(value)))
                    .collect(),
            ),
            Value::Array(items) => Value::Array(items.iter().map(expand).collect()),
            scalar => scalar.clone(),
        }
    }
    let Value::Object(mut schema) = expand(&GRANT_PROPOSAL) else {
        unreachable!("proposal schema is an object");
    };
    schema.remove("$schema");
    schema
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Operational,
    EstateObservation,
    Recorded,
    #[cfg(test)]
    Illustration,
}

impl Mode {
    pub(super) fn allows_abbreviations(self) -> bool {
        match self {
            Self::Operational | Self::EstateObservation | Self::Recorded => false,
            #[cfg(test)]
            Self::Illustration => true,
        }
    }
}

pub(super) fn validate_document(
    value: &Value,
    expected: Option<Kind>,
    path: &str,
    mode: Mode,
) -> Result<Kind, FormatError> {
    if !value.is_object() {
        return Err(FormatError::new(
            expected,
            path,
            Problem::Invalid,
            "expected a document map",
        ));
    }
    let kind_path = child(path, "kind");
    let name = value.get("kind").ok_or_else(|| {
        FormatError::new(
            expected,
            &kind_path,
            Problem::Missing,
            "required document kind",
        )
    })?;
    let kind: Kind = name
        .as_str()
        .and_then(|name| name.parse().ok())
        .ok_or_else(|| {
            FormatError::new(
                expected,
                &kind_path,
                Problem::Unsupported,
                "expected an Appendix A kind",
            )
        })?;
    if let Some(expected) = expected
        && expected != kind
    {
        return Err(FormatError::invalid(
            expected,
            &kind_path,
            format!("expected {expected}, found {kind}"),
        ));
    }
    #[cfg(feature = "l8")]
    if kind == Kind::GrantProposal {
        validate(&GRANT_PROPOSAL, value, kind, path, mode)?;
        return Ok(kind);
    }
    validate(def(kind.as_str()), value, kind, path, mode)?;
    if kind == Kind::ActionType
        && let Some(field) = l11_action_field(value)
    {
        // Recorded declarations retain their shape for history recovery.
        // The active catalog still checks feature support before use.
        if !cfg!(feature = "l11") && !matches!(mode, Mode::Recorded) {
            return Err(FormatError::new(
                Some(kind),
                &child(path, field),
                Problem::Unsupported,
                "L11 action types require the l11 feature",
            ));
        }
        if field == "id" {
            validate(&DECOY_ACTIONS, value, kind, path, mode)?;
        }
    }
    Ok(kind)
}

pub(super) fn validate_argument(name: &str, value: &Value, path: &str) -> Result<(), FormatError> {
    let definition = match name {
        "asset" => "typed_identifier",
        "address" => "address",
        "count" => "count",
        "duration" => "duration",
        _ => unreachable!("validated argument type"),
    };
    validate(
        def(definition),
        value,
        Kind::ActionRequest,
        path,
        Mode::Operational,
    )
}

fn def(name: &str) -> &'static Value {
    SCHEMA["$defs"]
        .get(name)
        .expect("built-in schema definition")
}

fn resolve(mut schema: &Value) -> &Value {
    while let Some(reference) = schema["$ref"].as_str() {
        #[cfg(feature = "l1")]
        let reference = reference
            .strip_prefix("../core/documents.schema.json")
            .unwrap_or(reference);
        #[cfg(any(feature = "l7", feature = "l8"))]
        let reference = reference
            .strip_prefix("../../core/documents.schema.json")
            .unwrap_or(reference);
        schema = SCHEMA
            .pointer(
                reference
                    .strip_prefix('#')
                    .expect("built-in schema reference"),
            )
            .expect("built-in schema definition");
    }
    schema
}

fn validate(
    schema: &Value,
    value: &Value,
    kind: Kind,
    path: &str,
    mode: Mode,
) -> Result<(), FormatError> {
    let schema = resolve(schema);
    if let Some(alternatives) = schema["anyOf"].as_array() {
        return validate_alternatives(alternatives, value, kind, path, mode);
    }
    let invalid = |message: &str| FormatError::invalid(kind, path, message);
    if let Some(expected) = schema["type"].as_str()
        && !matches_type(expected, value)
    {
        return Err(FormatError::invalid(
            kind,
            path,
            format!("expected {expected}"),
        ));
    }
    if let Some(expected) = schema.get("const")
        && expected != value
    {
        return Err(FormatError::invalid(
            kind,
            path,
            format!("expected {expected}"),
        ));
    }
    if let Some(choices) = schema["enum"].as_array()
        && !choices.contains(value)
    {
        return Err(FormatError::invalid(
            kind,
            path,
            format!("expected one of {}", schema["enum"]),
        ));
    }
    if let Some(format) = schema["format"].as_str() {
        let text = value.as_str().expect("schema-checked string");
        if !scalars::matches(format, text, mode) {
            return Err(FormatError::invalid(
                kind,
                path,
                format!("expected {format}"),
            ));
        }
    } else if let Some(pattern) = schema["pattern"].as_str() {
        let re = Regex::new(pattern).expect("built-in schema pattern");
        if !re.is_match(value.as_str().expect("schema-checked string")) {
            return Err(invalid("invalid string format"));
        }
    }
    if let Some(minimum) = schema["minLength"].as_u64()
        && (value
            .as_str()
            .expect("schema-checked string")
            .chars()
            .count() as u64)
            < minimum
    {
        return Err(invalid("string is too short"));
    }
    if let Some(minimum) = schema["minimum"].as_u64() {
        let number = value.as_number().expect("schema-checked integer");
        // Large positive integers are kept exactly and exceed these schema minima.
        if number.to_string().starts_with('-') || number.as_u64().is_some_and(|n| n < minimum) {
            return Err(FormatError::invalid(
                kind,
                path,
                format!("expected integer at least {minimum}"),
            ));
        }
    }
    if let Some(maximum) = schema["maximum"].as_u64()
        && !value.as_u64().is_some_and(|n| n <= maximum)
    {
        return Err(FormatError::invalid(
            kind,
            path,
            format!("expected integer at most {maximum}"),
        ));
    }
    #[cfg(feature = "l8")]
    if let Some(minimum) = schema["minItems"].as_u64()
        && value.as_array().expect("schema-checked list").len() < minimum as usize
    {
        return Err(FormatError::invalid(
            kind,
            path,
            format!("expected at least {minimum} entries"),
        ));
    }
    if let Some(items) = schema.get("items") {
        let list = value.as_array().expect("schema-checked list");
        if schema["uniqueItems"] == true
            && list
                .iter()
                .enumerate()
                .any(|(index, item)| list[..index].contains(item))
        {
            return Err(invalid("expected distinct items"));
        }
        for (index, item) in list.iter().enumerate() {
            validate(items, item, kind, &format!("{path}/{index}"), mode)?;
        }
    }
    if let Some(object) = value.as_object() {
        validate_fields(schema, value, object, kind, path, mode)?;
    }
    Ok(())
}

fn matches_type(expected: &str, value: &Value) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        // All numbers at the YAML boundary are integers.
        "integer" => value.is_number(),
        _ => unreachable!("unknown built-in schema type {expected}"),
    }
}

fn validate_alternatives(
    alternatives: &[Value],
    value: &Value,
    kind: Kind,
    path: &str,
    mode: Mode,
) -> Result<(), FormatError> {
    // An evidence event has one exact payload. Select it before checking fields
    // so the diagnostic cannot come from a different event with similar fields.
    let event_alternatives = alternatives.iter().filter_map(|alternative| {
        let shape = resolve(alternative);
        Some((shape["properties"]["event"]["const"].as_str()?, shape))
    });
    let mut has_events = false;
    for (event, shape) in event_alternatives {
        has_events = true;
        if value["event"] == event {
            return validate(shape, value, kind, path, mode);
        }
    }
    if has_events {
        let (problem, message) = if value.get("event").is_some() {
            (Problem::Invalid, "unknown A.9 event")
        } else {
            (Problem::Missing, "required field")
        };
        return Err(FormatError::new(
            Some(kind),
            &child(path, "event"),
            problem,
            message,
        ));
    }

    // For discriminated nested documents, report errors from their own kind.
    if let Some(name) = value["kind"].as_str()
        && let Some(shape) = alternatives
            .iter()
            .map(resolve)
            .find(|shape| shape["properties"]["kind"]["const"] == name)
    {
        return validate(shape, value, kind, path, mode);
    }
    let mut best = None;
    for alternative in alternatives {
        let shape = resolve(alternative);
        let Err(err) = validate(shape, value, kind, path, mode) else {
            return Ok(());
        };
        let type_matches = shape["type"]
            .as_str()
            .is_some_and(|expected| matches_type(expected, value));
        let fields_present = shape["properties"].as_object().map_or(0, |fields| {
            fields
                .keys()
                .filter(|name| value.get(name.as_str()).is_some())
                .count()
        });
        let score = (type_matches, fields_present);
        if best.as_ref().is_none_or(|(previous, _)| score > *previous) {
            best = Some((score, err));
        }
    }
    Err(best.expect("nonempty built-in alternatives").1)
}

fn validate_fields(
    schema: &Value,
    value: &Value,
    object: &Map<String, Value>,
    parent_kind: Kind,
    path: &str,
    mode: Mode,
) -> Result<(), FormatError> {
    let properties = schema["properties"].as_object();
    let doc_kind = properties
        .and_then(|properties| properties.get("kind"))
        .and_then(|schema| schema["const"].as_str())
        .and_then(|name| name.parse::<Kind>().ok());
    let kind = doc_kind
        .filter(|kind| object.get("kind").is_some_and(|name| name == kind.as_str()))
        .unwrap_or(parent_kind);
    if doc_kind.is_some() {
        for name in ["kind", "spec"] {
            let field = child(path, name);
            let value = object.get(name).ok_or_else(|| {
                FormatError::new(Some(kind), &field, Problem::Missing, "required field")
            })?;
            validate(&schema["properties"][name], value, kind, &field, mode)?;
        }
    }
    if let Some(required) = schema["required"].as_array() {
        for name in required {
            let name = name.as_str().expect("built-in field name");
            if !object.contains_key(name) {
                return Err(FormatError::new(
                    Some(kind),
                    &child(path, name),
                    Problem::Missing,
                    "required field",
                ));
            }
        }
    }
    for (name, value) in object {
        let field = child(path, name);
        if doc_kind == Some(Kind::ActionType)
            && (cfg!(feature = "l9") || matches!(mode, Mode::Recorded))
            && let Some(rule) = L9_ACTION_FIELDS.get(name)
        {
            validate(rule, value, kind, &field, mode)?;
            continue;
        }
        if doc_kind == Some(Kind::Grant)
            && name == L12_GRANT_FIELD
            && (cfg!(feature = "l12") || matches!(mode, Mode::Recorded))
        {
            validate(&L12_GRANT_FIELD_SCHEMA, value, kind, &field, mode)?;
            continue;
        }
        let extension = doc_kind
            .filter(|_| cfg!(feature = "l3") || matches!(mode, Mode::Recorded))
            .and_then(|kind| L3_SCHEMA[kind.as_str()].get(name));
        if let Some(rule) = properties.and_then(|fields| fields.get(name)).or(extension) {
            // Historical evidence stays readable across feature changes.
            // The embedded policy is checked again when read for execution.
            let field_mode = if matches!(mode, Mode::Operational)
                && doc_kind == Some(Kind::Evidence)
                && name == "document"
                && object["event"] == "activated"
            {
                Mode::Recorded
            } else {
                mode
            };
            validate(rule, value, kind, &field, field_mode)?;
        } else if schema["additionalProperties"] == false {
            return Err(FormatError::new(
                Some(kind),
                &field,
                Problem::Unsupported,
                "unsupported field",
            ));
        } else if let Some(rule) = schema
            .get("additionalProperties")
            .filter(|rule| rule.is_object())
        {
            validate(rule, value, kind, &field, mode)?;
        }
    }
    if let Some(kind) = doc_kind {
        validate_relationships(kind, object, path, mode)?;
    }
    if let Some(condition) = schema.get("if") {
        let branch = if validate(condition, value, kind, path, mode).is_ok() {
            "then"
        } else {
            "else"
        };
        if let Some(rule) = schema.get(branch) {
            validate(rule, value, kind, path, mode)?;
        }
    }
    Ok(())
}

fn validate_relationships(
    kind: Kind,
    object: &Map<String, Value>,
    path: &str,
    mode: Mode,
) -> Result<(), FormatError> {
    let invalid = |field, message| FormatError::invalid(kind, &child(path, field), message);
    #[cfg(feature = "l11")]
    if kind == Kind::Asset
        && object["type"] == "outside_address"
        && object.get("decoy").is_some_and(|flag| flag == true)
    {
        return Err(invalid("decoy", "an outside address cannot be a decoy"));
    }
    match kind {
        #[cfg(feature = "l3")]
        Kind::Defaults => {
            if let Some(hours) = object.get("working_hours") {
                crate::later::l3::WorkingHours::parse(hours).map_err(|(field, reason)| {
                    FormatError::invalid(kind, &child(&child(path, "working_hours"), field), reason)
                })?;
            }
        }
        Kind::ActionType => {
            #[cfg(feature = "l9")]
            crate::later::l9::validate_action(object)
                .map_err(|(field, reason)| invalid(field, reason))?;
            #[cfg(not(feature = "l9"))]
            if !matches!(mode, Mode::Recorded) && is_l9_verb(&object["verb"]) {
                return Err(FormatError::new(
                    Some(kind),
                    &child(path, "verb"),
                    Problem::Unsupported,
                    "requires the l9 feature",
                ));
            }
            if let Some(count) = object.get("reach_count").and_then(Value::as_str)
                && object["arguments"][count] != "count"
            {
                return Err(invalid(
                    "reach_count",
                    "must name a declared count argument",
                ));
            }
            if object["changes_state"] == true
                && object.get("rate_limit").is_none_or(Value::is_null)
            {
                return Err(invalid(
                    "rate_limit",
                    "required for actions that change state",
                ));
            }
            if object["reversibility"]["restore"] == "none" && object["lease"] != "none" {
                return Err(invalid(
                    "lease",
                    "an action with restore none declares lease none",
                ));
            }
            if object["verification"].is_null() == object["unverifiable"].is_null() {
                return Err(invalid(
                    "verification",
                    "supply either a verification condition or a reason",
                ));
            }
            if object["unverifiable"]
                .as_str()
                .is_some_and(|reason| reason.trim().is_empty())
            {
                return Err(invalid("unverifiable", "expected a reason"));
            }
            let preconditions = object["preconditions"]
                .as_array()
                .expect("validated preconditions");
            for (index, condition) in preconditions.iter().enumerate() {
                super::condition::validate(condition.as_str().expect("validated condition text"))
                    .map_err(|error| {
                    FormatError::invalid(kind, &format!("{path}/preconditions/{index}"), error)
                })?;
            }
            if let Some(source) = object["verification"].as_str() {
                super::condition::validate(source).map_err(|error| {
                    FormatError::invalid(kind, &child(path, "verification"), error)
                })?;
            }
            let preparations = object["preparation"]
                .as_array()
                .expect("validated preparations");
            for (index, entry) in preparations.iter().enumerate() {
                let name = entry["confirmed_by"].as_str().expect("validated fact name");
                if is_asset_field(name) {
                    let field = format!("{path}/preparation/{index}/confirmed_by");
                    return Err(FormatError::invalid(
                        kind,
                        &field,
                        "expected a fact name, found a reserved asset field",
                    ));
                }
            }
        }
        #[cfg(feature = "l7")]
        Kind::Layer => {
            let check = |loc: &str, value: &Value| {
                super::condition::validate(value.as_str().expect("validated layer scope"))
                    .map_err(|error| FormatError::invalid(kind, &format!("{path}/{loc}"), error))
            };
            check("scope", &object["scope"])?;
            let mut locks = BTreeSet::new();
            for (index, lock) in object["locks"]
                .as_array()
                .expect("validated layer locks")
                .iter()
                .enumerate()
            {
                let id = lock["id"].as_str().expect("validated layer lock ID");
                if !locks.insert(id) {
                    return Err(FormatError::invalid(
                        kind,
                        &format!("{path}/locks/{index}/id"),
                        "duplicate layer lock ID",
                    ));
                }
                if let Some(scope) = lock.get("scope") {
                    check(&format!("locks/{index}/scope"), scope)?;
                }
            }
            for (index, scope) in object["protected"]
                .as_array()
                .expect("validated layer protections")
                .iter()
                .enumerate()
            {
                check(&format!("protected/{index}"), scope)?;
            }
        }
        Kind::Asset if !matches!(mode, Mode::EstateObservation) => {
            if let Some(error) = asset_fact_collision(&object["facts"], path) {
                return Err(error);
            }
        }
        Kind::FindingClass => {
            let producers = object["producers"].as_array().expect("validated producers");
            let mut ids = BTreeSet::new();
            for (index, producer) in producers.iter().enumerate() {
                let id = producer["id"].as_str().expect("validated producer ID");
                if !ids.insert(id) {
                    let field = format!("{path}/producers/{index}/id");
                    return Err(FormatError::invalid(kind, &field, "duplicate producer"));
                }
            }
        }
        Kind::Finding => {
            if let Some(property) = object["subject"]
                .as_str()
                .and_then(|subject| subject.strip_prefix("property:"))
            {
                if object["property"] != property {
                    return Err(invalid("property", "must name the property in subject"));
                }
                if object["assets"]
                    .as_array()
                    .is_some_and(|assets| !assets.is_empty())
                {
                    return Err(invalid("assets", "must be empty for a property subject"));
                }
            }
        }
        Kind::Decision => validate_decision(object, path, mode)?,
        Kind::Evidence => match object["event"].as_str().expect("validated event") {
            "decided" if !object["document"]["findings"].is_null() => {
                validate(
                    def("finding_ids"),
                    &object["document"]["findings"],
                    Kind::Decision,
                    &format!("{path}/document/findings"),
                    mode,
                )?;
            }
            "approved" if object["document"]["answer"] != "approve" => {
                return Err(FormatError::invalid(
                    kind,
                    &format!("{path}/document/answer"),
                    "expected approve",
                ));
            }
            "rejected" if object["document"]["answer"] != "reject" => {
                return Err(FormatError::invalid(
                    kind,
                    &format!("{path}/document/answer"),
                    "expected reject",
                ));
            }
            "undone" if !object["by"].is_null() && !object["undo_decision"].is_null() => {
                return Err(invalid("undo_decision", "expected one undo authority"));
            }
            // A verified condition can end an action under §8.4 without
            // a person acting or a new undo being executed.
            "undone"
                if object["by"].is_null()
                    && object["undo_decision"].is_null()
                    && (object["result"] != "applied" || object["verified"] != true) =>
            {
                return Err(invalid("undo_decision", "an observed end must be verified"));
            }
            // Section 8.3 recommends a statement for high-band grants.
            // A.9 carries null when the signer gave no statement.
            "activated"
                if !object["statement"].is_null()
                    && object["document"]["highest_band"] != "high" =>
            {
                return Err(invalid(
                    "statement",
                    "only a grant reaching the high band carries a statement",
                ));
            }
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

pub(super) fn asset_fact_collision(facts: &Value, path: &str) -> Option<FormatError> {
    let mut names = BTreeSet::new();
    for (index, fact) in facts
        .as_array()
        .expect("validated facts")
        .iter()
        .enumerate()
    {
        let name = fact["name"].as_str().expect("validated fact name");
        if is_asset_field(name) || !names.insert(name) {
            return Some(FormatError::invalid(
                Kind::Asset,
                &format!("{path}/facts/{index}/name"),
                "fact name matches an asset field or another fact",
            ));
        }
    }
    None
}

pub(crate) fn is_asset_field(name: &str) -> bool {
    def("asset")["properties"].get(name).is_some()
}

fn validate_decision(
    object: &Map<String, Value>,
    path: &str,
    mode: Mode,
) -> Result<(), FormatError> {
    let kind = Kind::Decision;
    let invalid = |field, message| FormatError::invalid(kind, &child(path, field), message);
    let refused = object["outcome"] == "refuse";
    let allowed = object["outcome"] == "allow";
    let asking = object["outcome"] == "require_approval";
    if !refused {
        let autonomy = object["autonomy"].as_str();
        let valid_level = match object["outcome"].as_str() {
            Some("allow") => matches!(autonomy, Some("A1" | "A2" | "A3")),
            Some("require_approval") => autonomy == Some("A1"),
            Some("advise") => autonomy == Some("A0"),
            _ => unreachable!("validated decision outcome"),
        };
        if !valid_level {
            return Err(invalid(
                "autonomy",
                "level must agree with the decision outcome",
            ));
        }
        if (allowed || asking) && object["computed"].is_null() {
            return Err(invalid(
                "computed",
                "required for allow and require_approval",
            ));
        }
        for (field, definition) in [
            ("action_type", "identifier"),
            ("target", "typed_identifier"),
            ("arguments", "argument_values"),
            ("findings", "finding_ids"),
            ("requested_by", "requester"),
            ("request_hash", "hash"),
        ] {
            validate(
                def(definition),
                &object[field],
                kind,
                &child(path, field),
                mode,
            )?;
        }
    } else {
        for field in ["computed", "autonomy"] {
            if !object[field].is_null() {
                return Err(invalid(field, "must be null on a refusal"));
            }
        }
        for field in ["raised_by", "lowered_by"] {
            if object[field]
                .as_array()
                .is_some_and(|rules| !rules.is_empty())
            {
                return Err(invalid(field, "must be empty on a refusal"));
            }
        }
    }
    for (field, required_value) in [
        ("refusal", refused),
        ("approval", asking),
        ("valid_until", allowed),
    ] {
        if object[field].is_null() == required_value {
            return Err(invalid(field, "value must agree with the decision outcome"));
        }
    }
    if !(allowed || asking || object["lease"].is_null()) {
        return Err(invalid(
            "lease",
            "only allow and require_approval carry a lease",
        ));
    }
    let counted = object["approvals"].as_array().expect("validated approvals");
    if counted.is_empty() == (allowed && object["autonomy"] == "A1") {
        return Err(invalid(
            "approvals",
            "counted approvals are required for an allow at A1 and empty otherwise",
        ));
    }
    Ok(())
}
