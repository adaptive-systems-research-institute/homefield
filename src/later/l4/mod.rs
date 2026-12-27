//! L4 origin is assigned by ingress and carried forward by the signed ledger.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::formats::{FormatError, Kind, Problem};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    PersonStarted,
    UnattendedAgent,
    OperatorPlaybook,
    Rule,
}

impl Origin {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PersonStarted => "person_started",
            Self::UnattendedAgent => "unattended_agent",
            Self::OperatorPlaybook => "operator_playbook",
            Self::Rule => "rule",
        }
    }

    pub(crate) fn read(document: &Value) -> Option<Self> {
        match document["origin"].as_str()? {
            "person_started" => Some(Self::PersonStarted),
            "unattended_agent" => Some(Self::UnattendedAgent),
            "operator_playbook" => Some(Self::OperatorPlaybook),
            "rule" => Some(Self::Rule),
            _ => None,
        }
    }
}

/// Only the receiving interface or replay of a verified record can bind origin.
#[derive(Clone, Copy)]
pub struct BoundRequest<'a> {
    pub(crate) document: &'a Value,
    pub(crate) origin: Origin,
}

pub(crate) fn bind(request: &mut Value, origin: Option<Origin>) -> Result<(), FormatError> {
    if let Some(fields) = request.as_object_mut() {
        if fields.contains_key("origin") {
            return Err(FormatError::new(
                Some(Kind::ActionRequest),
                "/origin",
                Problem::Invalid,
                "the receiving interface assigns the request origin",
            ));
        }
        if let Some(origin) = origin {
            fields.insert("origin".into(), json!(origin.as_str()));
        }
    }
    Ok(())
}

pub(crate) fn project(from: &Value, into: &mut Value) {
    if let Some(origin) = Origin::read(from) {
        into["origin"] = json!(origin.as_str());
    }
}

pub(crate) fn grant_selector(grant: &Value) -> String {
    match grant["origins"].as_array() {
        None => String::new(),
        Some(origins) if origins.is_empty() => " && false".into(),
        Some(_) => format!(
            " && context has origin && {}.contains(context.origin)",
            grant["origins"]
        ),
    }
}

pub(crate) fn extend_schema(core: &mut Value) {
    let extension: Value =
        serde_json::from_str(include_str!("../../../schemas/later/l4/fields.schema.json"))
            .expect("built-in L4 schema");
    let defs = &mut core["$defs"];
    let extension = &extension["$defs"];
    defs["l4_origin"] = extension["l4_origin"].clone();
    for kind in ["action_request", "decision", "grant"] {
        let properties = extension[kind]["properties"]
            .as_object()
            .expect("L4 schema properties");
        defs[kind]["properties"]
            .as_object_mut()
            .expect("core schema properties")
            .extend(properties.clone());
    }
}
