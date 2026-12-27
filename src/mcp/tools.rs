use rmcp::model::Tool;
use serde_json::{Value, json};

use super::local::Role;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    SubmitFinding,
    ReadMap,
    ReadFindings,
    PreviewAction,
    RequestAction,
    ReadDecision,
    #[cfg(feature = "l8")]
    ProposeGrant,
}

impl Operation {
    pub(super) const fn for_role(role: Role) -> &'static [Self] {
        match role {
            Role::Reader => &[Self::SubmitFinding],
            Role::Planner => &[
                Self::ReadMap,
                Self::ReadFindings,
                Self::PreviewAction,
                Self::RequestAction,
                Self::ReadDecision,
                #[cfg(feature = "l8")]
                Self::ProposeGrant,
            ],
        }
    }

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::SubmitFinding => "submit_finding",
            Self::ReadMap => "read_map",
            Self::ReadFindings => "read_findings",
            Self::PreviewAction => "preview_action",
            Self::RequestAction => "request_action",
            Self::ReadDecision => "read_decision",
            #[cfg(feature = "l8")]
            Self::ProposeGrant => "propose_grant",
        }
    }

    pub(super) fn schema(self, shadow: bool) -> Tool {
        let string = || json!({"type":"string"});
        let (description, mut properties, mut required) = match self {
            Self::SubmitFinding => (
                "Submit an ADF finding from the authenticated reader.",
                json!({
                    "kind": {"const":"finding"},
                    "spec": {"const":"adf/0.1"},
                    "id": string(),
                    "class": string(),
                    "subject": string(),
                    "assets": {"type":"array","items":string()},
                    "property": {"type":["string","null"]},
                    "produced_by": string(),
                    "sources": {"type":"array","items":string()},
                    "observed": string(),
                    "evidence_ref": {"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
                }),
                json!([
                    "kind",
                    "spec",
                    "id",
                    "class",
                    "subject",
                    "assets",
                    "property",
                    "produced_by",
                    "sources",
                    "observed",
                    "evidence_ref"
                ]),
            ),
            Self::ReadMap => (
                "List current estate references, criticality and dependencies.",
                json!({}),
                json!([]),
            ),
            Self::ReadFindings => (
                "List structured findings and their citations.",
                json!({}),
                json!([]),
            ),
            Self::RequestAction | Self::PreviewAction => (
                match self {
                    Self::PreviewAction => {
                        "Record a non-executable shadow decision for this typed candidate. Compare its computed band and restore value."
                    }
                    _ => "Send a typed action request to the gate and record its decision.",
                },
                json!({
                    "action_type": string(),
                    "target": string(),
                    "arguments": {"type":"object","additionalProperties":{"type":["string","integer"]}},
                    "findings": {"type":"array","items":string()},
                    "requested": string(),
                }),
                json!([
                    "action_type",
                    "target",
                    "arguments",
                    "findings",
                    "requested"
                ]),
            ),
            #[cfg(feature = "l8")]
            Self::ProposeGrant => {
                return Tool::new(
                    self.name(),
                    "Submit an unsigned grant proposal citing references from read_findings.",
                    crate::formats::grant_proposal_tool_schema(),
                );
            }
            Self::ReadDecision => (
                "Read one of this planner's recorded decisions by gate-issued ID.",
                json!({"id": {"type":"string","pattern":"^d-[0-9]+$"}}),
                json!(["id"]),
            ),
        };
        #[cfg(feature = "l5")]
        if matches!(self, Self::SubmitFinding) {
            properties["confidence"] =
                crate::later::l5::finding_schema()["properties"]["confidence"].take();
        }
        #[cfg(feature = "l6")]
        if matches!(self, Self::SubmitFinding) {
            properties["scoped"] = string();
        }
        if shadow && matches!(self, Self::PreviewAction | Self::RequestAction) {
            properties["cost"] = json!({
                "type": "object",
                "properties": {
                    "tokens": {"type": "integer", "minimum": 0},
                    "seconds": {"type": "integer", "minimum": 0}
                },
                "required": ["tokens", "seconds"],
                "additionalProperties": false
            });
            required
                .as_array_mut()
                .expect("required tool fields")
                .push(json!("cost"));
        }
        let schema = json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        });
        Tool::new(self.name(), description, as_object(schema))
    }
}

fn as_object(value: Value) -> serde_json::Map<String, Value> {
    match value {
        Value::Object(object) => object,
        _ => unreachable!("tool input schema must be an object"),
    }
}
