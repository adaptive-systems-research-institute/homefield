//! Appendix A intake. Callers retain format errors and apply the B.3/B.6
//! rules in context, including the policy checks that precede request intake.

pub(crate) mod condition;
mod scalars;
mod schema;
mod yaml;

pub(crate) use scalars::sha256_digest;
pub(crate) use scalars::{duration, requester, typed_identifier, utc_second};
#[cfg(all(unix, feature = "l8"))]
pub(crate) use schema::grant_proposal_tool_schema;
pub(crate) use {scalars::identifier, schema::is_asset_field};

#[cfg(test)]
mod tests;

use std::{fmt, str::FromStr};

pub use serde_json::Value;

pub(crate) fn supported_additions() -> &'static [&'static str] {
    &[
        #[cfg(feature = "l1")]
        "L1",
        #[cfg(feature = "l2")]
        "L2",
        #[cfg(feature = "l3")]
        "L3",
        #[cfg(feature = "l4")]
        "L4",
        #[cfg(feature = "l5")]
        "L5",
        #[cfg(feature = "l6")]
        "L6",
        #[cfg(feature = "l7")]
        "L7",
        #[cfg(feature = "l8")]
        "L8",
        #[cfg(feature = "l9")]
        "L9",
        #[cfg(feature = "l10")]
        "L10",
        #[cfg(feature = "l11")]
        "L11",
        #[cfg(feature = "l12")]
        "L12",
    ]
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Kind {
    ActionType,
    Grant,
    #[cfg(feature = "l8")]
    GrantProposal,
    Defaults,
    Decision,
    Asset,
    Property,
    FindingClass,
    Finding,
    ActionRequest,
    Approval,
    Evidence,
    Signers,
    Restriction,
    Lift,
    #[cfg(feature = "l7")]
    Layer,
    #[cfg(feature = "l1")]
    Promotion,
    #[cfg(feature = "l10")]
    ToolPin,
}

impl Kind {
    /// The core Appendix A kinds.
    pub const ALL: [Self; 14] = [
        Self::ActionType,
        Self::Grant,
        Self::Defaults,
        Self::Decision,
        Self::Asset,
        Self::Property,
        Self::FindingClass,
        Self::Finding,
        Self::ActionRequest,
        Self::Approval,
        Self::Evidence,
        Self::Signers,
        Self::Restriction,
        Self::Lift,
    ];

    pub(crate) fn uses_rule_signatures(self) -> bool {
        #[cfg(feature = "l1")]
        if self == Self::Promotion {
            return true;
        }
        #[cfg(feature = "l10")]
        if self == Self::ToolPin {
            return true;
        }
        matches!(
            self,
            Self::ActionType
                | Self::FindingClass
                | Self::Grant
                | Self::Property
                | Self::Defaults
                | Self::Signers
                | Self::Lift
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActionType => "action_type",
            Self::Grant => "grant",
            #[cfg(feature = "l8")]
            Self::GrantProposal => "grant_proposal",
            Self::Defaults => "defaults",
            Self::Decision => "decision",
            Self::Asset => "asset",
            Self::Property => "property",
            Self::FindingClass => "finding_class",
            Self::Finding => "finding",
            Self::ActionRequest => "action_request",
            Self::Approval => "approval",
            Self::Evidence => "evidence",
            Self::Signers => "signers",
            Self::Restriction => "restriction",
            Self::Lift => "lift",
            #[cfg(feature = "l7")]
            Self::Layer => "layer",
            #[cfg(feature = "l1")]
            Self::Promotion => "promotion",
            #[cfg(feature = "l10")]
            Self::ToolPin => "tool_pin",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Kind {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        #[cfg(feature = "l7")]
        if name == "layer" {
            return Ok(Self::Layer);
        }
        #[cfg(feature = "l1")]
        if name == "promotion" {
            return Ok(Self::Promotion);
        }
        #[cfg(feature = "l8")]
        if name == "grant_proposal" {
            return Ok(Self::GrantProposal);
        }
        #[cfg(feature = "l10")]
        if name == Self::ToolPin.as_str() {
            return Ok(Self::ToolPin);
        }
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == name)
            .ok_or(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FormatError {
    /// The innermost recognized document kind. When loading a known input,
    /// the expected kind is available even if the input has no readable header.
    pub kind: Option<Kind>,
    /// JSON Pointer. The empty pointer denotes the entire document.
    pub field: String,
    pub problem: Problem,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Yaml,
    Missing,
    Unsupported,
    Invalid,
}

impl FormatError {
    pub(crate) fn new(
        kind: Option<Kind>,
        field: &str,
        problem: Problem,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            field: field.into(),
            problem,
            message: message.into(),
        }
    }

    fn invalid(kind: Kind, field: &str, message: impl Into<String>) -> Self {
        Self::new(Some(kind), field, Problem::Invalid, message)
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = self.kind.map_or("document", Kind::as_str);
        let field = if self.field.is_empty() {
            "(root)"
        } else {
            &self.field
        };
        write!(formatter, "{kind} {field}: {}", self.message)
    }
}

impl std::error::Error for FormatError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Document {
    kind: Kind,
    value: Value,
}

pub(crate) const L12_GRANT_FIELD: &str = "finding_classes";

impl Document {
    pub(crate) fn from_value(value: Value, expected: Kind) -> Result<Self, FormatError> {
        let kind =
            schema::validate_document(&value, Some(expected), "", schema::Mode::Operational)?;
        Ok(Self { kind, value })
    }

    pub(crate) fn from_recorded(value: Value, expected: Kind) -> Result<Self, FormatError> {
        let kind = schema::validate_document(&value, Some(expected), "", schema::Mode::Recorded)?;
        Ok(Self { kind, value })
    }

    pub(crate) fn supported_policy_fields(&self) -> bool {
        schema::supported_policy_fields(self.kind, &self.value)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The exact decoded data model, with explicit nulls and list order.
    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn into_value(self) -> Value {
        self.value
    }

    /// Check the B.3 step 1 match against a selected catalog entry. This
    /// requires no estate reads. The caller selects the action type by ID.
    pub fn validate_request_against(&self, action_type: &Self) -> Result<(), FormatError> {
        let invalid = |field, message| FormatError::invalid(self.kind, field, message);
        if self.kind != Kind::ActionRequest {
            return Err(invalid("/kind", "expected an action_request"));
        }
        if action_type.kind != Kind::ActionType
            || self.value["action_type"] != action_type.value["id"]
        {
            return Err(invalid(
                "/action_type",
                "catalog entry does not match the requested action type",
            ));
        }
        let target = self.value["target"].as_str().expect("validated target");
        let prefix = target
            .split_once(':')
            .expect("validated typed identifier")
            .0;
        if action_type.value["target"] != prefix {
            return Err(invalid(
                "/target",
                "target prefix does not match the action type",
            ));
        }
        let values = self.value["arguments"]
            .as_object()
            .expect("validated argument values");
        let types = action_type.value["arguments"]
            .as_object()
            .expect("validated argument types");
        for (name, declared) in types {
            let field = child("/arguments", name);
            let value = values.get(name).ok_or_else(|| {
                FormatError::new(
                    Some(self.kind),
                    &field,
                    Problem::Missing,
                    "required argument",
                )
            })?;
            schema::validate_argument(declared.as_str().expect("validated type"), value, &field)?;
        }
        if let Some(name) = values.keys().find(|name| !types.contains_key(*name)) {
            return Err(FormatError::new(
                Some(self.kind),
                &child("/arguments", name),
                Problem::Unsupported,
                "undeclared argument",
            ));
        }
        Ok(())
    }
}

/// Parse one operational document. Key material is checked for shape only.
/// Signature verification and version continuity require the policy in force.
pub fn parse_document(input: &str) -> Result<Document, FormatError> {
    parse(input, None, schema::Mode::Operational)
}

/// Parse one operational document in a position where its kind is known.
pub fn parse_document_as(input: &str, expected: Kind) -> Result<Document, FormatError> {
    parse(input, Some(expected), schema::Mode::Operational)
}

/// Decode a signing draft, whose root signature fields may be absent. A
/// draft is data only. Use `parse_document` for operational schema validation.
pub fn decode_signing_draft(input: &str) -> Result<Value, FormatError> {
    yaml::parse(input, None)
}

/// Verify the shape before retaining a specifically nonconforming A.5 record.
/// Normal operational intake still rejects colliding fact names.
pub(crate) fn validate_asset_observation(
    value: &Value,
) -> Result<Option<FormatError>, FormatError> {
    schema::validate_document(
        value,
        Some(Kind::Asset),
        "",
        schema::Mode::EstateObservation,
    )?;
    Ok(schema::asset_fact_collision(&value["facts"], ""))
}

fn parse(input: &str, expected: Option<Kind>, mode: schema::Mode) -> Result<Document, FormatError> {
    let value = yaml::parse(input, expected)?;
    let kind = schema::validate_document(&value, expected, "", mode)?;
    Ok(Document { kind, value })
}

fn child(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}
