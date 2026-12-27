//! L10 tool definitions and durable withdrawal state.

mod storage;

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::authority::canonical::{canonical_json, sha256};

pub(crate) use storage::ToolStates;

/// Canonical MCP definition bytes. Optional hints have no policy meaning.
/// Schema values, including nested state and signature fields, are retained.
pub fn canonical_definition(definition: &Value) -> io::Result<String> {
    let name = definition["name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| invalid("tool definition needs a name"))?;
    let description = &definition["description"];
    if !(description.is_null() || description.is_string()) {
        return Err(invalid("tool description must be text or null"));
    }
    let schema = &definition["inputSchema"];
    if !schema.is_object() {
        return Err(invalid("tool inputSchema must be an object"));
    }
    canonical_json(&json!({"name": name, "description": description, "inputSchema": schema}))
        .map_err(io::Error::other)
}

pub fn definition_hash(definition: &Value) -> io::Result<String> {
    Ok(sha256(canonical_definition(definition)?.as_bytes()))
}

/// A local review view of the first change that withdrew a tool. `observed`
/// is absent when the tool definition could not be read.
#[derive(Debug, Deserialize, Serialize)]
pub struct Review {
    pub reviewed: String,
    pub observed: Option<String>,
    pub reason: Withdrawal,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum Withdrawal {
    DefinitionChanged,
    DefinitionUnreadable,
    PinUnreadable,
}

/// The version and definition checked for a particular durable dispatch claim.
#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct CheckedPin {
    pub pin: String,
    pub definition: String,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
