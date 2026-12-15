//! Inputs shared by the published runner and local fixtures.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

#[derive(Debug, PartialEq)]
pub enum Read<T> {
    Readable(T),
    Unreadable,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Read<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Marker {
            Unreadable,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input<T> {
            Marker(Marker),
            Readable(T),
        }

        Ok(match Input::deserialize(deserializer)? {
            Input::Marker(Marker::Unreadable) => Self::Unreadable,
            Input::Readable(value) => Self::Readable(value),
        })
    }
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Recheck {
    Holds,
    Fails,
    NoAnswer,
}

#[derive(Debug, Deserialize)]
pub struct State {
    pub now: String,
    pub pause: Read<bool>,
    pub rate_limit_counts: Read<BTreeMap<String, Read<u64>>>,
    pub rechecks: Read<BTreeMap<String, Read<Recheck>>>,
    #[serde(flatten)]
    pub pass: Pass,
}

#[derive(Debug)]
pub enum Pass {
    First,
    Second {
        asking_decision: String,
        /// Treat the answers as validly signed with approval-capable keys and
        /// submitted before the deadline. The evaluator still filters them.
        approvals: Vec<Value>,
    },
}

impl<'de> Deserialize<'de> for Pass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SecondPass {
            asking_decision: String,
            approvals: Vec<Value>,
        }

        // Only the absence of both fields selects the first pass.
        let fields = Map::deserialize(deserializer)?;
        if fields.is_empty() {
            return Ok(Self::First);
        }
        let second: SecondPass =
            serde_json::from_value(Value::Object(fields)).map_err(serde::de::Error::custom)?;
        Ok(Self::Second {
            asking_decision: second.asking_decision,
            approvals: second.approvals,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct Inputs {
    pub catalog: Read<Vec<Value>>,
    pub finding_classes: Read<Vec<Value>>,
    pub defaults: Read<Map<String, Value>>,
    pub grants: Read<Vec<Value>>,
    pub estate: Read<Vec<Value>>,
    pub findings: Read<Vec<Value>>,
    pub state: State,
    // The gate owns request validation, including when to perform it.
    pub request: Value,
    #[serde(skip)]
    pub assumptions: Assumptions,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Assumptions {
    pub policy_signatures_valid: bool,
    pub signer_list_readable: bool,
    pub ledger_writable: bool,
}

impl Default for Assumptions {
    fn default() -> Self {
        Self {
            policy_signatures_valid: true,
            signer_list_readable: true,
            ledger_writable: true,
        }
    }
}
