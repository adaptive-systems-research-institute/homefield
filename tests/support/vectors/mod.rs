//! The published Appendix C format and the boundary to a conformance evaluator.

mod compare;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    fs,
    path::{Path, PathBuf},
};

use homefield::formats::{Kind, decode_signing_draft, parse_document_as};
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

#[derive(Debug, Deserialize)]
pub struct Vector {
    pub id: String,
    kind: String,
    spec: String,
    uses: String,
    #[serde(flatten)]
    pub inputs: Inputs,
    expected: Map<String, Value>,
    #[serde(skip)]
    path: PathBuf,
}

impl Vector {
    fn load(path: PathBuf) -> Result<Self, String> {
        let describe = |error: &dyn Display| format!("{}: {error}", path.display());
        let text = fs::read_to_string(&path).map_err(|error| describe(&error))?;
        let data = decode_signing_draft(&text).map_err(|error| describe(&error))?;
        let mut vector: Self = serde_json::from_value(data).map_err(|error| describe(&error))?;
        if vector.kind != "vector"
            || vector.spec != "adf/0.1"
            || vector.uses != "core"
            || vector.id.is_empty()
        {
            return Err(describe(&"expected an adf/0.1 core vector with an ID"));
        }
        vector.path = path;
        Ok(vector)
    }

    pub fn compare(&self, actual: &Value) -> Result<(), String> {
        compare::decision(&self.expected, actual)
            .map_err(|differences| format!("{}: {differences}", self.label()))
    }

    /// Call the evaluator before reading the expectations. Also check the
    /// complete operational decision schema, outside the Appendix C projection.
    pub fn check<E: Display>(
        &self,
        evaluate: impl FnOnce(&Inputs) -> Result<Value, E>,
    ) -> Result<(), String> {
        let actual = evaluate(&self.inputs)
            .map_err(|error| format!("{}: evaluator failed: {error}", self.label()))?;
        self.compare(&actual)?;
        parse_document_as(&actual.to_string(), Kind::Decision)
            .map_err(|error| format!("{}: output schema: {error}", self.label()))?;
        Ok(())
    }

    fn label(&self) -> String {
        format!("{} ({})", self.path.display(), self.id)
    }
}

pub fn load_core(conformance: &Path) -> Result<Vec<Vector>, String> {
    let core = conformance.join("core");
    let describe = |error| format!("{}: {error}", core.display());
    let mut paths = Vec::new();
    for entry in fs::read_dir(&core).map_err(describe)? {
        let path = entry.map_err(describe)?.path();
        if path.extension().is_some_and(|ext| ext == "yaml") {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    let mut ids = BTreeSet::new();
    paths
        .into_iter()
        .map(|path| {
            let vector = Vector::load(path)?;
            if !ids.insert(vector.id.clone()) {
                return Err(format!("{}: duplicate vector ID", vector.label()));
            }
            Ok(vector)
        })
        .collect()
}
