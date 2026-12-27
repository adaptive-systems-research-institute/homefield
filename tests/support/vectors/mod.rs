//! The published Appendix C format and the boundary to a conformance evaluator.

pub(super) mod compare;

use super::vector_inputs::Inputs;

use std::{
    collections::BTreeSet,
    fmt::Display,
    fs,
    path::{Path, PathBuf},
};

use homefield::formats::{Kind, decode_signing_draft, parse_document_as};
use serde::Deserialize;
use serde_json::{Map, Value};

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
    fn load(path: PathBuf, uses: &str) -> Result<Self, String> {
        let describe = |error: &dyn Display| format!("{}: {error}", path.display());
        let text = fs::read_to_string(&path).map_err(|error| describe(&error))?;
        let data = decode_signing_draft(&text).map_err(|error| describe(&error))?;
        let mut vector: Self = serde_json::from_value(data).map_err(|error| describe(&error))?;
        if vector.kind != "vector"
            || vector.spec != "adf/0.1"
            || vector.uses != uses
            || vector.id.is_empty()
        {
            return Err(describe(&format!(
                "expected an adf/0.1 {uses} vector with an ID"
            )));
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
    ) -> Result<Value, String> {
        let actual = evaluate(&self.inputs)
            .map_err(|error| format!("{}: evaluator failed: {error}", self.label()))?;
        self.compare(&actual)?;
        parse_document_as(&actual.to_string(), Kind::Decision)
            .map_err(|error| format!("{}: output schema: {error}", self.label()))?;
        Ok(actual)
    }

    fn label(&self) -> String {
        format!("{} ({})", self.path.display(), self.id)
    }
}

pub fn load_core(conformance: &Path) -> Result<Vec<Vector>, String> {
    load_folder(&conformance.join("core"), "core")
}

pub fn load_folder(folder: &Path, uses: &str) -> Result<Vec<Vector>, String> {
    let describe = |error| format!("{}: {error}", folder.display());
    let mut paths = Vec::new();
    for entry in fs::read_dir(folder).map_err(describe)? {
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
            let vector = Vector::load(path, uses)?;
            if !ids.insert(vector.id.clone()) {
                return Err(format!("{}: duplicate vector ID", vector.label()));
            }
            Ok(vector)
        })
        .collect()
}
