//! Intruder position and trusted scoping under Later L6.

use serde_json::json;

use crate::{catalog::BoundFinding, formats::Value};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Position {
    Outside,
    Foothold,
    Established,
}

impl Position {
    fn declared(class: &Value) -> Option<Self> {
        match class["position"].as_str()? {
            "outside" => Some(Self::Outside),
            "foothold" => Some(Self::Foothold),
            "established" => Some(Self::Established),
            _ => unreachable!("validated class position"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Outside => "outside",
            Self::Foothold => "foothold",
            Self::Established => "established",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PositionEvidence {
    deepest: Option<(Position, bool)>,
}

impl PositionEvidence {
    pub(crate) fn derive<'a>(findings: impl IntoIterator<Item = &'a BoundFinding<'a>>) -> Self {
        let mut deepest = None;
        for finding in findings {
            let Some(position) = Position::declared(finding.class().value()) else {
                return Self::default();
            };
            let scoped = trusted_mark(finding);
            deepest = match deepest {
                Some((previous, all_scoped)) if previous > position => Some((previous, all_scoped)),
                Some((previous, all_scoped)) if previous == position => {
                    Some((position, scoped && all_scoped))
                }
                _ => Some((position, scoped)),
            };
        }
        Self { deepest }
    }

    pub fn position(self) -> Option<&'static str> {
        self.deepest.map(|(position, _)| position.name())
    }

    pub fn all_deepest_scoped(self) -> bool {
        self.deepest.is_some_and(|(_, scoped)| scoped)
    }

    pub(crate) fn lock_matches(self, positions: &[Value]) -> bool {
        self.position().is_none_or(|position| {
            !self.all_deepest_scoped() && positions.iter().any(|listed| listed == position)
        })
    }

    pub(crate) fn add_context(self, context: &mut Value) {
        context["position"] = json!(self.position().unwrap_or("unknown"));
        context["all_deepest_scoped"] = json!(self.all_deepest_scoped());
    }
}

fn trusted_mark(finding: &BoundFinding<'_>) -> bool {
    let value = finding.document().value();
    let producer = value["produced_by"].as_str().expect("bound producer");
    // Binding authenticated produced_by. A third-party name in the same
    // document supplies no independent authentication for that person's mark.
    value["scoped"] == producer
        && (producer.starts_with("person:")
            || (finding.is_deterministic()
                && !producer.starts_with("agent:")
                && !producer.starts_with("model:")))
}

pub(crate) fn grant_selector(positions: &Value) -> String {
    if positions
        .as_array()
        .expect("validated positions")
        .is_empty()
    {
        "false".into()
    } else {
        format!("{positions}.contains(context.position)")
    }
}

pub(crate) fn lock_selector(positions: &Value) -> String {
    format!(
        r#"(context.position == "unknown" || (!context.all_deepest_scoped && {}))"#,
        grant_selector(positions)
    )
}

pub(crate) fn add_context_schema(schema: &mut Value) {
    schema["position"] = json!({"type": "String"});
    schema["all_deepest_scoped"] = json!({"type": "Boolean"});
}

pub(crate) fn extend_document_schema(schema: &mut Value) {
    let overlay: Value =
        serde_json::from_str(include_str!("../../../schemas/later/l6/fields.json"))
            .expect("built-in L6 schema");
    let merge = |target: &mut Value, source: &Value| {
        let target = target.as_object_mut().expect("schema map to extend");
        for (name, value) in source.as_object().expect("L6 schema map") {
            assert!(!target.contains_key(name), "schema already defines {name}");
            target.insert(name.clone(), value.clone());
        }
    };
    merge(&mut schema["$defs"], &overlay["$defs"]);
    for (name, fields) in overlay["fields"].as_object().expect("L6 field map") {
        merge(&mut schema["$defs"][name]["properties"], fields);
    }
}
