//! L5 adds a producer-reported confidence test to grant applicability.

use serde_json::Value;

use crate::gate::strength::CountedFindings;

pub(crate) fn extend_schema(schema: &mut Value) {
    for (kind, mut extension) in [
        ("finding", finding_schema()),
        (
            "grant",
            serde_json::from_str(include_str!("../../../schemas/later/l5/grant.schema.json"))
                .expect("built-in L5 grant schema"),
        ),
    ] {
        schema["$defs"][kind]["properties"]
            .as_object_mut()
            .expect("core document properties")
            .append(
                extension["properties"]
                    .as_object_mut()
                    .expect("L5 field properties"),
            );
    }
}

pub(crate) fn finding_schema() -> Value {
    serde_json::from_str(include_str!(
        "../../../schemas/later/l5/finding.schema.json"
    ))
    .expect("built-in L5 finding schema")
}

/// An empty counted set or a missing report cannot satisfy any floor.
pub(crate) fn lowest_confidence(counted: &CountedFindings<'_>) -> Option<i64> {
    let mut reports = counted
        .documents()
        .map(|finding| finding.value()["confidence"].as_i64());
    let first = reports.next()??;
    reports.try_fold(first, |lowest, report| Some(lowest.min(report?)))
}

pub(crate) fn grant_condition(grant: &Value) -> String {
    grant["minimum_confidence"]
        .as_i64()
        .map_or_else(String::new, |floor| {
            format!(" && context has lowest_confidence && context.lowest_confidence >= {floor}")
        })
}
