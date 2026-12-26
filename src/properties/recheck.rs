use std::{collections::BTreeMap, sync::Arc};

use chrono::{DateTime, Utc};

use crate::{
    authority::canonical::document_hash,
    catalog::{Catalog, Recheck, SensingChecks},
    estate::snapshot::Snapshot,
    formats::Document,
    gate::facts::FactSchema,
};

use super::{AssetResult, CheckResult, Finding, FindingOutcome, PRODUCER, evaluate::Check};

/// Run the original scoped check on one staged observation of the task's subject.
pub(crate) fn check_task(
    schema: &FactSchema,
    property: &Document,
    task: &Finding,
    snapshot: &Snapshot,
    now: DateTime<Utc>,
) -> std::io::Result<CheckResult> {
    let check = Check::compile(schema, property)?;
    let (mut report, _) = check.evaluate(
        &task.version,
        Ok(snapshot),
        "source:harden-copy",
        now,
        &Default::default(),
        Some(&task.subject),
    );
    match report.assets.remove(&task.subject) {
        Some(AssetResult::Checked(result)) => Ok(result),
        Some(AssetResult::ScopeUnverified(gap)) => Ok(CheckResult::Unverified(gap)),
        _ => Err(super::invalid(
            "task subject is absent or outside the property's scope",
        )),
    }
}

/// Register property rechecks for one gate pass. Supply the verifier evidence
/// for the cited findings, and the authenticated catalog, readable estate
/// and clock for this pass. A recheck requires the signed version that raised
/// the violation to still be in force.
pub fn checks(
    catalog: &Catalog,
    schema: Arc<FactSchema>,
    snapshot: Arc<Snapshot>,
    now: DateTime<Utc>,
    evidence: &[Finding],
) -> SensingChecks {
    let mut checks = SensingChecks::for_observation(now);
    let mut by_class = BTreeMap::<_, BTreeMap<_, _>>::new();
    for entry in evidence
        .iter()
        .filter(|entry| entry.outcome == FindingOutcome::Violation)
    {
        let Some(property) = catalog.property(&entry.property) else {
            continue;
        };
        if property.value()["finding_class"] != entry.class
            || document_hash(property.value()).as_ref().ok() != Some(&entry.version)
        {
            continue;
        }
        let Ok(document) = entry.document() else {
            continue;
        };
        let id = document.value()["id"]
            .as_str()
            .expect("validated finding ID");
        by_class
            .entry(entry.class.as_str())
            .or_default()
            .insert(id.to_owned(), (document, property.clone()));
    }
    for (class, properties) in by_class {
        let schema = Arc::clone(&schema);
        let snapshot = Arc::clone(&snapshot);
        checks.register_finding(class, PRODUCER, move |finding| {
            let value = finding.value();
            let id = value["id"].as_str().expect("validated finding ID");
            let Some((original, property)) = properties.get(id) else {
                return Recheck::NoAnswer;
            };
            if original.value() != value {
                return Recheck::NoAnswer;
            }
            let subject = value["subject"].as_str().expect("validated subject");
            let Some(asset) = snapshot.asset(subject, now) else {
                return Recheck::NoAnswer;
            };
            Check::compile(&schema, property)
                .map_or(Recheck::NoAnswer, |check| check.recheck(asset))
        });
    }
    checks
}
