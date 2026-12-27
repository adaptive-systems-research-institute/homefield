use std::collections::{BTreeMap, BTreeSet};
use std::io;

use chrono::{DateTime, Utc};

use crate::{
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, Value, condition},
    gate::{
        conditions::{CompiledCondition, ConditionFailure, ConditionUse, ConditionValue, Level},
        facts::{FactError, FactSchema, FactSnapshot},
        regret::duration_seconds,
    },
};

use super::{AssetResult, CheckResult, Finding, FindingOutcome, Gap, Report, invalid};

pub(super) struct Check<'a> {
    schema: &'a FactSchema,
    property: &'a Value,
    scope: CompiledCondition<'a>,
    check: CompiledCondition<'a>,
    scope_attributes: BTreeSet<String>,
    check_attributes: BTreeSet<String>,
}

impl<'a> Check<'a> {
    pub(super) fn compile(schema: &'a FactSchema, property: &'a Document) -> io::Result<Self> {
        let property = property.value();
        let compile = |field| {
            schema
                .compile(text(&property[field]), ConditionUse::Property)
                .map_err(invalid)
        };
        Ok(Self {
            schema,
            property,
            scope: compile("scope")?,
            check: compile("check")?,
            scope_attributes: attributes(text(&property["scope"]))?,
            check_attributes: attributes(text(&property["check"]))?,
        })
    }

    pub(super) fn evaluate(
        &self,
        version: &str,
        inventory: Result<&Snapshot, &Gap>,
        inventory_source: &str,
        now: DateTime<Utc>,
        finishing_subjects: &BTreeSet<&str>,
        target: Option<&str>,
    ) -> (Report, BTreeSet<String>) {
        let id = text(&self.property["id"]);
        let interval = duration_seconds(text(&self.property["verify_every"]))
            .expect("validated property interval");
        let mut report = Report {
            property: id.into(),
            version: version.into(),
            checked_at: now,
            interval_seconds: u64::try_from(interval).unwrap_or(u64::MAX),
            inventory_gap: None,
            selected_count: None,
            assets: BTreeMap::new(),
            findings: Vec::new(),
        };
        let mut passed = BTreeSet::new();
        let finding = |subject, sources, outcome, related_assets| Finding {
            property: id.into(),
            version: version.into(),
            owner: text(&self.property["owner"]).into(),
            class: text(&self.property["finding_class"]).into(),
            subject,
            related_assets,
            sources,
            observed: now,
            outcome,
        };

        let snapshot = match inventory {
            Ok(snapshot) => snapshot,
            Err(gap) => {
                report.inventory_gap = Some(gap.clone());
                report.findings.push(finding(
                    format!("property:{id}"),
                    BTreeSet::from([inventory_source.to_owned()]),
                    FindingOutcome::Unverified(gap.clone()),
                    BTreeSet::new(),
                ));
                return (report, passed);
            }
        };

        let mut selected_count = 0;
        for asset in snapshot
            .routine_assets(now)
            .filter(|asset| target.is_none_or(|id| asset.id() == id))
        {
            let subject = asset.id();
            let facts = self.schema.snapshot(ResolvedTarget::Registered(asset));
            let (result, outcome, checked) = match evaluate(&self.scope, &facts) {
                CheckResult::Failed => {
                    // An existing task can still verify the original check on
                    // its subject after that subject leaves the current scope.
                    if finishing_subjects.contains(subject)
                        && evaluate(&self.check, &facts) == CheckResult::Passed
                    {
                        passed.insert(subject.into());
                    }
                    (AssetResult::Excluded, None, false)
                }
                CheckResult::Unverified(gap) => (
                    AssetResult::ScopeUnverified(gap.clone()),
                    Some(FindingOutcome::Unverified(gap)),
                    false,
                ),
                CheckResult::Passed => {
                    selected_count += 1;
                    let result = evaluate(&self.check, &facts);
                    let outcome = match &result {
                        CheckResult::Passed => {
                            passed.insert(subject.into());
                            None
                        }
                        CheckResult::Failed => Some(FindingOutcome::Violation),
                        CheckResult::Unverified(gap) => {
                            Some(FindingOutcome::Unverified(gap.clone()))
                        }
                    };
                    (AssetResult::Checked(result), outcome, true)
                }
            };
            report.assets.insert(subject.into(), result);
            if let Some(outcome) = outcome {
                let mut sources = asset.condition_sources(&self.scope_attributes);
                if checked {
                    sources.extend(asset.condition_sources(&self.check_attributes));
                }
                sources.insert(inventory_source);
                let related_assets = if outcome == FindingOutcome::Violation
                    && self
                        .check_attributes
                        .contains("agent_writers_sharing_a_credential")
                {
                    asset
                        .agents_sharing_write_credentials()
                        .unwrap_or_default()
                        .into_iter()
                        .map(str::to_owned)
                        .collect()
                } else {
                    BTreeSet::new()
                };
                report.findings.push(finding(
                    subject.into(),
                    sources.into_iter().map(str::to_owned).collect(),
                    outcome,
                    related_assets,
                ));
            }
        }
        report.selected_count = Some(selected_count);
        if report.findings.is_empty() {
            passed.insert(format!("property:{id}"));
        }
        (report, passed)
    }

    pub(super) fn recheck(
        &self,
        asset: crate::estate::snapshot::Asset<'_>,
    ) -> crate::catalog::Recheck {
        use crate::catalog::Recheck;

        if asset.is_decoy() {
            return Recheck::NoAnswer;
        }
        let facts = self.schema.snapshot(ResolvedTarget::Registered(asset));
        match evaluate(&self.scope, &facts) {
            CheckResult::Failed => Recheck::Fails,
            CheckResult::Unverified(_) => Recheck::NoAnswer,
            CheckResult::Passed => match evaluate(&self.check, &facts) {
                CheckResult::Passed => Recheck::Fails,
                CheckResult::Failed => Recheck::Holds,
                CheckResult::Unverified(_) => Recheck::NoAnswer,
            },
        }
    }
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated property field")
}

fn attributes(source: &str) -> io::Result<BTreeSet<String>> {
    let (_, names) = condition::analyze(source).map_err(invalid)?;
    Ok(names.reads.union(&names.presence_tests).cloned().collect())
}

fn evaluate(
    condition: &CompiledCondition<'_>,
    facts: &Result<FactSnapshot<'_>, FactError>,
) -> CheckResult {
    let Ok(facts) = facts else {
        return CheckResult::Unverified(Gap::InvalidFacts);
    };
    let Ok(result) = condition.evaluate(facts, Level::A0) else {
        return CheckResult::Unverified(Gap::Evaluation);
    };
    match result.value {
        ConditionValue::True => CheckResult::Passed,
        ConditionValue::False => CheckResult::Failed,
        ConditionValue::Unverified => {
            let gap = match result
                .failure
                .expect("unverified condition explains its failure")
            {
                ConditionFailure::MissingFact { name } => Gap::MissingFact(name),
                ConditionFailure::StaleFact { name } => Gap::StaleFact(name),
                ConditionFailure::Evaluation => Gap::Evaluation,
            };
            CheckResult::Unverified(gap)
        }
    }
}
