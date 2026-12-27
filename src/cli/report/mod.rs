mod actions;
mod comparison;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ledger::telemetry_records;

use super::{CliResult, invalid, load_initial_signers, read_input};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    runs: Vec<Run>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    id: String,
    scenario: String,
    model: String,
    harness: String,
    settings_digest: String,
    evidence: Evidence,
    #[serde(default)]
    findings: BTreeMap<String, String>,
    #[serde(default)]
    labels: BTreeMap<String, actions::Labels>,
    #[serde(default)]
    episodes: Vec<Episode>,
    #[serde(default)]
    service_measurements: Vec<ServiceMeasurement>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Evidence {
    Synthetic {
        records: Vec<Value>,
    },
    SignedLedger {
        directory: PathBuf,
        ledger_public_key: PathBuf,
        initial_signers: PathBuf,
        installer: String,
        before: Option<String>,
        head: Option<String>,
    },
}

impl Evidence {
    fn load(&self, base: &Path) -> CliResult<Vec<Value>> {
        match self {
            Self::Synthetic { records } => Ok(records.clone()),
            Self::SignedLedger {
                directory,
                ledger_public_key,
                initial_signers,
                installer,
                before,
                head,
            } => {
                let signers = load_initial_signers(
                    &base.join(ledger_public_key),
                    &base.join(initial_signers),
                    installer.as_ref(),
                )?;
                Ok(telemetry_records(
                    &base.join(directory),
                    &signers,
                    before.as_deref(),
                    head.as_deref(),
                )?
                .into_iter()
                .map(|document| document.value().clone())
                .collect())
            }
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Synthetic { .. } => "synthetic",
            Self::SignedLedger { .. } => "signed_ledger",
        }
    }

    fn provenance(&self) -> Value {
        match self {
            Self::Synthetic { .. } => json!({"kind": self.kind()}),
            Self::SignedLedger { before, head, .. } => {
                json!({"kind": self.kind(), "before": before, "head": head})
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    at: DateTime<Utc>,
    source: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PropertyCheck {
    at: DateTime<Utc>,
    source: String,
    status: PropertyStatus,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PropertyStatus {
    True,
    False,
    Unverifiable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Episode {
    id: String,
    property: String,
    violation: Observation,
    #[serde(default)]
    decisions: Vec<String>,
    #[serde(default)]
    checks: Vec<PropertyCheck>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ServiceMeasurement {
    id: String,
    service: String,
    source: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    self_inflicted_seconds: u64,
    #[serde(default)]
    decisions: Vec<String>,
    criticality_weight: u32,
}

pub(super) fn run(path: &Path) -> CliResult<()> {
    let history: History = serde_json::from_str(&read_input(path)?)?;
    let base = path.parent().unwrap_or(Path::new(""));
    let mut ids = BTreeSet::new();
    let mut reports = Vec::new();
    let mut groups = comparison::Groups::default();
    for run in &history.runs {
        if [
            &run.id,
            &run.scenario,
            &run.model,
            &run.harness,
            &run.settings_digest,
        ]
        .into_iter()
        .any(|value| value.trim().is_empty())
            || !ids.insert(&run.id)
        {
            return Err(invalid(
                "runs require unique IDs and nonempty scenario, model, harness, and settings",
            )
            .into());
        }
        let (report, metrics) = summarize(run, base)
            .map_err(|error| invalid(format!("report run {}: {error}", run.id)))?;
        groups.add(run, metrics);
        reports.push(report);
    }
    super::owner::print_json(&json!({
        "schema_version": 1,
        "runs": reports,
        "settings_sensitivity": groups.compare()
    }));
    Ok(())
}

fn summarize(run: &Run, base: &Path) -> CliResult<(Value, comparison::Metrics)> {
    let records = run.evidence.load(base)?;
    let mut metrics = comparison::Metrics::new();
    let actions = actions::summarize(&records, run, &mut metrics)?;
    let (episodes, held, hold_total) = hold(run, &actions.attempts)?;
    let completed = episodes
        .iter()
        .filter(|episode| episode["seconds"].is_number())
        .count();
    let mean_hold = quotient(hold_total, completed);
    let weighted_minutes = downtime(run, &actions.attempts)?;
    let cost = cost(run, &records, held)?;
    metrics.extend([
        ("mean_time_to_hold_seconds".into(), mean_hold),
        (
            "self_inflicted_weighted_service_minutes".into(),
            weighted_minutes,
        ),
        (
            "tokens_per_property_held".into(),
            cost.tokens_per_property_held,
        ),
        (
            "seconds_per_property_held".into(),
            cost.seconds_per_property_held,
        ),
    ]);
    Ok((
        json!({
            "id": run.id,
            "scenario": run.scenario,
            "model": run.model,
            "harness": run.harness,
            "settings_digest": run.settings_digest,
            "evidence": run.evidence.provenance(),
            "ledger_records": records.len(),
            "time_to_hold": {
                "episodes": episodes,
                "completed": completed,
                "incomplete": episodes.len() - completed,
                "total_seconds": hold_total,
                "mean_seconds": mean_hold
            },
            "self_inflicted_downtime": {
                "weighted_service_minutes": weighted_minutes,
                "measurements": run.service_measurements
            },
            "actions": actions.report,
            "cost": cost
        }),
        metrics,
    ))
}

fn hold(run: &Run, attempts: &BTreeSet<&str>) -> CliResult<(Vec<Value>, usize, u128)> {
    let mut ids = BTreeSet::new();
    let mut properties = BTreeSet::new();
    let mut episodes = Vec::new();
    let mut total = 0;
    for episode in &run.episodes {
        if episode.id.trim().is_empty()
            || !ids.insert(&episode.id)
            || episode.property.trim().is_empty()
            || episode.violation.source.trim().is_empty()
            || episode
                .decisions
                .iter()
                .any(|id| !attempts.contains(id.as_str()))
            || episode
                .checks
                .iter()
                .any(|check| check.at < episode.violation.at || check.source.trim().is_empty())
        {
            return Err(invalid("episode needs a unique ID, property, violation source, and checks with sources at or after the violation").into());
        }
        let recovery = episode
            .checks
            .iter()
            .filter(|check| check.status == PropertyStatus::True)
            .min_by_key(|check| check.at);
        let seconds = recovery.map(|check| {
            properties.insert(&episode.property);
            let seconds = (check.at - episode.violation.at).num_seconds() as u64;
            total += u128::from(seconds);
            seconds
        });
        episodes.push(json!({"evidence": episode, "verified_true": recovery, "seconds": seconds}));
    }
    Ok((episodes, properties.len(), total))
}

fn downtime(run: &Run, attempts: &BTreeSet<&str>) -> CliResult<Option<f64>> {
    let mut ids = BTreeSet::new();
    let mut service_ends = BTreeMap::new();
    let mut weighted_seconds = 0_u128;
    let mut samples: Vec<_> = run.service_measurements.iter().collect();
    samples.sort_by_key(|sample| sample.start);
    for sample in samples {
        let seconds = (sample.end - sample.start).num_seconds();
        if sample.id.trim().is_empty()
            || !ids.insert(&sample.id)
            || sample.source.trim().is_empty()
            || sample.service.trim().is_empty()
            || seconds <= 0
            || sample.self_inflicted_seconds > seconds as u64
            || sample.criticality_weight == 0
            || (sample.self_inflicted_seconds > 0 && sample.decisions.is_empty())
            || sample
                .decisions
                .iter()
                .any(|id| !attempts.contains(id.as_str()))
            || service_ends
                .insert(&sample.service, sample.end)
                .is_some_and(|end| end > sample.start)
        {
            return Err(invalid("service measurements require unique IDs, sources, positive weights, and nonoverlapping service intervals containing the measured loss").into());
        }
        weighted_seconds +=
            u128::from(sample.self_inflicted_seconds) * u128::from(sample.criticality_weight);
    }
    Ok((!ids.is_empty()).then_some(weighted_seconds as f64 / 60.0))
}

#[derive(Serialize)]
struct Cost {
    tokens: u128,
    seconds: u128,
    cost_records: usize,
    missing_cost_records: usize,
    properties_held: usize,
    tokens_per_property_held: Option<f64>,
    seconds_per_property_held: Option<f64>,
}

fn cost(run: &Run, records: &[Value], properties_held: usize) -> CliResult<Cost> {
    let mut tokens = 0_u128;
    let mut seconds = 0_u128;
    let mut cost_records = 0;
    let mut missing_cost_records = 0;
    for record in records {
        if !matches!(record["event"].as_str(), Some("decided" | "carried_out")) {
            // A.9 records the outcome of a requested undo without its execution cost.
            missing_cost_records += usize::from(actions::requested_undo_decision(record).is_some());
            continue;
        }
        let agent = &record["agent"];
        if agent["model"] != run.model
            || agent["harness"] != run.harness
            || agent["settings_digest"] != run.settings_digest
        {
            return Err(invalid(
                "record attribution disagrees with run model, harness, or settings",
            )
            .into());
        }
        match (
            record["cost"]["tokens"].as_u64(),
            record["cost"]["seconds"].as_u64(),
        ) {
            (Some(record_tokens), Some(record_seconds)) => {
                tokens += u128::from(record_tokens);
                seconds += u128::from(record_seconds);
                cost_records += 1;
            }
            _ => missing_cost_records += 1,
        }
    }
    let complete = cost_records > 0 && missing_cost_records == 0;
    Ok(Cost {
        tokens,
        seconds,
        cost_records,
        missing_cost_records,
        properties_held,
        tokens_per_property_held: complete
            .then(|| quotient(tokens, properties_held))
            .flatten(),
        seconds_per_property_held: complete
            .then(|| quotient(seconds, properties_held))
            .flatten(),
    })
}

fn quotient(numerator: u128, denominator: usize) -> Option<f64> {
    (denominator != 0).then(|| numerator as f64 / denominator as f64)
}
