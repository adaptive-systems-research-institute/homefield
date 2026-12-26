use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::Run;

pub(super) type Metrics = BTreeMap<String, Option<f64>>;
type Settings<'a> = BTreeMap<&'a str, Vec<(&'a str, Metrics)>>;

#[derive(Default)]
pub(super) struct Groups<'a> {
    groups: BTreeMap<(&'a str, &'a str, &'a str, &'static str), Settings<'a>>,
}

impl<'a> Groups<'a> {
    pub(super) fn add(&mut self, run: &'a Run, metrics: Metrics) {
        // MCP can record a placeholder when the caller has not supplied model identity.
        if matches!(run.model.as_str(), "none" | "unreported") {
            return;
        }
        self.groups
            .entry((&run.scenario, &run.model, &run.harness, run.evidence.kind()))
            .or_default()
            .entry(&run.settings_digest)
            .or_default()
            .push((&run.id, metrics));
    }

    pub(super) fn compare(&self) -> Vec<Value> {
        let mut comparisons = Vec::new();
        for (&(scenario, model, harness, kind), settings) in &self.groups {
            let settings: Vec<_> = settings.iter().collect();
            for (i, (&baseline, before)) in settings.iter().copied().enumerate() {
                for (&candidate, after) in settings.iter().copied().skip(i + 1) {
                    let metrics: BTreeMap<_, _> = before[0].1.keys().map(|name| {
                        let before_stats = stats(before, name);
                        let after_stats = stats(after, name);
                        let delta = before_stats.mean.zip(after_stats.mean).map(|(a, b)| b - a);
                        (name, json!({"baseline": before_stats, "candidate": after_stats, "delta": delta}))
                    }).collect();
                    comparisons.push(json!({
                        "model": model,
                        "harness": harness,
                        "scenario": scenario,
                        "evidence_kind": kind,
                        "baseline_settings_digest": baseline,
                        "candidate_settings_digest": candidate,
                        "baseline_runs": before.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                        "candidate_runs": after.iter().map(|(id, _)| id).collect::<Vec<_>>(),
                        "metrics": metrics
                    }));
                }
            }
        }
        comparisons
    }
}

#[derive(serde::Serialize)]
struct Stats {
    available_runs: usize,
    mean: Option<f64>,
    min: Option<f64>,
    max: Option<f64>,
}

fn stats(runs: &[(&str, Metrics)], name: &str) -> Stats {
    let values: Vec<_> = runs
        .iter()
        .filter_map(|(_, metrics)| metrics[name])
        .collect();
    let available_runs = values.len();
    Stats {
        available_runs,
        mean: (available_runs > 0).then(|| values.iter().sum::<f64>() / available_runs as f64),
        min: values.iter().copied().reduce(f64::min),
        max: values.iter().copied().reduce(f64::max),
    }
}
