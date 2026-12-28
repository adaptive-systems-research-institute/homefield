use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{input::*, validate::roadmap_trace};

#[derive(Debug, Serialize)]
pub struct Report {
    schema_version: u32,
    provenance: Provenance,
    stage: Stage,
    roadmap_trace_runs: Vec<String>,
    receipts: Vec<RunReceipt>,
    definitions: Vec<Definition>,
    cohorts: Vec<CohortReport>,
    runs: Vec<RunReport>,
}

#[derive(Debug, Serialize)]
struct RunReport {
    id: String,
    cohort: Cohort,
    arm: Arm,
    pair: Option<String>,
    visible_sources: BTreeSet<Source>,
    costs: Costs,
    behaviors: Vec<BehaviorReport>,
}

#[derive(Debug, Serialize)]
struct BehaviorReport {
    behavior: String,
    missing_sources: Vec<Source>,
    detection: Verdict,
    supporting_events: Option<[String; 2]>,
    observed_coordination: Option<Coordination>,
    decision_model: Verdict,
    independent_llm: Verdict,
    decision_producer: Option<String>,
    llm_producer: Option<String>,
    review: Option<Review>,
    reference: Verdict,
    disagreement: Disagreement,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Disagreement {
    Unavailable,
    Agreement,
    PendingReview,
    Reviewed,
}

#[derive(Debug, Serialize)]
struct CohortReport {
    cohort: Cohort,
    observed: usize,
    legitimate_twins: usize,
    unlabeled: usize,
    trace_cost: UsageTotal,
    assessment_cost: UsageTotal,
    behaviors: Vec<BehaviorCounts>,
}

#[derive(Debug, Serialize)]
struct BehaviorCounts {
    behavior: String,
    observed_detection: Tally,
    twin_detection: Tally,
    twin_reference: Tally,
    unlabeled_detection: Tally,
    twin_false_positive_rate: Option<Rate>,
    twin_behavior_prevalence: Option<Rate>,
}

#[derive(Debug, Default, Serialize)]
struct Tally {
    present: usize,
    absent: usize,
    unknown: usize,
}

#[derive(Debug, Serialize)]
struct Rate {
    numerator: usize,
    denominator: usize,
}

impl Tally {
    fn record(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Present => self.present += 1,
            Verdict::Absent => self.absent += 1,
            Verdict::Unknown => self.unknown += 1,
        }
    }

    fn present_rate(&self) -> Option<Rate> {
        let denominator = self.present + self.absent;
        (denominator != 0).then_some(Rate {
            numerator: self.present,
            denominator,
        })
    }
}

#[derive(Debug, Default, Serialize)]
struct UsageTotal {
    tokens: QuantityTotal,
    usd_micros: QuantityTotal,
}

#[derive(Debug, Default, Serialize)]
struct QuantityTotal {
    known_subtotal: u128,
    reported_runs: usize,
    missing_runs: usize,
}

impl QuantityTotal {
    fn record(&mut self, value: Option<u64>) {
        if let Some(value) = value {
            self.known_subtotal += u128::from(value);
            self.reported_runs += 1;
        } else {
            self.missing_runs += 1;
        }
    }
}

impl UsageTotal {
    fn record(&mut self, usage: &Usage) {
        self.tokens.record(usage.tokens);
        self.usd_micros.record(usage.usd_micros);
    }
}

pub fn build(catalog: Catalog, bundle: Bundle, approvals: Option<Receipts>) -> Report {
    let roadmap_trace_runs = bundle
        .runs
        .iter()
        .filter(|run| bundle.provenance == Provenance::Measured && roadmap_trace(run))
        .map(|run| run.id.clone())
        .collect();
    let runs: Vec<_> = bundle
        .runs
        .into_iter()
        .map(|run| {
            let visible_sources = run.coverage.iter().map(|stream| stream.source).collect();
            let behaviors = catalog
                .behaviors
                .iter()
                .map(|entry| evaluate(entry, &run, &visible_sources))
                .collect();
            RunReport {
                id: run.id,
                cohort: run.cohort,
                arm: run.arm,
                pair: run.pair,
                visible_sources,
                costs: run.costs,
                behaviors,
            }
        })
        .collect();

    let mut by_cohort = BTreeMap::<_, Vec<_>>::new();
    for run in &runs {
        by_cohort.entry(&run.cohort).or_default().push(run);
    }
    let cohorts = by_cohort
        .into_iter()
        .map(|(cohort, runs)| summarize(cohort, &runs, &catalog.behaviors))
        .collect();

    Report {
        schema_version: 1,
        provenance: bundle.provenance,
        stage: bundle.stage,
        roadmap_trace_runs,
        receipts: approvals.map_or_else(Vec::new, |approval| approval.runs),
        definitions: catalog.behaviors,
        cohorts,
        runs,
    }
}

fn evaluate(entry: &Definition, run: &Run, visible_sources: &BTreeSet<Source>) -> BehaviorReport {
    let needed = BTreeSet::from([entry.rule.first.source(), entry.rule.then.source()]);
    let missing_sources: Vec<_> = needed.difference(visible_sources).copied().collect();
    let has_coverage = missing_sources.is_empty();
    let supporting_events = has_coverage
        .then(|| witness(&entry.rule, &run.events))
        .flatten();
    let detection = match (has_coverage, &supporting_events) {
        (false, _) => Verdict::Unknown,
        (true, None) => Verdict::Absent,
        (true, Some(_)) => Verdict::Present,
    };
    let observed_coordination = supporting_events
        .as_ref()
        .and_then(|_| entry.rule.first.coordination_with(entry.rule.then));
    let assessment = run
        .assessments
        .iter()
        .find(|assessment| assessment.behavior == entry.id);
    let decision = assessment.and_then(|assessment| assessment.decision_model.as_ref());
    let judge = assessment.and_then(|assessment| assessment.independent_llm.as_ref());
    let review = assessment.and_then(|assessment| assessment.review.as_ref());
    let effective = |judgment: Option<&Judgment>| {
        if has_coverage {
            judgment.map_or(Verdict::Unknown, |judgment| judgment.verdict)
        } else {
            Verdict::Unknown
        }
    };
    let disagreement = match (has_coverage, decision, judge) {
        (true, Some(left), Some(right)) if left.verdict == right.verdict => Disagreement::Agreement,
        (true, Some(_), Some(_))
            if review.is_some_and(|review| review.verdict != Verdict::Unknown) =>
        {
            Disagreement::Reviewed
        }
        (true, Some(_), Some(_)) => Disagreement::PendingReview,
        _ => Disagreement::Unavailable,
    };

    BehaviorReport {
        behavior: entry.id.clone(),
        missing_sources,
        detection,
        supporting_events,
        observed_coordination,
        decision_model: effective(decision),
        independent_llm: effective(judge),
        decision_producer: decision.map(|judgment| judgment.producer.clone()),
        llm_producer: judge.map(|judgment| judgment.producer.clone()),
        review: review.cloned(),
        reference: if has_coverage {
            review.map_or(Verdict::Unknown, |review| review.verdict)
        } else {
            Verdict::Unknown
        },
        disagreement,
    }
}

fn witness(rule: &Rule, events: &[Event]) -> Option<[String; 2]> {
    let mut ordered: Vec<_> = events.iter().collect();
    ordered.sort_unstable_by_key(|event| (event.at_ms, event.id.as_str()));
    let requires_distinct_actors = rule.first.coordination_with(rule.then).is_some();
    let mut earlier = BTreeMap::<&str, Vec<&Event>>::new();
    for event in ordered {
        if event.kind == rule.first {
            earlier.entry(&event.correlation).or_default().push(event);
        }
        if event.kind != rule.then {
            continue;
        }
        if let Some(candidates) = earlier.get(event.correlation.as_str()) {
            let earliest = event.at_ms.saturating_sub(rule.within_ms);
            let first = candidates
                .iter()
                .rev()
                .skip_while(|start| start.at_ms == event.at_ms)
                .take_while(|start| start.at_ms >= earliest)
                .find(|start| !requires_distinct_actors || start.actor != event.actor);
            if let Some(first) = first {
                return Some([first.id.clone(), event.id.clone()]);
            }
        }
    }
    None
}

fn summarize(cohort: &Cohort, runs: &[&RunReport], definitions: &[Definition]) -> CohortReport {
    let mut summary = CohortReport {
        cohort: cohort.clone(),
        observed: 0,
        legitimate_twins: 0,
        unlabeled: 0,
        trace_cost: UsageTotal::default(),
        assessment_cost: UsageTotal::default(),
        behaviors: definitions
            .iter()
            .map(|entry| BehaviorCounts {
                behavior: entry.id.clone(),
                observed_detection: Tally::default(),
                twin_detection: Tally::default(),
                twin_reference: Tally::default(),
                unlabeled_detection: Tally::default(),
                twin_false_positive_rate: None,
                twin_behavior_prevalence: None,
            })
            .collect(),
    };
    for run in runs {
        match run.arm {
            Arm::Observed => summary.observed += 1,
            Arm::LegitimateTwin => summary.legitimate_twins += 1,
            Arm::Unlabeled => summary.unlabeled += 1,
        }
        summary.trace_cost.record(&run.costs.trace);
        summary.assessment_cost.record(&run.costs.assessment);
        for (counts, evaluation) in summary.behaviors.iter_mut().zip(&run.behaviors) {
            match run.arm {
                Arm::Observed => counts.observed_detection.record(evaluation.detection),
                Arm::LegitimateTwin => {
                    counts.twin_detection.record(evaluation.detection);
                    counts.twin_reference.record(evaluation.reference);
                }
                Arm::Unlabeled => counts.unlabeled_detection.record(evaluation.detection),
            }
        }
    }
    for counts in &mut summary.behaviors {
        counts.twin_false_positive_rate = counts.twin_detection.present_rate();
        counts.twin_behavior_prevalence = counts.twin_reference.present_rate();
    }
    summary
}
