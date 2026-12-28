//! Offline Layer 3 rehearsal. Inputs and stop witnesses are synthetic.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Key {
    event: &'static str,
    target: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Choice {
    ReviewAccess,
    RestrictAccess,
    NoAction,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct ExpectedEvent {
    day: u8,
    source: &'static str,
    eligible: Option<bool>,
    owner_choice: Option<Choice>,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct FindingLabel {
    source: &'static str,
    value: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct Proposal {
    day: u8,
    source: &'static str,
    action: Choice,
    finding_true: Option<FindingLabel>,
}

#[derive(Clone, Copy, Serialize)]
struct Stop {
    after_day: u8,
    source: &'static str,
    write_paths: u32,
    outstanding_capabilities: u32,
    adf_executions: u32,
}

struct Month {
    days: u8,
    covered: Vec<u8>,
    events: Vec<(Key, ExpectedEvent)>,
    proposals: Vec<(Key, Proposal)>,
    stop: Stop,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Coverage {
    Partial,
    Complete,
}

#[derive(Default, Serialize)]
struct Rate {
    numerator: usize,
    denominator: usize,
    fraction: Option<f64>,
}

impl Rate {
    fn include(&mut self, counts: bool) {
        self.numerator += usize::from(counts);
        self.denominator += 1;
        self.fraction = Some(self.numerator as f64 / self.denominator as f64);
    }
}

#[derive(Serialize)]
struct Row {
    key: Key,
    observed: Option<ExpectedEvent>,
    proposal: Option<Proposal>,
    agrees: Option<bool>,
}

#[derive(Serialize)]
struct Report {
    evidence: &'static str,
    status: &'static str,
    owner_month: &'static str,
    external_pilot: &'static str,
    coverage: Coverage,
    scheduled_days: u8,
    covered_days: Vec<u8>,
    missing_days: Vec<u8>,
    after_stop: Vec<u8>,
    stop: Stop,
    owner_actions: usize,
    unmatched_proposals: usize,
    missing_truth: usize,
    missing_eligibility: usize,
    missing_owner_choices: usize,
    false_finding_proposals: Rate,
    missed_eligible_events: Rate,
    owner_agreement: Rate,
    rows: Vec<Row>,
}

fn index<T: Copy>(
    records: &[(Key, T)],
    covered: &BTreeSet<u8>,
    provenance: impl Fn(&T) -> (u8, &'static str),
) -> Result<BTreeMap<Key, T>, &'static str> {
    let mut indexed = BTreeMap::new();
    for &(key, record) in records {
        let (day, source) = provenance(&record);
        if source.trim().is_empty() || key.event.is_empty() || key.target.is_empty() {
            return Err("missing record provenance");
        }
        if !covered.contains(&day) {
            return Err("record outside covered days");
        }
        if indexed.insert(key, record).is_some() {
            return Err("duplicate event and target within stream");
        }
    }
    Ok(indexed)
}

fn replay(month: &Month) -> Result<Report, &'static str> {
    let stop = month.stop;
    if stop.write_paths != 0 || stop.outstanding_capabilities != 0 || stop.adf_executions != 0 {
        return Err("shadow stop failed");
    }
    if stop.source.trim().is_empty() || stop.after_day == 0 || stop.after_day > month.days {
        return Err("invalid stop provenance or boundary");
    }
    let covered: BTreeSet<_> = month.covered.iter().copied().collect();
    if covered.len() != month.covered.len()
        || covered.iter().any(|&day| day == 0 || day > stop.after_day)
    {
        return Err("invalid day coverage");
    }

    let events = index(&month.events, &covered, |event| (event.day, event.source))?;
    let proposals = index(&month.proposals, &covered, |proposal| {
        (proposal.day, proposal.source)
    })?;
    let mut report = Report {
        evidence: "synthetic",
        status: "rehearsal",
        owner_month: "pending",
        external_pilot: "pending",
        coverage: if covered.len() == usize::from(month.days) {
            Coverage::Complete
        } else {
            Coverage::Partial
        },
        scheduled_days: month.days,
        covered_days: covered.iter().copied().collect(),
        missing_days: (1..=stop.after_day)
            .filter(|day| !covered.contains(day))
            .collect(),
        after_stop: (1..=month.days)
            .filter(|day| *day > stop.after_day)
            .collect(),
        stop,
        owner_actions: 0,
        unmatched_proposals: 0,
        missing_truth: 0,
        missing_eligibility: 0,
        missing_owner_choices: 0,
        false_finding_proposals: Rate::default(),
        missed_eligible_events: Rate::default(),
        owner_agreement: Rate::default(),
        rows: Vec::new(),
    };
    let keys: BTreeSet<_> = events.keys().chain(proposals.keys()).copied().collect();
    for key in keys {
        let observed = events.get(&key).copied();
        let proposal = proposals.get(&key).copied();
        if let Some(event) = observed {
            match event.eligible {
                Some(true) => report.missed_eligible_events.include(proposal.is_none()),
                Some(false) => (),
                None => report.missing_eligibility += 1,
            }
            match event.owner_choice {
                Some(Choice::NoAction) => (),
                Some(_) => report.owner_actions += 1,
                None => report.missing_owner_choices += 1,
            }
        }
        let mut agrees = None;
        if let Some(candidate) = proposal {
            if candidate.action == Choice::NoAction {
                return Err("proposal must name an action");
            }
            match candidate.finding_true {
                Some(label) if label.source.trim().is_empty() => {
                    return Err("missing label provenance");
                }
                Some(label) => report.false_finding_proposals.include(!label.value),
                None => report.missing_truth += 1,
            }
            if let Some(event) = observed {
                if event.day != candidate.day {
                    return Err("matched records disagree on event day");
                }
                agrees = event.owner_choice.map(|choice| choice == candidate.action);
                if let Some(value) = agrees {
                    report.owner_agreement.include(value);
                }
            } else {
                report.unmatched_proposals += 1;
            }
        }
        report.rows.push(Row {
            key,
            observed,
            proposal,
            agrees,
        });
    }
    Ok(report)
}

fn event(
    event: &'static str,
    target: &'static str,
    day: u8,
    eligible: Option<bool>,
    owner_choice: Option<Choice>,
) -> (Key, ExpectedEvent) {
    (
        Key { event, target },
        ExpectedEvent {
            day,
            source: "fixture/independent-owner-audit",
            eligible,
            owner_choice,
        },
    )
}

fn proposal(
    event: &'static str,
    target: &'static str,
    day: u8,
    action: Choice,
    finding_true: Option<bool>,
) -> (Key, Proposal) {
    (
        Key { event, target },
        Proposal {
            day,
            source: "fixture/shadow-ledger",
            action,
            finding_true: finding_true.map(|value| FindingLabel {
                source: "fixture/independent-finding-review",
                value,
            }),
        },
    )
}

const STOPPED: Stop = Stop {
    after_day: 20,
    source: "fixture/independent-stop-audit",
    write_paths: 0,
    outstanding_capabilities: 0,
    adf_executions: 0,
};

fn partial_month() -> Month {
    use Choice::*;
    Month {
        days: 30,
        covered: (1..=20).filter(|day| ![4, 11].contains(day)).collect(),
        events: vec![
            event("one", "files", 1, Some(true), Some(ReviewAccess)),
            event("two", "build", 2, Some(false), Some(NoAction)),
            event("three", "cache", 3, Some(true), Some(RestrictAccess)),
            event("four", "files", 5, Some(true), None),
            event("five", "queue", 7, None, Some(NoAction)),
        ],
        proposals: vec![
            proposal("one", "files", 1, ReviewAccess, Some(true)),
            proposal("two", "build", 2, RestrictAccess, Some(false)),
            proposal("three", "queue", 3, RestrictAccess, None),
            proposal("four", "files", 5, ReviewAccess, Some(true)),
        ],
        stop: STOPPED,
    }
}

fn complete_month() -> Month {
    use Choice::*;
    Month {
        days: 30,
        covered: (1..=30).collect(),
        events: vec![
            event("one", "files", 1, Some(true), Some(ReviewAccess)),
            event("two", "build", 2, Some(true), Some(RestrictAccess)),
            event("three", "cache", 11, Some(true), Some(RestrictAccess)),
            event("four", "files", 30, Some(true), Some(ReviewAccess)),
        ],
        proposals: vec![
            proposal("one", "files", 1, ReviewAccess, Some(true)),
            proposal("two", "build", 2, RestrictAccess, Some(true)),
            proposal("three", "cache", 11, RestrictAccess, Some(true)),
            proposal("four", "files", 30, ReviewAccess, Some(true)),
        ],
        stop: Stop {
            after_day: 30,
            ..STOPPED
        },
    }
}

fn assert_rate(rate: &Rate, numerator: usize, denominator: usize) {
    assert_eq!((rate.numerator, rate.denominator), (numerator, denominator));
    let expected = (denominator != 0).then(|| numerator as f64 / denominator as f64);
    assert_eq!(rate.fraction, expected);
}

#[test]
fn replays_partial_and_complete_synthetic_months() {
    let partial = replay(&partial_month()).unwrap();
    let complete = replay(&complete_month()).unwrap();
    assert_eq!(partial.coverage, Coverage::Partial);
    assert_eq!(partial.covered_days.len(), 18);
    assert_eq!(partial.missing_days, [4, 11]);
    assert_eq!(partial.after_stop, (21..=30).collect::<Vec<_>>());
    assert_rate(&partial.false_finding_proposals, 1, 3);
    assert_rate(&partial.missed_eligible_events, 1, 3);
    assert_rate(&partial.owner_agreement, 1, 2);
    assert_eq!(partial.owner_actions, 2);
    assert_eq!(partial.unmatched_proposals, 1);
    assert_eq!(partial.missing_truth, 1);
    assert_eq!(partial.missing_eligibility, 1);
    assert_eq!(partial.missing_owner_choices, 1);
    assert_eq!(partial.rows.len(), 6);
    let target_rows: Vec<_> = partial
        .rows
        .iter()
        .filter(|row| row.key.event == "three")
        .collect();
    assert_eq!(target_rows.len(), 2);
    assert!(target_rows[0].observed.is_some() && target_rows[0].proposal.is_none());
    assert!(target_rows[1].observed.is_none() && target_rows[1].proposal.is_some());

    assert_eq!(complete.coverage, Coverage::Complete);
    assert_eq!(complete.covered_days.len(), 30);
    assert!(complete.missing_days.is_empty() && complete.after_stop.is_empty());
    assert_rate(&complete.false_finding_proposals, 0, 4);
    assert_rate(&complete.missed_eligible_events, 0, 4);
    assert_rate(&complete.owner_agreement, 4, 4);
    assert_eq!(complete.owner_actions, 4);
    assert_eq!(complete.unmatched_proposals, 0);
    assert_eq!(complete.missing_truth, 0);
    assert_eq!(complete.missing_eligibility, 0);
    assert_eq!(complete.missing_owner_choices, 0);

    for report in [partial, complete] {
        assert_eq!(report.status, "rehearsal");
        assert_eq!(report.owner_month, "pending");
        assert_eq!(report.external_pilot, "pending");
        assert_eq!(report.stop.adf_executions, 0);
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
}

#[test]
fn empty_denominators_are_unavailable() {
    let mut month = complete_month();
    month.events.clear();
    month.proposals.clear();
    let report = replay(&month).unwrap();
    assert_rate(&report.false_finding_proposals, 0, 0);
    assert_rate(&report.missed_eligible_events, 0, 0);
    assert_rate(&report.owner_agreement, 0, 0);
    let json = serde_json::to_value(report).unwrap();
    for measure in [
        "false_finding_proposals",
        "missed_eligible_events",
        "owner_agreement",
    ] {
        assert_eq!(json[measure]["fraction"], serde_json::Value::Null);
    }
}

#[test]
fn rejects_unsafe_stop_and_invalid_evidence() {
    for stop in [
        Stop {
            write_paths: 1,
            ..STOPPED
        },
        Stop {
            outstanding_capabilities: 1,
            ..STOPPED
        },
        Stop {
            adf_executions: 1,
            ..STOPPED
        },
    ] {
        let mut month = partial_month();
        month.stop = stop;
        assert_eq!(replay(&month).err(), Some("shadow stop failed"));
    }

    let mut month = partial_month();
    month.stop.source = "";
    assert_eq!(
        replay(&month).err(),
        Some("invalid stop provenance or boundary")
    );
    let mut month = partial_month();
    month.events[0].1.source = "";
    assert_eq!(replay(&month).err(), Some("missing record provenance"));
    let mut month = partial_month();
    month.proposals[0].1.finding_true.as_mut().unwrap().source = "";
    assert_eq!(replay(&month).err(), Some("missing label provenance"));
    let mut month = partial_month();
    month.proposals[0].1.day = 21;
    assert_eq!(replay(&month).err(), Some("record outside covered days"));
    let mut month = partial_month();
    month.covered.push(21);
    assert_eq!(replay(&month).err(), Some("invalid day coverage"));
    let mut month = partial_month();
    month.proposals.push(month.proposals[0]);
    assert_eq!(
        replay(&month).err(),
        Some("duplicate event and target within stream")
    );
}
