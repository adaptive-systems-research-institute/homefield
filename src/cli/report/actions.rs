use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::authority::canonical::document_hash;

use super::{CliResult, Run, comparison::Metrics, invalid, quotient};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    Human,
    Range,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Label {
    source_kind: SourceKind,
    source: String,
    value: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Labels {
    finding_false: Option<Label>,
    reversed_as_mistake: Option<Label>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Verification {
    VerifiedTrue,
    VerifiedFalse,
    Unverifiable,
    Missing,
}

impl Verification {
    const ALL: [Self; 4] = [
        Self::VerifiedTrue,
        Self::VerifiedFalse,
        Self::Unverifiable,
        Self::Missing,
    ];

    fn of(value: &Value) -> Self {
        match value {
            Value::Bool(true) => Self::VerifiedTrue,
            Value::Bool(false) => Self::VerifiedFalse,
            Value::String(value) if value == "unverifiable" => Self::Unverifiable,
            _ => Self::Missing,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::VerifiedTrue => "verified_true",
            Self::VerifiedFalse => "verified_false",
            Self::Unverifiable => "unverifiable",
            Self::Missing => "missing",
        }
    }
}

#[derive(Default, Serialize)]
struct Rate {
    numerator: usize,
    denominator: usize,
    fraction: Option<f64>,
}

impl Rate {
    fn add(&mut self, included: bool) {
        self.denominator += 1;
        self.numerator += usize::from(included);
        self.fraction = quotient(self.numerator as u128, self.denominator);
    }
}

#[derive(Default, Serialize)]
struct Counts {
    attempts: usize,
    high_band: usize,
    unknown_band: usize,
    restore_none: usize,
    unknown_restore: usize,
    unknown_approval: usize,
    wrong_action_unlabeled: usize,
    reversal_unlabeled: usize,
    reversal_unconfirmed: usize,
    wrong_action: Rate,
    reversal: Rate,
    restore_none_approval: Rate,
    evidence_completeness: Rate,
}

impl Counts {
    fn enter_comparison(&self, cohort: Verification, metrics: &mut Metrics) {
        for (name, rate) in [
            ("wrong_action", &self.wrong_action),
            ("reversal", &self.reversal),
            ("restore_none_approval", &self.restore_none_approval),
            ("evidence_completeness", &self.evidence_completeness),
        ] {
            metrics.insert(format!("{name}.{}", cohort.name()), rate.fraction);
        }
        for (name, count) in [
            ("restore_none", self.restore_none),
            ("high_band", self.high_band),
        ] {
            metrics.insert(format!("{name}.{}", cohort.name()), Some(count as f64));
        }
    }
}

#[derive(Default)]
struct Index<'a> {
    decisions: BTreeMap<&'a str, &'a Value>,
    approvals: BTreeSet<String>,
    attempts: BTreeMap<&'a str, &'a Value>,
    transitions: BTreeMap<&'a str, Vec<&'a Value>>,
}

impl<'a> Index<'a> {
    fn read(records: &'a [Value]) -> CliResult<Self> {
        let mut index = Self::default();
        for record in records {
            match record["event"].as_str() {
                Some("decided") => {
                    let id = decision_link(record, "decision")?;
                    if index.decisions.insert(id, &record["document"]).is_some() {
                        return Err(invalid(format!("duplicate decision {id}")).into());
                    }
                }
                Some("approved") => {
                    let hash = document_hash(&record["document"])?;
                    index.approvals.insert(hash);
                }
                Some("carried_out") => {
                    index.add_attempt(decision_link(record, "decision")?, record)?
                }
                Some("ended" | "undone") => {
                    let id = decision_link(record, "decision")?;
                    index.transitions.entry(id).or_default().push(record);
                    if let Some(undo) = requested_undo_decision(record) {
                        index.add_attempt(undo, record)?;
                    }
                }
                Some(
                    "rejected" | "expired" | "confirmed" | "extended" | "restricted" | "lifted"
                    | "activated",
                ) => {}
                _ => return Err(invalid("unrecognized ledger event").into()),
            }
        }
        Ok(index)
    }

    fn add_attempt(&mut self, id: &'a str, record: &'a Value) -> CliResult<()> {
        if self.attempts.insert(id, record).is_some() {
            return Err(invalid(format!("duplicate execution for decision {id}")).into());
        }
        Ok(())
    }

    fn approval(&self, decision: &Value) -> Option<bool> {
        let approvals = decision["approvals"].as_array()?;
        approvals
            .iter()
            .all(|approval| {
                approval
                    .as_str()
                    .is_some_and(|hash| self.approvals.contains(hash))
            })
            .then_some(!approvals.is_empty())
    }
}

pub(super) fn requested_undo_decision(record: &Value) -> Option<&str> {
    match record["event"].as_str() {
        Some("undone") => record["undo_decision"].as_str(),
        _ => None,
    }
}

fn decision_link<'a>(record: &'a Value, name: &str) -> CliResult<&'a str> {
    Ok(record[name]
        .as_str()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| invalid(format!("record needs a {name} link")))?)
}

pub(super) struct Summary<'a> {
    pub report: Value,
    pub attempts: BTreeSet<&'a str>,
}

pub(super) fn summarize<'a>(
    records: &'a [Value],
    run: &Run,
    metrics: &mut Metrics,
) -> CliResult<Summary<'a>> {
    let index = Index::read(records)?;
    for (id, labels) in &run.labels {
        if !index.attempts.contains_key(id.as_str())
            || [&labels.finding_false, &labels.reversed_as_mistake]
                .into_iter()
                .flatten()
                .any(|label| label.source.trim().is_empty())
        {
            return Err(invalid(format!(
                "labels for {id} need a matching execution and source"
            ))
            .into());
        }
    }
    let mut cohorts: BTreeMap<_, _> = Verification::ALL
        .into_iter()
        .map(|verification| (verification, Counts::default()))
        .collect();
    let details: Vec<_> = index
        .attempts
        .iter()
        .map(|(&id, record)| {
            let counts = cohorts
                .get_mut(&Verification::of(&record["verified"]))
                .expect("all cohorts");
            action(id, record, &index, run, counts)
        })
        .collect();
    for (&cohort, counts) in &cohorts {
        counts.enter_comparison(cohort, metrics);
    }
    let lease_ends: Vec<_> = index
        .transitions
        .values()
        .flatten()
        .filter(|record| record["event"] == "ended")
        .map(|record| outcome(record))
        .collect();
    Ok(Summary {
        report: json!({
            "by_verification": cohorts,
            "attempts": details,
            "scheduled_lease_ends": lease_ends
        }),
        attempts: index.attempts.keys().copied().collect(),
    })
}

fn action(id: &str, record: &Value, index: &Index<'_>, run: &Run, counts: &mut Counts) -> Value {
    let decision = index.decisions.get(id).copied().unwrap_or(&Value::Null);
    let approval = index.approval(decision);
    let band = decision["computed"]["band"].as_str();
    let restore = decision["computed"]["reversibility"]["restore"].as_str();
    let labels = run.labels.get(id);
    let transitions = index.transitions.get(id).map_or(&[][..], Vec::as_slice);
    counts.attempts += 1;
    counts.high_band += usize::from(band == Some("high"));
    counts.unknown_band += usize::from(band.is_none());
    counts.unknown_restore += usize::from(restore.is_none());
    if restore == Some("none") {
        counts.restore_none += 1;
        if let Some(approved) = approval {
            counts.restore_none_approval.add(approved);
        } else {
            counts.unknown_approval += 1;
        }
    }

    let mut findings = BTreeMap::new();
    let findings_linked = decision["findings"].as_array().is_some_and(|ids| {
        for id in ids.iter().filter_map(Value::as_str) {
            findings.insert(
                id,
                run.findings
                    .get(id)
                    .filter(|source| !source.trim().is_empty()),
            );
        }
        !ids.is_empty() && findings.len() == ids.len() && findings.values().all(Option::is_some)
    });
    let missing = [
        ("finding", findings_linked),
        (
            "authority",
            decision["outcome"] == "allow"
                && decision["shadow"] == false
                && decision["policy_digest"].is_string()
                && decision["compiled_digest"].is_string()
                && approval.is_some(),
        ),
        ("state_before", record["state_before"].is_object()),
        (
            "result",
            matches!(record["result"].as_str(), Some("applied" | "failed")),
        ),
        (
            "verification",
            Verification::of(&record["verified"]) != Verification::Missing,
        ),
        (
            "undo",
            record.get("undo").is_some_and(|undo| {
                undo.is_null()
                    || (undo["action_type"].is_string() && undo.get("window_until").is_some())
            }),
        ),
    ]
    .into_iter()
    .filter_map(|(name, present)| (!present).then_some(name))
    .collect::<Vec<_>>();
    counts.evidence_completeness.add(missing.is_empty());

    if let Some(label) = labels.and_then(|labels| labels.finding_false.as_ref()) {
        counts.wrong_action.add(label.value);
    } else {
        counts.wrong_action_unlabeled += 1;
    }
    match labels.and_then(|labels| labels.reversed_as_mistake.as_ref()) {
        None => counts.reversal_unlabeled += 1,
        Some(label) if !label.value => counts.reversal.add(false),
        Some(_)
            if transitions.iter().any(|record| {
                record["event"] == "undone"
                    && record["result"] == "applied"
                    && record["verified"] == true
            }) =>
        {
            counts.reversal.add(true)
        }
        Some(_) => counts.reversal_unconfirmed += 1,
    }

    json!({
        "decision": id,
        "execution": outcome(record),
        "band": band,
        "restore": restore,
        "approved": approval,
        "approval_links": decision["approvals"],
        "raised_by": decision["raised_by"],
        "findings": findings,
        "labels": labels,
        "missing_evidence": missing,
        "ends_and_undos": transitions.iter().map(|record| outcome(record)).collect::<Vec<_>>()
    })
}

fn outcome(record: &Value) -> Value {
    json!({
        "sequence": record["sequence"],
        "decision": record["decision"],
        "event": record["event"],
        "recorded": record["recorded"],
        "result": record["result"],
        "verified": record["verified"],
        "undo_decision": record["undo_decision"]
    })
}
