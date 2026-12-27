//! Run promotion checks under the authority store's exclusive writer lock.

use std::{fs, io};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    authority::canonical::document_hash,
    formats::sha256_digest,
    later::l1::{Demotion, ISSUER, Observation, Promotion},
};

use super::{
    AuthorityStore, Document, Kind, PolicyDocument, PolicyUnavailable, State, StoreError, Value,
    invalid, policy_time, storage, text,
};

pub(super) const STOP_PREFIX: &str = "l1-";

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    observation: Option<Observation>,
    last_sample: Option<DateTime<Utc>>,
    failure: Option<Demotion>,
}

struct Check {
    entry: PolicyDocument,
    activated_at: DateTime<Utc>,
    checkpoint: Checkpoint,
    known_failed_undo: bool,
}

impl Check {
    fn deadline(&self) -> io::Result<DateTime<Utc>> {
        let last_sample = self.checkpoint.last_sample.unwrap_or(self.activated_at);
        Promotion::new(&self.entry.document)
            .deadline(last_sample)
            .ok_or_else(|| invalid("promotion deadline is out of range"))
    }

    fn failure(&self, now: DateTime<Utc>) -> io::Result<Option<Demotion>> {
        if now < self.activated_at
            || self
                .checkpoint
                .observation
                .as_ref()
                .is_some_and(|report| report.observed_at > now)
        {
            return Err(invalid("promotion evidence is ahead of the current clock"));
        }
        if let Some(failure) = self.checkpoint.failure {
            return Ok(Some(failure));
        }
        if self.known_failed_undo {
            return Ok(Some(Demotion::FailedUndo));
        }
        Ok((now >= self.deadline()?).then_some(Demotion::MissingEvidence))
    }

    fn stop_ids(&self) -> impl Iterator<Item = String> {
        let prefix = stop_prefix(&self.entry.hash);
        std::iter::once(format!("{prefix}-lock")).chain(
            Promotion::new(&self.entry.document)
                .grants()
                .map(move |grant| format!("{prefix}-grant-{grant}")),
        )
    }
}

fn stop_prefix(hash: &str) -> String {
    format!("{STOP_PREFIX}{}", &hash[7..])
}

impl State {
    fn promotion_for(&self, action: &str) -> Option<&PolicyDocument> {
        self.versions.values().find(|entry| {
            entry.document.kind() == Kind::Promotion
                && Promotion::new(&entry.document).action() == action
        })
    }

    pub(super) fn validate_promotion_binding(
        &self,
        entry: &PolicyDocument,
        now: DateTime<Utc>,
    ) -> io::Result<()> {
        let value = entry.document.value();
        match entry.document.kind() {
            Kind::Promotion => {
                let next = Promotion::new(&entry.document);
                let previous = self.promotion_for(next.action());
                if previous.is_some_and(|prior| prior.document.value()["id"] != value["id"])
                    || self
                        .version(Kind::Promotion, text(&value["id"]))
                        .is_some_and(|prior| {
                            Promotion::new(&prior.document).action() != next.action()
                        })
                {
                    return Err(invalid("one promotion version stream per action type"));
                }
                if !next.qualifies() || next.deadline(now).is_none() {
                    return Err(invalid(
                        "promotion needs both thresholds, rehearsed undo, support and a valid schedule",
                    ));
                }
                let action = self
                    .version(Kind::ActionType, next.action())
                    .ok_or_else(|| invalid("promotion action type is absent"))?;
                let lock = &action.document.value()["lock"];
                if previous.is_none() && lock != "A1" {
                    return Err(invalid(
                        "earned autonomy must start under the catalog A1 lock",
                    ));
                }
                if !matches!(lock.as_str(), Some("A0" | "A1"))
                    && (next.unlock() != Some(action.hash.as_str()) || !lock.is_null())
                {
                    return Err(invalid(
                        "promotion must retain support for the current unlocked version",
                    ));
                }
                for grant in next.grants() {
                    if self
                        .grants
                        .get(grant)
                        .is_some_and(|held| !names_action(held, next.action()))
                    {
                        return Err(invalid("supported grant does not cover the action type"));
                    }
                }
                if let Some(previous) = previous {
                    for grant in Promotion::new(&previous.document).grants() {
                        if !next.grants().any(|id| id == grant)
                            && let Some(held) = self.grants.get(grant)
                            && super::compiler::grant_state(
                                &held.document,
                                super::GrantStatus::Active,
                                &self.restrictions(),
                                now,
                            )
                            .map_err(invalid)?
                            .status
                                == super::GrantStatus::Active
                        {
                            return Err(invalid("replacement drops support for an active grant"));
                        }
                    }
                }
            }
            Kind::ActionType => {
                if let Some(promotion) = self.promotion_for(text(&value["id"]))
                    && !matches!(value["lock"].as_str(), Some("A0" | "A1"))
                    && (!value["lock"].is_null()
                        || Promotion::new(&promotion.document).unlock()
                            != Some(entry.hash.as_str()))
                {
                    return Err(invalid(
                        "promotion does not support this unlocked action version",
                    ));
                }
            }
            Kind::Grant => {
                let grant = text(&value["id"]);
                for entry in self
                    .versions
                    .values()
                    .filter(|entry| entry.document.kind() == Kind::Promotion)
                {
                    let promotion = Promotion::new(&entry.document);
                    if grant_names_action(value, promotion.action())
                        != promotion.grants().any(|id| id == grant)
                    {
                        return Err(invalid(
                            "promotion and grant support must name the same action type",
                        ));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn names_action(entry: &PolicyDocument, action: &str) -> bool {
    grant_names_action(entry.document.value(), action)
}

fn grant_names_action(value: &Value, action: &str) -> bool {
    value["action_types"]
        .as_array()
        .expect("validated grant types")
        .iter()
        .any(|id| id == action)
}

impl AuthorityStore {
    /// Submit an observation from the authenticated local administration path.
    /// A timely sample renews the check schedule. A fault only tightens policy.
    pub fn observe_promotion(
        &mut self,
        id: &str,
        observation: Observation,
        now: DateTime<Utc>,
    ) -> Result<Vec<Document>, StoreError> {
        let now = policy_time(now);
        let entry = self
            .state
            .version(Kind::Promotion, id)
            .ok_or(StoreError::Rejected("unknown promotion"))?;
        let mut check = self.read_promotion(entry)?;
        if check.checkpoint.failure.is_some() {
            return self.recheck_promotions(now);
        }
        let previous = check
            .checkpoint
            .observation
            .as_ref()
            .map_or(check.activated_at, |report| report.observed_at);
        if observation.observed_at < check.activated_at
            || observation.observed_at > now
            || observation.observed_at.timestamp_subsec_nanos() != 0
            || !sha256_digest(&observation.settings_digest)
            || observation
                .agreement
                .is_some_and(|sample| sample.agreed > sample.compared)
        {
            return Err(StoreError::Rejected("invalid promotion observation"));
        }
        let failure = Promotion::new(&entry.document)
            .assess(&observation)
            .or(check.known_failed_undo.then_some(Demotion::FailedUndo))
            .or((now > check.deadline()?).then_some(Demotion::MissingEvidence));
        if failure.is_none() && observation.observed_at <= previous {
            return Err(StoreError::Rejected(
                "repeated or out-of-order healthy observation",
            ));
        }
        // Environment-only observations record ordering without renewing the sample.
        if observation.agreement.is_some() && failure.is_none() {
            check.checkpoint.last_sample = Some(observation.observed_at);
        }
        check.checkpoint.observation = Some(observation);
        check.checkpoint.failure = failure;
        self.save_promotion(&check)?;
        self.recheck_promotions(now)
    }

    /// Reconcile overdue checks and recorded undo failures with the core ledger.
    /// Both an operator timer and the live decision path can call this.
    pub fn recheck_promotions(&mut self, now: DateTime<Utc>) -> Result<Vec<Document>, StoreError> {
        let now = policy_time(now);
        let checks = self.promotion_checks()?;
        let mut applied = Vec::new();
        for mut check in checks {
            let Some(failure) = check.failure(now)? else {
                continue;
            };
            if check.checkpoint.failure.is_none() {
                check.checkpoint.failure = Some(failure);
                self.save_promotion(&check)?;
            }
            let promotion = Promotion::new(&check.entry.document);
            let prefix = stop_prefix(&check.entry.hash);
            let lock = format!("{prefix}-lock");
            let stops = std::iter::once((
                lock.clone(),
                json!({
                    "lock": {"id": lock, "highest": "A1", "action_types": [promotion.action()]}
                }),
            ))
            .chain(promotion.grants().map(|id| {
                (
                    format!("{prefix}-grant-{id}"),
                    json!({"grant":id, "effect":"pause"}),
                )
            }));
            for (id, restricts) in stops {
                if !self.state.stops.contains_key(&id) {
                    applied.push(self.commit_restriction(&id, restricts, ISSUER, now)?);
                }
            }
        }
        Ok(applied)
    }

    pub(super) fn promotion_deadline(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, PolicyUnavailable> {
        let mut deadline = None;
        for check in self
            .promotion_checks()
            .map_err(|_| PolicyUnavailable::Locks)?
        {
            if check
                .failure(now)
                .map_err(|_| PolicyUnavailable::Locks)?
                .is_some()
            {
                let restrictions = self.state.restrictions();
                if !check.stop_ids().all(|id| {
                    restrictions.iter().any(|restriction| {
                        let value = restriction.document.value();
                        value["id"] == id
                            && value["set_by"] == ISSUER
                            && value["set"]
                                .as_str()
                                .and_then(|set| set.parse::<DateTime<Utc>>().ok())
                                .is_some_and(|set| set <= now)
                            && restriction.lifted.is_none_or(|time| now < time)
                    })
                }) {
                    return Err(PolicyUnavailable::Locks);
                }
            } else {
                let next = check.deadline().map_err(|_| PolicyUnavailable::Locks)?;
                deadline = Some(deadline.map_or(next, |prior: DateTime<Utc>| prior.min(next)));
            }
        }
        Ok(deadline)
    }

    pub(super) fn check_promotion_lift(&self, lift: &Document) -> Result<(), StoreError> {
        let lifts = &lift.value()["lifts"];
        let target = self.state.restrictions().into_iter().find(|rule| {
            rule.document.value()["set_by"] == ISSUER
                && document_hash(rule.document.value()).is_ok_and(|hash| lifts == &hash)
        });
        let Some(target) = target else { return Ok(()) };
        let id = text(&target.document.value()["id"]);
        for record in self
            .promotion_history()
            .filter(|record| record.value()["event"] == "activated")
        {
            let document = &record.value()["document"];
            let hash = document_hash(document).map_err(invalid)?;
            if id
                .strip_prefix(&stop_prefix(&hash))
                .is_some_and(|suffix| suffix.starts_with('-'))
            {
                let current = self
                    .state
                    .version(Kind::Promotion, text(&document["id"]))
                    .ok_or(StoreError::Rejected("no replacement promotion"))?;
                let check = self.read_promotion(current)?;
                let grant = target.document.value()["restricts"]["grant"].as_str();
                if current.hash != hash
                    && check.checkpoint.failure.is_none()
                    && grant.is_none_or(|grant| {
                        Promotion::new(&current.document)
                            .grants()
                            .any(|id| id == grant)
                    })
                {
                    return Ok(());
                }
                break;
            }
        }
        Err(StoreError::Rejected(
            "lift requires a fresh signed promotion supporting this authority",
        ))
    }

    /// Full signed activations, automatic restrictions, and their signed lifts.
    pub fn promotion_history(&self) -> impl Iterator<Item = &Document> {
        let automatic = self
            .records()
            .iter()
            .filter_map(|record| {
                let value = record.value();
                (value["event"] == "restricted" && value["document"]["set_by"] == ISSUER)
                    .then(|| document_hash(&value["document"]).expect("validated restriction"))
            })
            .collect::<std::collections::BTreeSet<_>>();
        self.records().iter().filter(move |record| {
            let value = record.value();
            let document = &value["document"];
            (value["event"] == "activated" && document["kind"] == "promotion")
                || (value["event"] == "restricted" && document["set_by"] == ISSUER)
                || (value["event"] == "lifted" && automatic.contains(text(&document["lifts"])))
        })
    }

    fn promotion_checks(&self) -> io::Result<Vec<Check>> {
        self.state
            .versions
            .values()
            .filter(|entry| entry.document.kind() == Kind::Promotion)
            .map(|entry| self.read_promotion(entry))
            .collect()
    }

    fn read_promotion(&self, entry: &PolicyDocument) -> io::Result<Check> {
        let mut known_failed_undo = false;
        let promotion = Promotion::new(&entry.document);
        let mut activated_at = None;
        for record in self.records().iter().rev().map(Document::value) {
            if record["event"] == "activated" && &record["document"] == entry.document.value() {
                activated_at = Some(text(&record["recorded"]).parse().map_err(invalid)?);
                break;
            }
            if matches!(record["event"].as_str(), Some("ended" | "undone"))
                && (record["result"] == "failed"
                    || (record["result"] == "applied" && record["verified"] != true))
                && self.ledger.decision_action(text(&record["decision"]))
                    == Some(promotion.action())
            {
                known_failed_undo = true;
            }
        }
        let activated_at = activated_at.ok_or_else(|| invalid("missing promotion activation"))?;
        let checkpoint = match fs::read(self.files.documents.join(checkpoint_name(&entry.hash))) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(invalid)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Checkpoint::default(),
            Err(error) => return Err(error),
        };
        Ok(Check {
            entry: PolicyDocument {
                document: entry.document.clone(),
                hash: entry.hash.clone(),
            },
            activated_at,
            checkpoint,
            known_failed_undo,
        })
    }

    fn save_promotion(&self, check: &Check) -> io::Result<()> {
        storage::write(
            &self.files.documents,
            &checkpoint_name(&check.entry.hash),
            &serde_json::to_value(&check.checkpoint).map_err(invalid)?,
        )
    }
}

fn checkpoint_name(hash: &str) -> String {
    format!("{}-check.json", stop_prefix(hash))
}
