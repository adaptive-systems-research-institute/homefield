use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::{
    authority::{
        approvals::{approvers, quorum},
        canonical::{document_hash, request_hash},
        deadlines::{fallback_of, fallback_request, notice},
        limits,
    },
    formats::Document,
};

use super::{invalid, is_action_preview, string, time};

pub(super) const REPLAYED_PASS: &str = "Approval pass answered decision ";
const ENDED_PASS: &str = "Approval pass ended the request from decision ";

fn replayed_pass(document: &Value) -> Option<(&str, bool)> {
    let reason = document["reasons"].as_array()?.last()?.as_str()?;
    reason
        .strip_prefix(REPLAYED_PASS)
        .map(|asking| (asking, false))
        .or_else(|| reason.strip_prefix(ENDED_PASS).map(|asking| (asking, true)))
}

#[derive(Default)]
pub(super) struct History {
    pub records: Vec<Document>,
    pub head: Option<String>,
    decisions: BTreeMap<String, usize>,
    ids: BTreeSet<String>,
    results: BTreeMap<String, usize>,
    approvals: BTreeMap<String, usize>,
    closed_questions: BTreeSet<String>,
    expirations: BTreeMap<String, usize>,
    fallbacks: BTreeMap<String, usize>,
    fallback_questions: BTreeSet<String>,
    invalidated: BTreeSet<String>,
    last_pause: Option<usize>,
    pub used_approvals: BTreeSet<String>,
}

impl History {
    pub(super) fn sequence(&self) -> u64 {
        self.records.len() as u64 + 1
    }

    pub(super) fn hash_at(&self, count: usize) -> Option<&str> {
        match self.records.get(count) {
            Some(next) => next.value()["previous"].as_str(),
            None if count == self.records.len() => self.head.as_deref(),
            None => None,
        }
    }

    pub(super) fn decision(&self, hash: &str) -> io::Result<&Value> {
        self.decisions
            .get(hash)
            .map(|&index| &self.records[index].value()["document"])
            .ok_or_else(|| invalid("event references an unknown decision"))
    }

    pub(super) fn action_function(&self, decision: &str) -> Option<&str> {
        self.action_at(decision)?["function"].as_str()
    }

    pub(super) fn action_at(&self, decision: &str) -> Option<&Value> {
        let &index = self.decisions.get(decision)?;
        let action = self.records[index].value()["document"]["action_type"].as_str()?;
        self.catalog_action_at(index, action)
    }

    pub(super) fn policy_at(&self, decision: &str, kind: &str) -> Option<&Value> {
        let &index = self.decisions.get(decision)?;
        self.records[..index]
            .iter()
            .rev()
            .map(Document::value)
            .find_map(|record| {
                (record["event"] == "activated" && record["document"]["kind"] == kind)
                    .then_some(&record["document"])
            })
    }

    #[cfg(feature = "l10")]
    pub(super) fn tool_pin_bound(&self, decision: &str, pin: &Document) -> bool {
        let Some(&index) = self.decisions.get(decision) else {
            return false;
        };
        let pin = pin.value();
        let Some(activated) = self.records.iter().rposition(|record| {
            let record = record.value();
            record["event"] == "activated" && &record["document"] == pin
        }) else {
            return false;
        };
        let decision = &self.records[index].value()["document"];
        activated < index
            && (decision["approvals"].as_array().is_some_and(Vec::is_empty)
                || replayed_pass(decision)
                    .and_then(|(asking, _)| self.decisions.get(asking))
                    .is_some_and(|asking| activated < *asking))
    }

    pub(super) fn related_action_at(&self, decision: &str, action: &str) -> Option<&Value> {
        self.catalog_action_at(*self.decisions.get(decision)?, action)
    }

    fn catalog_action_at(&self, index: usize, action: &str) -> Option<&Value> {
        self.records[..index].iter().rev().find_map(|record| {
            let value = record.value();
            let document = &value["document"];
            if value["event"] == "activated"
                && document["kind"] == "action_type"
                && document["id"] == action
            {
                Some(document)
            } else {
                None
            }
        })
    }

    pub(super) fn due(&self, hash: &str, now: DateTime<Utc>) -> bool {
        self.asking(hash).is_ok_and(|asked| {
            asked["shadow"] == false
                && time(&asked["approval"]["expires"]).is_ok_and(|expiry| now >= expiry)
                && !quorum(asked, self.approval_answers(hash), now)
        })
    }

    pub(super) fn deadline_work(&self, now: DateTime<Utc>) -> Vec<String> {
        self.records
            .iter()
            .map(Document::value)
            .filter(|record| record["event"] == "decided")
            .filter_map(|record| record["decision"].as_str())
            .filter(|hash| self.due(hash, now) || self.pending_fallback(hash).is_some())
            .map(str::to_owned)
            .collect()
    }

    fn expiry_fallback(&self, hash: &str) -> Option<&Value> {
        if self.fallback_questions.contains(hash) {
            return None;
        }
        let &index = self.expirations.get(hash)?;
        // Resolve the catalog at the signed expiry, so a retry keeps the same
        // request even if a new policy takes effect before fallback evaluation.
        let original = self.decision(hash).ok()?;
        let primary = self.catalog_action_at(index, original["action_type"].as_str()?)?;
        self.catalog_action_at(index, primary["fallback"].as_str()?)
    }

    pub(super) fn pending_fallback(&self, hash: &str) -> Option<Value> {
        if self.fallbacks.contains_key(hash) {
            return None;
        }
        Some(fallback_request(
            self.decision(hash).ok()?,
            self.expiry_fallback(hash)?,
        ))
    }

    pub(super) fn deadline_notices(&self, person: &str) -> Vec<Value> {
        self.records
            .iter()
            .map(Document::value)
            .filter(|record| record["event"] == "expired")
            .filter_map(|expiry| {
                let hash = expiry["decision"].as_str()?;
                let original = self.decision(hash).ok()?;
                if original["shadow"] == true
                    || self.fallback_questions.contains(hash)
                    || !approvers(original).any(|approver| approver == person)
                    || self.pending_fallback(hash).is_some()
                {
                    return None;
                }
                let fallback = self
                    .fallbacks
                    .get(hash)
                    .map(|&index| self.records[index].value());
                Some(notice(expiry, original, fallback))
            })
            .collect()
    }

    pub(super) fn rate_notices(&self, person: &str) -> Vec<Value> {
        let mut approvals = &Value::Null;
        let mut rate_restrictions = BTreeSet::new();
        self.records
            .iter()
            .map(Document::value)
            .filter_map(|record| {
                let document = &record["document"];
                match string(&record["event"]) {
                    "activated" if document["kind"] == "defaults" => {
                        approvals = &document["approval"];
                    }
                    "restricted" if document["restricts"]["rate_limit"].is_object() => {
                        rate_restrictions.insert(string(&document["id"]));
                    }
                    "decided" => {
                        let notice =
                            limits::notice(record, approvals, |id| rate_restrictions.contains(id))?;
                        if notice["approvers"]
                            .as_array()?
                            .iter()
                            .any(|id| id == person)
                        {
                            return Some(notice);
                        }
                    }
                    _ => {}
                }
                None
            })
            .collect()
    }

    pub(super) fn asking(&self, hash: &str) -> io::Result<&Value> {
        let record = self
            .decisions
            .get(hash)
            .map(|&index| self.records[index].value())
            .ok_or_else(|| invalid("event references an unknown decision"))?;
        let decision = &record["document"];
        if decision["outcome"] != "require_approval"
            || self.closed_questions.contains(hash)
            || is_action_preview(record)
        {
            return Err(invalid("event needs an open asking decision"));
        }
        Ok(decision)
    }

    pub(super) fn contains_approval(&self, hash: &str) -> bool {
        self.approvals.contains_key(hash)
    }

    pub(super) fn approval_answers<'a>(&'a self, asking: &str) -> impl Iterator<Item = &'a Value> {
        self.records
            .iter()
            .map(Document::value)
            .filter(move |record| record["event"] == "approved" && record["decision"] == asking)
    }

    pub(super) fn ready_to_replay(&self, hash: &str, asked: &Value, now: DateTime<Utc>) -> bool {
        let consumed = self.used_approvals.iter().any(|answer| {
            self.approvals
                .get(answer)
                .is_some_and(|&index| self.records[index].value()["decision"] == hash)
        });
        !consumed && quorum(asked, self.approval_answers(hash), now)
    }

    pub(super) fn allowed(&self, hash: &str) -> io::Result<&Value> {
        let decision = self.decision(hash)?;
        if decision["outcome"] != "allow" || decision["shadow"] == true {
            return Err(invalid("action event needs a live allow"));
        }
        Ok(decision)
    }

    pub(super) fn unresolved(&self) -> impl Iterator<Item = &Document> {
        self.records.iter().filter(|record| {
            let value = record.value();
            value["event"] == "decided"
                && value["document"]["outcome"] == "allow"
                && value["document"]["shadow"] == false
                && !self.results.contains_key(string(&value["decision"]))
        })
    }

    pub(super) fn check_execution(&self, hash: &str) -> io::Result<&Value> {
        let decision = self.allowed(hash)?;
        if self.results.contains_key(hash) {
            return Err(invalid("allow already has an execution result"));
        }
        Ok(decision)
    }

    fn invalidated(&self, hash: &str, index: usize) -> bool {
        self.last_pause.is_some_and(|pause| index < pause) || self.invalidated.contains(hash)
    }

    pub(super) fn reserved_allow(&self, hash: &str) -> io::Result<&Value> {
        let decision = self.check_execution(hash)?;
        if self.invalidated(hash, self.decisions[hash]) {
            return Err(invalid("allow was invalidated"));
        }
        Ok(decision)
    }

    pub(super) fn pending_allow(&self, hash: &str, now: DateTime<Utc>) -> io::Result<&Value> {
        let decision = self.reserved_allow(hash)?;
        if now < time(&decision["decided"])? || now >= time(&decision["valid_until"])? {
            return Err(invalid("allow is outside its execution window"));
        }
        Ok(decision)
    }

    /// Count each decision hash once. A result takes precedence over the
    /// reservation, including when an earlier effect is reconciled after pause.
    #[cfg(test)]
    pub(super) fn hourly_count(
        &self,
        action: &str,
        now: DateTime<Utc>,
        excluding: Option<&str>,
    ) -> Option<u64> {
        self.hourly_count_with(action, now, excluding, |_, _| Some(None))
    }

    pub(super) fn hourly_count_with(
        &self,
        action: &str,
        now: DateTime<Utc>,
        excluding: Option<&str>,
        claim_count: impl Fn(&str, &Value) -> Option<Option<bool>>,
    ) -> Option<u64> {
        let mut count: u64 = 0;
        for (hash, &index) in &self.decisions {
            let decision = &self.records[index].value()["document"];
            if decision["action_type"] != action
                || decision["outcome"] != "allow"
                || decision["shadow"] != false
                || Some(hash.as_str()) == excluding
            {
                continue;
            }
            let counted = if let Some(&result) = self.results.get(hash) {
                let result = self.records[result].value();
                // For leased executions, the lease end also retains the
                // occurrence time of records written by older versions.
                let executed =
                    if result["event"] == "carried_out" && !result["lease_until"].is_null() {
                        time(&result["lease_until"])
                            .ok()?
                            .checked_sub_signed(super::lease(decision).ok()??)?
                    } else {
                        time(&result["recorded"]).ok()?
                    };
                limits::in_hour(executed, now)?
            } else if let Some(counted) = claim_count(hash, decision)? {
                counted
            } else if self.invalidated(hash, index) {
                false
            } else {
                if time(&decision["decided"]).ok()? > now {
                    return None;
                }
                now < time(&decision["valid_until"]).ok()?
            };
            count += u64::from(counted);
        }
        Some(count)
    }

    pub(super) fn result(&self, hash: &str) -> Option<&Document> {
        self.results.get(hash).map(|&index| &self.records[index])
    }

    pub(super) fn execution(&self, hash: &str) -> io::Result<&Value> {
        self.results
            .get(hash)
            .map(|&index| self.records[index].value())
            .filter(|record| record["event"] == "carried_out")
            .ok_or_else(|| invalid("action transition requires a recorded execution"))
    }

    pub(super) fn check(&self, record: &Value) -> io::Result<()> {
        if record["sequence"] != self.sequence()
            || record["previous"].as_str() != self.head.as_deref()
        {
            return Err(invalid("ledger sequence or previous hash does not match"));
        }
        let hash = string(&record["decision"]);
        let document = &record["document"];
        match string(&record["event"]) {
            "decided" => {
                if document_hash(document).map_err(invalid)? != hash
                    || self.ids.contains(string(&document["id"]))
                    || self.decisions.contains_key(hash)
                {
                    return Err(invalid(
                        "decision hash or identifier does not match a new decision",
                    ));
                }
                if document["request_hash"] != request_hash(document).map_err(invalid)? {
                    return Err(invalid("embedded request does not match its hash"));
                }
                self.check_counted_approvals(document)?;
                if let Some(allow) = limits::invalidated_allow(document) {
                    let original = self.pending_allow(allow, time(&document["decided"])?)?;
                    if document["shadow"] != false
                        || !matches!(string(&document["outcome"]), "advise" | "refuse")
                        || document["request_hash"] != original["request_hash"]
                        || document["requested_by"] != original["requested_by"]
                        || document.get("origin") != original.get("origin")
                    {
                        return Err(invalid("invalid recheck evidence for live allow"));
                    }
                }
                if let Some(parent) = fallback_of(document) {
                    let expected = self.pending_fallback(parent).ok_or_else(|| {
                        invalid("fallback needs an expired primary with pending work")
                    })?;
                    let expiry = self.records[self.expirations[parent]].value();
                    if document["shadow"] != false
                        || document["approvals"] != serde_json::json!([])
                        || time(&document["decided"])? < time(&expiry["recorded"])?
                        || document["request_hash"] != request_hash(&expected).map_err(invalid)?
                        || document["requested_by"] != expected["requested_by"]
                        || document.get("origin") != self.decision(parent)?.get("origin")
                    {
                        return Err(invalid("fallback does not match the expired request"));
                    }
                }
                if let Some((asking_hash, legacy)) = replayed_pass(document) {
                    let asked = self.asking(asking_hash)?;
                    if document["shadow"] != asked["shadow"]
                        || document["request_hash"] != asked["request_hash"]
                        || document.get("origin") != asked.get("origin")
                        || (legacy && !matches!(string(&document["outcome"]), "advise" | "refuse"))
                        || (!legacy
                            && (document["requested_by"] != asked["requested_by"]
                                || !self.ready_to_replay(
                                    asking_hash,
                                    asked,
                                    time(&document["decided"])?,
                                )))
                    {
                        return Err(invalid(
                            "approval pass does not match a ready asking decision",
                        ));
                    }
                    if document["approvals"]
                        .as_array()
                        .expect("validated approvals")
                        .iter()
                        .any(|hash| {
                            let index = self.approvals[string(hash)];
                            self.records[index].value()["decision"] != asking_hash
                        })
                    {
                        return Err(invalid(
                            "counted approvals name a different asking decision",
                        ));
                    }
                }
            }
            "approved" | "rejected" => {
                let asking = self.asking(hash)?;
                if document["decision"] != hash
                    || document["request_hash"] != asking["request_hash"]
                    || !asking["approval"]["approvers"]
                        .as_array()
                        .expect("validated approvers")
                        .contains(&document["approver"])
                {
                    return Err(invalid(
                        "answer does not bind to the asking decision and request",
                    ));
                }
                let deadline = time(&asking["approval"]["expires"])?;
                let recorded = time(&record["recorded"])?;
                let decided = time(&document["decided"])?;
                if recorded >= deadline || decided > recorded || decided < time(&asking["decided"])?
                {
                    return Err(invalid(
                        "answer time is outside the asking decision's window",
                    ));
                }
            }
            "expired" => {
                let asking = self.asking(hash)?;
                let recorded = time(&record["recorded"])?;
                if recorded < time(&asking["approval"]["expires"])?
                    || quorum(asking, self.approval_answers(hash), recorded)
                {
                    return Err(invalid(
                        "expiry needs an unanswered decision at its deadline",
                    ));
                }
            }
            "carried_out" => {
                self.check_execution(hash)?;
            }
            "confirmed" | "extended" | "ended" | "undone" => {
                let original = self.allowed(hash)?;
                let execution = self.execution(hash)?;
                if record["event"] == "ended" {
                    let lease = self
                        .records
                        .iter()
                        .rev()
                        .map(Document::value)
                        .find(|prior| {
                            prior["decision"] == hash
                                && matches!(
                                    string(&prior["event"]),
                                    "carried_out" | "confirmed" | "extended"
                                )
                        })
                        .expect("recorded execution provides the initial lease");
                    if lease["lease_until"].is_null()
                        || time(&record["recorded"])? < time(&lease["lease_until"])?
                    {
                        return Err(invalid("action has no expiring lease at this time"));
                    }
                }
                if let Some(undo_hash) = record["undo_decision"].as_str() {
                    let undo = self.check_execution(undo_hash)?;
                    let same_target = undo["target"] == original["target"]
                        || (!undo["computed"]["target"].is_null()
                            && undo["computed"]["target"] == original["computed"]["target"]);
                    if undo_hash == hash
                        || !same_target
                        || undo["action_type"] != execution["undo"]["action_type"]
                    {
                        return Err(invalid("undo allow does not match the original action"));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn check_counted_approvals(&self, decision: &Value) -> io::Result<()> {
        let mut question = None;
        let mut people = BTreeSet::new();
        for hash in decision["approvals"]
            .as_array()
            .expect("validated approvals")
        {
            let hash = string(hash);
            let &index = self
                .approvals
                .get(hash)
                .ok_or_else(|| invalid("counted approval is missing from earlier records"))?;
            let record = self.records[index].value();
            let approval = &record["document"];
            let asking_hash = string(&record["decision"]);
            let asking = self.asking(asking_hash)?;
            if self.used_approvals.contains(hash)
                || approval["request_hash"] != decision["request_hash"]
                || asking["shadow"] != decision["shadow"]
                || asking.get("origin") != decision.get("origin")
                || time(&record["recorded"])? > time(&decision["decided"])?
                || question.is_some_and(|prior| prior != asking_hash)
                || !people.insert(string(&approval["approver"]))
            {
                return Err(invalid(
                    "counted approvals must bind one request and open asking decision, once per person",
                ));
            }
            question = Some(asking_hash);
        }
        Ok(())
    }

    pub(super) fn push(&mut self, record: Document) -> io::Result<()> {
        let value = record.value();
        self.head = Some(document_hash(value).map_err(invalid)?);
        let hash = string(&value["decision"]);
        let index = self.records.len();
        match string(&value["event"]) {
            "decided" => {
                let decision = &value["document"];
                self.decisions.insert(hash.to_owned(), index);
                self.ids.insert(string(&decision["id"]).to_owned());
                if let Some(allow) = limits::invalidated_allow(decision) {
                    self.invalidated.insert(allow.to_owned());
                }
                if let Some((hash, _)) = replayed_pass(decision) {
                    self.closed_questions.insert(hash.to_owned());
                }
                if let Some(parent) = fallback_of(decision) {
                    self.fallbacks.insert(parent.to_owned(), index);
                    self.fallback_questions.insert(hash.to_owned());
                } else if replayed_pass(decision)
                    .is_some_and(|(asking, _)| self.fallback_questions.contains(asking))
                {
                    self.fallback_questions.insert(hash.to_owned());
                }
                for approval in decision["approvals"]
                    .as_array()
                    .expect("validated approval hashes")
                {
                    self.used_approvals.insert(string(approval).to_owned());
                }
            }
            "carried_out" => {
                self.results.insert(hash.to_owned(), index);
            }
            "approved" => {
                let approval = document_hash(&value["document"]).map_err(invalid)?;
                self.approvals.entry(approval).or_insert(index);
            }
            "undone" => {
                if let Some(undo) = value["undo_decision"].as_str() {
                    self.results.insert(undo.to_owned(), index);
                }
            }
            "expired" => {
                self.expirations.insert(hash.to_owned(), index);
                self.closed_questions.insert(hash.to_owned());
            }
            "rejected" => {
                self.closed_questions.insert(hash.to_owned());
            }
            "restricted" if value["document"]["restricts"]["pause_switch"] == true => {
                self.last_pause = Some(index);
            }
            _ => {}
        }
        self.records.push(record);
        Ok(())
    }
}
