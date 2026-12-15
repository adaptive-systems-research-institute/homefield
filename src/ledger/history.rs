use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

use serde_json::Value;

use crate::{
    authority::canonical::{document_hash, request_hash},
    formats::Document,
};

use super::{invalid, string, time};

pub(super) const ENDED_PASS: &str = "Approval pass ended the request from decision ";

fn ended_pass(document: &Value) -> Option<&str> {
    document["reasons"]
        .as_array()?
        .last()?
        .as_str()?
        .strip_prefix(ENDED_PASS)
}

#[derive(Default)]
pub(super) struct History {
    pub records: Vec<Document>,
    pub head: Option<String>,
    decisions: BTreeMap<String, usize>,
    ids: BTreeSet<String>,
    results: BTreeMap<String, usize>,
    closed_questions: BTreeSet<String>,
    pub used_approvals: BTreeSet<String>,
}

impl History {
    pub(super) fn sequence(&self) -> u64 {
        self.records.len() as u64 + 1
    }

    pub(super) fn decision(&self, hash: &str) -> io::Result<&Value> {
        self.decisions
            .get(hash)
            .map(|&index| &self.records[index].value()["document"])
            .ok_or_else(|| invalid("event references an unknown decision"))
    }

    pub(super) fn action_function(&self, decision: &str) -> Option<&str> {
        let &index = self.decisions.get(decision)?;
        let action = &self.records[index].value()["document"]["action_type"];
        self.records[..index].iter().rev().find_map(|record| {
            let value = record.value();
            let document = &value["document"];
            if value["event"] == "activated"
                && document["kind"] == "action_type"
                && document["id"] == *action
            {
                document["function"].as_str()
            } else {
                None
            }
        })
    }

    pub(super) fn asking(&self, hash: &str) -> io::Result<&Value> {
        let decision = self.decision(hash)?;
        if decision["outcome"] != "require_approval" || self.closed_questions.contains(hash) {
            return Err(invalid("event needs an open asking decision"));
        }
        Ok(decision)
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
                if let Some(expected) = document["request_hash"].as_str()
                    && request_hash(document).map_err(invalid)? != expected
                {
                    return Err(invalid("embedded request does not match its hash"));
                }
                if document["approvals"]
                    .as_array()
                    .expect("validated approval hashes")
                    .iter()
                    .any(|hash| self.used_approvals.contains(string(hash)))
                {
                    return Err(invalid("an approval already counted toward an allow"));
                }
                if let Some(asking_hash) = ended_pass(document) {
                    let asked = self.asking(asking_hash)?;
                    if !matches!(string(&document["outcome"]), "advise" | "refuse")
                        || document["shadow"] != asked["shadow"]
                        || document["request_hash"] != asked["request_hash"]
                    {
                        return Err(invalid("terminal pass does not match the asking decision"));
                    }
                }
            }
            "approved" | "rejected" => {
                let asking = self.asking(hash)?;
                if document["decision"] != hash
                    || document["request_hash"] != asking["request_hash"]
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
                if time(&record["recorded"])? < time(&asking["approval"]["expires"])? {
                    return Err(invalid("asking decision has not reached its deadline"));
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
                if let Some(hash) = ended_pass(decision) {
                    self.closed_questions.insert(hash.to_owned());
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
            "undone" => {
                if let Some(undo) = value["undo_decision"].as_str() {
                    self.results.insert(undo.to_owned(), index);
                }
            }
            "expired" | "rejected" => {
                self.closed_questions.insert(hash.to_owned());
            }
            _ => {}
        }
        self.records.push(record);
        Ok(())
    }
}
