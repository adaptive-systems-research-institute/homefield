use crate::{later::l2, ledger::ResultKind};

use super::*;

impl State {
    pub(super) fn prepare_reversal_hold(
        &self,
        ledger: &Ledger<'_>,
        decision: &str,
        at: DateTime<Utc>,
        sequence: u64,
    ) -> io::Result<Option<PolicyDocument>> {
        let Some(setting) = self
            .defaults()
            .and_then(|defaults| defaults.value().get("after_human_reversal"))
        else {
            return Ok(None);
        };
        let original = ledger.decision(decision)?;
        if original["shadow"] == true {
            return Ok(None);
        }
        let restriction = l2::restriction(setting, sequence, decision, original, policy_time(at))?;
        if self.stops.contains_key(text(&restriction.value()["id"])) {
            return Err(invalid(
                "reversal restriction identifier is already reserved",
            ));
        }
        PolicyDocument::new(restriction).map(Some)
    }
}

impl AuthorityStore {
    pub(super) fn next_evidence_sequence(&self) -> u64 {
        self.ledger.records().len() as u64 + 1
    }

    fn human_undo(&self, by: UndoBy<'_>) -> io::Result<bool> {
        Ok(match by {
            UndoBy::Person(_) => true,
            UndoBy::Condition => false,
            UndoBy::Decision(hash) => {
                text(&self.ledger.decision(hash)?["requested_by"]).starts_with("person:")
            }
        })
    }

    pub(super) fn prepare_undo_hold(
        &self,
        original: &str,
        by: UndoBy<'_>,
        result: ResultKind,
        at: DateTime<Utc>,
        sequence: u64,
    ) -> io::Result<Option<PolicyDocument>> {
        if matches!(result, ResultKind::Applied) && self.human_undo(by)? {
            self.state
                .prepare_reversal_hold(&self.ledger, original, at, sequence)
        } else {
            Ok(None)
        }
    }

    pub(super) fn commit_reversal_hold(&mut self, hold: Option<PolicyDocument>) -> io::Result<()> {
        if let Some(hold) = hold {
            let set = text(&hold.document.value()["set"])
                .parse()
                .map_err(invalid)?;
            self.ledger
                .transition(Transition::Restricted(&hold.document), set)?;
            self.state.apply(Change::Restricted(hold));
        }
        Ok(())
    }

    // With the writer lock held, a reversal and its restriction are adjacent.
    // A crash between appends leaves the signed reversal as the last record.
    pub(super) fn recover_reversal_hold(&mut self) -> io::Result<()> {
        let Some(last) = self.ledger.records().last().map(Document::value) else {
            return Ok(());
        };
        let decision = text(&last["decision"]);
        let occurred = || text(&last["recorded"]).parse().map_err(invalid);
        let sequence = last["sequence"].as_u64().expect("validated sequence");
        let hold = match last["event"].as_str() {
            Some("rejected") => {
                self.state
                    .prepare_reversal_hold(&self.ledger, decision, occurred()?, sequence)?
            }
            Some("undone") if last["result"] == "applied" => {
                let by = match (last["by"].as_str(), last["undo_decision"].as_str()) {
                    (Some(person), _) => UndoBy::Person(person),
                    (_, Some(hash)) => UndoBy::Decision(hash),
                    _ => UndoBy::Condition,
                };
                self.prepare_undo_hold(decision, by, ResultKind::Applied, occurred()?, sequence)?
            }
            _ => None,
        };
        self.commit_reversal_hold(hold)
    }
}
