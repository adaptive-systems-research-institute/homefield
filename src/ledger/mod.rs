//! Durable gate decisions and A.9 transition evidence.

mod copy;
mod event;
mod export;
mod history;
mod leases;
mod storage;
mod verify;

use std::{borrow::Cow, io, path::Path};

#[cfg(test)]
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::{Value, json};
use ssh_key::PrivateKey;

use crate::{
    actuation::dispatch::{Claim, ClaimState},
    authority::{
        approvals::{approvers, replay_request},
        canonical::{document_hash, null_unrepresentable_numbers, request_hash},
        deadlines::FALLBACK_OF,
        limits::{INVALIDATED_ALLOW, recheck_notice_reason},
        signatures::{AuthenticatedDocument, LedgerKey, SignerList},
    },
    estate::snapshot::Snapshot,
    formats::{Document, FormatError, Kind},
    gate::{
        compiler::CompiledPolicy,
        decide::{
            self, ApprovalEvidence, ApprovalPass, DecisionId, DecisionInput, PolicyUnavailable,
            RequestInput, RuntimeSnapshot,
        },
        regret::duration_seconds,
    },
};

pub use copy::CopyStatus;
pub use event::{
    Attribution, Execution, ExpiryState, Outcome, ResultKind, Transition, UndoBy, UndoHandle,
    Verification,
};
pub use export::{D3fendTactic, export_a9, export_ocsf};
#[cfg(feature = "l9")]
pub(crate) use leases::end_stops_action;
pub(crate) use verify::telemetry_records;
pub use verify::{Checkpoint, HeadComparison, VerifiedLedger, verify_ledger};

use copy::RecordCopy;
use history::{History, REPLAYED_PASS};
use storage::Storage;

pub(crate) const ACTION_PREVIEW_HARNESS: &str = "local-mcp-preview";
pub(crate) const ACTION_PREVIEW_REASON: &str = "MCP action preview";

pub(crate) fn is_action_preview(record: &Value) -> bool {
    let decision = &record["document"];
    decision["shadow"] == true
        && (record["agent"]["harness"] == ACTION_PREVIEW_HARNESS
            || decision["reasons"].as_array().is_some_and(|reasons| {
                reasons.iter().any(|reason| reason == ACTION_PREVIEW_REASON)
            }))
}

pub struct GateRequest<'a, const SHADOW: bool = false> {
    pub now: DateTime<Utc>,
    pub policy: Result<&'a CompiledPolicy<'a, SHADOW>, PolicyUnavailable>,
    pub request: RequestInput<'a>,
    pub runtime: RuntimeSnapshot<'a>,
    /// Optional hash of the earlier asking decision. Answers come from the ledger.
    pub asking: Option<&'a str>,
}

pub struct ExecutionRecheck<'a> {
    pub now: DateTime<Utc>,
    pub runtime: RuntimeSnapshot<'a>,
}

/// One writer owns the directory lock. Share the service behind a mutex to
/// serialize gate passes, appends and execution between transport handlers.
pub struct Ledger<'a> {
    storage: Storage,
    history: History,
    signers: Option<Cow<'a, SignerList>>,
    public_key: LedgerKey,
    key: PrivateKey,
    write_failed: bool,
    record_copy: Option<RecordCopy>,
}

impl<'a> Ledger<'a> {
    /// The directory must already exist on a local filesystem and be reserved
    /// for evidence. Its owner supplies the separately configured evidence key.
    pub fn open(directory: &Path, signers: &'a SignerList, key: PrivateKey) -> io::Result<Self> {
        let mut ledger = Self::open_with_key(directory, signers.ledger_key(), key)?;
        ledger.signers = Some(Cow::Borrowed(signers));
        Ok(ledger)
    }

    pub(crate) fn open_with_key(
        directory: &Path,
        public_key: &LedgerKey,
        key: PrivateKey,
    ) -> io::Result<Self> {
        public_key.check_private_key(&key).map_err(invalid)?;
        let (storage, history) = Storage::open(directory, public_key)?;
        Ok(Self {
            storage,
            history,
            signers: None,
            public_key: public_key.clone(),
            key,
            write_failed: false,
            record_copy: None,
        })
    }

    /// Open the ledger with the authenticated defaults currently in force.
    /// The installer provisions both directories outside catalog credentials.
    /// An unavailable destination leaves the primary ledger writable.
    pub fn open_with_defaults(
        directory: &Path,
        signers: &'a SignerList,
        key: PrivateKey,
        defaults: AuthenticatedDocument<'_>,
    ) -> io::Result<Self> {
        let mut ledger = Self::open(directory, signers, key)?;
        ledger.configure_record_copy(defaults)?;
        Ok(ledger)
    }

    pub(crate) fn configure_record_copy(
        &mut self,
        defaults: AuthenticatedDocument<'_>,
    ) -> io::Result<()> {
        let defaults = defaults.document();
        if defaults.kind() != Kind::Defaults {
            return Err(invalid(
                "record_copy configuration requires active defaults",
            ));
        }
        self.record_copy = RecordCopy::from_defaults(defaults, self.storage.path())?;
        self.retry_record_copies();
        Ok(())
    }

    pub fn copy_status(&self) -> Option<CopyStatus> {
        self.record_copy
            .as_ref()
            .map(|copy| copy.status(&self.history))
    }

    /// Retry copying durable evidence. This cannot execute or retry an action.
    pub fn retry_record_copies(&mut self) -> Option<CopyStatus> {
        let copy = self.record_copy.as_mut()?;
        copy.retry(&self.storage, &self.history, &self.public_key);
        Some(copy.status(&self.history))
    }

    pub(crate) fn install_signers(&mut self, signers: SignerList) {
        self.signers = Some(Cow::Owned(signers));
    }

    #[cfg(test)]
    pub(crate) fn fail_directory_sync(&mut self) {
        self.storage.fail_at = Some(storage::Fault::DirectorySync);
    }

    fn signers(&self) -> io::Result<&SignerList> {
        self.signers
            .as_deref()
            .ok_or_else(|| invalid("no verified signer list"))
    }

    pub fn records(&self) -> &[Document] {
        &self.history.records
    }

    #[cfg(feature = "l2")]
    pub(crate) fn decision(&self, hash: &str) -> io::Result<&Value> {
        self.history.decision(hash)
    }

    pub(crate) fn dispatch_documents(&self, allow: &str) -> io::Result<(&Value, &Value)> {
        let decision = self.history.allowed(allow)?;
        let action = self
            .history
            .action_at(allow)
            .ok_or_else(|| invalid("missing action type"))?;
        Ok((decision, action))
    }

    pub(crate) fn claim(&self, allow: &str) -> io::Result<Option<Claim>> {
        self.storage.read_claim(allow)
    }

    pub(crate) fn write_claim(
        &mut self,
        allow: &str,
        claim: &Claim,
        create: bool,
    ) -> io::Result<()> {
        self.require_writable()?;
        if let Err(error) = self.storage.write_claim(allow, claim, create) {
            self.write_failed = error.kind() != io::ErrorKind::AlreadyExists;
            return Err(error);
        }
        Ok(())
    }

    fn hourly_count(
        &self,
        action: &str,
        now: DateTime<Utc>,
        excluding: Option<&str>,
    ) -> Option<u64> {
        self.history
            .hourly_count_with(action, now, excluding, |hash, decision| {
                let Some(claim) = self.claim(hash).ok()? else {
                    return Some(None);
                };
                let counted = match claim.state {
                    ClaimState::Claimed => false,
                    ClaimState::Started(_) => {
                        // An unreported effect can have occurred any time before
                        // expiry. Reserve its slot for that full possible hour.
                        let latest = time(&decision["valid_until"]).ok()?.min(now);
                        crate::authority::limits::in_hour(latest, now)?
                    }
                    ClaimState::Observed { at, .. } => {
                        let at = crate::authority::store::policy_time(at);
                        crate::authority::limits::in_hour(at, now)?
                    }
                };
                Some(Some(counted))
            })
    }

    #[cfg(feature = "l1")]
    pub(crate) fn decision_action(&self, decision: &str) -> Option<&str> {
        self.history.decision(decision).ok()?["action_type"].as_str()
    }

    pub(crate) fn dispatch_outcome(&self, allow: &str) -> Option<&Document> {
        self.history.result(allow)
    }

    /// A durable allow without a durable result may have executed. This list
    /// is for reconciliation. Opening the ledger never runs an action.
    pub fn unresolved(&self) -> impl Iterator<Item = &Document> {
        self.history.unresolved()
    }

    /// Evaluate the pure gate and return the signed, durable A.9 record.
    pub fn decide<'inputs, 'estate: 'inputs, const SHADOW: bool>(
        &mut self,
        input: GateRequest<'inputs, SHADOW>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
    ) -> io::Result<Document> {
        self.record_decision(input, attribution, read_snapshot, read_finding, None)
    }

    pub(crate) fn record_shadow<'inputs, 'estate: 'inputs>(
        &mut self,
        input: GateRequest<'inputs, true>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
        provenance: Option<&str>,
    ) -> io::Result<Document> {
        self.record_decision(input, attribution, read_snapshot, read_finding, provenance)
    }

    fn record_decision<'inputs, 'estate: 'inputs, const SHADOW: bool>(
        &mut self,
        input: GateRequest<'inputs, SHADOW>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        mut read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
        provenance: Option<&str>,
    ) -> io::Result<Document> {
        self.require_writable()?;
        let asking = input.asking;
        let now = input.now;
        let mut gate_input = DecisionInput {
            id: DecisionId::new(format!("d-{}", self.history.sequence())).expect("sequence ID"),
            now,
            policy: input.policy,
            request: input.request,
            runtime: input.runtime,
        };
        // The facts can outlive the compiled policy prepared for this pass.
        let read_snapshot =
            || -> Result<Option<&'inputs Snapshot>, FormatError> { read_snapshot() };
        let read_finding =
            |id: &str| -> Option<(&'inputs Document, &'inputs str)> { read_finding(id) };
        let policy_readable = gate_input.checked_policy().is_ok();
        if !SHADOW && let Ok(policy) = gate_input.checked_policy() {
            let decoded;
            let request = if let Some(request) = gate_input.request.decoded() {
                Some(request)
            } else {
                decoded = gate_input.request.decode().ok();
                decoded.as_ref()
            };
            gate_input.runtime.hourly_count = request
                .and_then(|request| request["action_type"].as_str())
                .filter(|action| policy.has_rate_limit(action))
                .and_then(|action| self.hourly_count(action, now, None));
        }
        let ready = if let Some(hash) = asking {
            match self.history.asking(hash) {
                Ok(asked)
                    if asked["shadow"] == SHADOW
                        && self.history.ready_to_replay(hash, asked, now) =>
                {
                    Some((hash, asked))
                }
                _ if !policy_readable => None,
                _ => {
                    return Err(invalid(
                        "approval pass needs an open asking decision with quorum",
                    ));
                }
            }
        } else {
            None
        };
        #[cfg(feature = "l4")]
        let ready = match ready {
            Some((_, asked))
                if gate_input.request.origin() != crate::later::l4::Origin::read(asked) =>
            {
                if policy_readable {
                    return Err(invalid(
                        "approval replay requires the recorded initiating origin",
                    ));
                }
                None
            }
            _ => ready,
        };
        let mut document = if let Some((hash, asked)) = ready
            && policy_readable
        {
            let approvals = self.approvals(hash, asked, now)?;
            let pass = ApprovalPass {
                asking_decision: hash,
                approvals: &approvals,
            };
            decide::decide_with_approvals(gate_input, pass, read_snapshot, read_finding)
        } else {
            decide::decide(gate_input, read_snapshot, read_finding)
        };
        // A malformed request can be refused before checking its findings.
        // In evidence, keep only finding IDs. A rejected value has no A.4
        // representation when it embeds a document or contains non-ID entries.
        if !document["findings"].is_null()
            && !document["findings"].as_array().is_some_and(|entries| {
                entries
                    .iter()
                    .all(|entry| entry.as_str().is_some_and(crate::formats::identifier))
            })
        {
            document["findings"] = Value::Null;
        }
        if document["outcome"] == "refuse" {
            let mut normalized = false;
            for field in [
                "action_type",
                "target",
                "arguments",
                "findings",
                "requested_by",
            ] {
                normalized |= null_unrepresentable_numbers(&mut document[field]);
            }
            if normalized {
                document["reasons"].as_array_mut().expect("gate decision reasons").push(
                    json!("Request numbers without an exact canonical representation are recorded as null."),
                );
            }
        }
        document["request_hash"] = request_hash(&document).map_err(invalid)?.into();
        if let Some(provenance) = provenance {
            document["reasons"]
                .as_array_mut()
                .expect("decision reasons")
                .push(json!(provenance));
        }
        // The signed result closes the old question in the same durable append,
        // including when a new ask or an independent allow uses none of its votes.
        if let Some((asking, _)) = ready {
            document["reasons"]
                .as_array_mut()
                .expect("decision reasons")
                .push(json!(format!("{REPLAYED_PASS}{asking}")));
        }
        self.append_decision(document, attribution, now)
    }

    #[cfg(feature = "l10")]
    pub(crate) fn tool_pin_bound(&self, allow: &str, pin: &Document) -> bool {
        self.history.tool_pin_bound(allow, pin)
    }

    fn append_decision(
        &mut self,
        document: Value,
        attribution: &Attribution<'_>,
        now: DateTime<Utc>,
    ) -> io::Result<Document> {
        let hash = document_hash(&document).map_err(invalid)?;
        let mut fields = json!({"document": document});
        attribution.add_fields(&mut fields);
        self.append("decided", hash.into(), now, fields)
    }

    /// Re-evaluate authority for the original allow with current inputs. Only
    /// the original decision can authorize the effect and occupy the slot.
    pub(crate) fn recheck_allow<'inputs>(
        &mut self,
        allow: &str,
        policy: Result<&CompiledPolicy<'_>, PolicyUnavailable>,
        input: ExecutionRecheck<'_>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'inputs Snapshot>, FormatError>,
        mut read_finding: impl FnMut(&str) -> Option<(&'inputs Document, &'inputs str)>,
    ) -> io::Result<bool> {
        self.require_writable()?;
        let ExecutionRecheck { now, mut runtime } = input;
        let original = self.history.pending_allow(allow, now)?;
        let action = string(&original["action_type"]);
        let request = replay_request(original);
        runtime.hourly_count = policy
            .as_ref()
            .ok()
            .filter(|policy| policy.has_rate_limit(action))
            .and_then(|_| self.hourly_count(action, now, Some(allow)));
        let gate_input = DecisionInput {
            id: DecisionId::new(format!("d-{}", self.history.sequence())).expect("sequence ID"),
            now,
            policy,
            request: RequestInput::from_record(&request, original),
            runtime,
        };
        let checked_policy = gate_input.checked_policy().ok();
        let action_unchanged = checked_policy
            .and_then(|policy| policy.catalog().action(action))
            .is_some_and(|current| {
                self.history.action_at(allow) == Some(current.document().value())
            });
        let read_snapshot = || -> Result<Option<&Snapshot>, FormatError> { read_snapshot() };
        let read_finding = |id: &str| -> Option<(&Document, &str)> { read_finding(id) };
        let mut current = decide::decide(gate_input, read_snapshot, read_finding);
        let old_defaults = self.history.policy_at(allow, "defaults");
        let defaults = checked_policy.and_then(CompiledPolicy::defaults_document);
        let same_window = old_defaults.map(|doc| &doc["decision_valid_for"])
            == defaults.map(|doc| &doc["decision_valid_for"]);
        let band = string(&original["computed"]["band"]);
        let approval_still_applies = !original["approvals"].as_array().is_none_or(Vec::is_empty)
            && current["computed"]["band"] == band
            && old_defaults.map(|doc| &doc["approval"][band])
                == defaults.map(|doc| &doc["approval"][band])
            && self.history.policy_at(allow, "signers")
                == self
                    .records()
                    .iter()
                    .rev()
                    .map(Document::value)
                    .find_map(|record| {
                        (record["event"] == "activated" && record["document"]["kind"] == "signers")
                            .then_some(&record["document"])
                    });
        if action_unchanged
            && same_window
            && current["computed"]["target"] == original["computed"]["target"]
            && match string(&original["autonomy"]) {
                "A1" => {
                    approval_still_applies
                        && matches!(string(&current["outcome"]), "allow" | "require_approval")
                }
                "A2" => {
                    current["outcome"] == "allow"
                        && matches!(string(&current["autonomy"]), "A2" | "A3")
                }
                "A3" => current["outcome"] == "allow" && current["autonomy"] == "A3",
                _ => false,
            }
        {
            return Ok(true);
        }

        // Persist a failed recheck without issuing new authority or a new
        // approval question. The signed decision terminates the reservation.
        if matches!(string(&current["outcome"]), "allow" | "require_approval") {
            if let Some(reason) = recheck_notice_reason(&current, |id| {
                checked_policy
                    .is_some_and(|policy| policy.rate_limit(&format!("restriction:{id}")).is_some())
            }) {
                current["reasons"]
                    .as_array_mut()
                    .expect("gate decision reasons")
                    .push(reason.into());
            }
            for field in ["computed", "autonomy", "lease", "approval", "valid_until"] {
                current[field] = Value::Null;
            }
            for field in ["approvals", "raised_by", "lowered_by"] {
                current[field] = json!([]);
            }
            current["outcome"] = json!("refuse");
            current["refusal"] = json!("error");
        }
        current["reasons"]
            .as_array_mut()
            .expect("gate decision reasons")
            .push(json!(format!("{INVALIDATED_ALLOW}{allow}")));
        self.append_decision(current, attribution, now)?;
        Ok(false)
    }

    /// The live adapter receives an allow only after the decision is durable.
    /// The adapter remains responsible for rechecking current authority, target,
    /// and the validity window before using any credential.
    #[cfg(test)]
    fn decide_and_execute<'inputs>(
        &mut self,
        input: GateRequest<'inputs>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'inputs Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'inputs Document, &'inputs str)>,
        effect: impl FnOnce(&Value) -> io::Result<Execution>,
    ) -> io::Result<Document> {
        let record = self.decide(input, attribution, read_snapshot, read_finding)?;
        let decision = &record.value()["document"];
        if decision["outcome"] == "allow" {
            let hash = string(&record.value()["decision"]);
            self.execute(hash, attribution, || SystemTime::now().into(), effect)?;
        }
        Ok(record)
    }

    #[cfg(test)]
    fn execute(
        &mut self,
        hash: &str,
        attribution: &Attribution<'_>,
        mut clock: impl FnMut() -> DateTime<Utc>,
        effect: impl FnOnce(&Value) -> io::Result<Execution>,
    ) -> io::Result<()> {
        self.require_writable()?;
        let starts = clock();
        let decision = self.history.pending_allow(hash, starts)?;
        lease(decision)?;
        let execution = effect(decision)?;
        self.record_execution(hash, attribution, execution, clock())
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("execution result for {hash} was not committed: {error}"),
                )
            })?;
        Ok(())
    }

    /// Append a known result from an execution or an independent reconciliation.
    /// This method cannot execute or retry the action.
    pub fn record_execution(
        &mut self,
        allow: &str,
        attribution: &Attribution<'_>,
        mut execution: Execution,
        recorded: DateTime<Utc>,
    ) -> io::Result<Document> {
        let decision = self.history.check_execution(allow)?;
        let executed = execution.carried_out_at;
        if executed < time(&decision["decided"])? || executed >= time(&decision["valid_until"])? {
            return Err(invalid(
                "execution time is outside the allow's validity window",
            ));
        }
        if recorded < executed {
            return Err(invalid("execution evidence was recorded before the effect"));
        }
        let lease_until = lease(decision)?
            .map(|lease| {
                executed
                    .checked_add_signed(lease)
                    .ok_or_else(|| invalid("lease end is outside the timestamp range"))
            })
            .transpose()?;
        self.require_writable()?;
        if execution.before.keys().ne(execution.after.keys()) {
            return Err(invalid(
                "execution snapshots must cover the same attributes",
            ));
        }
        self.prepare_effect(allow, &mut execution, lease_until)?;
        let fields = execution.fields(lease_until, attribution)?;
        // A.9 has one event timestamp. For an execution it marks when the
        // effect was attempted, even when reconciliation commits it later.
        self.append("carried_out", allow.into(), executed, fields)
    }

    /// Commit evidence of a transition. Policy callers must commit the record
    /// before publishing the new state. This method has no estate write path.
    pub fn transition(
        &mut self,
        transition: Transition<'_>,
        recorded: DateTime<Utc>,
    ) -> io::Result<Document> {
        self.transition_with(transition, recorded, |_, _| Ok(()))
            .map(|(record, ())| record)
    }

    /// Prepare dependent state after validating the evidence and before
    /// appending it under the same writer lock.
    pub(crate) fn transition_with<T>(
        &mut self,
        transition: Transition<'_>,
        recorded: DateTime<Utc>,
        prepare: impl FnOnce(&Self, &Document) -> io::Result<T>,
    ) -> io::Result<(Document, T)> {
        #[cfg(feature = "l9")]
        if let Transition::Confirmed { allow, .. } | Transition::Extended { allow, .. } =
            &transition
            && self.retains_disposition_expiry(allow)
        {
            return Err(invalid(
                "a disposition lease requires a signed confirmation of its current end",
            ));
        }
        let copy_update = match &transition {
            Transition::Activated { document, .. }
                if document.document().kind() == Kind::Defaults =>
            {
                Some(RecordCopy::from_defaults(
                    document.document(),
                    self.storage.path(),
                )?)
            }
            Transition::Answer(answer) => {
                let asking = self.history.asking(string(&answer.value()["decision"]))?;
                let answer_hash = document_hash(answer.value()).map_err(invalid)?;
                if self.history.contains_approval(&answer_hash) {
                    return Err(invalid("approval answer has already been recorded"));
                }
                self.signers()?
                    .verify_approval(answer, approvers(asking))
                    .map_err(invalid)?;
                None
            }
            Transition::Ended {
                allow, values_set, ..
            } => {
                let before = self.history.execution(allow)?["state_before"]
                    .as_object()
                    .expect("validated state_before");
                if values_set.keys().ne(before.keys()) {
                    return Err(invalid(
                        "expiry must compare exactly the attributes the action changed",
                    ));
                }
                None
            }
            _ => None,
        };
        let (event, decision, fields) = transition.fields()?;
        let record = self.prepare_record(event, decision, recorded, fields)?;
        let dependent = prepare(self, &record)?;
        let record = self.commit_record(record)?;
        if let Some(copy) = copy_update {
            self.record_copy = copy;
            self.retry_record_copies();
        }
        Ok((record, dependent))
    }

    pub(crate) fn review_approval(&self, asking: &str, now: DateTime<Utc>) -> io::Result<Value> {
        let asked = self.live_asking(asking)?;
        if now >= time(&asked["approval"]["expires"])? {
            return Err(invalid("approval deadline has passed"));
        }
        Ok(json!({
            "decision_hash": asking,
            "decision": asked,
            "undo": self.history.action_at(asking).map(|action| &action["reversibility"]["undo"]),
        }))
    }

    pub(crate) fn live_asking(&self, asking: &str) -> io::Result<&Value> {
        let asked = self.history.asking(asking)?;
        if asked["shadow"] == true {
            return Err(invalid("owner approval requires a live asking decision"));
        }
        Ok(asked)
    }

    pub(crate) fn replay_request(
        &self,
        asking: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Option<Value>> {
        let asked = self.live_asking(asking)?;
        Ok(self
            .history
            .ready_to_replay(asking, asked, now)
            .then(|| replay_request(asked)))
    }

    pub(crate) fn replay_input<'request>(
        &self,
        hash: &str,
        request: &'request Value,
    ) -> io::Result<RequestInput<'request>> {
        Ok(RequestInput::from_record(
            request,
            self.history.decision(hash)?,
        ))
    }

    pub(crate) fn deadline_work(&self, now: DateTime<Utc>) -> Vec<String> {
        self.history.deadline_work(now)
    }

    pub(crate) fn expire_approval(
        &mut self,
        asking: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Option<Value>> {
        if self.history.due(asking, now) {
            self.transition(Transition::Expired { asking }, now)?;
        }
        let mut request = self.history.pending_fallback(asking);
        if let Some(request) = &mut request {
            request["requested"] = timestamp(now).into();
        }
        Ok(request)
    }

    pub(crate) fn record_fallback<'inputs, 'estate: 'inputs, const SHADOW: bool>(
        &mut self,
        parent: &str,
        input: GateRequest<'inputs, SHADOW>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
    ) -> io::Result<Document> {
        if SHADOW || input.asking.is_some() || self.history.pending_fallback(parent).is_none() {
            return Err(invalid(
                "fallback needs an expired live primary with pending work",
            ));
        }
        self.record_decision(
            input,
            attribution,
            read_snapshot,
            read_finding,
            Some(&format!("{FALLBACK_OF}{parent}")),
        )
    }

    pub(crate) fn deadline_notices(&self, person: &str) -> Vec<Value> {
        self.history.deadline_notices(person)
    }

    pub(crate) fn rate_notices(&self, person: &str) -> Vec<Value> {
        self.history.rate_notices(person)
    }

    fn approvals(
        &self,
        asking: &str,
        asked: &Value,
        now: DateTime<Utc>,
    ) -> io::Result<Vec<ApprovalEvidence<'_>>> {
        let mut answers = Vec::new();
        for record in self.history.approval_answers(asking) {
            answers.push(self.approval_evidence(record, asked, now)?);
        }
        Ok(answers)
    }

    fn approval_evidence<'record>(
        &self,
        record: &'record Value,
        asked: &Value,
        now: DateTime<Utc>,
    ) -> io::Result<ApprovalEvidence<'record>> {
        let document = &record["document"];
        let signed = Document::from_value(document.clone(), Kind::Approval).map_err(invalid)?;
        let recorded = time(&record["recorded"])?;
        let expires = time(&asked["approval"]["expires"])?;
        Ok(ApprovalEvidence {
            document,
            signature_verified: self
                .signers()?
                .verify_approval(&signed, approvers(asked))
                .is_ok(),
            before_asking_deadline: recorded < expires && recorded <= now,
        })
    }

    pub(crate) fn require_writable(&self) -> io::Result<()> {
        if self.write_failed {
            return Err(io::Error::other(
                "ledger writer failed and must be reopened",
            ));
        }
        Ok(())
    }

    fn append(
        &mut self,
        event: &str,
        decision: Value,
        recorded: DateTime<Utc>,
        fields: Value,
    ) -> io::Result<Document> {
        let record = self.prepare_record(event, decision, recorded, fields)?;
        self.commit_record(record)
    }

    fn prepare_record(
        &self,
        event: &str,
        decision: Value,
        recorded: DateTime<Utc>,
        fields: Value,
    ) -> io::Result<Document> {
        self.require_writable()?;
        let sequence = self.history.sequence();
        let mut record = json!({
            "kind": "evidence", "spec": "adf/0.1", "sequence": sequence,
            "previous": self.history.head, "event": event, "decision": decision,
            "recorded": timestamp(recorded)
        });
        record
            .as_object_mut()
            .expect("event envelope")
            .extend(fields.as_object().expect("event payload").clone());
        record["signature"] = self
            .public_key
            .sign_evidence(&self.key, &record)
            .map_err(invalid)?
            .into();
        let record = Document::from_value(record, Kind::Evidence).map_err(invalid)?;
        verify::check_key_separation(record.value(), &self.public_key)?;
        self.history.check(record.value())?;
        Ok(record)
    }

    fn commit_record(&mut self, record: Document) -> io::Result<Document> {
        let sequence = self.history.sequence();
        let encoded = record.value().to_string();
        if let Err(error) = self.storage.append(sequence, encoded.as_bytes()) {
            self.write_failed = true;
            return Err(error);
        }
        self.history.push(record.clone())?;
        self.retry_record_copies();
        Ok(record)
    }
}

fn lease(decision: &Value) -> io::Result<Option<TimeDelta>> {
    decision["lease"]
        .as_str()
        .map(|lease| {
            let seconds = duration_seconds(lease)
                .and_then(|seconds| i64::try_from(seconds).ok())
                .and_then(TimeDelta::try_seconds);
            seconds.ok_or_else(|| invalid("lease duration is outside the timestamp range"))
        })
        .transpose()
}

fn time(value: &Value) -> io::Result<DateTime<Utc>> {
    string(value).parse().map_err(invalid)
}

pub(crate) fn timestamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn string(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
pub(crate) mod tests;
