//! Gate-owned policy state and the durable boundary for signed changes and stops.

mod history;
#[cfg(feature = "l1")]
mod l1;
#[cfg(feature = "l2")]
mod reversal;
mod storage;
#[cfg(feature = "l10")]
mod tool_pins;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::Path,
};

use chrono::{DateTime, SecondsFormat, Utc};
use num_bigint::BigUint;
use serde_json::json;
use ssh_key::PrivateKey;

use crate::{
    actuation::leases::{self, EarlyEnd, LeaseStatus, LeaseTarget, Reconciliation},
    catalog::Catalog,
    estate::snapshot::Snapshot,
    formats::{Document, FormatError, Kind, Value},
    gate::{
        compiler::{self, CompiledPolicy, Grant, PolicyInputs, Restriction, Version},
        decide::{PolicyUnavailable, RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::{
        Attribution, CopyStatus, Execution, ExecutionRecheck, GateRequest, Ledger, Outcome,
        Transition, UndoBy,
    },
};

use super::{
    candidate::{self, CandidateRejection, CheckReceipt, PolicyRevision, WitnessSeed},
    canonical::canonical_document,
    policy_digest::GrantStatus,
    signatures::{AuthenticatedDocument, LedgerKey, SignerList},
};
use history::{Change, PolicyDocument, State};
use storage::Storage;

#[derive(Debug)]
pub enum StoreError {
    Storage(io::Error),
    Policy(PolicyUnavailable),
    Candidate(Box<CandidateRejection>),
    Rejected(&'static str),
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<CandidateRejection> for StoreError {
    fn from(error: CandidateRejection) -> Self {
        Self::Candidate(Box::new(error))
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => error.fmt(formatter),
            Self::Policy(error) => formatter.write_str(&error.reason()),
            Self::Candidate(error) => write!(formatter, "{error:?}"),
            Self::Rejected(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Debug)]
pub struct ActivationReceipt {
    pub evidence: Document,
    pub checks: CheckReceipt,
}

#[derive(Debug)]
pub enum GrantSubmission {
    Unchanged(GrantStatus),
    Proposed { valid: usize, needed: usize },
    Activated(Box<ActivationReceipt>),
}

pub struct PolicyRequest<'a> {
    pub now: DateTime<Utc>,
    pub request: RequestInput<'a>,
    pub runtime: RuntimeSnapshot<'a>,
    pub asking: Option<&'a str>,
}

/// The policy writer shares the ledger's exclusive lock. Transport handlers
/// must share this store under a mutex, including request evaluation.
pub struct AuthorityStore {
    ledger: Ledger<'static>,
    files: Storage,
    #[cfg(feature = "l10")]
    tool_states: crate::later::l10::ToolStates,
    state: State,
    installer: String,
    components: BTreeSet<String>,
    ledger_key: LedgerKey,
}

impl AuthorityStore {
    /// Open an existing local installation root, which must be writable only
    /// by the service. Only the dedicated ledger private key is accepted.
    /// Component identities come from the installation's trusted registry.
    pub fn open(
        root: &Path,
        installer: &str,
        components: impl IntoIterator<Item = String>,
        ledger_key: &LedgerKey,
        key: PrivateKey,
    ) -> io::Result<Self> {
        let files = Storage::open(root)?;
        let mut ledger = Ledger::open_with_key(&files.evidence, ledger_key, key)?;
        let state = State::recover(ledger.records(), installer, ledger_key)?;
        if let Some(signers) = &state.signers {
            ledger.install_signers(signers.clone());
        }
        if let Some(defaults) = state.defaults() {
            ledger.configure_record_copy(AuthenticatedDocument::from_store(defaults))?;
        }
        let store = Self {
            ledger,
            files,
            #[cfg(feature = "l10")]
            tool_states: crate::later::l10::ToolStates::open(root)?,
            state,
            installer: installer.into(),
            components: components.into_iter().collect(),
            ledger_key: ledger_key.clone(),
        };
        #[cfg(feature = "l2")]
        let store = {
            let mut store = store;
            store.recover_reversal_hold()?;
            store
        };
        Ok(store)
    }

    pub fn records(&self) -> &[Document] {
        self.ledger.records()
    }

    /// Run the local actuator's lease tick under this store's ledger lock.
    pub fn reconcile_leases(
        &mut self,
        adapter: &mut impl LeaseTarget,
        schema: &FactSchema,
        now: DateTime<Utc>,
    ) -> io::Result<Reconciliation> {
        let result = leases::reconcile(&mut self.ledger, adapter, schema, now)?;
        #[cfg(feature = "l1")]
        self.recheck_promotions(now).map_err(invalid)?;
        Ok(result)
    }

    pub fn lease_status(&self, decision: &str) -> io::Result<LeaseStatus> {
        self.ledger.lease_status(decision)
    }

    /// Confirm through an authenticated local signer identity.
    pub fn confirm_lease(
        &mut self,
        decision: &str,
        person: &str,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        self.current_signers()?;
        Ok(self.ledger.confirm_lease(decision, person, now)?)
    }

    #[cfg(feature = "l9")]
    pub fn confirm_disposition(
        &mut self,
        confirmation: &crate::later::l9::Confirmation,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        self.current_signers()?
            .verify_disposition_confirmation(confirmation)
            .map_err(|_| StoreError::Rejected("invalid human disposition confirmation"))?;
        Ok(self.ledger.confirm_disposition(confirmation, now)?)
    }

    pub fn copy_status(&self) -> Option<CopyStatus> {
        self.ledger.copy_status()
    }

    pub fn retry_record_copies(&mut self) -> Option<CopyStatus> {
        self.ledger.retry_record_copies()
    }

    pub fn version(&self, kind: Kind, id: &str) -> Option<&Document> {
        self.state.version(kind, id).map(|entry| &entry.document)
    }

    #[cfg(unix)]
    pub(crate) fn admit_finding(
        &self,
        finding: &Document,
        producer: &str,
    ) -> Result<(), StoreError> {
        let class = finding.value()["class"]
            .as_str()
            .and_then(|id| self.state.version(Kind::FindingClass, id))
            .ok_or(StoreError::Rejected("unknown finding class"))?;
        self.files.verify(class).map_err(StoreError::Policy)?;
        let catalog = Catalog::from_policy_projection([class.document.clone()]).map_err(invalid)?;
        catalog.bind_finding(finding, producer).map_err(invalid)?;
        Ok(())
    }

    /// Recover superseded checks from verified activation history. A task
    /// retains the signed document hash, never an executable rule of its own.
    pub(crate) fn activated_properties(
        &self,
        hashes: &BTreeSet<&str>,
    ) -> Result<BTreeMap<String, Document>, FormatError> {
        let mut properties = BTreeMap::new();
        for record in self.records().iter().rev() {
            if properties.len() == hashes.len() {
                break;
            }
            let event = record.value();
            let value = &event["document"];
            if event["event"] == "activated" && value["kind"] == "property" {
                let hash = super::canonical::document_hash(value)
                    .expect("verified activation has a document hash");
                if hashes.contains(hash.as_str()) {
                    properties.insert(hash, Document::from_value(value.clone(), Kind::Property)?);
                }
            }
        }
        Ok(properties)
    }

    pub fn bootstrap(
        &mut self,
        schema: &FactSchema,
        document: &Document,
        now: DateTime<Utc>,
    ) -> Result<ActivationReceipt, StoreError> {
        let now = policy_time(now);
        self.ledger.require_writable()?;
        let inputs = self.inputs(now, true).map_err(StoreError::Policy)?;
        let revision = inputs.revision(self.state.generation);
        let checked = candidate::prepare_initial_signers(
            schema,
            &revision,
            &self.installer,
            &self.ledger_key,
            document,
            now,
        )?
        .for_activation(&revision, now)?;
        self.commit_activation(checked, None, now)
    }

    pub fn activate_version(
        &mut self,
        schema: &FactSchema,
        document: &Document,
        now: DateTime<Utc>,
        seeds: &[WitnessSeed<'_>],
    ) -> Result<ActivationReceipt, StoreError> {
        let now = policy_time(now);
        #[cfg(feature = "l1")]
        self.recheck_promotions(now)?;
        #[cfg(feature = "l10")]
        if document.kind() == Kind::ToolPin {
            return Err(StoreError::Rejected("load tool pins through the issuer"));
        }
        if !compiler::versioned(document.kind()) {
            return Err(StoreError::Rejected("expected a versioned policy document"));
        }
        let checked = self.check(schema, document, None, now, seeds)?;
        self.commit_activation(checked, None, now)
    }

    /// A candidate error after signature admission leaves the proposal durable.
    /// A resubmission checks the combined signatures against the current policy.
    pub fn submit_grant(
        &mut self,
        schema: &FactSchema,
        received: &Document,
        statement: Option<&str>,
        now: DateTime<Utc>,
        seeds: &[WitnessSeed<'_>],
    ) -> Result<GrantSubmission, StoreError> {
        let now = policy_time(now);
        self.ledger.require_writable()?;
        #[cfg(feature = "l1")]
        self.recheck_promotions(now)?;
        if received.kind() != Kind::Grant {
            return Err(StoreError::Rejected("expected a grant"));
        }
        let id = text(&received.value()["id"]);
        let current = self.state.grants.get(id);
        let pending = if current.is_none() {
            self.files.proposal(id)?
        } else {
            None
        };
        if let Some(existing) = current.map(|entry| &entry.document).or(pending.as_ref())
            && canonical_document(existing.value()).map_err(invalid)?
                != canonical_document(received.value()).map_err(invalid)?
        {
            return Err(StoreError::Rejected("grant identifier is already reserved"));
        }
        if let Some(status) = self.status(current.map(|entry| &entry.document), true, now)? {
            return Ok(GrantSubmission::Unchanged(status));
        }
        if let Some(status) = self.status(pending.as_ref(), false, now)?
            && status != GrantStatus::Proposed
        {
            return Ok(GrantSubmission::Unchanged(status));
        }

        let signers = self.current_signers()?;
        #[cfg(feature = "l7")]
        let layers = self.state.layers();
        #[cfg(feature = "l7")]
        let valid = layers
            .grant_signatures(received, signers)
            .map_err(invalid)?
            .valid();
        #[cfg(not(feature = "l7"))]
        let valid = signers.valid_rule_signatures(received).map_err(invalid)?;
        if valid.is_empty() {
            return Err(StoreError::Rejected(
                "no valid signature from a named rules signer",
            ));
        }
        #[cfg(feature = "l12")]
        if let Some(class) = crate::later::l12::unknown_class(received.value(), |class| {
            self.state.version(Kind::FindingClass, class).is_some()
        }) {
            return Err(invalid(format!("unknown grant finding class {class}")).into());
        }
        let mut merged = received.value().clone();
        merged["state"] = json!("proposed");
        let mut signatures = pending
            .as_ref()
            .into_iter()
            .flat_map(|document| {
                document.value()["signatures"]
                    .as_array()
                    .expect("signatures")
            })
            .map(|entry| (text(&entry["signer"]), text(&entry["signature"])))
            .collect::<BTreeMap<_, _>>();
        signatures.extend(valid);
        merged["signatures"] = Value::Array(
            signatures
                .into_iter()
                .map(|(id, sig)| json!({"signer": id, "signature": sig}))
                .collect(),
        );
        let proposed = Document::from_value(merged, Kind::Grant).map_err(invalid)?;
        if pending.as_ref() != Some(&proposed) {
            self.files.save_proposal(id, &proposed)?;
            self.state.generation += 1;
        } else {
            // A prior rename may have survived a failed directory sync.
            self.files.sync_proposals()?;
        }

        let status = self
            .status(Some(&proposed), false, now)?
            .expect("grant exists");
        if status != GrantStatus::Proposed {
            return Ok(GrantSubmission::Unchanged(status));
        }
        #[cfg(feature = "l7")]
        let signatures = {
            use crate::later::l7::GrantAuthority;

            let needed =
                super::signatures::signatures_needed(self.state.defaults()).map_err(invalid)?;
            let layers = self.state.layers();
            let signatures = layers
                .grant_signatures(&proposed, self.current_signers()?)
                .map_err(invalid)?;
            match signatures.select(needed).map_err(invalid)? {
                GrantAuthority::Organization(valid) | GrantAuthority::Layer(_, valid) => {
                    valid.clone()
                }
                GrantAuthority::Proposed { valid, needed } => {
                    return Ok(GrantSubmission::Proposed { valid, needed });
                }
            }
        };
        #[cfg(not(feature = "l7"))]
        let signatures = {
            match self
                .current_signers()?
                .verify_rules(&proposed, self.state.defaults())
            {
                Err(super::signatures::SignatureError::BelowThreshold { valid, needed }) => {
                    return Ok(GrantSubmission::Proposed { valid, needed });
                }
                result => result.map_err(invalid)?,
            }
            self.current_signers()?
                .valid_rule_signatures(&proposed)
                .map_err(invalid)?
        };

        // Keep the whole document that takes effect, with state assigned by
        // the gate. Previously valid signatures can survive a key rotation in
        // the proposal, but only current eligible signatures go to activation.
        let mut active = proposed.value().clone();
        let restrictions = self.state.restrictions();
        let effective = compiler::grant_state(&proposed, GrantStatus::Active, &restrictions, now)
            .map_err(PolicyUnavailable::Compilation)
            .map_err(StoreError::Policy)?;
        active["state"] = json!(match effective.status {
            GrantStatus::Paused => "paused",
            _ => "active",
        });
        active["signatures"] = json!(
            signatures
                .into_iter()
                .map(|(id, sig)| json!({"signer": id, "signature": sig}))
                .collect::<Vec<_>>()
        );
        let active = Document::from_value(active, Kind::Grant).map_err(invalid)?;
        let checked = self.check(schema, &active, Some(&proposed), now, seeds)?;
        let statement = (active.value()["highest_band"] == "high")
            .then_some(statement)
            .flatten();
        let receipt = self.commit_activation(checked, statement, now)?;
        Ok(GrantSubmission::Activated(Box::new(receipt)))
    }

    pub fn grant_status(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<GrantStatus>, StoreError> {
        if !crate::formats::identifier(id) {
            return Err(StoreError::Rejected("invalid grant identifier"));
        }
        if let Some(active) = self.state.grants.get(id) {
            return self.status(Some(&active.document), true, now);
        }
        self.status(self.files.proposal(id)?.as_ref(), false, now)
    }

    fn status(
        &self,
        document: Option<&Document>,
        activated: bool,
        now: DateTime<Utc>,
    ) -> Result<Option<GrantStatus>, StoreError> {
        let initial = if activated {
            GrantStatus::Active
        } else {
            GrantStatus::Proposed
        };
        document
            .map(|document| {
                compiler::grant_state(document, initial, &self.state.restrictions(), now)
                    .map(|state| state.status)
                    .map_err(PolicyUnavailable::Compilation)
                    .map_err(StoreError::Policy)
            })
            .transpose()
    }

    /// The caller supplies the authenticated local identity. The gate supplies
    /// the document's issuer and timestamp and commits the stop before returning.
    pub fn restrict(
        &mut self,
        id: &str,
        restricts: Value,
        issuer: &str,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        let now = policy_time(now);
        if self.state.signers.is_none() {
            return Err(StoreError::Policy(PolicyUnavailable::Signers));
        }
        let component = issuer.starts_with("component:") && self.components.contains(issuer);
        if !component && !self.current_signers()?.contains_person(issuer) {
            return Err(StoreError::Rejected("unregistered restriction issuer"));
        }
        #[cfg(feature = "l1")]
        if id.starts_with(l1::STOP_PREFIX) {
            return Err(StoreError::Rejected(
                "reserved earned autonomy restriction identifier",
            ));
        }
        self.commit_restriction(id, restricts, issuer, now)
    }

    fn commit_restriction(
        &mut self,
        id: &str,
        restricts: Value,
        issuer: &str,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        if self.state.stops.contains_key(id) {
            return Err(StoreError::Rejected(
                "restriction identifier is already reserved",
            ));
        }
        if let Some(rate) = restricts.get("rate_limit") {
            let limit = self
                .version(Kind::ActionType, text(&rate["action_type"]))
                .and_then(|action| count(&action.value()["rate_limit"]));
            if !count(&rate["limit"])
                .zip(limit)
                .is_some_and(|(lower, declared)| lower < declared)
            {
                return Err(StoreError::Rejected(
                    "restriction must lower the declared rate limit",
                ));
            }
        }
        let document = Document::from_value(
            json!({
                "kind": "restriction", "spec": "adf/0.1", "id": id,
                "restricts": restricts, "set_by": issuer, "set": timestamp(now)
            }),
            Kind::Restriction,
        )
        .map_err(invalid)?;
        let change = Change::Restricted(PolicyDocument::new(document.clone())?);
        let evidence = self
            .ledger
            .transition(Transition::Restricted(&document), now)?;
        self.state.apply(change);
        Ok(evidence)
    }

    pub fn lift(
        &mut self,
        schema: &FactSchema,
        document: &Document,
        now: DateTime<Utc>,
        seeds: &[WitnessSeed<'_>],
    ) -> Result<ActivationReceipt, StoreError> {
        let now = policy_time(now);
        if document.kind() != Kind::Lift {
            return Err(StoreError::Rejected("expected a lift"));
        }
        #[cfg(feature = "l1")]
        {
            self.recheck_promotions(now)?;
            self.check_promotion_lift(document)?;
        }
        let checked = self.check(schema, document, None, now, seeds)?;
        let change = self.state.lift_change(&checked.document, now)?;
        let verified = self
            .current_signers()?
            .authenticate_rules(
                &checked.document,
                self.state.defaults().map(AuthenticatedDocument::from_store),
            )
            .map_err(invalid)?;
        let evidence = self.ledger.transition(Transition::Lifted(verified), now)?;
        self.state.apply(change);
        Ok(ActivationReceipt {
            evidence,
            checks: checked.receipt,
        })
    }

    pub fn compile<'schema>(
        &self,
        schema: &'schema FactSchema,
        now: DateTime<Utc>,
    ) -> Result<CompiledPolicy<'schema>, PolicyUnavailable> {
        let now = policy_time(now);
        self.current_signers()
            .map_err(|_| PolicyUnavailable::Signers)?;
        let inputs = self.inputs(now, false)?;
        compiler::compile(schema, &inputs.revision(self.state.generation).inputs, now)
            .map_err(PolicyUnavailable::Compilation)
    }

    pub(crate) fn compile_current<'schema>(
        &mut self,
        schema: &'schema FactSchema,
        now: DateTime<Utc>,
    ) -> Result<CompiledPolicy<'schema>, PolicyUnavailable> {
        #[cfg(feature = "l1")]
        self.recheck_promotions(now)
            .map_err(|_| PolicyUnavailable::Locks)?;
        self.compile(schema, now)
    }

    pub fn compile_shadow<'schema>(
        &self,
        schema: &'schema FactSchema,
        now: DateTime<Utc>,
        proposals: &[&Document],
    ) -> Result<CompiledPolicy<'schema, true>, PolicyUnavailable> {
        self.current_signers()
            .map_err(|_| PolicyUnavailable::Signers)?;
        let now = policy_time(now);
        let inputs = self.inputs(now, false)?;
        compiler::compile_shadow(
            schema,
            &inputs.revision(self.state.generation).inputs,
            now,
            proposals,
        )
        .map_err(PolicyUnavailable::Compilation)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn estate_key(&self) -> &LedgerKey {
        &self.ledger_key
    }

    pub(crate) fn matches_estate(&self, key: &LedgerKey) -> bool {
        self.ledger_key.matches(key)
    }

    #[cfg(feature = "l9")]
    pub(crate) fn disposition_ledger_key(&self) -> LedgerKey {
        self.ledger_key.clone()
    }

    pub(crate) fn ledger(&mut self) -> &mut Ledger<'static> {
        &mut self.ledger
    }

    pub(crate) fn policy_digest(&self, now: DateTime<Utc>) -> Result<String, PolicyUnavailable> {
        Ok(self.policy_digest_and_deadline(now)?.0)
    }

    pub(crate) fn policy_digest_and_deadline(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(String, Option<DateTime<Utc>>), PolicyUnavailable> {
        self.current_signers()
            .map_err(|_| PolicyUnavailable::Signers)?;
        let now = policy_time(now);
        let inputs = self.inputs(now, false)?;
        let projection =
            compiler::project(&inputs.revision(self.state.generation).inputs, now, &[])
                .map_err(PolicyUnavailable::Compilation)?;
        let deadline = projection.next_change;
        #[cfg(feature = "l1")]
        let deadline = deadline
            .into_iter()
            .chain(self.promotion_deadline(now)?)
            .min();
        Ok((projection.digest, deadline))
    }

    pub(crate) fn record_shadow<'inputs, 'estate: 'inputs>(
        &mut self,
        input: GateRequest<'inputs, true>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
        provenance: Option<&str>,
    ) -> io::Result<Document> {
        self.ledger
            .record_shadow(input, attribution, read_snapshot, read_finding, provenance)
    }

    /// Record a decision with policy read under this store's writer lock.
    pub(crate) fn record_policy_decision<'inputs, 'estate: 'inputs, const SHADOW: bool>(
        &mut self,
        input: GateRequest<'inputs, SHADOW>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
        fallback_of: Option<&str>,
    ) -> io::Result<Document> {
        if let Some(parent) = fallback_of {
            self.ledger
                .record_fallback(parent, input, attribution, read_snapshot, read_finding)
        } else {
            self.ledger
                .decide(input, attribution, read_snapshot, read_finding)
        }
    }

    /// Evaluate and record either pass using the same policy read and the current
    /// signer list for approval evidence. This service has no execution callback.
    pub fn decide<'inputs>(
        &mut self,
        schema: &FactSchema,
        input: PolicyRequest<'_>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'inputs Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'inputs Document, &'inputs str)>,
    ) -> io::Result<Document> {
        let now = policy_time(input.now);
        let compiled = self.compile_current(schema, now);
        let policy = match compiled {
            Ok(ref policy) => Ok(policy),
            Err(error) => Err(error),
        };
        self.ledger.decide(
            GateRequest {
                now,
                policy,
                request: input.request,
                runtime: input.runtime,
                asking: input.asking,
            },
            attribution,
            read_snapshot,
            read_finding,
        )
    }

    /// Check the original allow against the current authority under the same
    /// writer lock used for decisions and execution evidence. No effect or new
    /// approval pass is started here.
    pub fn recheck_allow<'inputs>(
        &mut self,
        schema: &FactSchema,
        allow: &str,
        input: ExecutionRecheck<'_>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'inputs Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'inputs Document, &'inputs str)>,
    ) -> io::Result<bool> {
        self.recheck_execution(
            schema,
            allow,
            input,
            attribution,
            read_snapshot,
            read_finding,
        )
        .map(|review| review.is_some())
    }

    pub(crate) fn recheck_execution<'inputs>(
        &mut self,
        schema: &FactSchema,
        allow: &str,
        input: ExecutionRecheck<'_>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'inputs Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'inputs Document, &'inputs str)>,
    ) -> io::Result<Option<Option<DateTime<Utc>>>> {
        let now = policy_time(input.now);
        let compiled = self.compile_current(schema, now);
        let digest = compiled
            .as_ref()
            .ok()
            .map(|policy| policy.policy_digest().to_owned());
        let policy = match compiled {
            Ok(ref policy) => Ok(policy),
            Err(error) => Err(error),
        };
        let authorized = self.ledger.recheck_allow(
            allow,
            policy,
            ExecutionRecheck { now, ..input },
            attribution,
            read_snapshot,
            read_finding,
        )?;
        Ok(if authorized {
            self.policy_digest_and_deadline(now)
                .ok()
                .and_then(|(current, deadline)| (current == digest?).then_some(deadline))
        } else {
            None
        })
    }

    /// Record an observed execution using the original decision's reservation.
    /// This is also the reconciliation entry point for previously known effects.
    pub fn record_execution(
        &mut self,
        allow: &str,
        attribution: &Attribution<'_>,
        execution: Execution,
        recorded: DateTime<Utc>,
    ) -> io::Result<Document> {
        self.ledger
            .record_execution(allow, attribution, execution, recorded)
    }

    /// Record an independently observed undo under the same writer lock as policy.
    pub fn record_early_end(
        &mut self,
        allow: &str,
        by: UndoBy<'_>,
        schema: &FactSchema,
        evidence: EarlyEnd<'_>,
    ) -> io::Result<Document> {
        #[cfg(feature = "l2")]
        let hold = self.prepare_undo_hold(
            allow,
            by,
            evidence.result,
            evidence.executed_at,
            self.next_evidence_sequence(),
        )?;
        let record = self.ledger.record_early_end(allow, by, schema, evidence)?;
        #[cfg(feature = "l2")]
        self.commit_reversal_hold(hold)?;
        Ok(record)
    }

    pub(crate) fn record_requested_end(
        &mut self,
        original: &str,
        undo: &str,
        at: DateTime<Utc>,
        outcome: Outcome,
    ) -> io::Result<Document> {
        #[cfg(feature = "l2")]
        let hold = self.prepare_undo_hold(
            original,
            UndoBy::Decision(undo),
            outcome.result,
            at,
            self.next_evidence_sequence(),
        )?;
        let record = self
            .ledger
            .record_requested_end(original, undo, at, outcome)?;
        #[cfg(feature = "l2")]
        self.commit_reversal_hold(hold)?;
        Ok(record)
    }

    /// Record an externally signed approval using the current signer list.
    pub fn answer(
        &mut self,
        answer: &Document,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        if answer.kind() != Kind::Approval {
            return Err(StoreError::Rejected("expected an approval"));
        }
        self.files
            .verify(
                self.state
                    .signer_document()
                    .ok_or(StoreError::Policy(PolicyUnavailable::Signers))?,
            )
            .map_err(StoreError::Policy)?;
        #[cfg(not(feature = "l2"))]
        let record = self.ledger.transition(Transition::Answer(answer), now)?;
        #[cfg(feature = "l2")]
        let record = {
            let (record, hold) = self.ledger.transition_with(
                Transition::Answer(answer),
                now,
                |ledger, record| {
                    let evidence = record.value();
                    if evidence["event"] != "rejected" {
                        return Ok(None);
                    }
                    self.state.prepare_reversal_hold(
                        ledger,
                        text(&evidence["decision"]),
                        now,
                        evidence["sequence"].as_u64().expect("validated sequence"),
                    )
                },
            )?;
            self.commit_reversal_hold(hold)?;
            record
        };
        Ok(record)
    }

    pub(crate) fn review_approval(&self, asking: &str, now: DateTime<Utc>) -> io::Result<Value> {
        self.ledger.review_approval(asking, now)
    }

    pub(crate) fn answer_for(
        &mut self,
        asking: &str,
        answer: &Document,
        now: DateTime<Utc>,
    ) -> Result<Document, StoreError> {
        self.ledger.live_asking(asking)?;
        if answer.value()["decision"] != asking {
            return Err(StoreError::Rejected(
                "answer names a different asking decision",
            ));
        }
        self.answer(answer, now)
    }

    pub(crate) fn replay_request(
        &self,
        asking: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Option<Value>> {
        self.ledger.replay_request(asking, now)
    }

    pub(crate) fn deadline_work(&self, now: DateTime<Utc>) -> Vec<String> {
        self.ledger.deadline_work(now)
    }

    pub(crate) fn expire_approval(
        &mut self,
        asking: &str,
        now: DateTime<Utc>,
    ) -> io::Result<Option<Value>> {
        self.ledger.expire_approval(asking, now)
    }

    pub(crate) fn deadline_notices(&self, person: &str) -> Vec<Value> {
        self.ledger.deadline_notices(person)
    }

    pub fn rate_notices(&self, person: &str) -> Vec<Value> {
        self.ledger.rate_notices(person)
    }

    fn current_signers(&self) -> Result<&SignerList, StoreError> {
        let document = self
            .state
            .signer_document()
            .ok_or(StoreError::Policy(PolicyUnavailable::Signers))?;
        self.files.verify(document).map_err(StoreError::Policy)?;
        Ok(self
            .state
            .signers
            .as_ref()
            .expect("signer list and authority are paired"))
    }

    fn check<'schema>(
        &self,
        schema: &'schema FactSchema,
        document: &Document,
        proposed: Option<&Document>,
        now: DateTime<Utc>,
        seeds: &[WitnessSeed<'_>],
    ) -> Result<candidate::Activation<'schema>, StoreError> {
        self.ledger.require_writable()?;
        let mut inputs = self.inputs(now, true).map_err(StoreError::Policy)?;
        if let Some(proposed) = proposed {
            inputs.grants.push(Grant {
                document: AuthenticatedDocument::from_store(proposed),
                status: GrantStatus::Proposed,
            });
        }
        let revision = inputs.revision(self.state.generation);
        let checked = candidate::prepare(
            schema,
            &revision,
            self.current_signers()?,
            document,
            now,
            seeds,
        )?;
        Ok(checked.for_activation(&revision, now)?)
    }

    fn commit_activation(
        &mut self,
        checked: candidate::Activation<'_>,
        statement: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<ActivationReceipt, StoreError> {
        let document = checked.document;
        let change =
            self.state
                .activation(document.clone(), &self.installer, &self.ledger_key, now)?;
        self.files.stage(change.activated_document())?;
        let evidence = self.ledger.transition(
            Transition::Activated {
                document: AuthenticatedDocument::from_store(&document),
                statement,
            },
            now,
        )?;
        self.state.apply(change);
        if document.kind() == Kind::Signers {
            self.ledger
                .install_signers(self.state.signers.as_ref().expect("just installed").clone());
        }
        Ok(ActivationReceipt {
            evidence,
            checks: checked.receipt,
        })
    }

    fn inputs(&self, now: DateTime<Utc>, strict: bool) -> Result<Inputs<'_>, PolicyUnavailable> {
        #[cfg(feature = "l1")]
        self.promotion_deadline(now)?;
        let mut versions = Vec::new();
        for entry in self.state.versions.values() {
            #[cfg(feature = "l10")]
            let is_tool_pin = entry.document.kind() == Kind::ToolPin;
            #[cfg(not(feature = "l10"))]
            let is_tool_pin = false;
            // Tool pin versions come from the verified ledger. An unreadable
            // pin file withdraws its tool at the issuer boundary.
            if !is_tool_pin {
                self.files.verify(entry)?;
            }
            let document = AuthenticatedDocument::from_store(&entry.document);
            #[cfg(feature = "l7")]
            let document = if entry.document.kind() == Kind::Signers {
                self.state
                    .signers
                    .as_ref()
                    .expect("signer list and authority are paired")
                    .authenticated_document()
            } else {
                document
            };
            versions.push(Version {
                document,
                current: true,
            });
        }
        let restrictions = self.state.restrictions();
        let mut grants = Vec::new();
        for entry in self.state.grants.values() {
            let state =
                compiler::grant_state(&entry.document, GrantStatus::Active, &restrictions, now)
                    .map_err(PolicyUnavailable::Compilation)?;
            if matches!(state.status, GrantStatus::Active | GrantStatus::Paused) {
                match self.files.verify(entry) {
                    Ok(()) => {
                        let document = AuthenticatedDocument::from_store(&entry.document);
                        #[cfg(feature = "l7")]
                        let document = document.with_layer(entry.layer.as_deref());
                        grants.push(Grant {
                            document,
                            status: GrantStatus::Active,
                        });
                    }

                    Err(error) if strict => return Err(error),
                    Err(_) => {}
                }
            }
        }
        Ok(Inputs {
            versions,
            grants,
            restrictions,
        })
    }
}

struct Inputs<'a> {
    versions: Vec<Version<'a>>,
    grants: Vec<Grant<'a>>,
    restrictions: Vec<Restriction<'a>>,
}

impl Inputs<'_> {
    fn revision(&self, generation: u64) -> PolicyRevision<'_> {
        PolicyRevision {
            generation,
            inputs: PolicyInputs {
                versions: &self.versions,
                grants: &self.grants,
                restrictions: &self.restrictions,
            },
        }
    }
}

fn invalid(error: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

fn timestamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub(crate) fn policy_time(time: DateTime<Utc>) -> DateTime<Utc> {
    // B.5 policy instants have second precision, including on replay.
    DateTime::from_timestamp(time.timestamp(), 0).expect("valid UTC instant")
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

fn count(value: &Value) -> Option<BigUint> {
    value.as_number()?.to_string().parse().ok()
}

#[cfg(test)]
mod tests;
