//! Pure B.3 evaluation and the A.4 decision projection.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use cedar_policy::{AuthorizationError, Decision as CedarDecision, Response};
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde_json::{Number, json};

use crate::{
    authority::canonical::{canonical_document, document_hash, request_hash},
    catalog::{ActionType, Recheck, SensingChecks},
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, FormatError, Kind, Value, decode_signing_draft, identifier},
};

use super::{
    compiler::{CompileError, CompiledPolicy, PolicyFacts, RuleKind, RuleOrigin},
    conditions::{ConditionFailure, ConditionUse, ConditionValue, Level, classify},
    facts::FactSnapshot,
    reach::{Reach, ReachRefusal, resolve_reach},
    regret::{BandThresholds, Regret, duration_seconds, grade_regret},
    strength::{Strength, count_findings},
};

/// Issued exactly once per pass by the gate's caller.
pub struct DecisionId(String);

impl DecisionId {
    pub fn new(value: String) -> Option<Self> {
        identifier(&value).then_some(Self(value))
    }
}

#[derive(Clone, Copy)]
pub enum RequestInput<'a> {
    Yaml(&'a str),
    Decoded(&'a Value),
    #[cfg(feature = "l4")]
    Bound(crate::later::l4::BoundRequest<'a>),
}

impl<'a> RequestInput<'a> {
    pub(crate) fn decoded(&self) -> Option<&'a Value> {
        match self {
            Self::Yaml(_) => None,
            Self::Decoded(request) => Some(request),
            #[cfg(feature = "l4")]
            Self::Bound(bound) => Some(bound.document),
        }
    }

    pub(crate) fn decode(&self) -> Result<Value, FormatError> {
        match self {
            Self::Yaml(source) => decode_signing_draft(source),
            _ => Ok(self.decoded().expect("decoded request input").clone()),
        }
    }

    #[cfg(feature = "l4")]
    pub(crate) fn bind(request: &'a Value, origin: Option<crate::later::l4::Origin>) -> Self {
        match origin {
            Some(origin) => Self::Bound(crate::later::l4::BoundRequest {
                document: request,
                origin,
            }),
            None => Self::Decoded(request),
        }
    }

    /// Only use the origin from a decision in verified history.
    pub(crate) fn from_record(request: &'a Value, _decision: &Value) -> Self {
        #[cfg(feature = "l4")]
        return Self::bind(request, crate::later::l4::Origin::read(_decision));
        #[cfg(not(feature = "l4"))]
        Self::Decoded(request)
    }

    #[cfg(feature = "l4")]
    pub(crate) fn origin(&self) -> Option<crate::later::l4::Origin> {
        match self {
            Self::Bound(bound) => Some(bound.origin),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum PolicyUnavailable {
    Catalog,
    Defaults,
    Locks,
    Signers,
    Grant(String),
    Compilation(CompileError),
}

impl PolicyUnavailable {
    pub(crate) fn reason(&self) -> String {
        match self {
            Self::Catalog => "the catalog could not be read".into(),
            Self::Defaults => "the defaults could not be read".into(),
            Self::Locks => "the locks could not be read".into(),
            Self::Signers => "the signer list could not be read".into(),
            Self::Grant(id) => format!("the grant {id} could not be read"),
            Self::Compilation(error) => format!("the policy could not be compiled: {error}"),
        }
    }
}

pub struct RuntimeSnapshot<'a> {
    /// A missing switch value is unreadable.
    pub pause: Option<bool>,
    /// Count for pure evaluation. The live ledger replaces this field with its
    /// serialized count. Shadow callers supply their own evaluation's count.
    pub hourly_count: Option<u64>,
    pub ledger_writable: bool,
    pub rechecks: &'a BTreeMap<String, Recheck>,
}

pub struct DecisionInput<'a, const SHADOW: bool = false> {
    pub id: DecisionId,
    pub now: DateTime<Utc>,
    pub policy: Result<&'a CompiledPolicy<'a, SHADOW>, PolicyUnavailable>,
    pub request: RequestInput<'a>,
    pub runtime: RuntimeSnapshot<'a>,
}

impl<'a, const SHADOW: bool> DecisionInput<'a, SHADOW> {
    pub(crate) fn checked_policy(&self) -> Result<&'a CompiledPolicy<'a, SHADOW>, String> {
        match self.policy.as_ref() {
            Ok(policy) if policy.defaults.is_none() => Err(PolicyUnavailable::Defaults.reason()),
            Ok(policy) if policy.decided == self.now => Ok(*policy),
            Ok(_) => Err("the compiled policy is for a different decision time".into()),
            Err(error) => Err(error.reason()),
        }
    }
}

/// Evidence supplied by the approval service for one presented A.8 document.
pub struct ApprovalEvidence<'a> {
    pub document: &'a Value,
    /// The signature verifies for the named person with an approval-capable
    /// key in the current signer list.
    pub signature_verified: bool,
    /// The answer was given before the asking decision's expiry.
    pub before_asking_deadline: bool,
}

#[derive(Clone, Copy)]
pub struct ApprovalPass<'a> {
    pub asking_decision: &'a str,
    pub approvals: &'a [ApprovalEvidence<'a>],
}

impl ApprovalPass<'_> {
    fn counted(self, request_hash: &Value, terms: &Value) -> Option<Vec<String>> {
        let approvers = terms["approvers"].as_array().expect("validated approvers");
        let mut counted = BTreeMap::<&str, String>::new();
        for evidence in self.approvals {
            let approval = evidence.document;
            if !evidence.signature_verified
                || !evidence.before_asking_deadline
                || approval["kind"] != "approval"
                || approval["answer"] != "approve"
                || approval["decision"] != self.asking_decision
                || approval["request_hash"] != *request_hash
                || !approvers.contains(&approval["approver"])
            {
                continue;
            }
            let approver = text(&approval["approver"]);
            if let Ok(hash) = document_hash(approval) {
                // A person counts once. Pick the same hash for repeated votes
                // regardless of the order they were presented in.
                counted
                    .entry(approver)
                    .and_modify(|current| {
                        if hash < *current {
                            current.clone_from(&hash);
                        }
                    })
                    .or_insert(hash);
            }
        }
        let needed = terms["needed"].as_u64()?;
        (counted.len() as u64 >= needed).then(|| counted.into_values().collect())
    }
}

#[derive(Debug)]
pub(crate) enum Refusal {
    PolicyUnreadable,
    InvalidRequest,
    UnknownActionType,
    Facts,
    Precondition,
    Ledger,
    Error,
}

impl Refusal {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::PolicyUnreadable => "policy_unreadable",
            Self::InvalidRequest => "invalid_request",
            Self::UnknownActionType => "unknown_action_type",
            Self::Facts => "facts",
            Self::Precondition => "precondition",
            Self::Ledger => "ledger",
            Self::Error => "error",
        }
    }

    fn with(self, reason: impl ToString) -> (Self, String) {
        (self, reason.to_string())
    }
}

/// Evaluate already captured inputs. The readers expose only snapshot data and
/// must perform no I/O. A missing estate is unreadable. An estate format error
/// means its data was read but fails the schema.
pub fn decide<'a, const SHADOW: bool>(
    input: DecisionInput<'a, SHADOW>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
    read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
) -> Value {
    decide_pass(input, None, read_snapshot, read_finding, None)
}

/// Re-evaluate the same request with a fresh gate-issued ID, current inputs,
/// and evidence for answers presented for the asking decision.
pub fn decide_with_approvals<'a, const SHADOW: bool>(
    input: DecisionInput<'a, SHADOW>,
    approvals: ApprovalPass<'_>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
    read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
) -> Value {
    decide_pass(input, Some(approvals), read_snapshot, read_finding, None)
}

/// Evaluate a pass with deterministic sensing checks over observations
/// captured for this pass. Only counted findings are rechecked, after policy,
/// request, pause and target validation. The checks run offline.
pub fn decide_with_sensing<'a, const SHADOW: bool>(
    input: DecisionInput<'a, SHADOW>,
    approvals: Option<ApprovalPass<'_>>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
    read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
    checks: &SensingChecks,
) -> Value {
    decide_pass(input, approvals, read_snapshot, read_finding, Some(checks))
}

fn decide_pass<'a, const SHADOW: bool>(
    input: DecisionInput<'a, SHADOW>,
    approvals: Option<ApprovalPass<'_>>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
    read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
    checks: Option<&SensingChecks>,
) -> Value {
    let policy = input.checked_policy();
    // From here the request can be decoded for the evidence projection. A
    // failed policy read still takes precedence over any request failure.
    let decoded = input.request.decode();
    let request = decoded.as_ref().unwrap_or(&Value::Null);
    let mut decision = json!({
        "kind": "decision",
        "spec": "adf/0.1",
        "id": input.id.0,
        "request_hash": request_hash(request).ok(),
        "action_type": request["action_type"],
        "target": request["target"],
        "arguments": request["arguments"],
        "findings": request["findings"],
        "requested_by": request["requested_by"],
        "decided": time(input.now),
        "shadow": SHADOW,
        "computed": null,
        "raised_by": [],
        "lowered_by": [],
        "errors": [],
        "outcome": "refuse",
        "autonomy": null,
        "refusal": null,
        "lease": null,
        "approval": null,
        "approvals": [],
        "valid_until": null,
        "policy_digest": null,
        "compiled_digest": null,
        "reasons": []
    });
    #[cfg(feature = "l4")]
    let decoded = decoded.and_then(|mut request| {
        crate::later::l4::bind(&mut request, input.request.origin())?;
        crate::later::l4::project(&request, &mut decision);
        Ok(request)
    });
    let result = match policy {
        Err(reason) => Err(Refusal::PolicyUnreadable.with(reason)),
        Ok(policy) => {
            decision["policy_digest"] = json!(policy.policy_digest());
            decision["compiled_digest"] = json!(policy.compiled_digest());
            evaluate(
                policy,
                decoded,
                &input.runtime,
                approvals,
                read_snapshot,
                (read_finding, checks),
                &mut decision,
            )
        }
    };
    if let Err((refusal, reason)) = result {
        decision["refusal"] = json!(refusal.code());
        decision["reasons"]
            .as_array_mut()
            .expect("decision reasons")
            .insert(0, json!(reason));
    }
    decision
}

fn evaluate<'a, const SHADOW: bool>(
    policy: &'a CompiledPolicy<'_, SHADOW>,
    decoded: Result<Value, FormatError>,
    runtime: &RuntimeSnapshot<'_>,
    approvals: Option<ApprovalPass<'_>>,
    read_snapshot: impl FnOnce() -> Result<Option<&'a Snapshot>, FormatError>,
    findings: (
        impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
        Option<&SensingChecks>,
    ),
    decision: &mut Value,
) -> Result<(), (Refusal, String)> {
    let now = policy.decided;
    let raw_request = decoded.map_err(|error| Refusal::InvalidRequest.with(error))?;
    let request = Document::from_value(raw_request, Kind::ActionRequest)
        .map_err(|error| Refusal::InvalidRequest.with(error))?;
    if decision["request_hash"].is_null() {
        return Err(Refusal::InvalidRequest.with("the request has no canonical hash"));
    }
    let action_id = text(&request.value()["action_type"]);
    let action = policy.catalog.action(action_id).ok_or_else(|| {
        Refusal::UnknownActionType.with(format!("the catalog has no action type {action_id}"))
    })?;
    action
        .validate_request(&request)
        .map_err(|error| Refusal::InvalidRequest.with(error))?;

    if runtime.pause != Some(false) || policy.pause_restricted() {
        decision["outcome"] = json!("advise");
        decision["autonomy"] = json!("A0");
        decision["lowered_by"] = json!([{"pause_switch": true, "highest": "A0"}]);
        if runtime.pause.is_none() {
            decision["errors"] = json!([{"input": "pause_switch", "error": "unreadable"}]);
        }
        decision["reasons"] = json!(["the pause switch stopped evaluation"]);
        return Ok(());
    }

    let declaration = action.document().value();
    let estate = read_snapshot().map_err(|error| Refusal::Facts.with(error))?;
    let RuleInputs {
        target: target_facts,
        facts: inputs,
        computed,
        regret,
        #[cfg(feature = "l9")]
        disposition_applies,
    } = rule_inputs(
        policy, action, &request, estate, runtime, findings.0, findings.1,
    )?;
    let band = inputs.band;
    let requester = text(&request.value()["requested_by"]);
    // At 0 no forbid masks the matching permits in Cedar's reasons, and
    // the A0 default can match. At 4 even an A3 lock can be attributed.
    // Only requests at levels 3, 2 and 1 can determine the outcome.
    let candidates = [3, 2, 1, 0, 4]
        .into_iter()
        .map(|level| {
            policy
                .prepare_candidate(&target_facts, &inputs, requester, level)
                .map(|request| (level, request))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| Refusal::Facts.with(error))?;

    check_preconditions(&target_facts, declaration)?;
    #[cfg(feature = "l9")]
    check_disposition(disposition_applies)?;

    let mut evidence = RuleEvidence::default();
    let responses = candidates
        .iter()
        .map(|(level, request)| (*level, policy.authorize(&target_facts, request)));
    let allowed = evidence.collect(policy.rule_index(), &target_facts, responses);
    #[cfg(feature = "l3")]
    evidence.check_time_conditions(
        policy.rule_index(),
        crate::later::l3::Schedule {
            now,
            working_hours: policy.working_hours.as_ref(),
            estate,
        },
    );
    let level = allowed.map(|allowed| evidence.level(policy.rule_index(), &allowed));
    let has_rate_limit = policy.has_rate_limit(action_id);
    let (mut errors, diagnostic_notes) = evidence.errors(policy.rule_index());
    if has_rate_limit && runtime.hourly_count.is_none() {
        errors.push(json!({"input": "rate_limit_count", "error": "unreadable"}));
    }
    decision["errors"] = json!(errors);
    decision["reasons"] = json!(diagnostic_notes);
    let level = level.map_err(|reason| Refusal::Error.with(reason))?;

    if declaration["changes_state"] == true && !runtime.ledger_writable {
        return Err(Refusal::Ledger.with("the evidence ledger cannot be written"));
    }

    let defaults = policy
        .defaults
        .as_ref()
        .expect("defaults read before evaluation")
        .value();
    let terms = &defaults["approval"][band.as_str()];
    let counted = approvals
        .filter(|_| level != Level::A0)
        .and_then(|pass| pass.counted(&decision["request_hash"], terms));
    let mut approval = Value::Null;
    let mut valid_until = Value::Null;
    let (outcome, level) = match (level, counted.as_ref()) {
        (_, Some(_)) => {
            valid_until = expiry(now, text(&defaults["decision_valid_for"]))?.into();
            ("allow", Level::A1)
        }
        (Level::A0, None) => ("advise", Level::A0),
        (Level::A1, None) => {
            approval = terms.clone();
            approval["expires"] = expiry(now, text(&approval["deadline"]))?.into();
            ("require_approval", Level::A1)
        }
        (Level::A2 | Level::A3, None) => {
            valid_until = expiry(now, text(&defaults["decision_valid_for"]))?.into();
            ("allow", level)
        }
    };

    let (raised, lowered) = evidence.rules(policy.rule_index());
    let mut reasons = vec![regret.predicate.explanation().to_owned()];
    if has_rate_limit {
        reasons.push(match runtime.hourly_count {
            Some(count) => {
                format!("the hourly count for {action_id} was {count} before this decision")
            }
            None => {
                format!("the hourly count for {action_id} was unreadable and treated as reached")
            }
        });
    }
    reasons.extend(diagnostic_notes);
    decision["computed"] = computed;
    decision["raised_by"] = json!(raised);
    decision["lowered_by"] = json!(lowered);
    decision["outcome"] = json!(outcome);
    decision["autonomy"] = json!(level.as_str());
    decision["lease"] = if level != Level::A0 && declaration["lease"] != "none" {
        declaration["lease"].clone()
    } else {
        Value::Null
    };
    decision["approval"] = approval;
    decision["approvals"] = json!(counted.unwrap_or_default());
    decision["valid_until"] = valid_until;
    decision["reasons"] = json!(reasons);
    Ok(())
}

pub(crate) struct RuleInputs<'a> {
    pub(crate) target: FactSnapshot<'a>,
    pub(crate) facts: PolicyFacts<'a>,
    computed: Value,
    regret: Regret<'a>,
    #[cfg(feature = "l9")]
    pub(crate) disposition_applies: bool,
}

#[cfg(feature = "l9")]
pub(crate) fn check_disposition(applies: bool) -> Result<(), (Refusal, String)> {
    if applies {
        Ok(())
    } else {
        Err(Refusal::Precondition
            .with("the disposition requires one eligible finding for this asset and class"))
    }
}

/// B.3 step 3 after request validation. Candidate checks exercise these same
/// inputs without letting the pause switch mask the rules under test.
pub(crate) fn rule_inputs<'a, const SHADOW: bool>(
    policy: &'a CompiledPolicy<'_, SHADOW>,
    action: &'a ActionType,
    request: &Document,
    estate: Option<&'a Snapshot>,
    runtime: &RuntimeSnapshot<'_>,
    read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
    checks: Option<&SensingChecks>,
) -> Result<RuleInputs<'a>, (Refusal, String)> {
    let now = policy.decided;
    let (target, reach) =
        resolve_reach(request, action.document(), now, estate).map_err(|error| match error {
            ReachRefusal::InvalidRequest(error) => Refusal::InvalidRequest.with(error),
            ReachRefusal::InvalidFacts(error) => Refusal::Facts.with(error),
            ReachRefusal::UnreadableArgumentAsset { argument, id } => {
                Refusal::Facts.with(format!("argument {argument} names unreadable asset {id}"))
            }
        })?;
    let target_facts = policy
        .facts
        .snapshot(target)
        .map_err(|error| Refusal::Facts.with(error))?;
    let counted = count_findings(&policy.catalog, request, target, read_finding);
    #[cfg(feature = "l9")]
    let disposition_applies = {
        use crate::later::l9::{CLOSE, is_disposition};
        let declaration = action.document().value();
        !is_disposition(&declaration["verb"])
            || (request.value()["findings"]
                .as_array()
                .is_some_and(|ids| ids.len() == 1)
                && counted.documents().next().is_some_and(|finding| {
                    target.resolved_asset() == finding.value()["subject"].as_str()
                        && finding.value()["subject"] == request.value()["target"]
                        && (declaration["verb"] != CLOSE
                            || policy
                                .catalog
                                .can_close(declaration, &finding.value()["class"]))
                }))
    };
    let rechecks = match checks {
        Some(checks) if checks.is_current(now) => Cow::Owned(counted.collect_rechecks(checks)),
        Some(_) => Cow::Owned(BTreeMap::new()),
        None => Cow::Borrowed(runtime.rechecks),
    };
    let strength = counted
        .checked_strength(estate, now, &rechecks)
        .map_err(|error| Refusal::Facts.with(error))?;
    let defaults = policy
        .defaults
        .as_ref()
        .ok_or_else(|| Refusal::PolicyUnreadable.with(PolicyUnavailable::Defaults.reason()))?;
    let thresholds = BandThresholds::from_authenticated_defaults(defaults)
        .expect("the compiled policy carries validated defaults");
    let regret = grade_regret(action, target, &reach, &counted, strength, &thresholds);
    let computed = computed(target, &reach, strength, &regret);
    canonical_document(&computed).map_err(|error| Refusal::Facts.with(error))?;
    Ok(RuleInputs {
        target: target_facts,
        facts: PolicyFacts {
            action_type: text(&action.document().value()["id"]),
            band: regret.predicate.band(),
            strength,
            reach_known: reach.count().is_some(),
            #[cfg(feature = "l4")]
            origin: crate::later::l4::Origin::read(request.value()),
            #[cfg(feature = "l5")]
            lowest_confidence: crate::later::l5::lowest_confidence(&counted),
            hourly_count: runtime.hourly_count,
            #[cfg(feature = "l6")]
            position: counted.position(),
            #[cfg(feature = "l12")]
            cited_finding_classes: counted.cited_classes,
        },
        computed,
        regret,
        #[cfg(feature = "l9")]
        disposition_applies,
    })
}

pub(crate) fn check_preconditions(
    target: &FactSnapshot<'_>,
    declaration: &Value,
) -> Result<(), (Refusal, String)> {
    for condition in declaration["preconditions"]
        .as_array()
        .expect("validated preconditions")
    {
        let condition = text(condition);
        let compiled = target
            .schema
            .compile(condition, ConditionUse::Precondition)
            .map_err(|error| {
                Refusal::Precondition.with(format!("precondition {condition:?}: {error}"))
            })?;
        let result = compiled
            .evaluate(target, Level::A0)
            .map_err(|error| Refusal::Precondition.with(error))?;
        if result.value != ConditionValue::True {
            let explanation = result
                .failure
                .as_ref()
                .map_or("false", ConditionFailure::code);
            return Err(
                Refusal::Precondition.with(format!("precondition {condition:?}: {explanation}"))
            );
        }
    }
    Ok(())
}

#[derive(Default)]
struct RuleEvidence {
    matched: BTreeSet<String>,
    failed: BTreeMap<String, ConditionFailure>,
}

impl RuleEvidence {
    fn collect(
        &mut self,
        index: &BTreeMap<String, RuleOrigin>,
        target: &FactSnapshot<'_>,
        responses: impl IntoIterator<Item = (i64, Response)>,
    ) -> Result<BTreeSet<i64>, String> {
        let mut allowed = BTreeSet::new();
        let mut unidentified = BTreeSet::new();
        for (level, response) in responses {
            for id in response.diagnostics().reason() {
                let id: &str = id.as_ref();
                if index.contains_key(id) {
                    self.matched.insert(id.to_owned());
                } else {
                    unidentified.insert(id.to_owned());
                }
            }
            for AuthorizationError::PolicyEvaluationError(error) in response.diagnostics().errors()
            {
                let id: &str = error.policy_id().as_ref();
                if index.contains_key(id) {
                    self.failed
                        .insert(id.to_owned(), classify(error.inner(), target));
                } else {
                    unidentified.insert(id.to_owned());
                }
            }
            if response.decision() == CedarDecision::Allow {
                allowed.insert(level);
            }
        }
        if !unidentified.is_empty() {
            return Err(format!(
                "Cedar reported unrecognized rules: {}",
                unidentified.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
        Ok(allowed)
    }

    #[cfg(feature = "l3")]
    fn check_time_conditions(
        &mut self,
        index: &BTreeMap<String, RuleOrigin>,
        schedule: crate::later::l3::Schedule<'_>,
    ) {
        self.matched
            .retain(|id| match schedule.matches(&index[id].time_conditions) {
                Ok(holds) => holds,
                Err(failure) => {
                    self.failed.entry(id.clone()).or_insert(failure);
                    false
                }
            });
    }

    fn level(&self, index: &BTreeMap<String, RuleOrigin>, allowed: &BTreeSet<i64>) -> Level {
        // Cedar establishes the upper bound. Each surviving level also needs
        // support from a matched raise after applying B.6 and optional tests.
        [Level::A3, Level::A2, Level::A1]
            .into_iter()
            .find(|&level| {
                allowed.contains(&(level as i64))
                    && self.matched.iter().any(|id| {
                        let rule = &index[id];
                        rule.raises() && rule.level >= level && !self.failed.contains_key(id)
                    })
                    && !self.failed.keys().any(|id| {
                        let rule = &index[id];
                        match rule.kind {
                            RuleKind::Default | RuleKind::Grant => false,
                            RuleKind::NoEndAtExpiry => level == rule.level,
                            _ => level > rule.level,
                        }
                    })
            })
            .unwrap_or(Level::A0)
    }

    fn rules(&self, index: &BTreeMap<String, RuleOrigin>) -> (Vec<Value>, Vec<Value>) {
        let raised = self
            .matched
            .iter()
            .filter(|id| index[*id].raises() && !self.failed.contains_key(*id))
            .map(|id| {
                let rule = &index[id];
                let (_, name) = split_rule_id(id);
                match rule.kind {
                    RuleKind::Default => {
                        json!({"default": name.replace(':', "."), "level": rule.level.as_str()})
                    }
                    _ => json!({"grant": name, "level": rule.level.as_str()}),
                }
            })
            .collect();
        let lowered = self
            .matched
            .iter()
            .chain(self.failed.keys())
            .filter(|id| !index[*id].raises())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| lowering(id, &index[id]))
            .collect();
        (raised, lowered)
    }

    fn errors(&self, index: &BTreeMap<String, RuleOrigin>) -> (Vec<Value>, Vec<String>) {
        let mut errors = Vec::new();
        let mut notes = Vec::new();
        for (id, failure) in &self.failed {
            let rule = &index[id];
            let code = failure.code();
            match rule.kind {
                RuleKind::Grant => {
                    errors.push(json!({"grant": split_rule_id(id).1, "error": code}))
                }
                RuleKind::Lock if rule.condition_label.is_some() => {
                    errors.push(json!({"lock": rule.condition_label, "error": code}));
                }
                RuleKind::Protection => {
                    errors.push(json!({"protected": rule.condition_label, "error": code}));
                }
                // A.4 has typed error entries for conditional rules. Retain
                // diagnostics for generated unconditional rules in reasons.
                _ => notes.push(format!("Cedar rule {id}: {code}")),
            }
        }
        (errors, notes)
    }
}

fn split_rule_id(id: &str) -> (&str, &str) {
    id.split_once(':').expect("internal compiled rule ID")
}

fn lowering(id: &str, rule: &RuleOrigin) -> Value {
    let (kind, name) = split_rule_id(id);
    let highest = rule.level.as_str();
    match kind {
        "lock" | "layer_lock" => json!({"lock": name, "highest": highest}),
        "action_lock" => json!({"action_type_lock": name, "highest": highest}),
        "protected" => json!({"protected": rule.condition_label, "highest": highest}),
        "restriction" => json!({"restriction": name, "highest": highest}),
        "rate_limit" => json!({"rate_limit": name, "highest": highest}),
        "no_end_at_expiry" => json!({"nothing_to_end": name, "forbids": highest}),
        _ => unreachable!("compiled lowering rule has an A.4 representation"),
    }
}

fn computed(
    target: ResolvedTarget<'_>,
    reach: &Reach,
    strength: Strength,
    regret: &Regret<'_>,
) -> Value {
    let count = reach.count().map_or(json!("unknown"), |count| {
        Value::Number(
            count
                .to_string()
                .parse::<Number>()
                .expect("arbitrary-precision count"),
        )
    });
    json!({
        "target": target.resolved_asset(),
        "strength": strength.as_str(),
        "reach": {"count": count, "highest_criticality": reach.highest_criticality()},
        "reversibility": {
            "restore": regret.reversibility.restore.as_str(),
            "persistence": regret.reversibility.persistence,
            "undo_effort": regret.reversibility.undo_effort,
            "undo_window": regret.reversibility.undo_window,
            "residue": regret.reversibility.residue,
        },
        "disruption": regret.disruption,
        "destroys_value": regret.destroys_value,
        "band": regret.predicate.band().as_str(),
    })
}

fn expiry(now: DateTime<Utc>, duration: &str) -> Result<String, (Refusal, String)> {
    let delta = duration_seconds(duration)
        .and_then(|seconds| i64::try_from(seconds).ok())
        .and_then(TimeDelta::try_seconds);
    delta
        .and_then(|delta| now.checked_add_signed(delta))
        .map(time)
        .filter(|formatted| formatted.len() == 20)
        .ok_or_else(|| Refusal::Error.with("the configured deadline falls outside B.5 time"))
}

fn time(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated string")
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use cedar_policy::{Authorizer, Policy, PolicyId, PolicySet};

    use super::*;
    use crate::gate::facts::{FactSchema, FactType};

    #[test]
    fn unattributable_error_refuses_even_when_cedar_allows() {
        let schema = FactSchema::new([("missing", FactType::Bool)]).unwrap();
        let target = schema.snapshot(ResolvedTarget::Unknown).unwrap();
        let policies = PolicySet::from_policies([
            Policy::parse(
                Some(PolicyId::new("default:low:single")),
                "permit(principal, action, resource);",
            )
            .unwrap(),
            Policy::parse(
                Some(PolicyId::new("unindexed")),
                "forbid(principal, action, resource) when { resource.missing };",
            )
            .unwrap(),
        ])
        .unwrap();
        let index = BTreeMap::from([(
            "default:low:single".into(),
            RuleOrigin {
                #[cfg(feature = "l3")]
                time_conditions: Vec::new(),
                document_hash: String::new(),
                kind: RuleKind::Default,
                level: Level::A3,
                condition_label: None,
            },
        )]);
        let queries = Cell::new(0);
        let responses = [3, 2, 1, 0, 4].into_iter().map(|level| {
            queries.set(queries.get() + 1);
            let request = schema.request(level).unwrap();
            let response = Authorizer::new().is_authorized(&request, &policies, &target.entities);
            assert_eq!(response.decision(), CedarDecision::Allow);
            assert_eq!(response.diagnostics().errors().count(), 1);
            (level, response)
        });
        let error = RuleEvidence::default()
            .collect(&index, &target, responses)
            .unwrap_err();
        assert_eq!(error, "Cedar reported unrecognized rules: unindexed");
        assert_eq!(queries.get(), 5);
    }
}
