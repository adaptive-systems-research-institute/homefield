//! Compile a gate-owned policy snapshot into Cedar for B.3 steps 5 and 6.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use cedar_policy::{
    Authorizer, Policy, PolicyId, PolicySet, Request, Response, ValidationMode, Validator,
};
use chrono::{DateTime, Utc};
use num_bigint::BigUint;
use serde_json::json;

#[cfg(feature = "l7")]
use crate::{
    authority::signatures::signatures_needed,
    later::l7::{GrantAuthority, Layers},
};
use crate::{
    authority::{
        canonical::{document_hash, sha256},
        policy_digest::{
            GrantState, GrantStatus, PolicyState, RestrictionTarget, canonical_hash_list,
        },
        signatures::AuthenticatedDocument,
    },
    catalog::{ActionType, Catalog},
    formats::{Document, Kind, L12_GRANT_FIELD, Value},
};

use super::{
    conditions::Level,
    facts::{FactError, FactSchema, FactSnapshot},
    regret::Band,
    strength::Strength,
};

/// Authority established at admission is retained when signers or quorum change.
#[derive(Clone, Copy)]
pub struct Version<'a> {
    pub document: AuthenticatedDocument<'a>,
    pub current: bool,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub document: AuthenticatedDocument<'a>,
    pub status: GrantStatus,
}

/// The gate supplies accepted restrictions and the instant of any verified lift.
#[derive(Clone, Copy)]
pub struct Restriction<'a> {
    pub document: &'a Document,
    pub lifted: Option<DateTime<Utc>>,
}

/// Use only after reading the catalog, defaults and signer list successfully.
pub struct PolicyInputs<'a> {
    pub versions: &'a [Version<'a>],
    pub grants: &'a [Grant<'a>],
    pub restrictions: &'a [Restriction<'a>],
}

#[derive(Debug)]
pub struct CompileError(String, BTreeSet<String>);

impl CompileError {
    fn new(reason: String) -> Self {
        Self(reason, BTreeSet::new())
    }

    pub(crate) fn rules(&self) -> &BTreeSet<String> {
        &self.1
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, message: &mut fmt::Formatter<'_>) -> fmt::Result {
        message.write_str(&self.0)
    }
}

impl std::error::Error for CompileError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleKind {
    Default,
    Grant,
    Lock,
    Protection,
    RateLimit,
    NoEndAtExpiry,
    Pause,
}

#[derive(Debug)]
pub struct RuleOrigin {
    pub document_hash: String,
    pub kind: RuleKind,
    /// The level granted or the ceiling. For NoEndAtExpiry, the excluded level.
    pub level: Level,
    pub(super) condition_label: Option<String>,
    #[cfg(feature = "l3")]
    pub(super) time_conditions: Vec<crate::later::l3::Condition>,
}

impl RuleOrigin {
    pub(super) fn raises(&self) -> bool {
        matches!(self.kind, RuleKind::Default | RuleKind::Grant)
    }
}

/// Only the shadow entry point can create a policy that uses proposals.
#[derive(Debug)]
pub struct CompiledPolicy<'schema, const SHADOW: bool = false> {
    pub(super) facts: &'schema FactSchema,
    pub(super) catalog: Catalog,
    pub(super) defaults: Option<Document>,
    #[cfg(feature = "l3")]
    pub(super) working_hours: Option<crate::later::l3::WorkingHours>,
    pub(super) decided: DateTime<Utc>,
    policies: PolicySet,
    index: BTreeMap<String, RuleOrigin>,
    limits: BTreeMap<String, RateLimit>,
    member_hashes: Vec<String>,
    policy_digest: String,
    compiled_digest: String,
    source: String,
    warnings: Vec<String>,
}

#[derive(Debug)]
struct RateLimit {
    action_type: String,
    threshold: BigUint,
}

#[derive(Clone)]
pub struct PolicyFacts<'a> {
    pub action_type: &'a str,
    pub band: Band,
    pub strength: Strength,
    pub reach_known: bool,
    #[cfg(feature = "l4")]
    pub origin: Option<crate::later::l4::Origin>,
    #[cfg(feature = "l5")]
    pub lowest_confidence: Option<i64>,
    /// Count for this action type from the appropriate live or shadow ledger.
    pub hourly_count: Option<u64>,
    #[cfg(feature = "l6")]
    pub position: crate::later::l6::PositionEvidence,
    /// Present when every citation was readable and at least one was supplied.
    #[cfg(feature = "l12")]
    pub cited_finding_classes: Option<BTreeSet<&'a str>>,
}

impl<const SHADOW: bool> CompiledPolicy<'_, SHADOW> {
    pub(crate) fn schema(&self) -> &FactSchema {
        self.facts
    }

    /// The effective catalog for this evaluation.
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn policies(&self) -> &PolicySet {
        &self.policies
    }

    #[cfg(test)]
    pub(crate) fn test_policies_mut(&mut self) -> &mut PolicySet {
        &mut self.policies
    }

    pub fn rule_index(&self) -> &BTreeMap<String, RuleOrigin> {
        &self.index
    }

    pub fn member_hashes(&self) -> &[String] {
        &self.member_hashes
    }

    pub(crate) fn defaults_document(&self) -> Option<&Value> {
        self.defaults.as_ref().map(Document::value)
    }

    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    pub fn compiled_digest(&self) -> &str {
        &self.compiled_digest
    }

    /// Unsigned Cedar source in rule ID order, including provenance annotations.
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn validation_warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Return the raw Cedar response for one level. B.6 requires the caller
    /// to inspect every diagnostic with the rule index before deciding.
    pub fn evaluate_candidate(
        &self,
        target: &FactSnapshot<'_>,
        facts: &PolicyFacts<'_>,
        level: Level,
    ) -> Result<Response, FactError> {
        let request = self.prepare_candidate(target, facts, "condition", level as i64)?;
        Ok(self.authorize(target, &request))
    }

    pub(crate) fn prepare_candidate(
        &self,
        target: &FactSnapshot<'_>,
        facts: &PolicyFacts<'_>,
        requester: &str,
        level: i64,
    ) -> Result<Request, FactError> {
        if !std::ptr::eq(self.facts, target.schema) {
            return Err(FactError("policy and target use different schemas".into()));
        }
        if self.catalog.action(facts.action_type).is_none() {
            return Err(FactError(format!(
                "unknown action type {:?}",
                facts.action_type
            )));
        }
        let count = facts.hourly_count.map(BigUint::from);
        let reached: Vec<_> = self
            .limits
            .iter()
            .filter_map(|(id, limit)| {
                (limit.action_type == facts.action_type
                    && count.as_ref().is_none_or(|count| count >= &limit.threshold))
                .then_some(id)
            })
            .collect();
        let context = json!({
            "level": level,
            "action_type": facts.action_type,
            "band": facts.band as i64,
            "strength": facts.strength as i64,
            "reach_known": facts.reach_known,
            "reached_limits": reached,
        });
        #[cfg(feature = "l4")]
        let context = {
            let mut context = context;
            if let Some(origin) = facts.origin {
                context["origin"] = json!(origin.as_str());
            }
            context
        };
        #[cfg(feature = "l5")]
        let context = {
            let mut context = context;
            if let Some(confidence) = facts.lowest_confidence {
                context["lowest_confidence"] = json!(confidence);
            }
            context
        };
        #[cfg(feature = "l6")]
        let context = {
            let mut context = context;
            facts.position.add_context(&mut context);
            context
        };
        #[cfg(feature = "l12")]
        let context = {
            let mut context = context;
            if let Some(classes) = &facts.cited_finding_classes {
                context["cited_finding_classes"] = json!(classes);
            }
            context
        };
        self.facts.policy_request(requester, context)
    }

    pub(super) fn authorize(&self, target: &FactSnapshot<'_>, request: &Request) -> Response {
        Authorizer::new().is_authorized(request, &self.policies, &target.entities)
    }

    pub(crate) fn has_rate_limit(&self, action_type: &str) -> bool {
        self.limits
            .values()
            .any(|limit| limit.action_type == action_type)
    }

    pub(crate) fn rate_limit(&self, rule: &str) -> Option<(&str, &BigUint)> {
        self.limits
            .get(rule)
            .map(|limit| (limit.action_type.as_str(), &limit.threshold))
    }

    pub(super) fn pause_restricted(&self) -> bool {
        self.index.values().any(|rule| rule.kind == RuleKind::Pause)
    }
}

pub fn compile<'schema>(
    facts: &'schema FactSchema,
    inputs: &PolicyInputs<'_>,
    decided: DateTime<Utc>,
) -> Result<CompiledPolicy<'schema>, CompileError> {
    compile_selected(facts, inputs, decided, &[])
}

/// Evaluate hypothetical replacements or grants in isolation. The digest
/// includes both their hashes and every in-force hash at the decision time.
pub fn compile_shadow<'schema>(
    facts: &'schema FactSchema,
    inputs: &PolicyInputs<'_>,
    decided: DateTime<Utc>,
    proposals: &[&Document],
) -> Result<CompiledPolicy<'schema, true>, CompileError> {
    compile_selected(facts, inputs, decided, proposals)
}

type DocumentKey<'a> = (&'static str, &'a str);

pub(crate) struct PolicyProjection<'a> {
    pub(crate) documents: BTreeMap<DocumentKey<'a>, &'a Document>,
    #[cfg(feature = "l7")]
    pub(crate) grant_layers: BTreeMap<&'a str, &'a str>,
    #[cfg(feature = "l7")]
    pub(crate) shadow_grants: BTreeSet<&'a str>,
    pub(crate) member_hashes: Vec<String>,
    pub(crate) digest: String,
    /// Earliest timed transition in the accepted policy after this projection.
    pub(crate) next_change: Option<DateTime<Utc>>,
}

pub(crate) fn project<'a>(
    inputs: &PolicyInputs<'a>,
    decided: DateTime<Utc>,
    proposals: &[&'a Document],
) -> Result<PolicyProjection<'a>, CompileError> {
    let mut documents = BTreeMap::new();
    let mut member_hashes = Vec::new();
    let mut grant_states = BTreeMap::new();
    #[cfg(feature = "l7")]
    let mut grant_layers = BTreeMap::new();
    #[cfg(feature = "l7")]
    let mut shadow_grants = BTreeSet::new();
    #[cfg(feature = "l7")]
    let mut current_signers = None;
    for version in inputs.versions {
        let document = version.document.document();
        if !versioned(document.kind()) {
            return Err(CompileError::new(format!(
                "unexpected version kind {}",
                document.kind()
            )));
        }
        if (PolicyState::Version {
            current: version.current,
        })
        .in_force_at(decided)
        {
            select(&mut documents, &mut member_hashes, document)?;
            #[cfg(feature = "l7")]
            if document.kind() == Kind::Signers {
                current_signers = version.document.signer_list();
            }
        }
    }
    for restriction in inputs.restrictions {
        if restriction.document.kind() != Kind::Restriction {
            return Err(CompileError::new("expected accepted restriction".into()));
        }
    }
    for grant in inputs.grants {
        let document = grant.document.document();
        if document.kind() != Kind::Grant {
            return Err(CompileError::new("expected authenticated grant".into()));
        }
        if !cfg!(feature = "l12") && document.value().get(L12_GRANT_FIELD).is_some() {
            continue;
        }
        #[cfg(feature = "l12")]
        if crate::later::l12::unknown_class(document.value(), |class| {
            documents.contains_key(&(Kind::FindingClass.as_str(), class))
        })
        .is_some()
        {
            // A grant with an invalid catalog reference is unreadable under B.6.
            continue;
        }
        let (_, id) = key(document);
        let state = grant_state(document, grant.status, inputs.restrictions, decided)?;
        if grant_states.insert(id, state).is_some() {
            return Err(CompileError::new(format!("multiple states for grant {id}")));
        }
        if PolicyState::Grant(state).in_force_at(decided) {
            member_hashes.push(hash(document)?);
            if state.status == GrantStatus::Active {
                #[cfg(feature = "l7")]
                if let Some(layer) = grant.document.layer() {
                    grant_layers.insert(id, layer);
                }
                documents.insert(key(document), document);
            }
        }
    }
    for restriction in inputs.restrictions {
        let document = restriction.document;
        let target = match document.value()["restricts"]["grant"].as_str() {
            Some(id) => RestrictionTarget::Grant(grant_states.get(id).copied()),
            None => RestrictionTarget::Other,
        };
        let state = PolicyState::Restriction {
            set: instant(&document.value()["set"]),
            lifted: restriction.lifted,
            target,
        };
        #[cfg(feature = "l2")]
        if crate::later::l2::restriction_expiry(document).is_some_and(|end| decided >= end) {
            continue;
        }
        if state.in_force_at(decided) {
            select(&mut documents, &mut member_hashes, document)?;
        }
    }
    let mut proposed = BTreeMap::new();
    for &document in proposals {
        if document.kind() == Kind::Signers
            || (!versioned(document.kind()) && document.kind() != Kind::Grant)
        {
            return Err(CompileError::new(format!(
                "unexpected shadow document kind {}",
                document.kind()
            )));
        }
        select(&mut proposed, &mut member_hashes, document)?;
    }
    #[cfg(feature = "l7")]
    let shadow_authority = if proposed
        .keys()
        .any(|(kind, _)| *kind == Kind::Grant.as_str())
    {
        let signers = current_signers
            .ok_or_else(|| CompileError::new("missing authenticated shadow signer list".into()))?;
        let defaults = documents.get(&(Kind::Defaults.as_str(), "")).copied();
        let needed =
            signatures_needed(defaults).map_err(|error| CompileError::new(error.to_string()))?;
        Some((Layers::new(documents.values().copied()), signers, needed))
    } else {
        None
    };
    for (key, document) in proposed {
        if document.kind() == Kind::Grant {
            let digest = hash(document)?;
            if let Some(grant) = inputs
                .grants
                .iter()
                .find(|grant| self::key(grant.document.document()) == key)
                && (grant.status != GrantStatus::Proposed
                    || hash(grant.document.document())? != digest)
            {
                return Err(CompileError::new(format!(
                    "shadow grant ID is already reserved: {}",
                    key.1
                )));
            }
            let state = grant_state(document, GrantStatus::Active, inputs.restrictions, decided)?;
            if state.status != GrantStatus::Active
                || !PolicyState::Grant(state).in_force_at(decided)
            {
                continue;
            }
            #[cfg(feature = "l7")]
            if let Some((layers, signers, needed)) = &shadow_authority {
                let signatures = layers
                    .grant_signatures(document, signers)
                    .map_err(CompileError::new)?;
                match signatures.select(*needed).map_err(CompileError::new)? {
                    GrantAuthority::Organization(_) => {}
                    GrantAuthority::Layer(layer, _) => {
                        grant_layers.insert(key.1, layer);
                    }
                    GrantAuthority::Proposed { .. } => {
                        shadow_grants.insert(key.1);
                    }
                }
            }
        }
        documents.insert(key, document);
    }

    member_hashes.sort_unstable();
    let digest = sha256(canonical_hash_list(member_hashes.iter().map(String::as_str)).as_bytes());
    let changes = grant_states
        .values()
        .filter(|grant| matches!(grant.status, GrantStatus::Active | GrantStatus::Paused))
        .map(|grant| grant.expires)
        .chain(
            inputs
                .restrictions
                .iter()
                .flat_map(|rule| [Some(instant(&rule.document.value()["set"])), rule.lifted])
                .flatten(),
        );
    #[cfg(feature = "l2")]
    let changes = changes
        .chain(documents.values().filter_map(|document| {
            (document.kind() == Kind::Restriction)
                .then(|| crate::later::l2::restriction_expiry(document))
                .flatten()
        }))
        .chain(
            documents
                .values()
                .filter(|document| {
                    let has_locks = document.kind() == Kind::Defaults;
                    #[cfg(feature = "l7")]
                    let has_locks = has_locks || document.kind() == Kind::Layer;
                    has_locks
                })
                .flat_map(|document| array(&document.value()["locks"]))
                .filter_map(crate::later::l2::lock_expiry),
        );
    let next_change = changes.filter(|time| *time > decided).min();
    Ok(PolicyProjection {
        documents,
        #[cfg(feature = "l7")]
        grant_layers,
        #[cfg(feature = "l7")]
        shadow_grants,
        member_hashes,
        digest,
        next_change,
    })
}

fn compile_selected<'schema, const SHADOW: bool>(
    facts: &'schema FactSchema,
    inputs: &PolicyInputs<'_>,
    decided: DateTime<Utc>,
    proposals: &[&Document],
) -> Result<CompiledPolicy<'schema, SHADOW>, CompileError> {
    let projection = project(inputs, decided, proposals)?;
    if !projection
        .documents
        .contains_key(&(Kind::Defaults.as_str(), ""))
    {
        return Err(CompileError::new(
            "missing current defaults or signer list".into(),
        ));
    }
    compile_projection(facts, &projection, decided)
}

pub(crate) fn compile_projection<'schema, const SHADOW: bool>(
    facts: &'schema FactSchema,
    projection: &PolicyProjection<'_>,
    decided: DateTime<Utc>,
) -> Result<CompiledPolicy<'schema, SHADOW>, CompileError> {
    let documents = &projection.documents;
    if !documents.contains_key(&(Kind::Signers.as_str(), "")) {
        return Err(CompileError::new(
            "missing current defaults or signer list".into(),
        ));
    }
    let defaults = documents
        .get(&(Kind::Defaults.as_str(), ""))
        .copied()
        .cloned();
    let catalog = Catalog::from_policy_projection(
        documents
            .values()
            .copied()
            .filter(|document| {
                matches!(
                    document.kind(),
                    Kind::ActionType | Kind::FindingClass | Kind::Property
                )
            })
            .cloned(),
    )
    .map_err(|error| CompileError::new(error.to_string()))?;
    let mut builder = Rules::new(facts);
    #[cfg(feature = "l7")]
    let layers = Layers::new(documents.values().copied());
    for document in documents.values() {
        #[cfg(feature = "l12")]
        if document.kind() == Kind::Grant
            && crate::later::l12::unknown_class(document.value(), |class| {
                documents.contains_key(&(Kind::FindingClass.as_str(), class))
            })
            .is_some()
        {
            continue;
        }
        // In shadow the B.4 membership can change without changing a
        // compiled rule (for example, a proposal for an unused property).
        #[cfg(feature = "l7")]
        let grant_scope = match document.kind() {
            Kind::Layer => {
                builder.layer(document, &layers, decided)?;
                continue;
            }
            Kind::Grant => {
                let name = crate::later::l7::id(document);
                let scope = document.value()["scope"].as_str().expect("grant scope");
                let scoped = if let Some(layer) = projection.grant_layers.get(name) {
                    Some(
                        layers
                            .scope(layer, Some(scope))
                            .map_err(CompileError::new)?,
                    )
                } else if projection.shadow_grants.contains(name) {
                    layers.shadow_scope(document).map_err(CompileError::new)?
                } else {
                    None
                };
                if scoped.is_some() {
                    crate::formats::condition::analyze(scope).map_err(CompileError::new)?;
                }
                scoped
            }
            _ => None,
        };
        builder.document(
            document,
            (!SHADOW).then_some(projection.digest.as_str()),
            decided,
            #[cfg(feature = "l7")]
            grant_scope.as_deref(),
        )?;
    }
    builder.finish(
        projection.member_hashes.clone(),
        projection.digest.clone(),
        catalog,
        defaults,
        decided,
    )
}

pub(crate) fn versioned(kind: Kind) -> bool {
    #[cfg(feature = "l1")]
    if kind == Kind::Promotion {
        return true;
    }
    #[cfg(feature = "l7")]
    if kind == Kind::Layer {
        return true;
    }
    #[cfg(feature = "l10")]
    if kind == Kind::ToolPin {
        return true;
    }
    matches!(
        kind,
        Kind::Defaults | Kind::Signers | Kind::ActionType | Kind::FindingClass | Kind::Property
    )
}

fn key(document: &Document) -> DocumentKey<'_> {
    (
        document.kind().as_str(),
        document.value()["id"].as_str().unwrap_or(""),
    )
}

fn hash(document: &Document) -> Result<String, CompileError> {
    document_hash(document.value()).map_err(|error| CompileError::new(error.to_string()))
}

fn select<'a>(
    documents: &mut BTreeMap<DocumentKey<'a>, &'a Document>,
    hashes: &mut Vec<String>,
    document: &'a Document,
) -> Result<(), CompileError> {
    let key = key(document);
    if documents.insert(key, document).is_some() {
        return Err(CompileError::new(format!(
            "multiple selected {} documents for {:?}",
            key.0, key.1
        )));
    }
    hashes.push(hash(document)?);
    Ok(())
}

pub(crate) fn grant_state(
    document: &Document,
    mut status: GrantStatus,
    restrictions: &[Restriction<'_>],
    decided: DateTime<Utc>,
) -> Result<GrantState, CompileError> {
    let id = &document.value()["id"];
    for restriction in restrictions {
        let value = restriction.document.value();
        let target = &value["restricts"];
        if target.get("grant") != Some(id) || instant(&value["set"]) > decided {
            continue;
        }
        if target["effect"] == "revoke" {
            if restriction.lifted.is_some() {
                return Err(CompileError::new("revocation cannot be lifted".into()));
            }
            status = GrantStatus::Revoked;
        } else if status == GrantStatus::Active
            && restriction.lifted.is_none_or(|time| decided < time)
        {
            status = GrantStatus::Paused;
        }
    }
    let expires = instant(&document.value()["expires"]);
    if status != GrantStatus::Revoked && decided >= expires {
        status = GrantStatus::Expired;
    }
    Ok(GrantState { status, expires })
}

struct Rules<'schema> {
    facts: &'schema FactSchema,
    rules: BTreeMap<String, (String, RuleOrigin, Option<String>)>,
    limits: BTreeMap<String, RateLimit>,
}

impl<'schema> Rules<'schema> {
    fn new(facts: &'schema FactSchema) -> Self {
        Self {
            facts,
            rules: BTreeMap::new(),
            limits: BTreeMap::new(),
        }
    }

    fn document(
        &mut self,
        document: &Document,
        digest: Option<&str>,
        _decided: DateTime<Utc>,
        #[cfg(feature = "l7")] grant_scope: Option<&str>,
    ) -> Result<(), CompileError> {
        let value = document.value();
        let hash = hash(document)?;
        match document.kind() {
            Kind::Defaults => {
                for band in [Band::Low, Band::Moderate, Band::High] {
                    for strength in [
                        Strength::Mechanical,
                        Strength::Corroborated,
                        Strength::Single,
                    ] {
                        let level = level(&value["matrix"][band.as_str()][strength.as_str()]);
                        self.rule(
                            format!("default:{}:{}", band.as_str(), strength.as_str()),
                            origin(&hash, RuleKind::Default, level),
                            format!("context.level <= {} && context.band == {} && context.strength == {}", level as i64, band as i64, strength as i64),
                            None,
                            digest,
                        )?;
                    }
                }
                for lock in array(&value["locks"]) {
                    #[cfg(feature = "l2")]
                    if crate::later::l2::lock_expiry(lock).is_some_and(|end| _decided >= end) {
                        continue;
                    }
                    self.lock(format!("lock:{}", string(&lock["id"])), &hash, lock)?;
                }
                let scopes: BTreeSet<_> = array(&value["protected"]).iter().map(string).collect();
                for scope in scopes {
                    self.protect(
                        format!("protected:{}", sha256(scope.as_bytes())),
                        &hash,
                        scope,
                    )?;
                }
            }
            Kind::Grant => {
                let level = level(&value["level"]);
                let band = value["highest_band"].as_str().map_or(Band::Moderate, band);
                let strength = value["minimum_strength"].as_str().map_or_else(
                    || {
                        format!(
                            "(context.band == {} || context.strength >= {})",
                            Band::Low as i64,
                            Strength::Corroborated as i64
                        )
                    },
                    |name| format!("context.strength >= {}", strength(name) as i64),
                );
                #[cfg(feature = "l4")]
                let strength = strength + &crate::later::l4::grant_selector(value);
                let selectors = format!(
                    "context.level <= {} && context.reach_known && {} && context.band <= {} && {strength}",
                    level as i64,
                    action_selector(&value["action_types"]),
                    band as i64
                );
                #[cfg(feature = "l5")]
                let selectors = selectors + &crate::later::l5::grant_condition(value);
                #[cfg(feature = "l6")]
                let selectors = match value.get("positions") {
                    Some(positions) => format!(
                        "{selectors} && {}",
                        crate::later::l6::grant_selector(positions)
                    ),
                    None => selectors,
                };
                #[cfg(feature = "l12")]
                let selectors = match crate::later::l12::classes(value) {
                    Some([]) => return Ok(()),
                    Some(_) => format!(
                        "{selectors} && context has cited_finding_classes && {}.containsAll(context.cited_finding_classes)",
                        value[L12_GRANT_FIELD],
                    ),
                    None => selectors,
                };
                let scope = string(&value["scope"]);
                #[cfg(feature = "l7")]
                let scope = grant_scope.unwrap_or(scope);
                self.rule(
                    format!("grant:{}", string(&value["id"])),
                    grant_origin(&hash, level, value),
                    selectors,
                    Some(scope),
                    None,
                )?;
            }
            Kind::ActionType => {
                let action = ActionType::from_authenticated(document.clone())
                    .map_err(|error| CompileError::new(error.to_string()))?;
                let id = string(&value["id"]);
                if action.has_nothing_to_end() {
                    self.rule(
                        format!("no_end_at_expiry:{id}"),
                        origin(&hash, RuleKind::NoEndAtExpiry, Level::A2),
                        format!(
                            "context.level == 2 && context.action_type == {}",
                            value["id"]
                        ),
                        None,
                        None,
                    )?;
                }
                if !value["lock"].is_null() {
                    let ceiling = level(&value["lock"]);
                    self.rule(
                        format!("action_lock:{id}"),
                        origin(&hash, RuleKind::Lock, ceiling),
                        format!(
                            "context.level > {} && context.action_type == {}",
                            ceiling as i64, value["id"]
                        ),
                        None,
                        None,
                    )?;
                }
                if !value["rate_limit"].is_null() {
                    self.rate_limit(format!("rate_limit:{id}"), &hash, id, &value["rate_limit"])?;
                }
            }
            Kind::Restriction => {
                let id = format!("restriction:{}", string(&value["id"]));
                let restriction = &value["restricts"];
                if let Some(lock) = restriction.get("lock") {
                    self.lock(id, &hash, lock)?;
                } else if let Some(scope) = restriction["protected"].as_str() {
                    self.protect(id, &hash, scope)?;
                } else if let Some(limit) = restriction.get("rate_limit") {
                    self.rate_limit(id, &hash, string(&limit["action_type"]), &limit["limit"])?;
                } else if restriction["pause_switch"] == true {
                    self.rule(
                        id,
                        origin(&hash, RuleKind::Pause, Level::A0),
                        "context.level > 0".into(),
                        None,
                        None,
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[cfg(feature = "l7")]
    fn layer(
        &mut self,
        document: &Document,
        layers: &crate::later::l7::Layers<'_>,
        _decided: DateTime<Utc>,
    ) -> Result<(), CompileError> {
        use crate::later::l7;

        let name = l7::id(document);
        let hash = hash(document)?;
        layers.scope(name, None).map_err(CompileError::new)?;
        let scope = string(&document.value()["scope"]);
        self.facts
            .compile(scope, super::conditions::ConditionUse::Precondition)
            .map_err(CompileError::new)?;
        for lock in array(&document.value()["locks"]) {
            #[cfg(feature = "l2")]
            if crate::later::l2::lock_expiry(lock).is_some_and(|end| _decided >= end) {
                continue;
            }
            let name = l7::lock_id(name, lock);
            let scoped = layers
                .scope(l7::id(document), lock["scope"].as_str())
                .map_err(CompileError::new)?;
            self.scoped_lock(
                format!("layer_lock:{name}"),
                &hash,
                lock,
                Some(&scoped),
                Some(name),
            )?;
        }
        for scope in array(&document.value()["protected"])
            .iter()
            .map(string)
            .collect::<BTreeSet<_>>()
        {
            let scoped = layers.scope(name, Some(scope)).map_err(CompileError::new)?;
            self.protect(l7::protection_id(name, scope), &hash, &scoped)?;
        }
        Ok(())
    }

    fn lock(&mut self, id: String, hash: &str, lock: &Value) -> Result<(), CompileError> {
        self.scoped_lock(
            id,
            hash,
            lock,
            lock["scope"].as_str(),
            lock["id"].as_str().map(str::to_owned),
        )
    }

    fn scoped_lock(
        &mut self,
        id: String,
        hash: &str,
        lock: &Value,
        scope: Option<&str>,
        label: Option<String>,
    ) -> Result<(), CompileError> {
        let ceiling = level(&lock["highest"]);
        let mut selectors = vec![format!("context.level > {}", ceiling as i64)];
        if let Some(name) = lock["band"].as_str() {
            selectors.push(format!("context.band == {}", band(name) as i64));
        }
        if let Some(name) = lock["strength"].as_str() {
            selectors.push(format!("context.strength == {}", strength(name) as i64));
        }
        if let Some(actions) = lock.get("action_types") {
            selectors.push(action_selector(actions));
        }
        #[cfg(feature = "l6")]
        if let Some(positions) = lock.get("positions") {
            selectors.push(crate::later::l6::lock_selector(positions));
        }
        let mut provenance = origin(hash, RuleKind::Lock, ceiling);
        provenance.condition_label = label;
        self.rule(id, provenance, selectors.join(" && "), scope, None)
    }

    fn protect(&mut self, id: String, hash: &str, scope: &str) -> Result<(), CompileError> {
        let mut provenance = origin(hash, RuleKind::Protection, Level::A1);
        provenance.condition_label = Some(scope.into());
        self.rule(
            id,
            provenance,
            "context.level > 1".into(),
            Some(scope),
            None,
        )
    }

    fn rate_limit(
        &mut self,
        id: String,
        hash: &str,
        action_type: &str,
        limit: &Value,
    ) -> Result<(), CompileError> {
        self.limits.insert(
            id.clone(),
            RateLimit {
                action_type: action_type.into(),
                threshold: limit.to_string().parse().expect("validated rate limit"),
            },
        );
        self.rule(
            id.clone(),
            origin(hash, RuleKind::RateLimit, Level::A1),
            format!(
                "context.level > 1 && context.action_type == {} && context.reached_limits.contains({})",
                json!(action_type), json!(id)
            ),
            None,
            None,
        )
    }

    fn rule(
        &mut self,
        id: String,
        origin: RuleOrigin,
        selectors: String,
        scope: Option<&str>,
        digest: Option<&str>,
    ) -> Result<(), CompileError> {
        let effect = if origin.raises() { "permit" } else { "forbid" };
        let snapshot = digest
            .map(|digest| format!("@source_policy({})\n", json!(digest)))
            .unwrap_or_default();
        let scope_clause = scope
            .map(|scope| format!(" when {{\n{scope}\n}}"))
            .unwrap_or_default();
        let source = format!(
            "@id({})\n@document({})\n{snapshot}{effect}(principal, action == Action::\"policy\", resource) when {{ {selectors} }}{scope_clause};",
            json!(id),
            json!(origin.document_hash),
        );
        if self
            .rules
            .insert(id.clone(), (source, origin, scope.map(str::to_owned)))
            .is_some()
        {
            return Err(CompileError::new(format!("duplicate rule {id}")));
        }
        Ok(())
    }

    fn finish<const SHADOW: bool>(
        self,
        member_hashes: Vec<String>,
        policy_digest: String,
        catalog: Catalog,
        defaults: Option<Document>,
        decided: DateTime<Utc>,
    ) -> Result<CompiledPolicy<'schema, SHADOW>, CompileError> {
        let mut policies = PolicySet::new();
        let mut candidate = PolicySet::new();
        let mut index = BTreeMap::new();
        let mut bytes = String::new();
        for (id, (source, origin, scope)) in self.rules {
            let policy_id = PolicyId::new(&id);
            let failure = |error: String| {
                CompileError(format!("{id}: {error}"), BTreeSet::from([id.clone()]))
            };
            let policy = Policy::parse(Some(policy_id.clone()), &source)
                .map_err(|error| failure(error.to_string()))?;
            let validation = if let Some(scope) = scope {
                let mut est = policy
                    .to_json()
                    .map_err(|error| failure(error.to_string()))?;
                let selectors = est["conditions"][0]["body"].take();
                let condition = self.facts.validation_condition(&scope).map_err(failure)?;
                // Check both booleans even when a selector is unsatisfiable.
                // The executable policy keeps the original evaluation order.
                est["conditions"] = json!([{"kind": "when", "body": {"==": {
                    "left": {"!": {"arg": selectors}},
                    "right": {"!": {"arg": condition}}
                }}}]);
                Policy::from_json(Some(policy_id), est)
                    .map_err(|error| failure(error.to_string()))?
            } else {
                policy.clone()
            };
            candidate
                .add(validation)
                .map_err(|error| failure(error.to_string()))?;
            policies
                .add(policy)
                .map_err(|error| failure(error.to_string()))?;
            index.insert(id, origin);
            bytes.push_str(&source);
            bytes.push('\n');
        }
        let validation =
            Validator::new(self.facts.cedar.clone()).validate(&candidate, ValidationMode::Strict);
        if !validation.validation_passed() {
            return Err(CompileError(
                validation
                    .validation_errors()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"),
                validation
                    .validation_errors()
                    .map(|error| error.policy_id().to_string())
                    .collect(),
            ));
        }
        Ok(CompiledPolicy {
            facts: self.facts,
            catalog,
            #[cfg(feature = "l3")]
            working_hours: defaults
                .as_ref()
                .and_then(|document| document.value().get("working_hours"))
                .map(|hours| {
                    crate::later::l3::WorkingHours::parse(hours).expect("validated working hours")
                }),
            defaults,
            decided,
            policies,
            index,
            limits: self.limits,
            member_hashes,
            policy_digest,
            compiled_digest: sha256(bytes.as_bytes()),
            source: bytes,
            warnings: validation
                .validation_warnings()
                .map(ToString::to_string)
                .collect(),
        })
    }
}

fn origin(hash: &str, kind: RuleKind, level: Level) -> RuleOrigin {
    RuleOrigin {
        document_hash: hash.into(),
        kind,
        level,
        condition_label: None,
        #[cfg(feature = "l3")]
        time_conditions: Vec::new(),
    }
}

fn grant_origin(hash: &str, level: Level, _grant: &Value) -> RuleOrigin {
    RuleOrigin {
        #[cfg(feature = "l3")]
        time_conditions: crate::later::l3::Condition::from_grant(_grant),
        ..origin(hash, RuleKind::Grant, level)
    }
}

fn action_selector(actions: &Value) -> String {
    if array(actions).is_empty() {
        "false".into()
    } else {
        format!("{actions}.contains(context.action_type)")
    }
}

fn level(value: &Value) -> Level {
    match string(value) {
        "A0" => Level::A0,
        "A1" => Level::A1,
        "A2" => Level::A2,
        "A3" => Level::A3,
        _ => unreachable!("validated autonomy level"),
    }
}

fn band(name: &str) -> Band {
    match name {
        "low" => Band::Low,
        "moderate" => Band::Moderate,
        "high" => Band::High,
        _ => unreachable!("validated regret band"),
    }
}

fn strength(name: &str) -> Strength {
    match name {
        "single" => Strength::Single,
        "corroborated" => Strength::Corroborated,
        "mechanical" => Strength::Mechanical,
        _ => unreachable!("validated strength"),
    }
}

fn string(value: &Value) -> &str {
    value.as_str().expect("validated text")
}

fn array(value: &Value) -> &[Value] {
    value.as_array().expect("validated array")
}

fn instant(value: &Value) -> DateTime<Utc> {
    string(value).parse().expect("validated UTC time")
}
