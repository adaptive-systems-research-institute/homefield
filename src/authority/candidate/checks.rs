//! Appendix C evidence derived from the effective source documents.

use std::collections::{BTreeMap, BTreeSet};

use cedar_policy::{
    ActionConstraint, Authorizer, Decision, Effect, Policy, PolicyId, PolicySet,
    PrincipalConstraint, ResourceConstraint,
};
use chrono::{DateTime, Utc};
use num_bigint::BigUint;

use crate::{
    authority::canonical::{document_hash, sha256},
    catalog::Recheck,
    estate::snapshot::Snapshot,
    formats::{Document, Kind, Value, condition},
    gate::{
        compiler::{CompiledPolicy, PolicyFacts, PolicyInputs, RuleKind},
        conditions::{ConditionUse, ConditionValue, Level},
        decide::{RuleInputs, RuntimeSnapshot, check_preconditions, rule_inputs},
        facts::FactSchema,
    },
};

use super::{CheckFailure, failure};

pub struct WitnessFinding<'a> {
    pub document: &'a Document,
    pub authenticated_producer: &'a str,
}

/// A named, immutable scenario from a replayable corpus. The checker derives
/// the facts through B.3 and generates the count and level probes.
#[derive(Clone)]
pub struct WitnessSeed<'a> {
    pub id: &'a str,
    pub request: &'a Document,
    pub estate: Option<&'a Snapshot>,
    pub findings: &'a [WitnessFinding<'a>],
    pub rechecks: &'a BTreeMap<String, Recheck>,
}

#[derive(Clone, Debug)]
pub struct RuleSource {
    pub id: String,
    pub document_hash: String,
    /// JSON Pointer into the source document.
    pub path: String,
    pub value: Value,
}

#[derive(Debug)]
pub struct RuleWitness {
    pub rule_id: String,
    pub seed: String,
    pub request: Value,
    pub band: &'static str,
    pub strength: &'static str,
    pub hourly_count: Option<u64>,
    #[cfg(feature = "l6")]
    pub position: crate::later::l6::PositionEvidence,
    pub allowed_levels: Vec<Level>,
}

pub(super) struct Ceiling<'a> {
    pub(super) source: RuleSource,
    kind: RuleKind,
    highest: Level,
    action: Option<&'a str>,
    selectors: &'a Value,
    scope: Option<std::borrow::Cow<'a, str>>,
    threshold: Option<BigUint>,
}

pub(super) fn inventory<'a>(inputs: &PolicyInputs<'a>, now: DateTime<Utc>) -> Vec<Ceiling<'a>> {
    let documents = inputs
        .versions
        .iter()
        .filter(|version| version.current)
        .map(|version| version.document.document())
        .chain(inputs.restrictions.iter().filter_map(|restriction| {
            let set = text(&restriction.document.value()["set"])
                .parse::<DateTime<Utc>>()
                .ok()?;
            #[cfg(feature = "l2")]
            if crate::later::l2::restriction_expiry(restriction.document)
                .is_some_and(|expiry| now >= expiry)
            {
                return None;
            }
            (set <= now && restriction.lifted.is_none_or(|lifted| now < lifted))
                .then_some(restriction.document)
        }));
    source_rules(documents, now)
}

fn source_rules<'a>(
    documents: impl IntoIterator<Item = &'a Document>,
    _now: DateTime<Utc>,
) -> Vec<Ceiling<'a>> {
    let mut rules = Vec::new();
    #[cfg(feature = "l7")]
    let documents = documents.into_iter().collect::<Vec<_>>();
    #[cfg(feature = "l7")]
    let layers = crate::later::l7::Layers::new(documents.iter().copied());
    for document in documents {
        let value = document.value();
        let digest = document_hash(value).expect("effective document hash");
        let ceiling = |id, path, declaration: &'a Value, kind, highest| Ceiling {
            source: RuleSource {
                id,
                document_hash: digest.clone(),
                path,
                value: declaration.clone(),
            },
            kind,
            highest,
            action: None,
            selectors: &Value::Null,
            scope: None,
            threshold: None,
        };
        match document.kind() {
            Kind::Defaults => {
                for (index, lock) in value["locks"]
                    .as_array()
                    .expect("validated locks")
                    .iter()
                    .enumerate()
                {
                    #[cfg(feature = "l2")]
                    if crate::later::l2::lock_expiry(lock).is_some_and(|end| _now >= end) {
                        continue;
                    }
                    let mut rule = ceiling(
                        format!("lock:{}", lock["id"].as_str().unwrap()),
                        format!("/locks/{index}"),
                        lock,
                        RuleKind::Lock,
                        level(&lock["highest"]),
                    );
                    rule.selectors = lock;
                    rule.scope = lock["scope"].as_str().map(Into::into);
                    rules.push(rule);
                }
                for (index, scope) in value["protected"]
                    .as_array()
                    .expect("validated protections")
                    .iter()
                    .enumerate()
                {
                    let text = text(scope);
                    let mut rule = ceiling(
                        format!("protected:{}", sha256(text.as_bytes())),
                        format!("/protected/{index}"),
                        scope,
                        RuleKind::Protection,
                        Level::A1,
                    );
                    rule.scope = Some(text.into());
                    rules.push(rule);
                }
            }
            #[cfg(feature = "l7")]
            Kind::Layer => {
                use crate::later::l7;
                let name = l7::id(document);
                for (index, lock) in value["locks"]
                    .as_array()
                    .expect("layer locks")
                    .iter()
                    .enumerate()
                {
                    #[cfg(feature = "l2")]
                    if crate::later::l2::lock_expiry(lock).is_some_and(|end| _now >= end) {
                        continue;
                    }
                    let mut rule = ceiling(
                        format!("layer_lock:{}", l7::lock_id(name, lock)),
                        format!("/locks/{index}"),
                        lock,
                        RuleKind::Lock,
                        level(&lock["highest"]),
                    );
                    rule.selectors = lock;
                    rule.scope = layers
                        .scope(name, lock["scope"].as_str())
                        .ok()
                        .map(Into::into);
                    rules.push(rule);
                }
                for (index, scope) in value["protected"]
                    .as_array()
                    .expect("layer protections")
                    .iter()
                    .enumerate()
                {
                    let mut rule = ceiling(
                        l7::protection_id(name, text(scope)),
                        format!("/protected/{index}"),
                        scope,
                        RuleKind::Protection,
                        Level::A1,
                    );
                    rule.scope = layers.scope(name, Some(text(scope))).ok().map(Into::into);
                    rules.push(rule);
                }
            }
            Kind::ActionType => {
                let action = text(&value["id"]);
                if !value["lock"].is_null() {
                    let mut rule = ceiling(
                        format!("action_lock:{action}"),
                        "/lock".into(),
                        &value["lock"],
                        RuleKind::Lock,
                        level(&value["lock"]),
                    );
                    rule.action = Some(action);
                    rules.push(rule);
                }
                if !value["rate_limit"].is_null() {
                    let mut rule = ceiling(
                        format!("rate_limit:{action}"),
                        "/rate_limit".into(),
                        &value["rate_limit"],
                        RuleKind::RateLimit,
                        Level::A1,
                    );
                    rule.action = Some(action);
                    rule.threshold = Some(threshold(&value["rate_limit"]));
                    rules.push(rule);
                }
            }
            Kind::Restriction => {
                let id = format!("restriction:{}", text(&value["id"]));
                let restriction = &value["restricts"];
                if let Some(lock) = restriction.get("lock") {
                    let mut rule = ceiling(
                        id,
                        "/restricts/lock".into(),
                        lock,
                        RuleKind::Lock,
                        level(&lock["highest"]),
                    );
                    rule.selectors = lock;
                    rule.scope = lock["scope"].as_str().map(Into::into);
                    rules.push(rule);
                } else if let Some(scope) = restriction["protected"].as_str() {
                    let mut rule = ceiling(
                        id,
                        "/restricts/protected".into(),
                        &restriction["protected"],
                        RuleKind::Protection,
                        Level::A1,
                    );
                    rule.scope = Some(scope.into());
                    rules.push(rule);
                } else if let Some(limit) = restriction.get("rate_limit") {
                    let mut rule = ceiling(
                        id,
                        "/restricts/rate_limit".into(),
                        limit,
                        RuleKind::RateLimit,
                        Level::A1,
                    );
                    rule.action = Some(text(&limit["action_type"]));
                    rule.threshold = Some(threshold(&limit["limit"]));
                    rules.push(rule);
                }
            }
            _ => {}
        }
    }
    rules.sort_by(|a, b| a.source.id.cmp(&b.source.id));
    rules
}

/// Schema-check catalog conditions even when no ceiling needs a witness for
/// the action or property that declares them.
pub(super) fn validate_catalog_conditions<'a>(
    schema: &FactSchema,
    documents: impl IntoIterator<Item = &'a Document>,
) -> Result<(), Vec<CheckFailure>> {
    let mut failures = Vec::new();
    for document in documents {
        let value = document.value();
        let mut check = |path: String, field: &Value, usage| {
            if let Some(source) = field.as_str()
                && let Err(reason) = schema.compile(source, usage)
            {
                failures.push(CheckFailure {
                    rule: Some(RuleSource {
                        id: format!("{}:{}{path}", document.kind(), text(&value["id"])),
                        document_hash: document_hash(value).expect("effective document hash"),
                        path,
                        value: field.clone(),
                    }),
                    witness: None,
                    reason,
                });
            }
        };
        match document.kind() {
            Kind::ActionType => {
                for (index, source) in value["preconditions"]
                    .as_array()
                    .expect("validated preconditions")
                    .iter()
                    .enumerate()
                {
                    check(
                        format!("/preconditions/{index}"),
                        source,
                        ConditionUse::Precondition,
                    );
                }
                check(
                    "/verification".into(),
                    &value["verification"],
                    ConditionUse::Verification,
                );
            }
            Kind::Property => {
                check("/scope".into(), &value["scope"], ConditionUse::Property);
                check("/check".into(), &value["check"], ConditionUse::Property);
            }
            _ => {}
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures)
    }
}

pub(super) fn verify(
    policy: &CompiledPolicy<'_>,
    inventory: &[Ceiling<'_>],
    seeds: &[WitnessSeed<'_>],
) -> Result<Vec<RuleWitness>, Vec<CheckFailure>> {
    let mut seed_ids = BTreeSet::new();
    let mut scenarios = Vec::new();
    let mut invalid_seeds = Vec::new();
    for seed in seeds {
        if seed.id.is_empty() || !seed_ids.insert(seed.id) {
            return Err(vec![failure(
                "witness seed IDs must be nonempty and unique",
            )]);
        }
        match scenario(policy, seed) {
            Ok(inputs) => scenarios.push((seed, inputs)),
            Err(error) => invalid_seeds.push(format!("{}: {error}", seed.id)),
        }
    }
    scenarios.sort_by_key(|(seed, _)| seed.id);
    invalid_seeds.sort_unstable();

    let mut witnesses = Vec::new();
    let mut failures = Vec::new();
    for rule in inventory {
        if let Err(reason) = check_rule(policy, rule, &scenarios, &mut witnesses, &mut failures) {
            let reason = if reason == "no matching request" && !invalid_seeds.is_empty() {
                format!("{reason}; unusable seeds: {}", invalid_seeds.join(", "))
            } else {
                reason
            };
            failures.push(rule.failed(None, reason));
        }
    }
    if failures.is_empty() {
        Ok(witnesses)
    } else {
        Err(failures)
    }
}

fn scenario<'a>(
    policy: &'a CompiledPolicy<'_>,
    seed: &'a WitnessSeed<'_>,
) -> Result<RuleInputs<'a>, String> {
    let request = seed.request;
    if request.kind() != Kind::ActionRequest {
        return Err("expected an action request".into());
    }
    let action = policy
        .catalog()
        .action(text(&request.value()["action_type"]))
        .ok_or("unknown action type")?;
    action
        .validate_request(request)
        .map_err(|error| error.to_string())?;
    let inputs = rule_inputs(
        policy,
        action,
        request,
        seed.estate,
        &RuntimeSnapshot {
            pause: Some(false),
            hourly_count: Some(0),
            ledger_writable: true,
            rechecks: seed.rechecks,
        },
        |id| {
            seed.findings
                .iter()
                .find(|finding| finding.document.value()["id"].as_str() == Some(id))
                .map(|finding| (finding.document, finding.authenticated_producer))
        },
        None,
    )
    .map_err(|(kind, error)| format!("{}: {error}", kind.code()))?;
    check_preconditions(&inputs.target, action.document().value())
        .map_err(|(kind, error)| format!("{}: {error}", kind.code()))?;
    #[cfg(feature = "l9")]
    crate::gate::decide::check_disposition(inputs.disposition_applies)
        .map_err(|(kind, error)| format!("{}: {error}", kind.code()))?;
    Ok(inputs)
}

fn check_rule(
    policy: &CompiledPolicy<'_>,
    rule: &Ceiling<'_>,
    scenarios: &[(&WitnessSeed<'_>, RuleInputs<'_>)],
    witnesses: &mut Vec<RuleWitness>,
    failures: &mut Vec<CheckFailure>,
) -> Result<(), String> {
    let id = &rule.source.id;
    let compiled_id = PolicyId::new(id);
    let origin = policy
        .rule_index()
        .get(id)
        .ok_or("compiled rule is missing")?;
    let forbid = policy
        .policies()
        .policy(&compiled_id)
        .ok_or("compiled forbid is missing")?;
    if origin.document_hash != rule.source.document_hash
        || origin.kind != rule.kind
        || origin.level != rule.highest
        || forbid.effect() != Effect::Forbid
        || forbid.annotation("document") != Some(&rule.source.document_hash)
        || forbid.principal_constraint() != PrincipalConstraint::Any
        || forbid.resource_constraint() != ResourceConstraint::Any
        || forbid.action_constraint()
            != ActionConstraint::Eq(r#"Action::"policy""#.parse().expect("policy action UID"))
    {
        return Err("compiled rule differs from its source".into());
    }
    let ast = forbid.to_json().map_err(|error| error.to_string())?;
    let conditions = ast["conditions"]
        .as_array()
        .ok_or("missing compiled conditions")?;
    if let Some(scope) = rule.scope.as_deref() {
        let (source, _) = condition::analyze(scope)?;
        if conditions.len() != 2 || conditions[1] != source["conditions"][0] {
            return Err("compiled scope differs from its source".into());
        }
    } else if conditions.len() != 1 {
        return Err("unexpected compiled scope".into());
    }
    if let Some(threshold) = &rule.threshold
        && policy.rate_limit(id) != rule.action.zip(Some(threshold))
    {
        return Err("compiled rate limit differs from its source".into());
    }

    let scope = rule
        .scope
        .as_deref()
        .map(|scope| policy.schema().compile(scope, ConditionUse::Precondition))
        .transpose()?;
    // A permit above every real level isolates this forbid. Other locks,
    // defaults, grant selectors and pause cannot hide a missing denial.
    let permit_id = PolicyId::new("witness:maximum-permit");
    let permit = Policy::parse(
        Some(permit_id.clone()),
        r#"permit(principal, action == Action::"policy", resource);"#,
    )
    .map_err(|error| error.to_string())?;
    let policies =
        PolicySet::from_policies([permit, forbid.clone()]).map_err(|error| error.to_string())?;
    let counts = rule.counts()?;
    let mut matched = false;
    for (seed, inputs) in scenarios {
        if !rule.applies_to(&inputs.facts) {
            continue;
        }
        #[cfg(feature = "l6")]
        let position_matches = rule.selectors["positions"]
            .as_array()
            .is_none_or(|positions| inputs.facts.position.lock_matches(positions));
        #[cfg(not(feature = "l6"))]
        let position_matches = true;
        if position_matches && let Some(scope) = &scope {
            let result = scope
                .evaluate(&inputs.target, Level::A0)
                .map_err(|error| error.to_string())?;
            if result.value != ConditionValue::True {
                continue;
            }
        }
        matched |= position_matches;
        for &(count, reached) in &counts {
            let facts = PolicyFacts {
                hourly_count: count,
                ..inputs.facts.clone()
            };
            let mut witness = RuleWitness {
                rule_id: id.clone(),
                seed: seed.id.into(),
                request: seed.request.value().clone(),
                band: facts.band.as_str(),
                strength: facts.strength.as_str(),
                hourly_count: count,
                #[cfg(feature = "l6")]
                position: facts.position,
                allowed_levels: Vec::new(),
            };
            let mut diagnostics = Vec::new();
            for (number, real_level) in [
                (1, Some(Level::A1)),
                (2, Some(Level::A2)),
                (3, Some(Level::A3)),
                (4, None),
            ] {
                let requester = text(&seed.request.value()["requested_by"]);
                let request = policy
                    .prepare_candidate(&inputs.target, &facts, requester, number)
                    .map_err(|error| error.to_string())?;
                let response =
                    Authorizer::new().is_authorized(&request, &policies, inputs.target.entities());
                let denied = position_matches && reached && number > rule.highest as i64;
                let reason = if denied { &compiled_id } else { &permit_id };
                let allowed = response.decision() == Decision::Allow;
                if allowed && let Some(real_level) = real_level {
                    witness.allowed_levels.push(real_level);
                }
                diagnostics.extend(response.diagnostics().errors().map(ToString::to_string));
                if allowed == denied || !response.diagnostics().reason().any(|id| id == reason) {
                    diagnostics.push(format!(
                        "level {number}, count {count:?}: expected {}, got {:?}",
                        if denied { "deny" } else { "allow" },
                        response.decision()
                    ));
                }
            }
            if diagnostics.is_empty() {
                witnesses.push(witness);
            } else {
                failures.push(rule.failed(Some(witness), diagnostics.join("; ")));
            }
        }
    }
    if !matched {
        return Err("no matching request".into());
    }
    Ok(())
}

impl Ceiling<'_> {
    fn applies_to(&self, facts: &PolicyFacts<'_>) -> bool {
        self.action.is_none_or(|action| action == facts.action_type)
            && self.selectors["band"]
                .as_str()
                .is_none_or(|band| band == facts.band.as_str())
            && self.selectors["strength"]
                .as_str()
                .is_none_or(|strength| strength == facts.strength.as_str())
            && self.selectors["action_types"]
                .as_array()
                .is_none_or(|actions| {
                    actions
                        .iter()
                        .any(|action| action.as_str() == Some(facts.action_type))
                })
    }

    fn counts(&self) -> Result<Vec<(Option<u64>, bool)>, String> {
        let Some(limit) = &self.threshold else {
            return Ok(vec![(Some(0), true)]);
        };
        let limit =
            u64::try_from(limit).map_err(|_| "rate limit has no representable count witness")?;
        let mut counts = Vec::new();
        if let Some(below) = limit.checked_sub(1) {
            counts.push((Some(below), false));
        }
        counts.push((Some(limit), true));
        if let Some(above) = limit.checked_add(1) {
            counts.push((Some(above), true));
        }
        counts.push((None, true));
        Ok(counts)
    }

    fn failed(&self, witness: Option<RuleWitness>, reason: String) -> CheckFailure {
        CheckFailure {
            rule: Some(self.source.clone()),
            witness,
            reason,
        }
    }
}

fn threshold(value: &Value) -> BigUint {
    value.to_string().parse().expect("validated count")
}

fn level(value: &Value) -> Level {
    match text(value) {
        "A0" => Level::A0,
        "A1" => Level::A1,
        "A2" => Level::A2,
        "A3" => Level::A3,
        _ => unreachable!("validated level"),
    }
}

fn text(value: &Value) -> &str {
    value.as_str().expect("validated text")
}

#[cfg(test)]
mod tests;
