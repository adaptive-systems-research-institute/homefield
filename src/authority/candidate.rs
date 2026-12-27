//! Verify a signed change against the complete policy that would result.

mod checks;

use chrono::{DateTime, Utc};

use crate::{
    formats::{Document, Kind, Value},
    gate::{
        compiler::{
            CompiledPolicy, PolicyInputs, PolicyProjection, Version, compile_projection, project,
        },
        facts::FactSchema,
    },
};

use super::{
    canonical::document_hash,
    policy_digest::GrantStatus,
    signatures::{AuthenticatedDocument, LedgerKey, SignerList},
};

pub use checks::{RuleSource, RuleWitness, WitnessFinding, WitnessSeed};

/// The gate supplies a revision number that changes on every state mutation,
/// even when the set of B.4 policy hashes is unchanged.
pub struct PolicyRevision<'a> {
    pub generation: u64,
    pub inputs: PolicyInputs<'a>,
}

#[derive(Debug)]
pub struct CandidateBinding {
    pub document_hash: String,
    pub current_policy_digest: String,
    pub resulting_policy_digest: String,
    pub generation: u64,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct CheckFailure {
    pub rule: Option<RuleSource>,
    pub witness: Option<RuleWitness>,
    pub reason: String,
}

#[derive(Debug)]
pub enum CandidateRejection {
    /// The document could not be admitted into a prospective revision.
    Admission(String),
    /// The prospective revision was identified and failed validation.
    Checks {
        binding: CandidateBinding,
        failures: Vec<CheckFailure>,
    },
}

#[derive(Debug)]
pub struct CheckReceipt {
    pub binding: CandidateBinding,
    pub compiled_digest: String,
    pub witnesses: Vec<RuleWitness>,
}

#[derive(Debug)]
pub struct Activation<'schema> {
    pub document: Document,
    pub policy: CompiledPolicy<'schema>,
    pub receipt: CheckReceipt,
}

/// The only activation evidence issued by the candidate checker. The token
/// owns the signed change and the exact compiled policy it checked.
#[derive(Debug)]
pub struct VerifiedCandidate<'schema> {
    activation: Activation<'schema>,
}

impl<'schema> VerifiedCandidate<'schema> {
    /// Consume the check under the same gate transaction that compares the
    /// active revision and applies the signed change. A changed revision or
    /// clock instant requires a new check.
    pub fn for_activation(
        self,
        current: &PolicyRevision<'_>,
        now: DateTime<Utc>,
    ) -> Result<Activation<'schema>, CandidateRejection> {
        let binding = &self.activation.receipt.binding;
        if current.generation != binding.generation
            || now != binding.checked_at
            || !project(&current.inputs, now, &[])
                .is_ok_and(|projection| projection.digest == binding.current_policy_digest)
        {
            return Err(CandidateRejection::Checks {
                binding: self.activation.receipt.binding,
                failures: vec![failure("the active revision or evaluation time changed")],
            });
        }
        Ok(self.activation)
    }
}

/// Prepare one signed change. Existing accepted restrictions stay in force
/// except for the one ended by a valid lift. This operation performs no writes.
/// The caller admits grants as proposed and retains their signatures before
/// requesting activation, so check failure leaves the proposal available.
pub fn prepare<'schema>(
    schema: &'schema FactSchema,
    current: &PolicyRevision<'_>,
    signers: &SignerList,
    change: &Document,
    now: DateTime<Utc>,
    seeds: &[WitnessSeed<'_>],
) -> Result<VerifiedCandidate<'schema>, CandidateRejection> {
    let base = project(&current.inputs, now, &[]).map_err(admission)?;
    let signer_document = base
        .documents
        .get(&(Kind::Signers.as_str(), ""))
        .ok_or_else(|| admission("missing current signer list"))?;
    if hash(signer_document)? != hash(signers.authenticated_document().document())? {
        return Err(admission(
            "signer list does not belong to the current policy",
        ));
    }

    let current_defaults = current
        .inputs
        .versions
        .iter()
        .find(|version| version.current && version.document.document().kind() == Kind::Defaults)
        .map(|version| version.document);
    #[cfg(feature = "l7")]
    let layers = crate::later::l7::Layers::new(base.documents.values().copied());
    #[cfg(feature = "l7")]
    let defaults = current_defaults.map(AuthenticatedDocument::document);
    let successor;
    let authenticated = if change.kind() == Kind::Signers {
        successor = signers
            .verify_successor(
                change,
                current_defaults.map(AuthenticatedDocument::document),
            )
            .map_err(admission)?;
        successor.authenticated_document()
    } else {
        #[cfg(feature = "l7")]
        match change.kind() {
            Kind::Layer => {
                layers
                    .authority(change, signers, defaults)
                    .map_err(admission)?;
                AuthenticatedDocument::from_store(change)
            }
            Kind::Grant => {
                let needed = super::signatures::signatures_needed(defaults).map_err(admission)?;
                let signatures = layers
                    .grant_signatures(change, signers)
                    .map_err(admission)?;
                let layer = signatures
                    .select(needed)
                    .and_then(|authority| authority.require())
                    .map_err(admission)?;
                AuthenticatedDocument::from_store(change).with_layer(layer)
            }
            _ => signers
                .authenticate_rules(change, current_defaults)
                .map_err(admission)?,
        }
        #[cfg(not(feature = "l7"))]
        signers
            .authenticate_rules(change, current_defaults)
            .map_err(admission)?
    };

    let digest = hash(change)?;
    let mut versions = current.inputs.versions.to_vec();
    let mut grants = current.inputs.grants.to_vec();
    let mut restrictions = current.inputs.restrictions.to_vec();
    match change.kind() {
        Kind::Grant => {
            #[cfg(feature = "l12")]
            if let Some(class) = crate::later::l12::unknown_class(change.value(), |class| {
                base.documents
                    .contains_key(&(Kind::FindingClass.as_str(), class))
            }) {
                return Err(admission(format!("unknown grant finding class {class}")));
            }
            let existing = grants
                .iter_mut()
                .find(|grant| grant.document.document().value()["id"] == change.value()["id"])
                .ok_or_else(|| admission("the grant has not been admitted as proposed"))?;
            if existing.status != GrantStatus::Proposed
                || hash(existing.document.document())? != digest
            {
                return Err(admission("grant identifier is already reserved"));
            }
            existing.document = authenticated;
            existing.status = GrantStatus::Active;
        }
        Kind::Lift => {
            let lifted = &change.value()["lifts"];
            let mut found = false;
            for restriction in &mut restrictions {
                let document = restriction.document;
                let digest = hash(document)?;
                if lifted.as_str() != Some(&digest) {
                    continue;
                }
                if found
                    || !base.member_hashes.contains(&digest)
                    || restriction.lifted.is_some()
                    || document.value()["restricts"]["effect"] == "revoke"
                {
                    return Err(admission(
                        "lift does not name exactly one active, liftable restriction",
                    ));
                }
                restriction.lifted = Some(now);
                found = true;
            }
            if !found {
                return Err(admission("lift does not name an active restriction"));
            }
        }
        _ => {
            let key = document_key(change);
            let replaced = base
                .documents
                .get(&key)
                .map(|document| hash(document))
                .transpose()?;
            if change.value()["replaces"] != replaced.map_or(Value::Null, Value::String) {
                return Err(admission("replaces does not identify the current document"));
            }
            for version in &mut versions {
                if document_key(version.document.document()) == key {
                    version.current = false;
                }
            }
            versions.push(Version {
                document: authenticated,
                current: true,
            });
        }
    }

    let inputs = PolicyInputs {
        versions: &versions,
        grants: &grants,
        restrictions: &restrictions,
    };
    let resulting = project(&inputs, now, &[]).map_err(admission)?;
    if change.kind() == Kind::Grant && !resulting.member_hashes.contains(&digest) {
        return Err(admission("the grant would be expired or revoked"));
    }
    let binding = CandidateBinding {
        document_hash: digest,
        current_policy_digest: base.digest,
        resulting_policy_digest: resulting.digest.clone(),
        generation: current.generation,
        checked_at: now,
    };

    verify_candidate(schema, change, &inputs, &resulting, seeds, binding)
}

/// Verify the installer's first signer list through the same checks. Until
/// defaults take effect the resulting policy refuses requests at intake.
pub fn prepare_initial_signers<'schema>(
    schema: &'schema FactSchema,
    current: &PolicyRevision<'_>,
    installer: &str,
    ledger_key: &LedgerKey,
    change: &Document,
    now: DateTime<Utc>,
) -> Result<VerifiedCandidate<'schema>, CandidateRejection> {
    if !current.inputs.versions.is_empty()
        || !current.inputs.grants.is_empty()
        || !current.inputs.restrictions.is_empty()
    {
        return Err(admission("bootstrap requires an empty policy revision"));
    }
    let base = project(&current.inputs, now, &[]).map_err(admission)?;
    let signers = SignerList::verify_first(change, installer, ledger_key).map_err(admission)?;
    let inputs = PolicyInputs {
        versions: &[Version {
            document: signers.authenticated_document(),
            current: true,
        }],
        grants: &[],
        restrictions: &[],
    };
    let resulting = project(&inputs, now, &[]).map_err(admission)?;
    let binding = CandidateBinding {
        document_hash: hash(change)?,
        current_policy_digest: base.digest,
        resulting_policy_digest: resulting.digest.clone(),
        generation: current.generation,
        checked_at: now,
    };
    verify_candidate(schema, change, &inputs, &resulting, &[], binding)
}

fn verify_candidate<'schema>(
    schema: &'schema FactSchema,
    change: &Document,
    inputs: &PolicyInputs<'_>,
    resulting: &PolicyProjection<'_>,
    seeds: &[WitnessSeed<'_>],
    binding: CandidateBinding,
) -> Result<VerifiedCandidate<'schema>, CandidateRejection> {
    match check_result(schema, inputs, resulting, binding.checked_at, seeds) {
        Ok((policy, witnesses)) => {
            let compiled_digest = policy.compiled_digest().to_owned();
            Ok(VerifiedCandidate {
                activation: Activation {
                    document: change.clone(),
                    policy,
                    receipt: CheckReceipt {
                        binding,
                        compiled_digest,
                        witnesses,
                    },
                },
            })
        }
        Err(failures) => Err(CandidateRejection::Checks { binding, failures }),
    }
}

fn check_result<'schema>(
    schema: &'schema FactSchema,
    inputs: &PolicyInputs<'_>,
    resulting: &PolicyProjection<'_>,
    now: DateTime<Utc>,
    seeds: &[WitnessSeed<'_>],
) -> Result<(CompiledPolicy<'schema>, Vec<RuleWitness>), Vec<CheckFailure>> {
    let inventory = checks::inventory(inputs, now);
    let policy = compile_projection(schema, resulting, now).map_err(|error| {
        let reason = error.to_string();
        let mut failures: Vec<_> = inventory
            .iter()
            .filter(|rule| error.rules().contains(&rule.source.id))
            .map(|rule| CheckFailure {
                rule: Some(rule.source.clone()),
                witness: None,
                reason: reason.clone(),
            })
            .collect();
        if failures.is_empty() {
            failures.push(failure(reason));
        }
        failures
    })?;
    policy
        .catalog()
        .validate_relationships()
        .map_err(|error| vec![failure(error)])?;
    checks::validate_catalog_conditions(schema, resulting.documents.values().copied())?;
    let witnesses = checks::verify(&policy, &inventory, seeds)?;
    Ok((policy, witnesses))
}

fn document_key(document: &Document) -> (&'static str, &str) {
    (
        document.kind().as_str(),
        document.value()["id"].as_str().unwrap_or(""),
    )
}

fn hash(document: &Document) -> Result<String, CandidateRejection> {
    document_hash(document.value()).map_err(admission)
}

fn admission(error: impl ToString) -> CandidateRejection {
    CandidateRejection::Admission(error.to_string())
}

fn failure(error: impl ToString) -> CheckFailure {
    CheckFailure {
        rule: None,
        witness: None,
        reason: error.to_string(),
    }
}
