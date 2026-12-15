//! Appendix B.4 digest membership over state established by the gate.

use chrono::{DateTime, Utc};

use super::canonical::sha256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantStatus {
    Proposed,
    Active,
    Paused,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantState {
    pub status: GrantStatus,
    pub expires: DateTime<Utc>,
}

impl GrantState {
    fn in_force_at(self, decided: DateTime<Utc>) -> bool {
        matches!(self.status, GrantStatus::Active | GrantStatus::Paused) && decided < self.expires
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyState {
    /// An action type, finding class, property, defaults or list of signers.
    Version {
        current: bool,
    },
    Grant(GrantState),
    Restriction {
        set: DateTime<Utc>,
        lifted: Option<DateTime<Utc>>,
        /// The resolution of a grant target from the same policy snapshot.
        target: RestrictionTarget,
    },
    Lift,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestrictionTarget {
    Other,
    Grant(Option<GrantState>),
}

impl PolicyState {
    pub fn in_force_at(self, decided: DateTime<Utc>) -> bool {
        match self {
            Self::Version { current } => current,
            Self::Grant(grant) => grant.in_force_at(decided),
            Self::Restriction {
                set,
                lifted,
                target,
            } => {
                set <= decided
                    && lifted.is_none_or(|lifted| decided < lifted)
                    && match target {
                        RestrictionTarget::Other => true,
                        RestrictionTarget::Grant(grant) => {
                            grant.is_some_and(|grant| grant.in_force_at(decided))
                        }
                    }
            }
            Self::Lift => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyMember<'a> {
    pub hash: &'a str,
    pub state: PolicyState,
}

/// The canonical JSON list of already selected, sorted B.4 hash strings.
pub fn canonical_hash_list<'a>(hashes: impl IntoIterator<Item = &'a str>) -> String {
    let mut hashes: Vec<_> = hashes.into_iter().collect();
    hashes.sort_unstable();
    serde_json::to_string(&hashes).expect("a list of Rust strings can be serialized to JSON")
}

/// The caller supplies authenticated policy members and their gate-owned
/// states as of the decision, independently of any state declared in a file.
pub fn policy_digest(members: &[PolicyMember<'_>], decided: DateTime<Utc>) -> String {
    sha256(canonical_hash_list(in_force(members, decided)).as_bytes())
}

/// A shadow evaluation adds the hashes of the proposals it evaluated.
pub fn shadow_policy_digest<'a>(
    members: &'a [PolicyMember<'a>],
    decided: DateTime<Utc>,
    evaluated_proposals: impl IntoIterator<Item = &'a str>,
) -> String {
    let canonical = canonical_hash_list(in_force(members, decided).chain(evaluated_proposals));
    sha256(canonical.as_bytes())
}

fn in_force<'a>(
    members: &'a [PolicyMember<'a>],
    decided: DateTime<Utc>,
) -> impl Iterator<Item = &'a str> {
    members
        .iter()
        .filter(move |member| member.state.in_force_at(decided))
        .map(|member| member.hash)
}
