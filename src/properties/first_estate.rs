//! Editable proposals and the observation schema for one website.

use crate::gate::facts::{FactError, FactSchema, FactType};

/// Unsigned A.6 and A.7 documents. Read the YAML sequence, edit each draft, and
/// sign and submit each document through the ordinary authority loader.
pub const PROPOSALS: &str = include_str!("../../examples/properties/proposals.yaml");

/// The named facts the example scopes and checks read from estate observations.
pub fn fact_schema() -> Result<FactSchema, FactError> {
    FactSchema::new([
        #[cfg(feature = "l9")]
        (crate::later::l9::ACTIVE_FACT, FactType::Bool),
        ("access_delegates", FactType::StringSet),
        ("assigned_identity", FactType::String),
        ("blocked", FactType::Bool),
        ("decoy_session_open", FactType::Bool),
        ("dependency_lag_days", FactType::Long),
        ("egress_destinations", FactType::StringSet),
        ("expires_epoch_seconds", FactType::Long),
        ("identities", FactType::StringSet),
        ("management_internet_reachable", FactType::Bool),
        ("oldest_unmitigated_exploited_days", FactType::Long),
        ("privileges", FactType::StringSet),
        ("sessions_open", FactType::Bool),
        ("shielded", FactType::Bool),
        ("write_monitoring", FactType::Bool),
    ])
}
