//! The adapter receives a borrowed capability for one typed operation.

pub mod adapters;
pub mod dispatch;
pub mod host;
pub mod leases;
pub mod restore;

use std::fmt;

use serde_json::Value;

/// Verb and arguments come from the signed catalog and the recorded allow.
/// The issuer checks every field before it calls the estate backend.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Operation<'a> {
    pub adapter: &'a str,
    pub action_type: &'a str,
    pub verb: &'a str,
    pub requested_target: &'a str,
    pub target: &'a str,
    pub arguments: &'a Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActuationError {
    Unauthorized,
    ScopeMismatch,
    Expired,
    AlreadyIssued,
    Inactive,
    Unavailable,
    EffectFailed,
    NoEffect,
}

impl fmt::Display for ActuationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unauthorized => "no effective live allow",
            Self::ScopeMismatch => "operation outside capability scope",
            Self::Expired => "execution window expired",
            Self::AlreadyIssued => "allow already issued a capability",
            Self::Inactive => "capability inactive",
            Self::Unavailable => "local issuer unavailable",
            Self::EffectFailed => "estate effect failed",
            Self::NoEffect => "adapter finished without applying its operation",
        })
    }
}

impl std::error::Error for ActuationError {}

/// A compiled adapter for one action type. The owner's issuer also checks the
/// registered adapter identity and verb before handing it a capability.
pub trait Adapter {
    const ID: &'static str;
    const ACTION_TYPE: &'static str;

    fn accepts_action(action_type: &str, _verb: &str) -> bool {
        action_type == Self::ACTION_TYPE
    }

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError>;
}

/// This handle has no serializable representation or bearer secret. Its borrow
/// ends with the attempt. The estate backend lives on the issuer side.
pub struct Capability<'a> {
    invoke: &'a mut dyn FnMut(Operation<'_>) -> Result<(), ActuationError>,
    applied: bool,
}

impl<'a> Capability<'a> {
    pub(crate) fn new(
        invoke: &'a mut dyn FnMut(Operation<'_>) -> Result<(), ActuationError>,
    ) -> Self {
        Self {
            invoke,
            applied: false,
        }
    }

    pub fn apply(&mut self, operation: Operation<'_>) -> Result<(), ActuationError> {
        (self.invoke)(operation)?;
        self.applied = true;
        Ok(())
    }

    pub(crate) fn finish(self, result: Result<(), ActuationError>) -> Result<(), ActuationError> {
        result?;
        if self.applied {
            Ok(())
        } else {
            Err(ActuationError::NoEffect)
        }
    }
}

impl fmt::Debug for Capability<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Capability([redacted])")
    }
}
