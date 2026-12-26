//! Bind a signed address operation to one owner-registered service and rule.

use std::{collections::BTreeMap, io, net::IpAddr};

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
        leases::{ExpiryUndo, LeaseTarget, UndoAttempt},
    },
    authority::broker::LocalEstate,
    estate::snapshot::Snapshot,
    ledger::ResultKind,
};

pub const BLOCK: &str = "block_ip";
pub const RELEASE: &str = "unblock_ip";

const STATE_KEY: &str = "address_rule";

pub struct Block;

impl Adapter for Block {
    const ID: &'static str = "address-control";
    const ACTION_TYPE: &'static str = BLOCK;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum RuleUpdate {
    Applied,
    Mismatch(Option<String>),
}

/// One service's address rules. An absent rule is None. An installed rule
/// carries its ownership marker. Compare and exchange must be atomic with
/// respect to every writer and affect only the supplied address.
pub trait AddressRules {
    fn read(&mut self, address: IpAddr) -> io::Result<Option<String>>;
    fn compare_exchange(
        &mut self,
        address: IpAddr,
        expected: Option<&str>,
        replacement: Option<&str>,
    ) -> io::Result<RuleUpdate>;

    /// Probe access independently of rule reads and write acknowledgements.
    fn observe(&mut self, address: IpAddr, now: DateTime<Utc>) -> io::Result<Snapshot>;
}

/// One installed enforcement service. Keys are the exact permitted addresses.
/// A binding with no asset denotes an address the inventory leaves unregistered.
pub struct AddressEstate<B> {
    service: String,
    bindings: BTreeMap<IpAddr, Option<String>>,
    backend: B,
}

impl<B: AddressRules> AddressEstate<B> {
    pub fn new(service: String, bindings: BTreeMap<IpAddr, Option<String>>, backend: B) -> Self {
        Self {
            service,
            bindings,
            backend,
        }
    }

    fn address(&self, requested: &str, resolved: &str, args: &Value) -> Option<IpAddr> {
        let arguments = args.as_object()?;
        if arguments.len() != 1 || arguments.get("where")?.as_str()? != self.service {
            return None;
        }
        let address = requested.strip_prefix("ip_address:")?.parse().ok()?;
        let binding = self.bindings.get(&address)?;
        (resolved == binding.as_deref().unwrap_or(requested)).then_some(address)
    }

    fn block_address(&self, operation: Operation<'_>) -> Option<IpAddr> {
        if operation.adapter != Block::ID
            || operation.action_type != BLOCK
            || operation.verb != "deny"
        {
            return None;
        }
        self.address(
            operation.requested_target,
            operation.target,
            operation.arguments,
        )
    }

    fn release_address(&self, undo: ExpiryUndo<'_>) -> io::Result<IpAddr> {
        let address = self.address(undo.requested_target, undo.target, undo.arguments);
        if undo.action_type == RELEASE
            && undo.verb == Some("allow")
            && undo.expected.len() == 1
            && undo.expected.get(STATE_KEY).and_then(Value::as_str) == Some(undo.decision)
            && undo.restore.len() == 1
            && undo.restore.get(STATE_KEY) == Some(&Value::Null)
            && let Some(address) = address
        {
            Ok(address)
        } else {
            Err(out_of_scope())
        }
    }
}

impl<B: AddressRules> LocalEstate for AddressEstate<B> {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        self.block_address(operation).is_some()
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        let address = self
            .block_address(attempt.operation)
            .ok_or_else(out_of_scope)?;
        if attempt.undo_of.is_some() {
            return Err(out_of_scope());
        }
        match self
            .backend
            .compare_exchange(address, None, Some(attempt.decision))?
        {
            RuleUpdate::Applied => Ok(Effect {
                at: attempt.at,
                result: ResultKind::Applied,
                before: state(None),
                after: state(Some(attempt.decision)),
            }),
            RuleUpdate::Mismatch(_) => Err(io::Error::other("address already has a rule")),
        }
    }
}

impl<B: AddressRules> LeaseTarget for AddressEstate<B> {
    fn read(&mut self, undo: ExpiryUndo<'_>) -> io::Result<Map<String, Value>> {
        let address = self.release_address(undo)?;
        Ok(state(self.backend.read(address)?.as_deref()))
    }

    fn undo_if_unchanged(&mut self, undo: ExpiryUndo<'_>) -> io::Result<UndoAttempt> {
        let address = self.release_address(undo)?;
        Ok(
            match self
                .backend
                .compare_exchange(address, Some(undo.decision), None)?
            {
                RuleUpdate::Applied => UndoAttempt::Executed(ResultKind::Applied),
                RuleUpdate::Mismatch(current) => UndoAttempt::Changed(state(current.as_deref())),
            },
        )
    }

    fn observe(&mut self, undo: ExpiryUndo<'_>, now: DateTime<Utc>) -> io::Result<Snapshot> {
        let address = self.release_address(undo)?;
        self.backend.observe(address, now)
    }
}

fn state(rule: Option<&str>) -> Map<String, Value> {
    Map::from_iter([(STATE_KEY.into(), Value::from(rule))])
}

fn out_of_scope() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "address operation outside service scope",
    )
}
