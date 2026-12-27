use chrono::{DateTime, Utc};

use crate::{
    actuation::ActuationError,
    authority::canonical::{document_hash, sha256},
    formats::{Document, Value},
    gate::facts::FactSchema,
    later::l10::{CheckedPin, Review, Withdrawal, canonical_definition},
};

use super::{ActivationReceipt, AuthorityStore, StoreError, policy_time, text};

enum ToolCheckError {
    UnreadableState,
    Actuation(ActuationError),
}

impl From<ActuationError> for ToolCheckError {
    fn from(error: ActuationError) -> Self {
        Self::Actuation(error)
    }
}

impl AuthorityStore {
    /// Review the first difference that withdrew the current signed version.
    /// This local view is for a person. Definitions never enter planner input.
    pub fn tool_review(&self, adapter: &str, tool: &str) -> std::io::Result<Option<Review>> {
        let Some(pin) = self.state.tool_pin(adapter, tool) else {
            return Ok(None);
        };
        self.tool_states
            .read(&pin.hash, text(&pin.document.value()["definition_hash"]))
            .map(|state| state.review())
    }

    pub(crate) fn admit_tool_pin(
        &mut self,
        schema: &FactSchema,
        document: &Document,
        definition: Option<std::io::Result<Value>>,
        now: DateTime<Utc>,
        witnesses: &[super::WitnessSeed<'_>],
    ) -> Result<ActivationReceipt, StoreError> {
        let value = document.value();
        // Record drift against a readable predecessor before considering any
        // candidate. An unreadable state already blocks use of that version.
        // A validated successor will stage its own file under a new hash.
        match self.inspect_tool(
            text(&value["adapter"]),
            text(&value["tool"]),
            definition.as_ref(),
            None,
        ) {
            Ok(_)
            | Err(ToolCheckError::UnreadableState)
            | Err(ToolCheckError::Actuation(ActuationError::Unauthorized)) => {}
            Err(ToolCheckError::Actuation(_)) => {
                return Err(StoreError::Rejected("current tool state unavailable"));
            }
        }
        let definition = definition.ok_or(StoreError::Rejected("unknown tool instance"))??;
        let check = self.check(schema, document, None, policy_time(now), witnesses)?;
        let canonical = canonical_definition(&definition)?;
        if definition["name"] != value["tool"]
            || sha256(canonical.as_bytes()) != value["definition_hash"]
        {
            return Err(StoreError::Rejected(
                "tool definition does not match the signed pin",
            ));
        }
        let hash = document_hash(value).map_err(super::invalid)?;
        // Reject an invalid continuation before touching the durable state.
        self.state.activation(
            document.clone(),
            &self.installer,
            &self.ledger_key,
            policy_time(now),
        )?;
        self.tool_states.stage(&hash, canonical)?;
        self.commit_activation(check, None, policy_time(now))
    }

    pub(crate) fn check_tool(
        &mut self,
        adapter: &str,
        tool: &str,
        definition: Option<&std::io::Result<Value>>,
        allow: Option<&str>,
    ) -> Result<Option<CheckedPin>, ActuationError> {
        self.inspect_tool(adapter, tool, definition, allow)
            .map_err(|error| match error {
                ToolCheckError::UnreadableState => ActuationError::Unavailable,
                ToolCheckError::Actuation(error) => error,
            })
    }

    fn inspect_tool(
        &mut self,
        adapter: &str,
        tool: &str,
        definition: Option<&std::io::Result<Value>>,
        allow: Option<&str>,
    ) -> Result<Option<CheckedPin>, ToolCheckError> {
        let Some(pin) = self.state.tool_pin(adapter, tool) else {
            return if definition.is_some() {
                Err(ActuationError::Unauthorized.into())
            } else {
                Ok(None)
            };
        };
        self.ledger
            .require_writable()
            .map_err(|_| ActuationError::Unavailable)?;
        let expected = text(&pin.document.value()["definition_hash"]);
        let state = self
            .tool_states
            .read(&pin.hash, expected)
            .map_err(|_| ToolCheckError::UnreadableState)?;
        if state.withdrawal.is_some() {
            return Err(ActuationError::Unauthorized.into());
        }
        let observed = definition
            .and_then(|result| result.as_ref().ok())
            .and_then(|value| canonical_definition(value).ok());
        let actual = observed.as_deref().map(|value| sha256(value.as_bytes()));
        let withdrawal = match actual.as_deref() {
            _ if self.files.verify(pin).is_err() => Some(Withdrawal::PinUnreadable),
            None => Some(Withdrawal::DefinitionUnreadable),
            Some(hash) if hash != expected => Some(Withdrawal::DefinitionChanged),
            Some(_) => None,
        };
        if let Some(reason) = withdrawal {
            self.tool_states
                .withdraw(&pin.hash, state, reason, observed)
                .map_err(|_| ActuationError::Unavailable)?;
            return Err(ActuationError::Unauthorized.into());
        }
        if allow.is_some_and(|allow| !self.ledger.tool_pin_bound(allow, &pin.document)) {
            return Err(ActuationError::Unauthorized.into());
        }
        Ok(Some(CheckedPin {
            pin: pin.hash.clone(),
            definition: expected.into(),
        }))
    }
}
