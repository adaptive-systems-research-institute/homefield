//! Rebuild the policy index from signed A.9 commits.

use std::{collections::BTreeMap, io};

use chrono::{DateTime, Utc};

use crate::{
    authority::{
        canonical::document_hash,
        policy_digest::GrantStatus,
        signatures::{LedgerKey, SignerList},
    },
    formats::{Document, Kind},
    gate::compiler::{self, Restriction},
};

use super::{invalid, text, timestamp};

#[cfg_attr(feature = "l1", derive(Clone))]
pub(super) struct PolicyDocument {
    pub(super) document: Document,
    pub(super) hash: String,
    #[cfg(feature = "l7")]
    pub(super) layer: Option<String>,
}

impl PolicyDocument {
    pub(super) fn new(document: Document) -> io::Result<Self> {
        let hash = document_hash(document.value()).map_err(invalid)?;
        Ok(Self {
            document,
            hash,
            #[cfg(feature = "l7")]
            layer: None,
        })
    }

    fn id(&self) -> &str {
        text(&self.document.value()["id"])
    }
}

pub(super) struct Stop {
    restriction: PolicyDocument,
    lifted: Option<DateTime<Utc>>,
}

pub(super) enum Change {
    Version(PolicyDocument, Option<Box<SignerList>>),
    Grant(PolicyDocument),
    Restricted(PolicyDocument),
    Lifted { id: String, at: DateTime<Utc> },
}

impl Change {
    pub(super) fn activated_document(&self) -> &PolicyDocument {
        match self {
            Self::Version(document, _) | Self::Grant(document) => document,
            _ => unreachable!("only signed versions and grants are staged"),
        }
    }
}

#[derive(Default)]
pub(super) struct State {
    pub(super) generation: u64,
    pub(super) signers: Option<SignerList>,
    pub(super) versions: BTreeMap<(&'static str, String), PolicyDocument>,
    pub(super) grants: BTreeMap<String, PolicyDocument>,
    pub(super) stops: BTreeMap<String, Stop>,
}

impl State {
    pub(super) fn recover(
        records: &[Document],
        installer: &str,
        key: &LedgerKey,
    ) -> io::Result<Self> {
        let mut state = Self::default();
        for record in records {
            let value = record.value();
            let event = text(&value["event"]);
            if !matches!(event, "activated" | "restricted" | "lifted") {
                continue;
            }
            let recorded = text(&value["recorded"]).parse().map_err(invalid)?;
            let kind = text(&value["document"]["kind"])
                .parse()
                .map_err(|()| invalid("unknown policy kind"))?;
            let document =
                Document::from_recorded(value["document"].clone(), kind).map_err(invalid)?;
            let change = match event {
                "activated" => state.activation(document, installer, key, recorded)?,
                "restricted" => {
                    let restriction = PolicyDocument::new(document)?;
                    if state.signers.is_none()
                        || state.stops.contains_key(restriction.id())
                        || restriction.document.value()["set"] != timestamp(recorded)
                    {
                        return Err(invalid("invalid recorded restriction"));
                    }
                    // The ledger attests to the registered issuer at admission.
                    // Removing a component from today's registry cannot lift its stops.
                    Change::Restricted(restriction)
                }
                "lifted" => {
                    state
                        .signers
                        .as_ref()
                        .ok_or_else(|| invalid("no current signer list"))?
                        .verify_rules(&document, state.defaults())
                        .map_err(invalid)?;
                    state.lift_change(&document, recorded)?
                }
                _ => unreachable!("filtered policy events"),
            };
            state.apply(change);
        }
        Ok(state)
    }

    #[cfg(feature = "l10")]
    pub(super) fn tool_pin(&self, adapter: &str, tool: &str) -> Option<&PolicyDocument> {
        self.versions.values().find(|pin| {
            pin.document.kind() == Kind::ToolPin
                && pin.document.value()["adapter"] == adapter
                && pin.document.value()["tool"] == tool
        })
    }

    pub(super) fn activation(
        &self,
        document: Document,
        installer: &str,
        key: &LedgerKey,
        now: DateTime<Utc>,
    ) -> io::Result<Change> {
        let entry = PolicyDocument::new(document)?;
        #[cfg(feature = "l7")]
        let mut entry = entry;
        let document = &entry.document;
        #[cfg(feature = "l1")]
        self.validate_promotion_binding(&entry, now)?;
        if document.kind() == Kind::Grant {
            let signers = self
                .signers
                .as_ref()
                .ok_or_else(|| invalid("no current signer list"))?;
            #[cfg(feature = "l7")]
            {
                let layers = self.layers();
                let signatures = layers
                    .grant_signatures(document, signers)
                    .map_err(invalid)?;
                let needed = crate::authority::signatures::signatures_needed(self.defaults())
                    .map_err(invalid)?;
                entry.layer = signatures
                    .select(needed)
                    .and_then(|authority| authority.require())
                    .map_err(invalid)?
                    .map(str::to_owned);
            }
            #[cfg(not(feature = "l7"))]
            signers
                .verify_rules(document, self.defaults())
                .map_err(invalid)?;
            let effective =
                compiler::grant_state(document, GrantStatus::Active, &self.restrictions(), now)
                    .map_err(invalid)?;
            if self.grants.contains_key(entry.id())
                || !matches!(effective.status, GrantStatus::Active | GrantStatus::Paused)
            {
                return Err(invalid(
                    "record would reactivate a held, expired or revoked grant",
                ));
            }
            return Ok(Change::Grant(entry));
        }

        if !compiler::versioned(document.kind()) {
            return Err(invalid("expected a signed policy version"));
        }
        #[cfg(feature = "l10")]
        if document.kind() == Kind::ToolPin {
            let value = document.value();
            let previous = self.version(Kind::ToolPin, entry.id());
            let pair = self.tool_pin(text(&value["adapter"]), text(&value["tool"]));
            if pair.map(PolicyDocument::id) != previous.map(PolicyDocument::id) {
                return Err(invalid(
                    "tool pin cannot change its adapter or tool or duplicate a binding",
                ));
            }
        }
        let previous = self
            .version(document.kind(), entry.id())
            .map(|entry| entry.hash.as_str());
        if document.value()["replaces"].as_str() != previous {
            return Err(invalid("replaces does not identify the active version"));
        }
        let successor = match (self.signers.as_ref(), document.kind()) {
            (None, Kind::Signers) => {
                Some(SignerList::verify_first(document, installer, key).map_err(invalid)?)
            }
            (None, _) => {
                return Err(invalid(
                    "the first activation must be the installer signer list",
                ));
            }
            (Some(prior), Kind::Signers) => Some(
                prior
                    .verify_successor(document, self.defaults())
                    .map_err(invalid)?,
            ),
            #[cfg(feature = "l7")]
            (Some(prior), Kind::Layer) => {
                self.layers()
                    .authority(document, prior, self.defaults())
                    .map_err(invalid)?;
                None
            }
            (Some(prior), _) => {
                prior
                    .verify_rules(document, self.defaults())
                    .map_err(invalid)?;
                None
            }
        };
        #[cfg(feature = "l2")]
        if document.kind() == Kind::Defaults
            && let Some(setting) = document.value().get("after_human_reversal")
        {
            crate::later::l2::deadline(setting, now)?;
        }
        Ok(Change::Version(entry, successor.map(Box::new)))
    }

    pub(super) fn lift_change(
        &self,
        document: &Document,
        now: DateTime<Utc>,
    ) -> io::Result<Change> {
        let stop = self
            .stops
            .values()
            .find(|stop| document.value()["lifts"] == stop.restriction.hash)
            .ok_or_else(|| invalid("lift names an unknown restriction"))?;
        let restricts = &stop.restriction.document.value()["restricts"];
        let set: DateTime<Utc> = text(&stop.restriction.document.value()["set"])
            .parse()
            .map_err(invalid)?;
        if set > now || stop.lifted.is_some() || restricts["effect"] == "revoke" {
            return Err(invalid(
                "lift names an inactive restriction or a revocation",
            ));
        }
        #[cfg(feature = "l2")]
        if crate::later::l2::restriction_expiry(&stop.restriction.document)
            .is_some_and(|expiry| now >= expiry)
        {
            return Err(invalid("lift names an expired restriction"));
        }
        if let Some(id) = restricts["grant"].as_str() {
            let grant = self
                .grants
                .get(id)
                .ok_or_else(|| invalid("lift target grant is not active"))?;
            let state = compiler::grant_state(
                &grant.document,
                GrantStatus::Active,
                &self.restrictions(),
                now,
            )
            .map_err(invalid)?;
            if state.status != GrantStatus::Paused {
                return Err(invalid("lift target grant is not paused"));
            }
        }
        Ok(Change::Lifted {
            id: stop.restriction.id().into(),
            at: now,
        })
    }

    pub(super) fn apply(&mut self, change: Change) {
        match change {
            Change::Version(entry, successor) => {
                let key = (entry.document.kind().as_str(), entry.id().into());
                self.versions.insert(key, entry);
                if let Some(successor) = successor {
                    self.signers = Some(*successor);
                }
            }
            Change::Grant(entry) => {
                self.grants.insert(entry.id().into(), entry);
            }
            Change::Restricted(restriction) => {
                self.stops.insert(
                    restriction.id().into(),
                    Stop {
                        restriction,
                        lifted: None,
                    },
                );
            }
            Change::Lifted { id, at } => {
                self.stops
                    .get_mut(&id)
                    .expect("verified lift target")
                    .lifted = Some(at);
            }
        }
        self.generation += 1;
    }

    pub(super) fn version(&self, kind: Kind, id: &str) -> Option<&PolicyDocument> {
        self.versions.get(&(kind.as_str(), id.into()))
    }

    pub(super) fn defaults(&self) -> Option<&Document> {
        self.version(Kind::Defaults, "")
            .map(|entry| &entry.document)
    }

    pub(super) fn signer_document(&self) -> Option<&PolicyDocument> {
        self.version(Kind::Signers, "")
    }

    #[cfg(feature = "l7")]
    pub(super) fn layers(&self) -> crate::later::l7::Layers<'_> {
        crate::later::l7::Layers::new(self.versions.values().map(|entry| &entry.document))
    }

    pub(super) fn restrictions(&self) -> Vec<Restriction<'_>> {
        self.stops
            .values()
            .map(|stop| Restriction {
                document: &stop.restriction.document,
                lifted: stop.lifted,
            })
            .collect()
    }
}
