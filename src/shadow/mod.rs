//! Read-only gate runs. Each evaluation owns its counter and can append only
//! shadow decisions. It has no execution or credential interface.

mod stage;

use std::{
    collections::{BTreeMap, VecDeque},
    io,
};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    authority::store::AuthorityStore,
    estate::snapshot::Snapshot,
    formats::{Document, FormatError, Value, decode_signing_draft},
    gate::decide::RequestInput,
    ledger::{Attribution, GateRequest},
};

pub use stage::{Candidate, StageInput, StageReport};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Harness {
    pub agent: String,
    pub model: String,
    /// Harness name and version.
    pub harness: String,
    pub settings_digest: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub tokens: u64,
    pub seconds: u64,
}

impl Harness {
    pub fn attribution(&self, cost: Cost) -> Attribution<'_> {
        Attribution {
            agent: &self.agent,
            model: &self.model,
            harness: &self.harness,
            settings_digest: &self.settings_digest,
            tokens: cost.tokens,
            seconds: cost.seconds,
        }
    }
}

#[derive(Default)]
pub struct Evaluation {
    allows: BTreeMap<String, VecDeque<DateTime<Utc>>>,
    last_decision: Option<DateTime<Utc>>,
}

impl Evaluation {
    pub fn decide<'inputs, 'estate: 'inputs>(
        &mut self,
        authority: &mut AuthorityStore,
        mut input: GateRequest<'inputs, true>,
        attribution: &Attribution<'_>,
        read_snapshot: impl FnOnce() -> Result<Option<&'estate Snapshot>, FormatError>,
        read_finding: impl FnMut(&str) -> Option<(&'estate Document, &'estate str)>,
        provenance: Option<&str>,
    ) -> io::Result<Document> {
        let now = input.now;
        if self.last_decision.is_some_and(|last| now < last) {
            return Err(invalid("shadow evaluation clock moved backwards"));
        }
        let decoded;
        let request = match input.request {
            RequestInput::Yaml(text) => {
                decoded = decode_signing_draft(text).unwrap_or(Value::Null);
                &decoded
            }
            RequestInput::Decoded(request) => request,
        };
        let action = request["action_type"].as_str().filter(|id| {
            input
                .policy
                .as_ref()
                .is_ok_and(|policy| policy.has_rate_limit(id))
        });
        input.runtime.hourly_count = action.and_then(|id| {
            let count = self.allows.get_mut(id).map_or(0, |allows| {
                while allows.front().is_some_and(|instant| {
                    now.signed_duration_since(*instant) >= Duration::hours(1)
                }) {
                    allows.pop_front();
                }
                allows.len()
            });
            u64::try_from(count).ok()
        });
        let record =
            authority.record_shadow(input, attribution, read_snapshot, read_finding, provenance)?;
        if let Some(action) = action
            && record.value()["document"]["outcome"] == "allow"
        {
            self.allows
                .entry(action.to_owned())
                .or_default()
                .push_back(now);
        }
        self.last_decision = Some(now);
        Ok(record)
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
