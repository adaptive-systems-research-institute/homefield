//! Earned autonomy policy and human evidence supplied by the local operator.

use chrono::{DateTime, TimeDelta, Utc};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{formats::Document, gate::regret::duration_seconds};

pub(crate) const ISSUER: &str = "component:earned-autonomy";

/// One report from the local owner or an authorized evidence collector.
/// Agreement counts contain only completed, distinct human comparisons.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub observed_at: DateTime<Utc>,
    pub agreement: Option<Agreement>,
    pub model: String,
    pub harness: String,
    pub settings_digest: String,
    #[serde(default)]
    pub wrong_action: bool,
    #[serde(default)]
    pub failed_undo: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub compared: u64,
    pub agreed: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Demotion {
    InsufficientAgreement,
    WrongAction,
    FailedUndo,
    ModelChanged,
    HarnessChanged,
    SettingsChanged,
    MissingEvidence,
}

pub(crate) struct Promotion<'a>(&'a Value);

impl<'a> Promotion<'a> {
    pub(crate) fn new(document: &'a Document) -> Self {
        Self(document.value())
    }

    pub(crate) fn action(&self) -> &'a str {
        self.0["action_type"]
            .as_str()
            .expect("validated action type")
    }

    pub(crate) fn grants(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.0["supports"]["grants"]
            .as_array()
            .expect("validated grant IDs")
            .iter()
            .map(|item| item.as_str().expect("validated grant ID"))
    }

    pub(crate) fn unlock(&self) -> Option<&'a str> {
        self.0["supports"]["unlocked_version"].as_str()
    }

    pub(crate) fn qualifies(&self) -> bool {
        let threshold = &self.0["threshold"];
        let measured = &self.0["measured"];
        let count = |v: &Value| v.to_string().parse::<BigUint>().expect("validated count");
        let decisions = count(&threshold["decisions"]);
        decisions > BigUint::ZERO
            && count(&measured["decisions"]) >= decisions
            && measured["agreement_percent"].as_u64() >= threshold["agreement_percent"].as_u64()
            && !self.0["undo_exercised_on"]
                .as_array()
                .expect("validated rehearsal")
                .is_empty()
            && (self.unlock().is_some() || self.grants().next().is_some())
    }

    pub(crate) fn deadline(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let interval = duration_seconds(self.0["checked_every"].as_str()?)?;
        let seconds: i64 = interval.try_into().ok()?;
        after.checked_add_signed(TimeDelta::try_seconds(seconds)?)
    }

    pub(crate) fn assess(&self, observation: &Observation) -> Option<Demotion> {
        let threshold = &self.0["threshold"];
        if observation.wrong_action {
            Some(Demotion::WrongAction)
        } else if observation.failed_undo {
            Some(Demotion::FailedUndo)
        } else if self.0["model"] != observation.model {
            Some(Demotion::ModelChanged)
        } else if self.0["harness"] != observation.harness {
            Some(Demotion::HarnessChanged)
        } else if self.0["settings_digest"] != observation.settings_digest {
            Some(Demotion::SettingsChanged)
        } else if observation.agreement.is_some_and(|sample| {
            let minimum = threshold["agreement_percent"].as_u64().expect("percentage");
            sample.compared == 0
                || u128::from(sample.agreed) * 100
                    < u128::from(sample.compared) * u128::from(minimum)
        }) {
            Some(Demotion::InsufficientAgreement)
        } else {
            None
        }
    }
}
