use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use super::{Catalog, admits_subject, invalid};
use crate::formats::{Document, FormatError, Kind};

impl Catalog {
    /// Validate a submission against its class and the identity established by
    /// the receiving interface. The authenticated identity comes from the caller's
    /// session, independently of the document's `produced_by` claim.
    pub fn bind_finding<'a>(
        &'a self,
        finding: &'a Document,
        authenticated_producer: &str,
    ) -> Result<BoundFinding<'a>, FormatError> {
        let error = |field, message| invalid(Kind::Finding, field, message);
        if finding.kind() != Kind::Finding {
            return Err(error("/kind", "expected a finding"));
        }
        let value = finding.value();
        let class = value["class"].as_str().expect("validated class ID");
        let class = self
            .classes
            .get(class)
            .ok_or_else(|| error("/class", "unknown finding class"))?;
        let subject = value["subject"].as_str().expect("validated subject");
        let (prefix, _) = subject.split_once(':').expect("validated typed identifier");
        if !admits_subject(class, prefix) {
            return Err(error(
                "/subject",
                "subject prefix is outside the finding class",
            ));
        }
        if value["produced_by"] != authenticated_producer {
            return Err(error(
                "/produced_by",
                "does not match the authenticated producer",
            ));
        }
        let producer = class.value()["producers"]
            .as_array()
            .expect("validated producer declarations")
            .iter()
            .find(|entry| entry["id"] == authenticated_producer)
            .ok_or_else(|| error("/produced_by", "producer is outside the finding class"))?;
        Ok(BoundFinding {
            finding,
            subject,
            deterministic: producer["deterministic"] == true,
            #[cfg(feature = "l6")]
            class,
        })
    }
}

/// A finding matched to an authenticated producer under the current catalog.
#[derive(Debug)]
pub struct BoundFinding<'a> {
    finding: &'a Document,
    subject: &'a str,
    deterministic: bool,
    #[cfg(feature = "l6")]
    class: &'a Document,
}

impl<'a> BoundFinding<'a> {
    pub fn document(&self) -> &'a Document {
        self.finding
    }

    #[cfg(feature = "l6")]
    pub(crate) fn class(&self) -> &'a Document {
        self.class
    }

    /// The gate passes the request target and the ID it resolved in the estate.
    pub fn counts_for(&self, target: &str, resolved_asset: Option<&str>) -> bool {
        !self.subject.starts_with("property:")
            && (self.subject == target || Some(self.subject) == resolved_asset)
    }

    pub(crate) fn is_deterministic(&self) -> bool {
        self.deterministic
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recheck {
    Holds,
    Fails,
    NoAnswer,
}

type ModelFreeCheck = Box<dyn Fn(&Document) -> Recheck + Send + Sync>;

/// Model-free sensing code registered by trusted runtime setup. The signed
/// class declares eligibility, while this registry supplies the actual checks.
#[derive(Default)]
pub struct SensingChecks {
    checks: BTreeMap<String, BTreeMap<String, ModelFreeCheck>>,
    observed_at: Option<DateTime<Utc>>,
}

impl SensingChecks {
    pub(crate) fn for_observation(at: DateTime<Utc>) -> Self {
        Self {
            observed_at: Some(at),
            ..Self::default()
        }
    }

    pub(crate) fn is_current(&self, at: DateTime<Utc>) -> bool {
        self.observed_at.is_none_or(|observed| observed == at)
    }

    pub fn register(
        &mut self,
        class: &str,
        producer: &str,
        check: impl Fn(&str) -> Recheck + Send + Sync + 'static,
    ) {
        self.register_finding(class, producer, move |finding| {
            check(
                finding.value()["subject"]
                    .as_str()
                    .expect("validated subject"),
            )
        });
    }

    pub(crate) fn register_finding(
        &mut self,
        class: &str,
        producer: &str,
        check: impl Fn(&Document) -> Recheck + Send + Sync + 'static,
    ) {
        self.checks
            .entry(class.into())
            .or_default()
            .insert(producer.into(), Box::new(check));
    }

    /// Run the check afresh for the subject of a finding that counts for this
    /// request. Only `Holds` supplies evidence for mechanical strength.
    pub fn recheck(
        &self,
        finding: &BoundFinding<'_>,
        target: &str,
        resolved_asset: Option<&str>,
    ) -> Recheck {
        if !finding.counts_for(target, resolved_asset) {
            return Recheck::NoAnswer;
        }
        self.recheck_counted(finding)
    }

    pub(crate) fn recheck_counted(&self, finding: &BoundFinding<'_>) -> Recheck {
        if !finding.is_deterministic() {
            return Recheck::NoAnswer;
        }
        let value = finding.finding.value();
        let class = value["class"].as_str().expect("validated class ID");
        let producer = value["produced_by"]
            .as_str()
            .expect("validated producer ID");
        self.checks
            .get(class)
            .and_then(|producers| producers.get(producer))
            .map_or(Recheck::NoAnswer, |check| check(finding.document()))
    }
}
