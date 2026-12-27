//! Count citations and evaluate request strength under §6 and Appendix B.6.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use crate::{
    catalog::{BoundFinding, Catalog, Recheck, SensingChecks},
    estate::snapshot::{ResolvedTarget, Snapshot},
    formats::{Document, FormatError},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Strength {
    Single,
    Corroborated,
    Mechanical,
}

impl Strength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Corroborated => "corroborated",
            Self::Mechanical => "mechanical",
        }
    }
}

/// The findings that count for this pass, including single-strength findings.
/// Later value-exception evaluation can use these same documents.
#[derive(Debug)]
pub struct CountedFindings<'a> {
    findings: BTreeMap<&'a str, BoundFinding<'a>>,
    #[cfg(feature = "l12")]
    pub(super) cited_classes: Option<BTreeSet<&'a str>>,
}

/// Read the validated request's citations against the current catalog after
/// target resolution. The reader supplies the producer identity established at
/// intake and returns `None` for missing or unreadable citations.
pub fn count_findings<'a>(
    catalog: &'a Catalog,
    request: &Document,
    resolved_target: ResolvedTarget<'_>,
    mut read_finding: impl FnMut(&str) -> Option<(&'a Document, &'a str)>,
) -> CountedFindings<'a> {
    let request = request.value();
    let target = request["target"].as_str().expect("validated target");
    let resolved_asset = resolved_target.resolved_asset();
    let citations: BTreeSet<_> = request["findings"]
        .as_array()
        .expect("validated citation list")
        .iter()
        .map(|id| id.as_str().expect("validated finding ID"))
        .collect();
    #[cfg(feature = "l12")]
    let mut cited_classes = (!citations.is_empty()).then(BTreeSet::new);
    let findings = citations
        .into_iter()
        .filter_map(|id| {
            let citation = read_finding(id).and_then(|(document, producer)| {
                let finding = catalog.bind_finding(document, producer).ok()?;
                (document.value()["id"] == id).then_some(finding)
            });
            #[cfg(feature = "l12")]
            match (&mut cited_classes, &citation) {
                (Some(classes), Some(finding)) => {
                    classes.insert(
                        finding.document().value()["class"]
                            .as_str()
                            .expect("validated finding class"),
                    );
                }
                (_, None) => cited_classes = None,
                (None, Some(_)) => {}
            }
            let finding = citation?;
            let stored_id = finding.document().value()["id"]
                .as_str()
                .expect("validated finding ID");
            finding
                .counts_for(target, resolved_asset)
                .then_some((stored_id, finding))
        })
        .collect();
    CountedFindings {
        findings,
        #[cfg(feature = "l12")]
        cited_classes,
    }
}

impl<'a> CountedFindings<'a> {
    #[cfg(feature = "l6")]
    pub(super) fn position(&self) -> crate::later::l6::PositionEvidence {
        crate::later::l6::PositionEvidence::derive(self.findings.values())
    }

    pub fn documents(&self) -> impl Iterator<Item = &'a Document> + '_ {
        self.findings.values().map(BoundFinding::document)
    }

    /// Ask sensing for new answers on each pass. Only a counted finding from
    /// a deterministic producer can request a check.
    pub fn collect_rechecks(&self, sensing: &SensingChecks) -> BTreeMap<String, Recheck> {
        self.findings
            .iter()
            .filter(|(_, finding)| finding.is_deterministic())
            .map(|(&id, finding)| (id.to_owned(), sensing.recheck_counted(finding)))
            .collect()
    }

    /// Derive strength offline from this pass's sensing answers (or replay
    /// inputs). A missing answer has the same effect as `Recheck::NoAnswer`.
    pub fn strength(
        &self,
        snapshot: Option<&Snapshot>,
        now: DateTime<Utc>,
        rechecks: &BTreeMap<String, Recheck>,
    ) -> Strength {
        self.checked_strength(snapshot, now, rechecks)
            .unwrap_or(Strength::Single)
    }

    pub(super) fn checked_strength(
        &self,
        snapshot: Option<&Snapshot>,
        now: DateTime<Utc>,
        rechecks: &BTreeMap<String, Recheck>,
    ) -> Result<Strength, FormatError> {
        if self.findings.iter().any(|(&id, finding)| {
            finding.is_deterministic() && rechecks.get(id) == Some(&Recheck::Holds)
        }) {
            return Ok(Strength::Mechanical);
        }

        let Some(snapshot) = snapshot else {
            return Ok(Strength::Single);
        };
        let mut complete_lineages = Vec::new();
        for document in self.documents() {
            let Some(lineage) = source_lineage(snapshot, document, now)? else {
                continue;
            };
            if complete_lineages
                .iter()
                .any(|other| lineage.is_disjoint(other))
            {
                return Ok(Strength::Corroborated);
            }
            complete_lineages.push(lineage);
        }
        Ok(Strength::Single)
    }
}

/// Include the direct sources, so shared sources and feeding in either
/// direction are both detected by intersecting the closures.
fn source_lineage<'a>(
    snapshot: &'a Snapshot,
    finding: &'a Document,
    now: DateTime<Utc>,
) -> Result<Option<BTreeSet<&'a str>>, FormatError> {
    let mut pending: Vec<_> = finding.value()["sources"]
        .as_array()
        .expect("validated source list")
        .iter()
        .map(|id| id.as_str().expect("validated source ID"))
        .collect();
    let direct: BTreeSet<_> = pending.iter().copied().collect();
    let mut lineage = BTreeSet::new();
    let mut complete = true;
    while let Some(id) = pending.pop() {
        if lineage.insert(id) {
            if snapshot
                .fresh_asset(id, now)
                .map_err(Clone::clone)?
                .is_some_and(|asset| {
                    !direct.contains(id)
                        || asset.attribute("type").and_then(|value| value.as_str())
                            == Some("source")
                })
            {
                pending.extend(snapshot.dependency_ids(id));
            } else {
                complete = false;
            }
        }
    }
    // An empty source list supplies no evidence of independence.
    Ok((complete && !lineage.is_empty()).then_some(lineage))
}
