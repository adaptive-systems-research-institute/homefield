//! Development-only policy translation and decision comparison.

use std::collections::{BTreeMap, BTreeSet};

use homefield::{
    authority::canonical::sha256,
    formats::{Document, Kind, parse_document, parse_document_as},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub struct PolicyInput<'a> {
    pub project: &'a str,
    pub revision: &'a str,
    pub policy_bytes: &'a [u8],
}

pub trait Translator {
    fn translate(&self, input: &PolicyInput<'_>) -> Result<Translation, String>;
}

pub struct Translation {
    pub documents: Vec<MappedDocument>,
    pub gaps: BTreeMap<String, MappingGap>,
}

pub struct MappedDocument {
    document: Document,
    // Keys name emitted documents or rules, such as a defaults lock ID.
    source_rules: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MappingGap {
    Unrepresentable { reason: String },
    Extension { item: String, reason: String },
}

impl MappedDocument {
    /// Check Appendix A shape. Installation still verifies signatures,
    /// replacement continuity and policy semantics against the active state.
    pub fn parse(
        yaml: &str,
        source_rules: BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Self, String> {
        let document = parse_document(yaml).map_err(|error| error.to_string())?;
        if !matches!(
            document.kind(),
            Kind::ActionType
                | Kind::FindingClass
                | Kind::Grant
                | Kind::Defaults
                | Kind::Property
                | Kind::Signers
                | Kind::Restriction
                | Kind::Lift
        ) {
            return Err(format!(
                "{} is not an Appendix A policy document",
                document.kind()
            ));
        }
        if document.value()["signatures"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            return Err(format!("{} has no signatures", document.kind()));
        }
        if source_rules.is_empty()
            || source_rules.iter().any(|(rule, sources)| {
                rule.trim().is_empty()
                    || sources.is_empty()
                    || sources.iter().any(|id| id.trim().is_empty())
            })
        {
            return Err("each emitted rule needs source rule IDs".into());
        }
        Ok(Self {
            document,
            source_rules,
        })
    }

    pub fn document(&self) -> &Document {
        &self.document
    }

    pub fn source_rules(&self) -> &BTreeMap<String, BTreeSet<String>> {
        &self.source_rules
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub request: Value,
    pub scenario: Value,
}

impl Case {
    /// Bind the full case, including context and timing outside ADF's
    /// four-field approval request hash.
    pub fn digest(&self) -> String {
        sha256(&serde_json::to_vec(self).expect("case has only JSON values"))
    }
}

pub struct Corpus {
    digest: String,
    cases: Vec<Case>,
}

impl Corpus {
    pub fn parse(json: &str) -> Result<Self, String> {
        let cases: Vec<Case> = serde_json::from_str(json).map_err(|error| error.to_string())?;
        if cases.is_empty() {
            return Err("empty corpus".into());
        }
        let mut ids = BTreeSet::new();
        for case in &cases {
            if case.id.trim().is_empty() || !ids.insert(&case.id) {
                return Err(format!("empty or duplicate case ID: {:?}", case.id));
            }
            parse_document_as(&case.request.to_string(), Kind::ActionRequest)
                .map_err(|error| format!("{}: {error}", case.id))?;
            if !case.scenario.is_object() {
                return Err(format!("{}: scenario must be an object", case.id));
            }
        }
        Ok(Self {
            digest: sha256(json.as_bytes()),
            cases,
        })
    }

    #[allow(dead_code)]
    pub fn case_digests(&self) -> BTreeMap<String, String> {
        self.cases
            .iter()
            .map(|case| (case.id.clone(), case.digest()))
            .collect()
    }

    pub fn frozen() -> Result<Self, String> {
        Self::parse(include_str!("requests.json"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Refuse,
    Advise,
    Allow {
        lease_seconds: Option<u64>,
        relied_on_approval: bool,
    },
    RequireApproval {
        terms: ApprovalTerms,
        lease_seconds: Option<u64>,
    },
    Unsupported {
        gap: MappingGap,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalTerms {
    pub approvers: BTreeSet<String>,
    pub needed: u32,
    pub deadline_seconds: u64,
    pub separates_requester: bool,
    pub exact_request: bool,
    pub single_use: bool,
    pub policy_recheck: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provenance {
    Fixture,
    HomefieldEvaluation,
    QualifiedRange { observation: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRow {
    pub request_id: String,
    pub case_digest: String,
    pub outcome: Outcome,
    pub matched_rules: BTreeSet<String>,
    pub explanation: String,
}

pub struct Decisions {
    pub provenance: Provenance,
    pub policy_digest: String,
    pub rows: Vec<DecisionRow>,
}

pub trait DecisionSource {
    fn evaluate(&self, cases: &[Case]) -> Result<Decisions, String>;
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Comparison {
    Match,
    Difference,
    Unsupported,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    request_id: String,
    case_digest: String,
    original: DecisionRow,
    translated: DecisionRow,
    comparison: Comparison,
    explanation: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    schema_version: u32,
    project: String,
    project_revision: String,
    corpus_digest: String,
    original_policy_digest: String,
    translated_policy_digest: String,
    original_source: Provenance,
    translated_source: Provenance,
    rows: Vec<Pair>,
}

impl Report {
    #[allow(dead_code)]
    pub fn validate_pairing(&self) -> Result<(), String> {
        validate_source(&self.original_source, &self.original_policy_digest)?;
        validate_source(&self.translated_source, &self.translated_policy_digest)?;
        let mut has_native_decision = false;
        for row in &self.rows {
            validate_row(&row.original, "original")?;
            validate_row(&row.translated, "translated")?;
            let original_supported = !matches!(row.original.outcome, Outcome::Unsupported { .. });
            has_native_decision |= original_supported;
            let expected = if !original_supported
                || matches!(row.translated.outcome, Outcome::Unsupported { .. })
            {
                Comparison::Unsupported
            } else if row.original.outcome == row.translated.outcome {
                Comparison::Match
            } else {
                Comparison::Difference
            };
            if row.comparison != expected || row.explanation.trim().is_empty() {
                return Err(format!(
                    "{}: invalid or unexplained comparison",
                    row.request_id
                ));
            }
        }
        if !has_native_decision {
            return Err("comparison contains no native decisions".into());
        }
        Ok(())
    }

    /// Check source types before allowing TASK-035 to verify its bound range
    /// observation against trusted admission and capture records.
    pub fn require_native(
        &self,
        verify_observation: impl FnOnce(&str, &Self) -> Result<(), String>,
    ) -> Result<(), String> {
        match (&self.original_source, &self.translated_source) {
            (Provenance::QualifiedRange { observation }, Provenance::HomefieldEvaluation) => {
                verify_observation(observation, self)
            }
            _ => Err("native comparison requires qualified range and Homefield evidence".into()),
        }
    }
}

pub fn compare(
    input: &PolicyInput<'_>,
    corpus: &Corpus,
    original: &impl DecisionSource,
    translated: &impl DecisionSource,
    explanations: &BTreeMap<String, String>,
) -> Result<Report, String> {
    if input.project.trim().is_empty()
        || input.revision.trim().is_empty()
        || input.policy_bytes.is_empty()
    {
        return Err("a pinned project, revision and policy input are required".into());
    }
    let original = original.evaluate(&corpus.cases)?;
    let translated = translated.evaluate(&corpus.cases)?;
    if original.policy_digest != sha256(input.policy_bytes) {
        return Err("original digest does not identify the pinned policy input".into());
    }
    let mut left = index_rows(original.rows, &corpus.cases, "original")?;
    let mut right = index_rows(translated.rows, &corpus.cases, "translated")?;
    validate_source(&original.provenance, &original.policy_digest)?;
    validate_source(&translated.provenance, &translated.policy_digest)?;
    let mut explanations = explanations.clone();
    let mut rows = Vec::new();
    for case in &corpus.cases {
        let original = left.remove(&case.id).expect("validated coverage");
        let translated = right.remove(&case.id).expect("validated coverage");
        let supplied = explanations
            .remove(&case.id)
            .filter(|reason| !reason.trim().is_empty());
        let (comparison, explanation) = if matches!(original.outcome, Outcome::Unsupported { .. })
            || matches!(translated.outcome, Outcome::Unsupported { .. })
        {
            (
                Comparison::Unsupported,
                supplied.unwrap_or_else(|| "A source records a mapping gap.".into()),
            )
        } else if original.outcome == translated.outcome {
            if supplied.is_some() {
                return Err(format!(
                    "{}: difference explanation supplied for a match",
                    case.id
                ));
            }
            (
                Comparison::Match,
                "Normalized outcomes and approval terms agree.".into(),
            )
        } else {
            let explanation =
                supplied.ok_or_else(|| format!("{}: unexplained difference", case.id))?;
            (Comparison::Difference, explanation)
        };
        rows.push(Pair {
            request_id: case.id.clone(),
            case_digest: case.digest(),
            original,
            translated,
            comparison,
            explanation,
        });
    }
    if !explanations.is_empty() {
        return Err(format!(
            "explanations include unknown request IDs: {:?}",
            explanations.keys()
        ));
    }
    Ok(Report {
        schema_version: 1,
        project: input.project.into(),
        project_revision: input.revision.into(),
        corpus_digest: corpus.digest.clone(),
        original_policy_digest: original.policy_digest,
        translated_policy_digest: translated.policy_digest,
        original_source: original.provenance,
        translated_source: translated.provenance,
        rows,
    })
}

fn validate_source(source: &Provenance, digest: &str) -> Result<(), String> {
    if !digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err("invalid policy digest".into());
    }
    if matches!(source, Provenance::QualifiedRange { observation } if observation.trim().is_empty())
    {
        return Err("qualified range evidence requires an observation reference".into());
    }
    Ok(())
}

fn index_rows(
    rows: Vec<DecisionRow>,
    cases: &[Case],
    side: &str,
) -> Result<BTreeMap<String, DecisionRow>, String> {
    let mut indexed = BTreeMap::new();
    for row in rows {
        let id = row.request_id.clone();
        if indexed.insert(id.clone(), row).is_some() {
            return Err(format!("{side}: duplicate decision for {id}"));
        }
    }
    for case in cases {
        let row = indexed
            .get(&case.id)
            .ok_or_else(|| format!("{side}: missing decision for {}", case.id))?;
        if row.case_digest != case.digest() {
            return Err(format!("{side}: case digest differs for {}", case.id));
        }
        validate_row(row, side)?;
    }
    if indexed.len() != cases.len() {
        return Err(format!("{side}: unexpected request IDs"));
    }
    Ok(indexed)
}

fn validate_row(row: &DecisionRow, side: &str) -> Result<(), String> {
    if row.explanation.trim().is_empty() || row.matched_rules.iter().any(|id| id.trim().is_empty())
    {
        return Err(format!(
            "{side}: incomplete decision trace for {}",
            row.request_id
        ));
    }
    match &row.outcome {
        Outcome::RequireApproval { terms, .. }
            if terms.needed == 0
                || terms.needed as usize > terms.approvers.len()
                || terms.deadline_seconds == 0
                || terms.approvers.iter().any(|id| id.trim().is_empty()) =>
        {
            return Err(format!(
                "{side}: invalid approval terms for {}",
                row.request_id
            ));
        }
        Outcome::Allow {
            lease_seconds: Some(0),
            ..
        }
        | Outcome::RequireApproval {
            lease_seconds: Some(0),
            ..
        } => {
            return Err(format!("{side}: zero lease for {}", row.request_id));
        }
        Outcome::Unsupported {
            gap: MappingGap::Unrepresentable { reason },
        }
        | Outcome::Unsupported {
            gap: MappingGap::Extension { reason, .. },
        } if reason.trim().is_empty() => {
            return Err(format!(
                "{side}: missing mapping gap reason for {}",
                row.request_id
            ));
        }
        Outcome::Unsupported {
            gap: MappingGap::Extension { item, .. },
        } if item.trim().is_empty() => {
            return Err(format!(
                "{side}: missing extension identifier for {}",
                row.request_id
            ));
        }
        _ => {}
    }
    Ok(())
}
