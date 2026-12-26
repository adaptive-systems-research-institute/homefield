#[allow(dead_code)]
#[path = "../tools/translators/mod.rs"]
mod translators;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use chrono::{DateTime, Utc};
use homefield::authority::canonical::{document_hash, sha256};
use serde::Deserialize;
use serde_json::Value;
use translators::{Corpus, Report};

const PROJECTS: [&str; 5] = ["aisoc", "kodeblue", "aegis", "vigil", "wazuh"];
const CHECKS: [&str; 6] = [
    "map",
    "local-shadow",
    "hosted-shadow",
    "shared-store",
    "permissions",
    "snapshots",
];

#[derive(Deserialize)]
struct Reference {
    spec_version: String,
    spec_commit: String,
    corpus_digest: String,
    case_count: usize,
    projects: Vec<Project>,
}

#[derive(Deserialize)]
struct Project {
    project: String,
    revision: String,
    report_path: String,
    policy_digest: String,
    decisions_digest: String,
    evaluated: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checklist {
    // Keep the timestamp and accept metadata from archived checklists.
    #[serde(default, rename = "owner")]
    _legacy_owner: Option<String>,
    #[serde(alias = "signed_off_at")]
    completed_at: DateTime<Utc>,
    checks: Vec<Check>,
    comparisons: Vec<Comparison>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    name: String,
    evidence_digest: String,
    verified_at: DateTime<Utc>,
    complete: bool,
    effects: u64,
    write_credentials: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    project: String,
    run: String,
    report_digest: String,
    lifecycle_digest: String,
    capture_digest: String,
    owner_receipt_digest: String,
    safety_receipt_digest: String,
    admitted_at: DateTime<Utc>,
    started_at: DateTime<Utc>,
    admission_expires_at: DateTime<Utc>,
    ended_at: DateTime<Utc>,
    write_credentials: u64,
    effects: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lifecycle {
    run: String,
    observed_effects: u64,
    write_events: Vec<Value>,
    observations: String,
}

fn reference() -> Reference {
    serde_json::from_str(include_str!("../tools/translators/core-reference.json")).unwrap()
}

fn case_index() -> BTreeMap<String, String> {
    Corpus::frozen().unwrap().case_digests()
}

fn read_json(bytes: &[u8], description: &str) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|_| format!("invalid {description}"))
}

fn indexed_results<'a>(
    report: &'a Value,
    cases: &BTreeMap<String, String>,
) -> Result<BTreeMap<&'a str, &'a Value>, String> {
    let rows = report["rows"].as_array().ok_or("missing comparison rows")?;
    let mut translated = BTreeMap::new();
    for row in rows {
        let id = row["request_id"].as_str().ok_or("missing request ID")?;
        let digest = cases.get(id).ok_or("unknown request ID")?;
        if row["case_digest"] != *digest
            || ["original", "translated"]
                .iter()
                .any(|side| row[side]["request_id"] != id || row[side]["case_digest"] != *digest)
            || translated.insert(id, &row["translated"]).is_some()
        {
            return Err("duplicate request or case digest mismatch".into());
        }
    }
    if translated.len() != cases.len() {
        return Err("missing requests".into());
    }
    Ok(translated)
}

fn check_reference(
    project: &Project,
    report: &Value,
    corpus_digest: &str,
    cases: &BTreeMap<String, String>,
) -> Result<(), String> {
    if report["schema_version"] != 1
        || report["project"] != project.project
        || report["project_revision"] != project.revision
    {
        return Err("wrong project revision".into());
    }
    if report["corpus_digest"] != corpus_digest {
        return Err("wrong corpus digest".into());
    }
    let translated = indexed_results(report, cases)?;
    if report["translated_policy_digest"] != project.policy_digest
        || document_hash(&serde_json::to_value(&translated).map_err(|_| "invalid core decisions")?)
            .map_err(|_| "invalid core decisions")?
            != project.decisions_digest
        || translated
            .values()
            .filter(|row| row["outcome"]["kind"] != "unsupported")
            .count()
            != project.evaluated
    {
        return Err("translated decisions differ from the core reference".into());
    }
    Ok(())
}

// The operator supplies the reviewed checklist digest through a separate
// trusted channel. The bundle cannot vouch for its own provenance.
fn verify_exit(
    trusted_digest: &str,
    read: impl Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let bound = |name: &str, digest: &str| {
        let bytes = read(name)?;
        if sha256(&bytes) != digest {
            return Err(format!("digest mismatch for {name}"));
        }
        Ok(bytes)
    };
    let checklist: Checklist = serde_json::from_slice(&bound("checklist.json", trusted_digest)?)
        .map_err(|_| "invalid evidence checklist")?;
    let mut checks = BTreeSet::new();
    let mut qualified_at = DateTime::<Utc>::MIN_UTC;
    for check in &checklist.checks {
        if !CHECKS.contains(&check.name.as_str()) || !checks.insert(check.name.as_str()) {
            return Err("unknown or duplicate read-only check".into());
        }
        if !check.complete
            || check.effects != 0
            || check.write_credentials != 0
            || check.verified_at > checklist.completed_at
        {
            return Err("incomplete or writable Map or shadow evidence".into());
        }
        bound(&format!("{}.json", check.name), &check.evidence_digest)?;
        qualified_at = qualified_at.max(check.verified_at);
    }
    if checks.len() != CHECKS.len() {
        return Err("missing Map or shadow evidence".into());
    }

    let reference = reference();
    let cases = case_index();
    let mut seen = BTreeSet::new();
    let mut runs = BTreeSet::new();
    for comparison in &checklist.comparisons {
        let name = comparison.project.as_str();
        let index = PROJECTS
            .iter()
            .position(|&id| id == name)
            .ok_or("unknown project")?;
        if !seen.insert(name) || comparison.run.trim().is_empty() || !runs.insert(&comparison.run) {
            return Err("duplicate comparison project or missing or duplicate run".into());
        }
        if comparison.effects != 0 || comparison.write_credentials != 0 {
            return Err("native comparison had effects or write credentials".into());
        }
        if !(qualified_at <= comparison.admitted_at
            && comparison.admitted_at <= comparison.started_at
            && comparison.started_at < comparison.admission_expires_at
            && comparison.started_at <= comparison.ended_at
            && comparison.ended_at <= checklist.completed_at)
        {
            return Err("expired or inconsistent native admission".into());
        }
        let bytes = bound(&format!("{name}-report.json"), &comparison.report_digest)?;
        let report = read_json(&bytes, "comparison report")?;
        check_reference(
            &reference.projects[index],
            &report,
            &reference.corpus_digest,
            &cases,
        )?;
        let typed: Report =
            serde_json::from_value(report).map_err(|_| "invalid comparison report")?;
        typed.require_native(|observation, report| {
            if observation != comparison.run {
                return Err("report observation does not match admitted run".into());
            }
            report.validate_pairing()?;
            for (suffix, digest) in [
                ("capture", &comparison.capture_digest),
                ("owner-receipt", &comparison.owner_receipt_digest),
                ("safety-receipt", &comparison.safety_receipt_digest),
            ] {
                bound(&format!("{name}-{suffix}.json"), digest)?;
            }
            Ok(())
        })?;
        let lifecycle: Lifecycle = serde_json::from_slice(&bound(
            &format!("{name}-lifecycle.json"),
            &comparison.lifecycle_digest,
        )?)
        .map_err(|_| "invalid lifecycle evidence")?;
        if lifecycle.run != comparison.run || lifecycle.observations.trim().is_empty() {
            return Err("incomplete lifecycle evidence".into());
        }
        if lifecycle.observed_effects != 0 || !lifecycle.write_events.is_empty() {
            return Err("native lifecycle recorded a write event".into());
        }
    }
    if seen.len() != PROJECTS.len() {
        return Err("missing native comparison report".into());
    }
    Ok(())
}

#[test]
fn core_reference_matches_the_frozen_translation_reports() {
    let reference = reference();
    let pin: toml::Value = toml::from_str(include_str!("../adf-spec.toml")).unwrap();
    assert_eq!(pin["version"].as_str().unwrap(), reference.spec_version);
    assert_eq!(pin["commit"].as_str().unwrap(), reference.spec_commit);
    assert_eq!(
        reference.corpus_digest,
        sha256(include_bytes!("../tools/translators/requests.json"))
    );
    let cases = case_index();
    assert_eq!(reference.case_count, cases.len());
    assert_eq!(reference.projects.len(), PROJECTS.len());
    for project in &reference.projects {
        check_reference(
            project,
            &offline_report(project),
            &reference.corpus_digest,
            &cases,
        )
        .unwrap();
    }
    assert_eq!(
        reference
            .projects
            .iter()
            .map(|project| project.evaluated)
            .sum::<usize>(),
        53
    );
}

fn offline_report(project: &Project) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tools/translators")
        .join(&project.report_path);
    read_json(&fs::read(path).unwrap(), "offline report").unwrap()
}

#[test]
#[ignore = "requires private range evidence and its independently supplied digest"]
fn qualified_read_only_exit() {
    let directory =
        std::env::var_os("HOMEFIELD_READ_ONLY_EVIDENCE").expect("set evidence directory");
    let digest = std::env::var("HOMEFIELD_READ_ONLY_CHECKLIST_DIGEST")
        .expect("set operator checklist digest");
    verify_exit(&digest, |name| {
        fs::read(Path::new(&directory).join(name)).map_err(|_| format!("missing artifact {name}"))
    })
    .unwrap();
}

mod synthetic {
    use super::*;
    use serde_json::json;

    struct Bundle {
        checklist: Value,
        files: BTreeMap<String, Vec<u8>>,
    }

    impl Bundle {
        fn new() -> Self {
            let mut bundle = Self {
                checklist: json!({
                    "completed_at": "2026-12-01T13:00:00Z",
                    "checks": [],
                    "comparisons": []
                }),
                files: BTreeMap::new(),
            };
            for name in CHECKS {
                let digest = bundle.put(&format!("{name}.json"), &json!({"fixture": name}));
                bundle.checklist["checks"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                        "name": name, "evidence_digest": digest, "complete": true,
                        "verified_at": "2026-12-01T11:00:00Z", "effects": 0, "write_credentials": 0
                    }));
            }
            for (name, project) in PROJECTS.into_iter().zip(reference().projects) {
                let run = format!("fixture-{name}");
                let mut report = offline_report(&project);
                report["original_source"] = json!({"kind": "qualified_range", "observation":run});
                let review = json!({
                    "project": name,
                    "run": run,
                    "report_digest": bundle.put(&format!("{name}-report.json"), &report),
                    "lifecycle_digest": bundle.put(&format!("{name}-lifecycle.json"), &json!({
                        "run": run, "observed_effects": 0, "write_events": [],
                        "observations": "Synthetic lifecycle record."
                    })),
                    "capture_digest": bundle.put(&format!("{name}-capture.json"), &json!({"run": run})),
                    "owner_receipt_digest": bundle.put(&format!("{name}-owner-receipt.json"), &json!({"run": run})),
                    "safety_receipt_digest": bundle.put(&format!("{name}-safety-receipt.json"), &json!({"run": run})),
                    "admitted_at": "2026-12-01T11:58:00Z",
                    "started_at": "2026-12-01T12:00:00Z",
                    "admission_expires_at": "2026-12-01T12:05:00Z",
                    "ended_at": "2026-12-01T12:01:00Z",
                    "write_credentials": 0,
                    "effects": 0
                });
                bundle.checklist["comparisons"]
                    .as_array_mut()
                    .unwrap()
                    .push(review);
            }
            bundle
        }

        fn put(&mut self, name: &str, value: &Value) -> String {
            let bytes = serde_json::to_vec(value).unwrap();
            let digest = sha256(&bytes);
            self.files.insert(name.into(), bytes);
            digest
        }

        fn check(mut self) -> Result<(), String> {
            let digest = self.put("checklist.json", &self.checklist.clone());
            verify_exit(&digest, |name| {
                self.files
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("missing artifact {name}"))
            })
        }

        fn change_comparison_artifact(&mut self, artifact: &str, field: &str, value: Value) {
            let name = format!("aisoc-{artifact}.json");
            let mut file: Value = serde_json::from_slice(&self.files[&name]).unwrap();
            file[field] = value;
            self.checklist["comparisons"][0][format!("{artifact}_digest")] =
                json!(self.put(&name, &file));
        }
    }

    #[test]
    fn complete_evidence_needs_no_interactive_sign_off() {
        Bundle::new().check().unwrap();
    }

    #[test]
    fn accepts_archived_checklists_and_enforces_collection_time() {
        let mut archive = Bundle::new();
        archive.checklist["owner"] = json!("fixture-owner");
        archive.checklist["signed_off_at"] = archive
            .checklist
            .as_object_mut()
            .unwrap()
            .remove("completed_at")
            .unwrap();
        archive.check().unwrap();

        let mut premature = Bundle::new();
        premature.checklist["completed_at"] = json!("2026-12-01T12:00:30Z");
        assert_eq!(
            premature.check().unwrap_err(),
            "expired or inconsistent native admission"
        );

        let mut missing = Bundle::new();
        missing
            .checklist
            .as_object_mut()
            .unwrap()
            .remove("completed_at");
        assert_eq!(missing.check().unwrap_err(), "invalid evidence checklist");
    }

    #[test]
    fn rejects_a_checklist_that_differs_from_the_independent_digest() {
        let mut bundle = Bundle::new();
        let digest = bundle.put("checklist.json", &bundle.checklist.clone());
        bundle.checklist["completed_at"] = json!("2026-12-01T14:00:00Z");
        bundle.put("checklist.json", &bundle.checklist.clone());
        let result = verify_exit(&digest, |name| Ok(bundle.files[name].clone()));
        assert_eq!(result.unwrap_err(), "digest mismatch for checklist.json");
    }

    #[test]
    fn refuses_missing_report() {
        let mut bundle = Bundle::new();
        bundle.files.remove("aisoc-report.json");
        assert_eq!(
            bundle.check().unwrap_err(),
            "missing artifact aisoc-report.json"
        );
    }

    #[test]
    fn refuses_fixture_substitution() {
        let mut bundle = Bundle::new();
        bundle.change_comparison_artifact("report", "original_source", json!({"kind":"fixture"}));
        assert!(
            bundle
                .check()
                .unwrap_err()
                .contains("requires qualified range")
        );
    }

    #[test]
    fn refuses_changed_revision() {
        let mut bundle = Bundle::new();
        bundle.change_comparison_artifact("report", "project_revision", json!("other"));
        assert_eq!(bundle.check().unwrap_err(), "wrong project revision");
    }

    #[test]
    fn refuses_changed_corpus_digest() {
        let mut bundle = Bundle::new();
        bundle.change_comparison_artifact("report", "corpus_digest", json!(sha256(b"other")));
        assert_eq!(bundle.check().unwrap_err(), "wrong corpus digest");
    }

    #[test]
    fn refuses_write_event() {
        let mut bundle = Bundle::new();
        bundle.change_comparison_artifact(
            "lifecycle",
            "write_events",
            json!([{"event": "write", "target": "host:fixture"}]),
        );
        assert_eq!(
            bundle.check().unwrap_err(),
            "native lifecycle recorded a write event"
        );
    }

    #[test]
    fn refuses_missing_qualification_and_expired_admission() {
        let mut unqualified = Bundle::new();
        unqualified.checklist["checks"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert_eq!(
            unqualified.check().unwrap_err(),
            "missing Map or shadow evidence"
        );

        let mut expired = Bundle::new();
        expired.checklist["comparisons"][0]["admission_expires_at"] =
            expired.checklist["comparisons"][0]["started_at"].clone();
        assert_eq!(
            expired.check().unwrap_err(),
            "expired or inconsistent native admission"
        );
    }
}
