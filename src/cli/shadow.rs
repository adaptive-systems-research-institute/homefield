use std::{collections::BTreeMap, fs, path::Path};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    authority::{
        canonical::{document_hash, sha256},
        store::AuthorityStore,
    },
    formats::{Document, decode_signing_draft},
    gate::{
        decide::{RequestInput, RuntimeSnapshot},
        facts::FactSchema,
    },
    ledger::{Attribution, GateRequest},
    properties::{self, Gap, first_estate},
    shadow::{Candidate, Evaluation, StageInput, StageReport},
};

use super::{
    CliResult,
    install::{INVENTORY_SOURCE, Installation, OWNER, initial_proposals},
    invalid,
    owner::{now, print_json},
    read_input,
};

const FIRST_RUN_DRAFTS: &str = "First run evaluated installation drafts ";

fn policy_activated(record: &Document) -> bool {
    record.value()["event"] == "activated" && record.value()["document"]["kind"] != "signers"
}

fn evaluated_drafts(authority: &AuthorityStore) -> Option<Vec<String>> {
    authority
        .records()
        .iter()
        .take_while(|record| !policy_activated(record))
        .filter(|record| {
            record.value()["event"] == "decided" && record.value()["document"]["shadow"] == true
        })
        .filter_map(|record| record.value()["document"]["reasons"].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .find_map(|reason| reason.strip_prefix(FIRST_RUN_DRAFTS))
        .and_then(|hashes| serde_json::from_str(hashes).ok())
}

pub(super) fn observed_installation_draft(
    authority: &AuthorityStore,
    document: &Document,
) -> CliResult<bool> {
    let hash = document_hash(document.value())?;
    Ok(document.value()["replaces"].is_null()
        && evaluated_drafts(authority).is_some_and(|drafts| drafts.contains(&hash)))
}

pub(super) fn first_run(
    installation: &Installation<'_>,
    authority: &mut AuthorityStore,
    schema: &FactSchema,
    now: DateTime<Utc>,
) -> CliResult<()> {
    if authority.records().iter().any(policy_activated) || evaluated_drafts(authority).is_some() {
        return Ok(());
    }
    let estate = installation.estate()?;
    let snapshot = match estate.snapshot_at(now) {
        Ok(Some((_, snapshot))) => Ok(snapshot),
        Ok(None) => Err(Gap::InventoryMissing),
        Err(_) => Err(Gap::InventoryUnreadable),
    };
    let proposals = installation.proposals(authority)?;
    let proposals: Vec<_> = proposals.iter().collect();
    let policy = authority
        .compile_shadow(schema, now, &proposals)
        .map_err(|error| invalid(error.reason()))?;
    let target = snapshot
        .iter()
        .flat_map(|snapshot| snapshot.routine_assets(now))
        .find(|asset| asset.id().starts_with("service:") && asset.is_fresh())
        .map_or("service:first-run", |asset| asset.id());
    properties::preview(policy.catalog(), schema, &snapshot, INVENTORY_SOURCE, now)?;
    #[allow(unused_mut)]
    let mut initial = initial_proposals()?;
    #[cfg(target_os = "linux")]
    initial.extend(crate::defend::proposals()?);
    let mut observed_drafts = proposals
        .iter()
        .filter(|proposal| {
            initial.iter().any(|document| {
                document.kind() == proposal.kind()
                    && document.value()["id"] == proposal.value()["id"]
            })
        })
        .map(|proposal| document_hash(proposal.value()))
        .collect::<Result<Vec<_>, _>>()?;
    observed_drafts.sort_unstable();
    let provenance = format!(
        "{FIRST_RUN_DRAFTS}{}",
        serde_json::to_string(&observed_drafts)?
    );
    let request = json!({
        "kind": "action_request", "spec": "adf/0.1", "action_type": "inspect_service",
        "target": target, "arguments": {}, "findings": [], "requested_by": OWNER,
        "requested": now.to_rfc3339_opts(SecondsFormat::Secs, true),
    });
    let settings = sha256(b"homefield first-run inventory inspection");
    Evaluation::default().decide(
        authority,
        GateRequest {
            now,
            policy: Ok(&policy),
            request: RequestInput::Decoded(&request),
            runtime: RuntimeSnapshot {
                pause: Some(false),
                hourly_count: None,
                ledger_writable: true,
                rechecks: &BTreeMap::new(),
            },
            asking: None,
        },
        &Attribution {
            agent: "agent:local-owner-cli",
            model: "none",
            harness: concat!("homefield ", env!("CARGO_PKG_VERSION")),
            settings_digest: &settings,
            tokens: 0,
            seconds: 0,
        },
        || Ok(snapshot.as_ref().ok()),
        |_| None,
        Some(&provenance),
    )?;
    Ok(())
}

pub(super) fn record(root: &Path, plan: &Path) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let plan: StageInput = load(plan)?;
    let now = now();
    let (observed, snapshot) = installation
        .estate()?
        .snapshot_at(now)?
        .ok_or_else(|| invalid("no current inventory export"))?;
    #[cfg(not(unix))]
    if plan.uses_shadow_findings() {
        return Err(invalid("the shadow findings inbox requires local MCP support").into());
    }
    #[cfg(unix)]
    let findings =
        match crate::mcp::findings::Findings::view(root, plan.uses_shadow_findings()).list() {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
    let read_finding = |id: &str| {
        #[cfg(unix)]
        return findings
            .iter()
            .find(|entry| entry.document.value()["id"] == id)
            .map(|entry| (&entry.document, entry.producer.as_str()));
        #[cfg(not(unix))]
        {
            let _ = id;
            None
        }
    };
    let report = plan.record(
        &mut authority,
        &first_estate::fact_schema()?,
        now,
        observed,
        &snapshot,
        read_finding,
    )?;
    print_json(&serde_json::to_value(report)?);
    Ok(())
}

pub(super) fn compare(root: &Path, report: &Path) -> CliResult<()> {
    let authority = Installation::read(root)?.open_store()?;
    let report: StageReport = load(report)?;
    print_json(&report.comparison(&authority)?);
    Ok(())
}

pub(super) fn verify(root: &Path, artifact: &Path, harness: &Path, report: &Path) -> CliResult<()> {
    let authority = Installation::read(root)?.open_store()?;
    let report: StageReport = load(report)?;
    report.require(
        &authority,
        now(),
        &Candidate::artifact(&fs::read(artifact)?),
        Some(&load(harness)?),
    )?;
    print_json(&report.comparison(&authority)?);
    Ok(())
}

pub(super) fn load<T: DeserializeOwned>(path: &Path) -> CliResult<T> {
    let value: Value = decode_signing_draft(&read_input(path)?)?;
    Ok(serde_json::from_value(value)?)
}
