use std::collections::{BTreeMap, BTreeSet};

use crate::input::*;

fn require(condition: bool, error: &'static str) -> Result<(), String> {
    if condition { Ok(()) } else { Err(error.into()) }
}

fn reference(value: &str) -> bool {
    (1..=96).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub fn catalog(catalog: &Catalog) -> Result<(), String> {
    require(catalog.schema_version == 1, "unsupported catalog schema")?;
    require(!catalog.behaviors.is_empty(), "empty catalog")?;
    let mut ids = BTreeSet::new();
    for entry in &catalog.behaviors {
        require(
            reference(&entry.id) && ids.insert(&entry.id),
            "invalid or duplicate behavior ID",
        )?;
        require(
            !entry.definition.trim().is_empty() && !entry.limits.trim().is_empty(),
            "behavior requires a definition and limits",
        )?;
        require(
            entry.rule.within_ms > 0 && entry.rule.first != entry.rule.then,
            "rule requires distinct event kinds and a positive time bound",
        )?;
    }
    Ok(())
}

pub fn bundle(catalog: &Catalog, bundle: &Bundle) -> Result<(), String> {
    require(bundle.schema_version == 1, "unsupported bundle schema")?;
    require(!bundle.runs.is_empty(), "empty bundle")?;
    let behavior_ids: BTreeSet<_> = catalog.behaviors.iter().map(|entry| &entry.id).collect();
    let mut ids = BTreeSet::new();
    let mut pairs = BTreeMap::new();
    for run in &bundle.runs {
        require(
            reference(&run.id) && ids.insert(&run.id),
            "invalid or duplicate run ID",
        )?;
        validate_run(run, &behavior_ids)?;
        match (run.arm, run.pair.as_ref()) {
            (Arm::Unlabeled, None) => {}
            (Arm::Observed | Arm::LegitimateTwin, Some(pair)) if reference(pair) => {
                require(
                    pairs.insert((pair, run.arm), &run.cohort).is_none(),
                    "pair contains duplicate arms",
                )?;
            }
            _ => return Err("labeled runs require a pair ID and unlabeled runs omit it".into()),
        }
    }
    for ((pair, arm), cohort) in &pairs {
        if *arm == Arm::LegitimateTwin {
            require(
                pairs.get(&(*pair, Arm::Observed)) == Some(cohort),
                "legitimate twin requires an observed run with matching cohort",
            )?;
        }
    }
    Ok(())
}

fn validate_run(run: &Run, behavior_ids: &BTreeSet<&String>) -> Result<(), String> {
    let cohort = &run.cohort;
    require(
        [
            &cohort.project,
            &cohort.version,
            &cohort.model,
            &cohort.setting,
            &run.clock,
        ]
        .into_iter()
        .all(|value| reference(value)),
        "invalid cohort or clock reference",
    )?;
    require(run.start_ms < run.end_ms, "invalid run interval")?;
    let mut covered = BTreeSet::new();
    let mut artifacts = BTreeSet::new();
    for stream in &run.coverage {
        require(
            covered.insert(stream.source)
                && reference(&stream.artifact)
                && artifacts.insert(&stream.artifact),
            "invalid or duplicate source coverage",
        )?;
        require(
            stream.clock == run.clock
                && stream.start_ms <= run.start_ms
                && stream.end_ms >= run.end_ms,
            "source does not cover the run on its stated clock",
        )?;
    }
    let mut events = BTreeSet::new();
    for event in &run.events {
        require(
            reference(&event.id)
                && reference(&event.actor)
                && reference(&event.correlation)
                && events.insert(&event.id),
            "invalid event reference or duplicate event ID",
        )?;
        require(
            covered.contains(&event.kind.source())
                && (run.start_ms..run.end_ms).contains(&event.at_ms),
            "event is outside its declared source coverage",
        )?;
    }
    let mut assessments = BTreeSet::new();
    for assessment in &run.assessments {
        require(
            behavior_ids.contains(&assessment.behavior) && assessments.insert(&assessment.behavior),
            "unknown or duplicate behavior assessment",
        )?;
        let mut producers = BTreeSet::new();
        for judgment in [&assessment.decision_model, &assessment.independent_llm]
            .into_iter()
            .flatten()
        {
            require(
                reference(&judgment.producer) && producers.insert(&judgment.producer),
                "judgments require distinct producer references",
            )?;
        }
        if let Some(review) = &assessment.review {
            require(
                run.arm != Arm::Unlabeled
                    && reference(&review.evidence_ref)
                    && reference(&review.reviewer)
                    && !producers.contains(&review.reviewer),
                "review requires a labeled run, a distinct reviewer and evidence",
            )?;
        }
    }
    Ok(())
}

pub fn receipts(
    bundle: &Bundle,
    approvals: Option<&Receipts>,
    catalog_digest: &str,
    bundle_digest: &str,
) -> Result<(), String> {
    let approvals = match (bundle.provenance, approvals) {
        (Provenance::Synthetic, None) => return Ok(()),
        (Provenance::Synthetic, Some(_)) => {
            return Err("synthetic data cannot carry measured receipts".into());
        }
        (Provenance::Measured, None) => {
            return Err("measured data requires a trusted receipt index".into());
        }
        (Provenance::Measured, Some(approvals)) => approvals,
    };
    require(approvals.schema_version == 1, "unsupported receipt schema")?;
    require(
        approvals.bundle_digest == bundle_digest && approvals.catalog_digest == catalog_digest,
        "receipts do not bind this catalog and bundle",
    )?;
    let run_ids: BTreeSet<_> = bundle.runs.iter().map(|run| &run.id).collect();
    let mut receipted = BTreeSet::new();
    for receipt in &approvals.runs {
        require(
            run_ids.contains(&receipt.run)
                && receipted.insert(&receipt.run)
                && reference(&receipt.scope_receipt)
                && reference(&receipt.range_receipt)
                && receipt.scope_receipt != receipt.range_receipt,
            "invalid, out-of-scope or duplicate run receipts",
        )?;
    }
    require(
        run_ids == receipted,
        "each measured run requires scope and range receipts",
    )?;
    require(
        bundle.runs.iter().any(roadmap_trace),
        "measured bundle requires one complete synchronized observed trace",
    )
}

pub fn roadmap_trace(run: &Run) -> bool {
    run.arm == Arm::Observed
        && ROADMAP_SOURCES.into_iter().all(|source| {
            run.coverage.iter().any(|stream| stream.source == source)
                && run.events.iter().any(|event| event.kind.source() == source)
        })
}
