use std::{collections::BTreeMap, ffi::OsStr, fs, io, path::Path, time::SystemTime};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::{
    authority::{
        candidate::{WitnessFinding, WitnessSeed},
        canonical::{canonical_document, document_hash, sha256},
        store::{AuthorityStore, GrantSubmission},
    },
    estate::{snapshot::Snapshot, store::EstateStore},
    formats::{Document, Kind, Value, decode_signing_draft, parse_document, parse_document_as},
    gate::{
        compiler::CompiledPolicy,
        decide::{PolicyUnavailable, RequestInput, RuntimeSnapshot},
    },
    ledger::{Attribution, GateRequest},
    mcp::findings::Findings,
    properties::{self, Gap, PropertyStatus, first_estate},
    shadow::StageReport,
};

use super::{
    CliResult,
    install::{self, CLI_COMPONENT, INVENTORY_SOURCE, Installation},
    invalid, read_input, shadow,
};

pub(super) fn dispatch(command: &OsStr, args: &[std::ffi::OsString]) -> Option<CliResult<()>> {
    let command = command.to_str()?;
    let paths: Vec<_> = args.iter().map(Path::new).collect();
    Some(match (command, paths.as_slice()) {
        ("install", [root, key, snapshot]) => {
            install::install(root, key, snapshot).map(|created| {
                print_json(&json!({"installed": created, "mode": "shadow", "actuators": []}));
            })
        }
        ("bootstrap", [root, signed]) => change(command, root, signed, None, None),
        ("activate" | "lift", [root, signed, flags @ ..]) => {
            let (rest, witness) = file_option(flags, "--witnesses");
            let (rest, stage) = file_option(rest, "--stage");
            if !rest.is_empty() || (command == "lift" && stage.is_some()) {
                return None;
            }
            change(command, root, signed, witness, stage)
        }
        ("shadow-stage", [root, plan]) => shadow::record(root, plan),
        ("shadow-compare", [root, report]) => shadow::compare(root, report),
        ("shadow-verify", [root, artifact, harness, report]) => {
            shadow::verify(root, artifact, harness, report)
        }
        ("map", [root, export @ ..]) if export.len() <= 1 => map(root, export.first().copied()),
        ("check", [root, flags @ ..]) => check(root, active(flags)?),
        ("decide", [root, request, flags @ ..]) => decide(root, request, active(flags)?),
        #[cfg(feature = "l9")]
        ("disposition-execute", [root, allow, target]) => {
            super::dispositions::execute(root, allow, target)
        }
        #[cfg(feature = "l9")]
        ("disposition-draft", [root, allow, person]) => {
            super::dispositions::draft(root, allow, person)
        }
        #[cfg(feature = "l9")]
        ("disposition-confirm", [root, signed]) => super::dispositions::confirm(root, signed),
        #[cfg(feature = "l9")]
        ("disposition-expire", [root]) => super::dispositions::expire(root),
        #[cfg(feature = "l10")]
        ("tool-review", [root, adapter, tool]) => {
            tool_review(root, adapter.to_str()?, tool.to_str()?)
        }
        ("review", [root, asking]) => review(root, asking.as_os_str()),
        ("answer", [root, asking, answer]) => {
            answer_approval(root, asking.as_os_str(), Some(answer))
        }
        ("resume-approval", [root, asking]) => answer_approval(root, asking.as_os_str(), None),
        ("expire-approvals", [root]) => expire_approvals(root),
        ("approval-notices", [root, person]) => approval_notices(root, person.as_os_str()),
        ("grant", [root, signed, options @ ..]) => {
            let (statement, witness) = file_option(options, "--witnesses");
            match statement {
                [] => grant(root, signed, None, witness),
                [statement] => grant(root, signed, Some(statement), witness),
                _ => return None,
            }
        }
        #[cfg(feature = "l8")]
        ("review-proposal", [root, id]) => review_proposal(root, id.as_os_str(), false),
        #[cfg(feature = "l8")]
        ("review-proposal", [root, id, flag]) if *flag == Path::new("--shadow") => {
            review_proposal(root, id.as_os_str(), true)
        }
        ("pause", [root, _]) => pause(root, &args[1]),
        ("inspect", [root]) => inspect(root),
        #[cfg(feature = "l1")]
        ("promotion-history", [root]) => promotion_history(root),
        #[cfg(feature = "l1")]
        ("promotion-check", [root]) => promotion_check(root, None),
        #[cfg(feature = "l1")]
        ("promotion-check", [root, id, report]) => promotion_check(root, Some((id, report))),
        ("attach-signature", [draft, _, signature]) => attach_signature(draft, &args[1], signature),
        _ => return None,
    })
}

#[cfg(feature = "l8")]
fn review_proposal(root: &Path, id: &OsStr, shadow: bool) -> CliResult<()> {
    Installation::read(root)?;
    let id = id
        .to_str()
        .ok_or_else(|| invalid("expected a proposal ID"))?;
    let store = crate::later::l8::Proposals::view(root, shadow);
    print_json(&store.review(id)?);
    Ok(())
}

fn active(flags: &[&Path]) -> Option<bool> {
    match flags {
        [] => Some(false),
        [flag] if *flag == Path::new("--active") => Some(true),
        _ => None,
    }
}

fn file_option<'a>(options: &'a [&'a Path], name: &str) -> (&'a [&'a Path], Option<&'a Path>) {
    match options {
        [rest @ .., flag, path] if *flag == Path::new(name) => (rest, Some(path)),
        _ => (options, None),
    }
}

fn change(
    command: &str,
    root: &Path,
    path: &Path,
    witness: Option<&Path>,
    stage: Option<&Path>,
) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let document = parse_document(&read_input(path)?)?;
    let schema = first_estate::fact_schema()?;
    let now = now();
    let witnesses = Witnesses::load(witness, &installation, now)?;
    let rechecks = BTreeMap::new();
    let citations = witnesses.citations();
    let seeds = witnesses.seeds(&rechecks, &citations);
    let evidence = match command {
        "bootstrap" => {
            if canonical_document(document.value())?
                != canonical_document(installation.signer_draft()?.value())?
            {
                return Err(
                    invalid("the signed list differs from the installer's first list").into(),
                );
            }
            // The signer activation is durable before the observation. Retry
            // the same signed bootstrap if the observation could not be saved.
            let initial = authority.records().iter().find(|record| {
                record.value()["event"] == "activated"
                    && &record.value()["document"] == document.value()
            });
            let evidence = match initial {
                Some(record) => record.clone(),
                None => authority.bootstrap(&schema, &document, now)?.evidence,
            };
            shadow::first_run(&installation, &mut authority, &schema, now)?;
            evidence
        }
        "lift" => authority.lift(&schema, &document, now, &seeds)?.evidence,
        _ => {
            if document.kind() == Kind::Defaults && !document.value()["record_copy"].is_null() {
                return Err(
                    invalid("the local installer supports only a local evidence ledger").into(),
                );
            }
            #[allow(unused_mut)]
            let mut policy_content = matches!(
                document.kind(),
                Kind::Defaults | Kind::ActionType | Kind::FindingClass | Kind::Property
            );
            #[cfg(feature = "l7")]
            {
                policy_content |= document.kind() == Kind::Layer;
            }
            if policy_content && authority.version(Kind::Signers, "").is_some() {
                shadow::first_run(&installation, &mut authority, &schema, now)?;
            }
            if let Some(report) = stage {
                let report: StageReport = shadow::load(report)?;
                report.require_policy(&authority, now, &document)?;
            } else if policy_content
                && authority.version(Kind::Signers, "").is_some()
                && !shadow::observed_installation_draft(&authority, &document)?
            {
                return Err(invalid("a policy change requires a passing shadow stage").into());
            }
            authority
                .activate_version(&schema, &document, now, &seeds)?
                .evidence
        }
    };
    print_json(evidence.value());
    Ok(())
}

#[derive(Default)]
struct Witnesses {
    snapshot: Option<Snapshot>,
    requests: Vec<(String, Document)>,
    findings: BTreeMap<String, crate::mcp::findings::Entry>,
}

impl Witnesses {
    fn load(
        input: Option<&Path>,
        installation: &Installation<'_>,
        now: DateTime<Utc>,
    ) -> CliResult<Self> {
        let Some(input) = input else {
            return Ok(Self::default());
        };
        let value = decode_signing_draft(&read_input(input)?)?;
        let requests = value
            .as_array()
            .ok_or_else(|| invalid("expected a list of witness requests"))?;
        let requests = requests
            .iter()
            .enumerate()
            .map(|(index, request)| {
                Ok((
                    format!("local-witness-{}", index + 1),
                    Document::from_value(request.clone(), Kind::ActionRequest)?,
                ))
            })
            .collect::<Result<Vec<_>, crate::formats::FormatError>>()?;
        let snapshot = installation
            .estate()?
            .snapshot_at(now)?
            .map(|(_, snapshot)| snapshot);
        let findings = if cfg!(feature = "l9") {
            let local = Findings::view(installation.root(), false);
            requests
                .iter()
                .flat_map(|(_, request)| local.cited(request.value()))
                .collect()
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            snapshot,
            requests,
            findings,
        })
    }

    fn citations(&self) -> Vec<WitnessFinding<'_>> {
        self.findings
            .values()
            .map(|entry| WitnessFinding {
                document: &entry.document,
                authenticated_producer: &entry.producer,
            })
            .collect()
    }

    fn seeds<'a>(
        &'a self,
        rechecks: &'a BTreeMap<String, crate::catalog::Recheck>,
        findings: &'a [WitnessFinding<'a>],
    ) -> Vec<WitnessSeed<'a>> {
        self.requests
            .iter()
            .map(|(id, request)| WitnessSeed {
                id,
                request,
                estate: self.snapshot.as_ref(),
                findings,
                rechecks,
            })
            .collect()
    }
}

fn map(root: &Path, export: Option<&Path>) -> CliResult<()> {
    let installation = Installation::read(root)?;
    if let Some(path) = export {
        installation.import(path)?;
    }
    let now = now();
    let (observed, snapshot) = installation
        .estate()?
        .snapshot_at(now)?
        .ok_or_else(|| invalid("no current inventory export"))?;
    let assets: Vec<_> = snapshot
        .assets(now)
        .map(|asset| json!({"record": asset.record(), "fresh": asset.is_fresh()}))
        .collect();
    print_json(&json!({"observed": observed, "assets": assets}));
    Ok(())
}

fn check(root: &Path, active: bool) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let authority = installation.open_store()?;
    let schema = first_estate::fact_schema()?;
    let now = now();
    let estate = installation.estate()?;
    let inventory = match estate.snapshot_at(now) {
        Ok(Some((_, snapshot))) => Ok(snapshot),
        Ok(None) => Err(Gap::InventoryMissing),
        Err(_) => Err(Gap::InventoryUnreadable),
    };
    let results = if active {
        let policy = authority
            .compile(&schema, now)
            .map_err(|error| invalid(error.reason()))?;
        properties::preview(policy.catalog(), &schema, &inventory, INVENTORY_SOURCE, now)?
    } else {
        let proposals = installation.proposals(&authority)?;
        let proposals: Vec<_> = proposals.iter().collect();
        let policy = authority
            .compile_shadow(&schema, now, &proposals)
            .map_err(|error| invalid(error.reason()))?;
        properties::preview(policy.catalog(), &schema, &inventory, INVENTORY_SOURCE, now)?
    };
    let reports: Vec<_> = results
        .iter()
        .map(|report| {
            let status = match report.status(now) {
                PropertyStatus::True => "true",
                PropertyStatus::Violated => "violated",
                PropertyStatus::Unverified => "unverified",
            };
            json!({"status": status, "report": report})
        })
        .collect();
    print_json(&json!({"shadow": !active, "properties": reports}));
    Ok(())
}

fn decide(root: &Path, request: &Path, active: bool) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let schema = first_estate::fact_schema()?;
    let now = now();
    let estate = installation.estate()?;
    let findings = cfg!(feature = "l9").then(|| Findings::view(root, false));
    let evidence = if active {
        let policy = authority.compile_current(&schema, now);
        let request = request_source(request, policy.is_err())?;
        record_decision(
            &mut authority,
            policy,
            Some(&estate),
            RequestInput::Yaml(&request),
            DecisionPass::First,
            now,
            findings.as_ref(),
        )?
    } else {
        let policy = installation
            .proposals(&authority)
            .map_err(|_| PolicyUnavailable::Catalog)
            .and_then(|proposals| {
                let proposals: Vec<_> = proposals.iter().collect();
                authority.compile_shadow(&schema, now, &proposals)
            });
        let request = request_source(request, policy.is_err())?;
        record_decision(
            &mut authority,
            policy,
            Some(&estate),
            RequestInput::Yaml(&request),
            DecisionPass::First,
            now,
            findings.as_ref(),
        )?
    };
    print_json(evidence.value());
    Ok(())
}

fn request_source(path: &Path, unreadable_policy: bool) -> io::Result<String> {
    match read_input(path) {
        Err(_) if unreadable_policy => Ok(String::new()),
        result => result,
    }
}

#[cfg(feature = "l10")]
fn tool_review(root: &Path, adapter: &str, tool: &str) -> CliResult<()> {
    let store = Installation::read(root)?.open_store()?;
    let review = store
        .tool_review(adapter, tool)?
        .ok_or_else(|| invalid("no withdrawal for this tool"))?;
    let reviewed: Value = serde_json::from_str(&review.reviewed)?;
    let observed = review
        .observed
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()?;
    let changed: Option<Vec<_>> = observed.as_ref().map(|after| {
        ["name", "description", "inputSchema"].into_iter()
            .filter(|field| reviewed[field] != after[field])
            .map(|field| json!({"field": field, "reviewed": reviewed[field], "observed": after[field]}))
            .collect()
    });
    print_json(
        &json!({"adapter": adapter, "tool": tool, "reason": review.reason, "changes": changed}),
    );
    Ok(())
}

fn review(root: &Path, asking: &OsStr) -> CliResult<()> {
    let asking = asking
        .to_str()
        .ok_or_else(|| invalid("expected a decision hash"))?;
    let authority = Installation::read(root)?.open_store()?;
    let mut review = authority.review_approval(asking, now())?;
    let citations = Findings::view(root, false).cited(&review["decision"]);
    review["evidence"] = json!(
        citations
            .into_values()
            .map(|entry| entry.document.value().clone())
            .collect::<Vec<_>>()
    );
    print_json(&review);
    Ok(())
}

fn answer_approval(root: &Path, asking: &OsStr, path: Option<&Path>) -> CliResult<()> {
    let asking = asking
        .to_str()
        .ok_or_else(|| invalid("expected a decision hash"))?;
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let recorded = if let Some(path) = path {
        let signed = parse_document_as(&read_input(path)?, Kind::Approval)?;
        Some(authority.answer_for(asking, &signed, now())?)
    } else {
        None
    };
    let now = now();
    let replay = if recorded
        .as_ref()
        .is_some_and(|record| record.value()["event"] == "rejected")
    {
        None
    } else if let Some(request) = authority.replay_request(asking, now)? {
        let schema = first_estate::fact_schema()?;
        let policy = authority.compile_current(&schema, now);
        let estate = installation.estate().ok();
        let findings = Findings::view(root, false);
        let request = authority.ledger().replay_input(asking, &request)?;
        Some(record_decision(
            &mut authority,
            policy,
            estate.as_ref(),
            request,
            DecisionPass::Approval(asking),
            now,
            Some(&findings),
        )?)
    } else {
        None
    };
    print_json(&json!({
        "answer": recorded.as_ref().map(Document::value),
        "replay": replay.as_ref().map(Document::value),
    }));
    Ok(())
}

fn expire_approvals(root: &Path) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let now = now();
    let work = authority.deadline_work(now);
    let schema = first_estate::fact_schema()?;
    let estate = installation.estate().ok();
    let findings = Findings::view(root, false);
    let mut fallbacks = Vec::new();
    for asking in &work {
        if let Some(request) = authority.expire_approval(asking, now)? {
            let policy = authority.compile_current(&schema, now);
            let request = authority.ledger().replay_input(asking, &request)?;
            let decision = record_decision(
                &mut authority,
                policy,
                estate.as_ref(),
                request,
                DecisionPass::Fallback(asking),
                now,
                Some(&findings),
            )?;
            fallbacks.push(decision);
        }
    }
    print_json(&json!({
        "processed": work,
        "fallback_decisions": fallbacks.iter().map(Document::value).collect::<Vec<_>>(),
    }));
    Ok(())
}

fn approval_notices(root: &Path, person: &OsStr) -> CliResult<()> {
    let person = person
        .to_str()
        .ok_or_else(|| invalid("expected an approver ID"))?;
    let authority = Installation::read(root)?.open_store()?;
    let mut notices = authority.deadline_notices(person);
    notices.extend(authority.rate_notices(person));
    print_json(&json!(notices));
    Ok(())
}

enum DecisionPass<'a> {
    First,
    Approval(&'a str),
    Fallback(&'a str),
}

fn record_decision<const SHADOW: bool>(
    authority: &mut AuthorityStore,
    compiled: Result<CompiledPolicy<'_, SHADOW>, PolicyUnavailable>,
    estate: Option<&EstateStore>,
    request: RequestInput<'_>,
    pass: DecisionPass<'_>,
    now: DateTime<Utc>,
    findings: Option<&Findings>,
) -> CliResult<Document> {
    let snapshot = std::cell::OnceCell::new();
    let read_snapshot = || {
        Ok(snapshot
            .get_or_init(|| {
                estate?
                    .snapshot_at(now)
                    .ok()
                    .flatten()
                    .map(|(_, snapshot)| snapshot)
            })
            .as_ref())
    };
    let settings = sha256(if SHADOW { b"map:shadow" } else { b"map:active" });
    let attribution = Attribution {
        agent: "agent:local-owner-cli",
        model: "none",
        harness: concat!("homefield ", env!("CARGO_PKG_VERSION")),
        settings_digest: &settings,
        tokens: 0,
        seconds: 0,
    };
    let runtime = RuntimeSnapshot {
        pause: Some(false),
        // Standalone shadow starts at zero. Live passes derive their count
        // from the ledger under its writer lock.
        hourly_count: SHADOW.then_some(0),
        ledger_writable: true,
        rechecks: &BTreeMap::new(),
    };
    let citations = std::cell::OnceCell::new();
    let read_finding = |id: &str| {
        let findings = findings?;
        let entry = citations
            .get_or_init(|| match request.decoded() {
                Some(value) => findings.cited(value),
                None if cfg!(feature = "l9") => request
                    .decode()
                    .map(|decoded| findings.cited(&decoded))
                    .unwrap_or_default(),
                None => BTreeMap::new(),
            })
            .get(id)?;
        Some((&entry.document, entry.producer.as_str()))
    };
    let policy = match compiled {
        Ok(ref policy) => Ok(policy),
        Err(error) => Err(error),
    };
    let (asking, fallback_of) = match pass {
        DecisionPass::First => (None, None),
        DecisionPass::Approval(asking) => (Some(asking), None),
        DecisionPass::Fallback(parent) => (None, Some(parent)),
    };
    Ok(authority.record_policy_decision(
        GateRequest {
            now,
            policy,
            request,
            runtime,
            asking,
        },
        &attribution,
        read_snapshot,
        read_finding,
        fallback_of,
    )?)
}

fn grant(
    root: &Path,
    path: &Path,
    statement: Option<&Path>,
    witness: Option<&Path>,
) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let schema = first_estate::fact_schema()?;
    let now = now();
    let grant = parse_document_as(&read_input(path)?, Kind::Grant)?;
    let policy = authority
        .compile_current(&schema, now)
        .map_err(|error| invalid(error.reason()))?;
    for action in grant.value()["action_types"]
        .as_array()
        .expect("validated action types")
    {
        if policy
            .catalog()
            .action(action.as_str().expect("validated action ID"))
            .is_none()
        {
            return Err(invalid("every grant action type must already be in force").into());
        }
    }
    let statement = statement.map(fs::read_to_string).transpose()?;
    let witnesses = Witnesses::load(witness, &installation, now)?;
    let rechecks = BTreeMap::new();
    let result = authority.submit_grant(
        &schema,
        &grant,
        statement.as_deref(),
        now,
        &witnesses.seeds(&rechecks, &witnesses.citations()),
    )?;
    match result {
        GrantSubmission::Activated(receipt) => print_json(receipt.evidence.value()),
        GrantSubmission::Proposed { valid, needed } => {
            print_json(&json!({"state": "proposed", "valid": valid, "needed": needed}));
        }
        GrantSubmission::Unchanged(state) => {
            print_json(&json!({"unchanged": true, "state": format!("{state:?}").to_lowercase()}));
        }
    }
    Ok(())
}

fn pause(root: &Path, id: &OsStr) -> CliResult<()> {
    let id = id
        .to_str()
        .ok_or_else(|| invalid("restriction ID must be UTF-8"))?;
    let installation = Installation::read(root)?;
    let mut authority = installation.open_store()?;
    let evidence = authority.restrict(id, json!({"pause_switch": true}), CLI_COMPONENT, now())?;
    let hash = document_hash(&evidence.value()["document"])?;
    print_json(&json!({"restriction_hash": hash, "record": evidence.value()}));
    Ok(())
}

#[derive(Deserialize)]
struct SpecPin {
    version: String,
    commit: String,
}

fn inspect(root: &Path) -> CliResult<()> {
    let installation = Installation::read(root)?;
    let authority = installation.open_store()?;
    let schema = first_estate::fact_schema()?;
    let pin: SpecPin = toml::from_str(include_str!("../../adf-spec.toml"))?;
    let policy = authority.compile(&schema, now()).ok();
    print_json(&json!({
        "profile": "Map",
        "spec_version": pin.version,
        "spec_digest": format!("sha256:{}", pin.commit),
        "supported_additions": crate::formats::supported_additions(),
        "default_mode": "shadow",
        "actuators": [],
        "bootstrapped": authority.version(Kind::Signers, "").is_some(),
        "policy_digest": policy.as_ref().map(|policy| policy.policy_digest()),
        "compiled_digest": policy.as_ref().map(|policy| policy.compiled_digest()),
        "ledger_records": authority.records().len(),
    }));
    Ok(())
}

#[cfg(feature = "l1")]
fn promotion_history(root: &Path) -> CliResult<()> {
    let authority = Installation::read(root)?.open_store()?;
    print_json(&json!(
        authority
            .promotion_history()
            .map(Document::value)
            .collect::<Vec<_>>()
    ));
    Ok(())
}

#[cfg(feature = "l1")]
fn promotion_check(root: &Path, report: Option<(&Path, &Path)>) -> CliResult<()> {
    let mut authority = Installation::read(root)?.open_store()?;
    let now = now();
    let restrictions = if let Some((id, path)) = report {
        let id = id
            .to_str()
            .ok_or_else(|| invalid("expected a promotion ID"))?;
        let observation = serde_json::from_value(decode_signing_draft(&read_input(path)?)?)?;
        authority.observe_promotion(id, observation, now)?
    } else {
        authority.recheck_promotions(now)?
    };
    print_json(&json!(
        restrictions.iter().map(Document::value).collect::<Vec<_>>()
    ));
    Ok(())
}

fn attach_signature(draft: &Path, signer: &OsStr, signature: &Path) -> CliResult<()> {
    let signer = signer
        .to_str()
        .ok_or_else(|| invalid("signer ID must be UTF-8"))?;
    let source = read_input(draft)?;
    let mut value = decode_signing_draft(&source)?;
    if value["kind"] == "approval" {
        if value["approver"] != signer {
            return Err(invalid("signer does not match the approval's approver").into());
        }
        value["signature"] = fs::read_to_string(signature)?.into();
        print_json(Document::from_value(value, Kind::Approval)?.value());
        return Ok(());
    }
    let draft = parse_document(&source)?;
    if !crate::gate::compiler::versioned(draft.kind())
        && !matches!(draft.kind(), Kind::Grant | Kind::Lift)
    {
        return Err(invalid("expected a rules document or approval").into());
    }
    let signatures = value["signatures"]
        .as_array_mut()
        .expect("rules signatures");
    signatures.retain(|entry| entry["signer"] != signer);
    signatures.push(json!({"signer": signer, "signature": fs::read_to_string(signature)?}));
    print_json(Document::from_value(value, draft.kind())?.value());
    Ok(())
}

pub(super) fn now() -> DateTime<Utc> {
    let time: DateTime<Utc> = SystemTime::now().into();
    DateTime::from_timestamp(time.timestamp(), 0).expect("current time")
}

pub(super) fn print_json(value: &Value) {
    println!("{value:#}");
}
