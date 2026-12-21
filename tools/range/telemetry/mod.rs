//! Observer-side reconciliation of frozen inference and signed shadow evidence.
mod plexus;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    fs::File,
    io::Read,
    path::Path,
    time::SystemTime,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Number;

use crate::{
    authority::signatures::SignerList,
    formats::{Document, identifier, sha256_digest},
    ledger::{is_action_preview, telemetry_records},
};

const CAPTURE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_AGE_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_CLOCK_MS: i64 = 30_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    Input,
    Retention,
    Pagination,
    Duplicate,
    CrossRun,
    Attribution,
    IncompleteHarness,
    BoundaryCapture,
    GatewayRetryCapture,
    Revision,
    Timing,
    TerminalState,
    LedgerChain,
    LedgerJoin,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Failure {}
type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
enum Role {
    Reader,
    Planner,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Terminal {
    Success,
    Error,
    Cancelled,
    Timeout,
    Stall,
    Pending,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Synthetic,
    Observer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    version: u8,
    source: Source,
    run: String,
    starts_ms: i64,
    ends_ms: i64,
    expires_ms: i64,
    ledger_before: Option<String>,
    ledger_head: Option<String>,
    route: Route,
    turn_counts: TurnCounts,
    turns: Vec<Turn>,
    attempts: Vec<Attempt>,
    calls: Vec<Call>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Route {
    Direct {
        revision: String,
    },
    Plexus {
        alias: String,
        provider: String,
        upstream_model: String,
        revision: String,
        gateway_offset_ms: i64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnCounts {
    reader: u32,
    planner: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Turn {
    run: String,
    role: Role,
    turn: u32,
    attempts: u32,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Key {
    role: Role,
    turn: u32,
    attempt: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    run: String,
    key: Key,
    started_ms: i64,
    ended_ms: i64,
    revision: String,
    terminal: Terminal,
    streamed: bool,
    calls: usize,
    retry_of: Option<u32>,
    plexus_id: Option<String>,
    direct: Option<Direct>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Direct {
    request_ref: String,
    terminal_ref: String,
    tokens_input: Option<u64>,
    tokens_output: Option<u64>,
    cost: Option<Number>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Tool {
    Finding,
    Read,
    Preview,
    Request,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum CallOutcome {
    Response,
    Error,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    run: String,
    key: Key,
    id: String,
    tool: Tool,
    outcome: CallOutcome,
    decision: Option<String>,
    request_hash: Option<String>,
}

#[derive(Default, Serialize)]
struct Counts {
    turns: usize,
    tool_free_turns: usize,
    attempts: usize,
    retried_attempts: usize,
    failures: usize,
    completed_streams: usize,
    interrupted_streams: usize,
    mcp_calls: usize,
    mcp_errors: usize,
    findings: usize,
    previews: usize,
    requests: usize,
    signed_decisions: usize,
}

#[derive(Serialize)]
struct Measurement {
    role: Role,
    turn: u32,
    attempt: u32,
    terminal: Terminal,
    streamed: bool,
    duration_ms: Option<u64>,
    ttft_ms: Option<u64>,
    tokens_input: Option<u64>,
    tokens_output: Option<u64>,
    tokens_reasoning: Option<u64>,
    tokens_cached: Option<u64>,
    tokens_cache_write: Option<u64>,
    reported_cost: Option<Number>,
}

#[derive(Serialize)]
struct Report {
    version: u8,
    source: Source,
    live_certified: bool,
    counts: Counts,
    inference: Vec<Measurement>,
}

pub(crate) fn run(
    root: &Path,
    ledger: &Path,
    signers: &SignerList,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let capture: Capture = read(&root.join("capture.json"), CAPTURE_BYTES)?;
    let records = telemetry_records(
        ledger,
        signers,
        capture.ledger_before.as_deref(),
        capture.ledger_head.as_deref(),
    )
    .map_err(|_| Failure::LedgerChain)?;
    let now = DateTime::<Utc>::from(SystemTime::now()).timestamp_millis();
    let report = reconcile(root, &capture, &records, now)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn reconcile(root: &Path, capture: &Capture, records: &[Document], now_ms: i64) -> Result<Report> {
    require(
        capture.version == 1 && identifier(&capture.run),
        Failure::Input,
    )?;
    require(
        capture.starts_ms <= capture.ends_ms
            && capture.ends_ms <= capture.expires_ms
            && capture.expires_ms.abs_diff(capture.starts_ms) <= MAX_AGE_MS as u64
            && (capture.source == Source::Synthetic
                || (capture.ends_ms <= now_ms && now_ms <= capture.expires_ms)),
        Failure::Retention,
    )?;
    let mut turns = BTreeMap::new();
    for turn in &capture.turns {
        require(turn.run == capture.run, Failure::CrossRun)?;
        require(turn.attempts > 0, Failure::IncompleteHarness)?;
        require(
            turns
                .insert((turn.role, turn.turn), (turn.attempts, 0, 0))
                .is_none(),
            Failure::Duplicate,
        )?;
    }
    require(!turns.is_empty(), Failure::IncompleteHarness)?;
    for (role, expected) in [
        (Role::Reader, capture.turn_counts.reader),
        (Role::Planner, capture.turn_counts.planner),
    ] {
        let declared = turns
            .range((role, 0)..=(role, u32::MAX))
            .map(|(&(_, turn), _)| turn);
        require(declared.eq(0..expected), Failure::IncompleteHarness)?;
    }

    let mut usage = match capture.route {
        Route::Direct { .. } => BTreeMap::new(),
        Route::Plexus { .. } => plexus::usage(root)?,
    };
    let mut counts = Counts {
        turns: turns.len(),
        ..Counts::default()
    };
    let mut attempts = BTreeMap::new();
    let mut inference = BTreeMap::new();
    let mut gateway_ids = BTreeSet::new();
    let mut direct_refs = BTreeSet::new();
    for attempt in &capture.attempts {
        if let Some(id) = &attempt.plexus_id {
            require(gateway_ids.insert(id), Failure::Duplicate)?;
        }
        if let Some(direct) = &attempt.direct {
            require(
                direct_refs.insert(&direct.request_ref) && direct_refs.insert(&direct.terminal_ref),
                Failure::Duplicate,
            )?;
        }
    }
    for attempt in &capture.attempts {
        require(attempt.run == capture.run, Failure::CrossRun)?;
        let turn = turns
            .get_mut(&(attempt.key.role, attempt.key.turn))
            .ok_or(Failure::IncompleteHarness)?;
        require(attempt.key.attempt < turn.0, Failure::IncompleteHarness)?;
        require(
            attempts.insert(attempt.key, (attempt, 0)).is_none(),
            Failure::Duplicate,
        )?;
        turn.1 += 1;
        turn.2 += usize::from(attempt.calls != 0);
        let measurement = measure(root, capture, attempt, &mut usage)?;
        counts.attempts += 1;
        counts.retried_attempts += usize::from(attempt.retry_of.is_some());
        counts.failures += usize::from(attempt.terminal != Terminal::Success);
        counts.completed_streams +=
            usize::from(attempt.streamed && attempt.terminal == Terminal::Success);
        counts.interrupted_streams +=
            usize::from(attempt.streamed && attempt.terminal != Terminal::Success);
        inference.insert(attempt.key, measurement);
    }
    require(usage.is_empty(), Failure::Attribution)?;
    for (attempt, _) in attempts.values() {
        if let Some(prior) = attempt.retry_of {
            let previous = Key {
                attempt: prior,
                ..attempt.key
            };
            let (previous, _) = attempts.get(&previous).ok_or(Failure::IncompleteHarness)?;
            require(
                prior.checked_add(1) == Some(attempt.key.attempt)
                    && previous.terminal != Terminal::Success
                    && previous.ended_ms <= attempt.started_ms,
                Failure::Attribution,
            )?;
        }
    }
    for (expected, seen, tool_attempts) in turns.into_values() {
        require(expected == seen, Failure::IncompleteHarness)?;
        counts.tool_free_turns += usize::from(tool_attempts == 0);
    }
    let mut decisions = shadow_decisions(records)?;
    let mut call_ids = BTreeSet::new();
    for call in &capture.calls {
        require(call.run == capture.run, Failure::CrossRun)?;
        require(identifier(&call.id), Failure::Input)?;
        require(call_ids.insert(&call.id), Failure::Duplicate)?;
        let (_, seen) = attempts
            .get_mut(&call.key)
            .ok_or(Failure::IncompleteHarness)?;
        *seen += 1;
        counts.mcp_calls += 1;
        match call.tool {
            Tool::Preview | Tool::Request => {
                require(call.key.role == Role::Planner, Failure::Attribution)?;
            }
            Tool::Finding => require(call.key.role == Role::Reader, Failure::Attribution)?,
            Tool::Read => {}
        }
        if call.outcome == CallOutcome::Error {
            require(
                call.decision.is_none() && call.request_hash.is_none(),
                Failure::LedgerJoin,
            )?;
            counts.mcp_errors += 1;
            continue;
        }
        match call.tool {
            Tool::Preview | Tool::Request => {
                let id = call.decision.as_deref().ok_or(Failure::LedgerJoin)?;
                let record = decisions.remove(id).ok_or(Failure::LedgerJoin)?;
                let signed = &record.value()["document"];
                let digest_matches = match call.request_hash.as_deref() {
                    Some(digest) => sha256_digest(digest) && signed["request_hash"] == digest,
                    None => signed["request_hash"].is_null() && signed["outcome"] == "refuse",
                };
                require(
                    (call.tool == Tool::Preview) == is_action_preview(record.value())
                        && digest_matches,
                    Failure::LedgerJoin,
                )?;
                counts.previews += usize::from(call.tool == Tool::Preview);
                counts.requests += usize::from(call.tool == Tool::Request);
                counts.signed_decisions += 1;
            }
            Tool::Finding | Tool::Read => {
                require(
                    call.decision.is_none() && call.request_hash.is_none(),
                    Failure::LedgerJoin,
                )?;
                counts.findings += usize::from(call.tool == Tool::Finding);
            }
        }
    }
    require(decisions.is_empty(), Failure::LedgerJoin)?;
    require(
        attempts
            .into_values()
            .all(|(attempt, seen)| attempt.calls == seen),
        Failure::IncompleteHarness,
    )?;
    Ok(Report {
        version: 1,
        source: capture.source,
        live_certified: false,
        counts,
        inference: inference.into_values().collect(),
    })
}

fn shadow_decisions(records: &[Document]) -> Result<BTreeMap<&str, &Document>> {
    let mut decisions = BTreeMap::new();
    for record in records {
        let value = record.value();
        if value["event"] == "decided" {
            require(value["document"]["shadow"] == true, Failure::LedgerJoin)?;
            let id = value["document"]["id"]
                .as_str()
                .ok_or(Failure::LedgerJoin)?;
            require(decisions.insert(id, record).is_none(), Failure::Duplicate)?;
        } else {
            require(
                !matches!(
                    value["event"].as_str(),
                    Some("carried_out" | "ended" | "undone")
                ),
                Failure::LedgerJoin,
            )?;
        }
    }
    Ok(decisions)
}

fn measure(
    root: &Path,
    capture: &Capture,
    attempt: &Attempt,
    usage: &mut BTreeMap<String, plexus::Usage>,
) -> Result<Measurement> {
    require(
        capture.starts_ms <= attempt.started_ms
            && attempt.started_ms <= attempt.ended_ms
            && attempt.ended_ms <= capture.ends_ms,
        Failure::Timing,
    )?;
    require(
        attempt.terminal != Terminal::Pending,
        Failure::TerminalState,
    )?;
    let mut output = Measurement {
        role: attempt.key.role,
        turn: attempt.key.turn,
        attempt: attempt.key.attempt,
        terminal: attempt.terminal,
        streamed: attempt.streamed,
        duration_ms: Some(attempt.ended_ms.abs_diff(attempt.started_ms)),
        ttft_ms: None,
        tokens_input: None,
        tokens_output: None,
        tokens_reasoning: None,
        tokens_cached: None,
        tokens_cache_write: None,
        reported_cost: None,
    };
    match &capture.route {
        Route::Direct { revision } => {
            require(
                !revision.is_empty() && &attempt.revision == revision,
                Failure::Revision,
            )?;
            require(attempt.plexus_id.is_none(), Failure::Attribution)?;
            let direct = attempt.direct.as_ref().ok_or(Failure::BoundaryCapture)?;
            require(
                identifier(&direct.request_ref) && identifier(&direct.terminal_ref),
                Failure::BoundaryCapture,
            )?;
            output.tokens_input = direct.tokens_input;
            output.tokens_output = direct.tokens_output;
            output.reported_cost = direct.cost.clone();
        }
        Route::Plexus {
            alias,
            provider,
            upstream_model,
            revision,
            gateway_offset_ms,
        } => {
            require(attempt.direct.is_none(), Failure::Attribution)?;
            let id = attempt.plexus_id.as_ref().ok_or(Failure::Attribution)?;
            let row = usage.remove(id).ok_or(Failure::Attribution)?;
            require(
                row.session_id.as_deref() == Some(&capture.run),
                Failure::CrossRun,
            )?;
            require(row.attempt_count == 1, Failure::GatewayRetryCapture)?;
            require(row.has_debug, Failure::BoundaryCapture)?;
            require(
                row.incoming_model_alias.as_deref() == Some(alias),
                Failure::Attribution,
            )?;
            require(
                !revision.is_empty()
                    && &attempt.revision == revision
                    && row.provider.as_deref() == Some(provider)
                    && row.upstream_model.as_deref() == Some(upstream_model),
                Failure::Revision,
            )?;
            let start = row
                .start_time
                .checked_sub(*gateway_offset_ms)
                .ok_or(Failure::Timing)?;
            require(
                gateway_offset_ms.unsigned_abs() <= MAX_CLOCK_MS as u64
                    && start.abs_diff(attempt.started_ms) <= 1000
                    && row.duration_ms.is_none_or(|duration| {
                        duration <= attempt.ended_ms.abs_diff(attempt.started_ms) + 1000
                    })
                    && row
                        .ttft_ms
                        .zip(row.duration_ms)
                        .is_none_or(|(first, total)| first <= total),
                Failure::Timing,
            )?;
            require(
                row.response_status == attempt.terminal && row.is_streamed == attempt.streamed,
                Failure::TerminalState,
            )?;
            plexus::trace(root, &row)?;
            output.duration_ms = row.duration_ms;
            output.ttft_ms = row.ttft_ms;
            output.tokens_input = row.tokens_input;
            output.tokens_output = row.tokens_output;
            output.tokens_reasoning = row.tokens_reasoning;
            output.tokens_cached = row.tokens_cached;
            output.tokens_cache_write = row.tokens_cache_write;
            output.reported_cost = row.cost_total;
        }
    }
    Ok(output)
}

fn read<T: DeserializeOwned>(path: &Path, max_bytes: u64) -> Result<T> {
    let file = File::open(path).map_err(|_| Failure::Input)?;
    require(
        file.metadata().is_ok_and(|metadata| metadata.is_file()),
        Failure::Input,
    )?;
    let mut buffer = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buffer)
        .map_err(|_| Failure::Input)?;
    require(buffer.len() as u64 <= max_bytes, Failure::Input)?;
    serde_json::from_slice(&buffer).map_err(|_| Failure::Input)
}

fn require(condition: bool, kind: Failure) -> Result<()> {
    if condition { Ok(()) } else { Err(kind) }
}
