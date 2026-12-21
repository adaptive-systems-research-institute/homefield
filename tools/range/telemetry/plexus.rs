use std::{collections::BTreeMap, path::Path};

use serde::Deserialize;
use serde_json::{Number, Value};

use super::{Failure, Result, Terminal, read, require};

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 100;
const PAGE_BYTES: u64 = 512 * 1024;
const TRACE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
struct Page {
    data: Vec<Usage>,
    total: usize,
    limit: usize,
    offset: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Usage {
    pub request_id: String,
    pub session_id: Option<String>,
    pub incoming_model_alias: Option<String>,
    pub provider: Option<String>,
    pub upstream_model: Option<String>,
    pub response_status: Terminal,
    pub start_time: i64,
    pub duration_ms: Option<u64>,
    pub ttft_ms: Option<u64>,
    pub tokens_input: Option<u64>,
    pub tokens_output: Option<u64>,
    pub tokens_reasoning: Option<u64>,
    pub tokens_cached: Option<u64>,
    pub tokens_cache_write: Option<u64>,
    pub cost_total: Option<Number>,
    pub is_streamed: bool,
    pub attempt_count: usize,
    pub has_debug: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DebugLog {
    request_id: String,
    raw_request: Option<Value>,
    transformed_request: Option<Value>,
    raw_response: Option<Value>,
    transformed_response: Option<Value>,
    raw_response_snapshot: Option<Value>,
    transformed_response_snapshot: Option<Value>,
}

pub(super) fn usage(root: &Path) -> Result<BTreeMap<String, Usage>> {
    collect(|offset| read(&root.join(format!("usage-{offset}.json")), PAGE_BYTES))
}

fn collect(mut page_at: impl FnMut(usize) -> Result<Page>) -> Result<BTreeMap<String, Usage>> {
    let mut rows = BTreeMap::new();
    let mut total = None;
    let mut offset = 0;
    for _ in 0..MAX_PAGES {
        let page = page_at(offset)?;
        require(
            page.offset == offset
                && (1..=PAGE_SIZE).contains(&page.limit)
                && page.total <= MAX_PAGES * PAGE_SIZE
                && *total.get_or_insert(page.total) == page.total
                && page.data.len() == page.limit.min(page.total.saturating_sub(offset)),
            Failure::Pagination,
        )?;
        offset += page.data.len();
        for row in page.data {
            require(uuid(&row.request_id), Failure::Attribution)?;
            let id = row.request_id.clone();
            require(rows.insert(id, row).is_none(), Failure::Duplicate)?;
        }
        if offset == page.total {
            return Ok(rows);
        }
    }
    Err(Failure::Pagination)
}

pub(super) fn trace(root: &Path, row: &Usage) -> Result<()> {
    // Usage IDs are validated before they reach the filesystem. The file and
    // the schema field together locate a boundary snapshot in the private store.
    let log: DebugLog = read(
        &root.join(format!("debug-{}.json", row.request_id)),
        TRACE_BYTES,
    )
    .map_err(|_| Failure::BoundaryCapture)?;
    require(log.request_id == row.request_id, Failure::Attribution)?;
    let provider_response = if row.is_streamed {
        log.raw_response_snapshot.as_ref()
    } else {
        log.raw_response
            .as_ref()
            .or(log.raw_response_snapshot.as_ref())
    };
    let client_response = if row.is_streamed {
        log.transformed_response_snapshot.as_ref()
    } else {
        log.transformed_response
            .as_ref()
            .or(log.transformed_response_snapshot.as_ref())
    };
    require(
        [
            log.raw_request.as_ref(),
            log.transformed_request.as_ref(),
            provider_response,
            client_response,
        ]
        .into_iter()
        .all(|value| value.is_some_and(Value::is_object)),
        Failure::BoundaryCapture,
    )
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}
