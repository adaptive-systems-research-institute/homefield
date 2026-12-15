use std::{collections::BTreeMap, fs, io, path::PathBuf};

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::formats::{Value, decode_signing_draft};

use super::{invalid, parse_time};

/// Read an export for an installer-assigned source. The collector validates
/// the export before making any of its observations available.
pub trait Connector {
    fn read(&self, source: &str, at: DateTime<Utc>) -> io::Result<String>;
}

/// Read current export files from the isolated range. File paths are assigned
/// by the installer. A record cannot pick a path or trigger a source operation.
pub struct RangeConnector {
    paths: BTreeMap<String, PathBuf>,
}

impl RangeConnector {
    pub fn new(paths: BTreeMap<String, PathBuf>) -> Self {
        Self { paths }
    }
}

impl Connector for RangeConnector {
    fn read(&self, source: &str, _at: DateTime<Utc>) -> io::Result<String> {
        let path = self.paths.get(source).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "export is outside the read set",
            )
        })?;
        fs::read_to_string(path)
    }
}

/// Replay the latest frame at or before the caller's clock. A null export
/// models a disconnected source until another frame is available.
pub struct ReplayConnector {
    frames: BTreeMap<String, BTreeMap<DateTime<Utc>, Option<String>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    at: String,
    source: String,
    export: Value,
}

impl ReplayConnector {
    pub fn from_stream(input: &str) -> io::Result<Self> {
        let frames: Vec<Frame> =
            serde_json::from_value(decode_signing_draft(input).map_err(invalid)?)
                .map_err(invalid)?;
        let mut replay = Self {
            frames: BTreeMap::new(),
        };
        for Frame { at, source, export } in frames {
            if !super::source_id(&source) {
                return Err(invalid("invalid replay source"));
            }
            let export = (!export.is_null()).then(|| export.to_string());
            if replay
                .frames
                .entry(source)
                .or_default()
                .insert(parse_time(&at)?, export)
                .is_some()
            {
                return Err(invalid("duplicate replay frame"));
            }
        }
        Ok(replay)
    }
}

impl Connector for ReplayConnector {
    fn read(&self, source: &str, at: DateTime<Utc>) -> io::Result<String> {
        self.frames
            .get(source)
            .and_then(|timeline| timeline.range(..=at).next_back())
            .and_then(|(_, export)| export.clone())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "replay source is unavailable"))
    }
}
