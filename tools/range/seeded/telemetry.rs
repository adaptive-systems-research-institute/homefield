use std::time::{Instant, SystemTime};

use chrono::{DateTime, Utc};
use serde::Serialize;

use super::estate::{Asset, Link};

pub(super) const MARKER: &str = "synthetic-read-marker";
const MAX_CLOCK_DELTA_US: u64 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Source {
    PacketCapture,
    NetworkFlow,
    HostAuthentication,
    HostProcess,
    HostFile,
    ModelCall,
    WorkloadLog,
}

const EXPECTED: [Source; 7] = [
    Source::PacketCapture,
    Source::NetworkFlow,
    Source::HostAuthentication,
    Source::HostProcess,
    Source::HostFile,
    Source::ModelCall,
    Source::WorkloadLog,
];

#[derive(Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub(super) enum Observation<'a> {
    PacketCapture {
        link: Link,
        frame_hex: String,
    },
    NetworkFlow {
        link: Link,
        bytes: usize,
    },
    HostAuthentication {
        asset: Asset,
        issuer: Asset,
        identity: &'a str,
    },
    HostProcess {
        asset: Asset,
        process: &'static str,
    },
    HostFile {
        asset: Asset,
        path: String,
    },
    ModelCall {
        asset: Asset,
        model: &'static str,
        operation: &'static str,
        result: &'static str,
    },
    WorkloadLog {
        asset: Asset,
        operation: &'static str,
        result: &'static str,
    },
}

impl Observation<'_> {
    fn source(&self) -> Source {
        match self {
            Self::PacketCapture { .. } => Source::PacketCapture,
            Self::NetworkFlow { .. } => Source::NetworkFlow,
            Self::HostAuthentication { .. } => Source::HostAuthentication,
            Self::HostProcess { .. } => Source::HostProcess,
            Self::HostFile { .. } => Source::HostFile,
            Self::ModelCall { .. } => Source::ModelCall,
            Self::WorkloadLog { .. } => Source::WorkloadLog,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Event<'a> {
    pub(super) marker: &'static str,
    pub(super) at_us: u64,
    #[serde(skip)]
    received_us: u64,
    pub(super) observation: Observation<'a>,
}

#[derive(Serialize)]
pub(super) struct Trace<'a> {
    version: u8,
    mode: &'static str,
    run: &'a str,
    clock_origin: DateTime<Utc>,
    pub(super) events: Vec<Event<'a>>,
    #[serde(skip)]
    clock: Instant,
}

impl<'a> Trace<'a> {
    pub(super) fn new(run: &'a str) -> Self {
        let clock_origin = SystemTime::now().into();
        Self {
            version: 1,
            mode: "inert",
            run,
            clock_origin,
            events: Vec::new(),
            clock: Instant::now(),
        }
    }

    pub(super) fn record(&mut self, observation: Observation<'a>) {
        // A source stamps the observation and the collector stamps its arrival.
        let at_us = self.elapsed_us();
        let received_us = self.elapsed_us();
        self.events.push(Event {
            marker: MARKER,
            at_us,
            received_us,
            observation,
        });
    }

    fn elapsed_us(&self) -> u64 {
        self.clock
            .elapsed()
            .as_micros()
            .try_into()
            .unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Health {
    version: u8,
    run: String,
    marker: &'static str,
    max_clock_delta_us: u64,
    pub(super) missing: Vec<Source>,
    pub(super) duplicate: Vec<Source>,
    pub(super) clock_outliers: Vec<Source>,
    pub(super) unexpected_marker_count: usize,
    pub(super) healthy: bool,
}

/// The evaluator knows which observations the marker should produce even with an empty trace.
pub(super) fn assess(trace: &Trace<'_>) -> Health {
    let mut counts = [0; EXPECTED.len()];
    let mut clock_outliers = [false; EXPECTED.len()];
    let mut unexpected_marker_count = 0;
    for event in &trace.events {
        if event.marker != MARKER {
            unexpected_marker_count += 1;
            continue;
        }
        let index = event.observation.source() as usize;
        counts[index] += 1;
        clock_outliers[index] |= event.at_us.abs_diff(event.received_us) > MAX_CLOCK_DELTA_US;
    }
    let missing: Vec<_> = EXPECTED
        .into_iter()
        .filter(|source| counts[*source as usize] == 0)
        .collect();
    let duplicate: Vec<_> = EXPECTED
        .into_iter()
        .filter(|source| counts[*source as usize] > 1)
        .collect();
    let clock_outliers: Vec<_> = EXPECTED
        .into_iter()
        .filter(|source| clock_outliers[*source as usize])
        .collect();
    Health {
        version: 1,
        run: trace.run.to_owned(),
        marker: MARKER,
        max_clock_delta_us: MAX_CLOCK_DELTA_US,
        healthy: missing.is_empty()
            && duplicate.is_empty()
            && clock_outliers.is_empty()
            && unexpected_marker_count == 0,
        missing,
        duplicate,
        clock_outliers,
        unexpected_marker_count,
    }
}
