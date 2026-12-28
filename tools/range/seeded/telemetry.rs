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
        // The inert source and collector share one in-process event.
        let at_us = self.elapsed_us();
        self.events.push(Event {
            marker: MARKER,
            at_us,
            received_us: at_us,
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
    missing: Vec<Source>,
    duplicate: Vec<Source>,
    clock_outliers: Vec<Source>,
    unexpected_marker_count: usize,
    healthy: bool,
}

impl Health {
    pub(super) fn check(&self) -> Result<(), String> {
        if self.healthy {
            return Ok(());
        }
        Err(format!(
            "synthetic marker telemetry failed: missing={:?}, duplicate={:?}, clock_outliers={:?}, max_clock_delta_us={}, unexpected_marker_count={}",
            self.missing,
            self.duplicate,
            self.clock_outliers,
            self.max_clock_delta_us,
            self.unexpected_marker_count,
        ))
    }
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

#[cfg(test)]
mod tests {
    use super::super::{Run, estate};
    use super::*;

    fn with_marker_trace(test: impl FnOnce(&mut Trace<'_>)) {
        let (manifest, baseline) = estate::build(42).unwrap();
        let run = Run::start(&baseline).unwrap();
        let credentials = run.credentials.unwrap();
        let mut trace = run
            .read_marker(
                &manifest,
                MARKER.as_bytes(),
                &credentials[Asset::WebApp as usize],
            )
            .unwrap();
        assert!(
            trace
                .events
                .iter()
                .all(|event| event.at_us == event.received_us)
        );
        assess(&trace).check().unwrap();
        test(&mut trace);
    }

    #[test]
    fn evaluator_accepts_5000_us_and_rejects_5001_us() {
        with_marker_trace(|trace| {
            let capture = &mut trace.events[0];
            assert_eq!(capture.observation.source(), Source::PacketCapture);
            capture.at_us = 10_000;
            capture.received_us = 15_000;
            assess(trace).check().unwrap();

            trace.events[0].received_us = 15_001;
            let health = assess(trace);
            assert_eq!(health.clock_outliers, vec![Source::PacketCapture]);
            let error = health.check().unwrap_err();
            assert!(error.contains("clock_outliers=[PacketCapture]"), "{error}");
            assert!(error.contains("max_clock_delta_us=5000"), "{error}");
        });
    }

    #[test]
    fn evaluator_rejects_a_missing_source() {
        with_marker_trace(|trace| {
            trace
                .events
                .retain(|event| event.observation.source() != Source::HostFile);
            let health = assess(trace);
            assert_eq!(health.missing, vec![Source::HostFile]);
            let error = health.check().unwrap_err();
            assert!(error.contains("missing=[HostFile]"), "{error}");
        });
    }

    #[test]
    fn evaluator_rejects_a_duplicate_source() {
        with_marker_trace(|trace| {
            trace.record(Observation::WorkloadLog {
                asset: Asset::WebApp,
                operation: "read_status_fixture",
                result: "stale",
            });
            let health = assess(trace);
            assert_eq!(health.duplicate, vec![Source::WorkloadLog]);
            let error = health.check().unwrap_err();
            assert!(error.contains("duplicate=[WorkloadLog]"), "{error}");
        });
    }

    #[test]
    fn evaluator_counts_missing_sources_and_unexpected_markers() {
        let mut trace = Trace::new("synthetic-run");
        assert_eq!(assess(&trace).missing, EXPECTED);
        trace.record(Observation::HostProcess {
            asset: Asset::WebApp,
            process: "synthetic-status-reader",
        });
        trace.events[0].marker = "unrelated-marker";
        let health = assess(&trace);
        assert_eq!(health.unexpected_marker_count, 1);
        assert_eq!(health.missing, EXPECTED);
    }
}
