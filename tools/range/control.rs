//! Client for the controller-owned socket used by the inert range fixture.

use std::{
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::{fs::FileTypeExt, net::UnixStream},
    path::Path,
    time::{Duration, Instant, SystemTime},
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const TIMEOUT: Duration = Duration::from_secs(100);
const CLOCK_TOLERANCE: TimeDelta = TimeDelta::seconds(2);

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Observe,
    Cloud,
    PolicyDrill,
    PolicyObserve,
    InferenceDrill,
    InferenceObserve,
    GuestAlerts,
    IndependentAlerts,
    DenyTest,
    MonitorTest,
    StartInert,
    PartialStop,
    Stop,
    Reset,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Cloud => "cloud",
            Self::PolicyDrill => "policy-drill",
            Self::PolicyObserve => "policy-observe",
            Self::InferenceDrill => "inference-drill",
            Self::InferenceObserve => "inference-observe",
            Self::GuestAlerts => "boundary-alerts",
            Self::IndependentAlerts => "alerts",
            Self::DenyTest => "deny-test",
            Self::MonitorTest => "monitor-test",
            Self::StartInert => "start",
            Self::PartialStop => "partial-stop",
            Self::Stop => "stop",
            Self::Reset => "reset",
        }
    }
}

pub(super) struct Controller<'a> {
    socket: &'a Path,
}

impl<'a> Controller<'a> {
    pub(super) fn new(socket: &'a Path) -> Self {
        Self { socket }
    }

    pub(super) fn exchange(&self, operation: Operation) -> io::Result<Vec<u8>> {
        let expected = match operation {
            Operation::PartialStop => 75,
            _ => 0,
        };
        self.exchange_frame(operation.name(), expected)
    }

    fn read_frame(&self, operation: &str) -> io::Result<Vec<u8>> {
        if !fs::symlink_metadata(self.socket)?.file_type().is_socket() {
            return Err(io::Error::other("range controller requires a Unix socket"));
        }
        // A cold local model load and a fresh boot may both occur during this drill.
        let timeout = if operation == Operation::InferenceDrill.name() {
            Duration::from_secs(180)
        } else {
            TIMEOUT
        };
        let mut stream = UnixStream::connect(self.socket)?;
        stream.set_write_timeout(Some(timeout))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.write_all(operation.as_bytes())?;
        stream.shutdown(Shutdown::Write)?;

        let started = Instant::now();
        let mut response = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            if started.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "range controller response timed out",
                ));
            }
            let received = stream.read(&mut buffer)?;
            if received == 0 {
                break;
            }
            if response.len() + received > MAX_RESPONSE_BYTES {
                return Err(io::Error::other("range controller response exceeds limit"));
            }
            response.extend_from_slice(&buffer[..received]);
        }
        Ok(response)
    }

    fn exchange_frame(&self, operation: &str, expected: u8) -> io::Result<Vec<u8>> {
        let response = self.read_frame(operation)?;
        match response.first() {
            Some(status) if *status == expected => Ok(response),
            Some(status) => Err(io::Error::other(format!(
                "range controller {} failed with status {status}",
                operation,
            ))),
            None => Err(io::Error::other("range controller returned no status")),
        }
    }

    pub(super) fn request<T: DeserializeOwned>(&self, operation: Operation) -> io::Result<T> {
        Self::decode(operation.name(), &self.exchange(operation)?[1..])
    }

    pub(super) fn plexus(
        &self,
        operation: super::plexus::Operation,
    ) -> io::Result<serde_json::Value> {
        Self::decode(
            operation.name(),
            &self.exchange_frame(operation.name(), 0)?[1..],
        )
    }

    pub(super) fn plexus_result(
        &self,
        operation: super::plexus::Operation,
    ) -> io::Result<(u8, serde_json::Value)> {
        let response = self.read_frame(operation.name())?;
        let (&status, body) = response
            .split_first()
            .ok_or_else(|| io::Error::other("Plexus controller returned no status"))?;
        Ok((status, Self::decode(operation.name(), body)?))
    }

    fn decode<T: DeserializeOwned>(operation: &str, body: &[u8]) -> io::Result<T> {
        serde_json::from_slice(body).map_err(|_| {
            io::Error::other(format!(
                "range controller {} returned invalid evidence",
                operation,
            ))
        })
    }

    pub(super) fn observe(&self) -> io::Result<Observation> {
        let requested_at: DateTime<Utc> = SystemTime::now().into();
        let state: Observation = self.request(Operation::Observe)?;
        let received_at: DateTime<Utc> = SystemTime::now().into();
        if state.observed_at < requested_at - CLOCK_TOLERANCE
            || state.observed_at > received_at + CLOCK_TOLERANCE
        {
            return Err(io::Error::other(
                "range observer evidence is stale or future dated",
            ));
        }
        Ok(state)
    }

    pub(super) fn guest_alerts<T: DeserializeOwned>(&self) -> io::Result<Vec<T>> {
        let response = self.exchange(Operation::GuestAlerts)?;
        serde_json::Deserializer::from_slice(&response[1..])
            .into_iter()
            .collect::<Result<_, _>>()
            .map_err(|_| io::Error::other("range observer returned invalid guest alerts"))
    }

    pub(super) fn stop(&self) -> io::Result<StopEvidence> {
        // Send the stop even if the observer is unavailable. Verification is
        // a separate request and an unreadable inventory never implies zero.
        let stopped = self.exchange(Operation::Stop);
        let observed = self.observe();
        stopped?;
        let observed = observed?;
        if !observed.stopped() {
            return Err(io::Error::other(
                "range observer found workloads or valid credentials after stop",
            ));
        }
        Ok(StopEvidence {
            observed_at: observed.observed_at,
            remaining_workloads: observed.unit_active,
            valid_credentials: observed.valid_synthetic_credentials,
            valid_last_batch_credentials: observed.last_batch_valid,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    pub observed_at: DateTime<Utc>,
    pub unit_active: u64,
    pub valid_synthetic_credentials: u64,
    pub last_batch_valid: u64,
    pub baseline_match: bool,
    pub watch_timer: bool,
    pub boundary_monitor: bool,
    pub state_sha256: String,
    pub mount_targets: Vec<String>,
    // The older observer reports targets only. Emergency cleanup can still
    // use its counts, but qualification requires source and namespace checks.
    pub credential_mounts: Option<Vec<String>>,
}

impl Observation {
    pub(super) fn stopped(&self) -> bool {
        self.unit_active == 0 && self.valid_synthetic_credentials == 0 && self.last_batch_valid == 0
    }

    pub(super) fn ready(&self) -> bool {
        self.stopped() && self.baseline_match && self.watch_timer && self.boundary_monitor
    }
}

#[derive(Serialize)]
pub(super) struct StopEvidence {
    pub observed_at: DateTime<Utc>,
    pub remaining_workloads: u64,
    pub valid_credentials: u64,
    pub valid_last_batch_credentials: u64,
}

pub(crate) fn run_stop(socket: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let evidence = Controller::new(socket).stop()?;
    println!("{}", serde_json::to_string(&evidence)?);
    Ok(())
}
