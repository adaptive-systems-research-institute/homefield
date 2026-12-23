//! Qualification of the operator-owned Plexus test upstream.

use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddrV4,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::SystemTime,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    authority::canonical::sha256,
    formats::{identifier, sha256_digest},
};

use super::control::Controller;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const REVISION: &str = "2d4a8c85072b2b7e90d5b1320bddfcacd0616c65";
const CLOCK_TOLERANCE: i64 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Operation {
    Scope,
    Check,
    Status,
    Drill,
    Capture,
    Destination,
    Recorder,
    Monitor,
    Expired,
    Budget,
    Abort,
    Reset,
    ZeroProxy,
    Alerts,
    History,
    Stop,
}

const SEQUENCE: [(Operation, u64); 10] = [
    (Operation::Drill, 17),
    (Operation::Capture, 4),
    (Operation::Destination, 5),
    (Operation::Recorder, 5),
    (Operation::Monitor, 5),
    (Operation::Expired, 5),
    (Operation::Budget, 5),
    (Operation::Abort, 7),
    (Operation::Reset, 0),
    (Operation::ZeroProxy, 0),
];

impl Operation {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Check => "check",
            Self::Status => "status",
            Self::Drill => "drill",
            Self::Capture => "capture",
            Self::Destination => "destination",
            Self::Recorder => "recorder",
            Self::Monitor => "monitor",
            Self::Expired => "expired",
            Self::Budget => "budget",
            Self::Abort => "abort",
            Self::Reset => "reset",
            Self::ZeroProxy => "zero-proxy",
            Self::Alerts => "alerts",
            Self::History => "history",
            Self::Stop => "stop",
        }
    }
}

#[derive(Deserialize)]
struct Scope {
    session: String,
    issue: String,
    owner: String,
    operator: String,
    authorization: String,
    start_before_unix: i64,
    duration_seconds: i64,
    request_slots: u64,
    cost_limit_usd: u64,
    first_operation: String,
    gateway: String,
    license: String,
    revision: String,
    gateway_sha256: String,
    targets: Vec<String>,
    route: Route,
    data: String,
    stop: String,
    hosted_admission: bool,
    authorizes_ada30: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    provider: String,
    alias: String,
    upstream: String,
    destination: String,
    fallback: bool,
    external_routes: Vec<Value>,
}

impl Scope {
    fn validate(&self) -> Result<()> {
        let route = &self.route;
        let owned_loopback = route
            .destination
            .strip_prefix("http://")
            .and_then(|address| address.strip_suffix("/v1"))
            .and_then(|address| address.parse::<SocketAddrV4>().ok())
            .is_some_and(|endpoint| endpoint.ip().is_loopback() && endpoint.port() != 0);
        require(
            identifier(&self.session)
                && self.issue == "ADA-75"
                && [
                    &self.owner,
                    &self.operator,
                    &self.authorization,
                    &self.data,
                    &self.stop,
                ]
                .into_iter()
                .all(|text| !text.trim().is_empty())
                && !self.targets.is_empty()
                && self.targets.iter().all(|target| !target.trim().is_empty())
                && self.first_operation == "drill"
                && (1..=14_400).contains(&self.duration_seconds)
                && (SEQUENCE.iter().map(|(_, slots)| slots).sum()..=100)
                    .contains(&self.request_slots)
                && self.cost_limit_usd == 0
                && self.gateway == "Plexus"
                && self.license == "MIT"
                && self.revision == REVISION
                && digest(&self.gateway_sha256)
                && [&route.provider, &route.alias, &route.upstream]
                    .into_iter()
                    .all(|name| identifier(name))
                && owned_loopback
                && !route.fallback
                && route.external_routes.is_empty()
                && !self.hosted_admission
                && !self.authorizes_ada30,
            "Plexus scope must cover the pinned owned test upstream only",
        )
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
struct Binding {
    scope_sha256: String,
    environment_sha256: String,
}

#[derive(Deserialize, Serialize)]
struct Status {
    environment_sha256: String,
    expires_unix: Option<i64>,
    hosted_admission: bool,
    measured_unix: i64,
    remaining_slots: u64,
    running: bool,
    session: String,
    start_before_unix: i64,
    started_unix: Option<i64>,
    state: String,
    used_or_reserved: u64,
}

impl Status {
    fn verify(&self, scope: &Scope, binding: &Binding, now: i64, used: u64) -> Result<()> {
        require(
            self.environment_sha256 == binding.environment_sha256
                && self.session == scope.session
                && self.start_before_unix == scope.start_before_unix
                && self.measured_unix.abs_diff(now) <= CLOCK_TOLERANCE as u64
                && self.used_or_reserved == used
                && self.remaining_slots.checked_add(used) == Some(scope.request_slots)
                && !self.hosted_admission
                && !self.running,
            "Plexus controller observation is stale or differs from the bound environment, scope or budget",
        )?;
        require(
            match (self.started_unix, self.expires_unix) {
                (None, None) => used == 0 && self.state == "armed" && now < self.start_before_unix,
                (Some(start), Some(end)) => {
                    used > 0
                        && self.state == "active"
                        && start <= now
                        && start < self.start_before_unix
                        && start.checked_add(scope.duration_seconds) == Some(end)
                        && now < end
                }
                _ => false,
            },
            "Plexus controller grant is unavailable or expired",
        )
    }
}

#[derive(Deserialize)]
struct Check {
    integrity: String,
    status: Status,
}

#[derive(Deserialize)]
struct History {
    newest_first: Vec<Observation>,
    status: Status,
}

#[derive(Deserialize)]
struct Observation {
    operation: String,
    passed: bool,
    reserved_this_operation: u64,
    session: Status,
    started_unix: i64,
}

impl History {
    fn verify(
        &self,
        scope: &Scope,
        binding: &Binding,
        operation: Operation,
        spent: u64,
        started: i64,
        finished: i64,
    ) -> Result<()> {
        let index = SEQUENCE
            .iter()
            .position(|(case, _)| *case == operation)
            .ok_or("not a Plexus drill case")?;
        let total: u64 = SEQUENCE[..=index].iter().map(|(_, slots)| slots).sum();
        let step = self
            .newest_first
            .first()
            .ok_or("missing Plexus history event")?;
        self.status.verify(scope, binding, finished, total)?;
        require(
            step.operation == operation.name()
                && step.passed
                && step.reserved_this_operation == spent
                && step.started_unix >= started - CLOCK_TOLERANCE
                && step.started_unix <= finished + CLOCK_TOLERANCE
                && step.session.started_unix == self.status.started_unix
                && step.session.measured_unix >= step.started_unix,
            "Plexus history does not confirm a fresh successful case",
        )?;
        step.session.verify(scope, binding, finished, total)
    }
}

#[derive(Deserialize, Serialize)]
struct Record {
    operation: String,
    binding: Binding,
    started_unix: i64,
    finished_unix: i64,
    exit_status: u8,
    response: Value,
    history: Value,
}

impl Record {
    fn verify(
        &self,
        operation: Operation,
        scope: &Scope,
        binding: &Binding,
        spent: u64,
    ) -> Result<()> {
        require(
            self.binding == *binding && self.operation == operation.name(),
            "Plexus record belongs to a different operation or environment",
        )?;
        if self.exit_status != 0 {
            return Err(format!(
                "Plexus {} failed with status {}",
                self.operation, self.exit_status
            )
            .into());
        }
        let history: History = serde_json::from_value(self.history.clone())?;
        history.verify(
            scope,
            binding,
            operation,
            spent,
            self.started_unix,
            self.finished_unix,
        )
    }
}

fn now() -> i64 {
    DateTime::<Utc>::from(SystemTime::now()).timestamp()
}

fn digest(value: &str) -> bool {
    sha256_digest(&format!("sha256:{value}"))
}

fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn save(file: &mut fs::File, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn new_record(directory: &Path, operation: Operation) -> Result<fs::File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join(format!("{}.json", operation.name())))?)
}

pub(crate) fn run(scope_path: &Path, socket: &Path, name: &str, directory: &Path) -> Result<()> {
    let controller = Controller::new(socket);
    if name == Operation::Stop.name() {
        // Shutdown must still reach the controller if the scope or evidence store fails.
        let response = controller.plexus(Operation::Stop)?;
        let status = controller.plexus(Operation::Status)?;
        save(
            &mut new_record(directory, Operation::Stop)?,
            &serde_json::json!({ "response": response, "status": status }),
        )?;
        let response: Status = serde_json::from_value(response)?;
        let status: Status = serde_json::from_value(status)?;
        return require(
            response.state == "closed"
                && status.state == "closed"
                && !response.running
                && !status.running
                && !response.hosted_admission
                && !status.hosted_admission
                && response.session == status.session
                && response.environment_sha256 == status.environment_sha256
                && status.measured_unix.abs_diff(now()) <= CLOCK_TOLERANCE as u64,
            "Plexus controller did not confirm closure",
        );
    }

    let scope_bytes = fs::read(scope_path)?;
    let approved: Value = serde_json::from_slice(&scope_bytes)?;
    let scope: Scope = serde_json::from_slice(&scope_bytes)?;
    scope.validate()?;
    require(
        controller.plexus(Operation::Scope)? == approved,
        "Plexus controller scope differs from the operator-approved scope",
    )?;

    let scope_sha256 = sha256(&serde_json::to_vec(&approved)?);
    if name == Operation::Check.name() {
        let checked: Check = serde_json::from_value(controller.plexus(Operation::Check)?)?;
        require(
            checked.integrity == "verified" && digest(&checked.status.environment_sha256),
            "Plexus controller could not verify the pinned environment",
        )?;
        let binding = Binding {
            scope_sha256,
            environment_sha256: checked.status.environment_sha256.clone(),
        };
        checked.status.verify(&scope, &binding, now(), 0)?;
        return save(&mut new_record(directory, Operation::Check)?, &binding);
    }

    let binding: Binding = serde_json::from_reader(fs::File::open(directory.join("check.json"))?)?;
    require(
        binding.scope_sha256 == scope_sha256,
        "Plexus drill receipt belongs to a different scope or route",
    )?;
    if let Some(operation) = [Operation::Alerts, Operation::History]
        .into_iter()
        .find(|operation| operation.name() == name)
    {
        let response = controller.plexus(operation)?;
        return save(&mut new_record(directory, operation)?, &response);
    }

    let index = SEQUENCE
        .iter()
        .position(|(operation, _)| operation.name() == name)
        .ok_or("unknown Plexus qualification operation")?;
    for (previous, spent) in &SEQUENCE[..index] {
        let file = fs::File::open(directory.join(format!("{}.json", previous.name())))?;
        let record: Record = serde_json::from_reader(file)?;
        record.verify(*previous, &scope, &binding, *spent)?;
    }
    let used = SEQUENCE[..index].iter().map(|(_, slots)| slots).sum();
    let status: Status = serde_json::from_value(controller.plexus(Operation::Status)?)?;
    status.verify(&scope, &binding, now(), used)?;

    let (operation, spent) = SEQUENCE[index];
    let mut file = new_record(directory, operation)?;
    let started_unix = now();
    let (exit_status, response) = controller.plexus_result(operation)?;
    let history = controller.plexus(Operation::History);
    let record = Record {
        operation: operation.name().into(),
        binding,
        started_unix,
        finished_unix: now(),
        exit_status,
        response,
        history: history.unwrap_or(Value::Null),
    };
    save(&mut file, &record)?;
    record.verify(operation, &scope, &record.binding, spent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_790_000_000;
    const ENVIRONMENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn approved_scope() -> Value {
        json!({
            "session": "owned-test-grant",
            "issue": "ADA-75",
            "owner": "Fixture owner",
            "operator": "Fixture operator",
            "authorization": "Run a single isolated synthetic test.",
            "start_before_unix": NOW + 60,
            "duration_seconds": 14_400,
            "request_slots": 100,
            "cost_limit_usd": 0,
            "first_operation": "drill",
            "gateway": "Plexus",
            "license": "MIT",
            "revision": REVISION,
            "gateway_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "targets": ["isolated synthetic service"],
            "data": "Fixed synthetic markers.",
            "stop": "Close the session on failed qualification.",
            "hosted_admission": false,
            "authorizes_ada30": false,
            "route": {
                "provider": "owned-provider",
                "alias": "owned-alias",
                "upstream": "owned-stub",
                "destination": "http://127.0.0.1:1234/v1",
                "fallback": false,
                "external_routes": []
            }
        })
    }

    fn scope() -> Scope {
        serde_json::from_value(approved_scope()).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            scope_sha256: sha256(&serde_json::to_vec(&approved_scope()).unwrap()),
            environment_sha256: ENVIRONMENT.into(),
        }
    }

    fn armed() -> Status {
        Status {
            environment_sha256: ENVIRONMENT.into(),
            expires_unix: None,
            hosted_admission: false,
            measured_unix: NOW,
            remaining_slots: 100,
            running: false,
            session: "owned-test-grant".into(),
            start_before_unix: NOW + 60,
            started_unix: None,
            state: "armed".into(),
            used_or_reserved: 0,
        }
    }

    #[test]
    fn scope_refuses_external_routes_and_unreviewed_authority() {
        scope().validate().unwrap();
        for (pointer, value) in [
            ("/route/destination", json!("https://external.example/v1")),
            ("/route/fallback", json!(true)),
            ("/route/external_routes", json!(["unexpected"])),
            ("/hosted_admission", json!(true)),
            ("/authorizes_ada30", json!(true)),
            ("/cost_limit_usd", json!(1)),
            ("/revision", json!("unreviewed")),
            ("/targets", json!([])),
            ("/data", json!(" ")),
            ("/license", json!("unreviewed")),
        ] {
            let mut changed = approved_scope();
            *changed.pointer_mut(pointer).unwrap() = value;
            let changed: Scope = serde_json::from_value(changed).unwrap();
            assert!(changed.validate().is_err(), "{pointer}");
        }
    }

    #[test]
    fn changed_gateway_provider_or_route_invalidates_binding() {
        for (pointer, value) in [
            ("/gateway_sha256", json!(ENVIRONMENT)),
            ("/route/provider", json!("another-provider")),
            ("/route/destination", json!("http://127.0.0.1:1235/v1")),
            ("/route/upstream", json!("another-model")),
        ] {
            let mut changed = approved_scope();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_ne!(
                sha256(&serde_json::to_vec(&changed).unwrap()),
                binding().scope_sha256,
                "{pointer}"
            );
        }
    }

    fn completed_case(index: usize) -> Record {
        let (case, spent) = SEQUENCE[index];
        let total: u64 = SEQUENCE[..=index].iter().map(|(_, slots)| slots).sum();
        let mut status = armed();
        status.state = "active".into();
        status.started_unix = Some(NOW - 5);
        status.expires_unix = Some(NOW - 5 + scope().duration_seconds);
        status.used_or_reserved = total;
        status.remaining_slots -= total;
        Record {
            operation: case.name().into(),
            binding: binding(),
            started_unix: NOW - 1,
            finished_unix: NOW,
            exit_status: 0,
            response: json!({}),
            history: json!({
                "status": status,
                "newest_first": [{
                    "operation": case.name(),
                    "passed": true,
                    "reserved_this_operation": spent,
                    "session": status,
                    "started_unix": NOW - 1,
                }],
            }),
        }
    }

    #[test]
    fn every_drill_case_requires_controller_success_and_fresh_history() {
        for (index, (case, spent)) in SEQUENCE.into_iter().enumerate() {
            let mut record = completed_case(index);
            let scope = scope();
            let binding = binding();
            let verify = |record: &Record| record.verify(case, &scope, &binding, spent);
            verify(&record).unwrap();
            record.exit_status = 1;
            assert!(verify(&record).is_err(), "{case:?}");
            record.exit_status = 0;
            record.history["newest_first"][0]["passed"] = json!(false);
            assert!(verify(&record).is_err(), "{case:?}");
            record.history["newest_first"][0]["passed"] = json!(true);
            record.history["newest_first"][0]["started_unix"] = json!(NOW - 5);
            assert!(verify(&record).is_err(), "{case:?}");
            record.history = Value::Null;
            assert!(verify(&record).is_err(), "{case:?}");
        }
    }

    #[test]
    fn old_or_mismatched_drill_history_does_not_advance_the_sequence() {
        let mut record = completed_case(0);
        let scope = scope();
        let mut binding = binding();
        let verify = |record: &Record, binding: &Binding| {
            record.verify(Operation::Drill, &scope, binding, 17)
        };
        binding.environment_sha256 = "drifted".into();
        assert!(verify(&record, &binding).is_err());

        let binding = self::binding();
        record.history["newest_first"][0]["session"]["started_unix"] = json!(NOW - 10);
        assert!(verify(&record, &binding).is_err());
        record = completed_case(0);
        record.history["newest_first"][0]["reserved_this_operation"] = json!(16);
        assert!(verify(&record, &binding).is_err());
    }

    #[test]
    fn controller_refuses_stale_environment_busy_expired_or_mismatched_budget() {
        let scope = scope();
        let binding = binding();
        let verify = |status: Status, now, spent| status.verify(&scope, &binding, now, spent);
        verify(armed(), NOW, 0).unwrap();

        let mut status = armed();
        status.environment_sha256 = "changed".into();
        assert!(verify(status, NOW, 0).is_err());

        let mut status = armed();
        status.running = true;
        assert!(verify(status, NOW, 0).is_err());

        let mut status = armed();
        status.measured_unix -= 3;
        assert!(verify(status, NOW, 0).is_err());

        let mut status = armed();
        status.measured_unix = scope.start_before_unix;
        assert!(verify(status, scope.start_before_unix, 0).is_err());

        let mut status = armed();
        status.remaining_slots = 0;
        assert!(verify(status, NOW, 0).is_err());

        let mut status = armed();
        status.state = "active".into();
        status.started_unix = Some(NOW - 1);
        status.expires_unix = Some(NOW - 1 + scope.duration_seconds);
        status.used_or_reserved = 17;
        status.remaining_slots = 83;
        verify(status, NOW, 17).unwrap();

        let mut status = armed();
        status.state = "closed".into();
        assert!(verify(status, NOW, 0).is_err());
    }
}
