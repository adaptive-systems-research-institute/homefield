//! A disconnected service enforces a rule before answering a client request.

use super::{AddressRules, RuleUpdate, Snapshot, observation};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    env, fs,
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, Shutdown},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const ROOT: &str = "HOMEFIELD_HOLD_SERVICE_ROOT";
const SERVER_TEST: &str = "hold_address_range::service::serve_fixture";
const CONTENT: &str = "200 synthetic-service";
const DENIED: &str = "403 address-denied";

#[derive(Clone, Copy, Debug)]
pub(super) enum Format {
    Map,
    Markers,
}

#[derive(Default, Deserialize, Serialize)]
struct AddressState {
    rule: Option<String>,
    installs: BTreeMap<String, DateTime<Utc>>,
}

type Rules = BTreeMap<IpAddr, AddressState>;

impl Format {
    fn initialize(self, path: &Path) -> io::Result<()> {
        match self {
            Self::Map => Self::publish(path, &serde_json::to_vec(&Rules::new())?),
            Self::Markers => fs::create_dir(path),
        }
    }

    fn read(self, path: &Path, address: IpAddr) -> io::Result<AddressState> {
        match self {
            Self::Map => {
                let mut rules: Rules = serde_json::from_slice(&fs::read(path)?)?;
                Ok(rules.remove(&address).unwrap_or_default())
            }
            Self::Markers => {
                let rule = path.join(address.to_string());
                match fs::read(rule) {
                    Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
                    Err(error) if error.kind() == io::ErrorKind::NotFound && path.is_dir() => {
                        Ok(AddressState::default())
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn set(self, path: &Path, address: IpAddr, state: AddressState) -> io::Result<()> {
        match self {
            Self::Map => {
                let mut rules: Rules = serde_json::from_slice(&fs::read(path)?)?;
                rules.insert(address, state);
                Self::publish(path, &serde_json::to_vec(&rules)?)
            }
            Self::Markers => {
                let rule = path.join(address.to_string());
                Self::publish(&rule, &serde_json::to_vec(&state)?)
            }
        }
    }

    fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        pending.write_all(bytes)?;
        pending.as_file().sync_all()?;
        pending.persist(path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()
    }
}

#[test]
fn serve_fixture() {
    let Some(root) = env::var_os(ROOT).map(PathBuf::from) else {
        return;
    };
    let format = match env::var("HOMEFIELD_HOLD_RULE_FORMAT").unwrap().as_str() {
        "Map" => Format::Map,
        "Markers" => Format::Markers,
        _ => panic!("unknown rule format"),
    };
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    for request in BufReader::new(socket.try_clone().unwrap()).lines() {
        let request = request.unwrap();
        let (route, address) = request.split_once(' ').unwrap();
        let address: IpAddr = address.parse().unwrap();
        let path = match route {
            "primary" => root.join("primary-rules"),
            "secondary" => root.join("secondary-rules"),
            _ => panic!("unknown service"),
        };
        let response = match format.read(&path, address) {
            Ok(state) if state.rule.is_some() => DENIED,
            Ok(_) => CONTENT,
            Err(_) => "503 unavailable",
        };
        writeln!(socket, "{response}").unwrap();
    }
}

pub(super) struct Service {
    client: RefCell<BufReader<UnixStream>>,
    server: Child,
    rules: PathBuf,
    format: Format,
    pub(super) installs: Cell<usize>,
    pub(super) releases: Cell<usize>,
}

impl Service {
    pub(super) fn start(root: &Path, format: Format) -> Self {
        let rules = root.join("primary-rules");
        format.initialize(&rules).unwrap();
        format.initialize(&root.join("secondary-rules")).unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(5));
        client.set_read_timeout(timeout).unwrap();
        client.set_write_timeout(timeout).unwrap();
        let executable = PathBuf::from(env::args_os().next().unwrap());
        assert!(executable.is_absolute());
        let server = Command::new(executable)
            .args(["--exact", SERVER_TEST])
            .env(ROOT, root)
            .env("HOMEFIELD_HOLD_RULE_FORMAT", format!("{format:?}"))
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            client: RefCell::new(BufReader::new(client)),
            server,
            format,
            rules,
            installs: Cell::new(0),
            releases: Cell::new(0),
        }
    }

    pub(super) fn accessible(&self, route: &str, address: IpAddr) -> io::Result<bool> {
        let mut client = self.client.borrow_mut();
        writeln!(client.get_mut(), "{route} {address}")?;
        let mut response = String::new();
        client.read_line(&mut response)?;
        match response.trim_end() {
            CONTENT => Ok(true),
            DENIED => Ok(false),
            _ => Err(io::Error::other("service did not return an access result")),
        }
    }

    /// The fixture has one writer thread. Both backends publish an atomic
    /// replacement while the independent service process reads the live file.
    pub(super) fn edit(&self, address: IpAddr, rule: &str) {
        let mut state = self.format.read(&self.rules, address).unwrap();
        state.rule = Some(rule.into());
        self.format.set(&self.rules, address, state).unwrap();
    }

    pub(super) fn rule(&self, address: IpAddr) -> io::Result<Option<String>> {
        Ok(self.format.read(&self.rules, address)?.rule)
    }

    pub(super) fn finish(mut self) {
        self.client
            .get_mut()
            .get_ref()
            .shutdown(Shutdown::Write)
            .unwrap();
        assert!(self.server.wait().unwrap().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

impl AddressRules for &Service {
    fn read(&mut self, address: IpAddr) -> io::Result<Option<String>> {
        self.rule(address)
    }

    fn install(&mut self, address: IpAddr, decision: &str, at: DateTime<Utc>) -> io::Result<()> {
        self.installs.set(self.installs.get() + 1);
        let mut state = self.format.read(&self.rules, address)?;
        if state.rule.is_some() || state.installs.contains_key(decision) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "address rule or receipt exists",
            ));
        }
        state.rule = Some(decision.into());
        state.installs.insert(decision.into(), at);
        self.format.set(&self.rules, address, state)
    }

    fn installed_at(
        &mut self,
        address: IpAddr,
        decision: &str,
    ) -> io::Result<Option<DateTime<Utc>>> {
        Ok(self
            .format
            .read(&self.rules, address)?
            .installs
            .get(decision)
            .copied())
    }

    fn release(&mut self, address: IpAddr, expected: &str) -> io::Result<RuleUpdate> {
        self.releases.set(self.releases.get() + 1);
        let mut state = self.format.read(&self.rules, address)?;
        if state.rule.as_deref() != Some(expected) {
            return Ok(RuleUpdate::Mismatch(state.rule));
        }
        state.rule = None;
        self.format.set(&self.rules, address, state)?;
        Ok(RuleUpdate::Applied)
    }

    fn observe(&mut self, address: IpAddr, now: DateTime<Utc>) -> io::Result<Snapshot> {
        observation(self, address, now)
    }
}
