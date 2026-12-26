//! A disconnected service enforces a rule before answering a client request.

use super::{AddressRules, RuleUpdate, Snapshot, observation};
use chrono::{DateTime, Utc};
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
const SERVER_TEST: &str = "hold_range::service::serve_fixture";
const CONTENT: &str = "200 synthetic-service";
const DENIED: &str = "403 address-denied";

#[derive(Clone, Copy, Debug)]
pub(super) enum Format {
    Map,
    Markers,
}

type Rules = BTreeMap<IpAddr, String>;

impl Format {
    fn initialize(self, path: &Path) -> io::Result<()> {
        match self {
            Self::Map => Self::publish(path, &serde_json::to_vec(&Rules::new())?),
            Self::Markers => fs::create_dir(path),
        }
    }

    fn read(self, path: &Path, address: IpAddr) -> io::Result<Option<String>> {
        match self {
            Self::Map => {
                let mut rules: Rules = serde_json::from_slice(&fs::read(path)?)?;
                Ok(rules.remove(&address))
            }
            Self::Markers => {
                let rule = path.join(address.to_string());
                match fs::read_to_string(rule) {
                    Ok(value) => Ok(Some(value)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound && path.is_dir() => {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn set(self, path: &Path, address: IpAddr, value: Option<&str>) -> io::Result<()> {
        match self {
            Self::Map => {
                let mut rules: Rules = serde_json::from_slice(&fs::read(path)?)?;
                match value {
                    Some(value) => rules.insert(address, value.to_owned()),
                    None => rules.remove(&address),
                };
                Self::publish(path, &serde_json::to_vec(&rules)?)
            }
            Self::Markers => {
                let rule = path.join(address.to_string());
                match value {
                    Some(value) => Self::publish(&rule, value.as_bytes()),
                    None => fs::remove_file(rule),
                }
            }
        }
    }

    fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        pending.write_all(bytes)?;
        pending.persist(path)?;
        Ok(())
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
            Ok(Some(_)) => DENIED,
            Ok(None) => CONTENT,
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
        self.format.set(&self.rules, address, Some(rule)).unwrap();
    }

    pub(super) fn rule(&self, address: IpAddr) -> io::Result<Option<String>> {
        self.format.read(&self.rules, address)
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

    fn compare_exchange(
        &mut self,
        address: IpAddr,
        expected: Option<&str>,
        replacement: Option<&str>,
    ) -> io::Result<RuleUpdate> {
        let calls = if replacement.is_some() {
            &self.installs
        } else {
            &self.releases
        };
        calls.set(calls.get() + 1);
        let observed = self.rule(address)?;
        if observed.as_deref() != expected {
            return Ok(RuleUpdate::Mismatch(observed));
        }
        self.format.set(&self.rules, address, replacement)?;
        Ok(RuleUpdate::Applied)
    }

    fn observe(&mut self, address: IpAddr, now: DateTime<Utc>) -> io::Result<Snapshot> {
        observation(self, address, now)
    }
}
