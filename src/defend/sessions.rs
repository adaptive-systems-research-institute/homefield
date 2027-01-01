//! End the SSH sessions that an address has open on this host.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use rustix::process::{Pid, Signal, kill_process};
use serde_json::{Map, Value};

use crate::{
    actuation::{
        ActuationError, Adapter, Capability, Operation,
        dispatch::{Attempt, Effect},
    },
    authority::broker::LocalEstate,
    ledger::ResultKind,
};

use super::receipt::Receipts;

pub(super) const END: &str = "end_sessions";
pub(super) const OPEN: &str = "sessions_open";
pub(super) const END_READER: &str = "end_decoy_session";
pub(super) const DECOY_OPEN: &str = "decoy_session_open";
const ESTABLISHED: &str = "01";
const LISTEN: &str = "0A";
const STOPPING: &str = "stopping";
const READERS: &str = "readers";

/// Which sessions of an address an action is about.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Which {
    All,
    /// Only those in which someone opened the decoy file.
    ReadDecoy,
}

impl Which {
    fn action(self) -> &'static str {
        match self {
            Self::All => END,
            Self::ReadDecoy => END_READER,
        }
    }

    fn fact(self) -> &'static str {
        match self {
            Self::All => OPEN,
            Self::ReadDecoy => DECOY_OPEN,
        }
    }
}

pub(super) struct End;

impl Adapter for End {
    const ID: &'static str = "session-control";
    const ACTION_TYPE: &'static str = END;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

pub(super) struct EndReader;

impl Adapter for EndReader {
    const ID: &'static str = End::ID;
    const ACTION_TYPE: &'static str = END_READER;

    fn execute(
        &mut self,
        operation: Operation<'_>,
        capability: &mut Capability<'_>,
    ) -> Result<(), ActuationError> {
        capability.apply(operation)
    }
}

/// The sessions of one address on one service.
pub(super) struct Sessions {
    pub(super) service: &'static str,
    pub(super) address: IpAddr,
    pub(super) which: Which,
    /// The asset that the gate found behind the address, or none.
    pub(super) resolved: Option<String>,
    pub(super) receipts: PathBuf,
}

impl Sessions {
    fn effect(&self, at: chrono::DateTime<chrono::Utc>) -> Effect {
        let fact = self.which.fact();
        let state = |open: bool| Map::from_iter([(fact.to_owned(), Value::Bool(open))]);
        Effect {
            at,
            result: ResultKind::Applied,
            before: state(true),
            after: state(false),
        }
    }
}

impl LocalEstate for Sessions {
    fn accepts(&self, operation: Operation<'_>) -> bool {
        let requested = format!("ip_address:{}", self.address);
        operation.adapter == End::ID
            && operation.action_type == self.which.action()
            && operation.verb == "stop"
            && operation.requested_target == requested
            && operation.target == self.resolved.as_deref().unwrap_or(&requested)
            && operation.arguments == &serde_json::json!({"where": self.service})
    }

    fn apply(&mut self, attempt: Attempt<'_>) -> io::Result<Effect> {
        if attempt.undo_of.is_some() || !self.accepts(attempt.operation) {
            return Err(io::Error::other("operation outside session scope"));
        }
        let receipts = Receipts::open(self.receipts.clone())?;
        receipts.write(self.address, attempt.decision, attempt.at, false)?;
        end(&self.receipts, self.address, self.which)?;
        receipts.write(self.address, attempt.decision, attempt.at, true)?;
        Ok(self.effect(attempt.at))
    }

    fn recover(&mut self, attempt: Attempt<'_>) -> io::Result<Option<Effect>> {
        let receipt =
            Receipts::open(self.receipts.clone())?.read(self.address, attempt.decision)?;
        Ok(match receipt {
            Some(receipt)
                if receipt.applied || !open_from(&self.receipts, self.address, self.which)? =>
            {
                Some(self.effect(receipt.at))
            }
            _ => None,
        })
    }
}

/// Whether an SSH server process still serves a connection from the address, or
/// an interrupted end left some of its processes behind.
pub(super) fn open_from(receipts: &Path, address: IpAddr, which: Which) -> io::Result<bool> {
    let processes = processes()?;
    Ok(!chosen(receipts, address, which, &processes)?.is_empty()
        || !Recorded::stopping(receipts, address)
            .left(&processes)?
            .is_empty())
}

/// The server processes of the sessions that an action is about.
fn chosen(
    receipts: &Path,
    address: IpAddr,
    which: Which,
    processes: &BTreeMap<u32, Process>,
) -> io::Result<BTreeSet<u32>> {
    let mut found = servers(Some(address), processes)?;
    if which == Which::ReadDecoy {
        let readers = Recorded(receipts.join(READERS)).left(processes)?;
        found.retain(|server| readers.contains(server));
    }
    Ok(found)
}

/// Remember the session that this process belongs to, if it is in one.
pub(super) fn record_reader(receipts: &Path, process: u32) -> io::Result<()> {
    let processes = processes()?;
    let session: Vec<u32> = servers(None, &processes)?
        .into_iter()
        .filter(|server| with_members(BTreeSet::from([*server]), &processes).contains(&process))
        .collect();
    if session.is_empty() {
        return Ok(());
    }
    let record = Recorded(receipts.join(READERS));
    let mut readers = record.left(&processes)?;
    readers.extend(session);
    record.write(&readers, &processes)
}

/// The addresses whose processes an interrupted end left behind.
pub(super) fn left_behind(receipts: &Path) -> io::Result<Vec<IpAddr>> {
    let entries = match fs::read_dir(receipts.join(STOPPING)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let processes = processes()?;
    let mut found = Vec::new();
    for entry in entries {
        let name = entry?.file_name();
        if let Some(address) = name.to_str().and_then(|name| name.parse().ok())
            && !Recorded::stopping(receipts, address)
                .left(&processes)?
                .is_empty()
        {
            found.push(address);
        }
    }
    Ok(found)
}

/// Processes written to a file, to be found again later.
struct Recorded(PathBuf);

impl Recorded {
    /// The processes that an end of sessions stops, written before it stops
    /// them. A crash in between cannot lose them, even once their connection
    /// is gone.
    fn stopping(receipts: &Path, address: IpAddr) -> Self {
        Self(receipts.join(STOPPING).join(address.to_string()))
    }

    /// Those that still run. The start time tells a process from a later one
    /// that has the same ID.
    fn left(&self, processes: &BTreeMap<u32, Process>) -> io::Result<BTreeSet<u32>> {
        let record = match fs::read(&self.0) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
            Err(error) => return Err(error),
        };
        // An earlier version kept no boot ID, so its record proves nothing
        // about the processes that run now.
        let Ok((boot, recorded)) = serde_json::from_slice::<(String, BTreeMap<u32, u64>)>(&record)
        else {
            return Ok(BTreeSet::new());
        };
        // Start times count from the start of the host, which ends them all.
        if boot != boot_id()? {
            return Ok(BTreeSet::new());
        }
        Ok(recorded
            .into_iter()
            .filter(|(id, started)| {
                processes
                    .get(id)
                    .is_some_and(|process| process.started == *started && !process.ended)
            })
            .map(|(id, _)| id)
            .collect())
    }

    fn write(&self, members: &BTreeSet<u32>, processes: &BTreeMap<u32, Process>) -> io::Result<()> {
        let recorded: BTreeMap<u32, u64> = members
            .iter()
            .filter_map(|id| Some((*id, processes.get(id)?.started)))
            .collect();
        let directory = self.0.parent().expect("a file in a directory");
        fs::create_dir_all(directory)?;
        let mut pending = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut pending, &(boot_id()?, recorded))?;
        pending.as_file().sync_all()?;
        pending.persist(&self.0)?;
        fs::File::open(directory)?.sync_all()
    }

    fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.0) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

fn boot_id() -> io::Result<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
}

/// Stop every process of the sessions before killing any, so that none can
/// start another one that is missed.
fn end(receipts: &Path, address: IpAddr, which: Which) -> io::Result<()> {
    let own = std::process::id();
    let stopping = Recorded::stopping(receipts, address);
    let mut stopped = BTreeSet::new();
    loop {
        let processes = processes()?;
        let mut members = chosen(receipts, address, which, &processes)?;
        members.extend(stopping.left(&processes)?);
        members.extend(stopped.iter().copied());
        let members = with_members(members, &processes);
        if members.contains(&own) || members.contains(&1) {
            for process in &stopped {
                signal(*process, Signal::CONT)?;
            }
            stopping.clear()?;
            return Err(io::Error::other("Homefield runs in one of these sessions"));
        }
        let new: Vec<u32> = members.difference(&stopped).copied().collect();
        if new.is_empty() {
            break;
        }
        stopping.write(&members, &processes)?;
        for process in new {
            signal(process, Signal::STOP)?;
            stopped.insert(process);
        }
    }
    for process in stopped {
        signal(process, Signal::KILL)?;
    }
    // The kernel closes the sockets as it takes the processes down.
    for _ in 0..50 {
        if !open_from(receipts, address, which)? {
            return stopping.clear();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

fn signal(process: u32, signal: Signal) -> io::Result<()> {
    let Some(pid) = i32::try_from(process).ok().and_then(Pid::from_raw) else {
        return Ok(());
    };
    match kill_process(pid, signal) {
        // It ended by itself.
        Err(rustix::io::Errno::SRCH) => Ok(()),
        result => Ok(result?),
    }
}

struct Process {
    parent: u32,
    /// In clock ticks since the host started.
    started: u64,
    /// Only its entry is left, until its parent collects it.
    ended: bool,
    name: String,
    root: bool,
    /// The systemd scope of the login that started the process.
    scope: Option<String>,
    /// The systemd slice of the user it runs for.
    slice: Option<String>,
    /// The unit of the user's own systemd manager that it belongs to, outside
    /// every login.
    managed: Option<String>,
}

impl Process {
    /// Its user's slice and the unit in it. Two users can have units of the
    /// same name.
    fn user_unit(&self) -> Option<(&str, &str)> {
        Some((self.slice.as_deref()?, self.managed.as_deref()?))
    }
}

fn processes() -> io::Result<BTreeMap<u32, Process>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        // A process can end while it is being read.
        let path = entry.path();
        let (Ok(stat), Ok(metadata)) = (fs::read_to_string(path.join("stat")), entry.metadata())
        else {
            continue;
        };
        let cgroup = fs::read_to_string(path.join("cgroup")).unwrap_or_default();
        if let Some(stat) = parse_stat(&stat) {
            found.insert(
                id,
                Process {
                    parent: stat.parent,
                    started: stat.started,
                    ended: stat.state == "Z",
                    name: stat.name.into(),
                    root: metadata.uid() == 0,
                    scope: login_scope(&cgroup).map(Into::into),
                    slice: unit(&cgroup, "user-", ".slice").map(Into::into),
                    managed: user_unit(&cgroup).map(Into::into),
                },
            );
        }
    }
    Ok(found)
}

struct Stat<'a> {
    name: &'a str,
    state: &'a str,
    parent: u32,
    started: u64,
}

/// A process chooses its own name, which can hold spaces and parentheses.
fn parse_stat(stat: &str) -> Option<Stat<'_>> {
    let (start, end) = (stat.find('(')?, stat.rfind(')')?);
    let mut fields = stat.get(end + 1..)?.split_whitespace();
    Some(Stat {
        name: stat.get(start + 1..end)?,
        state: fields.next()?,
        parent: fields.next()?.parse().ok()?,
        started: fields.nth(17)?.parse().ok()?,
    })
}

fn login_scope(cgroup: &str) -> Option<&str> {
    unit(cgroup, "session-", ".scope")
}

fn unit<'a>(cgroup: &'a str, start: &str, end: &str) -> Option<&'a str> {
    cgroup
        .lines()
        .flat_map(|line| line.split('/'))
        .find(|part| part.starts_with(start) && part.ends_with(end))
}

/// The manager is in a unit of its own, `init.scope`.
fn user_unit(cgroup: &str) -> Option<&str> {
    let (_, below) = cgroup.split_once("/user@")?;
    let below = below.lines().next()?;
    below
        .split('/')
        .skip(1)
        .find(|part| part.ends_with(".service") || part.ends_with(".scope"))
}

/// The root processes of the SSH server that hold a connection from the
/// address, or from any address. Another user cannot pass for one, and the listener is not one.
fn servers(
    address: Option<IpAddr>,
    processes: &BTreeMap<u32, Process>,
) -> io::Result<BTreeSet<u32>> {
    let (mut connected, mut listening) = (BTreeSet::new(), BTreeSet::new());
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let listed = match fs::read_to_string(table) {
            Ok(listed) => listed,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for socket in listed.lines().skip(1).filter_map(parse_socket) {
            if socket.state == LISTEN {
                listening.insert(socket.name);
            } else if socket.state == ESTABLISHED
                && address.is_none_or(|address| socket.remote == address)
            {
                connected.insert(socket.name);
            }
        }
    }
    let mut found = BTreeSet::new();
    if connected.is_empty() {
        return Ok(found);
    }
    for (id, process) in processes {
        if !process.root || !process.name.starts_with("sshd") {
            continue;
        }
        let Ok(files) = fs::read_dir(format!("/proc/{id}/fd")) else {
            continue;
        };
        let open: BTreeSet<String> = files
            .flatten()
            .filter_map(|file| fs::read_link(file.path()).ok()?.to_str().map(Into::into))
            .collect();
        if !open.is_disjoint(&connected) && open.is_disjoint(&listening) {
            found.insert(*id);
        }
    }
    Ok(found)
}

struct Socket<'a> {
    remote: IpAddr,
    state: &'a str,
    /// As a link in `/proc/<pid>/fd` names it.
    name: String,
}

fn parse_socket(line: &str) -> Option<Socket<'_>> {
    let mut fields = line.split_whitespace().skip(2);
    let (remote, _) = fields.next()?.split_once(':')?;
    let state = fields.next()?;
    let inode = fields.nth(5)?;
    // The kernel prints each 32-bit word of an address in host order.
    let mut bytes = Vec::new();
    for word in remote.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(word).ok()?, 16).ok()?;
        bytes.extend(word.to_ne_bytes());
    }
    let remote = match bytes.len() {
        4 => IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
        _ => IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
    };
    Some(Socket {
        remote: remote.to_canonical(),
        state,
        name: format!("socket:[{inode}]"),
    })
}

/// Add every process below these, every process of the same logins, and what
/// those logins had the user's systemd manager start. The login's scope may
/// first appear on a process below the connection's own.
fn with_members(mut members: BTreeSet<u32>, processes: &BTreeMap<u32, Process>) -> BTreeSet<u32> {
    loop {
        let scopes: BTreeSet<&str> = members
            .iter()
            .filter_map(|id| processes.get(id)?.scope.as_deref())
            .collect();
        let units = started_units(&members, &scopes, processes);
        let found: Vec<u32> = processes
            .iter()
            .filter(|(id, process)| {
                !members.contains(id)
                    && (members.contains(&process.parent)
                        || process
                            .user_unit()
                            .is_some_and(|unit| units.contains(&unit))
                        || process
                            .scope
                            .as_deref()
                            .is_some_and(|scope| scopes.contains(scope)))
            })
            .map(|(id, _)| *id)
            .collect();
        if found.is_empty() {
            return members;
        }
        members.extend(found);
    }
}

/// The units that the users' systemd managers started since these logins. All
/// logins of a user share one manager, and it does not say which of them asked
/// for a unit. So a unit counts only if the user has no other login open, and
/// only if nothing in it ran before the first of these.
fn started_units<'a>(
    members: &BTreeSet<u32>,
    scopes: &BTreeSet<&str>,
    processes: &'a BTreeMap<u32, Process>,
) -> BTreeSet<(&'a str, &'a str)> {
    let mut since = BTreeMap::new();
    for process in members.iter().filter_map(|id| processes.get(id)) {
        if let (Some(slice), Some(_)) = (process.slice.as_deref(), &process.scope) {
            let first = since.entry(slice).or_insert(process.started);
            *first = process.started.min(*first);
        }
    }
    for process in processes.values() {
        // Root holds a login open. What a past login left behind has no such
        // process, and an intruder can leave some.
        if let (Some(slice), Some(scope)) = (process.slice.as_deref(), process.scope.as_deref())
            && process.root
            && !process.ended
            && !scopes.contains(scope)
        {
            since.remove(slice);
        }
    }
    let (mut new, mut old) = (BTreeSet::new(), BTreeSet::new());
    for process in processes.values() {
        if let Some(unit) = process.user_unit()
            && let Some(since) = since.get(unit.0)
        {
            if process.started >= *since {
                new.insert(unit);
            } else {
                old.insert(unit);
            }
        }
    }
    &new - &old
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_socket_line() {
        let line = "   1: 0100007F:08AE 050200C0:D431 01 00000000:00000000 02:000A 00000000     0        0 4242 4 0000";
        let socket = parse_socket(line).unwrap();
        if cfg!(target_endian = "little") {
            assert_eq!(socket.remote, "192.0.2.5".parse::<IpAddr>().unwrap());
        }
        assert_eq!((socket.state, &*socket.name), ("01", "socket:[4242]"));
        let mapped = line.replace(" 050200C0:", " 0000000000000000FFFF0000050200C0:");
        assert_eq!(parse_socket(&mapped).unwrap().remote, socket.remote);
    }

    #[test]
    fn reads_a_process_that_names_itself() {
        let stat = "7 (a) S 1 (b) T 42 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 2200 23";
        let stat = parse_stat(stat).unwrap();
        assert_eq!(
            (stat.name, stat.state, stat.parent, stat.started),
            ("a) S 1 (b", "T", 42, 2200)
        );
        assert_eq!(
            login_scope("0::/user.slice/user-0.slice/session-5.scope/x\n"),
            Some("session-5.scope")
        );
        assert_eq!(login_scope("0::/system.slice/ssh.service\n"), None);
    }

    #[test]
    fn a_session_is_its_processes_and_its_login() {
        let process = |parent, scope: Option<&str>| Process {
            parent,
            started: 1,
            ended: false,
            name: "x".into(),
            root: false,
            scope: scope.map(Into::into),
            slice: None,
            managed: None,
        };
        let processes = BTreeMap::from([
            (1, process(0, None)),
            (10, process(1, None)),
            (20, process(10, Some("session-5.scope"))),
            (21, process(20, Some("session-5.scope"))),
            (22, process(21, None)),
            // Detached from its parent, and still in the login's scope.
            (23, process(1, Some("session-5.scope"))),
            (30, process(10, Some("session-6.scope"))),
            (31, process(30, Some("session-6.scope"))),
        ]);
        assert_eq!(
            with_members(BTreeSet::from([20]), &processes),
            BTreeSet::from([20, 21, 22, 23])
        );
        // The connection's own process is outside the scopes it leads to.
        assert_eq!(
            with_members(BTreeSet::from([10]), &processes),
            BTreeSet::from([10, 20, 21, 22, 23, 30, 31])
        );
        assert!(with_members(BTreeSet::new(), &processes).is_empty());
    }

    #[test]
    fn a_session_includes_what_the_user_manager_started_for_it() {
        let process = |started, root, unit: &str| {
            let cgroup = format!("0::/user.slice/user-1001.slice/{unit}\n");
            Process {
                parent: 1,
                started,
                ended: false,
                name: "x".into(),
                root,
                scope: login_scope(&cgroup).map(Into::into),
                slice: super::unit(&cgroup, "user-", ".slice").map(Into::into),
                managed: user_unit(&cgroup).map(Into::into),
            }
        };
        let mut processes = BTreeMap::from([
            (10, process(50, true, "session-5.scope")),
            (11, process(51, false, "session-5.scope")),
            // A lingering manager and a service, both from before the login.
            // The service has since started a worker.
            (19, process(39, false, "user@1001.service/init.scope")),
            (
                20,
                process(40, false, "user@1001.service/app.slice/old.service"),
            ),
            (
                22,
                process(61, false, "user@1001.service/app.slice/old.service"),
            ),
            (
                21,
                process(60, false, "user@1001.service/app.slice/run-1.service"),
            ),
            // Left behind by a login that is over.
            (30, process(45, false, "session-4.scope")),
        ]);
        let members = |processes: &_| with_members(BTreeSet::from([10]), processes);
        assert_eq!(members(&processes), BTreeSet::from([10, 11, 21]));

        // Another open login of the same user may have asked for it.
        processes.insert(40, process(55, true, "session-6.scope"));
        assert_eq!(members(&processes), BTreeSet::from([10, 11]));
        assert_eq!(
            with_members(BTreeSet::from([10, 40]), &processes),
            BTreeSet::from([10, 11, 21, 40])
        );
    }

    #[test]
    fn finishes_an_end_that_a_crash_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let address = "192.0.2.4".parse().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let running = processes().unwrap();
        let stopping = Recorded::stopping(dir.path(), address);
        stopping
            .write(&BTreeSet::from([child.id()]), &running)
            .unwrap();
        signal(child.id(), Signal::STOP).unwrap();
        // The connection is gone, and one process of the session is not.
        assert!(open_from(dir.path(), address, Which::All).unwrap());
        assert_eq!(left_behind(dir.path()).unwrap(), [address]);

        end(dir.path(), address, Which::All).unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(!open_from(dir.path(), address, Which::All).unwrap());
        assert!(left_behind(dir.path()).unwrap().is_empty());

        // A later process with the same ID is left alone, as is one that
        // started equally long after another start of the host.
        let own = std::process::id();
        let started = processes().unwrap()[&own].started;
        for (boot, started, found) in [
            (boot_id().unwrap(), started, true),
            (boot_id().unwrap(), started + 1, false),
            ("another".into(), started, false),
        ] {
            let record = (boot, BTreeMap::from([(own, started)]));
            fs::write(&stopping.0, serde_json::to_vec(&record).unwrap()).unwrap();
            assert_eq!(open_from(dir.path(), address, Which::All).unwrap(), found);
        }
        // The record of an earlier version does not stop recovery.
        fs::write(&stopping.0, format!("{{\"{own}\":{started}}}")).unwrap();
        assert!(!open_from(dir.path(), address, Which::All).unwrap());
        assert!(left_behind(dir.path()).unwrap().is_empty());
    }
}
