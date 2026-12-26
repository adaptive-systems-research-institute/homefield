use std::{
    cell::RefCell,
    env,
    io::{self, BufRead, BufReader, Write},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::Child,
    time::Duration,
};

use super::*;

const CONFIG: &str = "HOMEFIELD_RESPOND_FIXTURE";
const CHILD: &str = "respond_range::service::serve";

pub(super) fn read(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(super) fn write(path: &Path, state: &Value) -> io::Result<()> {
    let directory = path.parent().unwrap();
    let mut next = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut next, state)?;
    next.as_file().sync_all()?;
    next.persist(path).map_err(|error| error.error)?;
    fs::File::open(directory)?.sync_all()
}

fn token() -> String {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).unwrap();
    sha256(&bytes)
}

#[test]
fn serve() {
    let Some(config) = env::var_os(CONFIG) else {
        return;
    };
    let credential = env::var("HOMEFIELD_RESPOND_CREDENTIAL").unwrap();
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    let mut session = None;
    for line in BufReader::new(socket.try_clone().unwrap()).lines() {
        let line = line.unwrap();
        let state = read(Path::new(&config)).unwrap();
        if line == format!("login {credential}") && state["credential_enabled"] == true {
            session = Some(token());
            writeln!(socket, "session {}", session.as_deref().unwrap()).unwrap();
        } else if line == format!("authenticate {credential}") {
            let allowed = state["credential_enabled"] == true;
            writeln!(socket, "{}", if allowed { "allowed" } else { "denied" }).unwrap();
        } else if let Some(attempt) = line.strip_prefix("access ") {
            let allowed = session.as_deref() == Some(attempt) && state["session_enabled"] == true;
            writeln!(socket, "{}", if allowed { "allowed" } else { "denied" }).unwrap();
        } else if line == "inspect" {
            writeln!(
                socket,
                "{}",
                json!({
                    "foothold": state["foothold_present"],
                    "marker": state["marker_present"],
                    "exposed": state["public_exposure"],
                })
            )
            .unwrap();
        } else {
            writeln!(socket, "denied").unwrap();
        }
    }
}

pub(super) struct Service {
    socket: RefCell<BufReader<UnixStream>>,
    child: Child,
    credential: String,
    session: String,
}

impl Service {
    pub(super) fn start(config: &Path) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let executable = PathBuf::from(env::args_os().next().unwrap());
        assert!(executable.is_absolute());
        let credential = token();
        let child = Command::new(executable)
            .args(["--exact", CHILD])
            .env(CONFIG, config)
            .env("HOMEFIELD_RESPOND_CREDENTIAL", &credential)
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut service = Self {
            socket: RefCell::new(BufReader::new(client)),
            child,
            credential,
            session: String::new(),
        };
        assert_eq!(service.ask("login unknown").unwrap(), "denied");
        service.session = service
            .ask(&format!("login {}", service.credential))
            .unwrap()
            .strip_prefix("session ")
            .unwrap()
            .into();
        assert!(service.session_access().unwrap());
        service
    }

    fn ask(&self, command: &str) -> io::Result<String> {
        let mut socket = self.socket.borrow_mut();
        writeln!(socket.get_mut(), "{command}")?;
        let mut response = String::new();
        if socket.read_line(&mut response)? == 0 {
            return Err(io::Error::other("fixture closed before replying"));
        }
        Ok(response.trim_end().into())
    }

    pub(super) fn credential_access(&self) -> io::Result<bool> {
        // A successful login would rotate the session, so use a separate
        // authentication probe that leaves the original session untouched.
        self.access_result(&format!("authenticate {}", self.credential))
    }

    pub(super) fn session_access(&self) -> io::Result<bool> {
        self.access_result(&format!("access {}", self.session))
    }

    fn access_result(&self, request: &str) -> io::Result<bool> {
        match self.ask(request)?.as_str() {
            "allowed" => Ok(true),
            "denied" => Ok(false),
            _ => Err(io::Error::other("unexpected authentication response")),
        }
    }

    pub(super) fn store(&self) -> io::Result<Value> {
        Ok(serde_json::from_str(&self.ask("inspect")?)?)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
