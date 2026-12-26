use std::{
    cell::RefCell,
    env,
    io::{self, BufRead, BufReader, Write},
    net::Shutdown,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::{Child, Command, Stdio},
    time::Duration,
};

use super::*;

const CHILD: &str = "hold_range::service::serve_fixture";
const CONFIG: &str = "HOMEFIELD_HOLD_SERVICE_CONFIG";
const WORKLOAD: &str = "HOMEFIELD_HOLD_WORKLOAD";
const RELEASE_WATCH: &str = "HOMEFIELD_HOLD_RELEASE_WATCH";

#[test]
fn serve_fixture() {
    let Some(config) = env::var_os(CONFIG) else {
        return;
    };
    let workload = env::var_os(WORKLOAD).is_some();
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    if env::var_os(RELEASE_WATCH).is_some() {
        let path = Path::new(&config);
        writeln!(socket, "armed").unwrap();
        // This socket is the owner's access session. Its closure is visible
        // to the target even if the process holding the other end is gone.
        let mut unexpected = String::new();
        assert_eq!(
            BufReader::new(socket.try_clone().unwrap())
                .read_line(&mut unexpected)
                .unwrap(),
            0
        );
        let mut state = read_config(path).unwrap();
        if state[WORKLOAD_ACCESS] == false {
            state[WORKLOAD_ACCESS] = json!(true);
            write_config(path, &state).unwrap();
        }
        let _ = writeln!(socket, "released");
        return;
    }
    for command in BufReader::new(socket.try_clone().unwrap()).lines() {
        assert_eq!(command.unwrap(), "probe");
        let response = if !workload {
            "management"
        } else if read_config(Path::new(&config)).unwrap()[WORKLOAD_ACCESS] == true {
            "workload"
        } else {
            "denied"
        };
        writeln!(socket, "{response}").unwrap();
    }
}

pub(super) fn read_config(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(super) struct Service {
    socket: RefCell<BufReader<UnixStream>>,
    child: Child,
}

impl Service {
    pub(super) fn start(config: &Path, workload: bool) -> Self {
        Self::spawn(config, workload.then_some(WORKLOAD))
    }

    pub(super) fn arm_release(config: &Path) -> Self {
        let service = Self::spawn(config, Some(RELEASE_WATCH));
        assert_eq!(service.response().unwrap(), "armed");
        service
    }

    fn spawn(config: &Path, mode: Option<&str>) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(5));
        client.set_read_timeout(timeout).unwrap();
        client.set_write_timeout(timeout).unwrap();
        let executable = PathBuf::from(env::args_os().next().unwrap());
        assert!(executable.is_absolute());
        let mut command = Command::new(executable);
        command
            .args(["--exact", CHILD])
            .env(CONFIG, config)
            .env_remove(WORKLOAD)
            .env_remove(RELEASE_WATCH);
        if let Some(mode) = mode {
            command.env(mode, "1");
        }
        let child = command
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            socket: RefCell::new(BufReader::new(client)),
            child,
        }
    }

    pub(super) fn probe(&self) -> io::Result<String> {
        writeln!(self.socket.borrow_mut().get_mut(), "probe")?;
        self.response()
    }

    fn response(&self) -> io::Result<String> {
        let mut response = String::new();
        self.socket.borrow_mut().read_line(&mut response)?;
        Ok(response.trim_end().to_owned())
    }

    fn close_access(&self) {
        self.socket
            .borrow()
            .get_ref()
            .shutdown(Shutdown::Write)
            .unwrap();
    }

    pub(super) fn revoke(mut self) {
        self.close_access();
        assert_eq!(self.response().unwrap(), "released");
        assert!(self.child.wait().unwrap().success());
    }

    pub(super) fn finish(mut self) {
        self.close_access();
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
