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

#[test]
fn serve_fixture() {
    let Some(config) = env::var_os(CONFIG) else {
        return;
    };
    let workload = env::var_os(WORKLOAD).is_some();
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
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
            .env_remove(WORKLOAD);
        if workload {
            command.env(WORKLOAD, "1");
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
        let mut socket = self.socket.borrow_mut();
        writeln!(socket.get_mut(), "probe")?;
        let mut response = String::new();
        socket.read_line(&mut response)?;
        Ok(response.trim_end().to_owned())
    }

    pub(super) fn finish(mut self) {
        self.socket
            .get_mut()
            .get_ref()
            .shutdown(Shutdown::Write)
            .unwrap();
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
