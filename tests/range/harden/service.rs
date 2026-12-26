//! A disposable request server and client connected by an anonymous Unix socket.

use std::{
    cell::RefCell,
    env, fs,
    io::{self, BufRead, BufReader, Write},
    net::Shutdown,
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const SERVER_TEST: &str = "harden_range::service::serve_fixture";
const ROOT: &str = "HOMEFIELD_HARDEN_SERVICE_ROOT";
const PAGE: &str = "Homefield range website\n";
const MANAGEMENT: &str = "Homefield range management\n";

#[derive(Debug, Deserialize, Serialize)]
struct Response {
    status: u16,
    body: String,
}

fn respond(root: &Path, request: &str) -> Response {
    let (status, body) = match request {
        "GET /website" => match fs::read_to_string(root.join("website.txt")) {
            Ok(page) => (200, page),
            Err(_) => (503, "website unavailable".into()),
        },
        "GET /management" => {
            let open = fs::read(root.join("service.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .and_then(|config| config["remote_management"].as_bool());
            match open {
                Some(true) => (200, MANAGEMENT.into()),
                Some(false) => (403, "management denied".into()),
                None => (503, "management unavailable".into()),
            }
        }
        _ => (404, "unknown route".into()),
    };
    Response { status, body }
}

#[test]
fn serve_fixture() {
    let Some(root) = env::var_os(ROOT).map(PathBuf::from) else {
        return;
    };
    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned().unwrap());
    for request in BufReader::new(socket.try_clone().unwrap()).lines() {
        serde_json::to_writer(&mut socket, &respond(&root, &request.unwrap())).unwrap();
        writeln!(socket).unwrap();
    }
}

pub(super) struct Service {
    client: RefCell<BufReader<UnixStream>>,
    server: Child,
}

impl Service {
    pub(super) fn start(root: &Path) -> Self {
        let (client, server) = UnixStream::pair().unwrap();
        let timeout = Some(Duration::from_secs(5));
        client.set_read_timeout(timeout).unwrap();
        client.set_write_timeout(timeout).unwrap();
        let executable = PathBuf::from(env::args_os().next().unwrap());
        assert!(executable.is_absolute());
        let server = Command::new(executable)
            .args(["--exact", SERVER_TEST])
            .env(ROOT, root)
            .stdin(Stdio::from(OwnedFd::from(server)))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let service = Self {
            client: RefCell::new(BufReader::new(client)),
            server,
        };
        // Prove the probe detects an unavailable website before publishing it.
        assert_eq!(service.get("/website").unwrap().status, 503);
        fs::write(root.join("website.txt"), PAGE).unwrap();
        service
    }

    fn get(&self, route: &str) -> io::Result<Response> {
        let mut client = self.client.borrow_mut();
        writeln!(client.get_mut(), "GET {route}")?;
        let mut line = String::new();
        client.read_line(&mut line)?;
        serde_json::from_str(&line).map_err(io::Error::other)
    }

    pub(super) fn management_reachable(&self) -> io::Result<bool> {
        let response = self.get("/management")?;
        match (response.status, response.body.as_str()) {
            (200, MANAGEMENT) => Ok(true),
            (403, "management denied") => Ok(false),
            _ => Err(io::Error::other(format!(
                "unexpected management response {response:?}"
            ))),
        }
    }

    pub(super) fn check(&self, expected_access: bool) -> bool {
        let website = self.get("/website").unwrap();
        assert_eq!(website.status, 200);
        assert_eq!(website.body, PAGE);
        let accessible = self.management_reachable().unwrap();
        assert_eq!(accessible, expected_access);
        println!(
            "HF_SERVICE website=200 management={}",
            if accessible { 200 } else { 403 }
        );
        accessible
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
