use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use rmcp::{ServiceExt, transport::async_rw::AsyncRwTransport};
use rustix::{
    fs::{Mode, OFlags, open},
    process::geteuid,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

use crate::{authority::canonical::sha256, formats::identifier};

use super::{Session, State};

const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_LIMIT: usize = 64 * 1024;
const MAX_SESSIONS: usize = 32;
const AUTH_OK: u8 = 1;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Reader,
    Planner,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Principal {
    pub(super) role: Role,
    pub(super) identity: String,
    #[cfg(feature = "l4")]
    pub(super) origin: Option<crate::later::l4::Origin>,
    uid: u32,
    token_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    pub(super) reference_key: String,
    principals: Vec<Principal>,
}

impl Config {
    pub(super) fn load(root: &Path) -> io::Result<Self> {
        let value: Self = serde_json::from_slice(&fs::read(root.join("mcp.json"))?)?;
        let mut digests = BTreeSet::new();
        let mut identities = BTreeSet::new();
        if !hex_token(&value.reference_key)
            || value.principals.is_empty()
            || value.principals.iter().any(|principal| {
                !principal
                    .identity
                    .strip_prefix("agent:")
                    .is_some_and(identifier)
                    || !principal
                        .token_digest
                        .strip_prefix("sha256:")
                        .is_some_and(hex_token)
                    || !digests.insert(&principal.token_digest)
                    || !identities.insert(&principal.identity)
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid MCP principal registry",
            ));
        }
        Ok(value)
    }

    async fn authenticate(&self, stream: &mut UnixStream) -> io::Result<&Principal> {
        let peer = stream.peer_cred()?.uid();
        let mut hello = [0; 65];
        stream.read_exact(&mut hello).await?;
        if hello[64] != b'\n' || !std::str::from_utf8(&hello[..64]).is_ok_and(hex_token) {
            return Err(denied());
        }
        let digest = sha256(&hello[..64]);
        let principal = self
            .principals
            .iter()
            .find(|entry| {
                let digest_matches =
                    bool::from(entry.token_digest.as_bytes().ct_eq(digest.as_bytes()));
                entry.uid == peer && digest_matches
            })
            .ok_or_else(denied)?;
        stream.write_u8(AUTH_OK).await?;
        Ok(principal)
    }
}

pub(super) struct Socket {
    listener: UnixListener,
    path: PathBuf,
    inode: (u64, u64),
    _lock: File,
}

impl Socket {
    pub(super) async fn bind(path: &Path) -> io::Result<Self> {
        let uid = geteuid().as_raw();
        let path = socket_path(path, uid)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let lock = File::from(open(
            Path::new(&lock_path),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?);
        let metadata = lock.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            return Err(denied());
        }
        // A persistent lock inode serializes socket recovery and bind across
        // installations using the same path.
        lock.try_lock().map_err(io::Error::from)?;
        remove_stale_socket(&path, uid).await?;

        let listener = UnixListener::bind(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        let socket = Self {
            listener,
            path,
            inode: (metadata.dev(), metadata.ino()),
            _lock: lock,
        };
        fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o666))?;
        Ok(socket)
    }

    pub(super) async fn serve(self, config: Arc<Config>, state: Arc<State>) -> io::Result<()> {
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let sessions = Arc::new(Semaphore::new(MAX_SESSIONS));
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = interrupt.recv() => return Ok(()),
                _ = terminate.recv() => return Ok(()),
                Some(_) = connections.join_next(), if !connections.is_empty() => {},
                accepted = self.listener.accept() => {
                    let (mut stream, _) = accepted?;
                    let Ok(permit) = sessions.clone().try_acquire_owned() else {
                        continue;
                    };
                    let config = config.clone();
                    let state = state.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(principal)) = timeout(AUTH_TIMEOUT, config.authenticate(&mut stream)).await else {
                            return;
                        };
                        let session = Session::new(principal, state);
                        let (read, write) = stream.into_split();
                        let transport = AsyncRwTransport::new(read, write).with_max_line_length(FRAME_LIMIT);
                        if let Ok(Ok(connection)) = timeout(AUTH_TIMEOUT, session.serve(transport)).await {
                            let _ = connection.waiting().await;
                        }
                    });
                }
            }
        }
    }
}

async fn remove_stale_socket(path: &Path, uid: u32) -> io::Result<()> {
    let prior = match fs::symlink_metadata(path) {
        Ok(prior) => prior,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let occupied = || io::Error::new(io::ErrorKind::AddrInUse, "MCP socket path is in use");
    if !prior.file_type().is_socket() || prior.uid() != uid {
        return Err(occupied());
    }
    match timeout(AUTH_TIMEOUT, UnixStream::connect(path)).await {
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {}
        _ => return Err(occupied()),
    }
    let current = fs::symlink_metadata(path)?;
    if (prior.dev(), prior.ino()) != (current.dev(), current.ino()) {
        return Err(occupied());
    }
    fs::remove_file(path)
}

impl Drop for Socket {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| (meta.dev(), meta.ino()) == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) fn service_paths(root: &Path, socket: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let uid = geteuid().as_raw();
    let root = root.canonicalize()?;
    let socket = socket_path(socket, uid)?;
    trusted_ancestors(&root, uid)?;
    if fs::symlink_metadata(&root)?.mode() & 0o077 != 0 {
        return Err(denied());
    }
    private_tree(&root, uid, &socket)?;
    Ok((root, socket))
}

fn private_tree(path: &Path, uid: u32, socket: &Path) -> io::Result<()> {
    let info = fs::symlink_metadata(path)?;
    // Socket recovery checks this exact endpoint under the socket lock.
    // All other entries remain subject to the private store rules.
    if path == socket && info.uid() == uid && info.file_type().is_socket() {
        return Ok(());
    }
    if info.uid() != uid || info.mode() & 0o022 != 0 {
        return Err(denied());
    }
    #[cfg(target_os = "macos")]
    deny_extended_grants(path)?;
    if info.is_dir() {
        for entry in fs::read_dir(path)? {
            private_tree(&entry?.path(), uid, socket)?;
        }
    } else if !info.is_file() || info.nlink() != 1 {
        return Err(denied());
    }
    Ok(())
}

fn socket_path(path: &Path, uid: u32) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(denied)?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    trusted_ancestors(&parent, uid)?;
    if fs::symlink_metadata(&parent)?.mode() & 0o022 != 0 {
        return Err(denied());
    }
    Ok(parent.join(name))
}

fn trusted_ancestors(directory: &Path, uid: u32) -> io::Result<()> {
    for path in directory.ancestors() {
        let info = fs::symlink_metadata(path)?;
        let mode = info.mode();
        if !info.is_dir()
            || ![0, uid].contains(&info.uid())
            || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(denied());
        }
        #[cfg(target_os = "macos")]
        deny_extended_grants(path)?;
    }
    Ok(())
}

// A macOS allow ACE can grant access independently of the mode bits.
#[cfg(target_os = "macos")]
fn deny_extended_grants(path: &Path) -> io::Result<()> {
    if exacl::getfacl(path, None)?.iter().any(|entry| entry.allow) {
        return Err(denied());
    }
    Ok(())
}

fn hex_token(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "MCP local trust check failed",
    )
}

pub(super) async fn bridge(path: &Path, token_path: &Path, server_uid: u32) -> io::Result<()> {
    let path = socket_path(path, server_uid)?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket() || metadata.uid() != server_uid {
        return Err(denied());
    }
    let metadata = fs::symlink_metadata(token_path)?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(denied());
    }
    #[cfg(target_os = "macos")]
    deny_extended_grants(token_path)?;
    let token = fs::read_to_string(token_path)?;
    let token = token.strip_suffix('\n').unwrap_or(&token);
    if !hex_token(token) {
        return Err(denied());
    }
    let mut stream = UnixStream::connect(path).await?;
    if stream.peer_cred()?.uid() != server_uid {
        return Err(denied());
    }
    timeout(AUTH_TIMEOUT, async {
        stream.write_all(token.as_bytes()).await?;
        stream.write_u8(b'\n').await?;
        if stream.read_u8().await? != AUTH_OK {
            return Err(denied());
        }
        Ok(())
    })
    .await??;

    let (mut from_server, mut to_server) = stream.into_split();
    let upload = async {
        tokio::io::copy(&mut tokio::io::stdin(), &mut to_server).await?;
        to_server.shutdown().await
    };
    let download = async {
        let mut stdout = tokio::io::stdout();
        tokio::io::copy(&mut from_server, &mut stdout).await?;
        stdout.flush().await
    };
    tokio::pin!(download);
    tokio::select! {
        result = upload => {
            result?;
            download.await
        },
        result = &mut download => result,
    }
}
