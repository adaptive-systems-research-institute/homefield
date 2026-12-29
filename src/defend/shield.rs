//! Load, probe, pin and remove reviewed eBPF kernel shields on Linux.
//!
//! Each active shield is pinned under `/sys/fs/bpf/homefield/`. A durable
//! receipt beside the installation records the owning decision, install time,
//! attachment method and boot ID so crash recovery and post-reboot reapplication
//! can tell a live pin from one lost on reboot or replaced externally.

use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    actuation::adapters::shield::{
        Attachment, ProbeKind, ReviewedShield, ShieldControl, ShieldUpdate,
        ebpf::{Btf, PreparedProgram, ShieldObject},
        find_shield, parse_kernel_version, select_attachment,
    },
    estate::snapshot::Snapshot,
    formats::{Document, Kind},
    ledger::timestamp,
};

const PIN_DIR: &str = "/sys/fs/bpf/homefield";
const LSM_LIST: &str = "/sys/kernel/security/lsm";
const KERNEL_RELEASE: &str = "/proc/sys/kernel/osrelease";
const KERNEL_BTF: &str = "/sys/kernel/btf/vmlinux";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Result of attempting the shielded kernel operation harmlessly.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum ProbeOutcome {
    Refused { stage: &'static str, errno: i32 },
    Allowed,
    Unsupported { reason: String },
}

impl ProbeOutcome {
    pub(crate) fn is_refused(&self) -> bool {
        matches!(self, Self::Refused { .. })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Receipt {
    at: DateTime<Utc>,
    decision: String,
    shield: String,
    attachment: Attachment,
    boot_id: String,
    link_id: Option<u32>,
    prog_id: Option<u32>,
    applied: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct LivePin {
    link_id: u32,
    prog_id: u32,
}

pub(crate) struct KernelShields {
    receipts: PathBuf,
}

impl KernelShields {
    pub(crate) fn open(receipts: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&receipts)?;
        Ok(Self { receipts })
    }

    /// Running Linux kernel `(major, minor)`.
    pub(crate) fn kernel_version() -> Option<(u32, u32)> {
        parse_kernel_version(&Self::kernel_release().ok()?)
    }

    pub(crate) fn kernel_release() -> io::Result<String> {
        #[cfg(test)]
        if let Some(release) = mock::kernel_release() {
            return Ok(release);
        }
        Ok(fs::read_to_string(KERNEL_RELEASE)?.trim().to_owned())
    }

    /// Attachment method for this host based on `/sys/kernel/security/lsm`.
    pub(crate) fn attachment() -> Attachment {
        #[cfg(test)]
        if let Some(lsms) = mock::active_lsms() {
            return select_attachment(&lsms);
        }
        fs::read_to_string(LSM_LIST)
            .map(|list| select_attachment(&list))
            .unwrap_or(Attachment::FmodRet)
    }

    pub(crate) fn boot_id() -> io::Result<String> {
        #[cfg(test)]
        if let Some(id) = mock::boot_id() {
            return Ok(id);
        }
        Ok(fs::read_to_string(BOOT_ID)?.trim().to_owned())
    }

    /// Attempt the kernel operation guarded by `entry` harmlessly.
    pub(crate) fn probe(entry: &ReviewedShield) -> ProbeOutcome {
        #[cfg(test)]
        if let Some(outcome) = mock::probe(entry) {
            return outcome;
        }
        sys::probe(entry.probe)
    }

    /// Reapply an in-force shield whose kernel pin vanished across a reboot.
    /// Returns `Ok(Some(attachment))` if reapplied, `Ok(None)` if still active
    /// or removed within the same boot.
    pub(crate) fn reapply_after_reboot(
        &mut self,
        shield: &str,
        decision: &str,
    ) -> io::Result<Option<Attachment>> {
        let entry = lookup(shield)?;
        if self.read(shield)?.as_deref() == Some(decision) {
            return Ok(None);
        }
        let Some(mut receipt) = self.read_receipt(entry, decision)? else {
            return Ok(None);
        };
        let current_boot = Self::boot_id()?;
        if !receipt.applied || receipt.boot_id == current_boot {
            return Ok(None);
        }
        let attachment = Self::attachment();
        let pin = self.load_and_verify(entry, attachment)?;
        receipt.attachment = attachment;
        receipt.boot_id = current_boot;
        receipt.link_id = Some(pin.link_id);
        receipt.prog_id = Some(pin.prog_id);
        self.write_receipt(entry, decision, &receipt)?;
        Ok(Some(attachment))
    }

    fn receipt_path(&self, entry: &ReviewedShield, decision: &str) -> PathBuf {
        let digest = decision.trim_start_matches("sha256:");
        self.receipts.join(format!("{}-{digest}.json", entry.name))
    }

    fn write_receipt(
        &self,
        entry: &ReviewedShield,
        decision: &str,
        receipt: &Receipt,
    ) -> io::Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.receipts)?;
        serde_json::to_writer(&mut pending, receipt)?;
        pending.flush()?;
        pending.as_file().sync_all()?;
        pending.persist(self.receipt_path(entry, decision))?;
        File::open(&self.receipts)?.sync_all()
    }

    fn read_receipt(&self, entry: &ReviewedShield, decision: &str) -> io::Result<Option<Receipt>> {
        match fs::read(self.receipt_path(entry, decision)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove_receipt(&self, entry: &ReviewedShield, decision: &str) {
        let _ = fs::remove_file(self.receipt_path(entry, decision));
    }

    fn pin_path(entry: &ReviewedShield) -> PathBuf {
        Path::new(PIN_DIR).join(entry.name)
    }

    fn inspect_pin(entry: &ReviewedShield) -> io::Result<Option<LivePin>> {
        #[cfg(test)]
        if let Some(pin) = mock::inspect_pin(entry.name) {
            return pin;
        }
        sys::inspect_pin(&Self::pin_path(entry))
    }

    fn unpin(entry: &ReviewedShield) -> io::Result<()> {
        #[cfg(test)]
        if let Some(result) = mock::unpin(entry.name) {
            return result;
        }
        match fs::remove_file(Self::pin_path(entry)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn load_and_verify(
        &self,
        entry: &ReviewedShield,
        attachment: Attachment,
    ) -> io::Result<LivePin> {
        let object = ShieldObject::parse(entry.object(attachment))?;
        let pin = {
            #[cfg(test)]
            if let Some(result) = mock::load_and_pin(entry, attachment, &object) {
                result?
            } else {
                let kernel_btf = Btf::parse(&fs::read(KERNEL_BTF)?)?;
                let prepared = object.prepare(&kernel_btf)?;
                sys::load_and_pin(&prepared, &Self::pin_path(entry))?
            }
            #[cfg(not(test))]
            {
                let kernel_btf = Btf::parse(&fs::read(KERNEL_BTF)?)?;
                let prepared = object.prepare(&kernel_btf)?;
                sys::load_and_pin(&prepared, &Self::pin_path(entry))?
            }
        };
        let outcome = Self::probe(entry);
        if !outcome.is_refused() {
            let _ = Self::unpin(entry);
            return Err(io::Error::other(match outcome {
                ProbeOutcome::Allowed => format!(
                    "shield {} loaded via {} but the probe was still allowed; removed the shield",
                    entry.name,
                    attachment.as_str()
                ),
                ProbeOutcome::Unsupported { reason } => format!(
                    "shield {} could not be verified ({reason}); removed the shield",
                    entry.name
                ),
                ProbeOutcome::Refused { .. } => unreachable!(),
            }));
        }
        Ok(pin)
    }

    /// Find the decision receipt matching a live kernel pin, if any.
    fn owner_of(&self, entry: &ReviewedShield, live: &LivePin) -> io::Result<Option<String>> {
        let boot = Self::boot_id()?;
        let prefix = format!("{}-", entry.name);
        let mut fallback = None;
        for item in fs::read_dir(&self.receipts)? {
            let path = item?.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !name.starts_with(&prefix) || !name.ends_with(".json") {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok(receipt) = serde_json::from_slice::<Receipt>(&bytes) else {
                continue;
            };
            if receipt.shield != entry.id || receipt.boot_id != boot {
                continue;
            }
            if receipt.link_id == Some(live.link_id) && receipt.prog_id == Some(live.prog_id) {
                return Ok(Some(receipt.decision));
            }
            // A crash between kernel pin and receipt update leaves link_id unset.
            if !receipt.applied && receipt.link_id.is_none() {
                fallback = Some(receipt.decision);
            }
        }
        Ok(fallback)
    }
}

impl ShieldControl for KernelShields {
    fn read(&mut self, shield: &str) -> io::Result<Option<String>> {
        let entry = lookup(shield)?;
        let Some(live) = Self::inspect_pin(entry)? else {
            return Ok(None);
        };
        Ok(Some(
            self.owner_of(entry, &live)?
                .unwrap_or_else(|| "unattributed".into()),
        ))
    }

    fn install(&mut self, shield: &str, decision: &str, at: DateTime<Utc>) -> io::Result<()> {
        let entry = lookup(shield)?;
        if Self::inspect_pin(entry)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("shield {} is already active", entry.name),
            ));
        }
        let attachment = Self::attachment();
        let boot_id = Self::boot_id()?;
        // Written first so crash recovery can tell a shield that reached the
        // kernel from one that did not by inspecting the live pin.
        let mut receipt = Receipt {
            at,
            decision: decision.into(),
            shield: entry.id.into(),
            attachment,
            boot_id,
            link_id: None,
            prog_id: None,
            applied: false,
        };
        self.write_receipt(entry, decision, &receipt)?;
        let pin = match self.load_and_verify(entry, attachment) {
            Ok(pin) => pin,
            Err(error) => {
                self.remove_receipt(entry, decision);
                return Err(error);
            }
        };
        #[cfg(test)]
        if mock::should_fail_after_pin() {
            return Err(io::Error::other("simulated crash after pinning shield"));
        }
        receipt.link_id = Some(pin.link_id);
        receipt.prog_id = Some(pin.prog_id);
        receipt.applied = true;
        self.write_receipt(entry, decision, &receipt)
    }

    fn installed_at(&mut self, shield: &str, decision: &str) -> io::Result<Option<DateTime<Utc>>> {
        let entry = lookup(shield)?;
        let Some(mut receipt) = self.read_receipt(entry, decision)? else {
            return Ok(None);
        };
        let live = Self::inspect_pin(entry)?;
        let live_match = match &live {
            Some(pin) => self.owner_of(entry, pin)?.as_deref() == Some(decision),
            None => false,
        };
        if live_match && !receipt.applied {
            if let Some(pin) = live {
                receipt.link_id = Some(pin.link_id);
                receipt.prog_id = Some(pin.prog_id);
            }
            receipt.applied = true;
            let _ = self.write_receipt(entry, decision, &receipt);
        }
        let reached = receipt.applied || live_match;
        Ok(reached.then_some(receipt.at))
    }

    fn remove(&mut self, shield: &str, expected: &str) -> io::Result<ShieldUpdate> {
        let entry = lookup(shield)?;
        let current = self.read(shield)?;
        if current.as_deref() != Some(expected) {
            return Ok(ShieldUpdate::Mismatch(current));
        }
        Self::unpin(entry)?;
        Ok(ShieldUpdate::Applied)
    }

    /// Observe enforcement independently by confirming both that the pinned
    /// BPF link is present and that the harmless probe is refused.
    fn observe(&mut self, shield: &str, now: DateTime<Utc>) -> io::Result<Snapshot> {
        let entry = lookup(shield)?;
        let active = Self::inspect_pin(entry)?.is_some() && Self::probe(entry).is_refused();
        let now = timestamp(now);
        let observed = json!({
            "kind": "asset", "spec": "adf/0.1", "id": super::HOST,
            "type": "server", "owner": "person:owner", "criticality": 1,
            "depends_on": [], "dependents": [], "reachable_by": [],
            "tags": [], "shared_writable": false, "source": "source:kernel-shield",
            "confirmed": now, "fresh_for": "1m",
            "facts": [{
                "name": "shielded", "value": active,
                "source": "source:kernel-shield", "confirmed": now, "fresh_for": "1m"
            }]
        });
        let observed = Document::from_value(observed, Kind::Asset).map_err(io::Error::other)?;
        Snapshot::new([observed]).map_err(io::Error::other)
    }
}

fn lookup(shield: &str) -> io::Result<&'static ReviewedShield> {
    find_shield(shield).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown shield {shield}"),
        )
    })
}

mod sys {
    use std::ffi::{c_int, c_long, c_uint, c_void};

    use super::*;

    const BPF_PROG_LOAD: c_int = 5;
    const BPF_OBJ_PIN: c_int = 6;
    const BPF_OBJ_GET: c_int = 7;
    const BPF_OBJ_GET_INFO_BY_FD: c_int = 15;
    const BPF_RAW_TRACEPOINT_OPEN: c_int = 17;

    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: c_long = 321;
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "loongarch64"
    ))]
    const SYS_BPF: c_long = 280;
    #[cfg(target_arch = "powerpc64")]
    const SYS_BPF: c_long = 361;
    #[cfg(target_arch = "s390x")]
    const SYS_BPF: c_long = 351;

    const AF_ALG: c_int = 38;
    const SOCK_SEQPACKET: c_int = 5;
    const EPERM: i32 = 1;
    const ENOENT: i32 = 2;
    const EACCES: i32 = 13;
    const EOPNOTSUPP: i32 = 95;
    const EAFNOSUPPORT: i32 = 97;
    const EPROTONOSUPPORT: i32 = 93;

    #[repr(C)]
    struct BpfAttrProgLoad {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
        prog_btf_fd: u32,
        func_info_rec_size: u32,
        func_info: u64,
        func_info_cnt: u32,
        line_info_rec_size: u32,
        line_info: u64,
        line_info_cnt: u32,
        attach_btf_id: u32,
        attach_prog_fd: u32,
        _pad: u32,
    }

    #[repr(C)]
    struct BpfAttrObj {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }

    #[repr(C)]
    struct BpfAttrRawTracepoint {
        name: u64,
        prog_fd: u32,
        _pad: u32,
    }

    #[repr(C)]
    struct BpfAttrGetInfo {
        bpf_fd: u32,
        info_len: u32,
        info: u64,
    }

    #[repr(C)]
    struct BpfLinkInfo {
        link_type: u32,
        id: u32,
        prog_id: u32,
        _pad: u32,
    }

    #[repr(C)]
    struct SockaddrAlg {
        salg_family: u16,
        salg_type: [u8; 14],
        salg_feat: u32,
        salg_mask: u32,
        salg_name: [u8; 64],
    }

    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int;
        fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
        fn accept(fd: c_int, addr: *mut c_void, len: *mut u32) -> c_int;
        fn pipe(fds: *mut c_int) -> c_int;
        fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
        fn splice(
            fd_in: c_int,
            off_in: *mut i64,
            fd_out: c_int,
            off_out: *mut i64,
            len: usize,
            flags: c_uint,
        ) -> isize;
    }

    fn sys_bpf<T>(cmd: c_int, attr: &mut T) -> io::Result<c_int> {
        let ret = unsafe {
            syscall(
                SYS_BPF,
                cmd as c_long,
                (attr as *mut T).cast::<c_void>(),
                std::mem::size_of::<T>() as c_long,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as c_int)
        }
    }

    pub(super) fn load_and_pin(prog: &PreparedProgram, pin_path: &Path) -> io::Result<LivePin> {
        if let Some(parent) = pin_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let prog_fd = load_program(prog)?;
        let link_fd = attach_program(&prog_fd)?;
        let info = link_info(&link_fd)?;
        pin_fd(&link_fd, pin_path)?;
        Ok(info)
    }

    fn load_program(prog: &PreparedProgram) -> io::Result<OwnedFd> {
        let license = CString::new(prog.license.as_str())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NUL byte in BPF license"))?;
        let mut prog_name = [0u8; 16];
        let name_bytes = prog.prog_name.as_bytes();
        let copy_len = name_bytes.len().min(15);
        prog_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        let build_attr = |log_level: u32, log_buf: &mut [u8]| BpfAttrProgLoad {
            prog_type: prog.prog_type,
            insn_cnt: prog.insns.len() as u32,
            insns: prog.insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level,
            log_size: log_buf.len() as u32,
            log_buf: if log_buf.is_empty() {
                0
            } else {
                log_buf.as_mut_ptr() as u64
            },
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type: prog.expected_attach_type,
            prog_btf_fd: 0,
            func_info_rec_size: 0,
            func_info: 0,
            func_info_cnt: 0,
            line_info_rec_size: 0,
            line_info: 0,
            line_info_cnt: 0,
            attach_btf_id: prog.attach_btf_id,
            attach_prog_fd: 0,
            _pad: 0,
        };

        let mut attr = build_attr(0, &mut []);
        match sys_bpf(BPF_PROG_LOAD, &mut attr) {
            Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
            Err(first_error) => {
                let mut log = vec![0u8; 64 * 1024];
                let mut retry = build_attr(1, &mut log);
                let _ = sys_bpf(BPF_PROG_LOAD, &mut retry);
                let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
                let details = String::from_utf8_lossy(&log[..end]).trim().to_owned();
                if details.is_empty() {
                    Err(io::Error::new(
                        first_error.kind(),
                        format!("BPF_PROG_LOAD failed: {first_error}"),
                    ))
                } else {
                    Err(io::Error::new(
                        first_error.kind(),
                        format!("BPF_PROG_LOAD failed ({first_error}): {details}"),
                    ))
                }
            }
        }
    }

    fn attach_program(prog_fd: &OwnedFd) -> io::Result<OwnedFd> {
        let mut attr = BpfAttrRawTracepoint {
            name: 0,
            prog_fd: prog_fd.as_raw_fd() as u32,
            _pad: 0,
        };
        let fd = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &mut attr)
            .map_err(|error| io::Error::new(error.kind(), format!("BPF attach failed: {error}")))?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn pin_fd(link_fd: &OwnedFd, path: &Path) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in pin path"))?;
        let mut attr = BpfAttrObj {
            pathname: c_path.as_ptr() as u64,
            bpf_fd: link_fd.as_raw_fd() as u32,
            file_flags: 0,
        };
        sys_bpf(BPF_OBJ_PIN, &mut attr).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "BPF_OBJ_PIN at {} failed (is bpffs mounted at /sys/fs/bpf?): {error}",
                    path.display()
                ),
            )
        })?;
        Ok(())
    }

    fn link_info(link_fd: &OwnedFd) -> io::Result<LivePin> {
        let mut info = BpfLinkInfo {
            link_type: 0,
            id: 0,
            prog_id: 0,
            _pad: 0,
        };
        let mut attr = BpfAttrGetInfo {
            bpf_fd: link_fd.as_raw_fd() as u32,
            info_len: std::mem::size_of::<BpfLinkInfo>() as u32,
            info: (&mut info as *mut BpfLinkInfo) as u64,
        };
        sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
        Ok(LivePin {
            link_id: info.id,
            prog_id: info.prog_id,
        })
    }

    pub(super) fn inspect_pin(path: &Path) -> io::Result<Option<LivePin>> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in pin path"))?;
        let mut attr = BpfAttrObj {
            pathname: c_path.as_ptr() as u64,
            bpf_fd: 0,
            file_flags: 0,
        };
        let fd = match sys_bpf(BPF_OBJ_GET, &mut attr) {
            Ok(fd) => unsafe { OwnedFd::from_raw_fd(fd) },
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        link_info(&fd).map(Some)
    }

    pub(super) fn probe(kind: ProbeKind) -> ProbeOutcome {
        let tfm = unsafe { socket(AF_ALG, SOCK_SEQPACKET, 0) };
        if tfm < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return match err {
                EPERM | EACCES => match kind {
                    ProbeKind::AfAlgSocketCreate => ProbeOutcome::Refused {
                        stage: "socket_create",
                        errno: err,
                    },
                    ProbeKind::AfAlgSplice => ProbeOutcome::Unsupported {
                        reason: format!(
                            "AF_ALG socket creation was refused (errno {err}); cannot probe splice"
                        ),
                    },
                },
                EAFNOSUPPORT | EPROTONOSUPPORT | ENOENT => ProbeOutcome::Unsupported {
                    reason: format!("AF_ALG is unavailable on this kernel (errno {err})"),
                },
                _ => ProbeOutcome::Unsupported {
                    reason: format!("socket(AF_ALG) failed (errno {err})"),
                },
            };
        }
        let tfm = unsafe { OwnedFd::from_raw_fd(tfm) };
        if kind == ProbeKind::AfAlgSocketCreate {
            return ProbeOutcome::Allowed;
        }

        let mut sa = SockaddrAlg {
            salg_family: AF_ALG as u16,
            salg_type: [0; 14],
            salg_feat: 0,
            salg_mask: 0,
            salg_name: [0; 64],
        };
        sa.salg_type[..4].copy_from_slice(b"hash");
        sa.salg_name[..6].copy_from_slice(b"sha256");

        let bound = unsafe {
            bind(
                tfm.as_raw_fd(),
                (&sa as *const SockaddrAlg).cast::<c_void>(),
                std::mem::size_of::<SockaddrAlg>() as u32,
            )
        };
        if bound < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return ProbeOutcome::Unsupported {
                reason: format!("AF_ALG sha256 hash is unavailable (errno {err})"),
            };
        }
        let op = unsafe { accept(tfm.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if op < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return ProbeOutcome::Unsupported {
                reason: format!("AF_ALG accept failed (errno {err})"),
            };
        }
        let op = unsafe { OwnedFd::from_raw_fd(op) };

        let mut fds = [0 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            return ProbeOutcome::Unsupported {
                reason: format!("pipe() failed during probe (errno {err})"),
            };
        }
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let sample = b"homefield-probe\0";
        let wrote = unsafe {
            write(
                write_fd.as_raw_fd(),
                sample.as_ptr().cast::<c_void>(),
                sample.len(),
            )
        };
        if wrote != sample.len() as isize {
            return ProbeOutcome::Unsupported {
                reason: "could not write probe bytes into pipe".into(),
            };
        }

        let spliced = unsafe {
            splice(
                read_fd.as_raw_fd(),
                std::ptr::null_mut(),
                op.as_raw_fd(),
                std::ptr::null_mut(),
                sample.len(),
                0,
            )
        };
        if spliced < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            match err {
                EACCES | EPERM => ProbeOutcome::Refused {
                    stage: "socket_sendmsg",
                    errno: err,
                },
                EOPNOTSUPP | ENOENT => ProbeOutcome::Unsupported {
                    reason: format!("splice into AF_ALG is unsupported (errno {err})"),
                },
                _ => ProbeOutcome::Unsupported {
                    reason: format!("splice into AF_ALG failed unexpectedly (errno {err})"),
                },
            }
        } else {
            ProbeOutcome::Allowed
        }
    }

    #[cfg(test)]
    #[test]
    fn bpf_uapi_struct_sizes_match_linux() {
        assert_eq!(std::mem::size_of::<BpfAttrProgLoad>(), 120);
        assert_eq!(std::mem::size_of::<BpfAttrObj>(), 16);
        assert_eq!(std::mem::size_of::<BpfAttrRawTracepoint>(), 16);
        assert_eq!(std::mem::size_of::<BpfAttrGetInfo>(), 16);
        assert_eq!(std::mem::size_of::<BpfLinkInfo>(), 16);
        assert_eq!(std::mem::size_of::<SockaddrAlg>(), 88);
    }
}

#[cfg(test)]
pub(super) mod mock {
    use std::{cell::RefCell, collections::BTreeMap};

    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum ProbeBehavior {
        Enforced,
        SilentNoop,
        Unsupported,
    }

    pub(crate) struct MockKernel {
        pub(crate) release: String,
        pub(crate) active_lsms: String,
        pub(crate) boot_id: String,
        pub(crate) probe: ProbeBehavior,
        pub(crate) fail_after_pin: bool,
        pub(crate) next_id: u32,
        pub(crate) pins: BTreeMap<String, (LivePin, Attachment)>,
    }

    impl Default for MockKernel {
        fn default() -> Self {
            Self {
                release: "6.8.0-31-generic".into(),
                active_lsms: "lockdown,capability,landlock,yama,apparmor".into(),
                boot_id: "boot-1".into(),
                probe: ProbeBehavior::Enforced,
                fail_after_pin: false,
                next_id: 1,
                pins: BTreeMap::new(),
            }
        }
    }

    thread_local! {
        static KERNEL: RefCell<Option<MockKernel>> = const { RefCell::new(None) };
    }

    pub(crate) fn install(kernel: MockKernel) {
        KERNEL.set(Some(kernel));
    }

    pub(crate) fn with<R>(f: impl FnOnce(&mut MockKernel) -> R) -> R {
        KERNEL.with_borrow_mut(|slot| f(slot.as_mut().expect("mock kernel installed")))
    }

    pub(super) fn kernel_release() -> Option<String> {
        KERNEL.with_borrow(|slot| slot.as_ref().map(|k| k.release.clone()))
    }

    pub(super) fn active_lsms() -> Option<String> {
        KERNEL.with_borrow(|slot| slot.as_ref().map(|k| k.active_lsms.clone()))
    }

    pub(super) fn boot_id() -> Option<String> {
        KERNEL.with_borrow(|slot| slot.as_ref().map(|k| k.boot_id.clone()))
    }

    pub(super) fn inspect_pin(name: &str) -> Option<io::Result<Option<LivePin>>> {
        KERNEL.with_borrow(|slot| {
            slot.as_ref()
                .map(|k| Ok(k.pins.get(name).map(|(pin, _)| pin.clone())))
        })
    }

    pub(super) fn unpin(name: &str) -> Option<io::Result<()>> {
        KERNEL.with_borrow_mut(|slot| {
            slot.as_mut().map(|k| {
                k.pins.remove(name);
                Ok(())
            })
        })
    }

    pub(super) fn load_and_pin(
        entry: &ReviewedShield,
        attachment: Attachment,
        object: &ShieldObject,
    ) -> Option<io::Result<LivePin>> {
        KERNEL.with_borrow_mut(|slot| {
            slot.as_mut().map(|k| {
                if object.insns.is_empty() {
                    return Err(io::Error::other("empty BPF program"));
                }
                let id = k.next_id;
                k.next_id += 1;
                let pin = LivePin {
                    link_id: id,
                    prog_id: id + 100,
                };
                k.pins.insert(entry.name.into(), (pin.clone(), attachment));
                Ok(pin)
            })
        })
    }

    pub(super) fn probe(entry: &ReviewedShield) -> Option<ProbeOutcome> {
        KERNEL.with_borrow(|slot| {
            slot.as_ref().map(|k| {
                if k.probe == ProbeBehavior::Unsupported {
                    return ProbeOutcome::Unsupported {
                        reason: "AF_ALG disabled in mock kernel".into(),
                    };
                }
                let sockets_active = k.pins.contains_key("copy-fail-sockets");
                let splice_active = k.pins.contains_key("copy-fail-splice");
                if k.probe == ProbeBehavior::SilentNoop {
                    return ProbeOutcome::Allowed;
                }
                match entry.probe {
                    ProbeKind::AfAlgSocketCreate => {
                        if sockets_active {
                            ProbeOutcome::Refused {
                                stage: "socket_create",
                                errno: 1,
                            }
                        } else {
                            ProbeOutcome::Allowed
                        }
                    }
                    ProbeKind::AfAlgSplice => {
                        if sockets_active {
                            ProbeOutcome::Unsupported {
                                reason: "AF_ALG socket creation was refused (errno 1)".into(),
                            }
                        } else if splice_active {
                            ProbeOutcome::Refused {
                                stage: "socket_sendmsg",
                                errno: 13,
                            }
                        } else {
                            ProbeOutcome::Allowed
                        }
                    }
                }
            })
        })
    }

    pub(super) fn should_fail_after_pin() -> bool {
        KERNEL.with_borrow_mut(|slot| {
            slot.as_mut()
                .map(|k| std::mem::take(&mut k.fail_after_pin))
                .unwrap_or(false)
        })
    }
}
