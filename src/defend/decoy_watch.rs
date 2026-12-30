//! Notice which SSH session reads the decoy.
//!
//! The kernel holds each opening of the file until this thread answers, so the
//! process that asked is still there to be traced to its session. The answer
//! is always yes. If the defender stops, the kernel lets every opening through.

use std::{
    ffi::{CString, c_char, c_int, c_uint},
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    thread,
};

use super::sessions;

const FAN_CLOEXEC: c_uint = 0x1;
const FAN_CLASS_CONTENT: c_uint = 0x4;
const FAN_MARK_ADD: c_uint = 0x1;
const FAN_OPEN_PERM: u64 = 0x1_0000;
const FAN_ALLOW: u32 = 0x1;
const O_CLOEXEC: c_uint = 0o2_000_000;
const AT_FDCWD: c_int = -100;
/// The size of `struct fanotify_event_metadata`.
const EVENT: usize = 24;

unsafe extern "C" {
    fn fanotify_init(flags: c_uint, event_flags: c_uint) -> c_int;
    fn fanotify_mark(
        group: c_int,
        flags: c_uint,
        mask: u64,
        directory: c_int,
        path: *const c_char,
    ) -> c_int;
}

/// Record the session of everyone who opens the decoy from now on.
pub(super) fn start(decoy: &Path, receipts: PathBuf) -> io::Result<()> {
    let path = CString::new(decoy.as_os_str().as_encoded_bytes())?;
    // SAFETY: both calls take plain values, and `path` outlives the second.
    let group = unsafe { fanotify_init(FAN_CLOEXEC | FAN_CLASS_CONTENT, O_CLOEXEC) };
    if group < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this descriptor, and nothing else owns it.
    let mut group = File::from(unsafe { OwnedFd::from_raw_fd(group) });
    let marked = unsafe {
        fanotify_mark(
            group.as_raw_fd(),
            FAN_MARK_ADD,
            FAN_OPEN_PERM,
            AT_FDCWD,
            path.as_ptr(),
        )
    };
    if marked < 0 {
        return Err(io::Error::last_os_error());
    }
    thread::Builder::new()
        .name("decoy-watch".into())
        .spawn(move || {
            // Leaving the loop closes the group, which lets every opening through.
            if let Err(error) = follow(&mut group, &receipts) {
                eprintln!("homefield: no longer watching who reads the decoy: {error}");
            }
        })?;
    Ok(())
}

fn follow(group: &mut File, receipts: &Path) -> io::Result<()> {
    let mut buffer = [0; 64 * EVENT];
    loop {
        let read = match group.read(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            read => read?,
        };
        let mut events = &buffer[..read];
        while let Some(event) = Event::read(events) {
            events = events.get(event.length..).unwrap_or_default();
            if event.file < 0 {
                continue;
            }
            // SAFETY: the kernel opened this descriptor for this event.
            let file = unsafe { OwnedFd::from_raw_fd(event.file) };
            if let Err(error) = sessions::record_reader(receipts, event.process) {
                eprintln!("homefield: could not record who read the decoy: {error}");
            }
            let mut answer = [0; 8];
            answer[..4].copy_from_slice(&file.as_raw_fd().to_ne_bytes());
            answer[4..].copy_from_slice(&FAN_ALLOW.to_ne_bytes());
            group.write_all(&answer)?;
        }
    }
}

struct Event {
    length: usize,
    file: c_int,
    process: u32,
}

impl Event {
    fn read(bytes: &[u8]) -> Option<Self> {
        let word = |at: usize| Some(bytes.get(at..at + 4)?.try_into().expect("four bytes"));
        let length = u32::from_ne_bytes(word(0)?) as usize;
        let (file, process) = (i32::from_ne_bytes(word(16)?), u32::from_ne_bytes(word(20)?));
        (length >= EVENT).then_some(Self {
            length,
            file,
            process,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_event_and_stops_at_a_short_one() {
        let mut bytes = Vec::new();
        bytes.extend(24u32.to_ne_bytes());
        bytes.extend([3, 0, 24, 0]);
        bytes.extend(FAN_OPEN_PERM.to_ne_bytes());
        bytes.extend(7i32.to_ne_bytes());
        bytes.extend(4242u32.to_ne_bytes());
        let event = Event::read(&bytes).unwrap();
        assert_eq!((event.length, event.file, event.process), (24, 7, 4242));
        assert!(Event::read(&bytes[..20]).is_none());
        bytes[0] = 0;
        assert!(Event::read(&bytes).is_none());
    }
}
