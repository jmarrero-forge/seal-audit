//! Access to `/proc`.

use std::{
    fs::File,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::Path,
};

use anyhow::{Context, Result};
use rustix::{
    fs::{AtFlags, Mode, OFlags, openat, readlinkat},
    io::Errno,
};

use super::tree::{Tree, read_capped};

/// `PF_KTHREAD` in the flags field of `/proc/PID/stat`.
const PF_KTHREAD: u64 = 0x0020_0000;

/// Why something about a process couldn't be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcError {
    /// It exited, before or while it was read.
    Vanished,
    Unreadable(String),
}

impl std::fmt::Display for ProcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Vanished => f.write_str("the process exited"),
            Self::Unreadable(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for ProcError {}

impl From<Errno> for ProcError {
    fn from(e: Errno) -> Self {
        match e {
            Errno::SRCH => Self::Vanished,
            e => Self::Unreadable(e.to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcFs {
    tree: Tree,
    /// Where this process finds itself. Not the same place only in tests.
    own: Tree,
}

/// The kernel gives the first PID namespace this fixed number.
const INIT_PID_NAMESPACE: &[u8] = b"pid:[4026531836]";

impl ProcFs {
    /// The processes of this process's own PID namespace, from the kernel.
    pub fn of_kernel() -> Result<Self, Errno> {
        let tree = Tree::of_kernel(c"proc")?;
        Ok(Self {
            own: tree.clone(),
            tree,
        })
    }

    /// Whatever is at this path.
    pub fn at(path: &Path) -> Result<Self> {
        Ok(Self {
            tree: Tree::at(path)?,
            own: Tree::at("/proc".as_ref())?,
        })
    }

    /// Whether this has the processes of the whole host.
    pub fn is_hosts(&self) -> bool {
        self.read_link("self/ns/pid")
            .is_ok_and(|namespace| namespace == INIT_PID_NAMESPACE)
    }

    pub fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.tree.read(path)
    }

    pub fn read_link(&self, path: &str) -> Result<Vec<u8>> {
        self.tree.read_link(path)
    }

    pub fn pids(&self) -> Result<Vec<u32>> {
        let names = self.tree.names(".").context("listing /proc")?;
        let mut pids = numbers(&names);
        pids.sort_unstable();
        Ok(pids)
    }

    /// Pin a process. All later reads go through its directory's handle, so
    /// they fail when it exits rather than reach a new process with its PID.
    pub fn open(&self, pid: u32) -> Result<ProcDir, ProcError> {
        match self
            .tree
            .open(pid.to_string(), OFlags::PATH | OFlags::DIRECTORY)
        {
            Ok(dir) => Ok(ProcDir { dir }),
            Err(Errno::NOENT) => Err(ProcError::Vanished),
            Err(e) => Err(e.into()),
        }
    }

    /// Turn an `O_PATH` handle on a regular file into one that can be read.
    /// This keeps the access time as it was, where the caller may do so.
    pub fn reopen(&self, file: impl AsFd) -> Result<File, Errno> {
        let path = own_link(file);
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY;
        match self.own.open(&path, flags | OFlags::NOATIME) {
            Err(Errno::PERM) => self.own.open(&path, flags),
            result => result,
        }
        .map(File::from)
    }

    /// The path of an open file, as seen from this process's root.
    pub fn path_of(&self, file: impl AsFd) -> Option<Vec<u8>> {
        self.own.read_link(&own_link(file)).ok()
    }
}

fn own_link(file: impl AsFd) -> String {
    format!("self/fd/{}", file.as_fd().as_raw_fd())
}

fn numbers(names: &[Vec<u8>]) -> Vec<u32> {
    names
        .iter()
        .filter_map(|n| std::str::from_utf8(n).ok()?.parse().ok())
        .collect()
}

/// One process.
#[derive(Debug)]
pub struct ProcDir {
    dir: OwnedFd,
}

impl ProcDir {
    /// A missing entry means that the process is gone, unless `/proc/PID/stat`
    /// says that it is still alive. A zombie has a stat, but little else.
    fn missing(&self) -> ProcError {
        match self.open_file("stat").map(read_capped) {
            Ok(Ok(stat)) if !Stat::parse(&stat).is_some_and(|s| s.is_dead()) => {
                ProcError::Unreadable("no such entry".into())
            }
            _ => ProcError::Vanished,
        }
    }

    fn open_file(&self, name: &str) -> Result<File, Errno> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        openat(&self.dir, name, flags, Mode::empty()).map(File::from)
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>, ProcError> {
        let file = match self.open_file(name) {
            Err(Errno::NOENT) => return Err(self.missing()),
            result => result?,
        };
        read_capped(file).map_err(|e| match Errno::from_io_error(&e) {
            Some(errno) => errno.into(),
            None => ProcError::Unreadable(e.to_string()),
        })
    }

    pub fn read_link(&self, name: &str) -> Result<Vec<u8>, ProcError> {
        match readlinkat(&self.dir, name, Vec::new()) {
            Ok(target) => Ok(target.into_bytes()),
            Err(Errno::NOENT) => Err(self.missing()),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `name` exists, for a link that may legitimately be missing.
    pub fn has(&self, name: &str) -> bool {
        rustix::fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
    }

    /// Follow a magic link such as `exe` to a handle on the object itself,
    /// without opening it: that does nothing to a device or a pipe.
    pub fn open_path(&self, name: &str) -> Result<OwnedFd, ProcError> {
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        match openat(&self.dir, name, flags, Mode::empty()) {
            Ok(fd) => Ok(fd),
            Err(Errno::NOENT) => Err(self.missing()),
            Err(e) => Err(e.into()),
        }
    }

    /// The thread IDs, in no order.
    pub fn threads(&self) -> Result<Vec<u32>, ProcError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let task = match openat(&self.dir, "task", flags, Mode::empty()) {
            Err(Errno::NOENT) => return Err(self.missing()),
            result => result?,
        };
        Ok(numbers(&super::tree::names(task)?))
    }

    pub fn stat(&self) -> Result<Stat, ProcError> {
        Stat::parse(&self.read("stat")?)
            .ok_or_else(|| ProcError::Unreadable("unexpected stat format".into()))
    }

    /// The real user ID.
    pub fn uid(&self) -> Result<u32, ProcError> {
        let status = self.read("status")?;
        parse_uid(&status).ok_or_else(|| ProcError::Unreadable("no Uid in status".into()))
    }

    /// The arguments, including empty ones.
    pub fn cmdline(&self) -> Result<Vec<Vec<u8>>, ProcError> {
        let data = self.read("cmdline")?;
        let data = data.strip_suffix(b"\0").unwrap_or(&data);
        Ok(if data.is_empty() {
            Vec::new()
        } else {
            data.split(|b| *b == 0).map(<[u8]>::to_vec).collect()
        })
    }
}

fn parse_uid(status: &[u8]) -> Option<u32> {
    // The name is the first line and has its newlines escaped, so it can't
    // forge this one
    let line = status
        .split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(b"Uid:"))?;
    std::str::from_utf8(line)
        .ok()?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()
}

/// The parts of `/proc/PID/stat` the tool uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stat {
    pub comm: Vec<u8>,
    pub state: u8,
    pub ppid: u32,
    pub kernel_thread: bool,
}

impl Stat {
    fn parse(data: &[u8]) -> Option<Self> {
        // The name is in parentheses and may itself contain some
        let open = data.iter().position(|b| *b == b'(')?;
        let close = data.iter().rposition(|b| *b == b')')?;
        let comm = data.get(open + 1..close)?.to_vec();
        let mut fields = std::str::from_utf8(&data[close + 1..])
            .ok()?
            .split_ascii_whitespace();
        let state = *fields.next()?.as_bytes().first()?;
        let ppid = fields.next()?.parse().ok()?;
        let flags: u64 = fields.nth(4)?.parse().ok()?;
        Some(Self {
            comm,
            state,
            ppid,
            kernel_thread: flags & PF_KTHREAD != 0,
        })
    }

    /// A zombie: it has exited and runs nothing.
    pub fn is_dead(&self) -> bool {
        matches!(self.state, b'Z' | b'X')
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn stat_survives_hostile_names() {
        let cases: &[(&[u8], &[u8], u8, bool)] = &[
            (b"7 (bash) S 1 7 7 0 -1 4194560 0", b"bash", b'S', false),
            (
                b"7 (a) R 9 (x) S 1 7 7 0 -1 4194560 0",
                b"a) R 9 (x",
                b'S',
                false,
            ),
            (b"7 (a\nb) Z 1 7 7 0 -1 4 0", b"a\nb", b'Z', false),
            (
                b"2 (kthreadd) S 0 0 0 0 -1 2129984 0",
                b"kthreadd",
                b'S',
                true,
            ),
        ];
        for (data, comm, state, kernel_thread) in cases {
            let stat = Stat::parse(data).unwrap();
            assert_eq!(stat.comm, *comm);
            assert_eq!(stat.state, *state);
            assert_eq!(stat.kernel_thread, *kernel_thread);
        }
        for bad in [&b""[..], b"7 (x", b"7 (x) S 1", b") ("] {
            assert_eq!(Stat::parse(bad), None);
        }
    }

    #[test]
    fn reads_uid() {
        assert_eq!(
            parse_uid(b"Name:\tx\\nUid:\t0\nUid:\t1000\t0\t0\t0\n"),
            Some(1000)
        );
        assert_eq!(parse_uid(b"Name:\tx\n"), None);
    }

    #[test]
    fn tells_vanished_from_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let proc = ProcFs::at(dir.path()).unwrap();
        assert_eq!(proc.open(5).unwrap_err(), ProcError::Vanished);

        let pid = dir.path().join("5");
        std::fs::create_dir(&pid).unwrap();
        std::fs::write(pid.join("stat"), "5 (x) S 1 5 5 0 -1 0 0").unwrap();
        std::fs::write(pid.join("cmdline"), "a\0\0b c\0").unwrap();
        symlink("/usr/bin/x (deleted)", pid.join("exe")).unwrap();
        std::fs::create_dir(dir.path().join("self")).unwrap();
        assert_eq!(proc.pids().unwrap(), [5]);

        let process = proc.open(5).unwrap();
        assert_eq!(process.cmdline().unwrap(), [&b"a"[..], b"", b"b c"]);
        assert_eq!(process.read_link("exe").unwrap(), b"/usr/bin/x (deleted)");
        assert!(matches!(
            process.read("maps"),
            Err(ProcError::Unreadable(_))
        ));

        // It exits while it is being read, and is then reaped
        std::fs::write(pid.join("stat"), "5 (x) Z 1 5 5 0 -1 0 0").unwrap();
        assert_eq!(process.read("maps"), Err(ProcError::Vanished));
        std::fs::remove_dir_all(&pid).unwrap();
        assert_eq!(process.read("maps"), Err(ProcError::Vanished));
        assert_eq!(process.read_link("exe"), Err(ProcError::Vanished));
    }
}
