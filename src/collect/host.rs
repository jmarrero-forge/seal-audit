//! What a scan reads: the kernel's filesystems, and the files of the host.

use std::{
    fs::File,
    io::{self, Read},
    os::fd::OwnedFd,
};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, fstat, openat2, readlinkat, statat},
    io::Errno,
};

use super::{
    mountinfo::{self, Mount, is_under},
    procfs::ProcFs,
    tree::{Tree, mount_id, names},
};
use crate::{digest::Digest, hash};

#[derive(Debug)]
pub struct Host {
    pub proc: ProcFs,
    pub sys: Tree,
    /// The firmware's variables, or why they can't be read.
    pub efivars: Result<Tree, Errno>,
    pub files: Files,
    /// Why `/proc` and `/sys` may not be the kernel's. Nothing that is read
    /// from them proves anything then.
    pub unproven: Option<String>,
}

impl Host {
    /// The running system.
    pub fn running() -> anyhow::Result<Self> {
        let mut unproven = None;
        let proc = ProcFs::of_kernel().or_else(|e| {
            unproven = Some(format!("a /proc of its own can't be mounted: {e}"));
            ProcFs::at("/proc".as_ref())
        })?;
        let sys = Tree::of_kernel(c"sysfs").or_else(|e| {
            unproven.get_or_insert_with(|| format!("a /sys of its own can't be mounted: {e}"));
            Tree::at("/sys".as_ref())
        })?;
        // Its PID 1 is not the host's then, and has a root of its own
        if !proc.is_hosts() {
            unproven.get_or_insert_with(|| "this doesn't run in the host's PID namespace".into());
        }
        // Asking for a type that the kernel hasn't got makes it load a module
        let has_efivars = proc.read("filesystems").is_ok_and(|list| {
            list.split(u8::is_ascii_whitespace)
                .any(|f| f == b"efivarfs")
        });
        let efivars = if has_efivars {
            Tree::of_kernel(c"efivarfs")
        } else {
            Err(Errno::NODEV)
        };
        Ok(Self {
            files: Files::new(&proc),
            proc,
            sys,
            efivars,
            unproven,
        })
    }

    /// A system made of plain files below `dir`.
    #[cfg(test)]
    pub fn fixture(dir: &std::path::Path) -> Self {
        let tree = |path: &str| {
            let path = dir.join(path);
            std::fs::create_dir_all(&path).unwrap();
            Tree::at(&path).unwrap()
        };
        tree("proc/1");
        let table = dir.join("proc/1/mountinfo");
        if !table.exists() {
            std::fs::write(table, "1 1 0:36 / / ro - overlay x ro\n").unwrap();
        }
        let root = dir.join("proc/1/root");
        if !root.is_symlink() {
            std::os::unix::fs::symlink(dir, root).unwrap();
        }
        let proc = ProcFs::at(&dir.join("proc")).unwrap();
        Self {
            files: Files::new(&proc),
            proc,
            sys: tree("sys"),
            efivars: Ok(tree("sys/firmware/efi/efivars")),
            unproven: None,
        }
    }
}

/// The host's files, as PID 1 sees them.
///
/// What they hold is root's to choose, so a reader has to compare it with
/// something that is proven. What this ensures is that reading one can't
/// hang, and that it says when it can't tell.
#[derive(Debug)]
pub struct Files {
    proc: ProcFs,
    root: Result<(OwnedFd, Vec<Mount>), String>,
}

const O_PATH: OFlags = OFlags::PATH.union(OFlags::CLOEXEC);

impl Files {
    fn new(proc: &ProcFs) -> Self {
        let root = || {
            let dir = proc.open(1)?;
            let root = dir.open_path("root")?;
            anyhow::Ok((root, mountinfo::parse(&dir.read("mountinfo")?)?))
        };
        Self {
            proc: proc.clone(),
            root: root().map_err(|e| format!("PID 1's root can't be read: {e:#}")),
        }
    }

    /// The mount table that these files are seen through.
    pub fn mounts(&self) -> io::Result<&[Mount]> {
        let (_, mounts) = self
            .root
            .as_ref()
            .map_err(|e| io::Error::other(e.as_str()))?;
        Ok(mounts)
    }

    /// PID 1's root, if no mount that `path` goes through could make whoever
    /// looks it up wait.
    fn root_for(&self, path: &str) -> io::Result<&OwnedFd> {
        let (root, mounts) = self
            .root
            .as_ref()
            .map_err(|e| io::Error::other(e.as_str()))?;
        let mut on_the_way = mounts
            .iter()
            .filter(|m| is_under(path.as_bytes(), &m.mount_point))
            .peekable();
        if on_the_way.peek().is_none() {
            return Err(io::Error::other("the mount table has no root"));
        }
        match on_the_way.find(|m| !hash::is_local(&m.fstype)) {
            Some(mount) => Err(io::Error::other(format!(
                "it is behind a mount of {}, where reading could hang",
                String::from_utf8_lossy(&mount.fstype)
            ))),
            None => Ok(root),
        }
    }

    fn open(&self, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
        let how = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        let root = self.root_for(path)?;
        Ok(openat2(root, path, flags, Mode::empty(), how)?)
    }

    /// Open a file without reading it, only if it is on the same mount as
    /// `dir`. Also gives the filesystem's type.
    pub fn open_within(&self, dir: &str, path: &str) -> io::Result<(OwnedFd, &[u8])> {
        let dir = self.open(dir, O_PATH | OFlags::DIRECTORY)?;
        let how = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
        let file = match openat2(&dir, path, O_PATH, Mode::empty(), how) {
            Err(Errno::XDEV) => {
                return Err(io::Error::other("something else is mounted there"));
            }
            result => result?,
        };
        let id = mount_id(&file);
        let mount = self.mounts()?.iter().find(|m| Some(m.id) == id);
        let mount = mount.ok_or_else(|| io::Error::other("its mount isn't known"))?;
        if !hash::is_local(&mount.fstype) {
            return Err(io::Error::other("reading it could hang"));
        }
        Ok((file, &mount.fstype))
    }

    /// Read what an `O_PATH` handle is of. Opening anything but a regular
    /// file could wait, or do something to a device.
    pub fn read_open(&self, file: &OwnedFd, max: u64) -> io::Result<Vec<u8>> {
        if FileType::from_raw_mode(fstat(file)?.st_mode) != FileType::RegularFile {
            return Err(io::Error::other("not a regular file"));
        }
        let mut data = Vec::new();
        let file: File = self.proc.reopen(file)?;
        file.take(max + 1).read_to_end(&mut data)?;
        if data.len() as u64 > max {
            return Err(io::Error::other(format!("larger than {max} bytes")));
        }
        Ok(data)
    }

    /// The fs-verity digest of what an `O_PATH` handle is of, if it has one.
    pub fn measure(&self, file: &OwnedFd) -> io::Result<Option<Digest>> {
        hash::measure(&self.proc.reopen(file)?).map_err(io::Error::other)
    }

    pub fn read(&self, path: &str, max: u64) -> io::Result<Vec<u8>> {
        self.read_open(&self.open(path, O_PATH)?, max)
    }

    /// Whether there is anything by that name, even a dangling link.
    pub fn exists(&self, path: &str) -> io::Result<bool> {
        match self.open(path, O_PATH | OFlags::NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn names(&self, dir: &str) -> io::Result<Vec<Vec<u8>>> {
        Ok(names(self.open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        )?)?)
    }

    /// The symlinks in a directory, each with its target.
    pub fn links(&self, dir: &str) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let handle = self.open(dir, O_PATH | OFlags::DIRECTORY)?;
        let mut links = Vec::new();
        for name in self.names(dir)? {
            let name = name.as_slice();
            let mode = statat(&handle, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode;
            if FileType::from_raw_mode(mode) == FileType::Symlink {
                let target = readlinkat(&handle, name, Vec::new())?.into_bytes();
                links.push((name.to_vec(), target));
            }
        }
        Ok(links)
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, path::Path};

    use rustix::fs::{CWD, mknodat};

    use super::*;

    const MAX: u64 = 10;

    /// A host with some files, and `mounts` as PID 1's: `path type`, each.
    fn host(dir: &Path, mounts: &[&str]) -> Host {
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/f"), "x").unwrap();
        fs::write(dir.join("etc/large"), [0; 11]).unwrap();
        let _ = symlink("/etc/f", dir.join("etc/link"));
        let _ = symlink("/proc/self/environ", dir.join("etc/out"));
        let _ = mknodat(CWD, dir.join("etc/fifo"), FileType::Fifo, Mode::RUSR, 0);
        let id = mount_id(fs::File::open(dir).unwrap()).unwrap();
        let line = |mount: &&str| {
            let (path, fstype) = mount.split_once(' ').unwrap();
            format!("{id} 1 0:36 / {path} rw - {fstype} x rw\n")
        };
        fs::create_dir_all(dir.join("proc/1")).unwrap();
        let table: String = mounts.iter().map(line).collect();
        fs::write(dir.join("proc/1/mountinfo"), table).unwrap();
        Host::fixture(dir)
    }

    #[test]
    fn reads_only_what_can_not_hang() {
        let dir = tempfile::tempdir().unwrap();
        let read = |path, mounts| {
            let files = host(dir.path(), mounts).files;
            files.read(path, MAX).map_err(|e| e.to_string())
        };
        let local = &["/ ext4", "/etc tmpfs", "/srv nfs4"][..];
        assert_eq!(read("/etc/f", local), Ok(b"x".to_vec()));
        // Below the host's root, not this process's
        assert_eq!(read("/etc/link", local), Ok(b"x".to_vec()));
        for (path, mounts, why) in [
            ("/etc/out", local, "No such file"),
            ("/etc/fifo", local, "not a regular file"),
            ("/etc", local, "not a regular file"),
            ("/etc/large", local, "larger than"),
            ("/etc/f", &["/ ext4", "/etc fuse"], "a mount of fuse"),
            // Below the one that is local, but on the way to it
            ("/etc/f", &["/ nfs4", "/etc tmpfs"], "a mount of nfs4"),
            ("/etc/f", &[], "no root"),
        ] {
            let error = read(path, mounts).unwrap_err();
            assert!(error.contains(why), "{path} {mounts:?}: {error}");
        }
        let files = host(dir.path(), local).files;
        assert!(files.exists("/etc/out").unwrap());
        assert!(!files.exists("/etc/none").unwrap());
        assert!(
            host(dir.path(), &["/ fuse"])
                .files
                .exists("/etc/none")
                .is_err()
        );
        assert_eq!(files.links("/etc").unwrap().len(), 2);
    }

    #[test]
    fn stays_on_one_mount() {
        let dir = tempfile::tempdir().unwrap();
        let files = host(dir.path(), &["/ ext4"]).files;
        let (file, fstype) = files.open_within("/etc", "f").unwrap();
        assert_eq!(fstype, b"ext4");
        assert_eq!(files.read_open(&file, MAX).unwrap(), b"x");
        assert!(files.open_within("/etc", "../proc/1/mountinfo").is_err());

        // A real mount, if there is one in the way
        let root = Files {
            proc: ProcFs::at("/proc".as_ref()).unwrap(),
            root: Ok((
                rustix::fs::open("/", O_PATH, Mode::empty()).unwrap(),
                mountinfo::parse(b"1 1 0:36 / / rw - ext4 x rw\n").unwrap(),
            )),
        };
        let error = root.open_within("/", "proc/version").unwrap_err();
        assert!(
            error.to_string().contains("something else is mounted"),
            "{error}"
        );
    }
}
