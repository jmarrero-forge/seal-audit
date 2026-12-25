//! Files looked up from a handle, so that it is known what is looked at.
//!
//! Root can mount anything over any path, `/proc` and `/sys` included, and a
//! file there is no more than a claim. What the kernel says is therefore read
//! from new mounts of its filesystems. They have no place in any mount table,
//! so nobody can mount over them, and they are gone when the scan ends.

use std::{ffi::CStr, fs::File, io::Read, os::fd::OwnedFd, path::Path, rc::Rc};

use anyhow::{Context, Result};
use rustix::{
    fs::{AtFlags, CWD, Mode, OFlags, StatxFlags, openat, readlinkat, statx},
    io::Errno,
    mount::{FsMountFlags, FsOpenFlags, MountAttrFlags, fsconfig_create, fsmount, fsopen},
};

/// No file in /proc that the tool reads is larger than this in practice. Maps
/// of a process with 65530 mappings, the default limit, stay well below.
const MAX_KERNEL_FILE: u64 = 64 << 20;

/// A directory that paths are looked up from.
#[derive(Debug, Clone)]
pub struct Tree(Rc<OwnedFd>);

impl Tree {
    /// The directory that has this path now, whatever it is.
    pub fn at(path: &Path) -> Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = openat(CWD, path, flags, Mode::empty())
            .with_context(|| format!("opening {}", path.display()))?;
        Ok(Self(Rc::new(dir)))
    }

    /// A mount of a kernel filesystem that only this process can reach.
    /// Everything in it is the kernel's.
    pub fn of_kernel(fstype: &CStr) -> Result<Self, Errno> {
        let context = fsopen(fstype, FsOpenFlags::FSOPEN_CLOEXEC)?;
        fsconfig_create(&context)?;
        let attributes = MountAttrFlags::MOUNT_ATTR_RDONLY
            | MountAttrFlags::MOUNT_ATTR_NOSUID
            | MountAttrFlags::MOUNT_ATTR_NODEV
            | MountAttrFlags::MOUNT_ATTR_NOEXEC;
        let mount = fsmount(&context, FsMountFlags::FSMOUNT_CLOEXEC, attributes)?;
        Ok(Self(Rc::new(mount)))
    }

    pub fn open(&self, path: impl rustix::path::Arg, flags: OFlags) -> Result<OwnedFd, Errno> {
        openat(&*self.0, path, flags | OFlags::CLOEXEC, Mode::empty())
    }

    pub fn read(&self, path: &str) -> Result<Vec<u8>> {
        let file = self
            .open(path, OFlags::RDONLY)
            .with_context(|| format!("opening {path}"))?;
        read_capped(file.into()).with_context(|| format!("reading {path}"))
    }

    pub fn read_link(&self, path: &str) -> Result<Vec<u8>> {
        let target = readlinkat(&*self.0, path, Vec::new());
        Ok(target
            .with_context(|| format!("reading {path}"))?
            .into_bytes())
    }

    /// The names in a directory, in no order.
    pub fn names(&self, path: &str) -> Result<Vec<Vec<u8>>, Errno> {
        names(self.open(path, OFlags::RDONLY | OFlags::DIRECTORY)?)
    }
}

pub fn names(dir: OwnedFd) -> Result<Vec<Vec<u8>>, Errno> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if !matches!(name, b"." | b"..") {
            names.push(name.to_vec());
        }
    }
    Ok(names)
}

/// Read a file of a kernel filesystem, up to a generous limit.
pub fn read_capped(file: File) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(MAX_KERNEL_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_KERNEL_FILE {
        return Err(std::io::Error::other("the file is too large"));
    }
    Ok(data)
}

/// The ID of the mount through which a handle was opened, as in mountinfo.
pub fn mount_id(fd: impl std::os::fd::AsFd) -> Option<u64> {
    let found = statx(fd, c"", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).ok()?;
    let known = StatxFlags::from_bits_retain(found.stx_mask).contains(StatxFlags::MNT_ID);
    known.then_some(found.stx_mnt_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_mount_ids() {
        let tree = Tree::at(Path::new("/proc")).unwrap();
        let file = tree.open("self/stat", OFlags::PATH).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        let info = tree.read(&format!("self/fdinfo/{fd}")).unwrap();
        let line = format!("mnt_id:\t{}\n", mount_id(&file).unwrap());
        assert!(String::from_utf8(info).unwrap().contains(&line), "{line}");
    }
}
