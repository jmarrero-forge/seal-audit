//! Read a file's fs-verity digest from the kernel, or compute it.
//!
//! The audited user chooses these files, so nothing here may wait on them:
//! only regular files on local filesystems are opened, through the process's
//! own handle, and there are limits on size and time.

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Write},
    os::fd::{AsFd, BorrowedFd},
    time::{Duration, Instant},
};

use composefs::fsverity::{
    FsVerityHashValue, FsVerityHasher, MeasureVerityError, Sha256HashValue, Sha512HashValue,
    measure_verity_opt,
};
use rustix::{
    fs::{FileType, fstat},
    io::Errno,
};

use crate::{
    collect::procfs::ProcFs,
    digest::{Algorithm, Digest},
};

const READ_SIZE: usize = 1 << 20;

/// Filesystems whose files can be read without waiting for a server or for
/// another process.
const LOCAL_FILESYSTEMS: &[&str] = &[
    "bcachefs", "btrfs", "erofs", "exfat", "ext2", "ext3", "ext4", "f2fs", "iso9660", "overlay",
    "ramfs", "squashfs", "tmpfs", "vfat", "xfs",
];

/// Filesystems that implement fs-verity in the kernel. No other one is asked
/// for a digest: on FUSE, a process of the audited user would answer.
const VERITY_FILESYSTEMS: &[&str] = &["btrfs", "ext4", "f2fs"];

pub fn answers_for_verity(fstype: &[u8]) -> bool {
    VERITY_FILESYSTEMS.iter().any(|f| f.as_bytes() == fstype)
}

pub fn is_local(fstype: &[u8]) -> bool {
    LOCAL_FILESYSTEMS.iter().any(|f| f.as_bytes() == fstype)
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub file_size: u64,
    pub file_time: Duration,
    /// For all files of a scan together.
    pub total_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            file_size: 1 << 30,
            file_time: Duration::from_secs(10),
            total_time: Duration::from_secs(60),
        }
    }
}

/// What is known about a file's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Contents {
    Hashed {
        digest: Digest,
        /// The file has fs-verity, so the kernel keeps it from changing.
        verity: bool,
    },
    NotHashed(String),
}

impl Contents {
    pub fn digest(&self) -> Option<&Digest> {
        match self {
            Self::Hashed { digest, .. } => Some(digest),
            Self::NotHashed(_) => None,
        }
    }
}

/// Identifies one state of one file, so that a library many processes map is
/// hashed once.
#[derive(Debug, PartialEq, Eq, Hash)]
struct Key {
    dev: u64,
    inode: u64,
    size: i64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Key {
    fn of(fd: impl AsFd) -> Result<(Self, FileType), Errno> {
        let st = fstat(fd)?;
        let key = Self {
            dev: st.st_dev,
            inode: st.st_ino,
            size: st.st_size,
            mtime: (st.st_mtime, st.st_mtime_nsec as i64),
            ctime: (st.st_ctime, st.st_ctime_nsec as i64),
        };
        Ok((key, FileType::from_raw_mode(st.st_mode)))
    }
}

#[derive(Debug)]
pub struct Hasher {
    algorithm: Algorithm,
    limits: Limits,
    proc: ProcFs,
    cache: HashMap<Key, Contents>,
    spent: Duration,
    pub files: u64,
    pub bytes: u64,
}

impl Hasher {
    /// `algorithm` is the image's, since its digests are what a file's is
    /// compared with.
    pub fn new(proc: &ProcFs, algorithm: Algorithm, limits: Limits) -> Self {
        Self {
            algorithm,
            limits,
            proc: proc.clone(),
            cache: HashMap::new(),
            spent: Duration::ZERO,
            files: 0,
            bytes: 0,
        }
    }

    /// Hash the file behind an `O_PATH` handle. `fstype` is its filesystem's,
    /// from the kernel's mount table, and has to be one that [`is_local`].
    pub fn contents(&mut self, file: BorrowedFd<'_>, fstype: &[u8]) -> Contents {
        let (key, kind) = match Key::of(file) {
            Ok(found) => found,
            Err(e) => return Contents::NotHashed(e.to_string()),
        };
        if kind != FileType::RegularFile {
            return Contents::NotHashed("not a regular file".into());
        }
        if let Some(known) = self.cache.get(&key) {
            return known.clone();
        }
        let start = Instant::now();
        let contents = self
            .read(file, &key, fstype)
            .unwrap_or_else(Contents::NotHashed);
        self.spent += start.elapsed();
        self.cache.insert(key, contents.clone());
        contents
    }

    fn read(&mut self, file: BorrowedFd<'_>, key: &Key, fstype: &[u8]) -> Result<Contents, String> {
        let file = self.proc.reopen(file).map_err(|e| e.to_string())?;
        let measured = if answers_for_verity(fstype) {
            measure(&file).map_err(|e| e.to_string())?
        } else {
            None
        };
        if let Some(digest) = &measured
            && digest.algorithm() == self.algorithm
        {
            return Ok(Contents::Hashed {
                digest: digest.clone(),
                verity: true,
            });
        }
        if u64::try_from(key.size).unwrap_or(u64::MAX) > self.limits.file_size {
            return Err(format!("larger than {} bytes", self.limits.file_size));
        }
        let left = self.limits.total_time.saturating_sub(self.spent);
        let deadline = Instant::now() + left.min(self.limits.file_time);
        let mut bytes = 0;
        let digest = match self.algorithm {
            Algorithm::Sha256 => {
                compute::<Sha256HashValue>(&file, &self.limits, deadline, &mut bytes)
                    .map(Digest::Sha256)
            }
            Algorithm::Sha512 => {
                compute::<Sha512HashValue>(&file, &self.limits, deadline, &mut bytes)
                    .map(Digest::Sha512)
            }
        }?;
        if Key::of(&file).map_err(|e| e.to_string())?.0 != *key {
            return Err("it changed while it was read".into());
        }
        self.files += 1;
        self.bytes += bytes;
        Ok(Contents::Hashed {
            digest,
            verity: measured.is_some(),
        })
    }
}

/// The digest a filesystem says it enforces for a file, whichever algorithm
/// it uses. That is proof only where the kernel itself implements it.
pub fn measure(file: &File) -> Result<Option<Digest>, MeasureVerityError> {
    match measure_verity_opt::<Sha512HashValue>(file) {
        Err(
            MeasureVerityError::InvalidDigestAlgorithm { .. }
            | MeasureVerityError::InvalidDigestSize { .. },
        ) => Ok(measure_verity_opt::<Sha256HashValue>(file)?.map(Digest::Sha256)),
        result => Ok(result?.map(Digest::Sha512)),
    }
}

/// The fs-verity digest of a buffer.
pub fn of_bytes(algorithm: Algorithm, data: &[u8]) -> Digest {
    match algorithm {
        Algorithm::Sha256 => Digest::Sha256(FsVerityHasher::<Sha256HashValue>::hash(data)),
        Algorithm::Sha512 => Digest::Sha512(FsVerityHasher::<Sha512HashValue>::hash(data)),
    }
}

fn compute<H: FsVerityHashValue>(
    mut file: &File,
    limits: &Limits,
    deadline: Instant,
    bytes: &mut u64,
) -> Result<H, String> {
    let mut hasher = FsVerityHasher::<H>::new();
    let mut buffer = vec![0; READ_SIZE];
    loop {
        if Instant::now() >= deadline {
            return Err("it took too long to read".into());
        }
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(hasher.digest());
        }
        *bytes += n as u64;
        // It may have grown since its size was checked
        if *bytes > limits.file_size {
            return Err(format!("larger than {} bytes", limits.file_size));
        }
        hasher.write_all(&buffer[..n]).map_err(|e| e.to_string())?;
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::fd::OwnedFd, path::Path};

    use rustix::fs::{CWD, FileType, Mode, OFlags, mknodat, openat};

    use super::*;

    fn o_path(path: &Path) -> OwnedFd {
        openat(CWD, path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap()
    }

    fn hasher(limits: Limits) -> Hasher {
        let proc = ProcFs::at("/proc".as_ref()).unwrap();
        Hasher::new(&proc, Algorithm::Sha512, limits)
    }

    fn hash(limits: Limits, path: &Path) -> Contents {
        hasher(limits).contents(o_path(path).as_fd(), b"tmpfs")
    }

    #[test]
    fn hashes_what_it_reads() {
        let dir = tempfile::tempdir().unwrap();
        for size in [0, 1, 4096, 4097, READ_SIZE + 5] {
            let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let path = dir.path().join("f");
            fs::write(&path, &data).unwrap();
            let expected = of_bytes(Algorithm::Sha512, &data);
            assert_eq!(
                hash(Limits::default(), &path).digest(),
                Some(&expected),
                "{size}"
            );
        }
    }

    #[test]
    fn matches_the_kernels_digest_of_a_known_file() {
        // fsverity digest --hash-alg=sha256 of a file containing "hello world"
        assert_eq!(
            of_bytes(Algorithm::Sha256, b"hello world").to_hex(),
            "1e2eaa4202d750a41174ee454970b92c1bc2f925b1e35076d8c7d5f56362ba64"
        );
    }

    #[test]
    fn refuses_what_could_hang_or_never_end() {
        let dir = tempfile::tempdir().unwrap();
        let sparse = dir.path().join("sparse");
        File::create(&sparse).unwrap().set_len(1 << 40).unwrap();
        let fifo = dir.path().join("fifo");
        mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let small = dir.path().join("small");
        fs::write(&small, "x").unwrap();
        let no_time = Limits {
            total_time: Duration::ZERO,
            ..Limits::default()
        };
        let cases = [
            (Limits::default(), sparse.as_path(), "larger than"),
            (Limits::default(), &fifo, "not a regular file"),
            (
                Limits::default(),
                Path::new("/dev/zero"),
                "not a regular file",
            ),
            (Limits::default(), dir.path(), "not a regular file"),
            (no_time.clone(), &small, "too long"),
            // By its size, before any of it is read
            (no_time, &sparse, "larger than"),
        ];
        for (limits, path, reason) in cases {
            match hash(limits, path) {
                Contents::NotHashed(why) => assert!(why.contains(reason), "{path:?}: {why}"),
                other => panic!("{path:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn hashes_a_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "x").unwrap();
        let mut hasher = hasher(Limits::default());
        let first = hasher.contents(o_path(&path).as_fd(), b"tmpfs");
        assert_eq!(hasher.contents(o_path(&path).as_fd(), b"tmpfs"), first);
        assert_eq!(hasher.files, 1);
        fs::write(&path, "yy").unwrap();
        assert_ne!(hasher.contents(o_path(&path).as_fd(), b"tmpfs"), first);
        assert_eq!(hasher.files, 2);
    }

    #[test]
    fn notices_a_change_while_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, "x").unwrap();
        let file = o_path(&path);
        let (before, _) = Key::of(&file).unwrap();
        fs::write(&path, "yy").unwrap();
        let mut hasher = hasher(Limits::default());
        let error = hasher.read(file.as_fd(), &before, b"tmpfs").unwrap_err();
        assert!(error.contains("changed"), "{error}");
    }

    #[test]
    fn only_local_filesystems_are_read() {
        assert!(is_local(b"ext4") && is_local(b"overlay"));
        assert!(answers_for_verity(b"ext4") && !answers_for_verity(b"overlay"));
        for remote in [
            "nfs4",
            "cifs",
            "fuse",
            "fuse.sshfs",
            "9p",
            "virtiofs",
            "autofs",
            "",
        ] {
            assert!(!is_local(remote.as_bytes()), "{remote}");
            assert!(!answers_for_verity(remote.as_bytes()), "{remote}");
        }
    }
}
