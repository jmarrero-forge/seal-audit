//! Mounts that cover image paths, and what an overlay among them changes.

use std::{collections::HashMap, os::fd::OwnedFd};

use rustix::{
    fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, fstat, openat, openat2, statat},
    io::Errno,
};

use super::{
    mountinfo::{Dev, Mount, is_under},
    tree::mount_id,
};
use crate::manifest::{Entry, Manifest};

/// Top-level directories that hold the machine's own state or a kernel
/// filesystem. Something is mounted there on every system, and code that runs
/// from there is found through its process. An overlay on /etc is looked at
/// only when it is a configuration extension: /etc is mutable anyway.
const NOT_IMAGE: &[&str] = &[
    "/boot", "/dev", "/efi", "/etc", "/home", "/media", "/mnt", "/proc", "/root", "/run", "/srv",
    "/sys", "/sysroot", "/tmp", "/var",
];
/// Always image paths, even where the image has nothing there.
const IMAGE_TREES: &[&str] = &["/usr", "/opt"];
/// The kernel's filesystems that systemd mounts below `/proc` and `/sys`: each
/// on a directory that the kernel keeps empty for it, so that it covers
/// nothing. The type of a mount can't be made up.
const KERNEL_MOUNTS: &[(&[u8], &[u8])] = &[
    // Mounts the next one when it is used
    (b"/proc/sys/fs/binfmt_misc", b"autofs"),
    (b"/proc/sys/fs/binfmt_misc", b"binfmt_misc"),
    (b"/proc/fs/nfsd", b"nfsd"),
    (b"/sys/firmware/efi/efivars", b"efivarfs"),
    (b"/sys/fs/bpf", b"bpf"),
    (b"/sys/fs/cgroup", b"cgroup2"),
    (b"/sys/fs/fuse/connections", b"fusectl"),
    (b"/sys/fs/pstore", b"pstore"),
    (b"/sys/fs/resctrl", b"resctrl"),
    (b"/sys/fs/selinux", b"selinuxfs"),
    (b"/sys/kernel/config", b"configfs"),
    (b"/sys/kernel/debug", b"debugfs"),
    (b"/sys/kernel/debug/tracing", b"tracefs"),
    (b"/sys/kernel/security", b"securityfs"),
    (b"/sys/kernel/tracing", b"tracefs"),
];
/// What systemd mounts over a path to hide it from a sandboxed service: these
/// nodes below `/run`, each without any permission or contents.
const INACCESSIBLE: &[(&str, FileType)] = &[
    ("/systemd/inaccessible/reg", FileType::RegularFile),
    ("/systemd/inaccessible/dir", FileType::Directory),
    ("/systemd/inaccessible/fifo", FileType::Fifo),
    ("/systemd/inaccessible/sock", FileType::Socket),
    ("/systemd/inaccessible/chr", FileType::CharacterDevice),
    ("/systemd/inaccessible/blk", FileType::BlockDevice),
];

/// The user and group that own those nodes.
const SYSTEMD: (u32, u32) = (0, 0);

const EXTENSION_DIRS: &[(Kind, &str)] = &[
    (Kind::Sysext, "/run/systemd/sysext/extensions/"),
    (Kind::Confext, "/run/systemd/confext/extensions/"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    UsrOverlay,
    Sysext,
    Confext,
    Overlay,
    Bind,
    Tmpfs,
    Filesystem,
}

impl Kind {
    pub const fn describe(self) -> &'static str {
        match self {
            Self::UsrOverlay => "usr overlay",
            Self::Sysext => "system extension (sysext)",
            Self::Confext => "configuration extension (confext)",
            Self::Overlay => "overlay",
            Self::Bind => "bind mount",
            Self::Tmpfs => "tmpfs",
            Self::Filesystem => "another filesystem",
        }
    }

    pub const fn is_overlay(self) -> bool {
        matches!(
            self,
            Self::UsrOverlay | Self::Sysext | Self::Confext | Self::Overlay
        )
    }
}

/// The mount that is the root of a mount table, if the table has one.
pub fn root(mounts: &[Mount]) -> Option<&Mount> {
    mounts.iter().rfind(|m| m.mount_point == b"/")
}

/// Whether a mount, seen from the root of a process, only hides what is below
/// it. Its name isn't enough: root can put a file next to systemd's nodes, or
/// something into them. `run_dev` is the host's `/run`.
pub fn only_hides(root: &OwnedFd, mount: &Mount, run_dev: Dev) -> bool {
    let Some(kind) = inaccessible_kind(mount, run_dev) else {
        return false;
    };
    let how = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    let flags = OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let Ok(node) = openat2(root, &mount.mount_point, flags, Mode::empty(), how) else {
        return false;
    };
    is_empty_node(&node, mount.id, kind, SYSTEMD).unwrap_or(false)
}

/// The kind of node a mount shows, going by its name.
fn inaccessible_kind(mount: &Mount, run_dev: Dev) -> Option<FileType> {
    INACCESSIBLE
        .iter()
        .find(|(name, _)| mount.dev == run_dev && mount.root == name.as_bytes())
        .map(|(_, kind)| *kind)
}

fn is_empty_node(
    node: &OwnedFd,
    mount: u64,
    kind: FileType,
    owner: (u32, u32),
) -> Result<bool, Errno> {
    let st = fstat(node)?;
    // Another mount can be on top of the one in question
    if mount_id(node) != Some(mount)
        || FileType::from_raw_mode(st.st_mode) != kind
        || !Mode::from_raw_mode(st.st_mode).is_empty()
        || (st.st_uid, st.st_gid) != owner
    {
        return Ok(false);
    }
    match kind {
        FileType::RegularFile => Ok(st.st_size == 0),
        FileType::CharacterDevice | FileType::BlockDevice => Ok(st.st_rdev == 0),
        FileType::Directory => {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let dir = openat(node, c".", flags, Mode::empty())?;
            for entry in Dir::new(dir)? {
                if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        // A pipe or socket without permissions has nothing to run
        _ => Ok(true),
    }
}

/// The mounts in a table that put something else over image content.
pub fn covering<'a>(
    mounts: &'a [Mount],
    root_dev: Dev,
    manifest: Option<&Manifest>,
) -> Vec<(Kind, &'a Mount)> {
    mounts
        .iter()
        // The image's own content at its own path: a service's read-only view
        .filter(|m| m.dev != root_dev || m.root != m.mount_point)
        .map(|m| {
            // The root is an overlay, but other parts of it are bind mounts
            let same_fs = m.dev == root_dev;
            (if same_fs { Kind::Bind } else { kind(m) }, m)
        })
        .filter(|(kind, m)| *kind == Kind::Confext || is_image_path(&m.mount_point, manifest))
        .collect()
}

/// The mounts in a table that put something else over what the kernel says.
/// The scan doesn't look there, but everybody else on the host does.
pub fn covering_kernel(mounts: &[Mount]) -> Vec<(Kind, &Mount)> {
    mounts
        .iter()
        .filter(|m| is_kernel_path(&m.mount_point))
        .filter(|m| !shows_kernels_own(m, mounts))
        .map(|m| (kind(m), m))
        .collect()
}

pub fn is_kernel_path(path: &[u8]) -> bool {
    is_under(path, b"/proc") || is_under(path, b"/sys")
}

fn shows_kernels_own(mount: &Mount, mounts: &[Mount]) -> bool {
    // Itself, or a part of it in its own place: a service's read-only view.
    // The part has to be of the same instance, as each PID namespace has a
    // /proc with other processes.
    let whole: &[u8] = match mount.fstype.as_slice() {
        b"proc" => b"/proc",
        b"sysfs" => b"/sys",
        _ => {
            let place = (mount.mount_point.as_slice(), mount.fstype.as_slice());
            return mount.root == b"/" && KERNEL_MOUNTS.contains(&place);
        }
    };
    match mount.mount_point.strip_prefix(whole) {
        Some(b"") => mount.root == b"/",
        Some(rest) => {
            let is_whole = |m: &&Mount| m.mount_point == whole && m.root == b"/";
            mount.root == rest
                && mounts
                    .iter()
                    .find(is_whole)
                    .is_some_and(|m| m.dev == mount.dev)
        }
        None => false,
    }
}

fn is_image_path(path: &[u8], manifest: Option<&Manifest>) -> bool {
    let within = |dirs: &[&str]| dirs.iter().any(|d| is_under(path, d.as_bytes()));
    // Something over the root itself is seen by whoever enters it anew
    if path == b"/" || within(IMAGE_TREES) {
        return true;
    }
    !within(NOT_IMAGE)
        && matches!(
            manifest.and_then(|m| m.get(path)),
            Some(Entry::Directory { empty: false } | Entry::File(_))
        )
}

fn kind(mount: &Mount) -> Kind {
    match mount.fstype.as_slice() {
        b"overlay" => {
            let extension = EXTENSION_DIRS.iter().find(|(kind, dir)| {
                let name: &[u8] = match kind {
                    Kind::Sysext => b"sysext",
                    _ => b"confext",
                };
                mount.source == name || contains(&mount.super_options, dir.as_bytes())
            });
            match extension {
                Some((kind, _)) => *kind,
                None if mount.mount_point == b"/usr"
                    && mount.super_option("upperdir").is_some() =>
                {
                    Kind::UsrOverlay
                }
                None => Kind::Overlay,
            }
        }
        _ if mount.root != b"/" => Kind::Bind,
        b"tmpfs" | b"ramfs" => Kind::Tmpfs,
        _ => Kind::Filesystem,
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The names of the extensions merged into an overlay, from its layers.
pub fn extensions(mount: &Mount) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    for (_, dir) in EXTENSION_DIRS {
        let mut rest = mount.super_options.as_slice();
        while let Some(at) = rest.windows(dir.len()).position(|w| w == dir.as_bytes()) {
            rest = &rest[at + dir.len()..];
            let end = rest
                .iter()
                .position(|b| matches!(b, b'/' | b':' | b','))
                .unwrap_or(rest.len());
            let name = rest[..end].to_vec();
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    names
}

/// Entries an overlay may have before the walk gives up.
const MAX_ENTRIES: usize = 1_000_000;

/// What an overlay adds to, replaces in and removes from the image.
///
/// This compares metadata, not contents: `stat` gives files of different
/// layers different device numbers, and nearly all files are the image's.
/// It is a listing for the reader. What runs is judged by its contents.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub added: Vec<Vec<u8>>,
    pub replaced: Vec<Vec<u8>>,
    pub removed: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    kind: FileType,
    dev: u64,
    size: u64,
}

/// List the changes below `mount_point`, seen from a process's root.
pub fn changes(root: &OwnedFd, mount_point: &[u8], manifest: &Manifest) -> Result<Changes, Errno> {
    let mut seen = HashMap::new();
    let how = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let open = |path: &[u8]| openat2(root, path, flags, Mode::empty(), how);
    let mount_dev = rustix::fs::fstat(open(mount_point)?)?.st_dev;
    // Paths and not handles: one directory can have more subdirectories than
    // a process may have open files
    let mut pending = vec![mount_point.to_vec()];
    while let Some(path) = pending.pop() {
        let dir = match open(&path) {
            Err(Errno::NOENT) if path != mount_point => continue,
            result => result?,
        };
        for entry in Dir::read_from(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            let child = [&path, &b"/"[..], name.to_bytes()].concat();
            let flags_at = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT;
            let st = match statat(&dir, name, flags_at) {
                Err(Errno::NOENT) => continue,
                result => result?,
            };
            let kind = FileType::from_raw_mode(st.st_mode);
            // Directories have the overlay's own number; anything else is
            // another mount
            if kind == FileType::Directory && st.st_dev == mount_dev {
                pending.push(child.clone());
            }
            let found = Seen {
                kind,
                dev: st.st_dev,
                size: u64::try_from(st.st_size).unwrap_or_default(),
            };
            seen.insert(child, found);
            if seen.len() > MAX_ENTRIES {
                return Err(Errno::NOBUFS);
            }
        }
    }
    Ok(compare(&seen, mount_point, mount_dev, manifest))
}

fn compare(
    seen: &HashMap<Vec<u8>, Seen>,
    mount_point: &[u8],
    mount_dev: u64,
    manifest: &Manifest,
) -> Changes {
    // The image's layer is the one with the most files that look like the
    // image's; added files don't count, however many there are
    let mut layers: HashMap<u64, usize> = HashMap::new();
    for (path, found) in seen {
        if let Some(Entry::File(file)) = manifest.get(path)
            && found.kind == FileType::RegularFile
            && found.size == file.size
        {
            *layers.entry(found.dev).or_default() += 1;
        }
    }
    let image_layer = layers.into_iter().max_by_key(|(_, n)| *n).map(|(d, _)| d);

    let mut changes = Changes::default();
    for (path, found) in seen {
        match (manifest.get(path), found.kind) {
            (None, _) => changes.added.push(path.clone()),
            (Some(Entry::File(file)), FileType::RegularFile) => {
                if Some(found.dev) != image_layer || found.size != file.size {
                    changes.replaced.push(path.clone());
                }
            }
            (Some(Entry::Directory { .. }), FileType::Directory) => {}
            (Some(Entry::Other), kind)
                if !matches!(kind, FileType::RegularFile | FileType::Directory) => {}
            _ => changes.replaced.push(path.clone()),
        }
    }
    // What is below another mount wasn't looked at. Directories of the overlay
    // all have its own number, so the others are where the walk stopped.
    let boundaries: Vec<_> = seen
        .iter()
        .filter(|(_, s)| s.kind == FileType::Directory && s.dev != mount_dev)
        .map(|(path, _)| path)
        .collect();
    for (path, _) in manifest.iter() {
        if path != mount_point
            && is_under(path, mount_point)
            && !seen.contains_key(path)
            && !boundaries.iter().any(|b| is_under(path, b))
        {
            changes.removed.push(path.to_vec());
        }
    }
    for list in [
        &mut changes.added,
        &mut changes.replaced,
        &mut changes.removed,
    ] {
        list.sort_unstable();
    }
    changes
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use rustix::{
        fs::CWD,
        process::{getegid, geteuid},
    };

    use super::*;
    use crate::{collect::mountinfo::parse, manifest::tests::manifest};

    const ROOT_DEV: Dev = (0, 36);

    #[test]
    fn names_what_covers_the_image() {
        const FD_OVERLAY: &str = "lowerdir=/proc/self/fd/11,upperdir=/proc/self/fd/13";
        let cases = [
            // Expected on any sealed system, or in a service's namespace
            ("0:36 / / ro - overlay composefs:ab ro", None),
            ("0:36 /usr /usr ro - overlay composefs:ab ro", None),
            // Calling itself the image doesn't make it that
            (
                "0:99 / / ro - overlay composefs:ab ro,verity=require",
                Some(Kind::Overlay),
            ),
            (
                "252:3 /state/deploy/ab/etc /etc rw - ext4 /dev/vda3 rw",
                None,
            ),
            (
                "252:3 /state/os/default/var /var rw - ext4 /dev/vda3 rw",
                None,
            ),
            ("0:42 / /boot rw - autofs systemd-1 rw", None),
            ("0:23 / /proc rw - proc proc rw", None),
            // What this really is can't be told from its name
            (
                "0:27 /systemd/inaccessible/dir /usr/lib/modules ro - tmpfs tmpfs rw",
                Some(Kind::Bind),
            ),
            (
                &format!("0:64 / /usr rw - overlay transient rw,{FD_OVERLAY}"),
                Some(Kind::UsrOverlay),
            ),
            (
                "0:64 / /usr ro - overlay sysext ro,lowerdir=/run/systemd/sysext/meta/usr:/usr",
                Some(Kind::Sysext),
            ),
            (
                "0:64 / /etc ro - overlay x ro,lowerdir=/run/systemd/confext/extensions/a/etc:/etc",
                Some(Kind::Confext),
            ),
            ("0:64 / /etc rw - overlay transient rw", None),
            (
                "0:64 / /usr/lib64 ro - overlay overlay ro",
                Some(Kind::Overlay),
            ),
            (
                "252:3 /home/x /usr/bin/ls rw - ext4 /dev/vda3 rw",
                Some(Kind::Bind),
            ),
            // Image content, but at another path
            (
                "0:36 /usr/bin/bash /usr/bin/ls ro - overlay composefs:ab ro",
                Some(Kind::Bind),
            ),
            ("0:70 / /usr/local rw - tmpfs tmpfs rw", Some(Kind::Tmpfs)),
            (
                "252:9 / /opt/app rw - ext4 /dev/vdb rw",
                Some(Kind::Filesystem),
            ),
            (
                "252:9 / /appdata rw - ext4 /dev/vdb rw",
                Some(Kind::Filesystem),
            ),
            ("252:9 / /emptydir rw - ext4 /dev/vdb rw", None),
        ];
        let mut files = manifest(&[]);
        files.insert(b"/appdata", Entry::Directory { empty: false });
        files.insert(b"/emptydir", Entry::Directory { empty: true });
        for (mount, expected) in cases {
            let table = parse(format!("9 1 {mount}\n").as_bytes()).unwrap();
            let found = covering(&table, ROOT_DEV, Some(&files));
            assert_eq!(found.first().map(|(k, _)| *k), expected, "{mount}");
        }
    }

    #[test]
    fn names_what_covers_the_kernels_files() {
        let cases = [
            ("0:5 / /proc rw - proc proc rw", None),
            ("0:5 /sys /proc/sys ro - proc proc rw", None),
            ("0:6 /kernel/x /sys/kernel/x ro - sysfs sysfs rw", None),
            ("0:7 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw", None),
            ("0:7 / /proc/sys/fs/binfmt_misc rw - autofs x rw", None),
            ("0:7 / /run/x rw - tmpfs x rw", None),
            // Another PID namespace's processes
            ("0:8 /1 /proc/1 rw - proc proc rw", Some(Kind::Bind)),
            // One process shown as another, or not at all
            ("0:5 /1 /proc/20 rw - proc proc rw", Some(Kind::Bind)),
            (
                "0:5 /1/maps /proc/20/maps rw - proc proc rw",
                Some(Kind::Bind),
            ),
            ("0:9 / /proc/20 rw - tmpfs x rw", Some(Kind::Tmpfs)),
            ("0:9 /x /proc/cmdline rw - ext4 x rw", Some(Kind::Bind)),
            // The right filesystem in the wrong place, or only a part of it
            ("0:5 / /sys rw - proc proc rw", Some(Kind::Filesystem)),
            (
                "0:7 / /sys/module rw - cgroup2 x rw",
                Some(Kind::Filesystem),
            ),
            ("0:7 /x /sys/fs/cgroup rw - cgroup2 x rw", Some(Kind::Bind)),
            (
                "0:9 / /sys/firmware/efi/efivars rw - tmpfs x rw",
                Some(Kind::Tmpfs),
            ),
            ("0:9 / /proc rw - fuse x rw", Some(Kind::Filesystem)),
        ];
        for (line, expected) in cases {
            let table = [
                "0:5 / /proc rw - proc proc rw",
                "0:6 / /sys rw - sysfs x rw",
                line,
            ];
            let table: String = table.iter().map(|l| format!("1 1 {l}\n")).collect();
            let mounts = parse(table.as_bytes()).unwrap();
            let found: Vec<_> = covering_kernel(&mounts).iter().map(|f| f.0).collect();
            assert_eq!(found, Vec::from_iter(expected), "{line}");
        }
    }

    /// The mount has to be the very node that systemd made.
    #[test]
    fn only_systemds_empty_nodes_hide() {
        let run = tempfile::tempdir().unwrap();
        let path = run.path().join("reg");
        let set = |contents: &str, mode| {
            let _ = fs::remove_file(&path);
            fs::write(&path, contents).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            openat2(
                CWD,
                &path,
                OFlags::PATH,
                Mode::empty(),
                ResolveFlags::empty(),
            )
            .unwrap()
        };
        let me = (geteuid().as_raw(), getegid().as_raw());
        let reg = FileType::RegularFile;
        let own = mount_id(set("", 0)).unwrap();
        for (contents, mode, mount, kind, owner, expected) in [
            ("", 0, own, reg, me, true),
            ("evil", 0, own, reg, me, false),
            ("", 0o755, own, reg, me, false),
            ("", 0, own + 1, reg, me, false),
            ("", 0, own, FileType::Fifo, me, false),
            ("", 0, own, reg, (me.0 + 1, me.1), false),
        ] {
            let node = set(contents, mode);
            assert_eq!(is_empty_node(&node, mount, kind, owner), Ok(expected));
        }

        let mount = |dev, node| {
            let line = format!("1 1 {dev} /systemd/inaccessible/{node} / ro - tmpfs x rw\n");
            parse(line.as_bytes()).unwrap().remove(0)
        };
        const RUN: Dev = (0, 27);
        let kind = |dev, node| inaccessible_kind(&mount(dev, node), RUN);
        assert_eq!(kind("0:27", "dir"), Some(FileType::Directory));
        for (dev, node) in [("0:27", "evil"), ("0:27", "dir/x"), ("0:99", "dir")] {
            assert_eq!(kind(dev, node), None, "{dev} {node}");
        }
        // Something else is mounted there than the table says
        let root = std::fs::File::open("/").unwrap().into();
        assert!(!only_hides(&root, &mount("0:27", "dir"), RUN));
    }

    #[test]
    fn names_extensions() {
        let table =
            b"9 1 0:64 / /usr ro - overlay sysext ro,lowerdir=/run/systemd/sysext/meta/usr:\
            /run/systemd/sysext/extensions/tools/usr:/run/systemd/sysext/extensions/dbg/usr:/usr\n";
        let mounts = parse(table).unwrap();
        assert_eq!(extensions(&mounts[0]), [&b"tools"[..], b"dbg"]);
    }

    #[test]
    fn tells_added_replaced_and_removed_apart() {
        let image = [
            "/usr/a",
            "/usr/b",
            "/usr/bb",
            "/usr/ccc",
            "/usr/gone",
            "/usr/dir2file",
            "/usr/mnt/y",
            "/etc/x",
        ];
        let mut files = manifest(&image);
        files.insert(b"/usr/mnt", Entry::Directory { empty: false });
        const IMAGE_LAYER: u64 = 66;
        const UPPER: u64 = 65;
        const OVERLAY: u64 = 64;
        let seen: HashMap<Vec<u8>, Seen> = [
            ("/usr/a", FileType::RegularFile, IMAGE_LAYER, 6),
            ("/usr/b", FileType::RegularFile, IMAGE_LAYER, 6),
            // Replaced by a file of the same size
            ("/usr/bb", FileType::RegularFile, UPPER, 7),
            // Same layer number, other size
            ("/usr/ccc", FileType::RegularFile, IMAGE_LAYER, 1),
            ("/usr/dir2file", FileType::Directory, OVERLAY, 0),
            // Another mount, not walked into
            ("/usr/mnt", FileType::Directory, 99, 0),
            ("/usr/new", FileType::RegularFile, UPPER, 5),
            ("/usr/link", FileType::Symlink, UPPER, 5),
        ]
        .into_iter()
        .map(|(path, kind, dev, size)| (path.into(), Seen { kind, dev, size }))
        .collect();
        let names = |list: &[&str]| -> Vec<Vec<u8>> {
            list.iter().map(|p| p.as_bytes().to_vec()).collect()
        };
        assert_eq!(
            compare(&seen, b"/usr", OVERLAY, &files),
            Changes {
                added: names(&["/usr/link", "/usr/new"]),
                replaced: names(&["/usr/bb", "/usr/ccc", "/usr/dir2file"]),
                removed: names(&["/usr/gone"]),
            }
        );
    }
}
