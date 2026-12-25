//! `/proc/PID/maps`, see proc_pid_maps(5).

use super::mountinfo::{Dev, parse_dev};

/// The kernel's own code in every process: not from any file, and not drift.
const KERNEL_MAPPINGS: &[&[u8]] = &[b"[vdso]", b"[vsyscall]", b"[uprobes]"];

/// An executable mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// The address range as the kernel spells it, which names the entry in
    /// `/proc/PID/map_files`.
    pub range: String,
    pub backing: Backing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backing {
    /// No file: a blank path, `[heap]`, `[stack]` or a name set with prctl.
    Anonymous,
    /// The path is display text only. It isn't reversible (a newline and a
    /// spelled-out `\012` look the same); read the map_files link instead.
    File {
        dev: Dev,
        inode: u64,
        shown_path: Vec<u8>,
    },
}

fn parse_line(line: &[u8]) -> Option<Option<Mapping>> {
    let mut fields = line.splitn(6, |b| *b == b' ');
    let range = std::str::from_utf8(fields.next()?).ok()?;
    let perms = fields.next()?;
    let _offset = fields.next()?;
    let dev = parse_dev(fields.next()?, 16)?;
    let inode = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let path = fields.next().unwrap_or_default().trim_ascii_start();
    if perms.get(2) != Some(&b'x') || KERNEL_MAPPINGS.contains(&path) {
        return Some(None);
    }
    let (start, end) = range.split_once('-')?;
    u64::from_str_radix(start, 16).ok()?;
    u64::from_str_radix(end, 16).ok()?;
    let backing = if inode == 0 && !path.starts_with(b"/") {
        Backing::Anonymous
    } else {
        Backing::File {
            dev,
            inode,
            shown_path: path.to_vec(),
        }
    };
    Some(Some(Mapping {
        range: range.to_owned(),
        backing,
    }))
}

/// How the kernel spells a path in this file: a newline, and nothing else, is
/// escaped.
pub fn shown(path: &[u8]) -> Vec<u8> {
    path.split(|b| *b == b'\n')
        .collect::<Vec<_>>()
        .join(&b"\\012"[..])
}

/// The executable mappings, and how many lines didn't parse.
pub fn parse_executable(data: &[u8]) -> (Vec<Mapping>, usize) {
    let mut mappings = Vec::new();
    let mut bad = 0;
    for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        match parse_line(line) {
            Some(mapping) => mappings.extend(mapping),
            None => bad += 1,
        }
    }
    (mappings, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_executable_code() {
        let maps = b"\
55d0c0a00000-55d0c0a05000 r--p 00000000 00:28 1234                       /usr/bin/sleep
55d0c0a05000-55d0c0a09000 r-xp 00005000 00:28 1234                       /usr/bin/sleep
7f0000000000-7f0000001000 rwxp 00000000 00:00 0
7f0000001000-7f0000002000 r-xp 00000000 00:00 0                          [anon:JIT code]
7f0000002000-7f0000003000 r-xs 00000000 00:01 77                         /memfd:pay load (deleted)
7f0000003000-7f0000004000 r-xp 00000000 fd:03 99                         /var/tmp/a\\012b (deleted)
7ffc0b1f2000-7ffc0b1f4000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
garbage
";
        let (m, bad) = parse_executable(maps);
        assert_eq!(bad, 1);
        let backings: Vec<_> = m.iter().map(|m| m.backing.clone()).collect();
        let file = |dev, inode, path: &str| Backing::File {
            dev,
            inode,
            shown_path: path.as_bytes().to_vec(),
        };
        assert_eq!(
            backings,
            [
                file((0, 0x28), 1234, "/usr/bin/sleep"),
                Backing::Anonymous,
                Backing::Anonymous,
                file((0, 1), 77, "/memfd:pay load (deleted)"),
                file((0xfd, 3), 99, "/var/tmp/a\\012b (deleted)"),
            ]
        );
        assert_eq!(m[0].range, "55d0c0a05000-55d0c0a09000");
    }

    #[test]
    fn spells_paths_like_the_kernel() {
        assert_eq!(shown(b"/a b\\c\n (deleted)"), b"/a b\\c\\012 (deleted)");
    }

    #[test]
    fn a_file_can_not_pose_as_the_vdso() {
        let (m, _) = parse_executable(b"1000-2000 r-xp 0 00:28 5 /tmp/[vdso]\n");
        assert!(matches!(m[0].backing, Backing::File { .. }));
        // Only a mapping the kernel gives no inode can have a bracketed name,
        // and prctl names always start with "[anon:"
        let (m, _) = parse_executable(b"1000-2000 r-xp 0 00:00 0 [anon:[vdso]]\n");
        assert_eq!(m[0].backing, Backing::Anonymous);
    }
}
