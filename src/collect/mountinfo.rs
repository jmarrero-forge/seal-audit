//! `/proc/PID/mountinfo`, see proc_pid_mountinfo(5).

use anyhow::{Context, Result};

/// A device number, as `major:minor`.
pub type Dev = (u32, u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub id: u64,
    pub dev: Dev,
    /// The directory of the filesystem that is mounted here.
    pub root: Vec<u8>,
    pub mount_point: Vec<u8>,
    pub fstype: Vec<u8>,
    pub source: Vec<u8>,
    pub super_options: Vec<u8>,
}

impl Mount {
    pub fn has_super_option(&self, option: &str) -> bool {
        self.super_options
            .split(|b| *b == b',')
            .any(|o| o == option.as_bytes())
    }

    /// The value of the first `name=value` filesystem option.
    pub fn super_option(&self, name: &str) -> Option<&[u8]> {
        self.super_options
            .split(|b| *b == b',')
            .find_map(|o| o.strip_prefix(name.as_bytes())?.strip_prefix(b"="))
    }
}

/// Undo the kernel's octal escapes (`\040` for a space).
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        if let (
            b'\\',
            [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ],
        ) = (first, tail)
        {
            out.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
            rest = after;
        } else {
            out.push(first);
            rest = tail;
        }
    }
    out
}

pub fn parse_dev(s: &[u8], radix: u32) -> Option<Dev> {
    let (major, minor) = std::str::from_utf8(s).ok()?.split_once(':')?;
    Some((
        u32::from_str_radix(major, radix).ok()?,
        u32::from_str_radix(minor, radix).ok()?,
    ))
}

fn parse_line(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|b| *b == b' ');
    let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
    let _parent = fields.next()?;
    let dev = parse_dev(fields.next()?, 10)?;
    let root = unescape(fields.next()?);
    let mount_point = unescape(fields.next()?);
    let _options = fields.next()?;
    // Optional fields, such as shared:1, end with a lone "-"
    fields.find(|f| *f == b"-")?;
    let fstype = unescape(fields.next()?);
    let source = unescape(fields.next()?);
    let super_options = unescape(fields.next()?);
    Some(Mount {
        id,
        dev,
        root,
        mount_point,
        fstype,
        source,
        super_options,
    })
}

/// Parse a whole mount table; a line that doesn't parse fails it, since a
/// mount that is silently left out would be a gap in the report.
pub fn parse(data: &[u8]) -> Result<Vec<Mount>> {
    data.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| {
            parse_line(l).with_context(|| {
                format!("unexpected mountinfo line {:?}", String::from_utf8_lossy(l))
            })
        })
        .collect()
}

/// Whether `path` is `dir` or below it.
pub fn is_under(path: &[u8], dir: &[u8]) -> bool {
    match path.strip_prefix(dir) {
        Some(rest) => rest.is_empty() || rest.starts_with(b"/") || dir.ends_with(b"/"),
        None => false,
    }
}

/// The mount that serves `path`: the last one listed among the deepest.
pub fn mount_for<'a>(mounts: &'a [Mount], path: &[u8]) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| is_under(path, &m.mount_point))
        .max_by_key(|m| m.mount_point.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_fields_and_escapes() {
        let table = b"\
39 1 0:40 / / ro,relatime shared:1 master:2 - overlay composefs:abcd ro,lowerdir+=/a,verity=require
41 39 253:4 /state/deploy/x/etc /etc rw - ext4 /dev/vda3 rw,seclabel
50 39 0:44 / /mnt/a\\040b\\012c\\134040 rw - tmpfs tm\\011pfs rw
";
        let mounts = parse(table).unwrap();
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].source, b"composefs:abcd");
        assert_eq!(mounts[0].dev, (0, 40));
        assert!(mounts[0].has_super_option("verity=require"));
        assert_eq!(mounts[0].super_option("verity"), Some(&b"require"[..]));
        assert_eq!(mounts[0].super_option("upperdir"), None);
        assert_eq!(mounts[1].root, b"/state/deploy/x/etc");
        // \134 is a backslash, so the text after it must not be decoded again
        assert_eq!(mounts[2].mount_point, b"/mnt/a b\nc\\040");
        assert_eq!(mounts[2].source, b"tm\tpfs");
    }

    #[test]
    fn a_bad_line_is_an_error() {
        for bad in [
            "39 1 0:40 /",
            "x 1 0:40 / / ro - a b c",
            "39 1 0:40 / / ro a b c",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn finds_the_mount_serving_a_path() {
        let table = b"\
1 0 0:1 / / ro - overlay a ro
2 1 0:2 / /usr ro - overlay b ro
3 1 0:3 / /usr ro - overlay c ro
4 1 0:4 / /usr/lib ro - overlay d ro
";
        let mounts = parse(table).unwrap();
        for (path, dev) in [
            ("/usr/bin/x", 3),
            ("/usr", 3),
            ("/usrx", 1),
            ("/usr/lib/a", 4),
            ("/usr/lib64", 3),
        ] {
            assert_eq!(
                mount_for(&mounts, path.as_bytes()).unwrap().dev.1,
                dev,
                "{path}"
            );
        }
    }
}
