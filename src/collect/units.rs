//! Prove that a system service is the image's: names alone prove nothing,
//! since root can give a transient unit any name, and a drop-in can change
//! what an image unit runs.
//!
//! This looks in at least the places systemd does, and refuses what it can't
//! follow. A refusal costs an approval, a miss would hide code.

use std::{collections::BTreeSet, io::ErrorKind, path::Path};

use super::{host::Host, mountinfo::is_under};
use crate::{hash, manifest::Manifest};

const IMAGE_UNITS: &str = "/usr/lib/systemd/system";

/// Every other place that systemd loads system units from, see
/// systemd.unit(5). Anything there can replace or change an image unit.
const OTHER_UNITS: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/run/systemd/generator.late",
    "/usr/local/lib/systemd/system",
];

/// Where those places can be mounted from. A mount anywhere else on the way to
/// one, or two of these at the same path, could hide what systemd has read.
const PARENT_MOUNTS: &[&[u8]] = &[b"/", b"/etc", b"/run", b"/usr", b"/usr/local"];

/// Units and drop-ins are small.
const MAX_UNIT_FILE: u64 = 1 << 20;
const SERVICE: &str = ".service";
/// Replaces the search path when it is in the environment of PID 1.
const UNIT_PATH_VARIABLE: &[u8] = b"SYSTEMD_UNIT_PATH=";

/// Check a service. The error says what is wrong.
pub fn prove_from_image(host: &Host, unit: &str, manifest: &Manifest) -> Result<(), String> {
    Units { host, manifest }.prove(unit)
}

struct Units<'a> {
    host: &'a Host,
    manifest: &'a Manifest,
}

impl Units<'_> {
    fn prove(&self, unit: &str) -> Result<(), String> {
        self.check_search_path()?;
        self.check_mounts()?;
        // The file has to go by the unit's full name. An instance that only
        // has a template isn't approved.
        self.check_file(&format!("{IMAGE_UNITS}/{unit}"))?;
        for dir in OTHER_UNITS {
            self.check_absent(&format!("{dir}/{unit}"))?;
        }
        let drop_ins: BTreeSet<_> = self
            .names(unit)?
            .iter()
            .flat_map(|name| drop_in_dirs(name))
            .collect();
        for name in drop_ins {
            for dir in OTHER_UNITS {
                self.check_absent(&format!("{dir}/{name}"))?;
            }
            self.check_image_drop_ins(&format!("{IMAGE_UNITS}/{name}"))?;
        }
        Ok(())
    }

    fn check_search_path(&self) -> Result<(), String> {
        let environ = self.host.proc.read("1/environ");
        let environ = environ.map_err(|e| format!("systemd's search path isn't known: {e:#}"))?;
        if environ
            .split(|b| *b == 0)
            .any(|v| v.starts_with(UNIT_PATH_VARIABLE))
        {
            return Err("systemd was given another search path for units".into());
        }
        Ok(())
    }

    fn check_mounts(&self) -> Result<(), String> {
        let mounts = self.host.files.mounts().map_err(|e| e.to_string())?;
        let mut parents = BTreeSet::new();
        for mount in mounts {
            let at = mount.mount_point.as_slice();
            let on_the_way = OTHER_UNITS.iter().chain([&IMAGE_UNITS]).any(|dir| {
                let dir = dir.as_bytes();
                is_under(at, dir) || is_under(dir, at)
            });
            let is_usual = PARENT_MOUNTS.contains(&at) && parents.insert(at);
            // Lookups start at the root that PID 1 has, whatever is over it
            if on_the_way && !is_usual && at != b"/" {
                let at = String::from_utf8_lossy(at);
                return Err(format!("the mount on {at} can hide what changes it"));
            }
        }
        Ok(())
    }

    /// The unit's names: its own, and every alias. Drop-ins for any of them
    /// apply. A symlink anywhere in the search path makes an alias, so this
    /// takes all that end in one of the names, wherever they lead.
    fn names(&self, unit: &str) -> Result<BTreeSet<String>, String> {
        let mut links = Vec::new();
        for dir in OTHER_UNITS.iter().chain([&IMAGE_UNITS]) {
            let found = match self.host.files.links(dir) {
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                found => found.map_err(|e| format!("{dir}: {e}"))?,
            };
            for (name, target) in found {
                // systemd allows no other characters in the name of a unit
                if let (Ok(name), Ok(target)) = (String::from_utf8(name), String::from_utf8(target))
                    && let Some(target) = Path::new(&target).file_name().and_then(|t| t.to_str())
                {
                    links.push((name, target.to_owned()));
                }
            }
        }
        let instance = split(unit).1;
        let mut names = BTreeSet::from([unit.to_owned()]);
        names.extend(template(unit));
        loop {
            let before = names.len();
            for (name, target) in &links {
                if !names.contains(target) {
                    continue;
                }
                // An alias of the template is one of each instance
                if let ((prefix, Some("")), Some(instance)) = (split(name), instance) {
                    names.insert(format!("{prefix}@{instance}{SERVICE}"));
                }
                names.insert(name.clone());
            }
            if names.len() == before {
                return Ok(names);
            }
        }
    }

    fn check_absent(&self, path: &str) -> Result<(), String> {
        match self.host.files.exists(path) {
            Ok(false) => Ok(()),
            Ok(true) => Err(format!("{path} can change it")),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    /// The directory's files have to be the image's, and all of them: an
    /// overlay can add one, and take one away.
    fn check_image_drop_ins(&self, dir: &str) -> Result<(), String> {
        let prefix = format!("{dir}/");
        let in_image = self
            .manifest
            .iter()
            .filter(|(path, _)| path.starts_with(prefix.as_bytes()));
        for (path, _) in in_image {
            self.check_file(&String::from_utf8_lossy(path))?;
        }
        let names = match self.host.files.names(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            names => names.map_err(|e| format!("{dir}: {e}"))?,
        };
        for name in names {
            let path = format!("{prefix}{}", String::from_utf8_lossy(&name));
            if self.manifest.get(path.as_bytes()).is_none() {
                return Err(format!("{path} isn't from the image"));
            }
        }
        Ok(())
    }

    fn check_file(&self, path: &str) -> Result<(), String> {
        // Also refuses links: the file list doesn't say where they lead
        let expected = self
            .manifest
            .digest_at(path.as_bytes())
            .ok_or_else(|| format!("the image has no plain file {path}"))?;
        let data = self.host.files.read(path, MAX_UNIT_FILE);
        let data = data.map_err(|e| format!("{path}: {e}"))?;
        if hash::of_bytes(self.manifest.algorithm, &data) == *expected {
            Ok(())
        } else {
            Err(format!("{path} isn't the image's"))
        }
    }
}

/// The parts of a service's name before and after the `@`.
fn split(unit: &str) -> (&str, Option<&str>) {
    let stem = unit.strip_suffix(SERVICE).unwrap_or(unit);
    match stem.split_once('@') {
        Some((prefix, instance)) => (prefix, Some(instance)),
        None => (stem, None),
    }
}

fn template(unit: &str) -> Option<String> {
    let (prefix, instance) = split(unit);
    instance.map(|_| format!("{prefix}@{SERVICE}"))
}

/// Every directory of drop-ins that applies to a name. For `a-b.service`
/// these are `service.d`, `a-.service.d` and `a-b.service.d`. For
/// `a-b@c.service` they are `service.d`, `a-.service.d`, and those of
/// `a-@.service`, `a-@c.service`, `a-b@.service` and `a-b@c.service`.
fn drop_in_dirs(unit: &str) -> BTreeSet<String> {
    let (prefix, instance) = split(unit);
    let mut dirs = BTreeSet::from(["service.d".to_owned()]);
    let shorter = prefix.match_indices('-').map(|(i, _)| &prefix[..=i]);
    // Not in systemd.unit(5), but systemd 257 reads these for instances too
    dirs.extend(shorter.clone().map(|p| format!("{p}{SERVICE}.d")));
    for prefix in shorter.chain([prefix]) {
        dirs.extend(match instance {
            Some(instance) => vec![
                format!("{prefix}@{SERVICE}.d"),
                format!("{prefix}@{instance}{SERVICE}.d"),
            ],
            None => vec![format!("{prefix}{SERVICE}.d")],
        });
    }
    dirs
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;
    use crate::manifest::tests::manifest;

    const PLAIN: &str = "a-b.service";
    const INSTANCE: &str = "a-b@c.service";
    /// What the image has. A file holds its own path.
    const IMAGE: &[&str] = &[
        "/usr/lib/systemd/system/a-b.service",
        "/usr/lib/systemd/system/a-b.service.d/10-x.conf",
        "/usr/lib/systemd/system/a-b@c.service",
        "/usr/lib/systemd/system/a-b@.service.d/10-y.conf",
    ];

    enum Change<'a> {
        Write(&'a str),
        Set(&'a str, &'a str),
        Remove(&'a str),
        Link(&'a str, &'a str),
    }
    use Change::{Link, Remove, Set, Write};

    fn table(mounts: &[&str]) -> String {
        let lines = ["/"].iter().chain(mounts);
        let lines = lines.map(|at| format!("1 1 0:36 / {at} rw - tmpfs x rw\n"));
        lines.collect()
    }

    /// Check a unit, with this changed on the running system.
    fn prove(unit: &str, changes: &[Change<'_>]) -> Result<(), String> {
        let host = tempfile::tempdir().unwrap();
        let at = |path: &str| {
            let path = host.path().join(&path[1..]);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            path
        };
        fs::write(at("/proc/1/environ"), "TERM=linux\0").unwrap();
        fs::write(at("/proc/1/mountinfo"), table(&["/etc", "/run", "/usr"])).unwrap();
        for path in IMAGE {
            fs::write(at(path), path).unwrap();
        }
        for change in changes {
            match change {
                Write(path) => fs::write(at(path), "SYSTEMD_UNIT_PATH=/x").unwrap(),
                Set(path, contents) => fs::write(at(path), contents).unwrap(),
                Remove(path) => fs::remove_file(at(path)).unwrap(),
                Link(path, target) => symlink(target, at(path)).unwrap(),
            }
        }
        prove_from_image(&Host::fixture(host.path()), unit, &manifest(IMAGE))
    }

    #[test]
    fn an_unchanged_image_unit_passes() {
        for unit in [PLAIN, INSTANCE] {
            let harmless = [
                Write("/etc/systemd/system/b.service.d/x.conf"),
                Write("/etc/systemd/system/-b.service.d/x.conf"),
                Write("/etc/systemd/system/a.service.d/x.conf"),
                Write("/etc/systemd/system/a-b@other.service.d/x.conf"),
                Write("/etc/systemd/system/other@c.service.d/x.conf"),
                Link(
                    "/etc/systemd/system/z.service",
                    "/usr/lib/systemd/system/b.service",
                ),
                Write("/etc/systemd/system/z.service.d/x.conf"),
            ];
            assert_eq!(prove(unit, &[]), Ok(()));
            assert_eq!(prove(unit, &harmless), Ok(()));
        }
    }

    #[test]
    fn anything_that_can_change_a_unit_is_refused() {
        const CHANGES: &str = "can change it";
        const NOT_IMAGE: &str = "isn't from the image";
        const MODIFIED: &str = "isn't the image's";
        let both = [
            ("/etc/systemd/system/service.d/x.conf", CHANGES),
            ("/usr/lib/systemd/system/service.d/y.conf", NOT_IMAGE),
            ("/proc/1/environ", "another search path"),
        ];
        let plain = [
            (IMAGE[0], MODIFIED),
            (IMAGE[1], MODIFIED),
            ("/usr/lib/systemd/system/a-b.service.d/20-y.conf", NOT_IMAGE),
            ("/etc/systemd/system/a-b.service", CHANGES),
            ("/etc/systemd/system/a-b.service.d/x.conf", CHANGES),
            ("/etc/systemd/system/a-.service.d/x.conf", CHANGES),
            ("/run/systemd/transient/a-b.service", CHANGES),
            ("/run/systemd/generator.late/a-b.service.d/x.conf", CHANGES),
            ("/run/systemd/system.control/a-b.service.d/50.conf", CHANGES),
        ];
        let instance = [
            (IMAGE[2], MODIFIED),
            (IMAGE[3], MODIFIED),
            ("/etc/systemd/system/a-b@c.service", CHANGES),
            ("/etc/systemd/system/a-b@c.service.d/x.conf", CHANGES),
            ("/etc/systemd/system/a-b@.service.d/x.conf", CHANGES),
            ("/etc/systemd/system/a-.service.d/x.conf", CHANGES),
            ("/etc/systemd/system/a-@.service.d/x.conf", CHANGES),
            ("/run/systemd/generator/a-@c.service.d/x.conf", CHANGES),
            ("/usr/lib/systemd/system/a-@.service.d/x.conf", NOT_IMAGE),
        ];
        let cases = [
            (PLAIN, &both[..]),
            (PLAIN, &plain),
            (INSTANCE, &both),
            (INSTANCE, &instance),
        ];
        for (unit, cases) in cases {
            for (path, problem) in cases {
                let error = prove(unit, &[Write(path)]).expect_err(path);
                assert!(error.contains(problem), "{path}: {error}");
            }
        }
    }

    #[test]
    fn a_drop_in_for_an_alias_counts() {
        const DIR: &str = "/etc/systemd/system";
        let cases = [
            (
                PLAIN,
                "x.service",
                "/usr/lib/systemd/system/a-b.service",
                "x.service.d",
            ),
            (
                PLAIN,
                "x-y.service",
                "../../../usr/lib/systemd/system/a-b.service",
                "x-.service.d",
            ),
            (INSTANCE, "x@.service", "a-b@.service", "x@.service.d"),
            (INSTANCE, "x@.service", "a-b@.service", "x@c.service.d"),
            (INSTANCE, "x.service", "a-b@c.service", "x.service.d"),
            (INSTANCE, "x@z.service", "a-b@c.service", "x@.service.d"),
        ];
        for (unit, alias, target, drop_in) in cases {
            let link = format!("{DIR}/{alias}");
            let file = format!("{DIR}/{drop_in}/x.conf");
            assert_eq!(prove(unit, &[Link(&link, target)]), Ok(()), "{alias}");
            let error = prove(unit, &[Link(&link, target), Write(&file)]).expect_err(alias);
            assert!(error.contains("can change it"), "{alias}: {error}");
        }
        // An alias of an alias
        let chain = [
            Link("/etc/systemd/system/y.service", "x.service"),
            Link(
                "/run/systemd/system/x.service",
                "/usr/lib/systemd/system/a-b.service",
            ),
            Write("/etc/systemd/system/y.service.d/x.conf"),
        ];
        assert!(prove(PLAIN, &chain).is_err());
    }

    /// Units that systemd has read already can be hidden by a mount.
    #[test]
    fn a_mount_over_units_counts() {
        const MOUNTS: &str = "/proc/1/mountinfo";
        for mounts in [
            &["/etc", "/etc"][..],
            &["/etc/systemd"],
            &["/etc/systemd/system"],
            &["/run/systemd/system/a-b.service.d"],
            &["/usr/lib/systemd/system/a-b.service"],
        ] {
            let error = prove(PLAIN, &[Set(MOUNTS, &table(mounts))]).unwrap_err();
            assert!(error.contains("can hide what"), "{mounts:?}: {error}");
        }
        let elsewhere = [
            "/etc",
            "/run",
            "/run/user/0",
            "/usr/lib/modules",
            "/",
            "/etc/x",
        ];
        assert_eq!(prove(PLAIN, &[Set(MOUNTS, &table(&elsewhere))]), Ok(()));
    }

    #[test]
    fn a_missing_drop_in_counts() {
        assert!(prove(PLAIN, &[Remove(IMAGE[1])]).is_err());
        assert!(prove(INSTANCE, &[Remove(IMAGE[3])]).is_err());
    }

    #[test]
    fn a_name_alone_proves_nothing() {
        for unit in ["x.service", "a-b@d.service"] {
            let error = prove(unit, &[]).unwrap_err();
            assert!(error.contains("no plain file"), "{error}");
        }
    }
}
