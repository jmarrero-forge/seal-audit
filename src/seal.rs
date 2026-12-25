//! What the machine says about its own seal: the kernel command line, the
//! root mount and the firmware variables.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::{
    collect::mountinfo::Mount,
    digest::{Algorithm, Digest},
    text::Text,
};

/// The kernel arguments that name the root image, see bootc-composefs(7).
const KARG_DIGEST: &str = "composefs.digest";
const KARG_LEGACY: &str = "composefs";

/// A root image named on the kernel command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootedImage {
    pub digest: Digest,
    /// The `?` marker: boot even where fs-verity can't be enforced.
    pub verity_optional: bool,
}

/// Every root image the command line names; there can be one per EROFS format.
pub fn parse_cmdline(cmdline: &str) -> Result<Vec<BootedImage>> {
    let mut quoted = false;
    let arguments = cmdline.split(|c: char| {
        quoted ^= c == '"';
        !quoted && c.is_ascii_whitespace()
    });
    let mut images = Vec::new();
    for argument in arguments {
        let argument = argument.trim_matches('"');
        let Some((name, value)) = argument.split_once('=') else {
            continue;
        };
        if name != KARG_DIGEST && name != KARG_LEGACY {
            continue;
        }
        let value = value.trim_matches('"');
        let (verity_optional, value) = match value.strip_prefix('?') {
            Some(value) => (true, value),
            None => (false, value),
        };
        let digest = if name == KARG_LEGACY {
            Digest::from_bare_hex(value)
        } else {
            parse_described_digest(value)
        }
        .with_context(|| format!("kernel argument {name}="))?;
        images.push(BootedImage {
            digest,
            verity_optional,
        });
    }
    Ok(images)
}

/// `v1-sha512-12:<hex>`
fn parse_described_digest(value: &str) -> Result<Digest> {
    let (description, hex) = value.split_once(':').context("no ':' before the digest")?;
    let algorithm = match description {
        "v1-sha256-12" | "v2-sha256-12" => Algorithm::Sha256,
        "v1-sha512-12" | "v2-sha512-12" => Algorithm::Sha512,
        other => bail!("unknown image format {other:?}"),
    };
    Digest::from_hex(algorithm, hex)
}

/// What the root mount says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootMount {
    pub digest: Digest,
    /// The root has a writable layer on top, discarded at reboot.
    pub transient: bool,
    /// The overlay refuses files whose fs-verity digest doesn't match.
    pub verity_required: bool,
}

pub fn parse_root_mount(root: &Mount) -> Result<RootMount> {
    let source = String::from_utf8_lossy(&root.source);
    ensure!(
        root.fstype == b"overlay",
        "the root filesystem isn't a composefs mount"
    );
    let (hex, transient) = if let Some(hex) = source.strip_prefix("composefs:") {
        (hex, false)
    } else if let Some(hex) = source.strip_prefix("transient:composefs=") {
        (hex, true)
    } else {
        bail!("the root filesystem isn't a composefs mount");
    };
    Ok(RootMount {
        digest: Digest::from_bare_hex(hex.trim_start_matches('?'))
            .context("the source of the root mount")?,
        transient,
        verity_required: root.has_super_option("verity=require"),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verity {
    Required,
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootKind {
    ReadOnly,
    Transient,
}

/// The seal as read from the host itself, so root or a compromised kernel
/// can fake all of it.
#[derive(Debug, Clone, Serialize)]
pub struct Seal {
    /// Every check below passed.
    pub sealed: bool,
    pub image_digest: Option<Digest>,
    pub verity: Option<Verity>,
    pub root: Option<RootKind>,
    /// `None`: the firmware variables can't be read.
    pub secure_boot: Option<bool>,
    /// systemd-stub says that it started this kernel from a UKI.
    pub uki: bool,
    /// Why this isn't a sealed system.
    pub problems: Vec<Text>,
    /// The image file's contents match the root mount, so its file list can
    /// be used. Not proof of what was booted; that is `sealed`.
    #[serde(skip)]
    pub manifest_matches_root: bool,
}

/// The facts [`evaluate`] judges.
#[derive(Debug)]
pub struct Facts {
    pub cmdline: Result<Vec<BootedImage>>,
    pub root: Result<RootMount>,
    /// The fs-verity digest of the bytes that the file list is read from,
    /// computed here. The filesystem's own answer is worth nothing: FUSE can
    /// give any.
    pub computed: Result<Digest>,
    /// The filesystem says that fs-verity protects the image file.
    pub image_has_verity: bool,
    pub secure_boot: Option<bool>,
    pub uki: bool,
}

pub fn evaluate(facts: Facts) -> Seal {
    let mut problems: Vec<String> = Vec::new();
    let mut manifest_matches_root = false;

    let cmdline = facts.cmdline.unwrap_or_else(|e| {
        problems.push(format!("kernel command line: {e:#}"));
        Vec::new()
    });
    let root = match facts.root {
        Ok(root) => Some(root),
        Err(e) => {
            problems.push(format!("{e:#}"));
            None
        }
    };
    if let Some(root) = &root {
        match cmdline.iter().find(|c| c.digest == root.digest) {
            Some(_) => {}
            None if cmdline.is_empty() => {
                problems.push("the kernel command line names no root image".into());
            }
            // The command line stays the same across a soft reboot, while the
            // root is the new deployment's. Nothing signed names that one, and
            // nothing here can tell it from a root swapped by hand.
            None => problems.push(
                "the root image isn't the one on the kernel command line: \
                 either a soft reboot, or a replaced root"
                    .into(),
            ),
        }
        if !root.verity_required {
            problems.push("the root mount doesn't require fs-verity".into());
        }
        if root.transient {
            problems.push("the root is transient: a writable layer covers the image".into());
        }
        match &facts.computed {
            Ok(computed) if *computed == root.digest => {
                manifest_matches_root = true;
                if !facts.image_has_verity {
                    problems.push("the image file isn't protected by fs-verity".into());
                }
            }
            Ok(computed) => problems.push(format!(
                "the image file isn't the mounted one: its contents have the digest {computed}"
            )),
            Err(e) => problems.push(format!("the image file can't be read: {e:#}")),
        }
    }
    if cmdline.iter().any(|c| c.verity_optional) {
        problems.push("fs-verity is optional ('?' on the kernel command line)".into());
    }
    match facts.secure_boot {
        Some(true) => {}
        Some(false) => problems.push("Secure Boot is off".into()),
        None => problems.push("the Secure Boot state can't be read".into()),
    }
    if !facts.uki {
        problems.push("not booted from a unified kernel image".into());
    }

    let optional = cmdline.iter().any(|c| c.verity_optional);
    Seal {
        sealed: problems.is_empty(),
        verity: root.as_ref().map(|r| {
            if r.verity_required && !optional {
                Verity::Required
            } else {
                Verity::Optional
            }
        }),
        root: root.as_ref().map(|r| {
            if r.transient {
                RootKind::Transient
            } else {
                RootKind::ReadOnly
            }
        }),
        image_digest: root.map(|r| r.digest),
        secure_boot: facts.secure_boot,
        uki: facts.uki,
        problems: problems.into_iter().map(Text::new).collect(),
        manifest_matches_root,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;

    fn digest(byte: &str) -> Digest {
        Digest::from_bare_hex(&byte.repeat(64)).unwrap()
    }

    #[test]
    fn reads_both_kernel_arguments() {
        let (a, b) = ("aa".repeat(64), "bb".repeat(32));
        let image = |digest: &str, verity_optional| BootedImage {
            digest: Digest::from_bare_hex(digest).unwrap(),
            verity_optional,
        };
        let cases = [
            (format!("rw composefs={a} quiet"), vec![image(&a, false)]),
            (format!("composefs=?{a}\n"), vec![image(&a, true)]),
            (
                format!("composefs.digest=v1-sha512-12:{a}"),
                vec![image(&a, false)],
            ),
            (
                format!("composefs.digest=?v2-sha256-12:{b} composefs={a}"),
                vec![image(&b, true), image(&a, false)],
            ),
            // Text inside another argument's quotes isn't an argument
            (format!("dyndbg=\"x composefs={a}\" ro"), vec![]),
            ("root=UUID=x composefsx=1".into(), vec![]),
        ];
        for (cmdline, expected) in cases {
            assert_eq!(parse_cmdline(&cmdline).unwrap(), expected, "{cmdline}");
        }
        for bad in [
            "composefs=abcd".to_owned(),
            format!("composefs.digest={a}"),
            format!("composefs.digest=v1-sha256-12:{a}"),
            format!("composefs.digest=v9-sha512-12:{a}"),
        ] {
            assert!(parse_cmdline(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_the_root_mount() {
        let mount = |fstype: &str, source: String, options: &str| Mount {
            id: 1,
            dev: (0, 1),
            root: b"/".into(),
            mount_point: b"/".into(),
            fstype: fstype.into(),
            source: source.into(),
            super_options: options.into(),
        };
        let hex = "aa".repeat(64);
        let parsed =
            |source: String, options| parse_root_mount(&mount("overlay", source, options)).unwrap();
        let sealed = parsed(format!("composefs:{hex}"), "ro,verity=require");
        assert!(sealed.verity_required && !sealed.transient);
        let transient = parsed(format!("transient:composefs={hex}"), "rw");
        assert!(transient.transient && !transient.verity_required);
        for (fstype, source) in [
            ("ext4", format!("composefs:{hex}")),
            ("overlay", "overlay".into()),
            ("overlay", "composefs:abcd".into()),
        ] {
            assert!(parse_root_mount(&mount(fstype, source, "ro")).is_err());
        }
    }

    fn good() -> Facts {
        Facts {
            cmdline: Ok(vec![BootedImage {
                digest: digest("aa"),
                verity_optional: false,
            }]),
            root: Ok(RootMount {
                digest: digest("aa"),
                transient: false,
                verity_required: true,
            }),
            computed: Ok(digest("aa")),
            image_has_verity: true,
            secure_boot: Some(true),
            uki: true,
        }
    }

    #[test]
    fn sealed_needs_every_check() {
        let seal = evaluate(good());
        assert!(seal.sealed && seal.manifest_matches_root, "{seal:?}");

        type Break = fn(&mut Facts);
        // What is wrong, the problem named, whether the manifest is usable
        let cases: &[(Break, &str, bool)] = &[
            (|f| f.secure_boot = Some(false), "Secure Boot is off", true),
            (|f| f.secure_boot = None, "can't be read", true),
            (|f| f.uki = false, "unified kernel image", true),
            (|f| f.cmdline = Ok(vec![]), "names no root image", true),
            (|f| f.cmdline = Err(anyhow!("odd")), "odd", true),
            (
                |f| f.cmdline.as_mut().unwrap()[0].verity_optional = true,
                "optional",
                true,
            ),
            // A soft reboot
            (
                |f| f.cmdline.as_mut().unwrap()[0].digest = digest("bb"),
                "soft reboot",
                true,
            ),
            (
                |f| f.computed = Ok(digest("bb")),
                "isn't the mounted one",
                false,
            ),
            (|f| f.computed = Err(anyhow!("gone")), "gone", false),
            (
                |f| f.image_has_verity = false,
                "isn't protected by fs-verity",
                true,
            ),
            // One of several images is enough
            (
                |f| {
                    f.cmdline.as_mut().unwrap().push(BootedImage {
                        digest: digest("bb"),
                        verity_optional: true,
                    });
                },
                "optional",
                true,
            ),
            (
                |f| f.root.as_mut().unwrap().verity_required = false,
                "doesn't require",
                true,
            ),
            (
                |f| f.root.as_mut().unwrap().transient = true,
                "transient",
                true,
            ),
            (
                |f| f.root = Err(anyhow!("not composefs")),
                "not composefs",
                false,
            ),
        ];
        for (break_it, problem, usable) in cases {
            let mut facts = good();
            break_it(&mut facts);
            let seal = evaluate(facts);
            assert!(!seal.sealed, "{problem}");
            assert!(
                seal.problems.iter().any(|p| p.as_str().contains(problem)),
                "{problem}: {:?}",
                seal.problems
            );
            assert_eq!(seal.manifest_matches_root, *usable, "{problem}");
        }
    }
}
