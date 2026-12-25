//! Kernel state: loaded modules, live patches and taint flags.

use std::collections::HashSet;

use anyhow::{Context, Result};
use rustix::io::Errno;

use super::{procfs::ProcFs, tree::Tree};
use crate::{
    manifest::Manifest,
    report::model::{Category, Class, Finding},
};

const MODULES: &str = "/usr/lib/modules";
const COMPRESSIONS: &[&[u8]] = &[b".xz", b".zst", b".gz"];

/// Taint flags that say foreign code got into the kernel: bit, letter,
/// meaning. The others are about hardware, warnings and support status.
const CODE_TAINTS: &[(u32, char, &str)] = &[
    (1, 'F', "a module was force-loaded"),
    (12, 'O', "an out-of-tree module was loaded"),
    (13, 'E', "an unsigned module was loaded"),
    (15, 'K', "the kernel was live patched"),
];
/// On a loaded module, these mean that nobody vouched for its contents.
const BAD_MODULE_TAINTS: &[char] = &['F', 'E'];

pub struct KernelState {
    pub modules: u64,
    pub findings: Vec<Finding>,
}

struct Module {
    name: String,
    taints: String,
}

/// Compare the kernel's state with the image, from `/proc` and `/sys`.
pub fn collect(proc: &ProcFs, sys: &Tree, manifest: &Manifest) -> Result<KernelState> {
    let release = proc.read("sys/kernel/osrelease")?;
    let known = image_modules(manifest, release.trim_ascii());
    let modules = loaded_modules(proc, sys)?;
    let mut findings = Vec::new();
    // Taints that an image module is known to have caused
    let mut explained = String::new();
    for module in &modules {
        let taints = match module.taints.as_str() {
            "" => "no taint flags".to_owned(),
            flags => format!("taint flags {flags}"),
        };
        let in_image = known.contains(module.name.as_bytes());
        if in_image && !module.taints.contains(BAD_MODULE_TAINTS) {
            explained.push_str(&module.taints);
            continue;
        }
        let finding = Finding::new(
            Category::Kernel,
            Class::SystemChange,
            format!("module {}", module.name),
        );
        findings.push(
            finding
                .evidence(if in_image {
                    "the image has a module of this name, but this one is unsigned or force-loaded"
                } else {
                    "the image has no module of this name"
                })
                .evidence(taints),
        );
    }
    findings.extend(live_patches(sys)?);

    let taint: u64 = parse_number(&proc.read("sys/kernel/tainted")?)?;
    for (bit, letter, meaning) in CODE_TAINTS {
        if taint & (1 << bit) != 0 && !explained.contains(*letter) {
            findings.push(
                Finding::new(
                    Category::Kernel,
                    Class::SystemChange,
                    format!("kernel taint {letter}"),
                )
                .evidence(format!("since boot, {meaning}")),
            );
        }
    }
    Ok(KernelState {
        modules: modules.len() as u64,
        findings,
    })
}

fn parse_number(data: &[u8]) -> Result<u64> {
    std::str::from_utf8(data.trim_ascii())?
        .parse()
        .context("not a number")
}

/// Names of the modules the image ships for this kernel. File names may have
/// a dash where the loaded module has an underscore.
fn image_modules(manifest: &Manifest, release: &[u8]) -> HashSet<Vec<u8>> {
    let dir = [MODULES.as_bytes(), b"/", release, b"/"].concat();
    manifest
        .iter()
        .filter(|(path, _)| path.starts_with(&dir))
        .filter_map(|(path, _)| {
            let file = path.rsplit(|b| *b == b'/').next()?;
            let file = COMPRESSIONS
                .iter()
                .find_map(|c| file.strip_suffix(*c))
                .unwrap_or(file);
            let name = file.strip_suffix(b".ko")?;
            Some(
                name.iter()
                    .map(|b| if *b == b'-' { b'_' } else { *b })
                    .collect(),
            )
        })
        .collect()
}

fn loaded_modules(proc: &ProcFs, sys: &Tree) -> Result<Vec<Module>> {
    let list = proc.read("modules")?;
    let names = |list: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(list)
            .lines()
            .filter_map(|l| l.split(' ').next())
            .map(str::to_owned)
            .collect()
    };
    let mut modules = Vec::new();
    for name in names(&list) {
        let taints = match sys.read(&format!("module/{name}/taint")) {
            Ok(taints) => String::from_utf8_lossy(&taints).trim().to_owned(),
            // It was unloaded meanwhile
            Err(_) if !names(&proc.read("modules")?).contains(&name) => continue,
            Err(e) => return Err(e.context(format!("the taint flags of module {name}"))),
        };
        modules.push(Module { name, taints });
    }
    Ok(modules)
}

fn live_patches(sys: &Tree) -> Result<Vec<Finding>> {
    const DIR: &str = "kernel/livepatch";
    let names = match sys.names(DIR) {
        Ok(names) => names,
        // A kernel without live patching
        Err(Errno::NOENT) => return Ok(vec![]),
        Err(e) => return Err(e).context("listing live patches"),
    };
    let mut findings = Vec::new();
    for name in names {
        let enabled = sys.read(&format!("{DIR}/{}/enabled", String::from_utf8_lossy(&name)));
        let state = match enabled.unwrap_or_default().trim_ascii() {
            b"1" => "enabled",
            b"0" => "disabled",
            _ => "state unknown",
        };
        let subject = [b"live patch ", name.as_slice()].concat();
        findings.push(Finding::new(Category::Kernel, Class::SystemChange, subject).evidence(state));
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::manifest::tests::manifest;

    const IMAGE: &[&str] = &[
        "/usr/lib/modules/6.12/kernel/fs/ext4/ext4.ko.xz",
        "/usr/lib/modules/6.12/kernel/net/nf-nat.ko.zst",
        "/usr/lib/modules/6.12/extra/driver.ko",
        "/usr/lib/modules/6.11/kernel/old.ko.xz",
        "/usr/share/doc/fake.ko",
    ];

    /// The subjects found for these loaded modules (with their taint flags),
    /// kernel taint and live patches.
    fn scan(modules: &[(&str, &str)], taint: u64, patches: &[(&str, &str)]) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let (proc, sys) = (dir.path().join("proc"), dir.path().join("sys"));
        fs::create_dir_all(proc.join("sys/kernel")).unwrap();
        fs::write(proc.join("sys/kernel/osrelease"), "6.12\n").unwrap();
        fs::write(proc.join("sys/kernel/tainted"), format!("{taint}\n")).unwrap();
        let mut list = String::new();
        for (name, taints) in modules {
            list.push_str(&format!("{name} 16384 1 - Live 0x0000000000000000\n"));
            fs::create_dir_all(sys.join("module").join(name)).unwrap();
            fs::write(
                sys.join("module").join(name).join("taint"),
                format!("{taints}\n"),
            )
            .unwrap();
        }
        fs::write(proc.join("modules"), list).unwrap();
        for (name, enabled) in patches {
            let dir = sys.join("kernel/livepatch").join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("enabled"), enabled).unwrap();
        }
        fs::create_dir_all(&sys).unwrap();
        let state = collect(
            &ProcFs::at(&proc).unwrap(),
            &Tree::at(&sys).unwrap(),
            &manifest(IMAGE),
        )
        .unwrap();
        assert_eq!(state.modules, modules.len() as u64);
        state
            .findings
            .iter()
            .map(|f| f.subject.as_str().to_owned())
            .collect()
    }

    #[test]
    fn unreadable_taint_flags_are_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let (proc, sys) = (dir.path().join("proc"), dir.path().join("sys"));
        fs::create_dir_all(proc.join("sys/kernel")).unwrap();
        fs::write(proc.join("sys/kernel/osrelease"), "6.12\n").unwrap();
        fs::create_dir(&sys).unwrap();
        fs::write(proc.join("modules"), "ext4 16384 1 - Live 0x0\n").unwrap();
        let error = collect(
            &ProcFs::at(&proc).unwrap(),
            &Tree::at(&sys).unwrap(),
            &manifest(IMAGE),
        )
        .err();
        assert!(format!("{:#}", error.unwrap()).contains("taint flags of module ext4"));
    }

    #[test]
    fn compares_with_the_image() {
        const AUX: u64 = 1 << 16;
        const OUT_OF_TREE: u64 = 1 << 12;
        const UNSIGNED: u64 = 1 << 13;
        const LIVE_PATCH: u64 = 1 << 15;
        let none: &[(&str, &str)] = &[];
        type Names<'a> = &'a [(&'a str, &'a str)];
        let cases: &[(Names, u64, Names, &[&str])] = &[
            (&[("ext4", ""), ("nf_nat", "")], AUX, none, &[]),
            (&[("evil", "")], 0, none, &["module evil"]),
            // For another kernel, or not in the module directory
            (
                &[("old", ""), ("fake", "")],
                0,
                none,
                &["module old", "module fake"],
            ),
            // The image's own out-of-tree driver explains the taint
            (&[("driver", "O")], OUT_OF_TREE, none, &[]),
            (
                &[("driver", "OE")],
                OUT_OF_TREE | UNSIGNED,
                none,
                &["module driver", "kernel taint O", "kernel taint E"],
            ),
            // The module that caused it is gone
            (none, OUT_OF_TREE, none, &["kernel taint O"]),
            (
                none,
                LIVE_PATCH,
                &[("kpatch_1", "1")],
                &["live patch kpatch_1", "kernel taint K"],
            ),
        ];
        for (modules, taint, patches, expected) in cases {
            assert_eq!(scan(modules, *taint, patches), *expected);
        }
    }
}
