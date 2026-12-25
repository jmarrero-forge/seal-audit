//! A bootc composefs root: a read-only overlay whose metadata comes from an
//! EROFS image, and whose kernel side checks each file's fs-verity digest
//! when it is opened (`verity=require`).
//!
//! A file's digest can't be read through that overlay. It doesn't have to be:
//! any file on the root's superblock was looked up in the image and checked
//! by the kernel, so comparing device numbers is enough.

use anyhow::{Context, Result, anyhow, ensure};
use rustix::io::Errno;

use super::Backend;
use crate::{
    collect::{
        host::{Files, Host},
        mountinfo::{self, Dev, Mount},
        procfs::ProcFs,
        tree::{Tree, mount_id},
    },
    digest::Digest,
    hash,
    manifest::Manifest,
    seal::{self, Facts, RootMount, Seal},
    text::Text,
};

/// Where bootc keeps the images, named by their fs-verity digest.
const REPOSITORY: &str = "/sysroot/composefs";
const IMAGES: &str = "images";
/// An image only has metadata and very small files.
const MAX_IMAGE: u64 = 1 << 30;

const SECURE_BOOT: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// systemd-stub sets this when it starts a kernel from a UKI.
const STUB_INFO: &str = "StubInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
/// The attribute of a variable that survives a reboot. The firmware and the
/// stub set theirs without it, and anyone after them can only make variables
/// that have it.
const NON_VOLATILE: u32 = 1;

#[derive(Debug)]
pub struct Composefs {
    seal: Seal,
    manifest: Option<Manifest>,
    root_dev: Option<Dev>,
    serves_image: bool,
}

impl Composefs {
    /// Read the seal state and the manifest. What goes wrong is part of the
    /// seal state.
    pub fn load(host: &Host) -> Self {
        let mount = match &host.unproven {
            Some(why) => Err(anyhow!("the root mount isn't known: {why}")),
            None => root_mount(&host.proc),
        };
        let root = mount.as_ref().map_err(|e| anyhow!("{e:#}"));
        let root = root.and_then(seal::parse_root_mount);
        let image = match &root {
            Ok(root) => ImageFile::read(&host.files, root),
            Err(_) => Err(anyhow!("the root image isn't known")),
        };
        let (computed, image_has_verity, data) = match image {
            Ok(i) => (Ok(i.digest), i.has_verity, i.data),
            Err(e) => (Err(e), false, Vec::new()),
        };
        let transient = root.as_ref().is_ok_and(|r| r.transient);
        let mut seal = seal::evaluate(Facts {
            cmdline: host
                .proc
                .read("cmdline")
                .and_then(|c| seal::parse_cmdline(&String::from_utf8_lossy(&c))),
            root,
            computed,
            image_has_verity,
            secure_boot: host.efivars.as_ref().ok().and_then(secure_boot),
            uki: host.efivars.as_ref().is_ok_and(booted_from_uki),
        });
        let mut manifest = None;
        if seal.manifest_matches_root
            && let Some(digest) = &seal.image_digest
        {
            match Manifest::from_image(digest.algorithm(), &data) {
                Ok(read) => manifest = Some(read),
                Err(e) => {
                    seal.problems.push(Text::new(format!("{e:#}")));
                    seal.sealed = false;
                }
            }
        }
        Self {
            serves_image: seal.manifest_matches_root && !transient,
            root_dev: mount.ok().map(|m| m.dev),
            seal,
            manifest,
        }
    }
}

impl Backend for Composefs {
    fn seal(&self) -> &Seal {
        &self.seal
    }

    fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    fn root_dev(&self) -> Option<Dev> {
        self.root_dev
    }

    fn serves(&self, dev: Dev) -> bool {
        self.serves_image && self.root_dev == Some(dev)
    }
}

/// The mount that PID 1 has as its root, whichever namespace this runs in.
///
/// Going by the mount table alone wouldn't do: root can mount something over
/// `/` that calls itself `composefs:<digest>`, and the table would list it
/// while every process still has the real one.
fn root_mount(proc: &ProcFs) -> Result<Mount> {
    let root = proc
        .open(1)
        .and_then(|dir| dir.open_path("root"))
        .context("PID 1's root")?;
    let id = mount_id(&root).context("PID 1's root has no mount ID")?;
    mountinfo::parse(&proc.read("1/mountinfo")?)?
        .into_iter()
        .find(|m| m.id == id)
        .context("PID 1's root isn't in its mount table")
}

/// The root's EROFS image, read once: what is hashed is what is parsed.
struct ImageFile {
    data: Vec<u8>,
    digest: Digest,
    has_verity: bool,
}

impl ImageFile {
    fn read(files: &Files, root: &RootMount) -> Result<Self> {
        let path = format!("{IMAGES}/{}", root.digest.to_hex());
        let read = || {
            let (file, fstype) = files.open_within(REPOSITORY, &path)?;
            // It only tells whether the seal is complete, never which image
            // this is
            let measured = if hash::answers_for_verity(fstype) {
                files.measure(&file)?
            } else {
                None
            };
            std::io::Result::Ok((files.read_open(&file, MAX_IMAGE)?, measured))
        };
        let (data, measured) = read().with_context(|| format!("{REPOSITORY}/{path}"))?;
        Ok(Self {
            digest: hash::of_bytes(root.digest.algorithm(), &data),
            has_verity: measured.as_ref() == Some(&root.digest),
            data,
        })
    }
}

/// A firmware variable that was set before the kernel started.
fn boot_variable(variables: &Tree, name: &str) -> Result<Vec<u8>> {
    let mut data = variables.read(name)?;
    ensure!(data.len() >= size_of::<u32>(), "{name} is too short");
    let value = data.split_off(size_of::<u32>());
    let attributes = data.try_into().map(u32::from_le_bytes);
    ensure!(
        attributes.is_ok_and(|a| a & NON_VOLATILE == 0),
        "{name} could have been set by anyone"
    );
    Ok(value)
}

fn booted_from_uki(variables: &Tree) -> bool {
    boot_variable(variables, STUB_INFO).is_ok()
}

/// Whether Secure Boot is on, or `None` if that can't be told.
fn secure_boot(variables: &Tree) -> Option<bool> {
    match boot_variable(variables, SECURE_BOOT) {
        Ok(value) => value.first().map(|v| *v == 1),
        // Firmware without Secure Boot has other variables, but not this one
        Err(e) if e.downcast_ref() == Some(&Errno::NOENT) => {
            let has_others = !variables.names(".").ok()?.is_empty();
            has_others.then_some(false)
        }
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{digest::Algorithm, manifest::tests::erofs};

    #[test]
    fn believes_only_what_was_set_before_the_kernel_started() {
        let read_with = |files: &[(&str, &[u8])]| {
            let variables = tempfile::tempdir().unwrap();
            for (name, data) in files {
                fs::write(variables.path().join(name), data).unwrap();
            }
            let variables = Tree::at(variables.path()).unwrap();
            (secure_boot(&variables), booted_from_uki(&variables))
        };
        for (files, expected) in [
            (&[][..], (None, false)),
            (&[(SECURE_BOOT, &b"\x06\0\0\0"[..])], (None, false)),
            (&[(SECURE_BOOT, b"\x06\0\0\0\x01")], (Some(true), false)),
            (&[(SECURE_BOOT, b"\x06\0\0\0\0")], (Some(false), false)),
            (&[(STUB_INFO, b"\x06\0\0\0x")], (Some(false), true)),
            // Set on the running system
            (&[(SECURE_BOOT, b"\x07\0\0\0\x01")], (None, false)),
            (&[(STUB_INFO, b"\x07\0\0\0x")], (Some(false), false)),
            (&[(STUB_INFO, b"")], (Some(false), false)),
        ] {
            assert_eq!(read_with(files), expected, "{files:?}");
        }
    }

    fn image(contents: &str) -> Vec<u8> {
        erofs(&format!(
            "/ 4096 40755 2 0 0 0 0.0 - - -\n\
             /f {} 100644 1 0 0 0 0.0 - {contents} -\n",
            contents.len()
        ))
    }

    const IMAGE_DIR: &str = "sysroot/composefs/images";
    const EFIVARS: &str = "sys/firmware/efi/efivars";

    /// Load a host with `mounted` as its root, where the image file by that
    /// name holds `stored`.
    fn load(mounted: &[u8], stored: &[u8], source: &str, options: &str) -> Composefs {
        let host = tempfile::tempdir().unwrap();
        let path = |p: &str| host.path().join(p);
        let hex = hash::of_bytes(Algorithm::Sha512, mounted).to_hex();
        for dir in ["proc/1", IMAGE_DIR, EFIVARS] {
            fs::create_dir_all(path(dir)).unwrap();
        }
        fs::write(path("proc/cmdline"), format!("composefs={hex}")).unwrap();
        // The root is found by the ID of the mount it is really on
        std::os::unix::fs::symlink(host.path(), path("proc/1/root")).unwrap();
        let id = mount_id(fs::File::open(host.path()).unwrap()).unwrap();
        let forged = "cd".repeat(64);
        let mounts = format!(
            "{id} 1 0:36 / / ro - overlay {source}{hex} {options}\n\
             999999 {id} 0:99 / / ro - overlay composefs:{forged} ro,verity=require\n"
        );
        fs::write(path("proc/1/mountinfo"), mounts).unwrap();
        fs::write(path(IMAGE_DIR).join(&hex), stored).unwrap();
        fs::write(path(EFIVARS).join(SECURE_BOOT), b"\x06\0\0\0\x01").unwrap();
        fs::write(path(EFIVARS).join(STUB_INFO), b"\x06\0\0\0x").unwrap();
        Composefs::load(&Host::fixture(host.path()))
    }

    const SOURCE: &str = "composefs:";
    const OPTIONS: &str = "ro,verity=require";

    #[test]
    fn reads_the_image_that_is_mounted() {
        let image = image("mine");
        let backend = load(&image, &image, SOURCE, OPTIONS);
        assert_eq!(backend.root_dev(), Some((0, 36)));
        assert!(backend.serves((0, 36)));
        assert!(!backend.serves((0, 99)));
        let digest = backend.manifest().unwrap().digest_at(b"/f").cloned();
        assert_eq!(digest, Some(hash::of_bytes(Algorithm::Sha512, b"mine")));
        // A test can't enable fs-verity, and that is all that is missing
        let seal = backend.seal();
        assert!(!seal.sealed);
        assert_eq!(seal.problems.len(), 1, "{:?}", seal.problems);
        assert!(seal.problems[0].as_str().contains("protected by fs-verity"));
        assert_eq!((seal.secure_boot, seal.uki), (Some(true), true));
    }

    /// The name of the image file and what its filesystem says about it are
    /// up to whoever mounted that.
    #[test]
    fn another_image_by_the_same_name_proves_nothing() {
        for stored in [image("evil"), b"not an image".to_vec(), vec![]] {
            let backend = load(&image("mine"), &stored, SOURCE, OPTIONS);
            assert!(backend.manifest().is_none());
            assert!(!backend.serves((0, 36)));
            let problems = &backend.seal().problems;
            assert!(
                problems[0].as_str().contains("isn't the mounted one"),
                "{problems:?}"
            );
        }
    }

    #[test]
    fn a_writable_layer_serves_more_than_the_image() {
        let image = image("mine");
        let backend = load(&image, &image, "transient:composefs=", "rw,verity=require");
        assert!(backend.manifest().is_some());
        assert!(!backend.serves((0, 36)));
    }
}
