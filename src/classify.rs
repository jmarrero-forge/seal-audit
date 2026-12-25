//! Decide where a file that a process runs came from.

use crate::{backend::Backend, collect::mountinfo::Dev, hash::Contents, report::model::Class};

/// What a collector learned about one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// As the process sees it.
    pub path: Vec<u8>,
    /// The filesystem that serves it; `None` when that isn't known.
    pub dev: Option<Dev>,
    /// The process has the host's root filesystem, so that `path` names the
    /// same thing as in the image.
    pub host_root: bool,
    /// Why there is no file by that name any more, or never was.
    pub memory: Option<&'static str>,
    pub contents: Contents,
}

/// A file that the real root mount couldn't have: the kernel refuses to open
/// what the image doesn't list.
pub fn disproves_root(backend: &dyn Backend, file: &Observed) -> bool {
    let known = |digest| {
        let manifest = backend.manifest();
        manifest.is_none_or(|m| !m.paths_with(digest).is_empty())
    };
    claims_image(backend, file) && file.contents.digest().is_some_and(|d| !known(d))
}

fn claims_image(backend: &dyn Backend, file: &Observed) -> bool {
    file.dev.is_some_and(|dev| backend.serves(dev))
}

/// The class, and the statements it rests on.
pub fn classify(backend: &dyn Backend, file: &Observed) -> (Class, Vec<String>) {
    let mut evidence = Vec::new();
    let digest = file.contents.digest();
    let image_paths = match (backend.manifest(), digest) {
        (Some(manifest), Some(digest)) => manifest.paths_with(digest),
        _ => &[],
    };
    if let Some(first) = image_paths.first() {
        evidence.push(format!(
            "same contents as the image's {}",
            String::from_utf8_lossy(first)
        ));
    }
    if let Contents::NotHashed(reason) = &file.contents {
        evidence.push(format!("not hashed: {reason}"));
    }
    if let Some(reason) = file.memory {
        evidence.insert(0, reason.to_owned());
        return (Class::MemoryOnly, evidence);
    }
    // An overlay on /usr serves the files it doesn't replace as well. Their
    // device number is the overlay's, but contents and path are the image's.
    if file.host_root && image_paths.contains(&file.path) {
        return (Class::Image, evidence);
    }
    // A service can have a part of the root mount at another path
    let is_named = file.host_root
        && backend
            .manifest()
            .is_some_and(|m| m.get(&file.path).is_some());
    if claims_image(backend, file) && !image_paths.is_empty() && !is_named {
        return (Class::Image, evidence);
    }
    if disproves_root(backend, file) {
        evidence.push("the root mount has it, but the image it claims to be doesn't".into());
    }
    let class = match &file.contents {
        _ if !image_paths.is_empty() => Class::ImageContentElsewhere,
        Contents::Hashed { verity: true, .. } => Class::HasVerityNotImage,
        _ => Class::UnverifiedFile,
    };
    (class, evidence)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        manifest::{
            Manifest,
            tests::{content_digest, manifest},
        },
        seal::{Facts, Seal, evaluate},
    };

    pub const ROOT_DEV: Dev = (0, 36);
    const OVERLAY_DEV: Dev = (0, 64);

    #[derive(Debug)]
    pub struct FakeBackend {
        pub manifest: Option<Manifest>,
        pub serves: bool,
        pub seal: Seal,
    }

    impl FakeBackend {
        pub fn new(files: &[&str]) -> Self {
            let unknown = || anyhow::anyhow!("not known");
            Self {
                manifest: Some(manifest(files)),
                serves: true,
                seal: evaluate(Facts {
                    cmdline: Err(unknown()),
                    root: Err(unknown()),
                    computed: Err(unknown()),
                    image_has_verity: false,
                    secure_boot: None,
                    uki: false,
                }),
            }
        }
    }

    impl Backend for FakeBackend {
        fn seal(&self) -> &Seal {
            &self.seal
        }
        fn manifest(&self) -> Option<&Manifest> {
            self.manifest.as_ref()
        }
        fn root_dev(&self) -> Option<Dev> {
            Some(ROOT_DEV)
        }
        fn serves(&self, dev: Dev) -> bool {
            self.serves && dev == ROOT_DEV
        }
    }

    fn file(path: &str, dev: Dev, contents: &str) -> Observed {
        Observed {
            path: path.into(),
            dev: Some(dev),
            host_root: true,
            memory: None,
            contents: Contents::Hashed {
                digest: content_digest(contents),
                verity: false,
            },
        }
    }

    /// In the fake image, a file's contents are its own path.
    const BASH: &str = "/usr/bin/bash";
    const LS: &str = "/usr/bin/ls";

    #[test]
    fn classifies() {
        let backend = FakeBackend::new(&[BASH, LS]);
        let not_hashed = |mut f: Observed| {
            f.contents = Contents::NotHashed("too big".into());
            f
        };
        let with_verity = |mut f: Observed| {
            if let Contents::Hashed { verity, .. } = &mut f.contents {
                *verity = true;
            }
            f
        };
        let cases = [
            // The root mount is held to its contents like any other
            (file(BASH, ROOT_DEV, BASH), Class::Image),
            (file("/mnt/bash", ROOT_DEV, BASH), Class::Image),
            (file(BASH, ROOT_DEV, "evil"), Class::UnverifiedFile),
            (file(LS, ROOT_DEV, BASH), Class::ImageContentElsewhere),
            (
                not_hashed(file(BASH, ROOT_DEV, BASH)),
                Class::UnverifiedFile,
            ),
            // Through a usr overlay: untouched, replaced, added, unknown
            (file(BASH, OVERLAY_DEV, BASH), Class::Image),
            (file(BASH, OVERLAY_DEV, "evil"), Class::UnverifiedFile),
            (
                file("/usr/bin/new", OVERLAY_DEV, "new"),
                Class::UnverifiedFile,
            ),
            (
                not_hashed(file(BASH, OVERLAY_DEV, BASH)),
                Class::UnverifiedFile,
            ),
            // One image file replaced by another one
            (file(LS, OVERLAY_DEV, BASH), Class::ImageContentElsewhere),
            (
                file("/var/tmp/bash", (252, 3), BASH),
                Class::ImageContentElsewhere,
            ),
            (file("/var/x", (252, 3), "x"), Class::UnverifiedFile),
            (
                with_verity(file("/var/x", (252, 3), "x")),
                Class::HasVerityNotImage,
            ),
            (
                with_verity(file("/var/b", (252, 3), BASH)),
                Class::ImageContentElsewhere,
            ),
            // The same path and contents in a container
            (
                Observed {
                    host_root: false,
                    ..file(BASH, OVERLAY_DEV, BASH)
                },
                Class::ImageContentElsewhere,
            ),
            (
                Observed {
                    memory: Some("a memfd"),
                    ..file("/memfd:x", (0, 1), "x")
                },
                Class::MemoryOnly,
            ),
            // Not even the image's own bytes make a deleted file checkable
            (
                Observed {
                    memory: Some("deleted"),
                    ..file(BASH, OVERLAY_DEV, BASH)
                },
                Class::MemoryOnly,
            ),
            (
                Observed {
                    dev: None,
                    ..not_hashed(file(BASH, ROOT_DEV, BASH))
                },
                Class::UnverifiedFile,
            ),
        ];
        for (file, class) in cases {
            assert_eq!(classify(&backend, &file).0, class, "{file:?}");
        }
    }

    #[test]
    fn a_wrong_file_disproves_the_root() {
        let backend = FakeBackend::new(&[BASH, LS]);
        for (file, expected) in [
            (file(BASH, ROOT_DEV, "evil"), true),
            (file(LS, ROOT_DEV, BASH), false),
            (file(BASH, ROOT_DEV, BASH), false),
            (file(BASH, OVERLAY_DEV, "evil"), false),
        ] {
            assert_eq!(disproves_root(&backend, &file), expected, "{file:?}");
        }
    }

    #[test]
    fn nothing_is_from_an_unproven_image() {
        let backend = FakeBackend {
            manifest: None,
            serves: false,
            ..FakeBackend::new(&[])
        };
        let (class, _) = classify(&backend, &file(BASH, ROOT_DEV, BASH));
        assert_eq!(class, Class::UnverifiedFile);
    }

    #[test]
    fn a_transient_root_is_judged_by_contents() {
        let backend = FakeBackend {
            serves: false,
            ..FakeBackend::new(&[BASH])
        };
        let class = |contents| classify(&backend, &file(BASH, ROOT_DEV, contents)).0;
        assert_eq!(class(BASH), Class::Image);
        assert_eq!(class("evil"), Class::UnverifiedFile);
    }
}
