//! The list of files in the booted image, read from its composefs EROFS.

use std::{collections::HashMap, os::unix::ffi::OsStrExt};

use anyhow::{Context, Result};
use composefs::{
    erofs::reader::erofs_to_filesystem,
    fsverity::{FsVerityHashValue, Sha256HashValue, Sha512HashValue},
    generic_tree::LeafContent,
    tree::{Directory, FileSystem, Inode, RegularFile},
};

use crate::{
    digest::{Algorithm, Digest},
    hash,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Directory {
        empty: bool,
    },
    File(FileEntry),
    /// A symlink, device or other special file.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// `None` when the image lists the file without a digest.
    pub digest: Option<Digest>,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub algorithm: Algorithm,
    entries: HashMap<Vec<u8>, Entry>,
    paths: HashMap<Digest, Vec<Vec<u8>>>,
}

impl Manifest {
    /// Read an EROFS image that was built with this digest algorithm.
    pub fn from_image(algorithm: Algorithm, image: &[u8]) -> Result<Self> {
        let entries = match algorithm {
            Algorithm::Sha256 => collect::<Sha256HashValue>(algorithm, image, Digest::Sha256),
            Algorithm::Sha512 => collect::<Sha512HashValue>(algorithm, image, Digest::Sha512),
        }
        .context("reading the composefs image")?;
        Ok(Self::new(algorithm, entries))
    }

    pub fn new(algorithm: Algorithm, entries: HashMap<Vec<u8>, Entry>) -> Self {
        let mut paths: HashMap<Digest, Vec<Vec<u8>>> = HashMap::new();
        for (path, entry) in &entries {
            if let Entry::File(FileEntry {
                digest: Some(digest),
                ..
            }) = entry
            {
                paths.entry(digest.clone()).or_default().push(path.clone());
            }
        }
        for list in paths.values_mut() {
            list.sort_unstable();
        }
        Self {
            algorithm,
            entries,
            paths,
        }
    }

    #[cfg(test)]
    pub fn insert(&mut self, path: &[u8], entry: Entry) {
        self.entries.insert(path.to_vec(), entry);
    }

    pub fn get(&self, path: &[u8]) -> Option<&Entry> {
        self.entries.get(path)
    }

    pub fn digest_at(&self, path: &[u8]) -> Option<&Digest> {
        match self.get(path)? {
            Entry::File(file) => file.digest.as_ref(),
            _ => None,
        }
    }

    /// Every path at which the image has a file with this digest.
    pub fn paths_with(&self, digest: &Digest) -> &[Vec<u8>] {
        self.paths.get(digest).map_or(&[], Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &Entry)> {
        self.entries.iter().map(|(p, e)| (p.as_slice(), e))
    }

    pub fn files(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e, Entry::File(_)))
            .count()
    }
}

fn collect<H: FsVerityHashValue>(
    algorithm: Algorithm,
    image: &[u8],
    digest: fn(H) -> Digest,
) -> Result<HashMap<Vec<u8>, Entry>> {
    let fs: FileSystem<H> = erofs_to_filesystem(image)?;
    let mut entries = HashMap::new();
    let mut path = Vec::new();
    walk(algorithm, &fs, &fs.root, &mut path, digest, &mut entries);
    entries.insert(
        b"/".to_vec(),
        Entry::Directory {
            empty: fs.root.entries().next().is_none(),
        },
    );
    Ok(entries)
}

fn walk<H: FsVerityHashValue>(
    algorithm: Algorithm,
    fs: &FileSystem<H>,
    dir: &Directory<H>,
    path: &mut Vec<u8>,
    digest: fn(H) -> Digest,
    entries: &mut HashMap<Vec<u8>, Entry>,
) {
    for (name, inode) in dir.entries() {
        let parent = path.len();
        path.push(b'/');
        path.extend_from_slice(name.as_bytes());
        let entry = match inode {
            Inode::Directory(child) => {
                walk(algorithm, fs, child, path, digest, entries);
                Entry::Directory {
                    empty: child.entries().next().is_none(),
                }
            }
            Inode::Leaf(id, _) => {
                let leaf = fs.leaf(*id);
                match &leaf.content {
                    LeafContent::Regular(file) => Entry::File(FileEntry {
                        digest: match file {
                            // Small files are stored in the image itself
                            RegularFile::Inline(data) => Some(hash::of_bytes(algorithm, data)),
                            RegularFile::External(d, _) => Some(digest(d.clone())),
                            RegularFile::ExternalNoVerity(..) | RegularFile::Sparse(_) => None,
                        },
                        size: file.file_size(),
                        mtime: leaf.stat.st_mtim_sec,
                    }),
                    _ => Entry::Other,
                }
            }
        };
        entries.insert(path.clone(), entry);
        path.truncate(parent);
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A manifest holding these files, whose contents are their own names.
    pub fn manifest(files: &[&str]) -> Manifest {
        let entries = files
            .iter()
            .map(|path| {
                let entry = Entry::File(FileEntry {
                    digest: Some(content_digest(path)),
                    size: path.len() as u64,
                    mtime: 0,
                });
                (path.as_bytes().to_vec(), entry)
            })
            .collect();
        Manifest::new(Algorithm::Sha512, entries)
    }

    pub fn content_digest(content: &str) -> Digest {
        hash::of_bytes(Algorithm::Sha512, content.as_bytes())
    }

    /// The EROFS image of a composefs dump file.
    pub fn erofs(dump: &str) -> Vec<u8> {
        use composefs::{
            dumpfile::dumpfile_to_filesystem,
            erofs::writer::{ValidatedFileSystem, mkfs_erofs},
        };
        let fs = dumpfile_to_filesystem::<Sha512HashValue>(dump).unwrap();
        mkfs_erofs(&ValidatedFileSystem::new(fs).unwrap()).into()
    }

    #[test]
    fn reads_a_composefs_image() {
        let external = "ab".repeat(64);
        let object = format!("{}/{}", &external[..2], &external[2..]);
        let dump = format!(
            "/ 4096 40755 3 0 0 0 0.0 - - -\n\
             /etc 4096 40755 2 0 0 0 0.0 - - -\n\
             /usr 4096 40755 2 0 0 0 0.0 - - -\n\
             /usr/big 5000 100755 1 0 0 0 7.0 {object} - {external}\n\
             /usr/link 3 120777 1 0 0 0 0.0 big - -\n\
             /usr/small 5 100644 1 0 0 0 0.0 - hello -\n"
        );
        let manifest = Manifest::from_image(Algorithm::Sha512, &erofs(&dump)).unwrap();

        let digest = Digest::from_bare_hex(&external).unwrap();
        assert_eq!(
            manifest.get(b"/usr/big"),
            Some(&Entry::File(FileEntry {
                digest: Some(digest.clone()),
                size: 5000,
                mtime: 7,
            }))
        );
        assert_eq!(manifest.paths_with(&digest), [b"/usr/big"]);
        assert_eq!(
            manifest.digest_at(b"/usr/small"),
            Some(&content_digest("hello"))
        );
        assert_eq!(manifest.get(b"/usr/link"), Some(&Entry::Other));
        assert_eq!(
            manifest.get(b"/etc"),
            Some(&Entry::Directory { empty: true })
        );
        assert_eq!(
            manifest.get(b"/usr"),
            Some(&Entry::Directory { empty: false })
        );
        assert_eq!(manifest.files(), 2);
        assert!(Manifest::from_image(Algorithm::Sha512, b"not an image").is_err());
    }
}
