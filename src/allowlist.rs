//! The tool's configuration and allow list. Both are used only when their
//! contents have the digest that the booted image lists for them, so nothing
//! on the running system can shadow them.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::{digest::Digest, manifest::Manifest, text::Text};

pub const CONFIG: &str = "/usr/lib/seal-audit/config.json";
pub const ALLOW_LIST: &str = "/usr/lib/seal-audit/allow.json";

const SOURCE_IMAGE: &str = "image";

/// How the command line of a flagged run is recorded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandLines {
    /// With known secret patterns hidden, and truncated.
    #[default]
    Redacted,
    /// Only its digest.
    Hash,
}

/// `/usr/lib/seal-audit/config.json`
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The allow lists to read. "image" is the only source so far.
    pub allow_list_sources: Vec<String>,
    pub command_lines: CommandLines,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allow_list_sources: vec![SOURCE_IMAGE.to_owned()],
            command_lines: CommandLines::default(),
        }
    }
}

/// Who approved something, and why; shown with every approved finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub owner: Text,
    pub reason: Text,
    /// Where the entry is from: always "image" until /etc can add some.
    pub source: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    #[serde(rename = "type")]
    kind: String,
    digest: Option<Digest>,
    unit: Option<String>,
    owner: String,
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Subject {
    /// Any file with this fs-verity digest.
    File(Digest),
    /// Code without a file, run by a system service of the image.
    Unit(String),
}

#[derive(Debug, Clone, Default)]
pub struct AllowList {
    entries: Vec<(Subject, Approval)>,
}

impl AllowList {
    /// Parse the list. One bad entry fails it all, so that a mistake shows
    /// when the image is tested rather than as a finding much later.
    pub fn parse(data: &[u8], manifest: &Manifest) -> Result<Self> {
        let raw: Vec<RawEntry> = serde_json::from_slice(data)?;
        let entries = raw
            .into_iter()
            .enumerate()
            .map(|(i, e)| parse_entry(e, manifest).with_context(|| format!("entry {}", i + 1)))
            .collect::<Result<_>>()?;
        Ok(Self { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn find(&self, subject: impl Fn(&Subject) -> bool) -> Option<&Approval> {
        self.entries
            .iter()
            .find(|(s, _)| subject(s))
            .map(|(_, approval)| approval)
    }

    /// By the digest of a file's contents, wherever the file is.
    pub fn file(&self, digest: &Digest) -> Option<&Approval> {
        self.find(|s| matches!(s, Subject::File(d) if d == digest))
    }

    /// By name. The caller has to prove that the unit is the image's.
    pub fn unit(&self, name: &str) -> Option<&Approval> {
        self.find(|s| matches!(s, Subject::Unit(n) if n == name))
    }
}

fn parse_entry(raw: RawEntry, manifest: &Manifest) -> Result<(Subject, Approval)> {
    let subject = match (raw.kind.as_str(), raw.digest, raw.unit) {
        ("file", Some(digest), None) => {
            // Compared with digests in the image's algorithm, so any other
            // could never match
            ensure!(
                digest.algorithm() == manifest.algorithm,
                "the digest is {}, but this image uses {}",
                digest.algorithm().name(),
                manifest.algorithm.name()
            );
            Subject::File(digest)
        }
        ("unit", None, Some(unit)) => {
            ensure!(
                unit.ends_with(".service") && !unit.contains('/'),
                "{unit:?} isn't the name of a service"
            );
            Subject::Unit(unit)
        }
        ("file", ..) => bail!("a file entry has a digest, and nothing else to match"),
        ("unit", ..) => bail!("a unit entry has a unit name, and nothing else to match"),
        // A scan can't tie these to a digest yet, so an entry would approve a
        // name that root can choose
        ("container" | "extension" | "module", ..) => {
            bail!("{} entries aren't supported yet", raw.kind)
        }
        (other, ..) => bail!("unknown entry type {other:?}"),
    };
    let approval = Approval {
        owner: Text::new(raw.owner),
        reason: Text::new(raw.reason),
        source: SOURCE_IMAGE,
    };
    Ok((subject, approval))
}

pub fn parse_config(data: &[u8]) -> Result<Config> {
    let config: Config = serde_json::from_slice(data)?;
    for source in &config.allow_list_sources {
        ensure!(
            source == SOURCE_IMAGE,
            "allow list source {source:?} isn't supported yet"
        );
    }
    Ok(config)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::manifest::tests::{content_digest, manifest};

    pub fn approval() -> Approval {
        Approval {
            owner: "ops".into(),
            reason: "known".into(),
            source: "image",
        }
    }

    fn parse(json: &str) -> Result<AllowList> {
        AllowList::parse(json.as_bytes(), &manifest(&[]))
    }

    #[test]
    fn a_file_is_approved_by_its_contents_only() {
        let digest = content_digest("job v1");
        let list = parse(&format!(
            r#"[{{"type": "file", "digest": "{digest}", "owner": "ops", "reason": "known"}}]"#
        ))
        .unwrap();
        assert_eq!(list.file(&digest), Some(&approval()));
        // The same path with other contents
        assert_eq!(list.file(&content_digest("job v2")), None);
        assert_eq!(list.unit("ops"), None);
    }

    #[test]
    fn a_unit_is_approved_by_name() {
        let json = r#"[{"type": "unit", "unit": "a.service", "owner": "ops", "reason": "known"}]"#;
        let list = parse(json).unwrap();
        assert_eq!(list.unit("a.service"), Some(&approval()));
        assert_eq!(list.unit("b.service"), None);
    }

    #[test]
    fn refuses_entries_it_can_not_honour() {
        let sha256 = "ab".repeat(32);
        let sha512 = "ab".repeat(64);
        let cases = [
            (r#""type": "file""#.to_owned(), "has a digest"),
            (
                r#""type": "file", "path": "/var/x""#.into(),
                "unknown field",
            ),
            (
                format!(r#""type": "file", "digest": "{sha512}""#),
                "ALGORITHM:HEX",
            ),
            (
                format!(r#""type": "file", "digest": "sha256-12:{sha256}""#),
                "this image uses sha512-12",
            ),
            (
                format!(r#""type": "container", "digest": "sha512-12:{sha512}""#),
                "aren't supported yet",
            ),
            (
                r#""type": "unit", "unit": "../x.service""#.into(),
                "name of a service",
            ),
            (r#""type": "user""#.into(), "unknown entry type"),
        ];
        for (fields, error) in cases {
            let json = format!(r#"[{{{fields}, "owner": "", "reason": ""}}]"#);
            let got = format!("{:#}", parse(&json).unwrap_err());
            assert!(got.contains(error), "{json}: {got}");
        }
    }

    #[test]
    fn config_is_strict() {
        let config =
            parse_config(br#"{"allow_list_sources": ["image"], "command_lines": "hash"}"#).unwrap();
        assert_eq!(config.command_lines, CommandLines::Hash);
        assert_eq!(parse_config(b"{}").unwrap(), Config::default());
        for bad in [
            r#"{"allow_list_sources": ["image", "etc"]}"#,
            r#"{"log_dir": "/var/log"}"#,
            r#"{"command_lines": "full"}"#,
        ] {
            assert!(parse_config(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
