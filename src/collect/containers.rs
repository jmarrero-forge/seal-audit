//! Attribute processes to containers by their cgroup, and name the container
//! from podman's storage. Root chooses cgroup names and can edit the storage,
//! so all of it is a claim, never a proof.

use std::collections::HashMap;

use serde::Deserialize;

use super::host::Files;

/// Scopes that runtimes make, and the runtime each prefix means. The monitor
/// (conmon) has its own scope and runs on the host, so it isn't listed.
const SCOPES: &[(&str, &str)] = &[
    ("libpod-payload-", "podman"),
    ("libpod-", "podman"),
    ("docker-", "docker"),
    ("cri-containerd-", "containerd"),
    ("crio-", "cri-o"),
];
const MONITORS: &[&str] = &["libpod-conmon-", "crio-conmon-"];
/// Container IDs are SHA-256 digests in hex.
const ID_LEN: usize = 64;

/// Where podman and cri-o keep their container list.
pub const STORAGE: &str = "/var/lib/containers/storage/overlay-containers/containers.json";
const MAX_STORAGE: u64 = 64 << 20;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContainerId {
    pub runtime: &'static str,
    pub id: String,
}

fn is_id(s: &str) -> bool {
    s.len() == ID_LEN && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Find the innermost container in the contents of `/proc/PID/cgroup`.
pub fn from_cgroup(cgroup: &[u8]) -> Option<ContainerId> {
    let path = unified_cgroup(cgroup)?;
    path.rsplit('/').find_map(|part| {
        let name = part.strip_suffix(".scope").unwrap_or(part);
        if MONITORS.iter().any(|m| name.starts_with(m)) {
            return None;
        }
        let known = SCOPES.iter().find_map(|(prefix, runtime)| {
            let id = name.strip_prefix(prefix)?;
            is_id(id).then_some((*runtime, id))
        });
        let (runtime, id) = known.or_else(|| is_id(name).then_some(("unknown runtime", name)))?;
        Some(ContainerId {
            runtime,
            id: id.to_owned(),
        })
    })
}

/// The path in the version 2 hierarchy, the only one RHEL 10 has.
fn unified_cgroup(cgroup: &[u8]) -> Option<&str> {
    std::str::from_utf8(cgroup)
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
}

/// The system service that a cgroup path belongs to, if it is directly in one.
pub fn system_unit(cgroup: &[u8]) -> Option<&str> {
    let unit = unified_cgroup(cgroup)?.strip_prefix("/system.slice/")?;
    (unit.ends_with(".service") && !unit.contains('/')).then_some(unit)
}

#[derive(Debug, Deserialize)]
struct StoredContainer {
    id: String,
    #[serde(default)]
    names: Vec<String>,
    /// JSON in a string.
    #[serde(default)]
    metadata: String,
}

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(default, rename = "image-name")]
    image_name: String,
}

/// What the storage says about a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claim {
    pub name: String,
    pub image: String,
}

pub fn parse_storage(data: &[u8]) -> serde_json::Result<HashMap<String, Claim>> {
    let containers: Vec<StoredContainer> = serde_json::from_slice(data)?;
    Ok(containers
        .into_iter()
        .map(|c| {
            let metadata: Metadata = serde_json::from_str(&c.metadata).unwrap_or_default();
            let claim = Claim {
                name: c.names.into_iter().next().unwrap_or_default(),
                image: metadata.image_name,
            };
            (c.id, claim)
        })
        .collect())
}

/// Read the system's container list; without one, containers stay unnamed.
pub fn read_storage(files: &Files) -> HashMap<String, Claim> {
    files
        .read(STORAGE, MAX_STORAGE)
        .ok()
        .and_then(|data| parse_storage(&data).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_by_cgroup() {
        let id = "0123456789abcdef".repeat(4);
        let found = |runtime| {
            Some(ContainerId {
                runtime,
                id: id.clone(),
            })
        };
        let cases = [
            (
                format!("0::/machine.slice/libpod-{id}.scope/container"),
                found("podman"),
            ),
            (
                format!(
                    "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{id}.scope"
                ),
                found("podman"),
            ),
            (
                format!("0::/system.slice/x.service/libpod-payload-{id}"),
                found("podman"),
            ),
            (
                format!("0::/system.slice/docker-{id}.scope"),
                found("docker"),
            ),
            (
                format!("0::/kubepods.slice/crio-{id}.scope"),
                found("cri-o"),
            ),
            (
                format!("0::/kubepods/besteffort/pod1/{id}"),
                found("unknown runtime"),
            ),
            (format!("0::/machine.slice/libpod-conmon-{id}.scope"), None),
            ("0::/machine.slice/libpod-abc.scope".into(), None),
            ("0::/system.slice/sshd.service".into(), None),
        ];
        for (cgroup, expected) in cases {
            assert_eq!(
                from_cgroup(format!("{cgroup}\n").as_bytes()),
                expected,
                "{cgroup}"
            );
        }
    }

    #[test]
    fn finds_system_units() {
        let cases = [
            ("0::/system.slice/a.service\n", Some("a.service")),
            ("0::/system.slice/a.service/sub\n", None),
            // A cgroup that a service made for itself
            ("0::/system.slice/a.service/b.service\n", None),
            ("0::/user.slice/a.service\n", None),
            ("0::/system.slice/a.scope\n", None),
        ];
        for (cgroup, expected) in cases {
            assert_eq!(system_unit(cgroup.as_bytes()), expected);
        }
    }

    #[test]
    fn reads_podman_storage() {
        let data = br#"[
            {"id": "aa", "names": ["web"], "image": "x",
             "metadata": "{\"image-name\":\"quay.io/a/b:latest\"}"},
            {"id": "bb", "metadata": "not json"}
        ]"#;
        let claims = parse_storage(data).unwrap();
        assert_eq!(claims["aa"].name, "web");
        assert_eq!(claims["aa"].image, "quay.io/a/b:latest");
        assert_eq!(claims["bb"], Claim::default());
        assert!(parse_storage(b"{").is_err());
    }
}
