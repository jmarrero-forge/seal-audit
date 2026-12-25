//! One pass over the system.

use std::{collections::HashSet, time::Instant};

use rustix::io::Errno;

use crate::{
    allowlist::{self, AllowList, CommandLines},
    backend::{Backend, composefs::Composefs},
    collect::{
        host::{Files, Host},
        kernel,
        mountinfo::{self, Dev, Mount},
        mounts::{self, Kind},
        process::{Scanner, View},
        procfs::{ProcError, ProcFs},
    },
    hash::{self, Limits},
    manifest::Manifest,
    report::model::{AllowListState, Category, Class, Finding, Gap, Report},
    seal::Seal,
    text::Text,
};

/// Largest configuration or allow list file.
const MAX_CONFIG: u64 = 16 << 20;
/// Changed files listed per overlay; all of them are counted.
const MAX_LISTED: usize = 20;
/// What reading every process takes: capability number, name.
const CAPABILITIES: &[(u32, &str)] = &[
    (2, "CAP_DAC_READ_SEARCH"),
    (19, "CAP_SYS_PTRACE"),
    (21, "CAP_SYS_ADMIN"),
];

#[derive(Debug, Clone)]
pub struct Options {
    /// Record digests of command lines, whatever the configuration says.
    pub hash_command_lines: bool,
}

/// Scan the running system.
pub fn run(options: &Options) -> anyhow::Result<Report> {
    scan(&Host::running()?, options)
}

fn scan(host: &Host, options: &Options) -> anyhow::Result<Report> {
    let start = Instant::now();
    let proc = &host.proc;
    let backend = Composefs::load(host);

    let mut settings = Settings::load(&host.files, &backend);
    if options.hash_command_lines {
        settings.command_lines = CommandLines::Hash;
    }

    let mut scanner = Scanner::new(
        host,
        &backend,
        &settings.allow,
        settings.command_lines,
        Limits::default(),
    );
    scanner.read_host_mounts()?;
    scanner.scan_all()?;
    let self_check = scanner.self_check();
    let root_is_forged = scanner.root_is_forged;
    let views = scanner.views();
    let mut findings = std::mem::take(&mut scanner.findings);
    let mut coverage = std::mem::take(&mut scanner.coverage);
    drop(scanner);
    let mut seal = backend.seal().clone();
    if root_is_forged {
        let problem = "the root mount isn't the image it claims to be: it has other files";
        seal.problems.push(Text::from(problem));
        seal.sealed = false;
        if !settings.sources.is_empty() {
            settings.distrust();
        }
        findings.iter_mut().for_each(Finding::revoke);
    }

    findings.append(&mut settings.findings);
    coverage.gaps.append(&mut settings.gaps);
    coverage.gaps.extend(source_gaps(host));
    coverage.gaps.extend(own_limits(proc));
    findings.extend(seal_finding(&seal));
    if !self_check {
        let finding = Finding::new(Category::Trust, Class::UnverifiedFile, "seal-audit itself")
            .evidence("its executable or a library isn't from the image");
        findings.push(finding);
    }

    let mount_views: Vec<&View> = views.iter().map(|v| &**v).collect();
    let namespaces = |of: &dyn Fn(&View) -> bool| -> HashSet<&[u8]> {
        mount_views
            .iter()
            .filter(|v| of(v))
            .map(|v| v.namespace.as_slice())
            .collect()
    };
    let all = namespaces(&|_| true);
    let with_host_root = namespaces(&|v| v.host_root);
    coverage.mount_namespaces = all.len() as u64;
    coverage.foreign_roots = all.difference(&with_host_root).count() as u64;
    let (mut mount_findings, mut gaps) = mount_changes(proc, &backend, &mount_views);
    findings.append(&mut mount_findings);
    coverage.gaps.append(&mut gaps);

    match backend.manifest() {
        Some(manifest) => {
            coverage.image_files = manifest.files() as u64;
            match kernel::collect(proc, &host.sys, manifest) {
                Ok(mut state) => {
                    coverage.kernel_modules = state.modules;
                    findings.append(&mut state.findings);
                }
                Err(e) => coverage
                    .gaps
                    .push(Gap::new("kernel state", format!("{e:#}"))),
            }
        }
        None => coverage.gaps.push(Gap::new(
            "comparison with the image",
            "its file list couldn't be read and proven",
        )),
    }

    coverage.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let allow_list = AllowListState {
        sources: settings.sources,
        entries: settings.allow.len(),
    };
    Ok(Report::new(
        seal, self_check, allow_list, coverage, findings,
    ))
}

/// The configuration, as far as it could be proven to be the image's.
#[derive(Default)]
struct Settings {
    command_lines: CommandLines,
    allow: AllowList,
    sources: Vec<Text>,
    findings: Vec<Finding>,
    gaps: Vec<Gap>,
}

impl Settings {
    fn load(files: &Files, backend: &dyn Backend) -> Self {
        let mut settings = Self::default();
        let Some(manifest) = backend.manifest() else {
            return settings;
        };
        let config = settings
            .read(files, allowlist::CONFIG, manifest)
            .and_then(|data| {
                allowlist::parse_config(&data)
                    .map_err(|e| settings.invalid(allowlist::CONFIG, &e))
                    .ok()
            })
            .unwrap_or_default();
        settings.command_lines = config.command_lines;
        // The image's own configuration can't be read, and it may well turn
        // the list off
        if !(settings.findings.is_empty() && settings.gaps.is_empty()) {
            settings.command_lines = CommandLines::Hash;
            return settings;
        }
        if config.allow_list_sources.is_empty() {
            return settings;
        }
        let Some(data) = settings.read(files, allowlist::ALLOW_LIST, manifest) else {
            return settings;
        };
        if !backend.seal().sealed {
            settings.distrust();
            return settings;
        }
        match AllowList::parse(&data, manifest) {
            Ok(allow) => {
                settings.allow = allow;
                settings.sources.push(Text::from(allowlist::ALLOW_LIST));
            }
            Err(e) => settings.invalid(allowlist::ALLOW_LIST, &e),
        }
        settings
    }

    /// Without the seal, nothing ties the image to what its builder signed.
    fn distrust(&mut self) {
        self.allow = AllowList::default();
        self.sources.clear();
        self.findings.push(
            Finding::new(Category::Trust, Class::SystemChange, allowlist::ALLOW_LIST)
                .evidence("not used: the system isn't sealed, so nothing proves who wrote it"),
        );
    }

    fn invalid(&mut self, path: &str, error: &anyhow::Error) {
        self.gaps.push(Gap::new(path, format!("{error:#}")));
    }

    /// Read a file only if it is exactly the one the image lists.
    fn read(&mut self, files: &Files, path: &str, manifest: &Manifest) -> Option<Vec<u8>> {
        let expected = manifest.digest_at(path.as_bytes());
        let problem = match (expected, files.read(path, MAX_CONFIG)) {
            (Some(expected), Ok(data)) => {
                if hash::of_bytes(manifest.algorithm, &data) == *expected {
                    return Some(data);
                }
                "not used: its contents aren't the image's".to_owned()
            }
            (Some(_), Err(e)) => format!("the image has it, but it can't be read: {e}"),
            (None, _) => match files.exists(path) {
                Ok(false) => return None,
                Ok(true) => "not used: the image has no such file".to_owned(),
                Err(e) => format!("not used: {e}"),
            },
        };
        self.findings
            .push(Finding::new(Category::Trust, Class::SystemChange, path).evidence(problem));
        None
    }
}

fn seal_finding(seal: &Seal) -> Option<Finding> {
    (!seal.sealed).then(|| {
        seal.problems.iter().fold(
            Finding::new(
                Category::Trust,
                Class::SystemChange,
                "this isn't a sealed system",
            )
            .evidence("\"from the image\" below isn't backed by a signature"),
            |finding, problem| finding.evidence(problem.as_str()),
        )
    })
}

/// Where the kernel's own files couldn't be had.
fn source_gaps(host: &Host) -> Vec<Gap> {
    let mut gaps = Vec::new();
    if let Some(why) = &host.unproven {
        gaps.push(Gap::new("the host's own /proc and /sys", why));
    }
    match host.efivars {
        // This machine's firmware has no variables
        Ok(_) | Err(Errno::OPNOTSUPP | Errno::NODEV) => {}
        Err(e) => gaps.push(Gap::new("firmware variables", e.to_string())),
    }
    gaps
}

/// Why this process may not see all of the system.
fn own_limits(proc: &ProcFs) -> Vec<Gap> {
    let mut gaps = Vec::new();
    if !proc.is_hosts() {
        let why = "this doesn't run in the host's PID namespace";
        gaps.push(Gap::new("other processes", why));
    }
    let effective = proc
        .read("self/status")
        .ok()
        .and_then(|s| parse_capabilities(&s))
        .unwrap_or(0);
    for (bit, name) in CAPABILITIES {
        if effective & (1 << bit) == 0 {
            gaps.push(Gap::new(
                "processes and files of other users",
                format!("running without {name}"),
            ));
        }
    }
    gaps
}

fn parse_capabilities(status: &[u8]) -> Option<u64> {
    let line = status
        .split(|b| *b == b'\n')
        .find_map(|l| l.strip_prefix(b"CapEff:"))?;
    u64::from_str_radix(std::str::from_utf8(line).ok()?.trim(), 16).ok()
}

/// Report the mounts that cover image paths, once for each filesystem that
/// is mounted there, however many namespaces have it.
fn mount_changes(
    proc: &ProcFs,
    backend: &dyn Backend,
    views: &[&View],
) -> (Vec<Finding>, Vec<Gap>) {
    let host_table = proc
        .read("1/mountinfo")
        .and_then(|data| mountinfo::parse(&data))
        .unwrap_or_default();
    let mut findings = kernel_mount_changes(&host_table);
    let mut gaps = Vec::new();
    let Some(root_dev) = backend.root_dev() else {
        return (findings, gaps);
    };
    let mut reported: HashSet<(Dev, &[u8], &[u8])> = HashSet::new();
    for view in views.iter().filter(|v| v.host_root) {
        let covering = mounts::covering(&view.mounts, root_dev, backend.manifest());
        let kernel = mounts::covering_kernel(&view.mounts);
        for (kind, mount) in covering.into_iter().chain(kernel) {
            let on_host = host_table
                .iter()
                .any(|m| m.id == mount.id || same(m, mount));
            if on_host && mounts::is_kernel_path(&mount.mount_point) {
                continue;
            }
            // systemd hides paths from services, never from the whole host
            if !on_host && view.hiding.contains(&mount.id) {
                continue;
            }
            if !reported.insert((mount.dev, &mount.root, &mount.mount_point)) {
                continue;
            }
            let (finding, gap) = describe_mount(proc, backend, view, kind, mount);
            gaps.extend(gap);
            findings.push(if on_host {
                finding
            } else {
                finding
                    .evidence("only in a private mount namespace, that of")
                    .process(view.example.clone())
            });
        }
    }
    (findings, gaps)
}

/// What is mounted over the kernel's files for the whole host.
fn kernel_mount_changes(host_table: &[Mount]) -> Vec<Finding> {
    let mut findings: Vec<_> = mounts::covering_kernel(host_table)
        .into_iter()
        .map(|(kind, mount)| describe_kind(kind, mount))
        .collect();
    // Each is mounted once at boot. Another one can be of another PID
    // namespace, and shows none of the host's processes.
    for path in [&b"/proc"[..], b"/sys"] {
        let at_path = host_table.iter().filter(|m| m.mount_point == path);
        for mount in at_path.skip(1) {
            if !mounts::covering_kernel(std::slice::from_ref(mount)).is_empty() {
                continue;
            }
            findings
                .push(describe_kind(Kind::Filesystem, mount).evidence("it is mounted there twice"));
        }
    }
    findings
}

fn same(a: &Mount, b: &Mount) -> bool {
    (a.dev, &a.root, &a.mount_point) == (b.dev, &b.root, &b.mount_point)
}

fn describe_kind(kind: Kind, mount: &Mount) -> Finding {
    let source: [&[u8]; 5] = [
        kind.describe().as_bytes(),
        b", source ",
        &mount.source,
        b" on ",
        &mount.fstype,
    ];
    let finding = Finding::new(Category::Mounts, Class::SystemChange, &mount.mount_point)
        .evidence(source.concat());
    if kind == Kind::Bind {
        return finding.evidence([b"shows ", mount.root.as_slice()].concat());
    }
    finding
}

fn describe_mount(
    proc: &ProcFs,
    backend: &dyn Backend,
    view: &View,
    kind: Kind,
    mount: &Mount,
) -> (Finding, Option<Gap>) {
    let mut finding = describe_kind(kind, mount);
    for name in mounts::extensions(mount) {
        finding = finding.evidence([b"extension ", name.as_slice()].concat());
    }
    // What is over the root can't be reached through a process that has the
    // root below it
    let listable = kind.is_overlay() && mount.mount_point != b"/";
    let Some(manifest) = backend.manifest().filter(|_| listable) else {
        return (finding, None);
    };
    let changes = proc
        .open(view.example.pid)
        .and_then(|dir| dir.open_path("root"))
        .and_then(|root| {
            mounts::changes(&root, &mount.mount_point, manifest).map_err(ProcError::from)
        });
    let changes = match changes {
        Ok(changes) => changes,
        Err(e) => {
            let what = [b"overlay on ", mount.mount_point.as_slice()].concat();
            return (finding, Some(Gap::new(what, e.to_string())));
        }
    };
    finding = finding.evidence(format!(
        "changes: {} added, {} replaced, {} removed",
        changes.added.len(),
        changes.replaced.len(),
        changes.removed.len()
    ));
    for (what, paths) in [
        ("added", &changes.added),
        ("replaced", &changes.replaced),
        ("removed", &changes.removed),
    ] {
        for path in paths.iter().take(MAX_LISTED) {
            finding = finding.evidence([what.as_bytes(), b": ", path].concat());
        }
    }
    (finding, None)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{
        classify::tests::FakeBackend,
        manifest::{Entry, FileEntry, tests::content_digest},
        report::model::Outcome,
    };

    const ALLOW: &str = r#"[{"type":"unit","unit":"x.service","owner":"o","reason":"r"}]"#;

    /// Load the settings where the image has `config` and the allow list
    /// above, and the host has `on_host` as its configuration.
    fn settings(config: &str, on_host: &str, sealed: bool) -> Settings {
        let host = tempfile::tempdir().unwrap();
        let mut backend = FakeBackend::new(&[]);
        backend.seal.sealed = sealed;
        let manifest = backend.manifest.as_mut().unwrap();
        for (path, in_image, contents) in [
            (allowlist::CONFIG, config, on_host),
            (allowlist::ALLOW_LIST, ALLOW, ALLOW),
        ] {
            let file = host.path().join(&path[1..]);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, contents).unwrap();
            let entry = Entry::File(FileEntry {
                digest: Some(content_digest(in_image)),
                size: in_image.len() as u64,
                mtime: 0,
            });
            manifest.insert(path.as_bytes(), entry);
        }
        Settings::load(&Host::fixture(host.path()).files, &backend)
    }

    #[test]
    fn settings_are_the_images_or_none() {
        let on = r#"{"command_lines": "redacted"}"#;
        let off = r#"{"allow_list_sources": []}"#;
        let used = settings(on, on, true);
        assert_eq!((used.allow.len(), used.findings.len()), (1, 0));
        assert_eq!(used.command_lines, CommandLines::Redacted);

        assert_eq!(settings(off, off, true).allow.len(), 0);

        // Not sealed: nothing proves who wrote the list
        let unsealed = settings(on, on, false);
        assert_eq!((unsealed.allow.len(), unsealed.findings.len()), (0, 1));

        // Hiding what the image says must not turn anything on
        for on_host in [on, "", "not json"] {
            let changed = settings(off, on_host, true);
            assert_eq!((changed.allow.len(), changed.findings.len()), (0, 1));
            assert_eq!(changed.command_lines, CommandLines::Hash);
        }
        let broken = settings("not json", "not json", true);
        assert_eq!((broken.allow.len(), broken.gaps.len()), (0, 1));
    }

    /// An almost empty host: everything that is missing has to show.
    #[test]
    fn says_what_it_could_not_look_at() {
        let host = tempfile::tempdir().unwrap();
        let options = Options {
            hash_command_lines: false,
        };
        let mut fixture = Host::fixture(host.path());
        fixture.efivars = Err(Errno::PERM);
        let report = scan(&fixture, &options).unwrap();
        assert_eq!(report.outcome, Outcome::Incomplete);
        assert!(!report.seal.sealed && !report.self_check);
        let gaps: Vec<_> = report
            .coverage
            .gaps
            .iter()
            .map(|g| g.what.as_str())
            .collect();
        for gap in [
            "comparison with the image",
            "firmware variables",
            "other processes",
            "processes and files of other users",
        ] {
            assert!(gaps.contains(&gap), "{gap}: {gaps:?}");
        }
        let findings: Vec<_> = report.findings.iter().map(|f| f.subject.as_str()).collect();
        assert_eq!(
            findings,
            ["seal-audit itself", "this isn't a sealed system"]
        );
    }

    /// Without a clean source nothing is proven, whatever the files say.
    #[test]
    fn an_unproven_proc_is_a_gap() {
        let host = tempfile::tempdir().unwrap();
        let mut fixture = Host::fixture(host.path());
        fixture.unproven = Some("not permitted".into());
        let options = Options {
            hash_command_lines: false,
        };
        let report = scan(&fixture, &options).unwrap();
        assert_eq!(report.outcome, Outcome::Incomplete);
        assert!(!report.seal.sealed);
        let whys: Vec<_> = report.coverage.gaps.iter().map(|g| &g.why).collect();
        assert!(whys.iter().any(|w| w.as_str() == "not permitted"));
        assert!(
            report
                .seal
                .problems
                .iter()
                .any(|p| p.as_str().contains("not permitted"))
        );
    }

    #[test]
    fn finds_a_second_proc() {
        let table = |lines: &[&str]| {
            let table: String = lines.iter().map(|l| format!("1 1 {l}\n")).collect();
            let found = kernel_mount_changes(&mountinfo::parse(table.as_bytes()).unwrap());
            found
                .iter()
                .map(|f| f.subject.to_string())
                .collect::<Vec<_>>()
        };
        let once = [
            "0:5 / /proc rw - proc proc rw",
            "0:6 / /sys rw - sysfs x rw",
        ];
        assert_eq!(table(&once), [""; 0]);
        let twice = [&once[..], &["0:7 / /proc rw - proc proc rw"]].concat();
        assert_eq!(table(&twice), ["/proc"]);
        let other = [&once[..], &["0:7 / /proc rw - tmpfs x rw"]].concat();
        assert_eq!(table(&other), ["/proc"]);
    }

    #[test]
    fn reads_effective_capabilities() {
        let status = b"Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t000001ffffffffff\n";
        assert_eq!(parse_capabilities(status), Some(0x1ff_ffff_ffff));
        assert_eq!(parse_capabilities(b"Name:\tx\n"), None);
    }
}
