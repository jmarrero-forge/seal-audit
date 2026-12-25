//! The report. Its serialization is the JSON output; the human summary is
//! drawn from the same data.

use serde::Serialize;

use crate::{allowlist::Approval, digest::Digest, seal::Seal, text::Text};

/// Raised when a field changes its meaning or goes away.
pub const SCHEMA: u32 = 1;

/// Where a piece of running code came from, or what else was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Served by the image, or the image's contents at the image's path.
    Image,
    /// The contents of an image file, run from somewhere else.
    ImageContentElsewhere,
    /// The file has fs-verity, which says that it can't change. It doesn't
    /// say where it came from.
    HasVerityNotImage,
    UnverifiedFile,
    /// No file that could be checked: a memfd, a deleted file, anonymous
    /// executable memory.
    MemoryOnly,
    /// Code on a command line, on standard input, or named in a way that
    /// can't be followed to a file.
    Unverifiable,
    /// A container, or something with a root filesystem of its own. What it
    /// says about its image is a claim.
    Container,
    /// A change to the system rather than a piece of code.
    SystemChange,
    /// Approved by the image's allow list.
    Allowed,
}

impl Class {
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Image => "from the image",
            Self::ImageContentElsewhere => "image content, elsewhere",
            Self::HasVerityNotImage => "has fs-verity, not image",
            Self::UnverifiedFile => "unverified file",
            Self::MemoryOnly => "memory only",
            Self::Unverifiable => "unverifiable code",
            Self::Container => "container, image not verified",
            Self::SystemChange => "system change",
            Self::Allowed => "allowed",
        }
    }
}

/// The section a finding belongs to, in report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// The seal, this tool and its configuration.
    Trust,
    Mounts,
    Containers,
    Processes,
    Libraries,
    Runtimes,
    Environment,
    Kernel,
}

impl Category {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Trust => "TRUST",
            Self::Mounts => "MOUNTS",
            Self::Containers => "CONTAINERS",
            Self::Processes => "PROCESSES",
            Self::Libraries => "LIBRARIES AND OTHER MAPPED CODE",
            Self::Runtimes => "CODE RUN BY IMAGE RUNTIMES",
            Self::Environment => "ENVIRONMENT",
            Self::Kernel => "KERNEL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Often legitimate: a just-in-time compiler, a script.
    Low,
    Normal,
}

/// A process in which something was found.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    pub uid: Option<u32>,
    pub name: Text,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub category: Category,
    pub class: Class,
    pub severity: Severity,
    pub subject: Text,
    /// What the classification rests on, one statement each.
    pub evidence: Vec<Text>,
    /// The file's fs-verity digest: what an allow list entry names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<Digest>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<Process>,
    /// Set together with [`Class::Allowed`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    /// What an allowed finding would be without the approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_class: Option<Class>,
}

impl Finding {
    pub fn new(category: Category, class: Class, subject: impl AsRef<[u8]>) -> Self {
        Self {
            category,
            class,
            severity: Severity::Normal,
            subject: Text::new(subject),
            evidence: Vec::new(),
            digest: None,
            processes: Vec::new(),
            approval: None,
            original_class: None,
        }
    }

    pub fn low(mut self) -> Self {
        self.severity = Severity::Low;
        self
    }

    pub fn evidence(mut self, text: impl AsRef<[u8]>) -> Self {
        self.evidence.push(Text::new(text));
        self
    }

    pub fn digest(mut self, digest: Option<Digest>) -> Self {
        self.digest = digest;
        self
    }

    pub fn process(mut self, process: Process) -> Self {
        self.processes.push(process);
        self
    }

    pub fn allow(&mut self, approval: Approval) {
        self.original_class = Some(std::mem::replace(&mut self.class, Class::Allowed));
        self.approval = Some(approval);
    }

    /// Undo [`Self::allow`], if the list turns out to prove nothing.
    pub fn revoke(&mut self) {
        if let Some(class) = self.original_class.take() {
            self.class = class;
        }
        self.approval = None;
    }

    /// Whether this is drift that nobody approved.
    pub fn is_drift(&self) -> bool {
        !matches!(self.class, Class::Image | Class::Allowed)
    }

    /// The same thing in another process, except for who runs it.
    fn same_as(&self, other: &Self) -> bool {
        let Self {
            category,
            class,
            severity,
            subject,
            evidence,
            digest,
            processes: _,
            approval,
            original_class,
        } = self;
        (category, class, severity) == (&other.category, &other.class, &other.severity)
            && (subject, evidence, digest) == (&other.subject, &other.evidence, &other.digest)
            && (approval, original_class) == (&other.approval, &other.original_class)
    }
}

/// Collapse findings that differ only in the process, and put them in order.
pub fn merge(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(|a, b| {
        (a.category, a.class, &a.subject, &a.evidence).cmp(&(
            b.category,
            b.class,
            &b.subject,
            &b.evidence,
        ))
    });
    let mut merged: Vec<Finding> = Vec::new();
    for finding in findings {
        match merged.last_mut() {
            Some(last) if last.same_as(&finding) => last.processes.extend(finding.processes),
            _ => merged.push(finding),
        }
    }
    for finding in &mut merged {
        finding.processes.sort_unstable();
        finding.processes.dedup();
    }
    merged
}

/// Something the scan should have looked at and couldn't.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Gap {
    pub what: Text,
    pub why: Text,
}

impl Gap {
    pub fn new(what: impl AsRef<[u8]>, why: impl AsRef<[u8]>) -> Self {
        Self {
            what: Text::new(what),
            why: Text::new(why),
        }
    }
}

/// What was looked at, and what wasn't.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Coverage {
    /// Files in the image's list, which the rest is compared with.
    pub image_files: u64,
    pub processes: u64,
    /// Processes whose executable and mapped files are all from the image.
    pub processes_from_image: u64,
    pub kernel_threads: u64,
    /// Zombies, which run nothing.
    pub dead: u64,
    /// Processes that exited during the scan.
    pub vanished: u64,
    /// Image runtimes on a terminal: what is typed there can't be seen.
    pub interactive_runtimes: u64,
    pub mount_namespaces: u64,
    /// Namespaces with a root filesystem of their own, such as containers.
    pub foreign_roots: u64,
    pub files_hashed: u64,
    pub bytes_hashed: u64,
    pub kernel_modules: u64,
    pub duration_ms: u64,
    /// Any of these makes the scan incomplete.
    pub gaps: Vec<Gap>,
}

/// What no scan by this version can see, whatever it finds.
pub const LIMITS: &[&str] = &[
    "This is a report by the host about itself: root or a compromised kernel can hide from it.",
    "It is a snapshot: what ran and exited before the scan isn't in it.",
    "Code written into a running image process (ptrace, /proc/PID/mem) leaves no file to check.",
    "A mount namespace that is only kept open, without a process in it, isn't looked at.",
    "Command lines, environments, cgroups and container names can be changed by the audited user.",
    "Scripts are looked for in sh, bash, dash, ksh, zsh, python, perl, ruby, node and java only.",
    "Files a runtime opened and closed again, such as imported modules, aren't seen.",
    "Kernel modules are compared with the image by name only.",
    "Not checked yet: systemd units, /etc changes, loaded BPF programs.",
];

#[derive(Debug, Clone, Default, Serialize)]
pub struct AllowListState {
    /// The files that were used, all of them from the image.
    pub sources: Vec<Text>,
    pub entries: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Findings that nobody approved.
    pub drift: usize,
    /// Findings the allow list hides from the default report.
    pub allowed: usize,
}

/// The process exit code, documented in the README.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Clean,
    Findings,
    /// Part of the system couldn't be checked, whether or not the rest had
    /// findings.
    Incomplete,
}

impl Outcome {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Findings => 1,
            Self::Incomplete => 2,
        }
    }
}

/// No report could be made at all.
pub const EXIT_ERROR: u8 = 3;

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub schema: u32,
    pub version: &'static str,
    pub outcome: Outcome,
    pub seal: Seal,
    /// This tool's own code is all from the image.
    pub self_check: bool,
    pub allow_list: AllowListState,
    pub counts: Counts,
    pub coverage: Coverage,
    pub limits: &'static [&'static str],
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    Drift,
    Allowed,
    All,
}

impl Report {
    pub fn new(
        seal: Seal,
        self_check: bool,
        allow_list: AllowListState,
        mut coverage: Coverage,
        findings: Vec<Finding>,
    ) -> Self {
        coverage.gaps.sort();
        coverage.gaps.dedup();
        let findings = merge(findings);
        let counts = Counts {
            drift: findings.iter().filter(|f| f.is_drift()).count(),
            allowed: findings
                .iter()
                .filter(|f| f.class == Class::Allowed)
                .count(),
        };
        let outcome = if !coverage.gaps.is_empty() {
            Outcome::Incomplete
        } else if counts.drift > 0 {
            Outcome::Findings
        } else {
            Outcome::Clean
        };
        Self {
            schema: SCHEMA,
            version: env!("CARGO_PKG_VERSION"),
            outcome,
            seal,
            self_check,
            allow_list,
            counts,
            coverage,
            limits: LIMITS,
            findings,
        }
    }

    /// Drop what this view hides. The counts and the outcome stay the same.
    pub fn filter(&mut self, show: Show) {
        self.findings.retain(|f| match show {
            Show::Drift => f.is_drift(),
            Show::Allowed => f.class != Class::Image,
            Show::All => true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revoked_approval_leaves_no_trace() {
        let new = || Finding::new(Category::Processes, Class::UnverifiedFile, "/x");
        let mut finding = new();
        finding.allow(crate::allowlist::tests::approval());
        assert!(!finding.is_drift());
        finding.revoke();
        assert!(finding.is_drift() && finding.same_as(&new()));
        // One that nobody approved stays what it was
        finding.revoke();
        assert!(finding.same_as(&new()));
    }
}
