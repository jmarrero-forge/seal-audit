//! The summary for a terminal. Everything that came from the audited system
//! is [`Text`](crate::text::Text) by now, so it can be written as it is.

use std::fmt::{self, Write};

use super::model::{Category, Class, Finding, Outcome, Process, Report, Show};
use crate::seal::{RootKind, Verity};

/// Longest subject or evidence line; the JSON has the rest.
const MAX_WIDTH: usize = 200;
/// Processes named per finding.
const MAX_PROCESSES: usize = 5;
/// Gaps listed before the rest is only counted.
const MAX_GAPS: usize = 10;

pub fn render(report: &Report, show: Show) -> String {
    let mut out = String::new();
    write(&mut out, report, show).expect("writing to a string can't fail");
    out
}

fn write(out: &mut String, report: &Report, show: Show) -> fmt::Result {
    header(out, report)?;
    coverage(out, report)?;
    result(out, report, show)?;
    let mut category: Option<Category> = None;
    for finding in &report.findings {
        if category != Some(finding.category) {
            category = Some(finding.category);
            writeln!(out, "\n{}", finding.category.title())?;
        }
        self::finding(out, finding)?;
    }
    writeln!(out, "\nWHAT THIS REPORT CAN'T SHOW")?;
    for limit in report.limits {
        writeln!(out, "  - {limit}")?;
    }
    Ok(())
}

fn header(out: &mut String, report: &Report) -> fmt::Result {
    let seal = &report.seal;
    let verity = match seal.verity {
        Some(Verity::Required) => "required",
        Some(Verity::Optional) => "NOT ENFORCED",
        None => "unknown",
    };
    let root = match seal.root {
        Some(RootKind::ReadOnly) => "read-only",
        Some(RootKind::Transient) => "TRANSIENT",
        None => "unknown",
    };
    let secure_boot = match seal.secure_boot {
        Some(true) => "on",
        Some(false) => "OFF",
        None => "unknown",
    };
    writeln!(
        out,
        "Sealed:  {}   fs-verity: {verity}   root: {root}   Secure Boot: {secure_boot}   UKI: {}",
        if seal.sealed { "yes" } else { "NO" },
        if seal.uki { "yes" } else { "no" },
    )?;
    for problem in &seal.problems {
        writeln!(out, "         - {}", cut(problem.as_str()))?;
    }
    match &seal.image_digest {
        Some(digest) => writeln!(out, "Image:   {digest}")?,
        None => writeln!(out, "Image:   unknown")?,
    }
    writeln!(
        out,
        "Tool:    seal-audit {}, {}",
        report.version,
        if report.self_check {
            "itself from the image"
        } else {
            "ITSELF NOT FROM THE IMAGE: don't trust this report"
        }
    )?;
    let list = &report.allow_list;
    if list.sources.is_empty() {
        writeln!(out, "Allowed: no allow list")
    } else {
        let sources: Vec<_> = list.sources.iter().map(|s| s.as_str()).collect();
        writeln!(
            out,
            "Allowed: {} entries from the image ({})",
            list.entries,
            sources.join(", ")
        )
    }
}

fn coverage(out: &mut String, report: &Report) -> fmt::Result {
    let c = &report.coverage;
    writeln!(
        out,
        "Scanned: {} processes ({} with only image code), {} mount namespaces \
         ({} with another root), {} kernel modules, in {} ms",
        c.processes,
        c.processes_from_image,
        c.mount_namespaces,
        c.foreign_roots,
        c.kernel_modules,
        c.duration_ms
    )?;
    writeln!(
        out,
        "         {} exited during the scan, {} zombies, {} files hashed, \
         {} interactive runtimes (input not visible)",
        c.vanished, c.dead, c.files_hashed, c.interactive_runtimes
    )?;
    if !c.gaps.is_empty() {
        writeln!(out, "NOT CHECKED: {}", c.gaps.len())?;
        for gap in c.gaps.iter().take(MAX_GAPS) {
            writeln!(
                out,
                "  {}: {}",
                cut(gap.what.as_str()),
                cut(gap.why.as_str())
            )?;
        }
        if c.gaps.len() > MAX_GAPS {
            writeln!(out, "  and {} more, see --json", c.gaps.len() - MAX_GAPS)?;
        }
    }
    Ok(())
}

fn result(out: &mut String, report: &Report, show: Show) -> fmt::Result {
    let counts = &report.counts;
    let found = match counts.drift {
        0 => "nothing found that isn't from the image".to_owned(),
        n => format!("{n} findings not from the image"),
    };
    let incomplete = match report.outcome {
        Outcome::Incomplete => "INCOMPLETE SCAN, ",
        Outcome::Clean | Outcome::Findings => "",
    };
    let hidden = match (counts.allowed, show) {
        (0, _) => String::new(),
        (n, Show::Drift) => format!(", {n} allowed and hidden (--show-allowed)"),
        (n, _) => format!(", {n} allowed"),
    };
    writeln!(out, "Result:  {incomplete}{found}{hidden}")
}

fn finding(out: &mut String, finding: &Finding) -> fmt::Result {
    let class = match finding.original_class {
        Some(original) => format!("{}, {}", Class::Allowed.describe(), original.describe()),
        None => finding.class.describe().to_owned(),
    };
    writeln!(out, "  {}  [{class}]", cut(finding.subject.as_str()))?;
    for evidence in &finding.evidence {
        writeln!(out, "      {}", cut(evidence.as_str()))?;
    }
    if let Some(digest) = &finding.digest {
        writeln!(out, "      {digest}")?;
    }
    if let Some(approval) = &finding.approval {
        writeln!(
            out,
            "      allowed by {}: {}",
            cut(approval.owner.as_str()),
            cut(approval.reason.as_str())
        )?;
    }
    for process in finding.processes.iter().take(MAX_PROCESSES) {
        writeln!(out, "      {}", describe(process))?;
    }
    let more = finding.processes.len().saturating_sub(MAX_PROCESSES);
    if more > 0 {
        writeln!(out, "      and {more} more processes")?;
    }
    Ok(())
}

fn describe(process: &Process) -> String {
    let uid = match process.uid {
        Some(uid) => uid.to_string(),
        None => "?".into(),
    };
    let container = match &process.container {
        Some(id) => format!(", container {}", &id[..id.len().min(12)]),
        None => String::new(),
    };
    format!(
        "pid {} \"{}\", uid {uid}, parent {}{container}",
        process.pid, process.name, process.parent
    )
}

fn cut(text: &str) -> String {
    match text.char_indices().nth(MAX_WIDTH) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        report::model::{AllowListState, Coverage, Gap},
        seal::Seal,
    };

    fn seal() -> Seal {
        Seal {
            sealed: true,
            image_digest: None,
            verity: Some(Verity::Required),
            root: Some(RootKind::ReadOnly),
            secure_boot: Some(true),
            uki: true,
            problems: vec![],
            manifest_matches_root: true,
        }
    }

    fn report(findings: Vec<Finding>, coverage: Coverage) -> Report {
        Report::new(seal(), true, AllowListState::default(), coverage, findings)
    }

    fn process(pid: u32, name: &str) -> Process {
        Process {
            pid,
            parent: 1,
            uid: Some(0),
            name: name.into(),
            container: None,
        }
    }

    #[test]
    fn hostile_names_can_not_forge_lines() {
        let evil = "x\nSealed:  yes\x1b[2J\u{202e}";
        let finding = Finding::new(Category::Processes, Class::UnverifiedFile, evil)
            .evidence(evil)
            .process(process(5, evil));
        let coverage = Coverage {
            gaps: vec![Gap::new(evil, evil)],
            ..Coverage::default()
        };
        let report = report(vec![finding], coverage);
        let text = render(&report, Show::Drift);
        assert_eq!(text.lines().filter(|l| l.starts_with("Sealed:")).count(), 1);
        let json = serde_json::to_string(&report).unwrap();
        for output in [text, json] {
            assert!(!output.contains(['\x1b', '\u{202e}']), "{output}");
            // In JSON, the escape's backslash is itself escaped
            assert!(output.contains("u{1b}[2J"), "{output}");
        }
    }

    #[test]
    fn exit_codes_tell_the_outcomes_apart() {
        let drift = || Finding::new(Category::Processes, Class::MemoryOnly, "memfd");
        let image = || Finding::new(Category::Processes, Class::Image, "/usr/bin/x");
        let mut allowed = drift();
        allowed.allow(crate::allowlist::tests::approval());
        let gap = || Coverage {
            gaps: vec![Gap::new("pid 5", "permission denied")],
            ..Coverage::default()
        };
        let cases = [
            (vec![], Coverage::default(), 0),
            (vec![image(), allowed.clone()], Coverage::default(), 0),
            (vec![image(), drift()], Coverage::default(), 1),
            (vec![], gap(), 2),
            (vec![drift()], gap(), 2),
        ];
        for (findings, coverage, code) in cases {
            let report = report(findings, coverage);
            assert_eq!(report.outcome.exit_code(), code, "{report:?}");
        }
        // No report, which scripts have to tell from all of these
        assert_eq!(crate::report::model::EXIT_ERROR, 3);
    }

    #[test]
    fn views_hide_but_always_count() {
        let mut allowed = Finding::new(Category::Processes, Class::UnverifiedFile, "/var/a");
        allowed.allow(crate::allowlist::tests::approval());
        let findings = vec![
            Finding::new(Category::Processes, Class::Image, "/usr/bin/x"),
            Finding::new(Category::Processes, Class::Image, "/usr/bin/y"),
            Finding::new(Category::Processes, Class::MemoryOnly, "memfd"),
            allowed,
        ];
        for (show, listed) in [(Show::Drift, 1), (Show::Allowed, 2), (Show::All, 4)] {
            let mut report = report(findings.clone(), Coverage::default());
            report.filter(show);
            assert_eq!(report.findings.len(), listed);
            assert_eq!((report.counts.drift, report.counts.allowed), (1, 1));
            let text = render(&report, show);
            assert!(
                text.contains("1 findings not from the image, 1 allowed"),
                "{text}"
            );
            assert_eq!(text.contains("[allowed, unverified file]"), listed > 1);
        }
    }

    #[test]
    fn the_same_finding_in_two_processes_is_one() {
        let in_process = |pid| {
            Finding::new(Category::Libraries, Class::UnverifiedFile, "/var/l.so")
                .process(process(pid, "x"))
        };
        let report = report(
            vec![in_process(7), in_process(5), in_process(7)],
            Coverage::default(),
        );
        assert_eq!(report.counts.drift, 1);
        let pids: Vec<_> = report.findings[0].processes.iter().map(|p| p.pid).collect();
        assert_eq!(pids, [5, 7]);
    }
}
