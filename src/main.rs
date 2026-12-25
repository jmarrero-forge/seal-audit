//! Report running code and system state that didn't come from the booted
//! sealed image. This only ever reads.

mod allowlist;
mod backend;
mod classify;
mod collect;
mod digest;
mod hash;
mod manifest;
mod redact;
mod report;
mod scan;
mod seal;
mod text;

use std::{io::Write, process::ExitCode, time::Duration};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};

use report::{
    human,
    model::{EXIT_ERROR, Show},
};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Report running code and system state that didn't come from the booted sealed image",
    after_help = "Exit codes: 0 nothing found, 1 findings, 2 incomplete scan (with or without \
                  findings), 3 error, no report."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Look at the running system once and print a report
    Scan(ScanArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
    /// Also list findings that the image's allow list approves
    #[arg(long, conflicts_with = "show_all")]
    show_allowed: bool,
    /// List everything, including what comes from the image
    #[arg(long)]
    show_all: bool,
    /// Record digests of flagged command lines instead of their redacted text
    #[arg(long)]
    hash_command_lines: bool,
    /// Give up, without a report, after this many seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    timeout: u64,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // clap's own code for this is 2, which means an incomplete scan
            return if e.use_stderr() {
                EXIT_ERROR.into()
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    let Command::Scan(args) = cli.command;
    match scan(&args) {
        Ok(code) => code.into(),
        Err(e) => {
            eprintln!("seal-audit: {e:#}");
            EXIT_ERROR.into()
        }
    }
}

fn scan(args: &ScanArgs) -> Result<u8> {
    give_up_after(Duration::from_secs(args.timeout));
    let show = match (args.show_all, args.show_allowed) {
        (true, _) => Show::All,
        (_, true) => Show::Allowed,
        _ => Show::Drift,
    };
    let mut report = scan::run(&scan::Options {
        hash_command_lines: args.hash_command_lines,
    })?;
    report.filter(show);
    let output = if args.json {
        serde_json::to_string_pretty(&report).context("writing the report")? + "\n"
    } else {
        human::render(&report, show)
    };
    std::io::stdout()
        .write_all(output.as_bytes())
        .context("writing the report")?;
    Ok(report.outcome.exit_code())
}

/// The last resort against a file that hangs whoever touches it.
fn give_up_after(limit: Duration) {
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        eprintln!("seal-audit: no result after {} seconds", limit.as_secs());
        std::process::exit(EXIT_ERROR.into());
    });
}
