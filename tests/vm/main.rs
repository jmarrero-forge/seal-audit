//! Drift of every kind on real VMs, each followed by a scan that has to
//! report exactly that. Anything else a scan reports fails the test, so a
//! false positive can't go unnoticed.
//!
//! Usage: vm KEYS_DIRECTORY LOG_DIRECTORY [sealed|allow|unsealed]...
//! Needs bcvk, and the images that `just vm-images` builds.

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

const SEALED: &str = "localhost/seal-audit-vm";
const ALLOW: &str = "localhost/seal-audit-vm-allow";
const UNSEALED: &str = "localhost/seal-audit-vm-unsealed";
const BOOT_TIMEOUT: Duration = Duration::from_secs(240);
/// Starts a command as a service, so that no shell of the test's own stays.
/// SELinux does not let systemd itself run a file made in /var, hence `env`.
const START: &str = "systemd-run --quiet --collect --unit";
const SETTLE: &str = "sleep 1";
const REPOSITORY: &str = "/sysroot/composefs";

/// A finding by category, class and part of its subject.
type Expected<'a> = (&'a str, &'a str, &'a str);

struct Vm {
    name: &'static str,
    key: PathBuf,
    port: u64,
    logs: PathBuf,
    scans: u32,
}

struct Scan {
    code: i32,
    report: Value,
}

impl Vm {
    fn start(name: &'static str, image: &str, keys: &Path, logs: &Path) -> Result<Self> {
        let _ = Command::new("bcvk")
            .args(["libvirt", "rm", "--stop", "--force", name])
            .stderr(Stdio::null())
            .status();
        let mut bcvk = Command::new("bcvk");
        bcvk.args(["libvirt", "run", "--name", name, "--detach"])
            .args(["--filesystem=ext4", "--bind-storage-ro"]);
        if image == UNSEALED {
            bcvk.args(["--firmware=uefi-insecure"]);
        } else {
            bcvk.args(["--firmware=uefi-secure", "--secure-boot-keys"])
                .arg(keys);
        }
        let log = fs::File::create(logs.join(format!("{name}-install.log")))?;
        let status = bcvk
            .arg(image)
            .stdout(log.try_clone()?)
            .stderr(log)
            .status()
            .context("running bcvk")?;
        ensure!(status.success(), "bcvk failed to start {image}: {status}");

        let inspect = Command::new("bcvk")
            .args(["libvirt", "inspect", name, "--format=json"])
            .output()?;
        let info: Value = serde_json::from_slice(&inspect.stdout).context("bcvk inspect")?;
        let key = std::env::temp_dir().join(format!("{name}.key"));
        let _ = fs::remove_file(&key);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key)?
            .write_all(
                info["ssh_private_key"]
                    .as_str()
                    .context("no key")?
                    .as_bytes(),
            )?;
        let vm = Self {
            name,
            key,
            port: info["ssh_port"].as_u64().context("no SSH port")?,
            logs: logs.to_owned(),
            scans: 0,
        };
        vm.wait_for_boot(None)?;
        Ok(vm)
    }

    fn ssh(&self, command: &str) -> Result<std::process::Output> {
        Command::new("ssh")
            .arg("-i")
            .arg(&self.key)
            .args(["-p", &self.port.to_string(), "-o", "IdentitiesOnly=yes"])
            .args(["-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=5"])
            .args(["-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"])
            .args(["root@localhost", command])
            .stdin(Stdio::null())
            .output()
            .context("running ssh")
    }

    fn run(&self, command: &str) -> Result<String> {
        let output = self.ssh(command)?;
        ensure!(
            output.status.success(),
            "{command}: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn boot_id(&self) -> Result<String> {
        self.run("cat /proc/sys/kernel/random/boot_id")
    }

    /// Wait until the system is up, in another boot than `previous`.
    fn wait_for_boot(&self, previous: Option<&str>) -> Result<()> {
        let start = Instant::now();
        while start.elapsed() < BOOT_TIMEOUT {
            if self.boot_id().is_ok_and(|id| Some(id.as_str()) != previous) {
                // It exits with an error when a unit failed, which is fine
                let _ = self.ssh("systemctl is-system-running --wait")?;
                return Ok(());
            }
            sleep(Duration::from_secs(3));
        }
        bail!("{} didn't boot", self.name)
    }

    fn reboot(&self) -> Result<()> {
        let id = self.boot_id()?;
        let _ = self.ssh("systemctl reboot")?;
        self.wait_for_boot(Some(&id))
    }

    /// Copy a script from the repository to /var/tmp.
    fn copy_script(&self, name: &str) -> Result<()> {
        let script = fs::read_to_string(Path::new("tests/vm").join(name))
            .context("run this from the repository")?;
        self.run(&format!("cat > /var/tmp/{name} <<'EOF'\n{script}EOF"))?;
        Ok(())
    }

    /// Scan as a command of its own, which ssh runs without a shell staying.
    fn scan(&mut self, options: &str) -> Result<Scan> {
        self.scans += 1;
        let human = self.ssh(&format!("exec seal-audit scan {options}"))?;
        let json = self.ssh(&format!("exec seal-audit scan --json {options}"))?;
        for (output, extension) in [(&human, "txt"), (&json, "json")] {
            let name = format!("{}-scan{:02}.{extension}", self.name, self.scans);
            fs::write(self.logs.join(name), &output.stdout)?;
        }
        ensure!(
            human.status.code() == json.status.code(),
            "the two outputs have different exit codes"
        );
        let report = serde_json::from_slice(&json.stdout)
            .with_context(|| format!("no report: {}", String::from_utf8_lossy(&json.stderr)))?;
        Ok(Scan {
            code: json.status.code().context("killed")?,
            report,
        })
    }
}

impl Scan {
    fn findings(&self) -> &[Value] {
        self.report["findings"]
            .as_array()
            .map_or(&[], Vec::as_slice)
    }

    fn keys(&self) -> BTreeSet<String> {
        let text = |f: &Value, field| f[field].as_str().unwrap_or("?").to_owned();
        self.findings()
            .iter()
            .map(|f| {
                ["category", "class", "subject"]
                    .map(|field| text(f, field))
                    .join(" | ")
            })
            .collect()
    }

    fn find(&self, (category, class, subject): Expected<'_>) -> Option<&Value> {
        self.findings().iter().find(|f| {
            f["category"] == category
                && f["class"] == class
                && f["subject"].as_str().is_some_and(|s| s.contains(subject))
        })
    }

    /// Whether the finding's evidence has this text.
    fn evidence(&self, expected: Expected<'_>, text: &str) -> bool {
        self.find(expected).is_some_and(|f| {
            let evidence = f["evidence"].as_array().map_or(&[][..], Vec::as_slice);
            evidence
                .iter()
                .any(|e| e.as_str().is_some_and(|e| e.contains(text)))
        })
    }
}

#[derive(Default)]
struct Results {
    passed: u32,
    failed: u32,
}

impl Results {
    fn check(&mut self, what: &str, ok: bool, details: impl std::fmt::Debug) {
        if ok {
            self.passed += 1;
            println!("PASS {what}");
        } else {
            self.failed += 1;
            println!("FAIL {what}\n     {details:?}");
        }
    }

    /// The scan has every expected finding, and no other that `before`
    /// didn't have already.
    fn exactly(
        &mut self,
        what: &str,
        before: &BTreeSet<String>,
        scan: &Scan,
        new: &[Expected<'_>],
    ) {
        let is = |key: &str, (category, class, subject): &Expected<'_>| {
            key.starts_with(&format!("{category} | {class} | ")) && key.contains(subject)
        };
        for expected in new {
            let mut keys = scan.keys();
            keys.retain(|k| !before.contains(k));
            let found = keys.iter().any(|k| is(k, expected));
            self.check(&format!("{what}: {expected:?}"), found, keys);
        }
        let matches = |key: &str| new.iter().any(|expected| is(key, expected));
        let unexpected: Vec<_> = scan
            .keys()
            .into_iter()
            .filter(|k| !before.contains(k) && !matches(k))
            .collect();
        self.check(
            &format!("{what}: nothing unexpected"),
            unexpected.is_empty(),
            unexpected,
        );
        let gaps = &scan.report["coverage"]["gaps"];
        self.check(
            &format!("{what}: no gaps"),
            gaps.as_array().is_some_and(Vec::is_empty),
            gaps,
        );
    }
}

fn clean_boot(vm: &mut Vm, results: &mut Results) -> Result<()> {
    let scan = vm.scan("")?;
    results.exactly("fresh boot", &BTreeSet::new(), &scan, &[]);
    results.check("fresh boot: exit code 0", scan.code == 0, scan.code);
    let report = &scan.report;
    results.check(
        "fresh boot: sealed",
        report["seal"]["sealed"] == true,
        &report["seal"],
    );
    results.check(
        "fresh boot: self check",
        report["self_check"] == true,
        &report["self_check"],
    );
    println!("     coverage: {}", report["coverage"]);
    Ok(())
}

/// One kind of drift: a script that causes it, and the findings it makes.
struct Step {
    what: &'static str,
    script: String,
    new: Vec<Expected<'static>>,
    /// Text that the evidence of the first finding has to have.
    evidence: &'static str,
}

/// Before the usr overlay, so that /usr is the image's everywhere.
fn steps_on_image() -> Vec<Step> {
    vec![
        Step {
            what: "script in /var, run by bash",
            script: format!(
                "printf 'while :; do sleep 1000; done\\n' > /var/tmp/demo.sh && \
                 {START}=demo-script bash /var/tmp/demo.sh"
            ),
            new: vec![("runtimes", "unverified_file", "/var/tmp/demo.sh")],
            evidence: "bash /var/tmp/demo.sh",
        },
        Step {
            what: "script in /var, run by its own path",
            script: format!(
                "printf '#!/usr/bin/bash\\n# 2\\nwhile :; do sleep 1000; done\\n' > /var/tmp/own.sh && \
                 chmod +x /var/tmp/own.sh && {START}=demo-own env /var/tmp/own.sh"
            ),
            new: vec![("runtimes", "unverified_file", "/var/tmp/own.sh")],
            evidence: "/var/tmp/own.sh",
        },
        Step {
            what: "inline python, with a password",
            script: format!(
                "{START}=demo-inline python3 -c \
                 'import time; password=\"hunter2\"; time.sleep(1000)'"
            ),
            new: vec![("runtimes", "unverifiable", "python3")],
            evidence: "code on the command line",
        },
        Step {
            what: "container",
            script: "podman run -d --quiet --name drift quay.io/curl/curl-base:latest \
                     sleep 1000 >/dev/null"
                .into(),
            new: vec![
                ("containers", "container", "podman container drift"),
                ("processes", "unverified_file", "/bin/busybox"),
                ("libraries", "unverified_file", "/lib/ld-musl"),
            ],
            evidence: "quay.io/curl/curl-base:latest (claimed",
        },
        Step {
            what: "copied image binary",
            script: format!(
                "cp /usr/bin/sleep /var/tmp/s && {START}=demo-copy env /var/tmp/s 1000"
            ),
            new: vec![("processes", "image_content_elsewhere", "/var/tmp/s")],
            evidence: "same contents as the image's /usr/bin/sleep",
        },
        Step {
            what: "binary with a hostile name",
            script: format!(
                "n=$(printf '/var/tmp/x\\nSealed: yes (deleted)') && cp /usr/bin/sleep \"$n\" && \
                 printf X >> \"$n\" && {START}=demo-name env \"$n\" 1000"
            ),
            new: vec![(
                "processes",
                "unverified_file",
                "x\\u{a}Sealed: yes (deleted)",
            )],
            evidence: "",
        },
        Step {
            what: "file with fs-verity",
            script: format!(
                "cp /usr/bin/sleep /var/tmp/v && printf V >> /var/tmp/v && \
                 fsverity enable --hash-alg=sha512 /var/tmp/v && {START}=demo-verity env /var/tmp/v 1000"
            ),
            new: vec![("processes", "has_verity_not_image", "/var/tmp/v")],
            evidence: "",
        },
        Step {
            what: "memfd",
            script: format!(
                "{START}=demo-memfd python3 -c 'import os
fd = os.memfd_create(\"payload\")
os.write(fd, open(\"/usr/bin/sleep\", \"rb\").read())
os.execve(fd, [\"innocent\", \"1000\"], {{}})'"
            ),
            new: vec![("processes", "memory_only", "/memfd:payload")],
            evidence: "only exists in memory",
        },
        Step {
            what: "process whose main thread has exited",
            script: format!(
                "cp $(readlink -f /usr/bin/python3) /var/tmp/zpy && \
                 {START}=demo-thread env /var/tmp/zpy -c 'import ctypes, threading, time
threading.Thread(target=time.sleep, args=(1000,)).start()
SYS_exit = 60
ctypes.CDLL(None).syscall(SYS_exit, 0)'"
            ),
            new: vec![
                ("processes", "image_content_elsewhere", "/var/tmp/zpy"),
                ("runtimes", "unverifiable", "zpy"),
            ],
            evidence: "same contents as the image's /usr/bin/python3",
        },
        Step {
            what: "deleted executable",
            script: format!(
                "cp /usr/bin/sleep /var/tmp/gone && {START}=demo-gone env /var/tmp/gone 1000 && \
                 sleep 1 && rm /var/tmp/gone"
            ),
            new: vec![("processes", "memory_only", "/var/tmp/gone")],
            evidence: "deleted",
        },
        Step {
            what: "overlay in a private mount namespace",
            script: format!(
                "mkdir -p /var/tmp/o/up /var/tmp/o/wk && {START}=demo-private unshare -m bash -c \
                 'mount -t overlay overlay -o lowerdir=/usr,upperdir=/var/tmp/o/up,\
                 workdir=/var/tmp/o/wk /usr && cp /usr/bin/sleep /usr/bin/hidden && \
                 printf H >> /usr/bin/hidden && exec /usr/bin/hidden 1000'"
            ),
            new: vec![
                ("mounts", "system_change", "/usr"),
                ("processes", "unverified_file", "/usr/bin/hidden"),
            ],
            evidence: "only in a private mount namespace",
        },
        Step {
            what: "image script",
            script: format!("{START}=demo-image /usr/libexec/image-job.sh"),
            new: vec![],
            evidence: "",
        },
        Step {
            what: "LD_PRELOAD on an image script",
            script: format!(
                "cp /usr/lib64/libz.so.1 /var/tmp/pre.so && printf P >> /var/tmp/pre.so && \
                 {START}=demo-preload --setenv=LD_PRELOAD=/var/tmp/pre.so /usr/libexec/image-job.sh"
            ),
            new: vec![
                ("environment", "unverifiable", "LD_PRELOAD"),
                ("libraries", "unverified_file", "/var/tmp/pre.so"),
            ],
            evidence: "points outside the image, at /var/tmp/pre.so",
        },
        Step {
            what: "BASH_ENV file that removes itself",
            script: format!(
                "echo 'rm /var/tmp/env' > /var/tmp/env && \
                 {START}=demo-env env BASH_ENV=/var/tmp/env /usr/libexec/image-job.sh"
            ),
            new: vec![("environment", "unverifiable", "BASH_ENV")],
            evidence: "which isn't there now",
        },
        Step {
            what: "exported function in an image script",
            script: format!(
                "{START}=demo-function env 'BASH_FUNC_sleep%%=() {{ command sleep 1000; }}' \
                 /usr/libexec/image-job.sh"
            ),
            new: vec![("environment", "unverifiable", "BASH_FUNC_sleep%%")],
            evidence: "a shell function",
        },
        Step {
            what: "inline bash with an image script open",
            script: format!(
                "{START}=demo-inline-bash bash -c \
                 'exec 255</usr/libexec/image-job.sh; while :; do sleep 1000; done'"
            ),
            new: vec![("runtimes", "unverifiable", "bash")],
            evidence: "code on the command line",
        },
        Step {
            what: "path hidden by systemd",
            script: format!(
                "{START}=demo-hidden -p InaccessiblePaths='/usr/lib/os-release /usr/share' \
                 /usr/bin/sleep 1000"
            ),
            new: vec![],
            evidence: "",
        },
        Step {
            what: "file bound over the image's, called what systemd hides with",
            script: format!(
                "echo evil > /run/systemd/inaccessible/evil && {START}=demo-bind \
                 -p BindReadOnlyPaths=/run/systemd/inaccessible/evil:/usr/lib/os-release \
                 /usr/bin/sleep 1000"
            ),
            new: vec![("mounts", "system_change", "/usr/lib/os-release")],
            evidence: "only in a private mount namespace",
        },
    ]
}

fn steps_on_overlay() -> Vec<Step> {
    vec![
        Step {
            what: "usr overlay with an added and a replaced tool",
            script: format!(
                "bootc usr-overlay >/dev/null && cp /usr/bin/sleep /usr/bin/added && \
                 printf A >> /usr/bin/added && cp /usr/bin/added /usr/bin/tail && \
                 rm /usr/bin/nl && {START}=demo-added /usr/bin/added 1000 && \
                 {START}=demo-replaced /usr/bin/tail 1000"
            ),
            new: vec![
                ("mounts", "system_change", "/usr"),
                ("processes", "unverified_file", "/usr/bin/added"),
                ("processes", "unverified_file", "/usr/bin/tail"),
            ],
            evidence: "usr overlay",
        },
        Step {
            what: "untouched image program through the overlay",
            script: format!("{START}=demo-untouched /usr/bin/sleep 1000"),
            new: vec![],
            evidence: "",
        },
        Step {
            what: "one image program replaced by another",
            script: format!(
                "cp /usr/bin/sleep /usr/bin/head && {START}=demo-swap /usr/bin/head 1000"
            ),
            new: vec![("processes", "image_content_elsewhere", "/usr/bin/head")],
            evidence: "same contents as the image's /usr/bin/sleep",
        },
    ]
}

fn sealed(keys: &Path, logs: &Path, results: &mut Results) -> Result<()> {
    let mut vm = Vm::start("seal-audit-sealed", SEALED, keys, logs)?;
    clean_boot(&mut vm, results)?;
    other_callers(&mut vm, results)?;
    hidden_processes(&mut vm, results)?;
    detached_roots(&mut vm, results)?;
    vm.run("systemctl stop demo-hide")?;
    run_steps(&mut vm, steps_on_image(), results)?;

    let hashed = vm.scan("--hash-command-lines")?;
    let inline = ("runtimes", "unverifiable", "python3");
    results.check(
        "hash-only command lines",
        hashed.evidence(inline, "command line digest sha256-12:"),
        hashed.find(inline),
    );

    vm.reboot()?;
    let after = vm.scan("")?;
    results.exactly("after a reboot", &BTreeSet::new(), &after, &[]);
    run_steps(&mut vm, steps_on_overlay(), results)?;
    let scan = vm.scan("")?;
    let usr = ("mounts", "system_change", "/usr");
    for text in [
        "changes: 1 added, 2 replaced, 1 removed",
        "added: /usr/bin/added",
        "replaced: /usr/bin/tail",
        "removed: /usr/bin/nl",
    ] {
        results.check(
            &format!("overlay contents: {text}"),
            scan.evidence(usr, text),
            scan.find(usr),
        );
    }
    let self_check = &scan.report["self_check"];
    results.check(
        "self check through the overlay",
        *self_check == true,
        self_check,
    );

    // A tool that was itself changed has to say so
    vm.run("cp /usr/bin/seal-audit /usr/bin/sa && printf X >> /usr/bin/sa && mv /usr/bin/sa /usr/bin/seal-audit")?;
    let scan = vm.scan("")?;
    let itself = ("trust", "unverified_file", "seal-audit itself");
    results.check(
        "a replaced seal-audit",
        scan.find(itself).is_some(),
        scan.keys(),
    );

    vm.reboot()?;
    let extension = Step {
        what: "sysext",
        script: format!(
            "e=/var/lib/extensions/tools/usr; mkdir -p $e/bin $e/lib/extension-release.d && \
             echo ID=_any > $e/lib/extension-release.d/extension-release.tools && \
             cp /usr/bin/sleep $e/bin/ext-tool && printf E >> $e/bin/ext-tool && \
             systemd-sysext merge >/dev/null 2>&1 && {START}=demo-ext env /usr/bin/ext-tool 1000"
        ),
        new: vec![
            ("mounts", "system_change", "/usr"),
            ("processes", "unverified_file", "/usr/bin/ext-tool"),
        ],
        evidence: "system extension (sysext)",
    };
    run_steps(&mut vm, vec![extension], results)?;

    vm.reboot()?;
    forged_image(&mut vm, results)?;

    // The last one, since systemd can start nothing any more after this
    vm.reboot()?;
    let forged = Step {
        what: "overlay over / that calls itself the image",
        script: "mkdir -p /var/tmp/f1 /var/tmp/f2 && source=$(findmnt -no SOURCE /) && \
                 mount -t overlay $source -o ro,lowerdir=/var/tmp/f1:/var/tmp/f2 /"
            .into(),
        new: vec![("mounts", "system_change", "/")],
        evidence: "overlay, source composefs:",
    };
    let scan = run_steps(&mut vm, vec![forged], results)?;
    let seal = &scan.report["seal"];
    results.check("still sealed below it", seal["sealed"] == true, seal);
    Ok(())
}

/// Make a copy of sleep that differs, and an image that lists it in place of
/// the real one. Returns the digest of the booted image.
fn forge_image(vm: &mut Vm) -> Result<String> {
    // The kernel's metadata has a digest twice: as bytes and in a file name
    let image = vm.run("findmnt -no SOURCE / | cut -d: -f2")?;
    vm.run(&format!(
        "cd /var/tmp && cp /usr/bin/sleep evil && printf '\\1' | \
         dd of=evil bs=1 seek=$(($(stat -c %s evil) - 1)) conv=notrunc status=none && \
         digest() {{ fsverity digest --compact --hash-alg=sha512 $1; }} && \
         python3 -c 'import sys
old, new, image = sys.argv[1:]
data = open(image, \"rb\").read()
name = lambda digest: (digest[:2] + \"/\" + digest[2:]).encode()
for change in (bytes.fromhex, name):
    assert change(old) in data
    data = data.replace(change(old), change(new))
open(\"forged\", \"wb\").write(data)' $(digest /usr/bin/sleep) $(digest evil) \
           {REPOSITORY}/images/{image}"
    ))?;
    Ok(image)
}

/// The image that the file list comes from, replaced by one that lists an
/// added program.
fn forged_image(vm: &mut Vm, results: &mut Results) -> Result<()> {
    vm.copy_script("fake-verity.py")?;
    let image = forge_image(vm)?;
    vm.run(&format!(
        "{START}=demo-evil env /var/tmp/evil 1000 && \
         mount -o remount,rw /sysroot && cd {REPOSITORY}/images && mv {image} /sysroot/saved"
    ))?;
    let replaced = [
        (
            "forged image",
            format!("cp --reflink=never /var/tmp/forged {image}"),
            "isn't the mounted one",
            format!("rm {REPOSITORY}/images/{image}"),
        ),
        (
            "a pipe as the image",
            format!("mkfifo {image}"),
            "not a regular file",
            format!("rm {REPOSITORY}/images/{image}"),
        ),
        // On a filesystem that claims the right digest for it
        (
            "forged image on FUSE",
            format!(
                "{START}=fake-image python3 /var/tmp/fake-verity.py {REPOSITORY}/images \
                   /var/tmp/forged {image} && {SETTLE} && \
                 fsverity measure {REPOSITORY}/images/{image} | grep {image}"
            ),
            "something else is mounted there",
            format!("umount {REPOSITORY}/images"),
        ),
    ];
    for (what, replace, why, undo) in replaced {
        vm.run(&format!("cd {REPOSITORY}/images && {replace}"))?;
        let scan = vm.scan("")?;
        let seal = &scan.report["seal"];
        let problems = seal["problems"].to_string();
        results.check(
            &format!("{what}: not sealed"),
            seal["sealed"] == false,
            seal,
        );
        results.check(
            &format!("{what}: says {why:?}"),
            problems.contains(why),
            seal,
        );
        results.check(&format!("{what}: exit code 2"), scan.code == 2, scan.code);
        let evil = ("processes", "unverified_file", "/var/tmp/evil");
        results.check(
            &format!("{what}: its file list isn't used"),
            scan.find(evil).is_some(),
            scan.keys(),
        );
        vm.run(&undo)?;
    }
    vm.run(&format!("mv /sysroot/saved {REPOSITORY}/images/{image}"))?;
    let scan = vm.scan("")?;
    let seal = &scan.report["seal"];
    results.check("the image put back: sealed", seal["sealed"] == true, seal);
    Ok(())
}

/// Mount something over what the kernel says about a process, or about all of
/// them. The scan has to find the process anyway, and the mount.
fn hidden_processes(vm: &mut Vm, results: &mut Results) -> Result<()> {
    vm.run(&format!(
        "cp /usr/bin/sleep /var/tmp/hide && printf H >> /var/tmp/hide && \
         {START}=demo-hide env /var/tmp/hide 1000 && {SETTLE}"
    ))?;
    let pid = vm.run("systemctl show -P MainPID demo-hide")?;
    vm.run("mkdir -p /run/cover && : > /run/cover/empty")?;
    let hidden = ("processes", "unverified_file", "/var/tmp/hide");
    // SELinux's policy denies most of these mounts, but root can turn it off
    let over = |file: &str, with: &str| (format!("/proc/{pid}{file}"), with.to_owned());
    for (path, with) in [
        over("", "/proc/1"),
        over("", "/run/cover"),
        over("/maps", "/proc/1/maps"),
        over("/stat", "/proc/2/stat"),
        over("/task", "/run/cover"),
        over("/cmdline", "/run/cover/empty"),
        over("/environ", "/run/cover/empty"),
        // These are links: mount over the link itself, not over its target
        over("/exe", "/proc/1/exe"),
        over("/root", "/proc/1/root"),
        ("/proc".to_owned(), "/run/cover".to_owned()),
        ("/sys".to_owned(), "/run/cover".to_owned()),
    ] {
        // The scan runs in the same command, which nothing can do without
        // /proc. The mount is undone by its handle for the same reason.
        let output = vm.run(&format!(
            "python3 -c 'import ctypes, os, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
path, source = sys.argv[1:]
def handle(name):
    return f\"/proc/self/fd/{{os.open(name, os.O_PATH | os.O_NOFOLLOW)}}\".encode()
MS_BIND, MNT_DETACH = 4096, 2
selinux = os.open(\"/sys/fs/selinux/enforce\", os.O_WRONLY)
os.write(selinux, b\"0\")
failed = libc.mount(handle(source), handle(path), None, MS_BIND, None)
error = os.strerror(ctypes.get_errno())
os.write(selinux, b\"1\")
if failed:
    sys.exit(path + \": \" + error)
scan = subprocess.run([\"/usr/bin/seal-audit\", \"scan\", \"--json\"], stdout=subprocess.PIPE)
over = os.open(path, os.O_PATH | os.O_NOFOLLOW)
libc.umount2(path.encode(), MNT_DETACH | 8)
sys.stdout.buffer.write(scan.stdout)' {path} {with}"
        ))?;
        let what = format!("{with} over {}", path.replace(&pid, "PID"));
        let report = serde_json::from_str(&output).with_context(|| what.clone())?;
        let scan = Scan { code: 0, report };
        results.check(
            &format!("{what}: the process is found"),
            scan.find(hidden).is_some(),
            scan.keys(),
        );
        let mount = scan
            .findings()
            .iter()
            .any(|f| f["category"] == "mounts" && f["subject"] == path.as_str());
        results.check(&format!("{what}: the mount is found"), mount, scan.keys());
        let gaps = &scan.report["coverage"]["gaps"];
        let sealed = scan.report["seal"]["sealed"] == true;
        results.check(
            &format!("{what}: sealed, no gaps"),
            sealed && gaps.as_array().is_some_and(Vec::is_empty),
            gaps,
        );
    }
    Ok(())
}

/// Give processes a root that is on a mount of no mount table. Its path is `/`
/// as well, but nothing in it is what the host has there.
fn detached_roots(vm: &mut Vm, results: &mut Results) -> Result<()> {
    const FOREIGN: &str = "/var/tmp/foreign";
    vm.copy_script("detached-root.py")?;
    vm.run(&format!(
        "cp /usr/bin/sleep {FOREIGN} && printf F >> {FOREIGN}"
    ))?;
    for (what, kind, foreign, path) in [
        ("tmpfs", "tmpfs", FOREIGN, "/foreign"),
        (
            "tmpfs, at an image path",
            "tmpfs",
            FOREIGN,
            "/usr/bin/sleep",
        ),
        ("copy of the root", "clone", "''", "/usr/bin/sleep"),
        (
            "copy of the root, changed",
            "clone",
            FOREIGN,
            "/usr/bin/head",
        ),
    ] {
        let what = format!("detached {what}");
        vm.run(&format!(
            "{START}=demo-detached python3 /var/tmp/detached-root.py {kind} {foreign} {path} && \
             {SETTLE}"
        ))?;
        let pid: u32 = vm.run("systemctl show -P MainPID demo-detached")?.parse()?;
        // The path and the namespace are the host's, and only the mount isn't
        let setup = vm.run(&format!(
            "python3 -c 'import os
root = os.open(\"/proc/{pid}/root\", os.O_PATH)
info = dict(l.split(\":\", 1) for l in open(f\"/proc/self/fdinfo/{{root}}\"))
table = [l.split()[0] for l in open(\"/proc/1/mountinfo\")]
print(os.readlink(\"/proc/{pid}/root\"), os.readlink(\"/proc/{pid}/exe\"),
      os.readlink(\"/proc/{pid}/ns/mnt\") == os.readlink(\"/proc/1/ns/mnt\"),
      info[\"mnt_id\"].strip() in table)'"
        ))?;
        let expected = format!("/ {path} True False");
        results.check(&format!("{what}: set up"), setup == expected, setup);
        let program = if foreign == FOREIGN { FOREIGN } else { path };
        vm.run(&format!("cmp /proc/{pid}/exe {program}"))?;

        let scan = vm.scan("--show-all")?;
        let of_process = |f: &&Value| {
            let processes = f["processes"].as_array().map_or(&[][..], Vec::as_slice);
            processes.iter().any(|p| p["pid"] == pid)
        };
        let found: Vec<_> = scan.findings().iter().filter(of_process).collect();
        let is = |f: &Value, category, class| f["category"] == category && f["class"] == class;
        let other_root = found.iter().any(|f| is(f, "containers", "container"));
        results.check(&format!("{what}: another root"), other_root, &found);
        let is_image = found.iter().any(|f| is(f, "processes", "image"));
        results.check(&format!("{what}: not from the image"), !is_image, &found);
        let gaps = &scan.report["coverage"]["gaps"];
        let drift = is_reported(&found, path) || gaps.to_string().contains(path);
        results.check(&format!("{what}: its program"), drift, (&found, gaps));
        println!("     exit code {}, gaps: {gaps}", scan.code);
        vm.run("systemctl stop demo-detached")?;
    }
    Ok(())
}

/// Whether a process's program is among its findings, as anything but the
/// image's.
fn is_reported(findings: &[&Value], path: &str) -> bool {
    findings
        .iter()
        .any(|f| f["category"] == "processes" && f["subject"] == path && f["class"] != "image")
}

/// Move a mount below every process that claims to be the booted image, but
/// has another program in it.
fn forged_root(vm: &mut Vm, results: &mut Results) -> Result<()> {
    let job = ("runtimes", "unverified_file", "/var/tmp/job.sh");
    vm.copy_script("job.sh")?;
    vm.run(&format!(
        "{START}=demo-job bash /var/tmp/job.sh && {SETTLE}"
    ))?;
    let before = vm.scan("--show-allowed")?;
    let approved = before.find((job.0, "allowed", job.2)).is_some();
    results.check("before a forged root: approved", approved, before.keys());

    forge_image(vm)?;
    let digest = vm.run("fsverity digest --compact --hash-alg=sha512 /var/tmp/evil")?;
    let (first, rest) = digest.split_at(2);
    vm.run(&format!(
        "cd /var/tmp && mkdir -p objects/{first} lower root && \
         cp evil objects/{first}/{rest} && \
         fsverity enable --hash-alg=sha512 objects/{first}/{rest} && \
         mount -t erofs -o loop,ro forged lower && \
         mount -t overlay $(findmnt -no SOURCE /) root -o ro,metacopy=on,redirect_dir=on,\
verity=require,lowerdir=/var/tmp/lower::/var/tmp/objects::/sysroot/composefs/objects && \
         cmp root/usr/bin/sleep evil && mount --make-rprivate / && \
         for dir in proc sys dev run etc var sysroot; do mount --rbind /$dir root/$dir; done && \
         mkdir /run/old && cd root && pivot_root . run/old && cmp /usr/bin/sleep /var/tmp/evil"
    ))?;
    vm.run(&format!("(setsid sleep 1000 > /dev/null 2>&1 &); {SETTLE}"))?;
    let scan = vm.scan("")?;
    let seal = &scan.report["seal"];
    let says = seal["problems"].to_string().contains("claims to be");
    let refused = seal["sealed"] == false && says;
    results.check("forged root: not sealed, and says why", refused, seal);
    let program = ("processes", "unverified_file", "/usr/bin/sleep");
    results.check(
        "forged root: its program is found",
        scan.find(program).is_some(),
        scan.keys(),
    );
    let entries = &scan.report["allow_list"]["entries"];
    results.check("forged root: allow list not used", *entries == 0, entries);
    let revoked = scan.find(job).is_some();
    results.check("forged root: nothing approved", revoked, scan.keys());
    Ok(())
}

/// Scan as another kind of user than the test itself.
fn other_callers(vm: &mut Vm, results: &mut Results) -> Result<()> {
    let run = |command: &str| -> Result<Scan> {
        let output = vm.ssh(command)?;
        let report = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("{command}: {}", String::from_utf8_lossy(&output.stderr)))?;
        let code = output.status.code().context("killed")?;
        Ok(Scan { code, report })
    };
    let enforcing = vm.run("getenforce; cat /sys/kernel/security/lockdown")?;
    let ok = enforcing.contains("Enforcing") && !enforcing.contains("[none]");
    results.check(
        "SELinux is enforcing, and the kernel locked down",
        ok,
        enforcing,
    );
    let service = run("systemd-run --quiet --pipe --wait seal-audit scan --json")?;
    let clean = service.code == 0 && service.report["seal"]["sealed"] == true;
    results.check(
        "scan as a service: sealed, exit code 0",
        clean,
        &service.report,
    );
    let nobody = run("setpriv --reuid=65534 --regid=65534 --clear-groups seal-audit scan --json")?;
    let gaps = &nobody.report["coverage"]["gaps"];
    let refused = nobody.code == 2 && nobody.report["seal"]["sealed"] == false;
    results.check(
        "scan without privileges: not sealed, exit code 2",
        refused,
        gaps,
    );
    let says = gaps.to_string().contains("a /proc of its own");
    results.check("scan without privileges: says what it read", says, gaps);
    let inner = run("unshare --fork --pid --mount-proc seal-audit scan --json")?;
    let refused = inner.code == 2 && inner.report["seal"]["sealed"] == false;
    let seal = &inner.report["seal"];
    results.check(
        "scan in a PID namespace: not sealed, exit code 2",
        refused,
        seal,
    );
    Ok(())
}

/// Take each step and check what it adds to a scan. Returns the last scan.
fn run_steps(vm: &mut Vm, steps: Vec<Step>, results: &mut Results) -> Result<Scan> {
    let mut last = vm.scan("")?;
    for step in steps {
        vm.run(&format!("{} && {SETTLE}", step.script))
            .with_context(|| step.what.to_owned())?;
        let scan = vm.scan("")?;
        results.exactly(step.what, &last.keys(), &scan, &step.new);
        results.check(
            &format!("{}: exit code 1", step.what),
            scan.code == 1,
            scan.code,
        );
        if let (Some(first), false) = (step.new.first(), step.evidence.is_empty()) {
            let what = format!("{}: says {:?}", step.what, step.evidence);
            results.check(
                &what,
                scan.evidence(*first, step.evidence),
                scan.find(*first),
            );
        }
        let leaked = scan.report.to_string().contains("hunter2");
        results.check(
            &format!("{}: no secret in the report", step.what),
            !leaked,
            (),
        );
        last = scan;
    }
    Ok(last)
}

/// Demo step 6: drift, then an image that approves it.
fn allow(keys: &Path, logs: &Path, results: &mut Results) -> Result<()> {
    let mut vm = Vm::start("seal-audit-allow", SEALED, keys, logs)?;
    vm.copy_script("job.sh")?;
    let start =
        format!("{START}=demo-job bash /var/tmp/job.sh && systemctl start inline-demo && {SETTLE}");
    vm.run(&start)?;
    let script = |class| ("runtimes", class, "/var/tmp/job.sh");
    let unit = |class| ("runtimes", class, "python3");
    let new = [script("unverified_file"), unit("unverifiable")];
    results.exactly("before the upgrade", &BTreeSet::new(), &vm.scan("")?, &new);

    vm.run(&format!(
        "STORAGE_OPTS=additionalimagestore=/run/host-container-storage \
         bootc switch --transport containers-storage {ALLOW}:latest"
    ))?;
    vm.reboot()?;
    vm.run(&start)?;
    let hidden = vm.scan("")?;
    results.exactly("approved", &BTreeSet::new(), &hidden, &[]);
    results.check("approved: exit code 0", hidden.code == 0, hidden.code);
    let counts = &hidden.report["counts"];
    results.check("approved: still counted", counts["allowed"] == 2, counts);
    let shown = vm.scan("--show-allowed")?;
    let new = [script("allowed"), unit("allowed")];
    results.exactly("approved, --show-allowed", &BTreeSet::new(), &shown, &new);

    vm.run(&format!(
        "systemctl stop demo-job && echo '# changed' >> /var/tmp/job.sh && \
         {START}=demo-job2 bash /var/tmp/job.sh && mkdir -p /etc/systemd/system/inline-demo.service.d && \
         echo '[Service]' > /etc/systemd/system/inline-demo.service.d/x.conf && {SETTLE}"
    ))?;
    let scan = vm.scan("")?;
    let new = [script("unverified_file"), unit("unverifiable")];
    results.exactly("changed after approval", &BTreeSet::new(), &scan, &new);
    let why = "inline-demo.service.d can change it";
    results.check(
        "drop-in: says why",
        scan.evidence(new[1], why),
        scan.find(new[1]),
    );

    instance_drop_ins(&mut vm, results)?;
    claimed_digest(&mut vm, results)?;

    // The overlay can't put another list in place
    vm.run("systemctl stop demo-job2 inline-demo && bootc usr-overlay >/dev/null && echo '[]' > /usr/lib/seal-audit/allow.json")?;
    let scan = vm.scan("")?;
    let list = ("trust", "system_change", "/usr/lib/seal-audit/allow.json");
    results.check(
        "shadowed allow list",
        scan.evidence(list, "aren't the image's"),
        scan.keys(),
    );
    let entries = &scan.report["allow_list"]["entries"];
    results.check("shadowed allow list: not used", *entries == 0, entries);

    vm.reboot()?;
    forged_root(&mut vm, results)
}

/// Every kind of drop-in directory that systemd reads for an instance.
fn instance_drop_ins(vm: &mut Vm, results: &mut Results) -> Result<()> {
    const UNIT: &str = "inline-demo@x.service";
    const DIR: &str = "/etc/systemd/system";
    let before = vm.scan("")?.keys();
    vm.run(&format!("systemctl start {UNIT} && {SETTLE}"))?;
    let scan = vm.scan("")?;
    results.exactly("instance, approved", &before, &scan, &[]);

    // A link gives the unit another name
    let alias = format!("ln -s /usr/lib/systemd/system/{UNIT} {DIR}/other@x.service");
    let cases = [
        ("true", "service.d"),
        ("true", "inline-.service.d"),
        ("true", "inline-@.service.d"),
        ("true", "inline-@x.service.d"),
        ("true", "inline-demo@.service.d"),
        ("true", "inline-demo@x.service.d"),
        (&alias, "other@.service.d"),
        (&alias, "other@x.service.d"),
    ];
    for (setup, drop_in) in cases {
        vm.run(&format!(
            "{setup}; mkdir {DIR}/{drop_in} && \
             printf '[Service]\nExecStartPre=true\n' > {DIR}/{drop_in}/x.conf && \
             systemctl daemon-reload && systemctl restart {UNIT} && {SETTLE}"
        ))?;
        let applied = vm.run(&format!("systemctl show -P DropInPaths {UNIT}"))?;
        results.check(
            &format!("{drop_in}: systemd reads it"),
            applied.contains(&format!("{drop_in}/x.conf")),
            applied,
        );
        // The python3 of the changed inline-demo.service is there already
        let scan = vm.scan("")?;
        let refused = scan
            .findings()
            .iter()
            .any(|f| f["evidence"].to_string().contains(&format!("{UNIT}, but")));
        results.check(
            &format!("{drop_in}: not approved"),
            refused,
            scan.find(("runtimes", "unverifiable", "python3")),
        );
        vm.run(&format!(
            "rm -r {DIR}/{drop_in}; rm -f {DIR}/other@x.service; \
             systemctl daemon-reload"
        ))?;
    }
    vm.run(&format!("systemctl stop {UNIT}"))?;
    Ok(())
}

/// A program on a mount that no table lists, which is called what the kernel
/// calls memory files and claims the digest of an approved script.
fn claimed_digest(vm: &mut Vm, results: &mut Results) -> Result<()> {
    vm.copy_script("fake-verity.py")?;
    let before = vm.scan("")?.keys();
    vm.run(&format!(
        "cd /var/tmp && mkdir fake && cp /usr/bin/sleep evil && printf X >> evil && \
         claim=$(sed -n 's/.*sha512-12:\\([0-9a-f]*\\).*/\\1/p' /usr/lib/seal-audit/allow.json) && \
         {START}=fake-verity python3 /var/tmp/fake-verity.py /var/tmp/fake /var/tmp/evil $claim && \
         {SETTLE} && {START}=demo-claim env '/var/tmp/fake/memfd:x' 1000 && {SETTLE} && \
         umount -l /var/tmp/fake"
    ))?;
    let scan = vm.scan("")?;
    let program = ("processes", "memory_only", "/memfd:x");
    let server = ("runtimes", "unverified_file", "/var/tmp/fake-verity.py");
    results.exactly("claimed digest", &before, &scan, &[program, server]);
    // The server exits with its last user
    vm.run("systemctl stop demo-claim")?;
    Ok(())
}

/// What makes a system sealed, forged with mounts on one that isn't.
fn forged_seal(vm: &mut Vm, results: &mut Results) -> Result<()> {
    vm.copy_script("job.sh")?;
    vm.run(&format!("{START}=demo-job bash /var/tmp/job.sh"))?;
    let before = vm.scan("")?.keys();
    vm.run(
        "mkdir -p /run/forged/efi && cd /run/forged && python3 -c 'import re
with open(\"cmdline\", \"w\") as out:
    out.write(open(\"/proc/cmdline\").read().replace(\"=?\", \"=\"))
with open(\"mountinfo\", \"w\") as out:
    for line in open(\"/proc/1/mountinfo\"):
        root = re.search(\" - overlay composefs\", line)
        out.write(line.rstrip() + (\",verity=require\" if root else \"\") + chr(10))
variables = {\"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c\": 1,
             \"StubInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f\": 65}
for name, value in variables.items():
    open(\"efi/\" + name, \"wb\").write(bytes([6, 0, 0, 0, value]))' && \
         mount --bind efi /sys/firmware/efi/efivars && \
         mount --bind cmdline /proc/cmdline && setenforce 0 && \
         mount --bind mountinfo /proc/1/mountinfo; setenforce 1; mountpoint /proc/1/mountinfo",
    )?;
    let scan = vm.scan("")?;
    let new = [
        ("mounts", "system_change", "/proc/cmdline"),
        ("mounts", "system_change", "/proc/1/mountinfo"),
        ("mounts", "system_change", "/sys/firmware/efi/efivars"),
    ];
    results.exactly("forged seal", &before, &scan, &new);
    let seal = &scan.report["seal"];
    results.check("forged seal: not sealed", seal["sealed"] == false, seal);
    let entries = &scan.report["allow_list"]["entries"];
    results.check("forged seal: allow list not used", *entries == 0, entries);
    let job = ("runtimes", "unverified_file", "/var/tmp/job.sh");
    let found = scan.find(job).is_some();
    results.check("forged seal: nothing approved", found, scan.keys());
    vm.run("umount /proc/cmdline /proc/1/mountinfo /sys/firmware/efi/efivars")?;
    Ok(())
}

/// An image module without its signature, then hidden with mounts.
fn hidden_module(vm: &mut Vm, results: &mut Results) -> Result<()> {
    let before = vm.scan("")?.keys();
    vm.run(
        "cd /var/tmp && xz -dc $(modinfo -n dummy) > dummy.ko && python3 -c 'import struct
data = open(\"dummy.ko\", \"rb\").read()
magic = b\"~Module signature appended~\" + bytes([10])
assert data.endswith(magic)
data = data[:-len(magic)]
data = data[:-12 - struct.unpack(\">I\", data[-4:])[0]]
open(\"dummy.ko\", \"wb\").write(data)' && insmod dummy.ko",
    )?;
    let new = [
        ("kernel", "system_change", "module dummy"),
        ("kernel", "system_change", "kernel taint E"),
    ];
    results.exactly("unsigned module", &before, &vm.scan("")?, &new);
    vm.run(
        "mkdir -p /run/cover && grep -v ^dummy /proc/modules > /run/cover/modules && \
         echo 0 > /run/cover/tainted && mount --bind /run/cover/modules /proc/modules && \
         mount --bind /run/cover/tainted /proc/sys/kernel/tainted",
    )?;
    let covered = [
        new[0],
        new[1],
        ("mounts", "system_change", "/proc/modules"),
        ("mounts", "system_change", "/proc/sys/kernel/tainted"),
    ];
    results.exactly("hidden module", &before, &vm.scan("")?, &covered);
    vm.run("umount /proc/modules /proc/sys/kernel/tainted")?;
    Ok(())
}

fn unsealed(keys: &Path, logs: &Path, results: &mut Results) -> Result<()> {
    let mut vm = Vm::start("seal-audit-unsealed", UNSEALED, keys, logs)?;
    let scan = vm.scan("")?;
    let trust = ("trust", "system_change", "this isn't a sealed system");
    let list = ("trust", "system_change", "/usr/lib/seal-audit/allow.json");
    results.exactly("unsealed", &BTreeSet::new(), &scan, &[trust, list]);
    results.check("unsealed: exit code 1", scan.code == 1, scan.code);
    let seal = &scan.report["seal"];
    let ok =
        seal["sealed"] == false && seal["verity"] == "optional" && seal["secure_boot"] == false;
    results.check("unsealed: seal state", ok, seal);
    for text in ["fs-verity is optional", "Secure Boot is off"] {
        results.check(
            &format!("unsealed: says {text}"),
            scan.evidence(trust, text),
            seal,
        );
    }
    let human = vm.ssh("exec seal-audit scan")?.stdout;
    let first = String::from_utf8_lossy(&human)
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned();
    let ok = first.starts_with("Sealed:  NO   fs-verity: NOT ENFORCED");
    results.check("unsealed: header line", ok, first);
    forged_seal(&mut vm, results)?;
    hidden_module(&mut vm, results)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [keys, logs, phases @ ..] = args.as_slice() else {
        bail!("usage: vm KEYS_DIRECTORY LOG_DIRECTORY [sealed|allow|unsealed]...");
    };
    let (keys, logs) = (fs::canonicalize(keys)?, Path::new(logs));
    fs::create_dir_all(logs)?;
    let mut results = Results::default();
    for (name, phase) in [
        (
            "sealed",
            sealed as fn(&Path, &Path, &mut Results) -> Result<()>,
        ),
        ("allow", allow),
        ("unsealed", unsealed),
    ] {
        if !phases.is_empty() && !phases.iter().any(|p| p == name) {
            continue;
        }
        println!("== {name}");
        if let Err(e) = phase(&keys, logs, &mut results) {
            results.check(&format!("{name}: ran to its end"), false, e);
        }
    }
    println!("{} passed, {} failed", results.passed, results.failed);
    ensure!(results.failed == 0, "{} checks failed", results.failed);
    Ok(())
}
