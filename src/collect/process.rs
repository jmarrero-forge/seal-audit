//! What each process runs: its executable, its mapped files, executable
//! memory without a file, and the code that a runtime was told to load.

use std::{
    collections::{HashMap, HashSet},
    os::fd::{AsFd, OwnedFd},
    rc::Rc,
};

use anyhow::Result;
use rustix::{
    fs::{
        FileType, MemfdFlags, Mode, OFlags, ResolveFlags, fstat, major, memfd_create, minor,
        openat2,
    },
    io::Errno,
};

use super::{
    containers::{self, Claim, ContainerId},
    host::Host,
    maps::{self, Backing},
    mountinfo::{self, Dev, Mount},
    mounts,
    procfs::{ProcDir, ProcError, ProcFs, Stat},
    runtimes::{self, Code, Runtime, Target},
    tree::mount_id,
    units,
};
use crate::{
    allowlist::{AllowList, Approval, CommandLines},
    backend::Backend,
    classify::{Observed, classify, disproves_root},
    digest::Algorithm,
    hash::{self, Contents, Hasher, Limits},
    redact,
    report::model::{Category, Class, Coverage, Finding, Gap, Process},
    text::Text,
};

/// How the kernel names files that only exist in memory. A real file could be
/// called the same, so this counts only on a mount that no table lists. It
/// can still be anyone's mount, so the name alone is no reason to read a file.
const MEMORY_FILES: &[&[u8]] = &[b"/memfd:", b"/dev/zero", b"/SYSV", b"/anon_hugepage", b"/["];
const IN_MEMORY: &str = "it only exists in memory";
const UNLISTED: &str = "it is on a filesystem that no mount table lists";
const DELETED: &[u8] = b" (deleted)";
/// Bash keeps the script that it reads open here.
const BASH_SCRIPT_FD: &str = "fd/255";
const STDIN: &str = "fd/0";
const PSEUDO_TERMINALS: std::ops::RangeInclusive<u32> = 136..=143;
/// tty, console and virtual terminals; serial lines; hypervisor consoles.
const TERMINALS: &[u32] = &[4, 5, 204, 229];

/// A mount table, as the processes that share it see it.
#[derive(Debug)]
pub struct View {
    pub namespace: Vec<u8>,
    /// One of those processes.
    pub example: Process,
    pub mounts: Vec<Mount>,
    /// It has the host's root filesystem as its root.
    pub host_root: bool,
    /// IDs of the mounts that only take a path away.
    pub hiding: Vec<u64>,
}

pub struct Scanner<'a> {
    host: &'a Host,
    proc: &'a ProcFs,
    backend: &'a dyn Backend,
    allow: &'a AllowList,
    command_lines: CommandLines,
    hasher: Hasher,
    /// The kernel's own unlisted mount that holds every memfd.
    memory_dev: Option<Dev>,
    /// The host's `/run`.
    run_dev: Option<Dev>,
    claims: HashMap<String, Claim>,
    /// By mount namespace, root directory and the mount that is on.
    views: HashMap<ViewKey, Rc<View>>,
    mounts: HashMap<u64, (Dev, Vec<u8>)>,
    filesystems: HashMap<Dev, Vec<u8>>,
    pub coverage: Coverage,
    pub findings: Vec<Finding>,
    /// The root mount has a file that it couldn't have if it was the image.
    pub root_is_forged: bool,
}

/// A root by its path alone could be another one that is on a detached mount,
/// where the path is also `/`.
type ViewKey = (Vec<u8>, Vec<u8>, Option<u64>);

/// One process and what is needed to judge it.
struct Subject {
    dir: ProcDir,
    view: Rc<View>,
    process: Process,
    name: Vec<u8>,
    cgroup: Vec<u8>,
}

/// Tells the files of one process apart. The path is part of it because
/// inode numbers repeat within a btrfs filesystem, and root could make a file
/// that would otherwise pass for one already reported.
#[derive(Debug, PartialEq, Eq, Hash)]
struct FileId {
    dev: Option<Dev>,
    inode: u64,
    /// As the maps file spells it.
    shown_path: Vec<u8>,
}

impl FileId {
    /// Whether a mapping is of this executable, whose filesystem is unknown
    /// when it only exists in memory.
    fn is_same(&self, mapped: &Self) -> bool {
        (self.dev.is_none() || self.dev == mapped.dev)
            && (self.inode, &self.shown_path) == (mapped.inode, &mapped.shown_path)
    }
}

/// Where a path that a process uses leads.
enum Located {
    File(Observed),
    Directory { image: bool },
    Special,
    Missing,
    Refused(String),
}

impl<'a> Scanner<'a> {
    pub fn new(
        host: &'a Host,
        backend: &'a dyn Backend,
        allow: &'a AllowList,
        command_lines: CommandLines,
        limits: Limits,
    ) -> Self {
        let algorithm = backend
            .manifest()
            .map_or(Algorithm::Sha512, |m| m.algorithm);
        Self {
            host,
            proc: &host.proc,
            backend,
            allow,
            command_lines,
            hasher: Hasher::new(&host.proc, algorithm, limits),
            memory_dev: memory_dev(),
            run_dev: None,
            claims: containers::read_storage(&host.files),
            views: HashMap::new(),
            mounts: HashMap::new(),
            filesystems: HashMap::new(),
            coverage: Coverage::default(),
            findings: Vec::new(),
            root_is_forged: false,
        }
    }

    /// Learn the host's mounts first, so that a process which is about to
    /// enter a container can still be placed.
    pub fn read_host_mounts(&mut self) -> Result<()> {
        let table = mountinfo::parse(&self.proc.read("1/mountinfo")?)?;
        self.remember(&table);
        self.run_dev = table
            .iter()
            .rfind(|m| m.mount_point == b"/run")
            .map(|m| m.dev);
        Ok(())
    }

    pub fn scan_all(&mut self) -> Result<()> {
        for pid in self.proc.pids()? {
            match self.process(pid) {
                Ok(()) => {}
                Err(ProcError::Vanished) => self.coverage.vanished += 1,
                Err(ProcError::Unreadable(why)) => {
                    self.coverage
                        .gaps
                        .push(Gap::new(format!("process {pid}"), why));
                }
            }
        }
        self.coverage.files_hashed = self.hasher.files;
        self.coverage.bytes_hashed = self.hasher.bytes;
        Ok(())
    }

    /// Whether this process's own code is all from the image. It has to have
    /// been scanned, like any other.
    pub fn self_check(&self) -> bool {
        let Some(own) = self
            .proc
            .read_link("self")
            .ok()
            .and_then(|l| std::str::from_utf8(&l).ok()?.parse::<u32>().ok())
        else {
            return false;
        };
        let mut classes = self
            .findings
            .iter()
            .filter(|f| matches!(f.category, Category::Processes | Category::Libraries))
            .filter(|f| f.processes.iter().any(|p| p.pid == own))
            .map(|f| f.class)
            .peekable();
        classes.peek().is_some() && classes.all(|c| c == Class::Image)
    }

    /// The distinct mount tables found, in a stable order.
    pub fn views(&self) -> Vec<Rc<View>> {
        let mut views: Vec<_> = self.views.values().cloned().collect();
        views.sort_by_key(|v| v.example.pid);
        views
    }

    fn process(&mut self, pid: u32) -> Result<(), ProcError> {
        let dir = self.proc.open(pid)?;
        let stat = dir.stat()?;
        if stat.kernel_thread {
            self.coverage.kernel_threads += 1;
            return Ok(());
        }
        let threads = dir.threads()?;
        if !stat.is_dead() {
            self.thread_namespaces(pid, &dir, &threads);
            return self.live(pid, dir, &stat);
        }
        // The main thread can exit and leave the others running. Then only
        // they still lead to the code.
        for tid in threads.into_iter().filter(|t| *t != pid) {
            let stat = self.proc.open(tid).and_then(|t| Ok((t.stat()?, t)));
            match stat {
                Ok((stat, thread)) if !stat.is_dead() => return self.live(pid, thread, &stat),
                Ok(_) | Err(ProcError::Vanished) => {}
                Err(unreadable) => return Err(unreadable),
            }
        }
        self.coverage.dead += 1;
        Ok(())
    }

    /// Threads can leave the mount namespace of their process.
    fn thread_namespaces(&mut self, pid: u32, dir: &ProcDir, threads: &[u32]) {
        let Ok(own) = dir.read_link("ns/mnt") else {
            return;
        };
        for tid in threads.iter().filter(|t| **t != pid) {
            let view = self.proc.open(*tid).and_then(|thread| {
                let namespace = thread.read_link("ns/mnt")?;
                if namespace == own || self.views.keys().any(|key| key.0 == namespace) {
                    return Ok(());
                }
                let example = describe(*tid, &thread, &thread.stat()?, None)?;
                self.view(&thread, example).map(drop)
            });
            if let Err(ProcError::Unreadable(why)) = view {
                let what = format!("mount namespace of thread {tid} of process {pid}");
                self.coverage.gaps.push(Gap::new(what, why));
            }
        }
    }

    fn live(&mut self, pid: u32, dir: ProcDir, stat: &Stat) -> Result<(), ProcError> {
        let cgroup = dir.read("cgroup")?;
        let container = containers::from_cgroup(&cgroup);
        let process = describe(pid, &dir, stat, container.as_ref())?;
        let view = self.view(&dir, process.clone())?;
        self.container(container.as_ref(), &view, &process);
        let subject = Subject {
            dir,
            view,
            process,
            name: stat.comm.clone(),
            cgroup,
        };

        let (exe, inode) = self.observe(&subject, "exe", None)?;
        let exe_id = FileId {
            dev: exe.dev,
            inode,
            shown_path: maps::shown(&subject.dir.read_link("exe")?),
        };
        let (exe_class, runtime) = self.executable(&subject, exe);
        let maps_from_image = self.mappings(&subject, &exe_id)?;
        self.coverage.processes += 1;
        if exe_class == Class::Image && maps_from_image {
            self.coverage.processes_from_image += 1;
        }
        // What a program from elsewhere loads is its own affair: the program
        // is a finding already
        if matches!(exe_class, Class::Image | Class::ImageContentElsewhere) {
            self.redirects(&subject, runtime)?;
            if let Some(runtime) = runtime {
                self.runtime(&subject, runtime)?;
            }
        }
        Ok(())
    }

    /// The process's mount table, read once per namespace and root.
    fn view(&mut self, dir: &ProcDir, example: Process) -> Result<Rc<View>, ProcError> {
        let namespace = dir.read_link("ns/mnt")?;
        let root = dir.open_path("root")?;
        let id = mount_id(&root);
        let key = (namespace.clone(), dir.read_link("root")?, id);
        if let Some(view) = self.views.get(&key) {
            return Ok(view.clone());
        }
        let mounts = mountinfo::parse(&dir.read("mountinfo")?)
            .map_err(|e| ProcError::Unreadable(format!("{e:#}")))?;
        self.remember(&mounts);
        // Not the table's last mount at "/": that can be over the real root
        let root_dev = mounts.iter().find(|m| Some(m.id) == id).map(|m| m.dev);
        let host_root = key.1 == b"/" && root_dev.is_some() && root_dev == self.backend.root_dev();
        // Checked now, since the process can be gone when mounts are reported
        let hiding = mounts
            .iter()
            .filter(|m| {
                let run = self.run_dev.filter(|_| host_root);
                run.is_some_and(|run| mounts::only_hides(&root, m, run))
            })
            .map(|m| m.id)
            .collect();
        let view = Rc::new(View {
            hiding,
            namespace,
            example,
            mounts,
            host_root,
        });
        self.views.insert(key, view.clone());
        Ok(view)
    }

    fn remember(&mut self, table: &[Mount]) {
        for mount in table {
            let place = (mount.dev, mount.fstype.clone());
            self.filesystems.insert(place.0, place.1.clone());
            self.mounts.insert(mount.id, place);
        }
    }

    fn container(&mut self, id: Option<&ContainerId>, view: &View, process: &Process) {
        let finding = match id {
            Some(ContainerId { runtime, id }) => {
                let claim = self.claims.get(id).cloned().unwrap_or_default();
                let name = if claim.name.is_empty() {
                    id[..12].to_owned()
                } else {
                    claim.name
                };
                let image = if claim.image.is_empty() {
                    "image unknown".to_owned()
                } else {
                    format!("image {} (claimed by container storage)", claim.image)
                };
                let subject = format!("{runtime} container {name}");
                Finding::new(Category::Containers, Class::Container, subject).evidence(image)
            }
            None if !view.host_root && self.backend.root_dev().is_some() => {
                let root = match mounts::root(&view.mounts) {
                    Some(m) => format!(
                        "its root is {} on {}",
                        String::from_utf8_lossy(&m.source),
                        String::from_utf8_lossy(&m.fstype)
                    ),
                    None => "its root is a directory (chroot) or a detached mount".to_owned(),
                };
                let subject = "processes with another root filesystem";
                Finding::new(Category::Containers, Class::Container, subject).evidence(root)
            }
            None => return,
        };
        self.findings.push(finding.process(process.clone()));
    }

    /// Look at the file behind a magic link of the process. Also returns its
    /// inode number.
    fn observe(
        &mut self,
        subject: &Subject,
        link: &str,
        dev: Option<Dev>,
    ) -> Result<(Observed, u64), ProcError> {
        let path = subject.dir.read_link(link)?;
        // Even a stat can wait forever for a network filesystem's server, so
        // find out before touching the file
        let filesystem = match dev {
            Some(dev) => self.filesystems.get(&dev).cloned(),
            None => mountinfo::mount_for(&subject.view.mounts, &path).map(|m| m.fstype.clone()),
        };
        if let Some(fs) = filesystem.as_ref().filter(|fs| !hash::is_local(fs)) {
            let observed = Observed {
                contents: self.remote(&path, fs),
                path,
                dev,
                host_root: subject.view.host_root,
                memory: None,
            };
            return Ok((observed, 0));
        }
        if let (Some(dev), None) = (dev, &filesystem)
            && self.memory_dev != Some(dev)
        {
            let observed = Observed {
                memory: named_like_memory(&path).then_some(IN_MEMORY),
                contents: Contents::NotHashed(UNLISTED.into()),
                path,
                dev: Some(dev),
                host_root: subject.view.host_root,
            };
            if observed.memory.is_none() {
                self.coverage.gaps.push(Gap::new(&observed.path, UNLISTED));
            }
            return Ok((observed, 0));
        }
        let file = subject.dir.open_path(link)?;
        let inode = fstat(&file)?.st_ino;
        let observed = self.observe_open(&file, path, dev, subject.view.host_root)?;
        Ok((observed, inode))
    }

    fn remote(&mut self, path: &[u8], filesystem: &[u8]) -> Contents {
        let why = format!(
            "it is on {}, where reading could hang",
            String::from_utf8_lossy(filesystem)
        );
        self.coverage.gaps.push(Gap::new(path, &why));
        Contents::NotHashed(why)
    }

    /// `path` is how the kernel spells the file's name, and `dev` its
    /// filesystem if a mapping gave it.
    fn observe_open(
        &mut self,
        file: &OwnedFd,
        mut path: Vec<u8>,
        dev: Option<Dev>,
        host_root: bool,
    ) -> Result<Observed, Errno> {
        // stat's device number is of no use on an overlay, where it differs
        // from file to file. The mount has the filesystem's own.
        let mount = mount_id(file).and_then(|id| self.mounts.get(&id).cloned());
        let dev = dev.or(mount.as_ref().map(|(dev, _)| *dev));
        let filesystem = match &mount {
            Some((_, fs)) => Some(fs.clone()),
            None => dev.and_then(|dev| self.filesystems.get(&dev).cloned()),
        };
        let st = fstat(file)?;
        let is_kernel_memory = filesystem.is_none() && self.memory_dev == Some(dev_of(st.st_dev));
        let mut memory = None;
        if is_kernel_memory || (filesystem.is_none() && named_like_memory(&path)) {
            memory = Some(IN_MEMORY);
        } else if st.st_nlink == 0 {
            memory = Some("the file was deleted");
        }
        if memory.is_some()
            && let Some(name) = path.strip_suffix(DELETED)
        {
            path = name.to_vec();
        }
        let contents = match filesystem {
            Some(fs) if !hash::is_local(&fs) => self.remote(&path, &fs),
            // Nothing says what this filesystem is. FUSE could give the
            // scan other contents than the ones that run.
            None if !is_kernel_memory => {
                if memory.is_none() {
                    self.coverage.gaps.push(Gap::new(&path, UNLISTED));
                }
                Contents::NotHashed(UNLISTED.into())
            }
            filesystem => {
                let fs = filesystem.unwrap_or_default();
                let contents = self.hasher.contents(file.as_fd(), &fs);
                if let Contents::NotHashed(why) = &contents {
                    self.coverage.gaps.push(Gap::new(&path, why));
                }
                contents
            }
        };
        Ok(Observed {
            path,
            dev,
            host_root,
            memory,
            contents,
        })
    }

    /// Classify a file, and look it up in the allow list.
    fn judge(&mut self, category: Category, file: &Observed) -> Finding {
        let (class, evidence) = classify(self.backend, file);
        self.root_is_forged |= disproves_root(self.backend, file);
        let digest = file.contents.digest();
        let mut finding = Finding::new(category, class, &file.path).digest(digest.cloned());
        for text in evidence {
            finding = finding.evidence(text);
        }
        if finding.is_drift()
            && let Some(approval) = digest.and_then(|d| self.allow.file(d))
        {
            finding.allow(approval.clone());
        }
        finding
    }

    /// Report the executable; returns its class and the runtime it is.
    fn executable(&mut self, subject: &Subject, exe: Observed) -> (Class, Option<Runtime>) {
        let finding = self.judge(Category::Processes, &exe);
        let class = finding.original_class.unwrap_or(finding.class);
        let runtime = match class {
            Class::Image => Runtime::from_path(&exe.path),
            Class::ImageContentElsewhere => self
                .backend
                .manifest()
                .zip(exe.contents.digest())
                .and_then(|(m, d)| m.paths_with(d).iter().find_map(|p| Runtime::from_path(p))),
            _ => None,
        };
        self.findings.push(finding.process(subject.process.clone()));
        (class, runtime)
    }

    /// Report the executable mappings; returns whether all are image files.
    fn mappings(&mut self, subject: &Subject, exe: &FileId) -> Result<bool, ProcError> {
        let (mappings, bad_lines) = maps::parse_executable(&subject.dir.read("maps")?);
        if bad_lines > 0 {
            let what = format!("maps of process {}", subject.process.pid);
            let why = format!("{bad_lines} lines not understood");
            self.coverage.gaps.push(Gap::new(what, why));
        }
        let mut seen = HashSet::new();
        let mut anonymous = false;
        let mut all_image = true;
        for mapping in mappings {
            let (dev, inode, shown_path) = match mapping.backing {
                Backing::Anonymous => {
                    anonymous = true;
                    continue;
                }
                Backing::File {
                    dev,
                    inode,
                    shown_path,
                } => (dev, inode, shown_path),
            };
            let id = FileId {
                dev: Some(dev),
                inode,
                shown_path,
            };
            // The executable is mapped too, and was reported by itself
            if exe.is_same(&id) || seen.contains(&id) {
                continue;
            }
            let shown_path = id.shown_path.clone();
            seen.insert(id);
            let link = format!("map_files/{}", mapping.range);
            let observed = match self.observe(subject, &link, Some(dev)) {
                Ok((observed, _)) => observed,
                // Unmapped since the list was read, or never a file
                Err(ProcError::Unreadable(why)) => {
                    let gap = [b"mapping of ".as_slice(), &shown_path].concat();
                    self.coverage.gaps.push(Gap::new(gap, &why));
                    Observed {
                        path: shown_path,
                        dev: Some(dev),
                        host_root: false,
                        memory: None,
                        contents: Contents::NotHashed(why),
                    }
                }
                Err(gone) => return Err(gone),
            };
            let finding = self.judge(Category::Libraries, &observed);
            let class = finding.original_class.unwrap_or(finding.class);
            all_image &= class == Class::Image;
            self.findings.push(finding.process(subject.process.clone()));
        }
        if anonymous {
            all_image = false;
            let name = "executable memory without a file";
            self.findings.push(
                Finding::new(Category::Libraries, Class::MemoryOnly, name)
                    .low()
                    .evidence("normal for a just-in-time compiler")
                    .process(subject.process.clone()),
            );
        }
        Ok(all_image)
    }

    /// Resolve a path the way the process would, without leaving its root.
    fn locate(&mut self, subject: &Subject, path: &[u8]) -> Result<Located, ProcError> {
        let cwd = subject.dir.read_link("cwd")?;
        let path = runtimes::absolute(&cwd, path);
        if let Some(mount) = mountinfo::mount_for(&subject.view.mounts, &path)
            && !hash::is_local(&mount.fstype)
        {
            let fs = String::from_utf8_lossy(&mount.fstype).into_owned();
            return Ok(Located::Refused(format!(
                "it is on {fs}, where reading could hang"
            )));
        }
        let root = subject.dir.open_path("root")?;
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        let how = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
        let file = match openat2(&root, &path, flags, Mode::empty(), how) {
            Ok(file) => file,
            Err(Errno::NOENT | Errno::NOTDIR) => return Ok(Located::Missing),
            Err(e) => return Ok(Located::Refused(e.to_string())),
        };
        Ok(match FileType::from_raw_mode(fstat(&file)?.st_mode) {
            FileType::RegularFile => {
                // Symlinks were followed, so ask the kernel for the real path
                let real = self.proc.path_of(&file).unwrap_or(path);
                Located::File(self.observe_open(&file, real, None, subject.view.host_root)?)
            }
            FileType::Directory => Located::Directory {
                image: mount_id(&file)
                    .and_then(|id| self.mounts.get(&id))
                    .is_some_and(|(dev, _)| self.backend.serves(*dev)),
            },
            _ => Located::Special,
        })
    }

    /// Report environment variables that make a program load other code.
    fn redirects(&mut self, subject: &Subject, runtime: Option<Runtime>) -> Result<(), ProcError> {
        let environ = subject.dir.read("environ")?;
        for redirect in runtimes::redirects(runtime, &environ) {
            let finding = |evidence: String| {
                Finding::new(
                    Category::Environment,
                    Class::Unverifiable,
                    &redirect.variable,
                )
                .evidence(evidence)
                .process(subject.process.clone())
            };
            let paths = match &redirect.target {
                Target::Paths(paths) => paths,
                Target::Options => {
                    let text = "it passes options, which can load any code".to_owned();
                    self.findings.push(finding(text));
                    continue;
                }
                Target::Function => {
                    let text = "a shell function, run in place of any command by its name";
                    self.findings.push(finding(text.to_owned()));
                    continue;
                }
            };
            for path in paths {
                let shown = redact::command_line(std::slice::from_ref(path));
                if runtimes::has_expansion(path) {
                    self.findings
                        .push(finding(format!("points at {shown}, not followed")));
                    continue;
                }
                match self.locate(subject, path)? {
                    Located::File(file) => {
                        let found = self.judge(Category::Environment, &file);
                        match (found.class, found.approval) {
                            (Class::Image, _) => {}
                            (_, approval) => {
                                let mut finding =
                                    finding(format!("points outside the image, at {shown}"))
                                        .digest(found.digest);
                                if let Some(approval) = approval {
                                    finding.allow(approval);
                                }
                                self.findings.push(finding);
                            }
                        }
                    }
                    Located::Directory { image: true } => {}
                    // It can have been loaded from there before
                    Located::Missing => self
                        .findings
                        .push(finding(format!("points at {shown}, which isn't there now"))),
                    Located::Directory { image: false } | Located::Special => {
                        self.findings
                            .push(finding(format!("points outside the image, at {shown}")));
                    }
                    Located::Refused(why) => {
                        self.findings
                            .push(finding(format!("points at {shown}, not followed: {why}")));
                    }
                }
            }
        }
        Ok(())
    }

    /// Report what an image runtime was told to run, if that isn't from the
    /// image as well.
    fn runtime(&mut self, subject: &Subject, runtime: Runtime) -> Result<(), ProcError> {
        let args = subject.dir.cmdline()?;
        // Whatever the arguments say, the shell can be reading this. But any
        // process can open a file by this number, so they are looked at too.
        let mut script = None;
        if runtime == Runtime::Shell && subject.dir.has(BASH_SCRIPT_FD) {
            let file = subject.dir.open_path(BASH_SCRIPT_FD)?;
            if FileType::from_raw_mode(fstat(&file)?.st_mode) == FileType::RegularFile {
                let (file, _) = self.observe(subject, BASH_SCRIPT_FD, None)?;
                self.script(subject, &args, &file);
                script = Some(file.path);
            }
        }
        if args.is_empty() {
            self.unverifiable(subject, &args, "it has no command line to read");
            return Ok(());
        }
        for code in runtimes::code(runtime, &args) {
            match code {
                Code::Inline => self.unverifiable(subject, &args, "code on the command line"),
                Code::Stdin => self.stdin(subject, &args)?,
                Code::Unresolved(what) => {
                    let what = redact::command_line(&[what.into_bytes()]);
                    self.unverifiable(subject, &args, &format!("{what}, not followed to a file"));
                }
                Code::File(path) => {
                    // An argument like any other, if it turns out not to be
                    // a file
                    let shown = redact::command_line(std::slice::from_ref(&path));
                    match self.locate(subject, &path)? {
                        Located::File(file) => self.script(subject, &args, &file),
                        Located::Directory { image: true } => {}
                        Located::Directory { image: false } | Located::Special => self
                            .unverifiable(
                                subject,
                                &args,
                                &format!("code from {shown}, outside the image"),
                            ),
                        // The script that was reported above, deleted since
                        Located::Missing
                            if script
                                == Some(runtimes::absolute(
                                    &subject.dir.read_link("cwd")?,
                                    &path,
                                )) => {}
                        Located::Missing => self.unverifiable(
                            subject,
                            &args,
                            &format!("code from {shown}, which isn't there now"),
                        ),
                        Located::Refused(why) => self.unverifiable(
                            subject,
                            &args,
                            &format!("code from {shown}, not read: {why}"),
                        ),
                    }
                }
            }
        }
        Ok(())
    }

    fn script(&mut self, subject: &Subject, args: &[Vec<u8>], file: &Observed) {
        let mut finding = self.judge(Category::Runtimes, file).low();
        if finding.class != Class::Image {
            finding = finding.evidence(self.command_line(args));
        }
        self.findings.push(finding.process(subject.process.clone()));
    }

    fn stdin(&mut self, subject: &Subject, args: &[Vec<u8>]) -> Result<(), ProcError> {
        if !subject.dir.has(STDIN) {
            self.unverifiable(subject, args, "its standard input is closed");
            return Ok(());
        }
        let stat = fstat(subject.dir.open_path(STDIN)?)?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::CharacterDevice => {
                let major = rustix::fs::major(stat.st_rdev);
                if PSEUDO_TERMINALS.contains(&major) || TERMINALS.contains(&major) {
                    self.coverage.interactive_runtimes += 1;
                } else {
                    self.unverifiable(subject, args, "it was given no code to run");
                }
            }
            FileType::RegularFile => {
                let (file, _) = self.observe(subject, STDIN, None)?;
                self.script(subject, args, &file);
            }
            _ => self.unverifiable(subject, args, "code from standard input"),
        }
        Ok(())
    }

    fn unverifiable(&mut self, subject: &Subject, args: &[Vec<u8>], why: &str) {
        let mut finding = Finding::new(Category::Runtimes, Class::Unverifiable, &subject.name)
            .low()
            .evidence(why)
            .evidence(self.command_line(args));
        match self.unit_approval(subject) {
            Some(Ok(approval)) => finding.allow(approval),
            Some(Err(why)) => finding = finding.evidence(why),
            None => {}
        }
        self.findings.push(finding.process(subject.process.clone()));
    }

    fn command_line(&self, args: &[Vec<u8>]) -> String {
        match self.command_lines {
            CommandLines::Redacted => redact::command_line(args),
            CommandLines::Hash => {
                let digest = hash::of_bytes(Algorithm::Sha256, &args.join(&0));
                format!("command line digest {digest}")
            }
        }
    }

    /// Approval through the service the process belongs to, or why an entry
    /// for that service doesn't count.
    fn unit_approval(&self, subject: &Subject) -> Option<Result<Approval, String>> {
        let unit = containers::system_unit(&subject.cgroup)?;
        let approval = self.allow.unit(unit)?;
        let proof = match self.backend.manifest() {
            Some(manifest) => units::prove_from_image(self.host, unit, manifest),
            None => Err("there is no image to compare it with".into()),
        };
        Some(match proof {
            Ok(()) => Ok(approval.clone()),
            Err(why) => Err(format!("the allow list names {unit}, but {why}")),
        })
    }
}

fn describe(
    pid: u32,
    dir: &ProcDir,
    stat: &Stat,
    container: Option<&ContainerId>,
) -> Result<Process, ProcError> {
    Ok(Process {
        pid,
        parent: stat.ppid,
        uid: Some(dir.uid()?),
        name: Text::new(&stat.comm),
        container: container.map(|c| c.id.clone()),
    })
}

fn named_like_memory(path: &[u8]) -> bool {
    MEMORY_FILES.iter().any(|name| path.starts_with(name))
}

fn dev_of(st_dev: u64) -> Dev {
    (major(st_dev), minor(st_dev))
}

/// Find the kernel's mount for memory files by making one.
fn memory_dev() -> Option<Dev> {
    let flags = MemfdFlags::CLOEXEC | MemfdFlags::NOEXEC_SEAL;
    let file = memfd_create(c"seal-audit", flags).ok()?;
    Some(dev_of(fstat(file).ok()?.st_dev))
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::{fd::AsRawFd, unix::fs::symlink},
        path::{Path, PathBuf},
    };

    use super::*;
    use crate::{
        classify::tests::{FakeBackend, ROOT_DEV},
        collect::host,
        manifest::tests::content_digest,
    };

    /// A host with fake processes that run real files. The image has every
    /// file under the name it is made with, and [`Host::change`] makes one
    /// drift. All of it is on the root filesystem, which here serves more
    /// than the image, so that contents decide.
    struct Host {
        dir: tempfile::TempDir,
        image: Vec<String>,
        /// The filesystem that the mount table claims.
        fstype: &'static str,
        root_dev: Dev,
        allow: String,
        limits: Limits,
        /// The root filesystem claims to have the image's files only.
        serves: bool,
    }

    const PID: u32 = 20;
    const EXE: &str = "bin/tool";
    const BASH: &str = "bin/bash";
    const SCRIPT: &str = "bin/script";

    impl Host {
        fn new() -> Self {
            let mut host = Self {
                dir: tempfile::tempdir().unwrap(),
                image: vec![],
                fstype: "ext4",
                root_dev: ROOT_DEV,
                allow: "[]".into(),
                limits: Limits::default(),
                serves: false,
            };
            for name in [EXE, BASH, SCRIPT] {
                let path = host.path(name);
                host.write(name, &path);
                host.image.push(path);
            }
            host.process(PID, EXE, &["tool"]);
            host
        }

        fn real(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn path(&self, name: &str) -> String {
            self.real(name).to_str().unwrap().to_owned()
        }

        fn write(&self, name: &str, contents: &str) {
            let path = self.real(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        fn change(&self, name: &str) {
            self.write(name, "changed");
        }

        fn link(&self, name: &str, target: &str) {
            let path = self.real(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let _ = fs::remove_file(&path);
            symlink(target, path).unwrap();
        }

        /// Make a process, or change what one runs.
        fn process(&self, pid: u32, exe: &str, args: &[&str]) {
            let file = |name: &str, contents: &str| {
                self.write(&format!("proc/{pid}/{name}"), contents);
            };
            file("stat", &format!("{pid} (name) S 1 1 1 0 -1 0 0"));
            file("status", "Uid:\t0\t0\t0\t0\n");
            file("cgroup", "0::/system.slice/x.service\n");
            file("cmdline", &(args.join("\0") + "\0"));
            file("environ", "");
            file("maps", "");
            fs::create_dir_all(self.real(&format!("proc/{pid}/task/{pid}"))).unwrap();
            for (name, target) in [
                ("exe", self.path(exe).as_str()),
                ("cwd", "/"),
                ("root", "/"),
                ("ns/mnt", "mnt:[1]"),
            ] {
                self.link(&format!("proc/{pid}/{name}"), target);
            }
        }

        fn scan(&self) -> Scanned {
            let id = |path: &Path| mount_id(fs::File::open(path).unwrap()).unwrap();
            let (root, own) = (id(Path::new("/")), id(self.dir.path()));
            let ((major, minor), fs) = (self.root_dev, self.fstype);
            let mut table = format!("{root} 1 {major}:{minor} / / rw - {fs} x rw\n");
            if own != root {
                let at = self.dir.path().display();
                let dev = if self.serves {
                    format!("{major}:{minor}")
                } else {
                    "252:3".into()
                };
                table.push_str(&format!("{own} {root} {dev} / {at} rw - {fs} y rw\n"));
            }
            for pid in ProcFs::at(&self.real("proc")).unwrap().pids().unwrap() {
                self.write(&format!("proc/{pid}/mountinfo"), &table);
            }
            let sources = host::Host::fixture(self.dir.path());
            let image: Vec<_> = self.image.iter().map(String::as_str).collect();
            let backend = FakeBackend {
                serves: self.serves,
                ..FakeBackend::new(&image)
            };
            let manifest = backend.manifest().unwrap();
            let allow = AllowList::parse(self.allow.as_bytes(), manifest).unwrap();
            let mut scanner = Scanner::new(
                &sources,
                &backend,
                &allow,
                CommandLines::Redacted,
                self.limits.clone(),
            );
            scanner.scan_all().unwrap();
            Scanned {
                self_check: scanner.self_check(),
                root_is_forged: scanner.root_is_forged,
                findings: scanner.findings,
                coverage: scanner.coverage,
            }
        }
    }

    struct Scanned {
        findings: Vec<Finding>,
        coverage: Coverage,
        self_check: bool,
        root_is_forged: bool,
    }

    impl Scanned {
        /// What isn't from the image: class, subject and evidence.
        fn drift(&self) -> Vec<(Class, &str, String)> {
            let text = |f: &Finding| {
                let lines: Vec<_> = f.evidence.iter().map(|e| e.as_str()).collect();
                lines.join("; ")
            };
            self.findings
                .iter()
                .filter(|f| f.is_drift())
                .map(|f| (f.class, f.subject.as_str(), text(f)))
                .collect()
        }

        fn gaps(&self) -> Vec<&str> {
            self.coverage.gaps.iter().map(|g| g.why.as_str()).collect()
        }

        /// Exactly one thing isn't from the image, and nothing is a gap.
        fn only(&self, class: Class, evidence: &str) {
            let drift = self.drift();
            assert_eq!(drift.len(), 1, "{evidence}: {drift:?}");
            assert_eq!(drift[0].0, class, "{drift:?}");
            assert!(drift[0].2.contains(evidence), "{evidence}: {drift:?}");
            assert_eq!(self.gaps(), [""; 0]);
        }
    }

    #[test]
    fn image_files_are_no_drift() {
        let mut host = Host::new();
        host.process(21, BASH, &["bash", &host.path(SCRIPT)]);
        host.link("proc/self", "20");
        let scan = host.scan();
        assert_eq!(scan.drift(), []);
        assert_eq!(scan.gaps(), [""; 0]);
        assert_eq!(scan.coverage.processes_from_image, 2);
        assert!(scan.self_check);

        // The same path means something else below another root
        host.root_dev = (0, 99);
        let scan = host.scan();
        let classes: Vec<_> = scan.drift().iter().map(|d| d.0).collect();
        assert!(
            classes.contains(&Class::ImageContentElsewhere),
            "{classes:?}"
        );
        assert!(!scan.self_check);
    }

    #[test]
    fn finds_changed_files() {
        let host = Host::new();
        host.link("proc/self", "20");
        host.change(EXE);
        let scan = host.scan();
        scan.only(Class::UnverifiedFile, "");
        assert!(!scan.self_check);

        let host = Host::new();
        host.process(PID, BASH, &["bash", &host.path(SCRIPT)]);
        host.change(SCRIPT);
        host.scan().only(Class::UnverifiedFile, "bash ");
    }

    #[test]
    fn a_root_with_other_files_is_forged() {
        for (serves, change, expected) in [
            (true, false, false),
            (true, true, true),
            // A writable layer may have others
            (false, true, false),
        ] {
            let host = Host {
                serves,
                ..Host::new()
            };
            if change {
                host.change(EXE);
            }
            let scan = host.scan();
            assert_eq!(scan.drift().len(), usize::from(change));
            assert_eq!(scan.root_is_forged, expected);
        }
    }

    #[test]
    fn what_can_not_be_read_is_a_gap() {
        let mut host = Host::new();
        host.limits.file_size = 1;
        let scan = host.scan();
        assert_eq!(scan.drift().len(), 1);
        assert_eq!(scan.gaps(), ["larger than 1 bytes"]);

        let mut host = Host::new();
        host.fstype = "nfs4";
        let scan = host.scan();
        assert_eq!(scan.drift().len(), 1);
        assert!(scan.gaps()[0].contains("reading could hang"));

        let host = Host::new();
        host.write("proc/20/maps", "what is this\n");
        assert_eq!(host.scan().gaps(), ["1 lines not understood"]);
    }

    #[test]
    fn files_on_unknown_filesystems_are_not_asked() {
        // A real file of a mount that isn't in the table
        let host = Host::new();
        host.link("proc/20/exe", "/proc/version");
        let scan = host.scan();
        assert_eq!(scan.gaps(), [UNLISTED]);
        assert_eq!(scan.drift()[0].0, Class::UnverifiedFile);

        // Anyone can call a file on a mount of their own this
        let host = Host::new();
        host.write(
            "proc/20/maps",
            "1000-2000 r-xp 0 00:4d 7 /memfd:x (deleted)\n",
        );
        host.link("proc/20/map_files/1000-2000", "/memfd:x (deleted)");
        host.scan().only(Class::MemoryOnly, UNLISTED);

        // A real one is on the kernel's own mount, and is read
        let host = Host::new();
        let memory = memfd_create(c"x", MemfdFlags::CLOEXEC).unwrap();
        rustix::io::write(&memory, host.image[0].as_bytes()).unwrap();
        let link = format!("/proc/self/fd/{}", memory.as_raw_fd());
        host.link("proc/20/exe", &link);
        host.scan()
            .only(Class::MemoryOnly, "same contents as the image's");
    }

    #[test]
    fn finds_mapped_code() {
        let host = Host::new();
        host.write("proc/20/maps", "1000-2000 rwxp 0 00:00 0 \n");
        host.scan().only(Class::MemoryOnly, "just-in-time");

        // Only a mapping of the executable itself was reported already
        let host = Host::new();
        host.change("lib");
        let inode = rustix::fs::stat(host.real(EXE)).unwrap().st_ino;
        let lib = host.path("lib");
        let map = format!("1000-2000 r-xp 0 00:24 {inode} {lib}\n");
        host.write("proc/20/maps", &map);
        host.link("proc/20/map_files/1000-2000", &lib);
        host.scan().only(Class::UnverifiedFile, "");
    }

    #[test]
    fn a_dead_main_thread_does_not_hide_the_others() {
        let host = Host::new();
        host.process(21, EXE, &["tool"]);
        host.write("proc/20/stat", "20 (name) Z 1 1 1 0 -1 0 0");
        host.write("proc/20/task/21/x", "");
        host.change(EXE);
        let scan = host.scan();
        assert_eq!(scan.coverage.dead, 0);
        let pids: Vec<_> = scan
            .findings
            .iter()
            .flat_map(|f| &f.processes)
            .map(|p| p.pid)
            .collect();
        assert!(pids.contains(&PID), "{pids:?}");
    }

    /// Code that isn't in a file, each found through a shell from the image.
    #[test]
    fn finds_code_around_files() {
        let host = Host::new();
        let script = host.path(SCRIPT);
        let gone = host.path("gone");
        let cases = [
            (vec!["bash", "-c", "evil"], "", "code on the command line"),
            (vec!["bash", &gone], "", "which isn't there now"),
            (vec![""], "", "no command line"),
            (vec!["bash", &script], "BASH_ENV=/x/gone", "isn't there now"),
            (vec!["bash", &script], "BASH_ENV=$x", "not followed"),
            (
                vec!["bash", &script],
                "BASH_FUNC_ls%%=() { evil; }",
                "a shell function",
            ),
        ];
        for (args, environ, evidence) in cases {
            // With and without a file that only looks like the script
            for has_script in [false, true] {
                host.process(PID, BASH, &args);
                host.write("proc/20/environ", environ);
                if args[0].is_empty() {
                    host.write("proc/20/cmdline", "");
                }
                if has_script {
                    host.link("proc/20/fd/255", &script);
                } else {
                    let _ = fs::remove_file(host.real("proc/20/fd/255"));
                }
                host.scan().only(Class::Unverifiable, evidence);
            }
        }
    }

    #[test]
    fn only_a_proven_unit_is_approved() {
        let unit = "/usr/lib/systemd/system/x.service";
        let mut host = Host::new();
        host.allow = r#"[{"type":"unit","unit":"x.service","owner":"o","reason":"r"}]"#.into();
        host.process(PID, BASH, &["bash", "-c", "job"]);
        host.scan()
            .only(Class::Unverifiable, "the allow list names x.service, but");

        host.image.push(unit.into());
        host.write(&unit[1..], unit);
        host.write("proc/1/environ", "");
        let is_approved = |scan: &Scanned| {
            let mut allowed = scan.findings.iter().filter(|f| f.class == Class::Allowed);
            allowed.any(|f| f.processes.iter().any(|p| p.pid == PID))
        };
        assert!(is_approved(&host.scan()));
        host.write("etc/systemd/system/x.service.d/y.conf", "");
        assert!(!is_approved(&host.scan()));
    }

    #[test]
    fn a_file_is_approved_by_its_contents() {
        let mut host = Host::new();
        host.change(EXE);
        host.allow = format!(
            r#"[{{"type":"file","digest":"{}","owner":"o","reason":"r"}}]"#,
            content_digest("changed")
        );
        assert_eq!(host.scan().drift(), []);
        host.write(EXE, "changed again");
        host.scan().only(Class::UnverifiedFile, "");
    }

    /// Processes that can't be looked at are each counted for what they are;
    /// only one that is alive makes the scan incomplete.
    #[test]
    fn counts_what_it_could_not_look_at() {
        let host = tempfile::tempdir().unwrap();
        let root = host.path().join("proc");
        let stats = [
            (2, "2 (kthreadd) S 0 0 0 0 -1 2129984 0"),
            (10, "10 (zombie) Z 1 10 10 0 -1 0 0"),
            (11, "11 (alive) S 1 11 11 0 -1 0 0"),
            (12, "what is this"),
        ];
        for (pid, stat) in stats {
            let dir = root.join(pid.to_string());
            fs::create_dir_all(dir.join("task").join(pid.to_string())).unwrap();
            fs::write(dir.join("stat"), stat).unwrap();
        }
        // Exited between the listing and the first read
        fs::create_dir(root.join("13")).unwrap();

        let sources = host::Host::fixture(host.path());
        let (backend, allow) = (FakeBackend::new(&[]), AllowList::default());
        let mut scanner = Scanner::new(
            &sources,
            &backend,
            &allow,
            CommandLines::Redacted,
            Limits::default(),
        );
        scanner.scan_all().unwrap();
        let coverage = &scanner.coverage;
        assert_eq!(coverage.kernel_threads, 1);
        assert_eq!(coverage.dead, 1);
        // PID 1 is only there for its root
        assert_eq!(coverage.vanished, 2);
        assert_eq!(coverage.processes, 0);
        let gaps: Vec<_> = coverage.gaps.iter().map(|g| g.what.as_str()).collect();
        assert_eq!(gaps, ["process 11", "process 12"]);
        assert!(!scanner.self_check());
    }
}
