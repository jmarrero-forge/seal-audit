//! Work out from a runtime's command line and environment what code it runs.
//!
//! The kernel only sees the interpreter at exec, so this is the one trace a
//! scan has of a script. The arguments are the process's to change, and a
//! file it names may have been replaced since it was read.

use super::mountinfo::is_under;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runtime {
    Shell,
    Python,
    Perl,
    Ruby,
    Node,
    Java,
}

impl Runtime {
    /// Recognise a runtime by the path the image gives its executable.
    pub fn from_path(path: &[u8]) -> Option<Self> {
        let name = path.rsplit(|b| *b == b'/').next()?;
        let name = std::str::from_utf8(name).ok()?;
        // python3.12, perl5.40.2, node-22
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
        Some(match base {
            "sh" | "bash" | "rbash" | "dash" | "ksh" | "mksh" | "zsh" => Self::Shell,
            "python" | "platform-python" => Self::Python,
            "perl" => Self::Perl,
            "ruby" | "ruby-mri" => Self::Ruby,
            "node" | "nodejs" => Self::Node,
            "java" => Self::Java,
            _ => return None,
        })
    }
}

/// Code a runtime was told to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    /// A script, module directory or jar, as spelled on the command line.
    File(Vec<u8>),
    /// The code is in the arguments.
    Inline,
    /// The code comes from standard input.
    Stdin,
    /// Code that was named, but not by a path this tool can follow.
    Unresolved(String),
}

/// What an argument scanner finds in one option.
enum Opt {
    /// It takes no value, or has it attached.
    Alone,
    /// The next argument is its value.
    TakesNext,
    /// It ends the options and says what runs.
    Runs(Code),
    /// More code, next to the main program.
    Also(Code),
    /// The next argument is more code: a path.
    AlsoNext,
}

/// `args` is the whole command line, with the runtime itself first.
pub fn code(runtime: Runtime, args: &[Vec<u8>]) -> Vec<Code> {
    if runtime == Runtime::Java {
        return java(args);
    }
    let mut found = Vec::new();
    let mut rest = args.iter().skip(1);
    while let Some(arg) = rest.next() {
        let option = match (runtime, arg.as_slice()) {
            (_, b"-") if runtime != Runtime::Shell => Opt::Runs(Code::Stdin),
            // For a shell "-" ends the options, as "--" does everywhere
            (_, b"--" | b"-") => {
                found.push(rest.next().map_or(Code::Stdin, |a| Code::File(a.clone())));
                return found;
            }
            (Runtime::Shell, a) if a.starts_with(b"-") || a.starts_with(b"+") => shell_option(a),
            (Runtime::Python, a) if a.starts_with(b"-") => python_option(a, &mut rest),
            (Runtime::Perl | Runtime::Ruby, a) if a.starts_with(b"-") => perl_ruby_option(a),
            (Runtime::Node, a) if a.starts_with(b"-") => node_option(a),
            (Runtime::Node, b"inspect") => Opt::Alone,
            (_, a) => Opt::Runs(Code::File(a.to_vec())),
        };
        match option {
            Opt::Alone => {}
            Opt::TakesNext => {
                rest.next();
            }
            Opt::Also(code) => found.push(code),
            Opt::AlsoNext => found.extend(rest.next().map(|a| Code::File(a.clone()))),
            Opt::Runs(code) => {
                found.push(code);
                return found;
            }
        }
    }
    found.push(Code::Stdin);
    found
}

fn shell_option(arg: &[u8]) -> Opt {
    match arg {
        b"--rcfile" | b"--init-file" => Opt::AlsoNext,
        _ if arg.starts_with(b"--") => Opt::Alone,
        _ if arg[0] == b'-' && arg.contains(&b'c') => Opt::Runs(Code::Inline),
        _ if arg[0] == b'-' && arg.contains(&b's') => Opt::Runs(Code::Stdin),
        _ if arg.ends_with(b"o") || arg.ends_with(b"O") => Opt::TakesNext,
        _ => Opt::Alone,
    }
}

/// The -X option that says where compiled code is kept.
const PYTHON_CACHE_OPTION: &[u8] = b"pycache_prefix=";

fn python_option<'a>(arg: &[u8], rest: &mut impl Iterator<Item = &'a Vec<u8>>) -> Opt {
    if arg.starts_with(b"--") {
        return match arg {
            b"--check-hash-based-pycs" => Opt::TakesNext,
            _ => Opt::Alone,
        };
    }
    for (i, flag) in arg.iter().enumerate().skip(1) {
        let attached = &arg[i + 1..];
        return match flag {
            b'c' => Opt::Runs(Code::Inline),
            b'm' => {
                let module = if attached.is_empty() {
                    rest.next().map(Vec::as_slice).unwrap_or_default()
                } else {
                    attached
                };
                Opt::Runs(Code::Unresolved(format!(
                    "module {}",
                    String::from_utf8_lossy(module)
                )))
            }
            b'W' | b'X' => {
                let value = if attached.is_empty() {
                    rest.next().map_or(&b""[..], Vec::as_slice)
                } else {
                    attached
                };
                match value.strip_prefix(PYTHON_CACHE_OPTION) {
                    Some(path) if *flag == b'X' => Opt::Also(Code::File(path.to_vec())),
                    _ => Opt::Alone,
                }
            }
            _ => continue,
        };
    }
    Opt::Alone
}

fn perl_ruby_option(arg: &[u8]) -> Opt {
    if arg.starts_with(b"--") {
        return Opt::Alone;
    }
    for (i, flag) in arg.iter().enumerate().skip(1) {
        let attached = &arg[i + 1..];
        return match flag {
            b'e' | b'E' if arg[1..=i].iter().all(u8::is_ascii_alphanumeric) => {
                Opt::Runs(Code::Inline)
            }
            // Search paths and modules to load first
            b'I' | b'r' if attached.is_empty() => Opt::AlsoNext,
            b'I' | b'r' => Opt::Also(Code::File(attached.to_vec())),
            // `use lib`, which is -I spelled as a module
            b'M' | b'm' if attached.starts_with(b"lib=") => {
                Opt::Also(Code::File(attached[b"lib=".len()..].to_vec()))
            }
            // These take the rest of the argument
            b'M' | b'm' | b'i' | b'C' | b'D' | b'F' | b'x' | b'V' | b'K' => Opt::Alone,
            _ => continue,
        };
    }
    Opt::Alone
}

fn node_option(arg: &[u8]) -> Opt {
    let (name, value) = match arg.iter().position(|b| *b == b'=') {
        Some(i) => (&arg[..i], Some(&arg[i + 1..])),
        None => (arg, None),
    };
    match (name, value) {
        (b"-e" | b"--eval" | b"-p" | b"--print" | b"-pe", _) => Opt::Runs(Code::Inline),
        (b"-i" | b"--interactive", _) => Opt::Runs(Code::Stdin),
        (b"-r" | b"--require" | b"--import" | b"--loader" | b"--experimental-loader", None) => {
            Opt::AlsoNext
        }
        (b"--require" | b"--import" | b"--loader" | b"--experimental-loader", Some(v)) => {
            Opt::Also(Code::File(v.to_vec()))
        }
        // These files can set NODE_OPTIONS, and that can load any code
        (b"--env-file" | b"--env-file-if-exists" | b"--experimental-config-file", Some(v)) => {
            Opt::Also(Code::File(v.to_vec()))
        }
        (b"--env-file" | b"--env-file-if-exists" | b"--experimental-config-file", None) => {
            Opt::AlsoNext
        }
        (b"--run", _) => Opt::Runs(Code::Unresolved("a package script".into())),
        (b"-C" | b"--conditions" | b"--title", None) => Opt::TakesNext,
        _ => Opt::Alone,
    }
}

fn java(args: &[Vec<u8>]) -> Vec<Code> {
    let mut found = Vec::new();
    let mut has_classpath = false;
    let mut rest = args.iter().skip(1);
    let paths = |list: &[u8]| -> Vec<Code> {
        list.split(|b| *b == b':')
            // An empty entry is the working directory; "dir/*" is every jar in it
            .map(|p| match p {
                b"" => Code::File(b".".into()),
                p => Code::File(p.strip_suffix(b"/*").unwrap_or(p).to_vec()),
            })
            .collect()
    };
    // MODULE=PATH:PATH, which replaces classes of the runtime itself
    let patch = |value: &[u8]| match value.iter().position(|b| *b == b'=') {
        Some(at) => paths(&value[at + 1..]),
        None => vec![],
    };
    while let Some(arg) = rest.next() {
        match arg.as_slice() {
            b"-jar" => {
                found.extend(rest.next().map(|a| Code::File(a.clone())));
                return found;
            }
            b"-cp"
            | b"-classpath"
            | b"--class-path"
            | b"-p"
            | b"--module-path"
            | b"--upgrade-module-path" => {
                has_classpath = true;
                found.extend(rest.next().map(|a| paths(a)).unwrap_or_default());
            }
            b"-m" | b"--module" => return found,
            b"--patch-module" => found.extend(rest.next().map(|a| patch(a)).unwrap_or_default()),
            b"--add-modules" | b"--add-reads" | b"--add-exports" | b"--add-opens"
            | b"--limit-modules" | b"--source" => {
                rest.next();
            }
            a if a.starts_with(b"@") => found.push(Code::Unresolved("an argument file".into())),
            a if a.starts_with(b"-") => {
                for prefix in [&b"-javaagent:"[..], b"-agentpath:", b"-Xbootclasspath/a:"] {
                    if let Some(path) = a.strip_prefix(prefix) {
                        let end = path.iter().position(|b| *b == b'=');
                        found.push(Code::File(path[..end.unwrap_or(path.len())].to_vec()));
                    }
                }
                if let Some(value) = a.strip_prefix(b"--patch-module=") {
                    found.extend(patch(value));
                }
                for prefix in [&b"--class-path="[..], b"--module-path="] {
                    if let Some(list) = a.strip_prefix(prefix) {
                        has_classpath = true;
                        found.extend(paths(list));
                    }
                }
            }
            source if source.ends_with(b".java") => {
                found.push(Code::File(source.to_vec()));
                return found;
            }
            // A main class; without a class path it is looked up in the
            // working directory
            _ => {
                if !has_classpath {
                    found.push(Code::File(b".".into()));
                }
                return found;
            }
        }
    }
    found
}

/// How a variable's value names code.
enum Kind {
    /// Directories or files, separated by these bytes.
    Paths(&'static [u8]),
    /// Options for the runtime, which can load anything.
    Options,
}

/// Variables that make a trusted program load other code, and who reads them:
/// the dynamic linker for every process, or one runtime.
const VARIABLES: &[(&str, Option<Runtime>, Kind)] = &[
    ("LD_PRELOAD", None, Kind::Paths(b" :")),
    ("LD_AUDIT", None, Kind::Paths(b":")),
    ("LD_LIBRARY_PATH", None, Kind::Paths(b":;")),
    ("BASH_ENV", Some(Runtime::Shell), Kind::Paths(b"")),
    ("ENV", Some(Runtime::Shell), Kind::Paths(b"")),
    ("ZDOTDIR", Some(Runtime::Shell), Kind::Paths(b"")),
    ("PYTHONPATH", Some(Runtime::Python), Kind::Paths(b":")),
    ("PYTHONHOME", Some(Runtime::Python), Kind::Paths(b":")),
    (
        "PYTHONPYCACHEPREFIX",
        Some(Runtime::Python),
        Kind::Paths(b""),
    ),
    ("PYTHONUSERBASE", Some(Runtime::Python), Kind::Paths(b"")),
    ("PYTHONSTARTUP", Some(Runtime::Python), Kind::Paths(b"")),
    ("PERL5LIB", Some(Runtime::Perl), Kind::Paths(b":")),
    ("PERLLIB", Some(Runtime::Perl), Kind::Paths(b":")),
    ("PERL5DB", Some(Runtime::Perl), Kind::Options),
    ("PERL5OPT", Some(Runtime::Perl), Kind::Options),
    ("RUBYLIB", Some(Runtime::Ruby), Kind::Paths(b":")),
    ("GEM_HOME", Some(Runtime::Ruby), Kind::Paths(b"")),
    ("GEM_PATH", Some(Runtime::Ruby), Kind::Paths(b":")),
    ("RUBYOPT", Some(Runtime::Ruby), Kind::Options),
    ("NODE_PATH", Some(Runtime::Node), Kind::Paths(b":")),
    ("NODE_OPTIONS", Some(Runtime::Node), Kind::Options),
    ("CLASSPATH", Some(Runtime::Java), Kind::Paths(b":")),
    ("JAVA_TOOL_OPTIONS", Some(Runtime::Java), Kind::Options),
    ("JDK_JAVA_OPTIONS", Some(Runtime::Java), Kind::Options),
    ("_JAVA_OPTIONS", Some(Runtime::Java), Kind::Options),
];

/// Bash exports a function in a variable by this name. It takes the place of
/// any command that is called the same.
const FUNCTION_PREFIX: &[u8] = b"BASH_FUNC_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Paths(Vec<Vec<u8>>),
    /// Options for the runtime, which can load anything.
    Options,
    /// The value is the code.
    Function,
}

/// A variable that can redirect what a process loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub variable: Vec<u8>,
    pub target: Target,
}

/// Find redirecting variables in the contents of `/proc/PID/environ`.
pub fn redirects(runtime: Option<Runtime>, environ: &[u8]) -> Vec<Redirect> {
    let mut found = Vec::new();
    for entry in environ.split(|b| *b == 0) {
        let Some(eq) = entry.iter().position(|b| *b == b'=') else {
            continue;
        };
        let (name, value) = (&entry[..eq], &entry[eq + 1..]);
        if value.is_empty() {
            continue;
        }
        if runtime == Some(Runtime::Shell) && name.starts_with(FUNCTION_PREFIX) {
            found.push(Redirect {
                variable: name.to_vec(),
                target: Target::Function,
            });
            continue;
        }
        let known = VARIABLES
            .iter()
            .find(|(n, r, _)| n.as_bytes() == name && (r.is_none() || *r == runtime));
        let Some((variable, _, kind)) = known else {
            continue;
        };
        let target = match kind {
            Kind::Options => Target::Options,
            Kind::Paths(separators) => Target::Paths(
                value
                    .split(|b| separators.contains(b))
                    // An empty entry in a search path is the working directory,
                    // except in LD_PRELOAD and LD_AUDIT, which skip it
                    .filter(|p| !p.is_empty() || !matches!(*variable, "LD_PRELOAD" | "LD_AUDIT"))
                    .map(|p| {
                        if p.is_empty() {
                            b".".to_vec()
                        } else {
                            p.to_vec()
                        }
                    })
                    .collect(),
            ),
        };
        found.push(Redirect {
            variable: variable.as_bytes().to_vec(),
            target,
        });
    }
    found
}

/// Whether the dynamic linker expands something in this path that the tool
/// doesn't follow, such as `$ORIGIN`.
pub fn has_expansion(path: &[u8]) -> bool {
    path.contains(&b'$')
}

/// Make a path absolute, given the process's working directory.
pub fn absolute(cwd: &[u8], path: &[u8]) -> Vec<u8> {
    if path.starts_with(b"/") {
        return path.to_vec();
    }
    let mut full = cwd.to_vec();
    if !is_under(b"/", &full) {
        full.push(b'/');
    }
    full.extend_from_slice(path);
    full
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<Vec<u8>> {
        line.split(' ').map(|a| a.as_bytes().to_vec()).collect()
    }

    fn file(path: &str) -> Code {
        Code::File(path.as_bytes().to_vec())
    }

    #[test]
    fn recognises_runtimes() {
        let cases = [
            ("/usr/bin/bash", Some(Runtime::Shell)),
            ("/usr/bin/sh", Some(Runtime::Shell)),
            ("/usr/bin/python3.12", Some(Runtime::Python)),
            ("/usr/libexec/platform-python", Some(Runtime::Python)),
            ("/usr/bin/perl5.40.2", Some(Runtime::Perl)),
            ("/usr/bin/node-22", Some(Runtime::Node)),
            ("/usr/lib/jvm/x/bin/java", Some(Runtime::Java)),
            ("/usr/bin/ssh", None),
            ("/usr/bin/pythonic", None),
            ("/", None),
        ];
        for (path, expected) in cases {
            assert_eq!(Runtime::from_path(path.as_bytes()), expected, "{path}");
        }
    }

    #[test]
    fn finds_what_runs() {
        use Runtime::*;
        let module = |m: &str| Code::Unresolved(format!("module {m}"));
        let cases = [
            (Shell, "bash /var/x.sh -c", vec![file("/var/x.sh")]),
            (Shell, "/bin/sh -eu x.sh", vec![file("x.sh")]),
            (Shell, "bash -o pipefail x.sh", vec![file("x.sh")]),
            (Shell, "bash -euo pipefail x.sh", vec![file("x.sh")]),
            (Shell, "bash +O extglob x.sh", vec![file("x.sh")]),
            (Shell, "bash --norc -- -x.sh", vec![file("-x.sh")]),
            (
                Shell,
                "bash --rcfile /tmp/rc",
                vec![file("/tmp/rc"), Code::Stdin],
            ),
            (Shell, "bash -lc true", vec![Code::Inline]),
            (Shell, "bash -s arg", vec![Code::Stdin]),
            (Shell, "-bash", vec![Code::Stdin]),
            (
                Python,
                "python3 -Es /usr/sbin/tuned -l",
                vec![file("/usr/sbin/tuned")],
            ),
            (Python, "python3 -W ignore -Xdev a.py", vec![file("a.py")]),
            (Python, "python3 -c pass", vec![Code::Inline]),
            (Python, "python3 -Ic pass", vec![Code::Inline]),
            (
                Python,
                "python3 -m http.server 80",
                vec![module("http.server")],
            ),
            (Python, "python3 -mhttp.server", vec![module("http.server")]),
            (
                Python,
                "python3 -X pycache_prefix=/c -Xpycache_prefix=/d a.py",
                vec![file("/c"), file("/d"), file("a.py")],
            ),
            (Python, "python3 -", vec![Code::Stdin]),
            (Python, "python3", vec![Code::Stdin]),
            (
                Perl,
                "perl -w -I/opt/lib x.pl",
                vec![file("/opt/lib"), file("x.pl")],
            ),
            (Perl, "perl -lne print", vec![Code::Inline]),
            (Perl, "perl -Mstrict -i.bake x.pl", vec![file("x.pl")]),
            (
                Perl,
                "perl -Mlib=/var/x -MEvil x.pl",
                vec![file("/var/x"), file("x.pl")],
            ),
            (Ruby, "ruby -r ./a x.rb", vec![file("./a"), file("x.rb")]),
            (Ruby, "ruby -e 1", vec![Code::Inline]),
            (Node, "node --inspect app.js", vec![file("app.js")]),
            (
                Node,
                "node -r ./hook app.js",
                vec![file("./hook"), file("app.js")],
            ),
            (
                Node,
                "node --import=./hook app.js",
                vec![file("./hook"), file("app.js")],
            ),
            (Node, "node --eval 1", vec![Code::Inline]),
            (
                Node,
                "node --env-file=/e --env-file /f app.js",
                vec![file("/e"), file("/f"), file("app.js")],
            ),
            (
                Node,
                "node --run x",
                vec![Code::Unresolved("a package script".into())],
            ),
            (
                Java,
                "java -Xmx1g -jar /opt/a.jar -jar b",
                vec![file("/opt/a.jar")],
            ),
            (
                Java,
                "java -javaagent:/x.jar=opt -cp /a.jar:/lib/*: Main",
                vec![file("/x.jar"), file("/a.jar"), file("/lib"), file(".")],
            ),
            (
                Java,
                "java --patch-module java.base=/p --patch-module=a=/q:/r -m jdk.httpserver",
                vec![file("/p"), file("/q"), file("/r")],
            ),
            (Java, "java Main", vec![file(".")]),
            (Java, "java Main.java", vec![file("Main.java")]),
        ];
        for (runtime, line, expected) in cases {
            assert_eq!(code(runtime, &args(line)), expected, "{line}");
        }
    }

    #[test]
    fn finds_redirecting_variables() {
        let environ = b"HOME=/root\0LD_PRELOAD=/a.so /b.so\0LD_AUDIT=/c.so\0\
            LD_LIBRARY_PATH=/x::/y\0PYTHONPATH=/p\0BASH_ENV=/e:f\0NODE_OPTIONS=--require /n\0\
            PERL5LIB=\0junk\0XLD_PRELOAD=/z\0BASH_FUNC_ls%%=() { evil; }\0\
            PYTHONPYCACHEPREFIX=/c";
        let names = |runtime| -> Vec<_> {
            redirects(runtime, environ)
                .into_iter()
                .map(|r| String::from_utf8(r.variable).unwrap())
                .collect()
        };
        let linker = ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"];
        assert_eq!(names(None), linker);
        let with = |extra: &[&'static str]| [&linker[..], extra].concat();
        assert_eq!(
            names(Some(Runtime::Python)),
            with(&["PYTHONPATH", "PYTHONPYCACHEPREFIX"])
        );
        assert_eq!(
            names(Some(Runtime::Shell)),
            with(&["BASH_ENV", "BASH_FUNC_ls%%"])
        );
        assert_eq!(names(Some(Runtime::Node)), with(&["NODE_OPTIONS"]));
        assert_eq!(names(Some(Runtime::Perl)), linker);

        let all = redirects(Some(Runtime::Shell), environ);
        let paths = |i: usize| match &all[i].target {
            Target::Paths(paths) => paths.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(paths(0), [b"/a.so", b"/b.so"]);
        // The empty entry is the working directory
        assert_eq!(paths(2), [&b"/x"[..], b".", b"/y"]);
        assert_eq!(paths(3), [b"/e:f"]);
        assert_eq!(all[4].target, Target::Function);
    }

    #[test]
    fn makes_paths_absolute() {
        for (cwd, path, expected) in [
            ("/var/tmp", "x.sh", "/var/tmp/x.sh"),
            ("/", "x.sh", "/x.sh"),
            ("/var/tmp", "/x.sh", "/x.sh"),
        ] {
            assert_eq!(
                absolute(cwd.as_bytes(), path.as_bytes()),
                expected.as_bytes()
            );
        }
    }
}
