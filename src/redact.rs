//! Command lines carry passwords and tokens, and a report is read by more
//! people than `/proc` is. Hide what looks like a secret, then truncate.
//!
//! This is a list of known patterns, so it can miss a secret. It errs towards
//! hiding too much.

const HIDDEN: &str = "[redacted]";
/// Longest command line kept in a report, in characters.
const MAX_COMMAND_LINE: usize = 256;

/// A name containing one of these, in any case, has a secret as its value.
const SECRET_NAMES: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "access-key",
    "accesskey",
    "private_key",
    "private-key",
    "credential",
    "authorization",
    "bearer",
    "cookie",
    "session",
];
/// Prefixes of tokens that are recognisable by themselves.
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "AKIA",
    "ASIA",
    "sk-",
    "sk_",
    "eyJ",
    "hf_",
    "npm_",
    "pypi-",
    "AIza",
];
/// Options with a secret as their value, whose names are too short or common
/// to look for inside others.
const SECRET_OPTIONS: &[&str] = &["-auth", "--auth", "-key", "--key"];
const USER_OPTIONS: &[&str] = &["-u", "--user", "--proxy-user"];
const HEADER_OPTIONS: &[&str] = &["-H", "--header", "--proxy-header"];
const MIN_TOKEN: usize = 12;
/// A run of this many mixed letters and digits is taken for a key.
const MIN_OPAQUE: usize = 32;

/// The command line as it may appear in a report, apart from escaping.
pub fn command_line(args: &[Vec<u8>]) -> String {
    let mut words = Vec::with_capacity(args.len());
    let mut hide_next = false;
    let mut previous = String::new();
    for arg in args {
        let arg = String::from_utf8_lossy(arg);
        let option = std::mem::replace(&mut previous, arg.to_string());
        if std::mem::take(&mut hide_next) {
            words.push(HIDDEN.to_owned());
            continue;
        }
        if arg.contains(':') {
            if USER_OPTIONS.contains(&option.as_str()) {
                words.push(hide_password(&arg));
                continue;
            }
            if HEADER_OPTIONS.contains(&option.as_str()) {
                words.push(hide_header(&arg));
                continue;
            }
        }
        let (text, value_follows) = redact(&arg);
        // Only an option's value can be the next argument
        hide_next = value_follows && (arg.starts_with('-') || arg.ends_with(':'));
        words.push(text);
    }
    let line = words.join(" ");
    match line.char_indices().nth(MAX_COMMAND_LINE) {
        Some((cut, _)) => format!("{}...", &line[..cut]),
        None => line,
    }
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-')
}

/// Characters that end an unquoted value.
fn ends_value(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | ',' | ';' | '&' | '|' | ')' | '}' | ']'
        )
}

/// Redact one argument, which may itself be a script. The flag says that a
/// secret's name was the last thing in it.
fn redact(arg: &str) -> (String, bool) {
    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    while let Some(c) = rest.chars().next() {
        if !is_name_char(c) {
            if let Some((userinfo, after)) = url_userinfo(rest) {
                out.push_str("://");
                out.push_str(&hide_password(userinfo));
                rest = after;
                continue;
            }
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let end = rest.find(|c| !is_name_char(c)).unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        if is_opaque_token(word) {
            out.push_str(HIDDEN);
            // The rest of a token such as a JWT has dots in it
            rest =
                after.trim_start_matches(|c| is_name_char(c) || matches!(c, '.' | '/' | '+' | '='));
            continue;
        }
        let is_first = out.is_empty();
        out.push_str(word);
        rest = after;
        if HEADER_OPTIONS.contains(&word) {
            let (separator, value) = split_separator(rest);
            let end = match separator.chars().last() {
                Some(quote @ ('"' | '\'')) => value.find(quote),
                // "--header=Name: value" is one argument by itself
                _ if is_first => None,
                _ => value.find(ends_value),
            }
            .unwrap_or(value.len());
            if value[..end].contains(':') {
                out.push_str(separator);
                out.push_str(&hide_header(&value[..end]));
                rest = &value[end..];
            }
            continue;
        }
        if USER_OPTIONS.contains(&word) {
            let value = rest.trim_start_matches([' ', '=']);
            let end = value.find(ends_value).unwrap_or(value.len());
            if value[..end].contains(':') {
                out.push_str(&rest[..rest.len() - value.len()]);
                out.push_str(&hide_password(&value[..end]));
                rest = &value[end..];
            }
            continue;
        }
        if !is_secret_name(word) {
            continue;
        }
        if rest.is_empty() {
            return (out, true);
        }
        let (separator, value) = split_separator(rest);
        // "--token abc" separates with a space, "the password is" doesn't
        if separator.contains(['=', ':']) || (word.starts_with('-') && !separator.is_empty()) {
            out.push_str(separator);
            if value.is_empty() {
                return (out, true);
            }
            out.push_str(HIDDEN);
            rest = skip_value(word, value, separator);
        }
    }
    (out, false)
}

fn is_secret_name(word: &str) -> bool {
    let word = word.to_ascii_lowercase();
    SECRET_OPTIONS.contains(&word.as_str()) || SECRET_NAMES.iter().any(|n| word.contains(n))
}

fn is_opaque_token(word: &str) -> bool {
    if word.len() >= MIN_TOKEN && TOKEN_PREFIXES.iter().any(|p| word.starts_with(p)) {
        return true;
    }
    word.len() >= MIN_OPAQUE
        && word.contains(|c: char| c.is_ascii_uppercase())
        && word.contains(|c: char| c.is_ascii_lowercase())
        && word.contains(|c: char| c.is_ascii_digit())
}

/// Split off what stands between a name and its value, up to and including
/// the value's opening quote.
fn split_separator(rest: &str) -> (&str, &str) {
    let end = rest
        .find(|c: char| !(c.is_whitespace() || matches!(c, '=' | ':' | '>' | '"' | '\'' | ']')))
        .unwrap_or(rest.len());
    rest.split_at(end)
}

fn skip_value<'a>(name: &str, value: &'a str, separator: &str) -> &'a str {
    let end = match separator.chars().last() {
        Some(quote @ ('"' | '\'')) => value.find(quote),
        // The value of an Authorization header is "Basic abc", two words
        _ if name.to_ascii_lowercase().contains("authorization") => value.find(['"', '\'', '\n']),
        _ => value.find(ends_value),
    };
    &value[end.unwrap_or(value.len())..]
}

/// For text at a `://`, the user and password in front of the host.
fn url_userinfo(rest: &str) -> Option<(&str, &str)> {
    let after = rest.strip_prefix("://")?;
    let end = after
        .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\'' | '?' | '#'))
        .unwrap_or(after.len());
    let at = after[..end].rfind('@')?;
    Some(after.split_at(at))
}

fn hide_password(userinfo: &str) -> String {
    match userinfo.split_once(':') {
        Some((user, _)) => format!("{user}:{HIDDEN}"),
        // A lone token before the @ is a secret as well
        None => HIDDEN.to_owned(),
    }
}

/// Any header can hold a secret, so only its name is kept.
fn hide_header(header: &str) -> String {
    let name = header.split(':').next().unwrap_or_default();
    format!("{name}: {HIDDEN}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> String {
        let args: Vec<_> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
        command_line(&args)
    }

    #[test]
    fn hides_known_secret_patterns() {
        let secret = "hunter2";
        let cases: &[(&[&str], &str)] = &[
            (
                &["x", "--password=hunter2", "y"],
                "x --password=[redacted] y",
            ),
            (
                &["x", "--password", "hunter2", "y"],
                "x --password [redacted] y",
            ),
            (&["x", "DB_PASSWD=hunter2"], "x DB_PASSWD=[redacted]"),
            (
                &["python3", "-c", "login('bob', password='hunter2')"],
                "python3 -c login('bob', password='[redacted]')",
            ),
            (
                &["python3", "-c", "d = {\"api_key\": \"hunter2 and more\"}"],
                "python3 -c d = {\"api_key\": \"[redacted]\"}",
            ),
            (
                &["bash", "-c", "app --token hunter2 --port 80"],
                "bash -c app --token [redacted] --port 80",
            ),
            (
                &["bash", "-c", "curl -u bob:hunter2 http://h/"],
                "bash -c curl -u bob:[redacted] http://h/",
            ),
            (
                &["bash", "-c", "curl https://bob:hunter2@host/x"],
                "bash -c curl https://bob:[redacted]@host/x",
            ),
            (
                &["bash", "-c", "curl https://hunter2@host/x"],
                "bash -c curl https://[redacted]@host/x",
            ),
            (
                &["bash", "-c", "curl -H 'Authorization: Basic hunter2' h"],
                "bash -c curl -H 'Authorization: [redacted]' h",
            ),
            (
                &["bash", "-c", "curl 'http://h/?token=hunter2&x=1'"],
                "bash -c curl 'http://h/?token=[redacted]&x=1'",
            ),
            // Split over two arguments
            (&["x", "-u", "bob:hunter2", "y"], "x -u bob:[redacted] y"),
            (&["x", "--auth", "hunter2", "y"], "x --auth [redacted] y"),
            (&["x", "--key=hunter2", "y"], "x --key=[redacted] y"),
            (
                &["x", "--header", "X-Key: a hunter2", "y"],
                "x --header X-Key: [redacted] y",
            ),
            (
                &["x", "--header=X-Key: a hunter2", "y"],
                "x --header=X-Key: [redacted] y",
            ),
            (
                &["bash", "-c", "curl -H \"X-Key: hunter2\" -H X-Id:hunter2 h"],
                "bash -c curl -H \"X-Key: [redacted]\" -H X-Id: [redacted] h",
            ),
            (
                &["bash", "-c", "os.environ['SECRET'] = 'hunter2'"],
                "bash -c os.environ['SECRET'] = '[redacted]'",
            ),
        ];
        for (args, expected) in cases {
            let got = line(args);
            assert_eq!(got, *expected);
            assert!(!got.contains(secret), "{got}");
        }
    }

    #[test]
    fn hides_tokens_without_a_name() {
        for token in [
            "ghp_0123456789abcdefghij",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sflKxwRJ",
            "AKIAIOSFODNN7EXAMPLE",
            "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MDEyMzQ1Ng",
        ] {
            assert_eq!(line(&["x", token, "y"]), "x [redacted] y");
        }
    }

    #[test]
    fn leaves_ordinary_command_lines_alone() {
        for args in [
            &["python3", "-c", "while True: time.sleep(1)"][..],
            &["bash", "/var/tmp/run.sh", "--user", "bob", "-v"],
            &["bash", "/usr/bin/keyboard", "--keymap", "us", "-H", "x"],
            &[
                "bash",
                "-c",
                "cat /usr/share/doc/README; echo https://host/a@b",
            ],
        ] {
            assert_eq!(line(args), args.join(" "));
        }
    }

    #[test]
    fn redacts_before_it_truncates() {
        let long = format!(
            "{} --password=hunter2",
            "a ".repeat(MAX_COMMAND_LINE / 2 - 8)
        );
        let got = line(&["bash", "-c", &long]);
        assert!(!got.contains("hunter2") && !got.contains("hunt"), "{got}");
        assert!(got.ends_with("..."), "{got}");
    }
}
