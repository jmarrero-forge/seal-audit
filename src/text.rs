//! Text the audited user controls: file names, process names, command lines.
//!
//! Everything of that kind goes into the report as [`Text`], which is escaped
//! when it is made. The human output and the JSON therefore share one spelling
//! that can't move the cursor, add a line, or reorder what is around it.

use std::fmt;

use serde::Serialize;

/// Longest text kept, in characters; paths are at most 4096 bytes on Linux.
const MAX_CHARS: usize = 4096;

/// Escaped, length-capped text that is safe to print on a terminal.
///
/// A backslash is `\\`, a byte that isn't UTF-8 is `\xNN`, and any character
/// that isn't a letter, a digit or printable ASCII is `\u{N}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Text(String);

impl Text {
    pub fn new(bytes: impl AsRef<[u8]>) -> Self {
        let mut out = String::new();
        let mut chars = 0;
        let mut kept = 0;
        let bytes = bytes.as_ref();
        'chunks: for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                if chars == MAX_CHARS {
                    break 'chunks;
                }
                match c {
                    '\\' => out.push_str("\\\\"),
                    ' '..='~' => out.push(c),
                    c if !c.is_ascii() && c.is_alphanumeric() => out.push(c),
                    c => out.extend(c.escape_unicode()),
                }
                chars += 1;
                kept += c.len_utf8();
            }
            for byte in chunk.invalid() {
                if chars == MAX_CHARS {
                    break 'chunks;
                }
                out.push_str(&format!("\\x{byte:02x}"));
                chars += 1;
                kept += 1;
            }
        }
        if kept < bytes.len() {
            out.push_str(&format!("...[{} bytes cut]", bytes.len() - kept));
        }
        Self(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

impl From<&str> for Text {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_everything_that_could_forge_output() {
        let cases: &[(&[u8], &str)] = &[
            (b"/usr/bin/bash", "/usr/bin/bash"),
            (b"a b", "a b"),
            ("/home/jos\u{e9}".as_bytes(), "/home/jos\u{e9}"),
            (b"x\nSealed: yes", "x\\u{a}Sealed: yes"),
            (b"x\r\t", "x\\u{d}\\u{9}"),
            (b"\x1b[2J\x1b]0;t\x07", "\\u{1b}[2J\\u{1b}]0;t\\u{7}"),
            // C1 control characters are terminal escapes too
            ("\u{9b}2J".as_bytes(), "\\u{9b}2J"),
            // Right-to-left override, zero-width space
            ("a\u{202e}b\u{200b}".as_bytes(), "a\\u{202e}b\\u{200b}"),
            // An escape spelled out in a name stays distinguishable from ours
            (b"\\u{a}", "\\\\u{a}"),
            (b"\xff\xfe", "\\xff\\xfe"),
            (b"", ""),
        ];
        for (input, expected) in cases {
            assert_eq!(Text::new(input).as_str(), *expected, "{input:?}");
        }
    }

    #[test]
    fn caps_length() {
        let text = Text::new(vec![b'a'; MAX_CHARS + 10]);
        assert!(text.as_str().ends_with("a...[10 bytes cut]"));
        let exact = Text::new(vec![b'a'; MAX_CHARS]);
        assert_eq!(exact.as_str().len(), MAX_CHARS);
    }
}
