//! fs-verity digests that always carry their algorithm.

use std::{fmt, str::FromStr};

use anyhow::{Context, Result, bail};
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue, Sha512HashValue};
use serde::{Deserialize, Serialize};

/// An fs-verity hash algorithm, with the 4096-byte blocks composefs uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Sha256,
    Sha512,
}

impl Algorithm {
    /// The spelling composefs uses in the `composefs.digest=` argument.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256-12",
            Self::Sha512 => "sha512-12",
        }
    }

    const fn hex_len(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    /// Guess the algorithm of a bare hex digest from its length, which is all
    /// `composefs=<hex>` and a mount's `composefs:<hex>` source give.
    fn from_hex_len(len: usize) -> Option<Self> {
        [Self::Sha256, Self::Sha512]
            .into_iter()
            .find(|a| a.hex_len() == len)
    }
}

/// An fs-verity digest, written `sha512-12:<hex>`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum Digest {
    Sha256(Sha256HashValue),
    Sha512(Sha512HashValue),
}

impl Digest {
    pub fn algorithm(&self) -> Algorithm {
        match self {
            Self::Sha256(_) => Algorithm::Sha256,
            Self::Sha512(_) => Algorithm::Sha512,
        }
    }

    pub fn to_hex(&self) -> String {
        match self {
            Self::Sha256(d) => d.to_hex(),
            Self::Sha512(d) => d.to_hex(),
        }
    }

    /// Parse a hex digest whose algorithm follows from its length.
    pub fn from_bare_hex(hex: &str) -> Result<Self> {
        let algorithm = Algorithm::from_hex_len(hex.len())
            .with_context(|| format!("no fs-verity digest has {} hex digits", hex.len()))?;
        Self::from_hex(algorithm, hex)
    }

    pub fn from_hex(algorithm: Algorithm, hex: &str) -> Result<Self> {
        Ok(match algorithm {
            Algorithm::Sha256 => {
                Self::Sha256(Sha256HashValue::from_hex(hex).context("bad sha256 digest")?)
            }
            Algorithm::Sha512 => {
                Self::Sha512(Sha512HashValue::from_hex(hex).context("bad sha512 digest")?)
            }
        })
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm().name(), self.to_hex())
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Digest {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let (algorithm, hex) = s
            .split_once(':')
            .context("a digest is written ALGORITHM:HEX, such as sha512-12:<hex>")?;
        let algorithm = match algorithm {
            "sha256-12" => Algorithm::Sha256,
            "sha512-12" => Algorithm::Sha512,
            other => bail!("unknown digest algorithm {other:?}"),
        };
        Self::from_hex(algorithm, hex)
    }
}

impl Serialize for Digest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse()
            .map_err(|e| serde::de::Error::custom(format!("{e:#}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_what_names_its_algorithm() {
        let (h256, h512) = ("ab".repeat(32), "cd".repeat(64));
        let ok = [format!("sha256-12:{h256}"), format!("sha512-12:{h512}")];
        for s in ok {
            assert_eq!(s.parse::<Digest>().unwrap().to_string(), s);
        }
        let bad = [
            h512.clone(),
            format!("sha512-12:{h256}"),
            format!("sha256-12:{h512}"),
            format!("sha512-16:{h512}"),
            format!("md5:{h256}"),
            format!("sha256-12:{}zz", "ab".repeat(31)),
            String::new(),
        ];
        for s in bad {
            assert!(s.parse::<Digest>().is_err(), "{s}");
        }
        assert_eq!(
            Digest::from_bare_hex(&h512).unwrap().algorithm(),
            Algorithm::Sha512
        );
        assert!(Digest::from_bare_hex("abcd").is_err());
    }
}
