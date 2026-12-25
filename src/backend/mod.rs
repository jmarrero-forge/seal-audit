//! What answers "is this from the trusted image?".

pub mod composefs;

use crate::{collect::mountinfo::Dev, manifest::Manifest, seal::Seal};

pub trait Backend {
    fn seal(&self) -> &Seal;

    /// The image's file list, if it could be tied to the running root.
    fn manifest(&self) -> Option<&Manifest>;

    /// The root filesystem's device number.
    fn root_dev(&self) -> Option<Dev>;

    /// Whether this filesystem claims to have the image's files and no other.
    /// That is no proof: root can make a mount that says the same, and move
    /// it below every process.
    fn serves(&self, dev: Dev) -> bool;
}
