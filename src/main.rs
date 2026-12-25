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
mod seal;
mod text;

fn main() {}
