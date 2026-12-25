//! Collectors: each reads one part of the system, from handles that tests can
//! have on fixtures. They only read, and run no commands.

pub mod host;
pub mod kernel;
pub mod maps;
pub mod mountinfo;
pub mod mounts;
pub mod procfs;
pub mod tree;
