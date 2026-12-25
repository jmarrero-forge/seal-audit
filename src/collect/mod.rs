//! Collectors: each reads one part of the system, from handles that tests can
//! have on fixtures. They only read, and run no commands.

pub mod containers;
pub mod host;
pub mod kernel;
pub mod maps;
pub mod mountinfo;
pub mod mounts;
pub mod process;
pub mod procfs;
pub mod runtimes;
pub mod tree;
pub mod units;
