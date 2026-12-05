//! SSD Guard Linux backend (step 16): device probing (/sys, /proc/mountinfo,
//! /dev/disk/by-uuid), volume mapping, O_DIRECT file IO with futimens
//! metadata restore, read-only raw device access.
//!
//! Implements the sg-core platform traits with plain Linux syscalls
//! (ARCHITECTURE.md). Every module is `#[cfg(target_os = "linux")]`: the
//! crate stays a workspace member on every host and compiles empty
//! elsewhere (all `#[cfg]` stays inside sg-win/sg-linux; sg-core never
//! carries it).

#[cfg(target_os = "linux")]
pub mod fileio;
#[cfg(target_os = "linux")]
pub mod probe;
#[cfg(target_os = "linux")]
pub mod raw;
#[cfg(target_os = "linux")]
pub mod volume;

#[cfg(target_os = "linux")]
pub use fileio::LinuxFileExt;
#[cfg(target_os = "linux")]
pub use probe::LinuxProbe;
#[cfg(target_os = "linux")]
pub use raw::LinuxBlockDevice;
