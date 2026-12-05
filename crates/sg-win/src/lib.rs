//! SSD Guard Windows backend: probe, volume mapping, direct IO, raw read,
//! native SMART (NVMe + SAT pass-through + SNT vendor transports for
//! NVMe-over-USB bridges, DECISIONS.md D6-3 + revision 4).
//! Implements the sg-core platform traits with windows-rs (ARCHITECTURE.md).
//!
//! Every module is `#[cfg(windows)]`: the crate stays a workspace member on
//! every host and compiles empty elsewhere (the `windows` crate cannot
//! build on non-Windows targets; all `#[cfg]` stays inside sg-win/sg-linux,
//! sg-core never carries it).

#[cfg(windows)]
pub mod ata;
#[cfg(windows)]
pub mod fileio;
#[cfg(windows)]
pub mod nvme;
#[cfg(windows)]
pub mod probe;
#[cfg(windows)]
pub mod raw;
#[cfg(windows)]
pub mod snt;
#[cfg(windows)]
pub mod volume;

#[cfg(windows)]
pub use ata::NativeSelftestWin;
#[cfg(windows)]
pub use fileio::{direct_read, direct_write, hide_dir, AlignedBuffer, WindowsFileExt};
#[cfg(windows)]
pub use nvme::NativeSmartWin;
#[cfg(windows)]
pub use probe::WindowsProbe;
#[cfg(windows)]
pub use raw::WindowsBlockDevice;
