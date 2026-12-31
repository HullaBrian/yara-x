/*! Scans Time Travel Debugging (TTD) traces with YARA-X.

A TTD trace records everything a Windows program executed. Those created by
Microsoft's tools (`.run` files) and by the [Sogen] emulator (`.sogttd` files)
are supported. Their
memory is not in there in a form that can be scanned, but the writes to it can
be replayed. This crate finds the memory the program allocated or mapped, plus
the program's own image, rebuilds how their contents evolved, and scans the
states worth scanning. Something decrypted into a buffer and wiped right after
is found, while a memory dump would need to be taken at the right moment.

Every state is scanned on its own: offsets are relative to the start of the
region, and `filesize` is the size of the region. The `ttd` module tells rules
which region and moment they are looking at, it requires the `module` feature.

Microsoft's traces need `TTDReplay.dll` and `TTDReplayCPU.dll`, which are part
of WinDbg, and can be scanned only in 64-bits Windows. In other platforms
[`TraceScanner::scan`] returns [`Error::Unsupported`]. Sogen's traces don't need
anything else, and can be scanned everywhere.

[Sogen]: https://github.com/momo5502/sogen

# Example

```no_run
use yara_x_ttd::TraceScanner;

let rules = yara_x::compile(
    r#"rule test { strings: $a = "malicious" condition: $a }"#).unwrap();

let report = TraceScanner::new(&rules).scan("sample.run").unwrap();

for region in &report.regions {
    for rule in &region.rules {
        println!("{} {:#x} @ {}", rule.identifier, region.base, rule.first_seen);
    }
}
```
*/
#![deny(missing_docs)]

use std::fmt::{Display, Formatter};
use std::fs::File;
use std::io;
use std::io::Read;
use std::path::Path;

use thiserror::Error;

pub use report::{Dump, Match, RegionReport, Report, RuleMatch};
pub use scan::TraceScanner;
pub use schedule::Schedule;

mod entropy;
mod facts;
mod protection;
mod report;
mod scan;
mod schedule;
mod shadow;
mod sogen;
mod source;
mod writes;

#[cfg(ttd_replay)]
mod ffi;
#[cfg(ttd_replay)]
mod session;
#[cfg(not(ttd_replay))]
#[path = "session_unsupported.rs"]
mod session;

/// A position in a trace.
///
/// It is displayed as `sequence:steps`, both in hex, which is what the `!tt`
/// command in WinDbg expects. In Sogen's traces `sequence` is the number of
/// instructions executed, and `steps` is zero.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[repr(C)]
pub struct Position {
    /// First half of the position.
    pub sequence: u64,
    /// Second half of the position.
    pub steps: u64,
}

impl Display for Position {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:x}:{:x}", self.sequence, self.steps)
    }
}

/// Errors returned while scanning a trace.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Replaying Microsoft's traces is not possible in this platform.
    #[error("Microsoft TTD traces can be scanned only in 64-bits Windows")]
    Unsupported,
    /// The trace could not be opened or replayed.
    #[error("{0}")]
    Replay(String),
    /// The scan did not finish within the time set with
    /// [`TraceScanner::timeout`].
    #[error("timeout")]
    Timeout,
    /// Some region could not be scanned.
    #[error(transparent)]
    Scan(#[from] yara_x::errors::ScanError),
    /// A rule set could not be applied to a scanner.
    #[error(transparent)]
    Variable(#[from] yara_x::errors::VariableError),
}

/// Importance of a message passed to the callback set with
/// [`TraceScanner::on_log`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// The results are incomplete.
    Error,
    /// The results may be incomplete.
    Warning,
    /// What the scan is doing, for steps that can take long.
    Info,
    /// Details about how the scan went.
    Debug,
}

type LogFn = std::sync::Arc<dyn Fn(LogLevel, &str) + Send + Sync>;

/// The program that created a trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TraceKind {
    /// Microsoft's Time Travel Debugging.
    Microsoft,
    /// The Sogen emulator.
    Sogen,
}

/// Returns which kind of trace the file at `path` is, judging by its header,
/// or `None` if it's not a trace.
pub fn trace_kind<P: AsRef<Path>>(path: P) -> io::Result<Option<TraceKind>> {
    let mut magic = [0_u8; 8];
    match File::open(path)?.read_exact(&mut magic) {
        Ok(()) if magic.starts_with(b"TTDLog\0") => {
            Ok(Some(TraceKind::Microsoft))
        }
        Ok(()) if magic.starts_with(sogen::format::MAGIC) => {
            Ok(Some(TraceKind::Sogen))
        }
        Ok(()) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err),
    }
}

/// Returns true if the file at `path` is a TTD trace, judging by its header.
pub fn is_trace<P: AsRef<Path>>(path: P) -> io::Result<bool> {
    Ok(trace_kind(path)?.is_some())
}

#[cfg(all(test, ttd_replay, feature = "cpp-tests"))]
#[test]
fn cpp_tests() {
    unsafe extern "C" {
        fn yrx_ttd_run_cpp_tests() -> i32;
    }
    // SAFETY: takes no arguments and catches every exception.
    let ran = unsafe { yrx_ttd_run_cpp_tests() };
    assert!(ran > 0, "some C++ test failed, see above");
}
