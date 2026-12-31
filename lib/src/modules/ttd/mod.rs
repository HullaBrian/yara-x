/*! YARA module that describes a Time Travel Debugging trace.

A trace is not scanned as a file. Its memory is rebuilt at many positions, and
each of those snapshots is scanned on its own. The code that does so (the
`yara-x-ttd` crate) knows the facts this module exposes, and hands them over
with every snapshot:

- What fits in the module's structure is set with
  [`crate::Scanner::set_module_output`].
- What functions query, which can be large and is the same for all the snapshots
  in a trace, is shared through [`crate::ScanOptions::set_ttd_trace`].

When scanning anything else every field and function is undefined.
*/
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::compiler::RegExpId;
use crate::mods::prelude::*;
use crate::modules::protos::ttd::*;

#[cfg(test)]
mod tests;

/// What a program did during a whole Time Travel Debugging recording, as
/// queried by the functions in the `ttd` module.
#[derive(Debug, Default)]
pub struct Trace {
    /// Arguments are compared as 32-bits values if true.
    is_32bit: bool,
    /// Arguments of every call to each system call.
    syscalls: FxHashMap<String, Vec<Vec<Option<u64>>>>,
    /// Number of calls per function name. Each item contains the name of the
    /// module, in lowercase.
    calls: FxHashMap<String, Vec<(String, u64)>>,
}

impl Trace {
    /// Creates a trace where nothing happened.
    ///
    /// `is_32bit` indicates whether the recorded program is a 32-bits one.
    pub fn new(is_32bit: bool) -> Self {
        Self { is_32bit, ..Default::default() }
    }

    /// Adds a call to the system call `name`.
    ///
    /// Arguments that are not known are `None`.
    pub fn add_syscall(&mut self, name: &str, args: &[Option<u64>]) {
        match self.syscalls.get_mut(name) {
            Some(calls) => calls.push(args.to_vec()),
            None => {
                self.syscalls.insert(name.to_owned(), vec![args.to_vec()]);
            }
        }
    }

    /// Adds `count` calls to a `function` exported by `module`.
    pub fn add_calls(&mut self, module: &str, function: &str, count: u64) {
        self.calls
            .entry(function.to_owned())
            .or_default()
            .push((module.to_lowercase(), count));
    }
}

/// The trace associated to the current scan, if any.
#[derive(Default)]
pub(crate) struct State(pub(crate) Option<Arc<Trace>>);

fn trace(ctx: &ScanContext) -> Option<Arc<Trace>> {
    ctx.module_state::<State>().0.clone()
}

fn main(_ctx: &mut ModuleContext, _data: &[u8]) -> Result<Ttd, ModuleError> {
    Ok(Ttd::new())
}

/// Most functions in `kernel32.dll` are also in `kernelbase.dll`, where their
/// code is. Which one a program ends up calling depends on how it was built and
/// on the version of Windows, and it's the same function.
fn same_library(a: &str, b: &str) -> bool {
    let is_kernel = |name| matches!(name, "kernel32.dll" | "kernelbase.dll");
    a == b || (is_kernel(a) && is_kernel(b))
}

fn total<'a>(counts: impl Iterator<Item = &'a (String, u64)>) -> i64 {
    counts
        .map(|(_, count)| *count)
        .fold(0_u64, u64::saturating_add)
        .try_into()
        .unwrap_or(i64::MAX)
}

/// Returns how many times the program made the system call `name`.
#[module_export(name = "syscalls")]
fn syscalls_str(ctx: &ScanContext, name: RuntimeString) -> Option<i64> {
    let trace = trace(ctx)?;
    let name = name.to_str(ctx).ok()?;
    Some(trace.syscalls.get(name).map_or(0, |calls| calls.len() as i64))
}

/// Returns how many system calls with a name matching `regexp` the program
/// made.
#[module_export(name = "syscalls")]
fn syscalls_regexp(ctx: &ScanContext, regexp: RegExpId) -> Option<i64> {
    let trace = trace(ctx)?;
    Some(
        trace
            .syscalls
            .iter()
            .filter(|(name, _)| ctx.regexp_matches(regexp, name.as_bytes()))
            .map(|(_, calls)| calls.len() as i64)
            .sum(),
    )
}

/// Returns how many times the program made the system call `name` with `value`
/// as its argument number `arg`. The first argument is number 1.
///
/// If no call is known to have that value, but the argument was not recorded
/// in some of them, the result is undefined.
#[module_export(name = "syscalls")]
fn syscalls_arg(
    ctx: &ScanContext,
    name: RuntimeString,
    arg: i64,
    value: i64,
) -> Option<i64> {
    let trace = trace(ctx)?;
    let name = name.to_str(ctx).ok()?;
    let index = usize::try_from(arg.checked_sub(1)?).ok()?;
    let value = value as u64;
    // In 32-bits programs -1 is 0xFFFFFFFF. In 64-bits programs, arguments
    // from the fifth onwards are in the stack, and compilers don't initialize
    // the upper half of those that are 32-bits long. Whether an argument is
    // that long is not known, but for values that need more bits it's not.
    let half = trace.is_32bit || (index >= 4 && u32::try_from(value).is_ok());
    let mask = if half { u32::MAX as u64 } else { u64::MAX };

    let Some(calls) = trace.syscalls.get(name) else {
        return Some(0);
    };

    let mut count = 0;
    let mut unknown = false;
    for args in calls {
        match args.get(index).copied().flatten() {
            Some(arg) => count += (arg & mask == value & mask) as i64,
            None => unknown = true,
        }
    }
    (count > 0 || !unknown).then_some(count)
}

/// Returns how many times the program's own code called `function`, in any
/// library.
#[module_export(name = "calls")]
fn calls_str(ctx: &ScanContext, function: RuntimeString) -> Option<i64> {
    let trace = trace(ctx)?;
    let function = function.to_str(ctx).ok()?;
    Some(trace.calls.get(function).map_or(0, |c| total(c.iter())))
}

/// Returns how many times the program's own code called library functions with
/// a name matching `regexp`.
#[module_export(name = "calls")]
fn calls_regexp(ctx: &ScanContext, regexp: RegExpId) -> Option<i64> {
    let trace = trace(ctx)?;
    Some(total(
        trace
            .calls
            .iter()
            .filter(|(name, _)| ctx.regexp_matches(regexp, name.as_bytes()))
            .flat_map(|(_, counts)| counts),
    ))
}

/// Returns how many times the program's own code called `function` in the
/// library `module`. The case of `module` doesn't matter, and neither does
/// whether it's `kernel32.dll` or `kernelbase.dll`.
#[module_export(name = "calls")]
fn calls_module(
    ctx: &ScanContext,
    module: RuntimeString,
    function: RuntimeString,
) -> Option<i64> {
    let trace = trace(ctx)?;
    let module = module.to_str(ctx).ok()?.to_lowercase();
    let function = function.to_str(ctx).ok()?;
    Some(trace.calls.get(function).map_or(0, |counts| {
        total(counts.iter().filter(|(name, _)| same_library(name, &module)))
    }))
}

register_module!("ttd", Ttd, main);
