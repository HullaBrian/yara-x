/*! What the program did during the recording, for the `ttd` module. */
use std::collections::{BTreeSet, HashMap};

use yara_x::mods::ttd;
use yara_x::mods::ttd::Ttd;
use yara_x::mods::ttd_trace::Trace;

use super::Session;
use super::format::{EXECUTE, HOST_WRITE, Module, Syscall, WRITE};
use crate::facts::Facts;
use crate::{Error, LogLevel};

const MAX_ARGUMENTS: usize = 12;
/// Arguments after the fourth are in the stack, after the return address and
/// the space reserved for the first four.
const REGISTER_ARGUMENTS: usize = 4;
const FIRST_STACK_ARGUMENT: u64 = 0x28;

const CURRENT_PROCESS: u64 = u64::MAX;
const EXECUTABLE_PROTECTION: u64 = 0xf0;
const MACHINE_I386: u64 = 0x14c;

type Arguments = [Option<u64>; MAX_ARGUMENTS];

enum Operation {
    Allocate,
    Map,
    Protect,
    Release,
    Write,
}

/// Returns what a system call does with the memory of a process, and the
/// position of the arguments with the process, and either the protection or
/// the number of bytes. Positions start at zero.
fn operation(name: &str) -> Option<(Operation, usize, usize)> {
    Some(match name {
        "NtAllocateVirtualMemory" => (Operation::Allocate, 0, 5),
        "NtAllocateVirtualMemoryEx" => (Operation::Allocate, 0, 4),
        "NtMapViewOfSection" => (Operation::Map, 1, 9),
        "NtMapViewOfSectionEx" => (Operation::Map, 1, 6),
        "NtProtectVirtualMemory" => (Operation::Protect, 0, 3),
        "NtFreeVirtualMemory" => (Operation::Release, 0, 3),
        "NtUnmapViewOfSection" => (Operation::Release, 0, 1),
        "NtUnmapViewOfSectionEx" => (Operation::Release, 0, 1),
        "NtWriteVirtualMemory" => (Operation::Write, 0, 3),
        _ => return None,
    })
}

/// A write to a stack slot that some system call used for an argument.
struct SlotWrite {
    event: u64,
    slot: u64,
    start: u8,
    len: u8,
    bytes: [u8; 8],
}

/// Functions exported by all the modules.
struct Exports {
    /// Index of the module and name of the function.
    functions: Vec<(usize, String)>,
    by_address: HashMap<u64, Vec<usize>>,
    /// True for modules that are part of Windows.
    is_system: Vec<bool>,
}

/// What was found in one chunk of events.
#[derive(Default)]
struct ChunkFacts {
    slot_writes: Vec<SlotWrite>,
    /// Number of calls per function.
    calls: HashMap<usize, u64>,
    /// First instruction executed by each thread, as thread, event and
    /// address. Where it came from is in some previous chunk.
    first: Vec<(u64, u64, u64)>,
    /// Address of the last instruction executed by each thread.
    last: HashMap<u64, u64>,
}

impl Session {
    pub(super) fn behavior(
        &self,
        syscalls: Vec<Syscall>,
        names: HashMap<u64, String>,
        main: Option<usize>,
    ) -> Result<Facts, Error> {
        if syscalls.iter().any(|s| s.registers.is_none()) {
            (self.log)(
                LogLevel::Warning,
                "the trace was recorded by a version of Sogen that doesn't \
                 store the arguments of system calls, rules that look at them \
                 won't match",
            );
        }

        let is_32bit = match main {
            Some(main) => {
                self.file.module_machines()?.get(main) == Some(&MACHINE_I386)
            }
            None => false,
        };

        let exports = self.exports()?;
        let chunks = self.chunk_facts(&exports, &syscalls)?;
        let arguments = arguments(&syscalls, &chunks);

        let mut trace = Trace::new(is_32bit);
        for (syscall, arguments) in syscalls.iter().zip(&arguments) {
            if let Some(name) = names.get(&syscall.id) {
                trace.add_syscall(name, arguments);
            }
        }
        for (function, count) in self.count_calls(&exports, chunks) {
            let (module, name) = &exports.functions[function];
            trace.add_calls(&self.modules[*module].name, name, count);
        }

        let mut output = Ttd::new();
        output.arch = Some(if is_32bit { "x86" } else { "x64" }.to_owned());
        for m in &self.modules {
            let mut module = ttd::Module::new();
            module.set_name(m.name.clone());
            module.set_path(m.path.clone());
            module.set_base(m.base);
            module.set_size(m.size);
            module.loaded_at =
                Some(crate::Position::from(m.loaded).into()).into();
            output.modules.push(module);
        }
        output.other_processes =
            other_processes(&syscalls, &names, &arguments);

        Ok(Facts::new(output, trace))
    }

    fn exports(&self) -> Result<Exports, Error> {
        let mut functions = Vec::new();
        let mut by_address = HashMap::<u64, Vec<usize>>::new();
        for (i, exports) in self.file.exports()?.into_iter().enumerate() {
            let Some(module) = self.modules.get(i) else { break };
            for (address, name) in exports {
                by_address
                    .entry(module.base.wrapping_add(address as u64))
                    .or_default()
                    .push(functions.len());
                functions.push((i, name));
            }
        }
        let is_system = self
            .modules
            .iter()
            .map(|module| {
                let path = module.path.to_lowercase().replace('/', "\\");
                path.contains("\\windows\\")
            })
            .collect();
        Ok(Exports { functions, by_address, is_system })
    }

    /// Goes through all the events once.
    fn chunk_facts(
        &self,
        exports: &Exports,
        syscalls: &[Syscall],
    ) -> Result<Vec<ChunkFacts>, Error> {
        let slots: BTreeSet<u64> = syscalls
            .iter()
            .filter_map(|s| s.registers.as_ref())
            .flat_map(|r| stack_arguments(r.stack_pointer))
            .collect();
        let (first_slot, last_slot) = (
            slots.first().copied().unwrap_or(u64::MAX),
            slots.last().copied().unwrap_or(0),
        );
        let switches = self.file.thread_switches()?;

        self.map_chunks(|chunk, data| {
            let mut facts = ChunkFacts::default();
            let mut block = None;
            let mut next_switch = switches
                .partition_point(|(at, _)| at.event <= chunk.first_event);
            let thread_before =
                |next: usize| next.checked_sub(1).map_or(0, |i| switches[i].1);
            let mut thread = thread_before(next_switch);
            let mut previous = None;

            self.file.for_each(chunk, data, |event| {
                while switches
                    .get(next_switch)
                    .is_some_and(|(at, _)| at.event <= event.number)
                {
                    next_switch += 1;
                    if let Some(ip) = previous.take() {
                        facts.last.insert(thread, ip);
                    }
                    thread = thread_before(next_switch);
                    previous = facts.last.get(&thread).copied();
                }

                if event.kind == EXECUTE {
                    match previous {
                        Some(from) => {
                            for f in self.called(
                                exports,
                                event.number,
                                from,
                                event.ip,
                            ) {
                                *facts.calls.entry(f).or_default() += 1;
                            }
                        }
                        None => {
                            facts.first.push((thread, event.number, event.ip))
                        }
                    }
                    previous = Some(event.ip);
                    return Ok(());
                }

                let end = event.address.saturating_add(event.size);
                if event.kind & (WRITE | HOST_WRITE) == 0
                    || event.address >= last_slot.saturating_add(8)
                    || end <= first_slot
                {
                    return Ok(());
                }
                let mut touched = slots
                    .range(event.address.saturating_sub(7)..end)
                    .copied()
                    .peekable();
                if touched.peek().is_none() {
                    return Ok(());
                }
                let Some(bytes) = self.bytes(&event, &mut block)? else {
                    return Ok(());
                };
                for slot in touched {
                    let from = slot.max(event.address);
                    let to = slot.saturating_add(8).min(end);
                    let bytes = &bytes[(from - event.address) as usize
                        ..(to - event.address) as usize];
                    let mut write = SlotWrite {
                        event: event.number,
                        slot,
                        start: (from - slot) as u8,
                        len: bytes.len() as u8,
                        bytes: [0; 8],
                    };
                    write.bytes[..bytes.len()].copy_from_slice(bytes);
                    facts.slot_writes.push(write);
                }
                Ok(())
            })?;

            if let Some(ip) = previous {
                facts.last.insert(thread, ip);
            }
            Ok(facts)
        })
    }

    /// Returns the functions called when the execution goes from one address
    /// to another. Only calls made by the program's own code count.
    fn called<'a>(
        &'a self,
        exports: &'a Exports,
        event: u64,
        from: u64,
        to: u64,
    ) -> impl Iterator<Item = usize> + 'a {
        let is_loaded = move |module: &Module| {
            module.loaded.event <= event
                && module.unloaded.is_none_or(|at| event < at.event)
        };
        exports.by_address.get(&to).into_iter().flatten().copied().filter(
            move |&function| {
                let target = exports.functions[function].0;
                if !is_loaded(&self.modules[target]) {
                    return false;
                }
                let caller = self
                    .modules
                    .iter()
                    .position(|m| m.contains(from) && is_loaded(m));
                caller.is_none_or(|caller| {
                    caller != target && !exports.is_system[caller]
                })
            },
        )
    }

    /// Adds up the calls found in each chunk.
    fn count_calls(
        &self,
        exports: &Exports,
        chunks: Vec<ChunkFacts>,
    ) -> HashMap<usize, u64> {
        let mut calls = HashMap::new();
        let mut last = HashMap::new();
        for chunk in chunks {
            for (function, count) in chunk.calls {
                *calls.entry(function).or_default() += count;
            }
            for (thread, event, to) in chunk.first {
                let Some(from) = last.get(&thread) else { continue };
                for function in self.called(exports, event, *from, to) {
                    *calls.entry(function).or_default() += 1;
                }
            }
            last.extend(chunk.last);
        }
        calls
    }
}

/// Returns the addresses of the arguments that a system call has in the stack.
fn stack_arguments(stack_pointer: u64) -> impl Iterator<Item = u64> {
    (0..(MAX_ARGUMENTS - REGISTER_ARGUMENTS) as u64).map(move |i| {
        stack_pointer.wrapping_add(FIRST_STACK_ARGUMENT).wrapping_add(i * 8)
    })
}

/// Returns the arguments of each system call. Those in the stack are the last
/// thing written there before the call.
fn arguments(syscalls: &[Syscall], chunks: &[ChunkFacts]) -> Vec<Arguments> {
    let mut writes = chunks.iter().flat_map(|c| &c.slot_writes).peekable();
    // The contents of each slot, and which of its bytes are known.
    let mut slots = HashMap::<u64, ([u8; 8], u8)>::new();

    syscalls
        .iter()
        .map(|syscall| {
            while let Some(write) =
                writes.next_if(|write| write.event < syscall.at.event)
            {
                let (bytes, known) = slots.entry(write.slot).or_default();
                let (start, len) = (write.start as usize, write.len as usize);
                bytes[start..start + len].copy_from_slice(&write.bytes[..len]);
                for i in start..start + len {
                    *known |= 1 << i;
                }
            }

            let mut arguments = [None; MAX_ARGUMENTS];
            let Some(registers) = &syscall.registers else {
                return arguments;
            };
            for (to, from) in arguments.iter_mut().zip(registers.arguments) {
                *to = Some(from);
            }
            for (to, slot) in arguments[REGISTER_ARGUMENTS..]
                .iter_mut()
                .zip(stack_arguments(registers.stack_pointer))
            {
                // Many arguments have 32 bits, what is after them doesn't
                // need to be known.
                *to = slots
                    .get(&slot)
                    .filter(|(_, known)| known & 0xf == 0xf)
                    .map(|(bytes, _)| u64::from_le_bytes(*bytes));
            }
            arguments
        })
        .collect()
}

/// Returns what the program did to the memory of other processes.
fn other_processes(
    syscalls: &[Syscall],
    names: &HashMap<u64, String>,
    arguments: &[Arguments],
) -> Vec<ttd::ProcessActivity> {
    // In the order they were used.
    let mut processes: Vec<ttd::ProcessActivity> = Vec::new();

    for (syscall, arguments) in syscalls.iter().zip(arguments) {
        let Some((operation, handle, detail)) =
            names.get(&syscall.id).and_then(|name| operation(name))
        else {
            continue;
        };
        let Some(handle) = arguments[handle] else { continue };
        // Negative statuses are errors.
        if handle == CURRENT_PROCESS || (syscall.result as i32) < 0 {
            continue;
        }

        let index = processes
            .iter()
            .position(|p| p.handle() == handle)
            .unwrap_or_else(|| {
                let mut process = ttd::ProcessActivity::new();
                process.set_handle(handle);
                process.first_at =
                    Some(crate::Position::from(syscall.at).into()).into();
                process.set_allocations(0);
                process.set_mappings(0);
                process.set_protections(0);
                process.set_writes(0);
                process.set_releases(0);
                process.set_executable(0);
                process.set_bytes_written(0);
                processes.push(process);
                processes.len() - 1
            });

        let process = &mut processes[index];
        let detail = arguments[detail].unwrap_or(0);
        let executable = (detail & EXECUTABLE_PROTECTION != 0) as u32;
        match operation {
            Operation::Allocate => {
                process.set_allocations(process.allocations() + 1);
                process.set_executable(process.executable() + executable);
            }
            Operation::Map => {
                process.set_mappings(process.mappings() + 1);
                process.set_executable(process.executable() + executable);
            }
            Operation::Protect => {
                process.set_protections(process.protections() + 1);
                process.set_executable(process.executable() + executable);
            }
            Operation::Release => {
                process.set_releases(process.releases() + 1);
            }
            Operation::Write => {
                process.set_writes(process.writes() + 1);
                process.set_bytes_written(
                    process.bytes_written().saturating_add(detail),
                );
            }
        }
    }
    processes
}
