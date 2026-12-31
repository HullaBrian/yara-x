/*! The container that Sogen stores its traces in.

Written from the description of the format in Sogen's documentation
(`docs/ttd-poc.md`), it doesn't contain code from Sogen, whose license is not
compatible with this one.

Everything read from a trace is untrusted. Offsets, sizes and counts are
checked before being used.
*/
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use crate::Error;

pub(crate) const MAGIC: &[u8] = b"SOGTTD";

/// Kinds of events.
pub(crate) const READ: u8 = 1;
pub(crate) const WRITE: u8 = 2;
pub(crate) const EXECUTE: u8 = 4;
/// Writes made by the emulator, like those in the output of a system call.
pub(crate) const HOST_WRITE: u8 = 8;

/// The largest size accepted for anything decompressed at once.
const MAX_DECOMPRESSED: u64 = 1 << 30;
/// The same, for the state of the whole program.
const MAX_STATE: u64 = 16 << 30;

const TAG_IRREGULAR_STEP: u8 = 0x10;
/// In executes, a code identifier follows. In reads, the value is known.
const TAG_EXTRA: u8 = 0x20;
/// Accesses larger than this store their data in bulk blocks.
const MAX_INLINE: u64 = 16;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u64)]
pub(crate) enum Section {
    Chunks = 1,
    Checkpoints = 2,
    Code = 4,
    Bulk = 5,
    Manifest = 6,
    Syscalls = 8,
    Modules = 9,
    Threads = 10,
    Exports = 11,
    ModuleMachines = 15,
    ThreadStacks = 16,
    MemoryRegions = 17,
    CheckpointMemory = 18,
    SyscallRegisters = 22,
    Views = 31,
}

pub(crate) fn corrupt(what: &str) -> Error {
    Error::Replay(format!("the Sogen trace is corrupt: {what}"))
}

/// Reads values one after another.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (bytes, rest) = self
            .data
            .split_at_checked(len)
            .ok_or_else(|| corrupt("unexpected end of data"))?;
        self.data = rest;
        Ok(bytes)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }

    pub fn varint(&mut self) -> Result<u64, Error> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(corrupt("a number is too long"))
    }

    /// Reads a signed number, as something to add with wrapping.
    pub fn zigzag(&mut self) -> Result<u64, Error> {
        let value = self.varint()?;
        Ok((value >> 1) ^ (value & 1).wrapping_neg())
    }

    pub fn string(&mut self) -> Result<String, Error> {
        let len = self.varint()?;
        self.string_of(len as usize)
    }

    pub fn string_of(&mut self, len: usize) -> Result<String, Error> {
        Ok(String::from_utf8_lossy(self.bytes(len)?).into_owned())
    }

    /// Splits what's next into `N` streams, given their sizes.
    pub fn streams<const N: usize>(
        &mut self,
    ) -> Result<[Reader<'a>; N], Error> {
        let mut sizes = [0; N];
        for size in &mut sizes {
            *size = self.u64()?;
        }
        let mut streams = [const { Reader { data: &[] } }; N];
        for (stream, size) in streams.iter_mut().zip(sizes) {
            *stream = Reader::new(self.bytes(size as usize)?);
        }
        Ok(streams)
    }

    /// Returns `count` as a capacity. Every item takes one byte or more, which
    /// limits how many can be there.
    pub fn capacity(&self, count: u64) -> usize {
        (count as usize).min(self.data.len())
    }
}

/// Some position in the events, and the matching number of instructions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Moment {
    /// Events recorded before.
    pub event: u64,
    pub step: u64,
}

impl Moment {
    /// Reads a moment stored as the difference with the previous one.
    pub fn advance(&mut self, reader: &mut Reader) -> Result<Self, Error> {
        self.step = self.step.wrapping_add(reader.varint()?);
        self.event = self.event.wrapping_add(reader.varint()?);
        Ok(*self)
    }
}

pub(crate) struct Chunk {
    pub first_event: u64,
    pub event_count: u64,
    offset: u64,
    size: u64,
}

struct Code {
    address: u64,
    size: u64,
}

pub(crate) struct Module {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub loaded: Moment,
    pub unloaded: Option<Moment>,
}

impl Module {
    pub fn contains(&self, address: u64) -> bool {
        address.wrapping_sub(self.base) < self.size
    }

    pub fn overlaps(&self, base: u64, size: u64) -> bool {
        self.base < base.saturating_add(size)
            && base < self.base.saturating_add(self.size)
    }
}

pub(crate) struct Syscall {
    /// Position of the instruction, and events recorded before its handler.
    pub at: Moment,
    /// Number of events that the handler produced.
    pub events: u64,
    pub id: u64,
    pub result: u64,
    pub registers: Option<SyscallRegisters>,
}

pub(crate) struct SyscallRegisters {
    /// The first four arguments.
    pub arguments: [u64; 4],
    pub stack_pointer: u64,
}

/// A range of memory as it became at some moment.
pub(crate) struct MemoryChange {
    pub at: Moment,
    pub address: u64,
    pub size: u64,
    /// `None` for free memory.
    pub allocation: Option<u64>,
    pub allocation_protection: u32,
    pub state: u32,
    pub kind: u32,
    pub protection: u32,
}

/// A view of a section whose views share their memory.
pub(crate) struct SectionView {
    pub section: u64,
    pub offset: u64,
    pub address: u64,
    pub size: u64,
    pub mapped: Moment,
    pub unmapped: Option<Moment>,
}

pub(crate) struct ThreadStack {
    pub limit: u64,
    pub base: u64,
}

/// The data of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Data<'a> {
    /// Not stored, or not decoded because it's not needed.
    None,
    Inline(&'a [u8]),
    Bulk {
        block: u64,
        offset: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Event<'a> {
    pub number: u64,
    pub step: u64,
    pub kind: u8,
    pub ip: u64,
    pub address: u64,
    pub size: u64,
    pub data: Data<'a>,
}

/// A bulk block while somebody uses it.
type CachedBlock = Mutex<Weak<Vec<u8>>>;

/// An open trace.
pub(crate) struct TraceFile {
    file: Mutex<File>,
    len: u64,
    version: u32,
    pub first_step: u64,
    /// Kinds of events that were recorded.
    pub kinds: u64,
    sections: HashMap<u64, (u64, u64)>,
    pub chunks: Vec<Chunk>,
    code: Vec<Code>,
    /// Location of each bulk block, and its contents while somebody uses them.
    bulk: Vec<((u64, u64), CachedBlock)>,
    /// Location of the state of the program when the recording started.
    initial_state: (u64, u64),
}

impl TraceFile {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let mut file = File::open(path).map_err(read_error)?;
        let len = file.metadata().map_err(read_error)?.len();

        let mut header = [0; 48];
        file.read_exact(&mut header).map_err(read_error)?;
        let mut header = Reader::new(&header);

        let version = header.bytes(8)?;
        let version = version
            .strip_prefix(MAGIC)
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.trim_end_matches('\0').parse::<u32>().ok())
            .ok_or_else(|| corrupt("bad header"))?;

        // Older ones don't say how the memory was allocated.
        if !(8..=10).contains(&version) {
            return Err(Error::Replay(format!(
                "version {version} of the Sogen trace format is not \
                 supported, only 8 to 10 are"
            )));
        }

        let _last_step = header.u64()?;
        let _event_count = header.u64()?;
        let kinds = header.u64()?;
        let section_count = header.u64()?;
        let section_table = header.u64()?;

        if section_table == 0 {
            return Err(Error::Replay(
                "the Sogen trace is not complete, the recording didn't finish"
                    .to_owned(),
            ));
        }

        let mut trace = Self {
            file: Mutex::new(file),
            len,
            version,
            first_step: 0,
            kinds,
            sections: HashMap::new(),
            chunks: Vec::new(),
            code: Vec::new(),
            bulk: Vec::new(),
            initial_state: (0, 0),
        };

        for [kind, offset, size] in
            trace.table((section_table, section_count))?
        {
            trace.sections.insert(kind, (offset, size));
        }

        let mut events = 0;
        for [first_event, event_count, _, _, offset, size] in
            trace.table(trace.required(Section::Chunks)?)?
        {
            if first_event != events {
                return Err(corrupt("events are missing"));
            }
            events = events
                .checked_add(event_count)
                .ok_or_else(|| corrupt("too many events"))?;
            trace.chunks.push(Chunk {
                first_event,
                event_count,
                offset,
                size,
            });
        }

        let checkpoints: Vec<[u64; 4]> =
            trace.table(trace.required(Section::Checkpoints)?)?;
        let [step, offset, size, _] =
            *checkpoints.first().ok_or_else(|| corrupt("no initial state"))?;
        trace.first_step = step;
        trace.initial_state = (offset, size);

        for [offset, size] in trace.table(trace.required(Section::Bulk)?)? {
            trace.bulk.push(((offset, size), Mutex::default()));
        }

        let code = trace
            .decompress(trace.required(Section::Code)?, MAX_DECOMPRESSED)?;
        for entry in code.as_chunks::<32>().0 {
            let mut entry = Reader::new(entry);
            trace
                .code
                .push(Code { address: entry.u64()?, size: entry.u64()? });
        }

        Ok(trace)
    }

    fn required(&self, section: Section) -> Result<(u64, u64), Error> {
        self.sections.get(&(section as u64)).copied().ok_or_else(|| {
            corrupt(&format!("the {section:?} section is missing"))
        })
    }

    pub fn has(&self, section: Section) -> bool {
        self.sections.contains_key(&(section as u64))
    }

    fn read(&self, (offset, size): (u64, u64)) -> Result<Vec<u8>, Error> {
        if offset.checked_add(size).is_none_or(|end| end > self.len) {
            return Err(corrupt("some data is past the end of the file"));
        }
        let mut data = vec![0; size as usize];
        let mut file =
            self.file.lock().unwrap_or_else(PoisonError::into_inner);
        file.seek(SeekFrom::Start(offset)).map_err(read_error)?;
        file.read_exact(&mut data).map_err(read_error)?;
        Ok(data)
    }

    /// Reads a table of entries with `N` numbers each.
    fn table<const N: usize>(
        &self,
        (offset, count): (u64, u64),
    ) -> Result<Vec<[u64; N]>, Error> {
        let size = count
            .checked_mul(N as u64 * 8)
            .ok_or_else(|| corrupt("a table is too large"))?;
        let data = self.read((offset, size))?;
        let mut reader = Reader::new(&data);
        (0..count)
            .map(|_| {
                let mut entry = [0; N];
                for value in &mut entry {
                    *value = reader.u64()?;
                }
                Ok(entry)
            })
            .collect()
    }

    fn decompress(
        &self,
        location: (u64, u64),
        limit: u64,
    ) -> Result<Vec<u8>, Error> {
        let compressed = self.read(location)?;
        let mut data = Vec::new();
        self.decoder(&compressed)?
            .take(limit + 1)
            .read_to_end(&mut data)
            .map_err(|_| corrupt("some data can't be decompressed"))?;
        if data.len() as u64 > limit {
            return Err(corrupt("some data is too large"));
        }
        Ok(data)
    }

    fn decoder<'a>(
        &self,
        compressed: &'a [u8],
    ) -> Result<impl Read + use<'a>, Error> {
        let mut decoder = zstd::stream::read::Decoder::with_buffer(compressed)
            .map_err(read_error)?;
        // The highest that is allowed. Memory is committed as it's needed, not
        // according to this.
        let max = if cfg!(target_pointer_width = "32") { 30 } else { 31 };
        decoder.window_log_max(max).map_err(read_error)?;
        Ok(decoder)
    }

    /// Returns the contents of a compressed section, `None` if absent.
    fn section(&self, section: Section) -> Result<Option<Vec<u8>>, Error> {
        match self.sections.get(&(section as u64)) {
            Some(location) => {
                self.decompress(*location, MAX_DECOMPRESSED).map(Some)
            }
            None => Ok(None),
        }
    }

    /// Returns the decompressed events of a chunk, see [`Self::for_each`].
    pub fn chunk(&self, chunk: &Chunk) -> Result<Vec<u8>, Error> {
        self.decompress((chunk.offset, chunk.size), MAX_DECOMPRESSED)
    }

    /// Calls `f` with each event in a chunk.
    pub fn for_each<'a>(
        &self,
        chunk: &Chunk,
        data: &'a [u8],
        mut f: impl FnMut(Event<'a>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut data = Reader::new(data);
        if data.u64()? != chunk.event_count {
            return Err(corrupt("wrong number of events"));
        }
        let [
            mut tags,
            mut steps,
            mut ips,
            mut code_ids,
            mut addresses,
            mut sizes,
            mut inline,
            mut bulk,
        ] = data.streams()?;

        let mut step = 0_u64;
        let mut ip = 0_u64;
        // End of the last executed instruction.
        let mut next_ip = 0_u64;
        let mut next_code = 0_u64;
        let mut code_by_address = HashMap::<u64, u64>::new();
        // Last addresses used by each instruction, and by any of them.
        let mut by_ip = HashMap::<(u8, u64), u64>::new();
        let mut by_kind = [0_u64; 16];
        let mut block = 0_u64;
        let mut block_offset = 0_u64;

        for i in 0..chunk.event_count {
            let tag = tags.u8()?;
            let kind = tag & 0xf;

            if tag & TAG_IRREGULAR_STEP != 0 {
                step = step.wrapping_add(steps.varint()?);
            } else if kind == EXECUTE {
                step = step.wrapping_add(1);
            }

            let mut event = Event {
                number: chunk.first_event + i,
                step,
                kind,
                ip: 0,
                address: 0,
                size: 0,
                data: Data::None,
            };

            if kind == EXECUTE {
                ip = next_ip.wrapping_add(ips.zigzag()?);
                let code = if tag & TAG_EXTRA != 0 {
                    let id = next_code.wrapping_add(code_ids.zigzag()?);
                    next_code = id.wrapping_add(1);
                    code_by_address.insert(ip, id);
                    id
                } else {
                    *code_by_address
                        .get(&ip)
                        .ok_or_else(|| corrupt("unknown instruction"))?
                };
                let code = self
                    .code
                    .get(code as usize)
                    .filter(|code| code.address == ip)
                    .ok_or_else(|| corrupt("wrong instruction"))?;
                next_ip = ip.wrapping_add(code.size);
                event.address = ip.wrapping_add(addresses.zigzag()?);
                event.size = code.size;
            } else {
                ip = ip.wrapping_add(ips.zigzag()?);
                let last =
                    by_ip.entry((kind, ip)).or_insert(by_kind[kind as usize]);
                *last = last.wrapping_add(addresses.zigzag()?);
                by_kind[kind as usize] = *last;
                event.address = *last;
                event.size = sizes.varint()?;

                if event.size > MAX_INLINE {
                    let delta = bulk.zigzag()?;
                    if delta != 0 {
                        block = block.wrapping_add(delta);
                        block_offset = 0;
                    }
                    let offset = block_offset.wrapping_add(bulk.zigzag()?);
                    block_offset = offset.wrapping_add(event.size);
                    event.data = Data::Bulk { block, offset };
                } else if kind != READ || tag & TAG_EXTRA == 0 {
                    event.data =
                        Data::Inline(inline.bytes(event.size as usize)?);
                }
            }

            event.ip = ip;
            f(event)?;
        }
        Ok(())
    }

    /// Returns a bulk block. It's decoded again if nobody is using it.
    pub fn bulk_block(&self, index: u64) -> Result<Arc<Vec<u8>>, Error> {
        let (location, cached) = self
            .bulk
            .get(index as usize)
            .ok_or_else(|| corrupt("wrong data block"))?;
        let mut cached = cached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(block) = cached.upgrade() {
            return Ok(block);
        }
        let mut block = self.decompress(*location, MAX_DECOMPRESSED)?;
        undo_branch_filter(&mut block);
        let block = Arc::new(block);
        *cached = Arc::downgrade(&block);
        Ok(block)
    }

    /// Returns details about the recording, in key-value pairs.
    pub fn manifest(&self) -> Result<HashMap<String, String>, Error> {
        let mut manifest = HashMap::new();
        let Some(location) = self.sections.get(&(Section::Manifest as u64))
        else {
            return Ok(manifest);
        };
        let data = self.read(*location)?;
        let mut reader = Reader::new(&data);
        while !reader.is_empty() {
            let key = reader.u32()? as usize;
            let value = reader.u32()? as usize;
            manifest.insert(reader.string_of(key)?, reader.string_of(value)?);
        }
        Ok(manifest)
    }

    /// Returns the modules in load order.
    pub fn modules(&self) -> Result<Vec<Module>, Error> {
        let Some(data) = self.section(Section::Modules)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.varint()?;
        let mut modules = Vec::with_capacity(reader.capacity(count));
        for _ in 0..count {
            let base = reader.varint()?;
            let size = reader.varint()?;
            let loaded =
                Moment { step: reader.varint()?, event: reader.varint()? };
            let unload_step = reader.varint()?;
            let event = reader.varint()?;
            modules.push(Module {
                name: reader.string()?,
                path: reader.string()?,
                base,
                size,
                loaded,
                unloaded: (unload_step != 0)
                    .then(|| Moment { step: unload_step - 1, event }),
            });
        }
        Ok(modules)
    }

    /// Returns the PE machine of each module.
    pub fn module_machines(&self) -> Result<Vec<u64>, Error> {
        let Some(data) = self.section(Section::ModuleMachines)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.varint()?;
        (0..count).map(|_| reader.varint()).collect()
    }

    /// Returns the relative address and name of the functions exported by each
    /// module. Those without a name are left out.
    pub fn exports(&self) -> Result<Vec<Vec<(u32, String)>>, Error> {
        let Some(data) = self.section(Section::Exports)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.u64()?;
        let [mut ordinals, mut addresses, mut names] = reader.streams()?;
        let mut modules = Vec::with_capacity(ordinals.capacity(count));
        for _ in 0..count {
            let count = ordinals.varint()?;
            let mut exports = Vec::with_capacity(ordinals.capacity(count));
            let mut name = Vec::new();
            for _ in 0..count {
                ordinals.varint()?;
                let address = addresses.u32()?;
                let shared = names.varint()? as usize;
                if shared > name.len() {
                    return Err(corrupt("wrong export name"));
                }
                name.truncate(shared);
                let len = names.varint()? as usize;
                name.extend_from_slice(names.bytes(len)?);
                if !name.is_empty() {
                    exports.push((
                        address,
                        String::from_utf8_lossy(&name).into_owned(),
                    ));
                }
            }
            modules.push(exports);
        }
        Ok(modules)
    }

    /// Returns the moments when a thread started running, in order.
    pub fn thread_switches(&self) -> Result<Vec<(Moment, u64)>, Error> {
        let Some(data) = self.section(Section::Threads)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.varint()?;
        let mut switches = Vec::with_capacity(reader.capacity(count));
        let mut at = Moment::default();
        for _ in 0..count {
            switches.push((at.advance(&mut reader)?, reader.varint()?));
        }
        Ok(switches)
    }

    pub fn thread_stacks(&self) -> Result<Vec<ThreadStack>, Error> {
        let Some(data) = self.section(Section::ThreadStacks)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.varint()?;
        let mut stacks = Vec::with_capacity(reader.capacity(count));
        for _ in 0..count {
            // The thread's identifier, when it started and its TEB.
            for _ in 0..4 {
                reader.varint()?;
            }
            let (base, limit) = (reader.varint()?, reader.varint()?);
            stacks.push(ThreadStack { limit, base });
            // The 32-bits TEB and stack, if any.
            reader.varint()?;
            let (base, limit) = (reader.varint()?, reader.varint()?);
            if base != 0 {
                stacks.push(ThreadStack { limit, base });
            }
        }
        Ok(stacks)
    }

    /// Returns the system calls in order, and the name of each one.
    #[allow(clippy::type_complexity)]
    pub fn syscalls(
        &self,
    ) -> Result<(Vec<Syscall>, HashMap<u64, String>), Error> {
        let mut names = HashMap::new();
        let Some(data) = self.section(Section::Syscalls)? else {
            return Ok((Vec::new(), names));
        };
        let mut reader = Reader::new(&data);
        let count = reader.u64()?;
        let name_count = reader.u64()?;
        let [
            mut steps,
            mut gaps,
            mut ids,
            mut events,
            mut results,
            mut name_data,
        ] = reader.streams()?;

        for _ in 0..name_count {
            names.insert(name_data.varint()?, name_data.string()?);
        }

        let mut syscalls = Vec::with_capacity(steps.capacity(count));
        let mut at = Moment::default();
        for _ in 0..count {
            at.step = at.step.wrapping_add(steps.varint()?);
            at.event = at.event.wrapping_add(gaps.varint()?);
            let events = events.varint()?;
            syscalls.push(Syscall {
                at,
                events,
                id: ids.varint()?,
                result: results.u64()?,
                registers: None,
            });
            at.event = at.event.wrapping_add(events);
        }

        let Some(data) = self.section(Section::SyscallRegisters)? else {
            return Ok((syscalls, names));
        };
        let mut reader = Reader::new(&data);
        if reader.u64()? != count {
            return Err(corrupt("wrong number of system calls"));
        }
        let [mut r10, mut rdx, mut r8, mut r9, mut rsp, _, _] =
            reader.streams()?;
        for syscall in &mut syscalls {
            syscall.registers = Some(SyscallRegisters {
                arguments: [r10.u64()?, rdx.u64()?, r8.u64()?, r9.u64()?],
                stack_pointer: rsp.u64()?,
            });
        }
        Ok((syscalls, names))
    }

    /// Returns every change in the memory map. The first ones, at the start of
    /// the trace, describe what was already there.
    pub fn memory_changes(&self) -> Result<Vec<MemoryChange>, Error> {
        let data = self.section(Section::MemoryRegions)?.ok_or_else(|| {
            Error::Replay(
                "the trace was recorded by a version of Sogen that is \
                     too old, it lacks the memory map"
                    .to_owned(),
            )
        })?;
        let mut reader = Reader::new(&data);
        for _ in 0..reader.varint()? {
            reader.string()?;
        }
        let count = reader.varint()?;
        let mut changes = Vec::with_capacity(reader.capacity(count));
        let mut at = Moment::default();
        let mut address = 0_u64;
        for _ in 0..count {
            let at = at.advance(&mut reader)?;
            address = address.wrapping_add(reader.zigzag()?);
            let size = reader.varint()?;
            let distance = reader.varint()?;
            let allocation_protection = reader.varint()? as u32;
            let state = reader.varint()? as u32;
            let kind = reader.varint()? as u32;
            let protection = reader.varint()? as u32;
            // Sogen's own kind of region, and the name of the mapped file.
            reader.varint()?;
            reader.varint()?;
            changes.push(MemoryChange {
                at,
                address,
                size,
                allocation: distance
                    .checked_sub(1)
                    .map(|distance| address.wrapping_sub(distance)),
                allocation_protection,
                state,
                kind,
                protection,
            });
        }
        Ok(changes)
    }

    pub fn section_views(&self) -> Result<Vec<SectionView>, Error> {
        let Some(data) = self.section(Section::Views)? else {
            return Ok(Vec::new());
        };
        let mut reader = Reader::new(&data);
        let count = reader.varint()?;
        let mut views = Vec::with_capacity(reader.capacity(count));
        let mut at = Moment::default();
        for _ in 0..count {
            let section = reader.varint()?;
            let offset = reader.varint()?;
            let address = reader.varint()?;
            let size = reader.varint()?;
            let mapped = at.advance(&mut reader)?;
            let unmapped = match reader.varint()? {
                0 => None,
                distance => Some(Moment {
                    step: mapped.step.saturating_add(distance - 1),
                    event: mapped.event.saturating_add(reader.varint()?),
                }),
            };
            views.push(SectionView {
                section,
                offset,
                address,
                size,
                mapped,
                unmapped,
            });
        }
        Ok(views)
    }

    /// Reads the memory that the program had when the recording started.
    /// Memory in `ranges` that was not committed is zero.
    pub fn initial_memory(
        &self,
        ranges: &[(u64, u64)],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut result: Vec<Vec<u8>> =
            ranges.iter().map(|(_, size)| vec![0; *size as usize]).collect();

        let offsets = self
            .section(Section::CheckpointMemory)?
            .ok_or_else(|| corrupt("the initial memory is missing"))?;
        let mut offsets = Reader::new(&offsets);
        offsets.varint()?;
        let start = offsets.varint()?;

        let compressed = self.read(self.initial_state)?;
        let mut state =
            StateReader(self.decoder(&compressed)?.take(MAX_STATE));
        state.skip(start)?;

        // The layout of this part is not documented. It has a table with all
        // the reservations and what is committed in them, and after it the
        // contents of the latter, each preceded by a flag.
        state.number()?;
        state.number()?;
        state.number()?;
        let mut committed = Vec::new();
        for _ in 0..state.number()? {
            state.number()?;
            let kind = state.number()?;
            let name_len = state.number()?;
            if self.version == 8 {
                for _ in 0..name_len {
                    state.number()?;
                }
            } else {
                let len = state.varint()?;
                state.skip(len)?;
            }
            state.number()?;
            state.number()?;
            for _ in 0..state.number()? {
                let address = state.number()?;
                let size = state.number()?;
                state.number()?;
                // Devices have no contents.
                if kind != MMIO {
                    committed.push((address, size));
                }
            }
        }

        for (address, size) in committed {
            if state.byte()? != 0 {
                return Err(corrupt("unknown kind of memory"));
            }
            let mut at = address;
            let mut left = size;
            let mut buffer = [0; 0x1000];
            while left > 0 {
                let len = left.min(buffer.len() as u64);
                let page = &mut buffer[..len as usize];
                state.read(page)?;
                for ((base, size), data) in ranges.iter().zip(&mut result) {
                    copy_overlap(at, page, *base, *size, data);
                }
                at = at.wrapping_add(len);
                left -= len;
            }
        }
        Ok(result)
    }
}

/// Sogen's own kind for memory-mapped devices.
const MMIO: u64 = 5;

/// Copies the part of `bytes`, located at `address`, that falls in `data`,
/// located at `base`.
fn copy_overlap(
    address: u64,
    bytes: &[u8],
    base: u64,
    size: u64,
    data: &mut [u8],
) {
    let start = address.max(base);
    let end = address
        .saturating_add(bytes.len() as u64)
        .min(base.saturating_add(size));
    if start < end {
        let len = (end - start) as usize;
        let from = (start - address) as usize;
        let to = (start - base) as usize;
        data[to..to + len].copy_from_slice(&bytes[from..from + len]);
    }
}

/// Reads the state of the emulator, where each number is preceded by its size.
/// It can be large and only a part is needed, it's decompressed on the go.
struct StateReader<R>(R);

impl<R: Read> StateReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<(), Error> {
        self.0
            .read_exact(buffer)
            .map_err(|_| corrupt("the initial state can't be read"))
    }

    fn skip(&mut self, len: u64) -> Result<(), Error> {
        let skipped = std::io::copy(
            &mut self.0.by_ref().take(len),
            &mut std::io::sink(),
        )
        .map_err(|_| corrupt("the initial state can't be read"))?;
        if skipped != len {
            return Err(corrupt("the initial state is too short"));
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let mut byte = [0];
        self.read(&mut byte)?;
        Ok(byte[0])
    }

    fn varint(&mut self) -> Result<u64, Error> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(corrupt("a number is too long"))
    }

    fn number(&mut self) -> Result<u64, Error> {
        let mut bytes = [0; 8];
        match self.byte()? {
            size @ (1 | 2 | 4 | 8) => {
                self.read(&mut bytes[..size as usize])?
            }
            _ => return Err(corrupt("the initial state is not as expected")),
        }
        Ok(u64::from_le_bytes(bytes))
    }
}

/// Bulk blocks are filtered for improving their compression: displacements in
/// x86 branches and memory accesses relative to the instruction pointer are
/// replaced with absolute ones.
fn undo_branch_filter(data: &mut [u8]) {
    let mut i = 0;
    while i + 8 <= data.len() {
        let field = i + match &data[i..i + 3] {
            [0xe8 | 0xe9, ..] => 1,
            [0xff, 0x15 | 0x25, _] => 2,
            [0x48 | 0x4c, 0x89 | 0x8b | 0x8d, modrm]
                if modrm & 0xc7 == 0x05 =>
            {
                3
            }
            _ => {
                i += 1;
                continue;
            }
        };
        if matches!(data[field + 3], 0x00 | 0xff) {
            let bytes = &mut data[field..field + 4];
            let value = u32::from_le_bytes((&*bytes).try_into().unwrap());
            let value = value.wrapping_sub(field as u32);
            // Only 25 bits count, the last one is the sign.
            let value = ((value << 7) as i32) >> 7;
            bytes.copy_from_slice(&value.to_le_bytes());
            i = field + 4;
        } else {
            i = field + 3;
        }
    }
}

fn read_error(err: std::io::Error) -> Error {
    Error::Replay(format!("can't read the Sogen trace: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        let mut reader = Reader::new(&[0x05, 0xac, 0x02, 0x03, 0x04, 0x80]);
        assert_eq!(reader.varint().unwrap(), 5);
        assert_eq!(reader.varint().unwrap(), 300);
        assert_eq!(reader.zigzag().unwrap(), u64::MAX - 1);
        assert_eq!(reader.zigzag().unwrap(), 2);
        assert!(reader.varint().is_err());
        assert!(Reader::new(&[0xff; 11]).varint().is_err());
    }

    #[test]
    fn branch_filter() {
        // Each displacement is stored plus its own offset.
        let mut data = vec![0x90, 0xe8, 0x12, 0x00, 0x00, 0x00, 0xff, 0x15];
        data.extend([0x07, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x05]);
        data.extend([0x00, 0x00, 0x00, 0x00, 0xe8, 1, 2, 3, 4, 0, 0, 0, 0]);
        undo_branch_filter(&mut data);
        assert_eq!(data[2..6], 0x10_i32.to_le_bytes());
        assert_eq!(data[8..12], (-1_i32).to_le_bytes());
        assert_eq!(data[15..19], (-15_i32).to_le_bytes());
        // Not changed, it's not a displacement that the filter accepts.
        assert_eq!(data[20..24], [1, 2, 3, 4]);
    }
}
