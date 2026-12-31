/*! Traces recorded with [Sogen](https://github.com/momo5502/sogen).

Sogen is an emulator, and what it records is different from Microsoft's: every
memory access is stored with its data, together with the memory map, the system
calls and the initial memory. Nothing needs to be executed again for rebuilding
the memory, which makes this work in every platform.
*/
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;

#[cfg(feature = "module")]
use crate::facts::Facts;
use crate::protection::Change;
use crate::source::Region;
use crate::writes::{Write, Writes};
use crate::{Error, LogFn, LogLevel, Position};

use format::{
    Chunk, Data, Event, HOST_WRITE, MemoryChange, Module, Moment, Section,
    SectionView, Syscall, TraceFile, WRITE,
};

#[cfg(feature = "module")]
mod behavior;
#[cfg_attr(not(feature = "module"), allow(dead_code))]
pub(crate) mod format;
#[cfg(test)]
mod tests;

const MAX_THREADS: usize = 16;
/// Same limit as with Microsoft's traces.
const MAX_REGION_SIZE: u64 = 1 << 30;

const MEM_COMMIT: u32 = 0x1000;
const MEM_FREE: u32 = 0x10000;
const MEM_IMAGE: u32 = 0x100_0000;

/// Page that Windows shares with every process.
const SHARED_DATA: u64 = 0x7ffe_0000;

/// System calls that create regions.
const ALLOCATORS: &[&str] = &[
    "NtAllocateVirtualMemory",
    "NtAllocateVirtualMemoryEx",
    "NtMapViewOfSection",
    "NtMapViewOfSectionEx",
];

impl From<Moment> for Position {
    fn from(moment: Moment) -> Self {
        Position { sequence: moment.step, steps: 0 }
    }
}

/// Some part of a region whose contents were discarded.
#[derive(Clone)]
struct Wipe {
    at: Moment,
    start: u64,
    end: u64,
}

/// Some memory while it belongs to a region.
#[derive(Clone)]
struct Owned {
    start: u64,
    end: u64,
    events: Range<u64>,
}

impl Owned {
    fn is_live(&self) -> bool {
        self.events.end == u64::MAX
    }
}

/// A region while it's being found.
struct Found {
    region: Region,
    /// The events that can change its contents.
    events: Range<u64>,
    /// The memory that belonged to the region, and when. Part of a region can
    /// be freed, and then used by another one.
    parts: Vec<Owned>,
    /// It was there when the recording started.
    initial: bool,
    /// From the lowest to the highest address that was more than reserved
    /// address space at some moment.
    committed: Option<Range<u64>>,
    wipes: Vec<Wipe>,
    /// Changes in the protection of its pages.
    protections: Vec<Change>,
    /// The program made a system call for creating it.
    requested: bool,
}

/// What must be remembered about a region for collecting its writes.
struct Known {
    base: u64,
    size: u64,
    /// The events that can change its contents.
    events: Range<u64>,
    parts: Vec<Owned>,
    first_step: u64,
    wipes: Vec<Wipe>,
}

/// Memory whose writes go to a region, which is the region itself or some
/// other view of the same section.
struct Target {
    start: u64,
    end: u64,
    region: usize,
    /// Offset in the region of the first byte.
    offset: u64,
    events: Range<u64>,
    /// Step at which the region was created.
    first_step: u64,
}

/// An open trace.
pub(crate) struct Session {
    file: TraceFile,
    modules: Vec<Module>,
    stop: Box<dyn Fn() -> bool + Send + Sync>,
    log: LogFn,
    regions: Vec<Known>,
    views: Vec<SectionView>,
    #[cfg(feature = "module")]
    facts: Option<Facts>,
}

impl Session {
    pub fn open(
        path: &Path,
        stop: impl Fn() -> bool + Send + Sync + 'static,
        log: LogFn,
    ) -> Result<Self, Error> {
        let file = TraceFile::open(path)?;

        // Only recordings of Linux and macOS programs have these.
        if file.manifest()?.contains_key("checkpoint_state") {
            return Err(Error::Replay(
                "only Sogen traces of Windows programs are supported"
                    .to_owned(),
            ));
        }

        let recorded = (WRITE | HOST_WRITE) as u64;
        if file.kinds & recorded != recorded {
            return Err(Error::Replay(
                "the Sogen trace was recorded without memory writes"
                    .to_owned(),
            ));
        }

        Ok(Self {
            modules: file.modules()?,
            file,
            stop: Box::new(stop),
            log,
            regions: Vec::new(),
            views: Vec::new(),
            #[cfg(feature = "module")]
            facts: None,
        })
    }

    /// Finds the regions, sorted by address. If `behavior` is true it also
    /// finds which system calls and API calls the program made.
    pub fn discover(&mut self, behavior: bool) -> Result<Vec<Region>, Error> {
        let (syscalls, names) = self.file.syscalls()?;
        let main = self.main_module()?;

        let allocators: Vec<&Syscall> = syscalls
            .iter()
            .filter(|s| {
                names
                    .get(&s.id)
                    .is_some_and(|name| ALLOCATORS.contains(&name.as_str()))
            })
            .collect();

        let mut found = find_regions(
            &self.file.memory_changes()?,
            &allocators,
            self.file.first_step,
        );

        // A recording that starts in the middle of the execution doesn't tell
        // who allocated what was already there.
        let resumed = self.file.first_step > 0;
        let has_syscalls = self.file.has(Section::Syscalls);
        let stacks = self.file.thread_stacks()?;

        found.retain(|f| {
            let region = &f.region;
            if main.is_some_and(|m| self.modules[m].base == region.base) {
                return true;
            }
            if self
                .modules
                .iter()
                .any(|m| m.overlaps(region.base, region.size))
            {
                return false;
            }
            let is_stack = stacks.iter().any(|stack| {
                stack.limit < region.base.saturating_add(region.size)
                    && region.base < stack.base
            });
            if f.initial {
                resumed && !is_stack && region.base != SHARED_DATA
            } else {
                // Which ones the program requested is known only with
                // system calls.
                f.requested || (!has_syscalls && !is_stack)
            }
        });

        if let Some(main) = main.map(|main| &self.modules[main]) {
            for f in &mut found {
                f.region.is_image = f.region.base == main.base
                    && f.region.allocated_at == main.loaded.into();
            }
            if !found.iter().any(|f| f.region.is_image) {
                (self.log)(
                    LogLevel::Warning,
                    "the program's own image was not found in the trace",
                );
            }
        }

        found.retain(|f| {
            let fits = f.region.size <= MAX_REGION_SIZE;
            // Windows itself reserves a lot of address space in each process.
            if !fits && f.committed.is_some() {
                (self.log)(
                    LogLevel::Warning,
                    &format!(
                        "skipping region at {:#x}, it's too large ({:#x} \
                         bytes)",
                        f.region.base, f.region.size
                    ),
                );
            }
            fits
        });

        for f in &mut found {
            f.region.protections = std::mem::take(&mut f.protections).into();
        }

        found.sort_by_key(|f| (f.region.base, f.region.allocated_at));

        self.views = self.file.section_views()?;
        self.regions = found
            .iter()
            .map(|f| Known {
                base: f.region.base,
                size: f.region.size,
                events: f.events.clone(),
                parts: f.parts.clone(),
                first_step: f.region.allocated_at.sequence,
                wipes: f.wipes.clone(),
            })
            .collect();

        #[cfg(feature = "module")]
        if behavior {
            self.facts = Some(self.behavior(syscalls, names, main)?);
        }
        #[cfg(not(feature = "module"))]
        let _ = behavior;

        Ok(found.into_iter().map(|f| f.region).collect())
    }

    /// Returns the index of the module of the recorded program.
    fn main_module(&self) -> Result<Option<usize>, Error> {
        let manifest = self.file.manifest()?;
        let name = manifest
            .get("executable")
            .and_then(|path| path.rsplit(['\\', '/']).next())
            .unwrap_or_default();

        Ok(self
            .modules
            .iter()
            .position(|m| {
                !name.is_empty() && m.name.eq_ignore_ascii_case(name)
            })
            .or_else(|| {
                self.modules.iter().position(|m| {
                    m.name.to_ascii_lowercase().ends_with(".exe")
                })
            }))
    }

    /// Returns what the `ttd` module needs to know about the whole trace.
    #[cfg(feature = "module")]
    pub fn facts(&self) -> Facts {
        self.facts.clone().expect("`discover` was called with `behavior`")
    }

    /// Returns the contents that a region had when the recording started.
    pub fn read_initial(&self, region: usize) -> Result<Vec<u8>, Error> {
        let Known { base, size, .. } = self.regions[region];
        let mut data = self.file.initial_memory(&[(base, size)])?;
        Ok(data.remove(0))
    }

    /// Collects the writes to `count` regions. The result has `None` for those
    /// left out for not using more memory than `budget`, if it's not zero.
    pub fn collect(
        &self,
        first: usize,
        count: usize,
        budget: u64,
    ) -> Result<Vec<Option<Log>>, Error> {
        let targets = self.targets(first..first + count);
        let mut wipes: Vec<(usize, &Wipe)> = (0..count)
            .flat_map(|region| {
                let known = &self.regions[first + region];
                known.wipes.iter().map(move |wipe| (region, wipe))
            })
            .collect();
        wipes.sort_by_key(|(_, wipe)| wipe.at.event);

        let regions: Vec<Collected> =
            (0..count).map(|_| Collected::default()).collect();

        self.map_chunks(|chunk, data| {
            let mut parts: Vec<Part> =
                (0..count).map(|_| Part::default()).collect();
            // Keeps the block in memory while the chunk is processed.
            let mut block = None;

            // Those that happened after some event in the chunk.
            let last_event = chunk.first_event + chunk.event_count;
            let from =
                wipes.partition_point(|(_, w)| w.at.event < chunk.first_event);
            let to = wipes.partition_point(|(_, w)| w.at.event < last_event);
            let mut wipes = wipes[from..to].iter().peekable();

            self.file.for_each(chunk, data, |event| {
                while let Some((region, wipe)) =
                    wipes.next_if(|(_, w)| w.at.event <= event.number)
                {
                    let base = self.regions[first + region].base;
                    parts[*region].wipe(wipe, base);
                }
                if event.kind & (WRITE | HOST_WRITE) == 0 {
                    return Ok(());
                }
                let end = event.address.saturating_add(event.size);
                for target in targets.overlapping(event.address, end) {
                    if !target.events.contains(&event.number)
                        || regions[target.region].is_dropped()
                    {
                        continue;
                    }
                    let Some(bytes) = self.bytes(&event, &mut block)? else {
                        continue;
                    };
                    let start = event.address.max(target.start);
                    let end = end.min(target.end);
                    parts[target.region].push(
                        // What was written through another view before the
                        // region existed was there since its start.
                        event.step.max(target.first_step),
                        (target.offset + (start - target.start)) as u32,
                        &bytes[(start - event.address) as usize
                            ..(end - event.address) as usize],
                    );
                }
                Ok(())
            })?;

            for (region, part) in regions.iter().zip(parts) {
                region.add(chunk.first_event, part);
            }
            if budget > 0 {
                enforce_budget(&regions, budget);
            }
            Ok(())
        })?;

        Ok(regions.into_iter().map(Collected::finish).collect())
    }

    /// Returns the data of an event, `None` if it was not recorded. `block`
    /// must be the same for all the events in a chunk.
    fn bytes<'a, 'e: 'a>(
        &self,
        event: &Event<'e>,
        block: &'a mut Option<(u64, Arc<Vec<u8>>)>,
    ) -> Result<Option<&'a [u8]>, Error> {
        let (index, offset) = match event.data {
            Data::None => return Ok(None),
            Data::Inline(bytes) => return Ok(Some(bytes)),
            Data::Bulk { block, offset } => (block, offset),
        };
        if block.as_ref().is_none_or(|(i, _)| *i != index) {
            *block = Some((index, self.file.bulk_block(index)?));
        }
        block
            .as_ref()
            .and_then(|(_, block)| block.get(usize::try_from(offset).ok()?..))
            .and_then(|bytes| bytes.get(..usize::try_from(event.size).ok()?))
            .map(Some)
            .ok_or_else(|| format::corrupt("wrong write data"))
    }

    /// Returns the memory where writes to some regions can occur.
    fn targets(&self, regions: Range<usize>) -> Targets {
        let mut targets = Vec::new();
        for (region, index) in regions.enumerate() {
            let known = &self.regions[index];
            targets.extend(known.parts.iter().map(|part| Target {
                start: part.start,
                end: part.end,
                region,
                offset: part.start - known.base,
                events: part.events.clone(),
                first_step: known.first_step,
            }));
            targets.extend(aliases(region, known, &self.views));
        }
        Targets::new(targets)
    }

    /// Calls `f` with each chunk from multiple threads. Results are in order.
    fn map_chunks<T: Send>(
        &self,
        f: impl Fn(&Chunk, &[u8]) -> Result<T, Error> + Sync,
    ) -> Result<Vec<T>, Error> {
        let chunks = &self.file.chunks;
        let next = AtomicUsize::new(0);
        let failure = Mutex::new(None);
        let failed = AtomicBool::new(false);

        let run = || {
            let mut results = Vec::new();
            while !failed.load(Ordering::Relaxed) {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(chunk) = chunks.get(index) else { break };
                let result = if (self.stop)() {
                    Err(Error::Timeout)
                } else {
                    self.file.chunk(chunk).and_then(|data| f(chunk, &data))
                };
                match result {
                    Ok(result) => results.push((index, result)),
                    Err(err) => {
                        failed.store(true, Ordering::Relaxed);
                        failure
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert(err);
                    }
                }
            }
            results
        };

        let threads = thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(MAX_THREADS)
            .min(chunks.len());

        let mut results: Vec<(usize, T)> = thread::scope(|scope| {
            let handles: Vec<_> =
                (0..threads).map(|_| scope.spawn(run)).collect();
            handles
                .into_iter()
                .flat_map(|handle| match handle.join() {
                    Ok(results) => results,
                    Err(panic) => std::panic::resume_unwind(panic),
                })
                .collect()
        });

        if let Some(err) =
            failure.into_inner().unwrap_or_else(PoisonError::into_inner)
        {
            return Err(err);
        }
        results.sort_unstable_by_key(|(index, _)| *index);
        Ok(results.into_iter().map(|(_, result)| result).collect())
    }
}

/// Builds the regions from the changes in the memory map.
fn find_regions(
    changes: &[MemoryChange],
    allocators: &[&Syscall],
    first_step: u64,
) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    // Indexes of the regions that were not freed yet.
    let mut live: Vec<usize> = Vec::new();

    for change in changes {
        let start = change.address;
        let end = start.saturating_add(change.size);

        let Some(allocation) =
            change.allocation.filter(|_| change.state != MEM_FREE)
        else {
            live.retain(|&index| !found[index].free(start, end, change.at));
            continue;
        };

        let index = live
            .iter()
            .copied()
            .find(|&index| {
                let f = &found[index];
                f.owns(start) || f.owns(allocation)
            })
            .unwrap_or_else(|| {
                // Its handler can write to the region before reporting it.
                let allocator = allocator_of(allocators, change.at);
                let events = allocator
                    .map_or(change.at.event, |syscall| syscall.at.event)
                    ..u64::MAX;
                let initial =
                    change.at.event == 0 && change.at.step == first_step;
                live.push(found.len());
                found.push(Found {
                    region: Region {
                        base: start,
                        size: 0,
                        protection: 0,
                        protections: Arc::default(),
                        is_image: false,
                        has_contents: initial,
                        allocated_at: change.at.into(),
                        freed_at: None,
                    },
                    events,
                    parts: Vec::new(),
                    initial,
                    requested: allocator.is_some(),
                    committed: None,
                    wipes: Vec::new(),
                    protections: Vec::new(),
                });
                found.len() - 1
            });

        let f = &mut found[index];
        f.extend(start, end, change.at);

        // The initial protection of images doesn't say what they contain.
        if change.kind != MEM_IMAGE {
            f.region.protection |= change.allocation_protection;
        }
        if change.state == MEM_COMMIT {
            f.committed = Some(match &f.committed {
                Some(c) => c.start.min(start)..c.end.max(end),
                None => start..end,
            });
            f.region.protection |= change.protection;
            f.protect(start, end, change.at, change.protection);
        } else {
            f.protect(start, end, change.at, 0);
            // If this is used again it will be full of zeros.
            f.wipe(start, end, change.at);
        }
    }
    found
}

impl Found {
    fn end(&self) -> u64 {
        self.region.base.saturating_add(self.region.size)
    }

    fn owns(&self, address: u64) -> bool {
        self.parts.iter().any(|part| {
            part.is_live() && part.start <= address && address < part.end
        })
    }

    /// Adds some memory to the region, if it's not there yet.
    fn extend(&mut self, start: u64, end: u64, at: Moment) {
        if self.owns(start) || start >= end {
            return;
        }
        let first_event = if self.region.allocated_at == at.into() {
            self.events.start
        } else {
            at.event
        };
        match self.parts.last_mut() {
            Some(last)
                if last.is_live()
                    && last.end == start
                    && last.events.start == first_event =>
            {
                last.end = end;
            }
            _ => self.parts.push(Owned {
                start,
                end,
                events: first_event..u64::MAX,
            }),
        }
        let end = end.max(self.end());
        self.region.base = self.region.base.min(start);
        self.region.size = end - self.region.base;
    }

    /// Removes some memory from the region. Returns true if nothing is left.
    fn free(&mut self, start: u64, end: u64, at: Moment) -> bool {
        let mut rest = Vec::new();
        for part in &mut self.parts {
            if !part.is_live() || part.end <= start || end <= part.start {
                continue;
            }
            part.events.end = at.event;
            for (start, end) in [(part.start, start), (end, part.end)] {
                if start < end {
                    let events = at.event..u64::MAX;
                    rest.push(Owned { start, end, events });
                }
            }
        }
        self.parts.append(&mut rest);

        let live = self.parts.iter().filter(|part| part.is_live());
        let Some(mut first) = live.clone().map(|part| part.start).min() else {
            self.events.end = at.event;
            self.region.freed_at = Some(at.into());
            return true;
        };
        let mut last = live.map(|part| part.end).max().unwrap_or(first);

        // Programs often reserve more than they need for getting an aligned
        // address, and free the rest. What never had contents is not part of
        // the region.
        if let Some(committed) = &self.committed {
            first = first.min(committed.start);
            last = last.max(committed.end);
        }
        self.region.base = first;
        self.region.size = last - first;
        self.parts.retain_mut(|part| {
            part.start = part.start.max(first);
            part.end = part.end.min(last);
            part.start < part.end
        });

        self.wipe(start, end, at);
        self.protect(start, end, at, 0);
        false
    }

    /// Notes that some memory has a protection, zero if it can't be used.
    fn protect(&mut self, start: u64, end: u64, at: Moment, protection: u32) {
        let at = at.into();
        self.protections.push(Change { at, start, end, protection });
    }

    /// Notes that some memory lost its contents.
    fn wipe(&mut self, start: u64, end: u64, at: Moment) {
        let Some(committed) = &self.committed else { return };
        let start = start.max(committed.start);
        let end = end.min(committed.end);
        if start < end {
            self.wipes.push(Wipe { at, start, end });
        }
    }
}

/// Returns the system call that was being handled at some moment.
fn allocator_of<'a>(
    syscalls: &[&'a Syscall],
    at: Moment,
) -> Option<&'a Syscall> {
    let next = syscalls.partition_point(|s| s.at <= at);
    let syscall = *syscalls[..next].last()?;
    (syscall.at.step == at.step
        && at.event <= syscall.at.event.saturating_add(syscall.events))
    .then_some(syscall)
}

/// Returns the memory in other views where writes also change a region.
fn aliases(
    region: usize,
    known: &Known,
    views: &[SectionView],
) -> Vec<Target> {
    let Known { base, size, events, first_step, .. } = known;
    let (base, size) = (*base, *size);
    let mut targets = Vec::new();
    let own = views.iter().filter(|view| {
        view.address < base.saturating_add(size)
            && base < view.address.saturating_add(view.size)
            && events.contains(&view.mapped.event)
    });
    for own in own {
        for other in views {
            if std::ptr::eq(own, other) || other.section != own.section {
                continue;
            }
            // The part of the section that is in both views, and in the region.
            let start = own.offset.max(other.offset).max(
                own.offset.saturating_add(base.saturating_sub(own.address)),
            );
            let end = own
                .offset
                .saturating_add(own.size)
                .min(other.offset.saturating_add(other.size))
                .min(own.offset.saturating_add(
                    base.saturating_add(size).saturating_sub(own.address),
                ));
            if start >= end {
                continue;
            }
            let address = other.address.saturating_add(start - other.offset);
            let offset = own
                .address
                .saturating_add(start - own.offset)
                .saturating_sub(base);
            targets.push(Target {
                start: address,
                end: address.saturating_add(
                    (end - start).min(size - offset.min(size)),
                ),
                region,
                offset,
                // What was written before mapping the region is also there.
                events: other.mapped.event
                    ..other
                        .unmapped
                        .map_or(u64::MAX, |m| m.event)
                        .min(events.end),
                first_step: *first_step,
            });
        }
    }
    targets
}

/// Finds quickly which targets a write falls in.
struct Targets {
    /// Sorted by start.
    targets: Vec<Target>,
    /// The highest end among the targets up to each one.
    highest_end: Vec<u64>,
}

impl Targets {
    fn new(mut targets: Vec<Target>) -> Self {
        targets.sort_by_key(|target| target.start);
        let highest_end = targets
            .iter()
            .scan(0, |highest, target| {
                *highest = target.end.max(*highest);
                Some(*highest)
            })
            .collect();
        Self { targets, highest_end }
    }

    fn overlapping(
        &self,
        start: u64,
        end: u64,
    ) -> impl Iterator<Item = &Target> {
        let after = self.targets.partition_point(|t| t.start < end);
        (0..after)
            .rev()
            .take_while(move |&i| self.highest_end[i] > start)
            .map(|i| &self.targets[i])
            .filter(move |target| target.end > start)
    }
}

/// The writes to a region while they are being collected.
#[derive(Default)]
struct Collected {
    /// The first event in the chunk where each part comes from.
    parts: Mutex<Vec<(u64, Part)>>,
    memory: AtomicUsize,
    dropped: AtomicBool,
}

impl Collected {
    fn is_dropped(&self) -> bool {
        self.dropped.load(Ordering::Relaxed)
    }

    fn parts(&self) -> MutexGuard<'_, Vec<(u64, Part)>> {
        self.parts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, first_event: u64, part: Part) {
        let mut parts = self.parts();
        if !part.writes.is_empty() && !self.is_dropped() {
            self.memory.fetch_add(part.memory(), Ordering::Relaxed);
            parts.push((first_event, part));
        }
    }

    fn drop_parts(&self) {
        let mut parts = self.parts();
        self.dropped.store(true, Ordering::Relaxed);
        self.memory.store(0, Ordering::Relaxed);
        parts.clear();
        parts.shrink_to_fit();
    }

    fn finish(self) -> Option<Log> {
        if self.is_dropped() {
            return None;
        }
        let mut parts =
            self.parts.into_inner().unwrap_or_else(PoisonError::into_inner);
        parts.sort_unstable_by_key(|(first_event, _)| *first_event);
        Some(Log(parts.into_iter().map(|(_, part)| part).collect()))
    }
}

/// Drops the regions that use the most memory until the rest fit.
fn enforce_budget(regions: &[Collected], budget: u64) {
    let memory = |r: &Collected| r.memory.load(Ordering::Relaxed);
    while regions.iter().map(|r| memory(r) as u64).sum::<u64>() > budget {
        let Some(largest) = regions.iter().max_by_key(|r| memory(r)) else {
            return;
        };
        largest.drop_parts();
    }
}

struct Entry {
    step: u64,
    offset: u32,
    len: u32,
    /// Where its bytes are, [`ZEROS`] if the memory was discarded.
    start: usize,
}

const ZEROS: usize = usize::MAX;

/// The writes to a region in one chunk.
#[derive(Default)]
struct Part {
    writes: Vec<Entry>,
    bytes: Vec<u8>,
    wipes: u64,
}

impl Part {
    fn push(&mut self, step: u64, offset: u32, bytes: &[u8]) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(bytes);

        // An instruction that writes more than 8 bytes is recorded as multiple
        // writes. The state between them never existed for the program.
        if let Some(last) = self.writes.last_mut()
            && last.step == step
            && last.offset.checked_add(last.len) == Some(offset)
            && last.start.checked_add(last.len as usize) == Some(start)
        {
            last.len += bytes.len() as u32;
            return;
        }
        let len = bytes.len() as u32;
        self.writes.push(Entry { step, offset, len, start });
    }

    fn wipe(&mut self, wipe: &Wipe, base: u64) {
        self.writes.push(Entry {
            step: wipe.at.step,
            offset: (wipe.start - base) as u32,
            len: (wipe.end - wipe.start) as u32,
            start: ZEROS,
        });
        self.wipes += 1;
    }

    fn memory(&self) -> usize {
        self.writes.len() * size_of::<Entry>() + self.bytes.len()
    }
}

/// The writes to one region.
#[derive(Default)]
pub(crate) struct Log(Vec<Part>);

impl Writes for Log {
    fn count(&self) -> u64 {
        // Discarding memory is not a write.
        self.0.iter().map(|p| p.writes.len() as u64 - p.wipes).sum()
    }

    fn before(&self, position: Position, previous: Position) -> Position {
        // Here a position is the state after executing the instruction. When
        // one of them, usually a system call, makes several writes, the state
        // between two of them doesn't have a position of its own.
        if previous == position {
            return position;
        }
        Position { sequence: position.sequence.saturating_sub(1), ..position }
    }

    fn for_each(&self, mut f: impl FnMut(Write<'_>) -> bool) {
        for part in &self.0 {
            for write in &part.writes {
                let position = Position { sequence: write.step, steps: 0 };
                let offset = write.offset as usize;
                let len = write.len as usize;

                if write.start != ZEROS {
                    let bytes = &part.bytes[write.start..write.start + len];
                    if !f(Write { position, offset, bytes }) {
                        return;
                    }
                    continue;
                }

                static PAGES: [u8; 0x10000] = [0; 0x10000];
                for done in (0..len).step_by(PAGES.len()) {
                    let bytes = &PAGES[..(len - done).min(PAGES.len())];
                    if !f(Write { position, offset: offset + done, bytes }) {
                        return;
                    }
                }
            }
        }
    }
}
