/*! Safe wrappers around the replay code in `cpp`. */
#[cfg(feature = "module")]
use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::os::windows::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Arc;

#[cfg(feature = "module")]
use crate::facts::Facts;
use crate::protection::Change;
use crate::writes::{Write, Writes};
use crate::{Error, LogFn, LogLevel, Position, ffi};

pub(crate) struct Region {
    pub base: u64,
    pub size: u64,
    pub protection: u32,
    /// Changes of protection in the region or somewhere else, by position.
    /// Those of an image can start after it was loaded.
    pub protections: Arc<[Change]>,
    pub is_image: bool,
    pub allocated_at: Position,
    pub freed_at: Option<Position>,
}

/// What the callbacks need. The C++ code calls them from many threads.
struct Context {
    stop: Box<dyn Fn() -> bool + Send + Sync>,
    log: LogFn,
}

extern "C" fn cancelled(context: *mut c_void) -> i32 {
    // SAFETY: `context` points to the `Context` owned by the session.
    let context = unsafe { &*(context as *const Context) };
    catch_unwind(AssertUnwindSafe(|| (context.stop)())).unwrap_or(true) as i32
}

extern "C" fn log(
    context: *mut c_void,
    level: i32,
    text: *const c_char,
    length: usize,
) {
    // SAFETY: same as above, and `text` is valid for the duration of the call.
    let (context, text) = unsafe {
        (&*(context as *const Context), slice(text as *const u8, length))
    };
    let level = match level {
        1 => LogLevel::Error,
        2 => LogLevel::Warning,
        3 => LogLevel::Info,
        _ => LogLevel::Debug,
    };
    let _ = catch_unwind(AssertUnwindSafe(|| {
        (context.log)(level, &String::from_utf8_lossy(text))
    }));
}

/// Like [`std::slice::from_raw_parts`], but accepts null for empty slices.
///
/// # Safety
///
/// `data` must point to `len` items that live as long as `'a`.
unsafe fn slice<'a, T>(data: *const T, len: usize) -> &'a [T] {
    if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, len) }
    }
}

fn check(status: i32) -> Result<(), Error> {
    match status {
        0 => Ok(()),
        // The only reason for stopping is having run out of time.
        1 => Err(Error::Timeout),
        _ => {
            // SAFETY: always returns a valid string, which lives until the
            // next call made by this thread.
            let reason = unsafe { CStr::from_ptr(ffi::yrx_ttd_last_error()) };
            Err(Error::Replay(reason.to_string_lossy().into_owned()))
        }
    }
}

fn wide(path: Option<&Path>) -> Vec<u16> {
    path.into_iter()
        .flat_map(|path| path.as_os_str().encode_wide())
        .chain([0])
        .collect()
}

/// A trace being replayed.
pub(crate) struct Session {
    ptr: *mut ffi::Session,
    _context: Box<Context>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from `yrx_ttd_open`. The context is dropped later.
        unsafe { ffi::yrx_ttd_close(self.ptr) }
    }
}

impl Session {
    pub fn open(
        trace: &Path,
        runtime: Option<&Path>,
        rebuild_index: bool,
        stop: impl Fn() -> bool + Send + Sync + 'static,
        log_fn: LogFn,
    ) -> Result<Self, Error> {
        let context = Box::new(Context { stop: Box::new(stop), log: log_fn });
        let callbacks = ffi::Callbacks {
            context: &*context as *const Context as *mut c_void,
            cancelled,
            log,
        };
        let mut ptr = null_mut();
        // SAFETY: both strings are null-terminated.
        check(unsafe {
            ffi::yrx_ttd_open(
                wide(Some(trace)).as_ptr(),
                wide(runtime).as_ptr(),
                rebuild_index as i32,
                callbacks,
                &mut ptr,
            )
        })?;
        Ok(Self { ptr, _context: context })
    }

    /// Returns one of the lists owned by the C++ session.
    fn list<T>(
        &self,
        f: unsafe extern "C" fn(*const ffi::Session, *mut usize) -> *const T,
    ) -> &[T] {
        let mut count = 0;
        // SAFETY: lists change only in `discover`, which needs `&mut self`.
        unsafe {
            let items = f(self.ptr, &mut count);
            slice(items, count)
        }
    }

    /// Finds the regions, sorted by address. If `behavior` is true it also
    /// finds which system calls and API calls the program made.
    pub fn discover(&mut self, behavior: bool) -> Result<Vec<Region>, Error> {
        // SAFETY: `ptr` is valid.
        check(unsafe { ffi::yrx_ttd_discover(self.ptr, behavior as i32) })?;
        let protections: Arc<[Change]> = self
            .list(ffi::yrx_ttd_protections)
            .iter()
            .map(|p| Change {
                at: p.at,
                start: p.base,
                end: p.base.saturating_add(p.size),
                protection: p.protection,
            })
            .collect();
        Ok(self
            .list(ffi::yrx_ttd_regions)
            .iter()
            .map(|r| Region {
                base: r.base,
                size: r.size,
                protection: r.protection,
                protections: protections.clone(),
                is_image: r.image != 0,
                allocated_at: r.allocated_at,
                freed_at: (r.freed_at.sequence != u64::MAX)
                    .then_some(r.freed_at),
            })
            .collect())
    }

    /// Returns what the `ttd` module needs to know about the whole trace.
    #[cfg(feature = "module")]
    pub fn facts(&self) -> Facts {
        use yara_x::mods::ttd;
        use yara_x::mods::ttd::Ttd;
        use yara_x::mods::ttd_trace::Trace;

        // SAFETY: strings are UTF-8 and live as long as the session.
        let text = |data, len| unsafe {
            String::from_utf8_lossy(slice::<u8>(data, len))
        };

        // SAFETY: `ptr` is valid.
        let pointer_size = unsafe { ffi::yrx_ttd_pointer_size(self.ptr) };

        let mut output = Ttd::new();
        output.arch = match pointer_size {
            4 => Some("x86".to_owned()),
            8 => Some("x64".to_owned()),
            _ => None,
        };

        for m in self.list(ffi::yrx_ttd_modules) {
            let path = text(m.path, m.path_length);
            let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
            let mut module = ttd::Module::new();
            module.set_name(name.to_owned());
            module.set_path(path.into_owned());
            module.set_base(m.base);
            module.set_size(m.size);
            module.loaded_at = Some(m.loaded_at.into()).into();
            output.modules.push(module);
        }

        for p in self.list(ffi::yrx_ttd_processes) {
            let mut process = ttd::ProcessActivity::new();
            process.set_handle(p.handle);
            process.first_at = Some(p.first_at.into()).into();
            process.set_allocations(p.allocations);
            process.set_mappings(p.mappings);
            process.set_protections(p.protections);
            process.set_writes(p.writes);
            process.set_executable(p.executable);
            process.set_bytes_written(p.bytes_written);
            output.other_processes.push(process);
        }

        let names: HashMap<u32, _> = self
            .list(ffi::yrx_ttd_syscall_names)
            .iter()
            .map(|n| (n.number, text(n.text, n.length as usize)))
            .collect();

        let mut trace = Trace::new(pointer_size == 4);

        for s in self.list(ffi::yrx_ttd_syscalls) {
            let Some(name) = names.get(&s.number) else { continue };
            let args: [Option<u64>; 12] = std::array::from_fn(|i| {
                (s.readable & 1 << i != 0).then_some(s.arguments[i])
            });
            trace.add_syscall(name, &args);
        }

        for c in self.list(ffi::yrx_ttd_api_calls) {
            trace.add_calls(
                &text(c.module, c.module_length),
                &text(c.function, c.function_length),
                c.count,
            );
        }

        Facts::new(output, trace)
    }

    /// Returns the contents that a region had when it was mapped.
    pub fn read_initial(
        &self,
        region: usize,
        size: usize,
    ) -> Result<Vec<u8>, Error> {
        let mut data = vec![0; size];
        // SAFETY: `size` is the size of the region.
        check(unsafe {
            ffi::yrx_ttd_read_initial(self.ptr, region, data.as_mut_ptr())
        })?;
        Ok(data)
    }

    /// Replays the trace once for collecting the writes to `count` regions.
    pub fn collect(
        &self,
        first: usize,
        count: usize,
        budget: u64,
    ) -> Result<Batch, Error> {
        let mut batch = null_mut();
        // SAFETY: `ptr` is valid, and is used only by the thread owning `self`.
        check(unsafe {
            ffi::yrx_ttd_collect(self.ptr, first, count, budget, &mut batch)
        })?;
        Ok(Batch(batch))
    }
}

/// The writes collected in one replay.
pub(crate) struct Batch(*mut ffi::Batch);

impl Drop for Batch {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `yrx_ttd_collect`.
        unsafe { ffi::yrx_ttd_batch_free(self.0) }
    }
}

impl Batch {
    /// True if a region was left out for not using too much memory.
    pub fn is_demoted(&self, index: usize) -> bool {
        // SAFETY: the pointer is valid. The caller passes indexes in range.
        unsafe { ffi::yrx_ttd_batch_demoted(self.0, index) != 0 }
    }

    pub fn take(&mut self, index: usize) -> Log {
        // SAFETY: same as above.
        let log = unsafe { ffi::yrx_ttd_batch_take(self.0, index) };
        assert!(!log.is_null(), "out of memory");
        Log(log)
    }
}

/// The writes to one region. Empty until [`Log::merge`] is called.
pub(crate) struct Log(*mut ffi::Log);

// SAFETY: a log owns all its data.
unsafe impl Send for Log {}

impl Drop for Log {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `yrx_ttd_batch_take`.
        unsafe { ffi::yrx_ttd_log_free(self.0) }
    }
}

impl Log {
    /// Puts together the writes seen by each thread during the replay.
    pub fn merge(&mut self) -> Result<(), Error> {
        // SAFETY: the pointer is valid.
        check(unsafe { ffi::yrx_ttd_log_merge(self.0) })
    }
}

impl Writes for Log {
    fn count(&self) -> u64 {
        // SAFETY: the pointer is valid.
        unsafe { ffi::yrx_ttd_log_size(self.0) }
    }

    fn for_each(&self, mut f: impl FnMut(Write<'_>) -> bool) {
        // SAFETY: chunks and arenas change only in `merge`, which needs
        // `&mut self`.
        let arenas: Vec<&[u8]> = unsafe {
            (0..ffi::yrx_ttd_log_arena_count(self.0))
                .map(|i| {
                    let mut len = 0;
                    let data = ffi::yrx_ttd_log_arena(self.0, i, &mut len);
                    slice(data, len)
                })
                .collect()
        };
        // SAFETY: same as above.
        for i in 0..unsafe { ffi::yrx_ttd_log_chunk_count(self.0) } {
            let chunk = unsafe {
                let mut len = 0;
                let writes = ffi::yrx_ttd_log_chunk(self.0, i, &mut len);
                slice(writes, len)
            };
            for write in chunk {
                let len = write.length as usize;
                let bytes = match write.payload.get(..len) {
                    Some(bytes) => bytes,
                    None => {
                        let at = u64::from_le_bytes(write.payload);
                        let offset = at as u32 as usize;
                        &arenas[(at >> 32) as usize][offset..offset + len]
                    }
                };
                if !f(Write {
                    position: write.position,
                    offset: write.offset as usize,
                    bytes,
                }) {
                    return;
                }
            }
        }
    }
}
