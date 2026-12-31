/*! Mirrors `cpp/shim.h`, where everything is documented. */
#![cfg_attr(not(feature = "module"), allow(dead_code))]
use std::ffi::{c_char, c_void};

use crate::Position;

#[repr(C)]
pub struct Session {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct Batch {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct Log {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct Callbacks {
    pub context: *mut c_void,
    pub cancelled: extern "C" fn(*mut c_void) -> i32,
    pub log: extern "C" fn(*mut c_void, i32, *const c_char, usize),
}

#[repr(C)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub allocated_at: Position,
    pub freed_at: Position,
    pub protection: u32,
    pub image: u32,
}

#[repr(C)]
pub struct Protection {
    pub at: Position,
    pub base: u64,
    pub size: u64,
    pub protection: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct Module {
    pub path: *const u8,
    pub path_length: usize,
    pub base: u64,
    pub size: u64,
    pub loaded_at: Position,
}

#[repr(C)]
pub struct Process {
    pub handle: u64,
    pub bytes_written: u64,
    pub first_at: Position,
    pub allocations: u32,
    pub mappings: u32,
    pub protections: u32,
    pub writes: u32,
    pub executable: u32,
}

#[repr(C)]
pub struct Syscall {
    pub position: Position,
    pub arguments: [u64; 12],
    pub readable: u32,
    pub thread_id: u32,
    pub number: u32,
    pub status: i32,
    pub status_known: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct Name {
    pub number: u32,
    pub length: u32,
    pub text: *const u8,
}

#[repr(C)]
pub struct ApiCall {
    pub module: *const u8,
    pub module_length: usize,
    pub function: *const u8,
    pub function_length: usize,
    pub count: u64,
}

#[repr(C)]
pub struct Write {
    pub position: Position,
    pub offset: u32,
    pub length: u32,
    pub payload: [u8; 8],
}

unsafe extern "C" {
    pub fn yrx_ttd_last_error() -> *const c_char;
    pub fn yrx_ttd_open(
        trace: *const u16,
        runtime: *const u16,
        rebuild_index: i32,
        callbacks: Callbacks,
        session: *mut *mut Session,
    ) -> i32;
    pub fn yrx_ttd_close(session: *mut Session);
    pub fn yrx_ttd_pointer_size(session: *const Session) -> u32;
    pub fn yrx_ttd_discover(session: *mut Session, behavior: i32) -> i32;
    pub fn yrx_ttd_regions(
        session: *const Session,
        count: *mut usize,
    ) -> *const Region;
    pub fn yrx_ttd_protections(
        session: *const Session,
        count: *mut usize,
    ) -> *const Protection;
    pub fn yrx_ttd_modules(
        session: *const Session,
        count: *mut usize,
    ) -> *const Module;
    pub fn yrx_ttd_processes(
        session: *const Session,
        count: *mut usize,
    ) -> *const Process;
    pub fn yrx_ttd_syscalls(
        session: *const Session,
        count: *mut usize,
    ) -> *const Syscall;
    pub fn yrx_ttd_syscall_names(
        session: *const Session,
        count: *mut usize,
    ) -> *const Name;
    pub fn yrx_ttd_api_calls(
        session: *const Session,
        count: *mut usize,
    ) -> *const ApiCall;
    pub fn yrx_ttd_read_initial(
        session: *mut Session,
        region: usize,
        destination: *mut u8,
    ) -> i32;
    pub fn yrx_ttd_collect(
        session: *mut Session,
        first: usize,
        count: usize,
        budget: u64,
        batch: *mut *mut Batch,
    ) -> i32;
    pub fn yrx_ttd_batch_demoted(batch: *const Batch, index: usize) -> i32;
    pub fn yrx_ttd_batch_take(batch: *mut Batch, index: usize) -> *mut Log;
    pub fn yrx_ttd_batch_free(batch: *mut Batch);
    pub fn yrx_ttd_log_merge(log: *mut Log) -> i32;
    pub fn yrx_ttd_log_size(log: *const Log) -> u64;
    pub fn yrx_ttd_log_chunk_count(log: *const Log) -> usize;
    pub fn yrx_ttd_log_chunk(
        log: *const Log,
        index: usize,
        count: *mut usize,
    ) -> *const Write;
    pub fn yrx_ttd_log_arena_count(log: *const Log) -> usize;
    pub fn yrx_ttd_log_arena(
        log: *const Log,
        index: usize,
        length: *mut usize,
    ) -> *const u8;
    pub fn yrx_ttd_log_free(log: *mut Log);
}
