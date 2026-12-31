// C interface between the replay code and ttd/src/ffi.rs, which mirrors every declaration here.
//
// Functions returning int32_t give 0 on success, 1 when cancelled and 2 on failure, in which case
// yrx_ttd_last_error() has the reason for the calling thread. No exception crosses this boundary.
// Arrays belong to the object they came from.
#ifndef YRX_TTD_SHIM_H
#define YRX_TTD_SHIM_H

#include <stdint.h>

extern "C" {
    struct YrxTtdSession;
    struct YrxTtdBatch;
    struct YrxTtdLog;

    struct YrxTtdPosition { uint64_t sequence; uint64_t steps; };

    struct YrxTtdCallbacks {
        void* context;
        // Both are called from any thread, and must not unwind
        int32_t (*cancelled)(void* context);
        void (*log)(void* context, int32_t level, char const* text, size_t length);
    };

    struct YrxTtdRegion {
        uint64_t base;
        uint64_t size;
        YrxTtdPosition allocated_at;
        YrxTtdPosition freed_at;  // UINT64_MAX:UINT64_MAX when it never was
        uint32_t protection;  // 0 for the image
        uint32_t image;
    };

    // Pages of the program getting a protection. Those of its image before the recording began are
    // not listed.
    struct YrxTtdProtection {
        YrxTtdPosition at;
        uint64_t base;
        uint64_t size;
        uint32_t protection;
        uint32_t reserved;
    };

    struct YrxTtdModule {
        char const* path;  // UTF-8
        size_t path_length;
        uint64_t base;
        uint64_t size;
        YrxTtdPosition loaded_at;
    };

    struct YrxTtdProcess {
        uint64_t handle;
        uint64_t bytes_written;
        YrxTtdPosition first_at;
        uint32_t allocations, mappings, protections, writes, executable;
    };

    struct YrxTtdSyscall {
        YrxTtdPosition position;
        uint64_t arguments[12];
        uint32_t readable;  // bit i: arguments[i] was recorded
        uint32_t thread_id;
        uint32_t number;
        int32_t status;
        uint32_t status_known;
        uint32_t reserved;
    };

    struct YrxTtdName { uint32_t number; uint32_t length; char const* text; };
    struct YrxTtdApiCall {
        char const* module; size_t module_length;
        char const* function; size_t function_length;
        uint64_t count;
    };

    // One recorded write. Up to 8 bytes sit in the payload; more are at
    // (arena index << 32 | offset) in the log's arenas.
    struct YrxTtdWrite {
        YrxTtdPosition position;
        uint32_t offset;
        uint32_t length;
        uint8_t payload[8];
    };

    char const* yrx_ttd_last_error();

    // An empty runtime directory means the default search. The callbacks must outlive the session.
    int32_t yrx_ttd_open(wchar_t const* trace, wchar_t const* runtime, int32_t rebuild_index,
                         YrxTtdCallbacks callbacks, YrxTtdSession** session);
    void yrx_ttd_close(YrxTtdSession* session);
    uint32_t yrx_ttd_pointer_size(YrxTtdSession const* session);  // 0 when unknown

    // Finds the regions; with 'behavior', also lists syscalls and counts API calls
    int32_t yrx_ttd_discover(YrxTtdSession* session, int32_t behavior);
    YrxTtdRegion const* yrx_ttd_regions(YrxTtdSession const* session, size_t* count);
    YrxTtdProtection const* yrx_ttd_protections(YrxTtdSession const* session, size_t* count);  // in trace order
    YrxTtdModule const* yrx_ttd_modules(YrxTtdSession const* session, size_t* count);
    YrxTtdProcess const* yrx_ttd_processes(YrxTtdSession const* session, size_t* count);
    YrxTtdSyscall const* yrx_ttd_syscalls(YrxTtdSession const* session, size_t* count);
    YrxTtdName const* yrx_ttd_syscall_names(YrxTtdSession const* session, size_t* count);
    YrxTtdApiCall const* yrx_ttd_api_calls(YrxTtdSession const* session, size_t* count);

    // What the recording knows of a region's contents when it came to be. Bytes it does not know
    // are zero.
    int32_t yrx_ttd_read_initial(YrxTtdSession* session, size_t region, uint8_t* destination);

    // Collects the writes of regions [first, first + count) in one replay. A region dropped to
    // stay inside the budget (0: none) is demoted, and has to be collected on its own.
    int32_t yrx_ttd_collect(YrxTtdSession* session, size_t first, size_t count, uint64_t budget, YrxTtdBatch** batch);
    int32_t yrx_ttd_batch_demoted(YrxTtdBatch const* batch, size_t index);
    // Hands over one region's writes, not yet in order. Merging does not touch the engine and may
    // run on any thread; until then the log reads as empty.
    YrxTtdLog* yrx_ttd_batch_take(YrxTtdBatch* batch, size_t index);
    void yrx_ttd_batch_free(YrxTtdBatch* batch);

    int32_t yrx_ttd_log_merge(YrxTtdLog* log);
    uint64_t yrx_ttd_log_size(YrxTtdLog const* log);
    size_t yrx_ttd_log_chunk_count(YrxTtdLog const* log);
    YrxTtdWrite const* yrx_ttd_log_chunk(YrxTtdLog const* log, size_t index, size_t* count);
    size_t yrx_ttd_log_arena_count(YrxTtdLog const* log);
    uint8_t const* yrx_ttd_log_arena(YrxTtdLog const* log, size_t index, size_t* length);
    void yrx_ttd_log_free(YrxTtdLog* log);
}

#endif
