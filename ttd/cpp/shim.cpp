#include "shim.h"

#include "analysis/WriteLog.hpp"
#include "core/Cancel.hpp"
#include "core/Errors.hpp"
#include "core/Log.hpp"
#include "core/Text.hpp"
#include "discovery/DiscoveryPass.hpp"
#include "discovery/WriteRouter.hpp"
#include "ttd/ApiCalls.hpp"
#include "ttd/Runtime.hpp"
#include "ttd/TraceSession.hpp"
#include "ttd/WriteCollector.hpp"

#include <algorithm>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

using namespace yrxttd;

namespace {
    enum Status : int32_t { Ok = 0, Stopped = 1, Failed = 2 };

    thread_local std::string t_lastError;

    template <typename F>
    int32_t guarded(F&& body) noexcept {
        try {
            return body();
        } catch (Cancelled const&) {
            return Stopped;
        } catch (std::exception const& e) {
            try { t_lastError = e.what(); } catch (...) { t_lastError.clear(); }
        } catch (...) {
            t_lastError.clear();
        }
        return Failed;
    }

    YrxTtdPosition toC(TTD::Replay::Position const& position) {
        return { static_cast<uint64_t>(position.Sequence), static_cast<uint64_t>(position.Steps) };
    }

    static_assert(sizeof(YrxTtdWrite) == sizeof(analysis::WriteEvent));
    static_assert(offsetof(YrxTtdWrite, offset) == offsetof(analysis::WriteEvent, offset));
    static_assert(offsetof(YrxTtdWrite, length) == offsetof(analysis::WriteEvent, length));
    static_assert(offsetof(YrxTtdWrite, payload) == offsetof(analysis::WriteEvent, payload));
    static_assert(sizeof(TTD::Replay::Position) == sizeof(YrxTtdPosition));
    static_assert(offsetof(TTD::Replay::Position, Steps) == offsetof(YrxTtdPosition, steps));
    static_assert(discovery::SyscallRecord::MaxArguments == std::size(decltype(YrxTtdSyscall::arguments){}));

    template <typename T>
    T const* list(std::vector<T> const& items, size_t* count) {
        *count = items.size();
        return items.data();
    }
}

struct YrxTtdSession {
    Log log;
    CancelToken cancel;
    std::optional<ttd::TraceSession> trace;

    discovery::Discovery discovery;
    std::vector<ttd::ApiCall> apiCalls;
    std::optional<discovery::WriteRouter> router;
    std::vector<std::string> modulePaths;

    std::vector<YrxTtdRegion> regions;
    std::vector<YrxTtdProtection> protections;
    std::vector<YrxTtdModule> modules;
    std::vector<YrxTtdProcess> processes;
    std::vector<YrxTtdSyscall> syscalls;
    std::vector<YrxTtdName> syscallNames;
    std::vector<YrxTtdApiCall> apiCallViews;
};

struct YrxTtdBatch { ttd::BatchWrites writes; };

struct YrxTtdLog {
    std::vector<analysis::WriteLog> parts;
    analysis::WriteLog merged;
};

namespace {
    void listModules(YrxTtdSession& session) {
        TTD::Replay::IReplayEngine* engine = session.trace->engine();
        size_t const count = engine->GetModuleLoadedEventCount();
        TTD::Replay::ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();

        session.modulePaths.reserve(count);  // the views below point into these
        for (size_t i = 0; i < count; ++i) {
            TTD::Replay::Module const* module = loads[i].pModule;
            std::string const& path = session.modulePaths.emplace_back(
                wideToUtf8(std::wstring_view(module->pName, module->NameLength))
            );
            session.modules.push_back({
                path.data(), path.size(), static_cast<uint64_t>(module->Address), module->Size, toC(loads[i].Position)
            });
        }
    }

    // The program itself, which is the first module a trace lists. It was mapped before recording
    // began, so no syscall announces it.
    std::optional<discovery::Region> imageRegion(ttd::TraceSession& trace) {
        TTD::Replay::IReplayEngine* engine = trace.engine();
        if (engine->GetModuleLoadedEventCount() == 0) return std::nullopt;

        TTD::Replay::ModuleLoadedEvent const& load = engine->GetModuleLoadedEventList()[0];
        discovery::Region region;
        region.base = static_cast<uint64_t>(load.pModule->Address);
        region.size = load.pModule->Size;
        region.allocatedAt = load.Position;
        region.image = true;

        size_t const unloads = engine->GetModuleUnloadedEventCount();
        for (size_t i = 0; i < unloads; ++i) {
            TTD::Replay::ModuleUnloadedEvent const& unload = engine->GetModuleUnloadedEventList()[i];
            if (unload.pModule->Address != load.pModule->Address || unload.Position < load.Position) continue;
            region.freedAt = unload.Position;
            break;
        }
        // Everything still loaded is "unloaded" where the trace ends
        if (!(region.freedAt < engine->GetLastPosition())) region.freedAt = TTD::Replay::Position::Max;

        if (region.base == 0 || region.size == 0 || region.size > discovery::MaxRegionSize) return std::nullopt;
        return region;
    }
}

extern "C" {
    char const* yrx_ttd_last_error() { return t_lastError.empty() ? "unknown error" : t_lastError.c_str(); }

    int32_t yrx_ttd_open(wchar_t const* trace, wchar_t const* runtime, int32_t rebuild_index,
                         YrxTtdCallbacks callbacks, YrxTtdSession** out) {
        return guarded([&]() -> int32_t {
            auto session = std::make_unique<YrxTtdSession>();
            session->log = Log([callbacks](LogLevel level, std::string_view text) {
                callbacks.log(callbacks.context, static_cast<int32_t>(level), text.data(), text.size());
            }, LogLevel::Debug);
            session->cancel = CancelToken([callbacks] { return callbacks.cancelled(callbacks.context) != 0; });

            ttd::loadRuntime(runtime);
            session->trace.emplace(trace, rebuild_index != 0, session->log);
            if (session->cancel.cancelled()) return Stopped;
            listModules(*session);

            *out = session.release();
            return Ok;
        });
    }

    void yrx_ttd_close(YrxTtdSession* session) { delete session; }

    uint32_t yrx_ttd_pointer_size(YrxTtdSession const* session) {
        switch (session->trace->architecture()) {
            case ttd::GuestArch::X86: return 4;
            case ttd::GuestArch::X64: return 8;
            default: return 0;
        }
    }

    int32_t yrx_ttd_discover(YrxTtdSession* session, int32_t behavior) {
        return guarded([&]() -> int32_t {
            discovery::DiscoveryPass pass(session->log, session->cancel, behavior != 0);
            session->discovery = pass.run(*session->trace);
            if (session->cancel.cancelled()) return Stopped;

            if (behavior != 0) {
                session->apiCalls = ttd::countApiCalls(*session->trace, session->log, session->cancel);
                if (session->cancel.cancelled()) return Stopped;
            }

            std::vector<discovery::Region>& regions = session->discovery.regions;
            if (std::optional<discovery::Region> const image = imageRegion(*session->trace)) {
                regions.push_back(*image);
                std::sort(regions.begin(), regions.end(), [](discovery::Region const& left, discovery::Region const& right) {
                    return std::tie(left.base, left.allocatedAt) < std::tie(right.base, right.allocatedAt);
                });
            }
            session->router.emplace(regions);

            for (discovery::Region const& region : regions) {
                YrxTtdPosition const freed = region.freed() ? toC(region.freedAt) : YrxTtdPosition{ UINT64_MAX, UINT64_MAX };
                session->regions.push_back({
                    region.base, region.size, toC(region.allocatedAt), freed, region.protection, region.image ? 1u : 0u
                });
            }
            for (discovery::ProtectionChange const& change : session->discovery.protections) {
                session->protections.push_back({ toC(change.at), change.base, change.size, change.protection, 0 });
            }
            for (discovery::ProcessActivity const& activity : session->discovery.otherProcesses) {
                session->processes.push_back({
                    activity.handle, activity.bytesWritten, toC(activity.firstAt), activity.allocations, activity.mappings,
                    activity.protections, activity.writes, activity.executable
                });
            }
            for (discovery::SyscallRecord const& record : session->discovery.syscalls) {
                YrxTtdSyscall syscall{};
                syscall.position = toC(record.position);
                std::copy(std::begin(record.arguments), std::end(record.arguments), syscall.arguments);
                syscall.readable = record.readable;
                syscall.thread_id = record.threadId;
                syscall.number = record.number;
                syscall.status = record.status;
                syscall.status_known = record.statusKnown ? 1 : 0;
                session->syscalls.push_back(syscall);
            }
            for (auto const& [number, name] : session->discovery.syscallNames) {
                session->syscallNames.push_back({ number, static_cast<uint32_t>(name.size()), name.data() });
            }
            for (ttd::ApiCall const& call : session->apiCalls) {
                session->apiCallViews.push_back({
                    call.module.data(), call.module.size(), call.function.data(), call.function.size(), call.count
                });
            }

            return Ok;
        });
    }

    YrxTtdRegion const* yrx_ttd_regions(YrxTtdSession const* session, size_t* count) { return list(session->regions, count); }
    YrxTtdProtection const* yrx_ttd_protections(YrxTtdSession const* session, size_t* count) { return list(session->protections, count); }
    YrxTtdModule const* yrx_ttd_modules(YrxTtdSession const* session, size_t* count) { return list(session->modules, count); }
    YrxTtdProcess const* yrx_ttd_processes(YrxTtdSession const* session, size_t* count) { return list(session->processes, count); }
    YrxTtdSyscall const* yrx_ttd_syscalls(YrxTtdSession const* session, size_t* count) { return list(session->syscalls, count); }
    YrxTtdName const* yrx_ttd_syscall_names(YrxTtdSession const* session, size_t* count) { return list(session->syscallNames, count); }
    YrxTtdApiCall const* yrx_ttd_api_calls(YrxTtdSession const* session, size_t* count) { return list(session->apiCallViews, count); }

    int32_t yrx_ttd_read_initial(YrxTtdSession* session, size_t index, uint8_t* destination) {
        return guarded([&]() -> int32_t {
            discovery::Region const& region = session->discovery.regions.at(index);
            TTD::Replay::UniqueCursor cursor = session->trace->newCursor(region.allocatedAt);

            for (uint64_t offset = 0; offset < region.size;) {
                TTD::Replay::MemoryBuffer const buffer = cursor->QueryMemoryBuffer(
                    TTD::GuestAddress{ region.base + offset },
                    TTD::BufferView{ destination + offset, static_cast<size_t>(region.size - offset) },
                    TTD::Replay::QueryMemoryPolicy::GloballyAggressive
                );
                if (buffer.Memory.Size != 0) {
                    offset += buffer.Memory.Size;
                    continue;
                }
                // A query answers one unbroken stretch and says nothing of what lies past a hole
                destination[offset++] = 0;
            }

            return session->cancel.cancelled() ? Stopped : Ok;
        });
    }

    int32_t yrx_ttd_collect(YrxTtdSession* session, size_t first, size_t count, uint64_t budget, YrxTtdBatch** out) {
        return guarded([&]() -> int32_t {
            ttd::WriteCollector collector(*session->router, session->cancel);
            auto batch = std::make_unique<YrxTtdBatch>();
            batch->writes = collector.collectBatchWrites(*session->trace, first, count, budget);
            if (session->cancel.cancelled()) return Stopped;

            *out = batch.release();
            return Ok;
        });
    }

    int32_t yrx_ttd_batch_demoted(YrxTtdBatch const* batch, size_t index) { return batch->writes.demoted[index] ? 1 : 0; }

    YrxTtdLog* yrx_ttd_batch_take(YrxTtdBatch* batch, size_t index) {
        YrxTtdLog* log = nullptr;
        guarded([&]() -> int32_t {
            log = new YrxTtdLog{ std::move(batch->writes.parts[index]), {} };
            return Ok;
        });
        return log;
    }

    void yrx_ttd_batch_free(YrxTtdBatch* batch) { delete batch; }

    int32_t yrx_ttd_log_merge(YrxTtdLog* log) {
        return guarded([&]() -> int32_t {
            log->merged = analysis::WriteLog::merge(std::move(log->parts));
            log->parts.clear();
            return Ok;
        });
    }

    uint64_t yrx_ttd_log_size(YrxTtdLog const* log) { return log->merged.size(); }
    size_t yrx_ttd_log_chunk_count(YrxTtdLog const* log) { return log->merged.chunkCount(); }

    YrxTtdWrite const* yrx_ttd_log_chunk(YrxTtdLog const* log, size_t index, size_t* count) {
        std::span<analysis::WriteEvent const> const chunk = log->merged.chunk(index);
        *count = chunk.size();
        return reinterpret_cast<YrxTtdWrite const*>(chunk.data());
    }

    size_t yrx_ttd_log_arena_count(YrxTtdLog const* log) { return log->merged.arenaCount(); }

    uint8_t const* yrx_ttd_log_arena(YrxTtdLog const* log, size_t index, size_t* length) {
        std::span<uint8_t const> const arena = log->merged.arena(index);
        *length = arena.size();
        return arena.data();
    }

    void yrx_ttd_log_free(YrxTtdLog* log) { delete log; }
}
