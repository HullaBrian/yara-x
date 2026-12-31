#include "ApiCalls.hpp"

#include "../core/Errors.hpp"
#include "../core/Text.hpp"
#include "ParallelReplay.hpp"
#include "SymbolResolver.hpp"

#include <algorithm>
#include <atomic>
#include <cwctype>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace yrxttd::ttd {
    namespace {
        using namespace TTD;
        using namespace TTD::Replay;

        struct Range {
            uint64_t base = 0;
            uint64_t end = 0;
            bool system = false;
        };

        bool isSystemPath(std::wstring path) {
            std::transform(path.begin(), path.end(), path.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
            return path.find(L"\\windows\\") != std::wstring::npos;
        }

        // Ranges are sorted by base
        Range const* find(std::vector<Range> const& ranges, uint64_t address) {
            auto const after = std::upper_bound(ranges.begin(), ranges.end(), address, [](uint64_t value, Range const& range) {
                return value < range.base;
            });
            if (after == ranges.begin()) return nullptr;

            Range const& range = *std::prev(after);
            return address < range.end ? &range : nullptr;
        }
    }

    std::vector<ApiCall> countApiCalls(TraceSession& session, Log const& log, CancelToken const& cancel) {
        IReplayEngine* engine = session.engine();
        size_t const count = engine->GetModuleLoadedEventCount();
        ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();

        struct Export {
            std::string module;
            std::string function;
        };
        std::unordered_map<uint64_t, std::vector<Export>> exports;
        std::vector<Range> ranges;
        std::set<std::tuple<uint64_t, uint64_t, std::wstring>> seen;

        UniqueCursor reader = session.newCursor();
        reader->SetDefaultMemoryPolicy(QueryMemoryPolicy::GloballyAggressive);
        size_t truncated = 0;
        for (size_t i = 0; i < count; ++i) {
            if (cancel.cancelled()) return {};

            Module const* module = loads[i].pModule;
            uint64_t const base = static_cast<uint64_t>(module->Address);
            std::wstring const path(module->pName, module->NameLength);
            if (!seen.emplace(base, module->Size, path).second) continue;

            ranges.push_back({ base, base + module->Size, isSystemPath(path) });

            std::string const name = wideToUtf8(GetModuleBaseName(module->pName, module->NameLength));
            reader->SetPosition(loads[i].Position);
            size_t named = 0;
            truncated += visitExports(reader.get(), module->Address, nullptr, [&](std::string const& function, GuestAddress address) {
                if (address != GuestAddress::Null) exports[static_cast<uint64_t>(address)].push_back({ name, function });
                ++named;
                return true;
            });
            log.debug("{} has {} readable export name(s)", name, named);
        }
        std::sort(ranges.begin(), ranges.end(), [](Range const& left, Range const& right) { return left.base < right.base; });
        if (truncated != 0) log.debug("{} export name(s) are not fully recorded; calls to those are not counted", truncated);
        if (exports.empty()) return {};

        PerThread<std::unordered_map<uint64_t, uint64_t>> shards;
        std::atomic<bool> failed{ false };
        auto note = [&](uint64_t from, uint64_t target) noexcept {
            try {
                Range const* const caller = find(ranges, from);
                if (caller != nullptr && caller->system) return;
                if (caller != nullptr && target >= caller->base && target < caller->end) return;
                if (exports.find(target) != exports.end()) ++shards.local()[target];
            } catch (...) {
                failed = true;
            }
        };

        // Which end of the transfer the program counter shows differs between events, so the caller
        // of a call is told by its return address, one instruction on
        auto onCallReturn = [&](GuestAddress target, GuestAddress returnAddress, IThreadView const*) noexcept {
            if (returnAddress != GuestAddress::Null) note(static_cast<uint64_t>(returnAddress) - 1, static_cast<uint64_t>(target));
        };
        auto onIndirectJump = [&](GuestAddress target, IThreadView const* thread) noexcept {
            note(static_cast<uint64_t>(thread->GetProgramCounter()), static_cast<uint64_t>(target));
        };

        UniqueCursor cursor = session.newCursor();
        cursor->SetCallReturnCallback(onCallReturn);
        cursor->SetIndirectJumpCallback(onIndirectJump);
        cursor->SetEventMask(EventMask::None);
        // These callbacks give the engine nothing to filter segments by
        bool const completed = replayWholeTrace(cursor.get(), cancel, ReplayFlags::ReplayAllSegmentsWithoutFiltering);
        if (failed) throw TraceError("ran out of memory while counting API calls");
        if (!completed) return {};

        std::map<std::pair<std::string, std::string>, uint64_t> totals;
        shards.each([&](std::unordered_map<uint64_t, uint64_t> const& shard) {
            for (auto const& [target, calls] : shard) {
                for (Export const& exported : exports[target]) totals[{ exported.module, exported.function }] += calls;
            }
        });

        std::vector<ApiCall> result;
        for (auto const& [name, calls] : totals) result.push_back({ name.first, name.second, calls });
        return result;
    }
}
