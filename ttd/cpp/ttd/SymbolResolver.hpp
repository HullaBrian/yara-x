#ifndef YRX_TTD_TTD_SYMBOLRESOLVER_HPP
#define YRX_TTD_TTD_SYMBOLRESOLVER_HPP

#include "../core/Log.hpp"
#include "GuestArch.hpp"

#include <functional>
#include <span>
#include <string>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace yrxttd::ttd {
    // Walks the export directory of a module as it appears in the trace and returns the address of
    // one export. Returns GuestAddress::Null when the module is not readable at this position, the
    // name is not exported, or the export is a forwarder.
    //
    // The module is read out of the guest rather than off disk, so the address returned is the one
    // the traced process actually called, ASLR and hot-patching included.
    //
    // arch, when given, receives the module's architecture whether or not the export was found, so
    // one pass over the headers answers both questions.
    //
    // log carries the one thing a return value cannot: whether the export table itself was fully
    // recorded. Names the trace only partly holds are skipped rather than compared as prefixes, so
    // Null can mean "not exported" or "the entry naming it was unreadable", and only the log
    // distinguishes them.
    TTD::GuestAddress resolveExport(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress moduleBase,
        char const* exportName,
        GuestArch* arch = nullptr,
        Log const& log = Log()
    );

    // Walks a module's named exports. Calls visit(name, address) for each, with Null as the address of
    // a forwarder, until it returns false. Names the trace only partly holds are skipped and counted
    // in the return value.
    size_t visitExports(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress moduleBase,
        GuestArch* arch,
        std::function<bool(std::string const&, TTD::GuestAddress)> const& visit
    );

    // The same for several exports in one walk of the name table. The answers line up with
    // exportNames, Null where resolveExport would have returned it.
    std::vector<TTD::GuestAddress> resolveExports(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress moduleBase,
        std::span<char const* const> exportNames,
        GuestArch* arch = nullptr,
        Log const& log = Log()
    );

    // What reading the recorded program's own headers established
    struct TraceArchitecture {
        GuestArch arch = GuestArch::Unknown;
        // Whether any module's PE headers could be parsed at all. A trace whose headers are
        // unreadable is a different problem from a trace of an architecture this build cannot
        // decode calls for, and only the latter is worth refusing outright.
        bool identified = false;
    };

    // The architecture of the traced process itself, from the PE headers of the first module the
    // trace saw loaded, which is the program being recorded. Only for reporting and for turning an
    // unsupported trace away: what a *call* is decoded as always comes from the module its target
    // lives in, which under WoW64 is not always this.
    TraceArchitecture traceArchitecture(TTD::Replay::IReplayEngine* engine);
}

#endif
