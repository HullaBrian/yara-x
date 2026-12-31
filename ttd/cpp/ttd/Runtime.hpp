#ifndef YRX_TTD_TTD_RUNTIME_HPP
#define YRX_TTD_TTD_RUNTIME_HPP

#include <cstdint>
#include <string>
#include <utility>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

namespace yrxttd::ttd {
    // Loads TTDReplay.dll, which comes with WinDbg and may not be redistributed. It is
    // loaded from the given directory, or from the program's own if empty. The process keeps the
    // first one it loads. Throws TraceError on failure.
    void loadRuntime(std::wstring const& directory);

    // The SDK's MakeReplayEngine, without needing TTDReplay.lib at link time
    std::pair<TTD::Replay::UniqueReplayEngine, uint32_t> makeReplayEngine();
}

#endif
