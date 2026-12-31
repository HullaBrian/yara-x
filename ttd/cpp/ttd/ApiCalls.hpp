#ifndef YRX_TTD_TTD_APICALLS_HPP
#define YRX_TTD_TTD_APICALLS_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "TraceSession.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace yrxttd::ttd {
    // How often the program's own code entered one exported function
    struct ApiCall {
        std::string module;    // base name, as recorded
        std::string function;  // every name the address is exported under gets an entry
        uint64_t count = 0;
    };

    // Counts, in one replay, the calls and indirect jumps that go from the program's own code into
    // an export of another module. Its own code is everything outside the Windows directory's
    // modules: the program, the libraries it brought along and memory it filled at run time. Calls
    // between system libraries are left out, so a kernel32 export that forwards to kernelbase counts
    // once and the loader's own activity not at all.
    std::vector<ApiCall> countApiCalls(TraceSession& session, Log const& log, CancelToken const& cancel);
}

#endif
