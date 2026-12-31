#ifndef YRX_TTD_DISCOVERY_DISCOVERYPASS_HPP
#define YRX_TTD_DISCOVERY_DISCOVERYPASS_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "../ttd/TraceSession.hpp"
#include "ProcessActivity.hpp"
#include "Region.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace yrxttd::discovery {
    // One transition into the kernel, wherever the program made it
    struct SyscallRecord {
        static constexpr size_t MaxArguments = 12;

        TTD::Replay::Position position = TTD::Replay::Position::Invalid;
        uint64_t arguments[MaxArguments] = {};  // more than the call takes, so the tail is arbitrary
        uint32_t readable = 0;                  // bit i: arguments[i] was recorded
        uint32_t threadId = 0;
        uint32_t number = 0;
        int32_t status = 0;
        bool statusKnown = false;
    };

    // Pages of the program getting a protection, when committed or mapped or by changing it later
    struct ProtectionChange {
        TTD::Replay::Position at;
        uint64_t base = 0;
        uint64_t size = 0;
        uint32_t protection = 0;
    };

    struct Discovery {
        std::vector<Region> regions;  // sorted by base, then by age
        std::vector<ProtectionChange> protections;  // in trace order
        std::vector<ProcessActivity> otherProcesses;

        // Only when syscalls are recorded: every one in trace order, and the names of their numbers
        std::vector<SyscallRecord> syscalls;
        std::unordered_map<uint32_t, std::string> syscallNames;
    };

    // Discovers address-space changes from KernelCall gap events. Gap events are emitted below
    // guest control, so this sees both ordinary ntdll calls and hand-written direct syscalls.
    // A second replay resolves kernel-written out-parameters and NTSTATUS values.
    class DiscoveryPass {
        public:
            DiscoveryPass(Log const& log, CancelToken cancel = {}, bool recordSyscalls = false)
                : m_log(log)
                , m_cancel(std::move(cancel))
                , m_recordSyscalls(recordSyscalls)
            {}

            Discovery run(ttd::TraceSession& traceSession);

            uint32_t replayPasses() const { return this->m_replayPasses; }
        private:
            Log m_log;
            CancelToken m_cancel;
            bool m_recordSyscalls = false;
            uint32_t m_replayPasses = 0;
    };
}

#endif
