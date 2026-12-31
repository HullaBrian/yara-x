#include "Runtime.hpp"

#include "../core/Errors.hpp"
#include "../core/Text.hpp"

#include <filesystem>
#include <format>
#include <mutex>
#include <system_error>
#include <vector>

#include <windows.h>
#include <appmodel.h>

namespace yrxttd::ttd {
    namespace {
        namespace fs = std::filesystem;

        using CreateReplayEngineFn = uint32_t(__cdecl*)(TTD::Replay::IReplayEngine*&, GUID const&) noexcept;

        std::mutex g_mutex;
        CreateReplayEngineFn g_createReplayEngine = nullptr;

        fs::path programDirectory() {
            std::wstring path(32768, L'\0');
            DWORD const length = ::GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
            path.resize(length);
            return fs::path(path).parent_path();
        }

        std::vector<fs::path> winDbgDirectories() {
            constexpr wchar_t const* Family = L"Microsoft.WinDbg_8wekyb3d8bbwe";

            UINT32 count = 0;
            UINT32 length = 0;
            if (::GetPackagesByPackageFamily(Family, &count, nullptr, &length, nullptr) != ERROR_INSUFFICIENT_BUFFER) return {};

            std::vector<PWSTR> names(count);
            std::vector<wchar_t> buffer(length);
            if (::GetPackagesByPackageFamily(Family, &count, names.data(), &length, buffer.data()) != ERROR_SUCCESS) return {};

            std::vector<fs::path> directories;
            for (UINT32 i = 0; i < count; ++i) {
                UINT32 pathLength = 0;
                if (::GetPackagePathByFullName(names[i], &pathLength, nullptr) != ERROR_INSUFFICIENT_BUFFER) continue;

                std::vector<wchar_t> path(pathLength);
                if (::GetPackagePathByFullName(names[i], &pathLength, path.data()) != ERROR_SUCCESS) continue;
                directories.push_back(fs::path(path.data()) / L"amd64" / L"ttd");
            }
            return directories;
        }
    }

    void loadRuntime(std::wstring const& directory) {
        std::lock_guard<std::mutex> const guard(g_mutex);
        if (g_createReplayEngine != nullptr) return;

        std::string problem;
        std::error_code error;
        fs::path const dll = fs::absolute(directory.empty() ? programDirectory() : fs::path(directory), error) / L"TTDReplay.dll";
        if (!error && fs::is_regular_file(dll, error)) {
            // Its one non-system import, TTDReplayCPU.dll, has to come from the same directory
            HMODULE const module = ::LoadLibraryExW(
                dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
            );
            if (module == nullptr) {
                problem = std::format(" ({} exists but failed to load: error {})", wideToUtf8(dll.wstring()), ::GetLastError());
            } else {
                g_createReplayEngine = reinterpret_cast<CreateReplayEngineFn>(::GetProcAddress(module, "CreateReplayEngine"));
                if (g_createReplayEngine != nullptr) return;

                problem = std::format(" ({} has no CreateReplayEngine)", wideToUtf8(dll.wstring()));
                ::FreeLibrary(module);
            }
        }

        std::string help = "They come with WinDbg: install it, and copy both files next to this program";
        if (directory.empty()) {
            for (fs::path const& found : winDbgDirectories()) {
                // Windows does not let other programs load what is inside a packaged app
                help = std::format(
                    "Copy both files from the installed WinDbg ({}) to {}",
                    wideToUtf8(found.wstring()), wideToUtf8(programDirectory().wstring())
                );
            }
        }

        throw TraceError(std::format(
            "TTDReplay.dll and TTDReplayCPU.dll, needed for replaying TTD traces, could not be loaded{}. {}, or tell in which directory they are",
            problem, help
        ));
    }

    std::pair<TTD::Replay::UniqueReplayEngine, uint32_t> makeReplayEngine() {
        TTD::Replay::IReplayEngine* engine = nullptr;
        uint32_t const result = g_createReplayEngine(engine, __uuidof(TTD::Replay::IReplayEngineView));

        return { TTD::Replay::UniqueReplayEngine(engine), result };
    }
}
