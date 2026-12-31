// The C++ unit tests as one translation unit, run from Rust by the `cpp-tests` feature. One unit,
// because a linker drops self-registering tests from a library whose objects nothing refers to.
#include "WriteLogTests.cpp"
#include "RegionTests.cpp"

#include <iostream>
#include <exception>

namespace {
    int g_failures = 0;
}

std::vector<test::Case>& test::cases() {
    static std::vector<Case> all;
    return all;
}

void test::fail(char const* file, int line, std::string const& what) {
    ++g_failures;
    std::cerr << file << '(' << line << "): error: " << what << '\n';
}

// Returns how many tests ran, or -1 when any failed
extern "C" int32_t yrx_ttd_run_cpp_tests() {
    int32_t ran = 0;
    for (test::Case const& testCase : test::cases()) {
        ++ran;
        try {
            testCase.body();
        } catch (std::exception const& e) {
            test::fail(testCase.name, 0, std::string("unexpected exception: ") + e.what());
        }
    }

    return g_failures == 0 ? ran : -1;
}
