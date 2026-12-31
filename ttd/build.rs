fn main() {
    println!("cargo:rustc-check-cfg=cfg(ttd_replay)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=cpp");

    // Microsoft's replay engine, and the C++ ABI needed for talking to it,
    // exist only here. Everywhere else the crate is built without support for
    // opening traces.
    if std::env::var("TARGET").unwrap() != "x86_64-pc-windows-msvc" {
        return;
    }

    println!("cargo:rustc-cfg=ttd_replay");

    let mut build = cc::Build::new();

    build
        .cpp(true)
        .std("c++20")
        .include("cpp/sdk")
        .define("_AMD64_", None)
        .define("NOMINMAX", None)
        .define("WIN32_LEAN_AND_MEAN", None)
        .flag("/EHsc")
        .flag("/utf-8")
        .flag("/permissive-")
        // The replay calls back into this code for every write in the trace,
        // which makes unoptimized builds unusable.
        .opt_level(2);

    for file in [
        "analysis/WriteLog.cpp",
        "core/Text.cpp",
        "discovery/DiscoveryPass.cpp",
        "discovery/RegionLifetimes.cpp",
        "discovery/WriteRouter.cpp",
        "shim.cpp",
        "ttd/ApiCalls.cpp",
        "ttd/GuestArch.cpp",
        "ttd/Memory.cpp",
        "ttd/ParallelReplay.cpp",
        "ttd/Runtime.cpp",
        "ttd/SymbolResolver.cpp",
        "ttd/TraceSession.cpp",
        "ttd/WriteCollector.cpp",
    ] {
        build.file(format!("cpp/{file}"));
    }

    if std::env::var_os("CARGO_FEATURE_CPP_TESTS").is_some() {
        build.file("cpp/tests/all.cpp");
    }

    build.compile("yrx_ttd");
}
