use std::sync::Arc;

use super::Trace;
use crate::mods::ttd::{EntropyDrop, Region, Ttd};
use crate::{ScanOptions, Scanner, compile};

fn trace(is_32bit: bool) -> Arc<Trace> {
    let minus_one = if is_32bit { u32::MAX as u64 } else { u64::MAX };
    let mut trace = Trace::new(is_32bit);
    trace.add_syscall(
        "NtAllocateVirtualMemory",
        &[Some(minus_one), None, Some(0x40)],
    );
    trace.add_syscall(
        "NtAllocateVirtualMemory",
        &[Some(0x1c), Some(2), Some(0x04)],
    );
    trace.add_syscall("NtWriteVirtualMemory", &[Some(0x1c)]);
    trace.add_calls("KERNEL32.DLL", "VirtualAlloc", 3);
    trace.add_calls("KERNELBASE.dll", "VirtualAlloc", 2);
    trace.add_calls("KERNELBASE.dll", "VirtualFree", 1);
    trace.add_calls("WS2_32.dll", "connect", 1);
    Arc::new(trace)
}

fn matches(condition: &str, trace: Option<Arc<Trace>>) -> bool {
    let rules = compile(
        format!(r#"import "ttd" rule t {{ condition: {condition} }}"#)
            .as_str(),
    )
    .unwrap();

    let mut scanner = Scanner::new(&rules);
    let mut options = ScanOptions::new();

    if let Some(trace) = trace {
        let mut output = Ttd::new();
        let mut region = Region::new();
        region.set_base(0x7ff0_0000_0000);
        region.set_executable(true);
        let mut entropy_drop = EntropyDrop::new();
        entropy_drop.set_amount(1.5);
        region.entropy_drop = Some(entropy_drop).into();
        output.region = Some(region).into();
        scanner.set_module_output(Box::new(output)).unwrap();
        options = options.set_ttd_trace(trace);
    }

    let results = scanner.scan_with_options(b"", options).unwrap();
    results.matching_rules().len() == 1
}

#[test]
fn functions() {
    for condition in [
        r#"ttd.syscalls("NtAllocateVirtualMemory") == 2"#,
        r#"ttd.syscalls("NtClose") == 0"#,
        r#"ttd.syscalls(/VirtualMemory$/) == 3"#,
        // The program's own process is -1, whatever its bitness.
        r#"ttd.syscalls("NtAllocateVirtualMemory", 1, -1) == 1"#,
        r#"ttd.syscalls("NtAllocateVirtualMemory", 1, 0x1c) == 1"#,
        r#"ttd.syscalls("NtAllocateVirtualMemory", 1, 5) == 0"#,
        // One of the calls doesn't have this argument, whether it matches is
        // not known unless another one does.
        r#"ttd.syscalls("NtAllocateVirtualMemory", 2, 2) == 1"#,
        r#"not defined ttd.syscalls("NtAllocateVirtualMemory", 2, 0)"#,
        r#"not defined ttd.syscalls("NtAllocateVirtualMemory", 99, 0)"#,
        r#"ttd.syscalls("NtClose", 1, 0) == 0"#,
        r#"ttd.calls("VirtualAlloc") == 5"#,
        r#"ttd.calls("Kernel32.dll", "VirtualAlloc") == 5"#,
        r#"ttd.calls("kernelbase.dll", "VirtualAlloc") == 5"#,
        r#"ttd.calls("kernel32.dll", "VirtualFree") == 1"#,
        r#"ttd.calls("ws2_32.dll", "connect") == 1"#,
        r#"ttd.calls("kernel32.dll", "connect") == 0"#,
        r#"ttd.calls("user32.dll", "VirtualAlloc") == 0"#,
        r#"ttd.calls(/^Virtual/) == 6"#,
        r#"ttd.calls("CreateFileW") == 0"#,
        r#"not defined ttd.syscalls("NtClose", 0, 0)"#,
        r#"ttd.region.executable and ttd.region.base == 0x7ff000000000"#,
        r#"not defined ttd.region.freed_at.sequence"#,
        r#"ttd.region.entropy_drop.amount > 1.2"#,
        r#"not defined ttd.region.entropy_drop.to.sequence"#,
    ] {
        for is_32bit in [false, true] {
            assert!(matches(condition, Some(trace(is_32bit))), "{condition}");
        }
    }
}

#[test]
fn stack_arguments() {
    let upper_half = 0x7ff6_0000_0000;
    for is_32bit in [false, true] {
        let mut trace = Trace::new(is_32bit);
        let arg = Some(upper_half | 0x40);
        trace.add_syscall("NtTest", &[arg; 6]);
        let trace = Arc::new(trace);
        let count = |arg: u32, value: u64| {
            matches(
                &format!(r#"ttd.syscalls("NtTest", {arg}, {value}) == 1"#),
                Some(trace.clone()),
            )
        };
        // The upper half of a stack slot can contain garbage, but registers
        // are always complete.
        assert_eq!(count(4, 0x40), is_32bit);
        assert!(count(5, 0x40));
        assert!(count(6, 0x40));
        assert!(!count(6, 0x41));
        // Pointers are compared completely.
        assert!(count(6, upper_half | 0x40));
        assert_eq!(count(6, 0x7ff7_0000_0040), is_32bit);
    }
}

#[test]
fn undefined_without_trace() {
    for expr in [
        r#"ttd.syscalls("NtClose")"#,
        r#"ttd.syscalls(/./)"#,
        r#"ttd.syscalls("NtClose", 1, 0)"#,
        r#"ttd.calls("VirtualAlloc")"#,
        r#"ttd.calls(/./)"#,
        r#"ttd.calls("kernel32.dll", "VirtualAlloc")"#,
        r#"ttd.region.base"#,
        r#"ttd.arch"#,
    ] {
        assert!(matches(&format!("not defined {expr}"), None), "{expr}");
    }
}

#[test]
fn trace_is_not_kept_for_the_next_scan() {
    let rules = compile(
        r#"import "ttd" rule t { condition: defined ttd.calls("a") }"#,
    )
    .unwrap();
    let mut scanner = Scanner::new(&rules);
    let options = ScanOptions::new().set_ttd_trace(trace(false));
    let results = scanner.scan_with_options(b"", options).unwrap();
    assert_eq!(results.matching_rules().len(), 1);
    assert_eq!(scanner.scan(b"").unwrap().matching_rules().len(), 0);
}
