---
title: "ttd"
description: ""
summary: ""
date: 2026-12-31T00:00:00+00:00
lastmod: 2026-12-31T00:00:00+00:00
draft: false
menu:
  docs:
    parent: ""
    identifier: "ttd-module"
weight: 1000
toc: true
seo:
  title: "" # custom title (optional)
  description: "" # custom description (recommended)
  canonical: "" # custom canonical URL (optional)
  noindex: false # false (default) or true
---

The `ttd` module describes the
[Time Travel Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview)
trace whose memory is being scanned. See
[Scanning TTD traces]({{< ref "commands.md" >}}#scanning-ttd-traces) for how
traces are scanned.

The module is not included by default, YARA-X must be built with the `ttd`
feature of the CLI, or the `ttd-module` feature of the library.

```yara
import "ttd"

rule injected_loader {
  strings:
    $a = "ReflectiveLoader"
  condition:
    $a and
    ttd.region.executable and
    ttd.syscalls("NtWriteVirtualMemory") > 0
}
```

Everything is undefined when the scanned data is not a trace, or when a trace
is scanned with `--no-ttd`.

-------

## Functions

These functions look at the whole recording, not only at what happened before
the scanned memory had its current contents. They return the same result for
every region of a trace.

### syscalls(name)

Returns how many times the program made the system call `name`, which can be a
string or a regular expression. System calls made directly, without going
through `ntdll.dll`, are included.

Example: `ttd.syscalls("NtCreateThreadEx") > 0`

Example: `ttd.syscalls(/^NtMapViewOfSection(Ex)?$/) > 0`

### syscalls(name, arg, value)

Returns how many times the program made the system call `name` with `value` as
its argument number `arg`. The first argument is number 1, up to 12 are
available. Calls that failed are included.

The result is undefined if none of the calls is known to have that value, but the
argument was not recorded in some of them.

Example: `ttd.syscalls("NtAllocateVirtualMemory", 6, 0x40) > 0`

Arguments are compared as they were passed. Pointers are not followed, which
means that a size passed by reference can't be compared.

In 64-bits programs, if `value` fits in 32 bits, only the lower half of
arguments from the fifth onwards is compared. The upper half can contain garbage
when the argument is a 32-bits one.

### calls(function)

Returns how many times the program's own code called the library function
`function`, which can be a string or a regular expression. Calls that Windows
libraries make to each other are not included.

Example: `ttd.calls("VirtualAlloc") > 0`

### calls(module, function)

Like the previous one, but only for the function exported by `module`. The case
of `module` doesn't matter.

`kernel32.dll` and `kernelbase.dll` are considered the same module, because most
functions are in both, and which one a program calls depends on how it was built.

Some functions are just another name for a function in other module, and calls are
counted only for the latter. For example, calls to `HeapAlloc` are calls to
`RtlAllocateHeap` in `ntdll.dll`.

Example: `ttd.calls("ws2_32.dll", "connect") > 0`

### Sogen traces

Everything works in the same way with traces recorded with
[Sogen]({{< ref "commands.md" >}}#sogen-traces), as long as they contain the
required information. With traces recorded by older versions of Sogen, which
don't store the arguments of system calls, `syscalls(name, arg, value)` is
undefined for the calls that were made, and `other_processes` is empty. `yr`
shows a warning when that happens.

-------

## Module structure

| Field           | Type                                          | Description                                                                          |
|-----------------|-----------------------------------------------|--------------------------------------------------------------------------------------|
| arch            | string                                        | Architecture of the recorded program: `"x86"` or `"x64"`                             |
| position        | [Position](#position)                         | Position in the trace at which the memory had the scanned contents                   |
| region          | [Region](#region)                             | Memory region whose contents are being scanned                                       |
| modules         | array of [Module](#module)                    | Modules loaded during the recording, in load order                                   |
| other_processes | array of [ProcessActivity](#processactivity)  | What the program did to the memory of other processes, one entry per process handle  |

### Position

A position in the trace. In WinDbg it is displayed as `sequence:steps`, both in
hexadecimal. In traces recorded with Sogen `sequence` is the number of
instructions executed, and `steps` is always zero.

| Field    | Type    | Description                 |
|----------|---------|-----------------------------|
| sequence | integer | First half of the position  |
| steps    | integer | Second half of the position |

### Region

| Field           | Type                  | Description                                                      |
|-----------------|-----------------------|------------------------------------------------------------------|
| base            | integer               | Address where the region starts                                  |
| protection      | integer               | `PAGE_*` protections while it had the scanned contents, combined |
| executable      | bool                  | True if it was executable while it had the scanned contents      |
| all_protections | integer               | Every `PAGE_*` protection the region had at any time, combined   |
| ever_executable | bool                  | True if the region was executable at any time                    |
| is_image        | bool                  | True if the region is the recorded program's own image           |
| writes          | integer               | Number of writes to the region during the whole recording        |
| allocated_at    | [Position](#position) | When the region was allocated or mapped                          |
| freed_at        | [Position](#position) | When the region was freed. Undefined if it never was             |

The size of the region is `filesize`.

`protection` and `executable` look at the time between the last write before the
scan and the next one. Programs often write code to memory that is not executable
yet, and make it executable afterwards. In that case `executable` is true, and
`protection` has both `PAGE_READWRITE` (0x04) and `PAGE_EXECUTE_READ` (0x20),
while for memory that is writable and executable at the same time it has
`PAGE_EXECUTE_READWRITE` (0x40). Contents that were replaced before the memory
was made executable don't have `executable`.

Pages of the same region can have different protections, `protection` includes
those of all of them, and `executable` is true if any is executable. Both are
undefined if the trace doesn't tell.

### Module

| Field     | Type                  | Description                                  |
|-----------|-----------------------|----------------------------------------------|
| name      | string                | File name of the module                      |
| path      | string                | Full path of the module in the recorded host |
| base      | integer               | Address where the module was loaded          |
| size      | integer               | Size of the module in memory                 |
| loaded_at | [Position](#position) | When the module was loaded                   |

### ProcessActivity

| Field         | Type                  | Description                                                                           |
|---------------|-----------------------|---------------------------------------------------------------------------------------|
| handle        | integer               | Handle the program used for the other process                                         |
| first_at      | [Position](#position) | When the program first used the handle for a memory operation                         |
| allocations   | integer               | Number of memory allocations in the other process                                     |
| mappings      | integer               | Number of sections mapped into the other process                                      |
| protections   | integer               | Number of protection changes in the other process                                     |
| writes        | integer               | Number of writes to the other process                                                 |
| executable    | integer               | How many allocations, mappings and protection changes asked for executable memory     |
| bytes_written | integer               | Number of bytes the program asked to write to the other process                       |
