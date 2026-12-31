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
of `module` doesn't matter. This is the module where the function's code is,
which for many functions in `kernel32.dll` is `kernelbase.dll`.

Example: `ttd.calls("ws2_32.dll", "connect") > 0`

### Sogen traces

Everything works in the same way with traces recorded with
[Sogen]({{< ref "commands.md" >}}#sogen-traces), as long as they contain the
required information. With traces recorded by older versions of Sogen, which
don't store the arguments of system calls, `syscalls(name, arg, value)` returns
0 and `other_processes` is empty. `yr` shows a warning when that happens.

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

| Field        | Type                  | Description                                                       |
|--------------|-----------------------|-------------------------------------------------------------------|
| base         | integer               | Address where the region starts                                   |
| size         | integer               | Size of the region in bytes, the same as `filesize`               |
| protection   | integer               | Every `PAGE_*` protection the region had, combined                |
| executable   | bool                  | True if the region was executable at any time                     |
| is_image     | bool                  | True if the region is the recorded program's own image            |
| writes       | integer               | Number of writes to the region during the whole recording         |
| allocated_at | [Position](#position) | When the region was allocated or mapped                           |
| freed_at     | [Position](#position) | When the region was freed. Undefined if it never was              |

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
| releases      | integer               | Number of times memory of the other process was freed or unmapped                     |
| executable    | integer               | How many allocations, mappings and protection changes asked for executable memory     |
| bytes_written | integer               | Number of bytes the program asked to write to the other process                       |
