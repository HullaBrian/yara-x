//! Builds small traces as described in Sogen's documentation, and scans them.
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::format::{EXECUTE, HOST_WRITE, Section, WRITE};
use crate::{Error, Report, Schedule, TraceKind, TraceScanner, trace_kind};

const IMAGE: u64 = 0x1_4000_0000;
const KERNEL32: u64 = 0x7ff0_0000_0000;
const VIRTUAL_ALLOC: u64 = KERNEL32 + 0x100;
const BUFFER: u64 = 0x20_0000;
const VIEW_RW: u64 = 0x30_0000;
const VIEW_RX: u64 = 0x40_0000;
const STACK: u64 = 0x10_0000;

const PRIVATE: u64 = 0x20000;
const MAPPED: u64 = 0x40000;
const COMMIT: u64 = 0x1000;
const RESERVE: u64 = 0x2000;
const FREE: u64 = 0x10000;

#[derive(Default)]
struct Bytes(Vec<u8>);

impl Bytes {
    fn u64s(mut self, values: &[u64]) -> Self {
        values.iter().for_each(|v| self.0.extend(v.to_le_bytes()));
        self
    }
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push(value as u8 | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }
    fn varints(mut self, values: &[u64]) -> Self {
        values.iter().for_each(|v| self.varint(*v));
        self
    }
    fn zigzag(&mut self, value: i64) {
        self.varint(((value << 1) ^ (value >> 63)) as u64);
    }
    fn text(mut self, text: &str) -> Self {
        self.varint(text.len() as u64);
        self.0.extend(text.bytes());
        self
    }
    fn streams(self, streams: &[Vec<u8>]) -> Self {
        let sizes: Vec<u64> = streams.iter().map(|s| s.len() as u64).collect();
        let mut result = self.u64s(&sizes);
        streams.iter().for_each(|s| result.0.extend(s));
        result
    }
}

struct Event {
    step: u64,
    kind: u8,
    ip: u64,
    address: u64,
    data: Vec<u8>,
}

struct Syscall {
    step: u64,
    event: u64,
    events: u64,
    id: u64,
    args: [u64; 4],
}

struct Change {
    step: u64,
    event: u64,
    address: u64,
    size: u64,
    allocation: u64,
    state: u64,
    kind: u64,
    protection: u64,
}

struct View {
    address: u64,
    offset: u64,
    step: u64,
    event: u64,
}

/// A trace being recorded.
#[derive(Default)]
struct Recorder {
    step: u64,
    first_step: u64,
    events: Vec<Event>,
    syscalls: Vec<Syscall>,
    changes: Vec<Change>,
    views: Vec<View>,
}

const SYSCALLS: &[&str] = &[
    "NtAllocateVirtualMemory",
    "NtFreeVirtualMemory",
    "NtMapViewOfSection",
    "NtWriteVirtualMemory",
];

impl Recorder {
    fn execute(&mut self, ip: u64) {
        self.step += 1;
        self.event(EXECUTE, ip, ip, &[0x90]);
    }

    /// Executes an instruction of the program that writes something.
    fn write(&mut self, address: u64, data: &[u8]) {
        self.execute(IMAGE + 0x1000);
        self.event(WRITE, IMAGE + 0x1000, address, data);
    }

    fn event(&mut self, kind: u8, ip: u64, address: u64, data: &[u8]) {
        let data = data.to_vec();
        self.events.push(Event { step: self.step, kind, ip, address, data });
    }

    fn syscall(
        &mut self,
        name: &str,
        args: [u64; 4],
        handler: impl FnOnce(&mut Self),
    ) {
        self.execute(KERNEL32 + 0x500);
        let id = SYSCALLS.iter().position(|s| *s == name).unwrap() as u64;
        let event = self.events.len() as u64;
        handler(self);
        let events = self.events.len() as u64 - event;
        let step = self.step;
        self.syscalls.push(Syscall { step, event, events, id, args });
    }

    fn change(&mut self, address: u64, size: u64, state: u64, prot: u64) {
        self.changes.push(Change {
            step: self.step,
            event: self.events.len() as u64,
            address,
            size,
            allocation: address,
            state,
            kind: PRIVATE,
            protection: prot,
        });
    }

    fn view(&mut self, address: u64, offset: u64, protection: u64) {
        self.syscall("NtMapViewOfSection", [0x50, u64::MAX, 0, 0], |r| {
            r.change(address, 0x1000, COMMIT, protection);
            r.changes.last_mut().unwrap().kind = MAPPED;
            let (step, event) = (r.step, r.events.len() as u64);
            r.views.push(View { address, offset, step, event });
        });
    }

    fn chunk(&self, events: &[Event], code: u64, bulk: &mut Vec<u8>) -> Bytes {
        let mut streams: [Bytes; 8] = Default::default();
        let (mut step, mut ip, mut next_ip) = (0, 0_u64, 0_u64);
        let mut by_ip = std::collections::HashMap::new();
        let mut by_kind = [0_u64; 16];
        let mut bulk_end = 0;
        let mut next_code = 0;

        for event in events {
            let [tags, steps, ips, codes, addresses, sizes, data, refs] =
                &mut streams;
            let mut tag = event.kind;
            let regular = step + (event.kind == EXECUTE) as u64;
            if event.step != regular {
                tag |= 0x10;
                steps.varint(event.step - step);
            }
            step = event.step;
            if event.kind == EXECUTE {
                tag |= 0x20;
                ips.zigzag(event.ip.wrapping_sub(next_ip) as i64);
                next_ip = event.ip + 1;
                // There is one entry per executed instruction.
                codes.zigzag(if next_code == 0 { code as i64 } else { 0 });
                next_code += 1;
                addresses.zigzag(0);
            } else {
                ips.zigzag(event.ip.wrapping_sub(ip) as i64);
                let last = by_ip
                    .entry((event.kind, event.ip))
                    .or_insert(by_kind[event.kind as usize]);
                addresses.zigzag(event.address.wrapping_sub(*last) as i64);
                *last = event.address;
                by_kind[event.kind as usize] = event.address;
                sizes.varint(event.data.len() as u64);
                if event.data.len() > 16 {
                    refs.zigzag(0);
                    refs.zigzag(bulk.len() as i64 - bulk_end);
                    bulk.extend(&event.data);
                    bulk_end = bulk.len() as i64;
                } else {
                    data.0.extend(&event.data);
                }
            }
            ip = event.ip;
            tags.0.push(tag);
        }
        Bytes::default()
            .u64s(&[events.len() as u64])
            .streams(&streams.map(|s| s.0))
    }

    /// Returns the trace. `alter` can change anything in it before it's
    /// compressed.
    fn finish(self, mut alter: impl FnMut(&mut Vec<u8>)) -> Vec<u8> {
        let mut file = vec![0; 48];
        let mut sections = Vec::new();

        let mut add = |file: &mut Vec<u8>, data: Bytes, compress: bool| {
            let mut data = data.0;
            alter(&mut data);
            if compress {
                data = zstd::bulk::compress(&data, 3).unwrap();
            }
            let location = [file.len() as u64, data.len() as u64];
            file.extend(data);
            location
        };

        let mut code = Bytes::default();
        for e in self.events.iter().filter(|e| e.kind == EXECUTE) {
            code = code.u64s(&[e.ip, 1, 0, 0]);
        }

        // Two chunks, for testing what depends on the previous one.
        let mut bulk = Vec::new();
        let mut chunks = Bytes::default();
        let (mut first, mut first_code) = (0, 0);
        let half = self.events.len() / 2;
        for events in [&self.events[..half], &self.events[half..]] {
            let data = self.chunk(events, first_code, &mut bulk);
            let [offset, size] = add(&mut file, data, true);
            let count = events.len() as u64;
            chunks = chunks.u64s(&[first, count, 0, 0, offset, size]);
            first += count;
            first_code +=
                events.iter().filter(|e| e.kind == EXECUTE).count() as u64;
        }

        let [offset, size] = add(&mut file, initial_state(), true);
        let checkpoints = [self.first_step, offset, size, u64::MAX];
        let bulk = add(&mut file, Bytes(bulk), true);

        for (section, data, entries) in [
            (Section::Chunks, chunks, 2),
            (Section::Checkpoints, Bytes::default().u64s(&checkpoints), 1),
            (Section::Bulk, Bytes::default().u64s(&bulk), 1),
        ] {
            let [offset, _] = add(&mut file, data, false);
            sections.push([section as u64, offset, entries]);
        }

        let compressed = [
            (Section::Code, code),
            (Section::Modules, modules()),
            (Section::Exports, exports()),
            (
                Section::Threads,
                Bytes::default().varints(&[1, 1, 0, 8, 1, 8, 0]),
            ),
            (Section::Syscalls, self.syscalls_section()),
            (Section::SyscallRegisters, self.registers_section()),
            (Section::MemoryRegions, self.changes_section()),
            (
                Section::CheckpointMemory,
                Bytes::default().varints(&[1, STATE_OFFSET]),
            ),
            (Section::Views, self.views_section()),
            (
                Section::ThreadStacks,
                Bytes::default().varints(&[
                    1,
                    8,
                    0,
                    0,
                    1,
                    STACK + 0x1000,
                    STACK,
                    0,
                    0,
                    0,
                ]),
            ),
        ];
        for (section, data) in compressed {
            let [offset, size] = add(&mut file, data, true);
            sections.push([section as u64, offset, size]);
        }

        let table = file.len() as u64;
        for section in &sections {
            file.extend(Bytes::default().u64s(section).0);
        }
        let header = Bytes(b"SOGTTD10".to_vec()).u64s(&[
            self.step,
            self.events.len() as u64,
            0xf,
            sections.len() as u64,
            table,
        ]);
        file[..48].copy_from_slice(&header.0);
        file
    }

    fn syscalls_section(&self) -> Bytes {
        let mut streams: [Bytes; 6] = Default::default();
        let (mut step, mut event) = (0, 0);
        for s in &self.syscalls {
            let [steps, gaps, ids, events, results, _] = &mut streams;
            steps.varint(s.step - step);
            gaps.varint(s.event - event);
            ids.varint(s.id);
            events.varint(s.events);
            results.0.extend([0; 8]);
            (step, event) = (s.step, s.event + s.events);
        }
        let mut names = Bytes::default();
        for (id, name) in SYSCALLS.iter().enumerate() {
            names = names.varints(&[id as u64]).text(name);
        }
        streams[5] = names;
        Bytes::default()
            .u64s(&[self.syscalls.len() as u64, SYSCALLS.len() as u64])
            .streams(&streams.map(|s| s.0))
    }

    fn registers_section(&self) -> Bytes {
        let count = self.syscalls.len();
        let mut streams: Vec<Vec<u8>> = (0..4)
            .map(|i| {
                let args: Vec<_> =
                    self.syscalls.iter().map(|s| s.args[i]).collect();
                Bytes::default().u64s(&args).0
            })
            .collect();
        streams.push(Bytes::default().u64s(&vec![STACK; count]).0);
        streams.push(vec![1; count]);
        streams.push(Vec::new());
        Bytes::default().u64s(&[count as u64]).streams(&streams)
    }

    fn changes_section(&self) -> Bytes {
        let mut data =
            Bytes::default().varints(&[0, self.changes.len() as u64]);
        let (mut step, mut event, mut address) = (0, 0, 0);
        for c in &self.changes {
            data = data.varints(&[c.step - step, c.event - event]);
            data.zigzag(c.address.wrapping_sub(address) as i64);
            let distance = match c.state {
                FREE => 0,
                _ => c.address - c.allocation + 1,
            };
            data = data.varints(&[
                c.size,
                distance,
                c.protection,
                c.state,
                c.kind,
                c.protection,
                0,
                0,
            ]);
            (step, event, address) = (c.step, c.event, c.address);
        }
        data
    }

    fn views_section(&self) -> Bytes {
        let mut data = Bytes::default().varints(&[self.views.len() as u64]);
        let (mut step, mut event) = (0, 0);
        for v in &self.views {
            data = data.varints(&[
                7,
                v.offset,
                v.address,
                0x1000,
                v.step - step,
                v.event - event,
                0,
            ]);
            (step, event) = (v.step, v.event);
        }
        data
    }
}

fn modules() -> Bytes {
    Bytes::default()
        .varints(&[2, IMAGE, 0x2000, 0, 0, 0, 0])
        .text("test.exe")
        .text(r"c:\test.exe")
        .varints(&[KERNEL32, 0x1000, 0, 0, 0, 0])
        .text("kernel32.dll")
        .text(r"c:\windows\system32\kernel32.dll")
}

fn exports() -> Bytes {
    // Two functions, the name of the second one shares a prefix.
    let names = Bytes::default().varints(&[0]).text("VirtualAlloc");
    let names = names.varints(&[7]).text("Free");
    let addresses = [0x100_u32.to_le_bytes(), 0x200_u32.to_le_bytes()];
    Bytes::default().u64s(&[2]).streams(&[
        Bytes::default().varints(&[0, 2, 1, 1]).0,
        addresses.concat(),
        names.0,
    ])
}

const STATE_OFFSET: u64 = 5;

/// Only the image and the stack are there, plus a device without contents.
fn initial_state() -> Bytes {
    let mut data = vec![0xee; STATE_OFFSET as usize];
    let mut numbers = |values: &[u64]| {
        for value in values {
            data.push(8);
            data.extend(value.to_le_bytes());
        }
    };
    numbers(&[0, 0, 0, 3]);
    let mut reservations = Bytes::default();
    for (base, kind, size) in
        [(STACK, 1, 0x1000), (0x7ffe_0000, 5, 0x1000), (IMAGE, 4, 0x2000_u64)]
    {
        for value in [base, kind, 0] {
            reservations.0.push(8);
            reservations.0.extend(value.to_le_bytes());
        }
        reservations.0.push(0); // the name, which is empty
        for value in [0, size, 1, base, size, 1] {
            reservations.0.push(8);
            reservations.0.extend(u64::to_le_bytes(value));
        }
    }
    data.extend(reservations.0);
    data.push(0);
    data.extend([0; 0x1000]);
    data.push(0);
    let mut image = vec![0; 0x2000];
    image[..11].copy_from_slice(b"MZ original");
    data.extend(image);
    Bytes(data)
}

/// Records a program with everything the tests look at.
fn sample() -> Recorder {
    let mut r = Recorder::default();
    r.change(STACK, 0x1000, COMMIT, 4);
    r.change(IMAGE, 0x2000, COMMIT, 0x20);
    r.change(KERNEL32, 0x1000, COMMIT, 0x20);

    // Steps 1 and 2 are a call to VirtualAlloc. Arguments after the fourth
    // are passed in the stack.
    r.execute(IMAGE + 0x1000);
    r.execute(VIRTUAL_ALLOC);
    r.event(WRITE, VIRTUAL_ALLOC, STACK + 0x28, &0x1000_u64.to_le_bytes());
    // Only the lower half is written.
    r.event(WRITE, VIRTUAL_ALLOC, STACK + 0x30, &0x40_u32.to_le_bytes());
    let allocate = [u64::MAX, STACK + 0x100, 0, STACK + 0x108];
    r.syscall("NtAllocateVirtualMemory", allocate, |r| {
        r.change(BUFFER, 0x1000, COMMIT, 0x40);
    });

    // Steps 4 to 6, the payload exists only until it's overwritten.
    r.write(BUFFER, b"SECRET-P");
    r.write(BUFFER + 8, b"AYLOAD");
    r.write(BUFFER, &[0; 8]);

    // Step 7. The same address is used later by something else.
    r.syscall("NtFreeVirtualMemory", [u64::MAX, 0, 0, 0x8000], |r| {
        r.change(BUFFER, 0x1000, FREE, 0);
    });
    r.syscall("NtAllocateVirtualMemory", allocate, |r| {
        r.event(HOST_WRITE, KERNEL32, BUFFER, b"written by a system call");
        r.change(BUFFER, 0x1000, COMMIT, 4);
    });

    // Steps 9 to 12. What is written through one view is in the other, no
    // matter whether it's before or after mapping it.
    r.view(VIEW_RW, 0, 4);
    r.write(VIEW_RW + 0x810, b"ALIASED!");
    r.view(VIEW_RX, 0x800, 0x20);
    r.write(VIEW_RW + 0x818, b"-LATER");

    // Step 13.
    let foreign = [0x44, 0x1000, BUFFER, 0x123];
    r.syscall("NtWriteVirtualMemory", foreign, |_| {});
    r
}

/// A file that is removed when dropped.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn save(data: &[u8]) -> TempFile {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "yara-x-ttd-{}-{}.sogttd",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, data).unwrap();
    TempFile(path)
}

fn scan(rules: &str, trace: &[u8]) -> Result<Report, Error> {
    let rules = yara_x::compile(rules).unwrap();
    let file = save(trace);
    TraceScanner::new(&rules).schedule(Schedule::FULL).scan(&file.0)
}

/// Returns the regions and positions where a rule matched.
fn matches(report: &Report, rule: &str) -> Vec<(u64, u64)> {
    let mut result = Vec::new();
    for region in &report.regions {
        for r in region.rules.iter().filter(|r| r.identifier == rule) {
            result.push((region.base, r.first_seen.sequence));
        }
    }
    result
}

#[test]
fn contents() {
    let trace = sample().finish(|_| {});
    let report = scan(
        r#"
        rule original { strings: $a = "MZ original" condition: $a at 0 }
        rule payload { strings: $a = "SECRET-PAYLOAD" condition: $a at 0 }
        rule host { strings: $a = "written by a system call" condition: $a }
        rule aliased { strings: $a = "ALIASED!" condition: $a }
        rule later { strings: $a = "ALIASED!-LATER" condition: $a }"#,
        &trace,
    )
    .unwrap();

    // The stack is not something that the program allocated.
    let regions: Vec<_> = report
        .regions
        .iter()
        .map(|r| (r.base, r.size, r.is_image, r.is_executable(), r.writes))
        .collect();
    assert_eq!(
        regions,
        [
            (BUFFER, 0x1000, false, true, 3),
            (BUFFER, 0x1000, false, false, 1),
            (VIEW_RW, 0x1000, false, false, 2),
            (VIEW_RX, 0x1000, false, true, 2),
            (IMAGE, 0x2000, true, true, 0),
        ]
    );
    assert_eq!(report.regions[0].freed_at.unwrap().sequence, 7);
    assert_eq!(report.regions[1].allocated_at.sequence, 8);

    assert_eq!(matches(&report, "original"), [(IMAGE, 0)]);
    // It's overwritten in step 6, the last position with it is the previous.
    assert_eq!(matches(&report, "payload"), [(BUFFER, 5)]);
    assert_eq!(matches(&report, "host"), [(BUFFER, 8)]);
    assert_eq!(matches(&report, "later"), [(VIEW_RW, 12), (VIEW_RX, 12)]);
    let aliased = matches(&report, "aliased");
    assert_eq!(aliased.len(), 2);
    assert!(aliased[1].1 >= 11, "the view didn't exist before");
}

#[test]
fn partly_freed_region() {
    let mut r = Recorder::default();
    r.change(IMAGE, 0x2000, COMMIT, 0x20);
    let allocate = [u64::MAX, 0, 0, 0];
    // Reserves too much, and frees the start for getting an aligned address.
    r.syscall("NtAllocateVirtualMemory", allocate, |r| {
        r.change(BUFFER, 0x20000, RESERVE, 4);
    });
    r.syscall("NtFreeVirtualMemory", allocate, |r| {
        r.change(BUFFER, 0x10000, FREE, 0);
    });
    r.syscall("NtAllocateVirtualMemory", allocate, |r| {
        r.change(BUFFER + 0x10000, 0x2000, COMMIT, 4);
    });
    r.write(BUFFER + 0x10000, b"FIRST");
    // Something else uses the address that was freed.
    r.syscall("NtAllocateVirtualMemory", allocate, |r| {
        r.change(BUFFER, 0x1000, COMMIT, 4);
    });
    r.write(BUFFER, b"SECOND");
    // The contents are lost, and come back as zeros.
    r.syscall("NtFreeVirtualMemory", allocate, |r| {
        r.change(BUFFER + 0x10000, 0x1000, RESERVE, 0);
    });
    r.write(BUFFER + 0x11000, b"THIRD");

    let report = scan(
        r#"
        rule first { strings: $a = "FIRST" condition: $a at 0 }
        rule second { strings: $a = "SECOND" condition: $a at 0 }
        rule third {
          strings: $a = "THIRD"
          condition: $a at 0x1000 and uint8(0) == 0
        }"#,
        &r.finish(|_| {}),
    )
    .unwrap();

    let regions: Vec<_> =
        report.regions.iter().map(|r| (r.base, r.size, r.writes)).collect();
    assert_eq!(
        regions[..2],
        [(BUFFER, 0x1000, 1), (BUFFER + 0x10000, 0x10000, 2)]
    );
    assert_eq!(matches(&report, "first"), [(BUFFER + 0x10000, 6)]);
    assert_eq!(matches(&report, "second"), [(BUFFER, 6)]);
    assert_eq!(matches(&report, "third"), [(BUFFER + 0x10000, 8)]);
}

/// The collected writes don't depend on how much memory can be used.
#[test]
fn budget() {
    use crate::writes::Writes;

    let file = save(&sample().finish(|_| {}));
    let mut session = super::Session::open(
        &file.0,
        || false,
        std::sync::Arc::new(|_, _| {}),
    )
    .unwrap();
    let count = session.discover(false).unwrap().len();
    let all = session.collect(0, count, 0).unwrap();
    assert!(all.iter().all(|log| log.is_some()));

    let some = session.collect(0, count, 100).unwrap();
    assert!(some.iter().any(|log| log.is_none()));
    for (i, log) in all.into_iter().enumerate() {
        let alone = session.collect(i, 1, 0).unwrap().remove(0).unwrap();
        assert_eq!(alone.count(), log.unwrap().count());
    }
}

#[cfg(feature = "module")]
#[test]
fn behavior() {
    let report = scan(
        r#"
        import "ttd"
        rule syscalls {
          condition:
            ttd.syscalls("NtAllocateVirtualMemory") == 2 and
            ttd.syscalls("NtAllocateVirtualMemory", 1, -1) == 2 and
            ttd.syscalls("NtAllocateVirtualMemory", 5, 0x1000) == 2 and
            ttd.syscalls("NtAllocateVirtualMemory", 6, 0x40) == 2 and
            not defined ttd.syscalls("NtAllocateVirtualMemory", 7, 0)
        }
        rule calls {
          condition:
            ttd.calls("VirtualAlloc") == 1 and
            ttd.calls("kernel32.dll", "VirtualAlloc") == 1 and
            ttd.calls("VirtualFree") == 0
        }
        rule facts {
          condition:
            ttd.arch == "x64" and
            ttd.modules[1].name == "kernel32.dll" and
            for any p in ttd.other_processes : (
              p.handle == 0x44 and p.writes == 1 and
              p.bytes_written == 0x123 and p.first_at.sequence == 13
            )
        }"#,
        &sample().finish(|_| {}),
    )
    .unwrap();
    for rule in ["syscalls", "calls", "facts"] {
        assert!(!matches(&report, rule).is_empty(), "{rule}");
    }
}

/// Usually code is written before making it executable.
#[cfg(feature = "module")]
#[test]
fn protections() {
    let mut r = Recorder::default();
    r.change(IMAGE, 0x1000, COMMIT, 0x20);
    r.change(IMAGE + 0x1000, 0x1000, COMMIT, 0x80);
    r.changes.last_mut().unwrap().allocation = IMAGE;
    r.syscall("NtAllocateVirtualMemory", [u64::MAX, 0, 0, 0], |r| {
        r.change(BUFFER, 0x2000, COMMIT, 4);
    });
    r.write(BUFFER, b"ENCRYPTED");
    r.write(BUFFER, b"DECRYPTED");
    r.execute(IMAGE + 0x1000);
    r.change(BUFFER, 0x1000, COMMIT, 0x20);
    r.changes.last_mut().unwrap().allocation = BUFFER;

    let report = scan(
        r#"
        import "ttd"
        rule encrypted {
          strings: $a = "ENCRYPTED"
          condition:
            $a and ttd.region.protection == 4 and
            not ttd.region.executable and ttd.region.ever_executable
        }
        rule decrypted {
          strings: $a = "DECRYPTED"
          condition:
            $a and ttd.region.executable and ttd.region.protection == 0x24
        }
        rule image {
          condition: ttd.region.is_image and ttd.region.protection == 0xa0
        }
        rule every { condition: ttd.region.all_protections == 0x24 }"#,
        &r.finish(|_| {}),
    )
    .unwrap();
    assert_eq!(matches(&report, "encrypted"), [(BUFFER, 2)]);
    assert_eq!(matches(&report, "decrypted"), [(BUFFER, 3)]);
    assert_eq!(matches(&report, "image"), [(IMAGE, 0)]);
    assert_eq!(matches(&report, "every"), [(BUFFER, 2)]);
}

#[cfg(feature = "module")]
#[test]
fn entropy() {
    let mut r = Recorder::default();
    r.change(IMAGE, 0x2000, COMMIT, 0x20);
    r.syscall("NtAllocateVirtualMemory", [u64::MAX, 0, 0, 0], |r| {
        r.change(BUFFER, 0x1000, COMMIT, 0x40);
    });
    // Every value the same number of times, in steps 2 to 17.
    let encrypted: Vec<u8> =
        (0..0x1000_u32).map(|i| (i * 167) as u8).collect();
    for (i, data) in encrypted.chunks(0x100).enumerate() {
        r.write(BUFFER + i as u64 * 0x100, data);
    }
    // Decrypted in steps 18 to 33.
    for i in 0..16 {
        r.write(BUFFER + i * 0x100, &b"decrypted code! ".repeat(16));
    }
    let report = scan(
        r#"
        import "ttd"
        rule decrypted {
          condition:
            ttd.region.entropy_drop.before > 7.9 and
            ttd.region.entropy_drop.amount > 4 and
            ttd.region.entropy_drop.offset == 0 and
            ttd.region.entropy_drop.from.sequence == 17 and
            ttd.region.entropy_drop.to.sequence == 33
        }
        rule encrypted {
          condition:
            ttd.region.base == 0x200000 and
            (not defined ttd.region.entropy_drop.amount or
             ttd.region.entropy_drop.amount < 0.1)
        }"#,
        &r.finish(|_| {}),
    )
    .unwrap();
    assert_eq!(matches(&report, "encrypted"), [(BUFFER, 17)]);
    assert_eq!(matches(&report, "decrypted"), [(BUFFER, 33)]);
}

/// Recordings that start in the middle of the execution.
#[test]
fn resumed() {
    let mut r = Recorder { step: 100, first_step: 100, ..Default::default() };
    r.change(STACK, 0x1000, COMMIT, 4);
    r.change(BUFFER, 0x1000, COMMIT, 4);
    r.write(BUFFER, b"PAYLOAD");
    let rule = r#"rule payload { strings: $a = "PAYLOAD" condition: $a }"#;
    let report = scan(rule, &r.finish(|_| {})).unwrap();
    assert_eq!(report.regions.len(), 1);
    assert_eq!(matches(&report, "payload"), [(BUFFER, 101)]);
}

#[test]
fn wrong_files() {
    let rule = "rule test { condition: true }";
    let trace = sample().finish(|_| {});
    let error = |trace: &[u8]| scan(rule, trace).unwrap_err().to_string();

    let mut old = trace.clone();
    old[..8].copy_from_slice(b"SOGTTD7\0");
    assert!(error(&old).contains("version 7"));

    let mut unfinished = trace.clone();
    unfinished[40..48].fill(0);
    assert!(error(&unfinished).contains("not complete"));

    for len in [8, 47, 48, trace.len() / 2, trace.len() - 1] {
        assert!(matches!(scan(rule, &trace[..len]), Err(Error::Replay(_))));
    }

    let kind = |data: &[u8]| trace_kind(&save(data).0).unwrap();
    assert_eq!(kind(&trace), Some(TraceKind::Sogen));
    assert_eq!(kind(b"TTDLog\0 and more"), Some(TraceKind::Microsoft));
    assert_eq!(kind(b"SOGTTD"), None);
}

/// Whatever a trace contains, scanning it must not panic.
#[test]
fn corrupt_traces() {
    #[cfg(feature = "module")]
    let rule = r#"
        import "ttd"
        rule test { condition: ttd.syscalls(/./) > 0 and ttd.calls(/./) > 0 }"#;
    #[cfg(not(feature = "module"))]
    let rule = "rule test { condition: true }";
    let rules = yara_x::compile(rule).unwrap();

    let mut state = 1_u64;
    let mut random = move |n: usize| {
        // xorshift
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };

    let mut scanned = 0;
    for _ in 0..600 {
        // Changes one byte before compressing it, because most changes after
        // that are found while decompressing.
        let target = random(18);
        let mut index = 0;
        let trace = sample().finish(|data| {
            if index == target && !data.is_empty() {
                // What matters is mostly at the start.
                let at = random(data.len().min(400));
                data[at] =
                    [0, 1, 0x7f, 0x80, 0xff, random(256) as u8][random(6)];
            }
            index += 1;
        });
        let file = save(&trace);
        scanned += TraceScanner::new(&rules).scan(&file.0).is_ok() as u32;
    }
    assert!(scanned > 0);
}
