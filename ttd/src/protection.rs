/*! How the protection of a region's pages changed during the recording. */
use std::collections::BTreeMap;

use crate::Position;

/// Some memory getting a protection, either because it was allocated or
/// because the program changed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Change {
    pub at: Position,
    pub start: u64,
    pub end: u64,
    /// One of the `PAGE_*` constants, possibly with modifiers.
    pub protection: u32,
}

/// The protections in a region along time.
///
/// Pages in a region can have different protections. As the `PAGE_*` constants
/// are different bits, they are combined.
#[derive(Debug, Default)]
pub(crate) struct Protections {
    /// The protections since each position, sorted by position.
    since: Vec<(Position, u32)>,
}

impl Protections {
    /// `changes` must be sorted by position. Those out of `start..end` are
    /// ignored.
    pub fn new(
        changes: impl IntoIterator<Item = Change>,
        start: u64,
        end: u64,
    ) -> Self {
        // Ranges with a known protection, by start. They don't overlap.
        let mut ranges: BTreeMap<u64, (u64, u32)> = BTreeMap::new();
        // How many ranges have each protection.
        let mut in_use: BTreeMap<u32, usize> = BTreeMap::new();
        let mut since: Vec<(Position, u32)> = Vec::new();

        for change in changes {
            let start = change.start.max(start);
            let end = change.end.min(end);
            if start >= end {
                continue;
            }

            // Removes what the change replaces, except for what sticks out.
            while let Some((&from, &(to, protection))) =
                ranges.range(..end).next_back().filter(|(_, r)| r.0 > start)
            {
                ranges.remove(&from);
                release(&mut in_use, protection);
                for (from, to) in [(from, start), (end, to)] {
                    if from < to {
                        ranges.insert(from, (to, protection));
                        *in_use.entry(protection).or_default() += 1;
                    }
                }
            }
            ranges.insert(start, (end, change.protection));
            *in_use.entry(change.protection).or_default() += 1;

            let combined = in_use.keys().fold(0, |all, p| all | p);
            match since.last_mut() {
                Some(last) if last.0 == change.at => last.1 = combined,
                Some(last) if last.1 == combined => {}
                _ => since.push((change.at, combined)),
            }
        }

        Self { since }
    }

    /// Returns every protection that some page had since `from`, and before
    /// `until` if given. Returns `None` if nothing is known about them.
    #[cfg_attr(not(feature = "module"), allow(dead_code))]
    pub fn between(
        &self,
        from: Position,
        until: Option<Position>,
    ) -> Option<u32> {
        // The last change before `from` was still in force.
        let first = self
            .since
            .partition_point(|(at, _)| *at <= from)
            .saturating_sub(1);
        let combined = self.since[first..]
            .iter()
            .take_while(|(at, _)| {
                *at <= from || until.is_none_or(|until| *at < until)
            })
            .fold(0, |all, (_, protection)| all | protection);
        (combined != 0).then_some(combined)
    }

    /// Returns every protection that some page had at any time.
    pub fn all(&self) -> u32 {
        self.since.iter().fold(0, |all, (_, protection)| all | protection)
    }
}

fn release(in_use: &mut BTreeMap<u32, usize>, protection: u32) {
    if let Some(count) = in_use.get_mut(&protection) {
        *count -= 1;
        if *count == 0 {
            in_use.remove(&protection);
        }
    }
}

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

/// Returns the protections that Windows gives to a program when loading it,
/// according to the headers in `image`.
pub(crate) fn of_image(image: &[u8], base: u64, at: Position) -> Vec<Change> {
    let change = |start: u64, size: u64, protection| {
        let start = base.saturating_add(start);
        Change { at, start, end: start.saturating_add(size), protection }
    };
    let mut changes = vec![change(0, image.len() as u64, PAGE_READONLY)];
    match sections(image) {
        Some(sections) if !sections.is_empty() => {
            changes.extend(sections.into_iter().map(
                |(start, size, protection)| {
                    change(start as u64, size as u64, protection)
                },
            ));
        }
        // The headers were not recorded. This is what the image as a whole is
        // mapped with.
        _ => changes[0].protection = PAGE_EXECUTE_WRITECOPY,
    }
    changes
}

/// Returns the offset, size and protection of each section, `None` if the
/// headers are not complete.
fn sections(image: &[u8]) -> Option<Vec<(u32, u32, u32)>> {
    let u16_at = |offset: usize| {
        let bytes = image.get(offset..offset.checked_add(2)?)?;
        Some(u16::from_le_bytes(bytes.try_into().ok()?))
    };
    let u32_at = |offset: usize| {
        let bytes = image.get(offset..offset.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };

    let pe = u32_at(0x3c)? as usize;
    if u32_at(pe)? != u32::from_le_bytes(*b"PE\0\0") {
        return None;
    }
    let count = u16_at(pe + 6)? as usize;
    let table = pe + 24 + u16_at(pe + 20)? as usize;

    (0..count)
        .map(|i| {
            let section = table + i * 40;
            let size = match u32_at(section + 8)? {
                0 => u32_at(section + 16)?,
                size => size,
            };
            // Protections apply to whole pages.
            let size = size.checked_next_multiple_of(0x1000)?;
            let flags = u32_at(section + 36)?;
            let has = |flag: u32| flags & flag != 0;
            let (execute, read, write) =
                (has(0x2000_0000), has(0x4000_0000), has(0x8000_0000));
            let protection = match (execute, write, read) {
                (true, true, _) => PAGE_EXECUTE_WRITECOPY,
                (true, false, true) => PAGE_EXECUTE_READ,
                (true, false, false) => PAGE_EXECUTE,
                (false, true, _) => PAGE_WRITECOPY,
                (false, false, true) => PAGE_READONLY,
                (false, false, false) => PAGE_NOACCESS,
            };
            Some((u32_at(section + 12)?, size, protection))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RW: u32 = 0x04;
    const RX: u32 = 0x20;
    const RWX: u32 = 0x40;

    fn at(sequence: u64) -> Position {
        Position { sequence, steps: 0 }
    }

    fn change(sequence: u64, start: u64, end: u64, protection: u32) -> Change {
        Change { at: at(sequence), start, end, protection }
    }

    #[test]
    fn along_time() {
        let p = Protections::new(
            [
                change(10, 0x1000, 0x3000, RW),
                change(20, 0x1000, 0x3000, RX),
                change(30, 0x1000, 0x3000, RW),
            ],
            0x1000,
            0x3000,
        );
        assert_eq!(p.between(at(10), Some(at(15))), Some(RW));
        // The change at `until` is not included, the one at `from` is.
        assert_eq!(p.between(at(12), Some(at(20))), Some(RW));
        assert_eq!(p.between(at(20), Some(at(30))), Some(RX));
        assert_eq!(p.between(at(20), Some(at(20))), Some(RX));
        // Written while it was writable, and made executable later.
        assert_eq!(p.between(at(12), Some(at(25))), Some(RW | RX));
        assert_eq!(p.between(at(25), None), Some(RW | RX));
        assert_eq!(p.between(at(30), None), Some(RW));
        assert_eq!(p.all(), RW | RX);
    }

    #[test]
    fn unknown() {
        let p = Protections::default();
        assert_eq!(p.between(at(1), None), None);
        assert_eq!(p.all(), 0);
        let p = Protections::new([change(10, 0, 0x1000, RW)], 0, 0x1000);
        assert_eq!(p.between(at(1), Some(at(5))), None);
        assert_eq!(p.between(at(1), None), Some(RW));
    }

    #[test]
    fn pages_are_combined() {
        let p = Protections::new(
            [
                change(1, 0x1000, 0x5000, RW),
                // Leaves something at both sides.
                change(2, 0x2000, 0x3000, RX),
                // Out of the region.
                change(3, 0x5000, 0x6000, RWX),
                // Replaces everything else.
                change(4, 0, 0x9000, RX),
            ],
            0x1000,
            0x5000,
        );
        assert_eq!(p.between(at(1), Some(at(2))), Some(RW));
        assert_eq!(p.between(at(2), Some(at(4))), Some(RW | RX));
        assert_eq!(p.between(at(4), None), Some(RX));
        assert_eq!(p.all(), RW | RX);
    }

    #[test]
    fn matches_a_page_per_page_model() {
        // xorshift
        let mut state = 7_u64;
        let mut random = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for _ in 0..200 {
            let changes: Vec<Change> = (0..30)
                .map(|i| {
                    let start = random(20);
                    let end = start + random(6);
                    change(i / 2, start, end, 1 << random(8))
                })
                .collect();
            let p = Protections::new(changes.iter().copied(), 3, 17);

            let mut pages = [0_u32; 20];
            for time in 0..15 {
                for c in changes.iter().filter(|c| c.at == at(time)) {
                    for page in c.start.max(3)..c.end.min(17) {
                        pages[page as usize] = c.protection;
                    }
                }
                let expected = pages.iter().fold(0, |all, p| all | p);
                assert_eq!(
                    p.between(at(time), Some(at(time))).unwrap_or(0),
                    expected
                );
            }
        }
    }

    #[test]
    fn image() {
        let mut image = vec![0; 0x4000];
        let mut put = |offset: usize, value: u32| {
            image[offset..offset + 4].copy_from_slice(&value.to_le_bytes())
        };
        put(0x3c, 0x80);
        put(0x80, u32::from_le_bytes(*b"PE\0\0"));
        put(0x84, 2 << 16);
        put(0x80 + 20, 0xf0);
        for (i, start, size, flags) in
            [(0, 0x1000, 0x10, 0x6000_0020), (1, 0x2000, 0x1001, 0xe000_0020)]
        {
            let section = 0x80 + 24 + 0xf0 + i * 40;
            put(section + 8, size);
            put(section + 12, start);
            put(section + 36, flags);
        }
        let changes = of_image(&image, 0x40_0000, at(1));
        assert_eq!(
            changes,
            [
                change(1, 0x40_0000, 0x40_4000, PAGE_READONLY),
                change(1, 0x40_1000, 0x40_2000, PAGE_EXECUTE_READ),
                change(1, 0x40_2000, 0x40_4000, PAGE_EXECUTE_WRITECOPY),
            ]
        );

        for image in [&[][..], &[0; 0x2000], &image[..0x180]] {
            let changes = of_image(image, 0, at(1));
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].protection, PAGE_EXECUTE_WRITECOPY);
        }
    }
}
