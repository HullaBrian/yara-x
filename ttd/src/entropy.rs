/*! Finds memory whose entropy decreased, as when decrypting it in place. */
use std::ops::Range;
use std::sync::LazyLock;

use crate::Position;

/// Entropy is measured in blocks of this size, so that a payload is noticed
/// even when it's a small part of the region.
pub(crate) const BLOCK_SIZE: usize = 0x1000;

/// Blocks with less data than this are ignored. The entropy of a few bytes is
/// low no matter what they are.
const MIN_DATA: u32 = 256;

/// Differences smaller than this are not a decrease. Besides being too small
/// for meaning something, the same contents can give slightly different values
/// because of how they are rounded.
const TOLERANCE: f64 = 0.01;

/// A decrease in the entropy of a block.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct EntropyDrop {
    /// Offset of the block in the region.
    pub offset: usize,
    pub before: f64,
    pub after: f64,
    /// Last write after which the block still had the higher entropy.
    pub from: Position,
    /// Write after which it had the lower one.
    pub to: Position,
}

impl EntropyDrop {
    pub fn amount(&self) -> f64 {
        self.before - self.after
    }
}

/// Follows the entropy of a region while its writes are applied.
///
/// Zeros are not taken into account. Otherwise wiping some memory, or using a
/// small part of a block, would look like a change in what is stored there.
pub(crate) struct Tracker {
    /// Bytes that must be written to a block for measuring it again.
    interval: usize,
    /// `None` for blocks that were never written.
    blocks: Vec<Option<Box<Block>>>,
    /// Blocks written since they were measured.
    pending: Vec<usize>,
    largest: Option<EntropyDrop>,
}

struct Block {
    /// How many times each byte is in the block.
    counts: [u16; 256],
    /// Bytes written since it was measured.
    written: usize,
    last_write: Position,
    /// The highest entropy since the block has data, and when it was last seen.
    highest: Option<(f64, Position)>,
}

impl Tracker {
    pub fn new(size: usize, interval: usize) -> Self {
        let mut blocks = Vec::new();
        blocks.resize_with(size.div_ceil(BLOCK_SIZE), || None);
        Self {
            interval: interval.max(1),
            blocks,
            pending: Vec::new(),
            largest: None,
        }
    }

    /// Must be called before writing `bytes` to `range`. `data` is the whole
    /// region, and `since` the position where it got its current contents.
    pub fn write(
        &mut self,
        data: &[u8],
        range: Range<usize>,
        bytes: &[u8],
        since: Position,
        position: Position,
    ) {
        let mut start = range.start;
        while start < range.end {
            let index = start / BLOCK_SIZE;
            let block_start = index * BLOCK_SIZE;
            let end = range.end.min(block_start + BLOCK_SIZE);

            let block = self.blocks[index].get_or_insert_with(|| {
                let end = data.len().min(block_start + BLOCK_SIZE);
                Box::new(Block::new(&data[block_start..end], since))
            });

            // A large write can replace everything at once.
            if block.written > 0 && end - start >= self.interval {
                block.measure(block_start, &mut self.largest);
            }
            if block.written == 0 {
                self.pending.push(index);
            }
            for old in &data[start..end] {
                block.counts[*old as usize] -= 1;
            }
            for new in &bytes[start - range.start..end - range.start] {
                block.counts[*new as usize] += 1;
            }
            block.written += end - start;
            block.last_write = position;
            if block.written >= self.interval {
                block.measure(block_start, &mut self.largest);
                // It's the last one, unless the write covers many blocks.
                if let Some(i) = self.pending.iter().rposition(|i| *i == index)
                {
                    self.pending.swap_remove(i);
                }
            }
            start = end;
        }
    }

    /// Returns the largest decrease until now, if there was any.
    pub fn largest_drop(&mut self) -> Option<EntropyDrop> {
        for index in self.pending.drain(..) {
            if let Some(block) = &mut self.blocks[index] {
                block.measure(index * BLOCK_SIZE, &mut self.largest);
            }
        }
        self.largest
    }
}

impl Block {
    fn new(data: &[u8], since: Position) -> Self {
        let mut counts = [0; 256];
        for byte in data {
            counts[*byte as usize] += 1;
        }
        let mut block =
            Self { counts, written: 0, last_write: since, highest: None };
        block.highest = block.entropy().map(|entropy| (entropy, since));
        block
    }

    fn measure(&mut self, offset: usize, largest: &mut Option<EntropyDrop>) {
        self.written = 0;
        let Some(after) = self.entropy() else {
            // Whatever is stored here later has nothing to do with this.
            self.highest = None;
            return;
        };
        match self.highest {
            Some((before, from)) if after < before - TOLERANCE => {
                let to = self.last_write;
                let drop = EntropyDrop { offset, before, after, from, to };
                if largest.is_none_or(|l| drop.amount() > l.amount()) {
                    *largest = Some(drop);
                }
            }
            highest => {
                let entropy = highest.map_or(after, |(e, _)| e.max(after));
                self.highest = Some((entropy, self.last_write));
            }
        }
    }

    /// Returns the entropy in bits per byte, `None` without enough data.
    fn entropy(&self) -> Option<f64> {
        /// `n * log2(n)` for every possible count.
        static TERMS: LazyLock<Vec<f64>> =
            LazyLock::new(|| {
                (0..=BLOCK_SIZE)
                    .map(|n| {
                        if n == 0 {
                            0.0
                        } else {
                            n as f64 * f64::log2(n as f64)
                        }
                    })
                    .collect()
            });
        let counts = &self.counts[1..];
        let total: u32 = counts.iter().map(|n| *n as u32).sum();
        if total < MIN_DATA {
            return None;
        }
        let sum: f64 = counts.iter().map(|n| TERMS[*n as usize]).sum();
        let total = total as f64;
        Some(f64::log2(total) - sum / total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] =
        b"This is what the payload looks like after decrypting \
        it, it could be code but some text is easier to read in a test. ";

    fn at(sequence: usize) -> Position {
        Position { sequence: sequence as u64, steps: 0 }
    }

    fn random_bytes(len: usize) -> Vec<u8> {
        // xorshift
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    fn text(len: usize) -> Vec<u8> {
        TEXT.iter().copied().cycle().take(len).collect()
    }

    /// Applies writes at offset zero or later, in pieces of some size.
    struct Memory {
        data: Vec<u8>,
        tracker: Tracker,
        position: usize,
    }

    impl Memory {
        fn new(size: usize, interval: usize) -> Self {
            Self {
                data: vec![0; size],
                tracker: Tracker::new(size, interval),
                position: 0,
            }
        }

        fn write(&mut self, mut offset: usize, bytes: &[u8], piece: usize) {
            for bytes in bytes.chunks(piece) {
                let range = offset..offset + bytes.len();
                let since = at(self.position);
                self.position += 1;
                self.tracker.write(
                    &self.data,
                    range.clone(),
                    bytes,
                    since,
                    at(self.position),
                );
                self.data[range].copy_from_slice(bytes);
                offset += bytes.len();
            }
        }

        fn drop(&mut self) -> Option<EntropyDrop> {
            self.tracker.largest_drop()
        }

        fn amount(&mut self) -> f64 {
            self.drop().map_or(0.0, |drop| drop.amount())
        }
    }

    #[test]
    fn in_place_decryption() {
        for piece in [1, 8, 0x1000, 0x5000] {
            for interval in [1, 256, 0x1000] {
                let mut memory = Memory::new(0x8000, interval);
                memory.write(0x2100, &random_bytes(0x3000), piece);
                assert!(memory.amount() < 0.5);
                let encrypted = memory.position;
                memory.write(0x2100, &text(0x3000), piece);
                let drop = memory.drop().unwrap();
                assert!(drop.amount() > 3.0, "{drop:?}");
                assert!(drop.before > 7.8 && drop.after < 4.8, "{drop:?}");
                assert!((0x2000..0x5100).contains(&drop.offset));
                assert!(drop.from < drop.to);
                assert!(drop.to > at(encrypted));
            }
        }
    }

    #[test]
    fn small_payload() {
        let mut memory = Memory::new(0x10_0000, 64);
        memory.write(0x500, &random_bytes(600), 1);
        assert!(memory.amount() < 0.5);
        memory.write(0x500, &text(600), 1);
        assert!(memory.amount() > 2.5);
        assert_eq!(memory.drop().unwrap().offset, 0);
    }

    #[test]
    fn other_writes_are_not_decryption() {
        // Wiping, no matter how.
        for piece in [1, 0x100, 0x1000] {
            let mut memory = Memory::new(0x2000, 16);
            memory.write(0, &random_bytes(0x2000), 8);
            memory.write(0, &[0; 0x2000], piece);
            assert!(memory.amount() < 1.0, "{:?}", memory.drop());
            // Something else is stored there later.
            memory.write(0, &text(0x2000), 8);
            assert!(memory.amount() < 1.0, "{:?}", memory.drop());
        }
        // The entropy of encrypting is higher, not lower.
        let mut memory = Memory::new(0x1000, 16);
        memory.write(0, &text(0x1000), 8);
        memory.write(0, &random_bytes(0x1000), 8);
        assert!(memory.amount() < 0.5, "{:?}", memory.drop());
    }

    /// Writing the same amount of each byte doesn't change the entropy, no
    /// matter how it's rounded.
    #[test]
    fn flat_entropy() {
        let every_byte: Vec<u8> = (0..=255).collect();
        let mut memory = Memory::new(0x1000, 256);
        memory.write(0, &every_byte.repeat(16), 256);
        assert_eq!(memory.drop(), None);
        let last = memory.position;
        memory.write(0, &text(0x1000), 256);
        assert_eq!(memory.drop().unwrap().from, at(last));
    }

    #[test]
    fn initial_contents() {
        let mut memory = Memory::new(0x1800, 256);
        memory.data = random_bytes(0x1800);
        memory.write(0x1000, &text(0x800), 4);
        let drop = memory.drop().unwrap();
        assert_eq!((drop.offset, drop.from), (0x1000, at(0)));
        assert!(drop.amount() > 2.5);
    }

    #[test]
    fn counts_match_the_contents() {
        let mut memory = Memory::new(0x2345, 100);
        let bytes = random_bytes(4000);
        for chunk in bytes.as_chunks::<4>().0 {
            let offset =
                u16::from_le_bytes([chunk[0], chunk[1]]) as usize % 0x2300;
            let len = chunk[2] as usize % 0x45;
            memory.write(offset, &vec![chunk[3]; len], 0x45);
        }
        for (i, block) in memory.tracker.blocks.iter().enumerate() {
            let Some(block) = block else { continue };
            let start = i * BLOCK_SIZE;
            let end = memory.data.len().min(start + BLOCK_SIZE);
            let expected = Block::new(&memory.data[start..end], at(0));
            assert_eq!(block.counts, expected.counts);
        }
    }
}
