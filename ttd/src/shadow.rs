use std::ops::Range;

/// The contents of a region, as its writes are applied one after another.
///
/// Bytes nobody wrote are zero, which can't be told apart from written zeros.
pub(crate) struct Shadow {
    data: Vec<u8>,
    /// Kept up to date with every write, because looking for something other
    /// than zeros in the whole region is expensive.
    non_zero: usize,
}

impl Shadow {
    pub fn new(data: Vec<u8>) -> Self {
        let non_zero = count_non_zero(&data);
        Self { data, non_zero }
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The part of the region that a write covers, `None` if it's outside.
    pub fn clip(&self, offset: usize, len: usize) -> Option<Range<usize>> {
        let end = offset.saturating_add(len).min(self.data.len());
        (offset < end).then_some(offset..end)
    }

    /// Writes `bytes` to `range`, which must have been clipped. Bytes that
    /// don't fit are ignored.
    pub fn apply(&mut self, range: Range<usize>, bytes: &[u8]) {
        let bytes = &bytes[..range.len()];
        let target = &mut self.data[range];
        self.non_zero -= count_non_zero(target);
        self.non_zero += count_non_zero(bytes);
        target.copy_from_slice(bytes);
    }

    /// True if some byte in `range` is not zero.
    pub fn any_non_zero(&self, range: Range<usize>) -> bool {
        self.non_zero > 0 && self.data[range].iter().any(|b| *b != 0)
    }

    pub fn has_non_zero(&self) -> bool {
        self.non_zero > 0
    }
}

fn count_non_zero(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| **b != 0).count()
}

/// The bytes written since the last scan, one bit each.
///
/// Both operations run once per write, which usually covers one or two words.
pub(crate) struct DirtyBytes {
    words: Vec<u64>,
    /// Words that may not be zero, so that clearing is fast for large regions.
    touched: Range<usize>,
}

impl DirtyBytes {
    pub fn new(size: usize) -> Self {
        Self { words: vec![0; size.div_ceil(64)], touched: 0..0 }
    }

    pub fn add(&mut self, range: Range<usize>) {
        if range.is_empty() {
            return;
        }
        for (word, mask) in masks(&range) {
            self.words[word] |= mask;
        }
        let words = range.start / 64..(range.end - 1) / 64 + 1;
        self.touched = if self.touched.is_empty() {
            words
        } else {
            self.touched.start.min(words.start)
                ..self.touched.end.max(words.end)
        };
    }

    pub fn overlaps(&self, range: Range<usize>) -> bool {
        !range.is_empty()
            && masks(&range).any(|(word, mask)| self.words[word] & mask != 0)
    }

    pub fn clear(&mut self) {
        self.words[self.touched.clone()].fill(0);
        self.touched = 0..0;
    }
}

/// The words that a non-empty range covers, with the covered bits in each.
fn masks(range: &Range<usize>) -> impl Iterator<Item = (usize, u64)> + use<> {
    let (start, last) = (range.start, range.end - 1);
    (start / 64..=last / 64).map(move |word| {
        let mut mask = u64::MAX;
        if word == start / 64 {
            mask &= u64::MAX << (start % 64);
        }
        if word == last / 64 {
            mask &= u64::MAX >> (63 - last % 64);
        }
        (word, mask)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_bytes_match_a_byte_per_byte_model() {
        const SIZE: usize = 1000; // not a multiple of the word size
        let mut state = 7_u64;
        let mut random = |n: usize| {
            // xorshift
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n as u64) as usize
        };
        let mut dirty = DirtyBytes::new(SIZE);
        let mut model = vec![false; SIZE];

        for _ in 0..20_000 {
            let start = random(SIZE);
            let range = start..start + random((SIZE - start).min(200) + 1);
            match random(8) {
                0 => {
                    dirty.clear();
                    model.fill(false);
                }
                1 | 2 => {
                    dirty.add(range.clone());
                    model[range].fill(true);
                }
                _ => assert_eq!(
                    dirty.overlaps(range.clone()),
                    model[range].contains(&true)
                ),
            }
        }
    }

    #[test]
    fn shadow_counts_non_zero_bytes() {
        let mut shadow = Shadow::new(vec![0; 8]);
        assert!(!shadow.has_non_zero());
        shadow.apply(2..4, &[1, 2]);
        assert!(shadow.any_non_zero(3..4));
        assert!(!shadow.any_non_zero(4..8));
        shadow.apply(2..4, &[0, 0]);
        assert!(!shadow.has_non_zero());
        assert_eq!(shadow.clip(6, 10), Some(6..8));
        assert_eq!(shadow.clip(8, 1), None);
        assert_eq!(shadow.clip(usize::MAX, 9), None);
    }
}
