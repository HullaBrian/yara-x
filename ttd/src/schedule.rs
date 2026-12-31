use crate::Position;
use crate::entropy::{EntropyDrop, Tracker};
use crate::shadow::{DirtyBytes, Shadow};
use crate::writes::Writes;

/// How many of the states of a region are scanned.
///
/// A state is a candidate when some write is about to destroy bytes that no
/// scan has seen, so that decrypting a buffer in place produces two of them:
/// the encrypted and the decrypted one. The last state is always scanned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Writes that must happen between two scans of a region that was never
    /// executable. In executable regions one is enough.
    pub data_interval: u64,
    /// The interval is widened in regions with many writes, for not doing more
    /// than about this many scans. Zero means no limit.
    pub max_scans: u64,
}

impl Schedule {
    /// A fast first look at a large trace.
    pub const FAST: Self = Self { data_interval: 200, max_scans: 64 };
    /// The default.
    pub const BALANCED: Self = Self { data_interval: 50, max_scans: 256 };
    /// Scans more intermediate states.
    pub const THOROUGH: Self = Self { data_interval: 10, max_scans: 1024 };
    /// Scans every state worth scanning.
    pub const FULL: Self = Self { data_interval: 1, max_scans: 0 };

    pub(crate) fn interval(&self, writes: u64, executable: bool) -> u64 {
        let interval = if executable { 1 } else { self.data_interval.max(1) };
        match self.max_scans {
            0 => interval,
            max => interval.max(writes.div_ceil(max)),
        }
    }
}

impl Default for Schedule {
    fn default() -> Self {
        Self::BALANCED
    }
}

/// Writes between two calls to `stop`, except right before a scan.
const STOP_INTERVAL: u64 = 0x10000;

/// When a region had the contents being scanned.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "module"), allow(dead_code))]
pub(crate) struct Moment {
    /// What is reported as the position of the scan.
    pub position: Position,
    /// Position of the last write before the scan.
    pub since: Position,
    /// Position of the first write after it, if any.
    pub until: Option<Position>,
    /// The largest decrease in entropy until then.
    pub entropy_drop: Option<EntropyDrop>,
}

/// Applies `writes` to a region whose contents were `initial`, and calls
/// `scan` with every state that must be scanned. Follows the changes in entropy
/// if there is a `tracker`.
///
/// Returns false if `stop` returned true, which leaves the job half-done.
pub(crate) fn run(
    writes: &impl Writes,
    initial: Vec<u8>,
    allocated_at: Position,
    interval: u64,
    mut tracker: Option<Tracker>,
    stop: impl Fn() -> bool,
    mut scan: impl FnMut(&[u8], Moment),
) -> bool {
    let mut dirty = DirtyBytes::new(initial.len());
    let mut shadow = Shadow::new(initial);
    let mut writes_since_scan = 0_u64;
    let mut until_stop_check = STOP_INTERVAL;
    let mut last_position = allocated_at;
    let mut stopped = false;

    // What a region starts with is worth a scan of its own. Afterwards those
    // bytes have been seen, and overwriting them destroys nothing new.
    if shadow.has_non_zero() {
        let mut until = None;
        writes.for_each(|write| {
            until = Some(write.position);
            false
        });
        scan(
            shadow.data(),
            Moment {
                position: allocated_at,
                since: allocated_at,
                until,
                entropy_drop: None,
            },
        );
    }

    writes.for_each(|write| {
        until_stop_check -= 1;
        if until_stop_check == 0 {
            until_stop_check = STOP_INTERVAL;
            if stop() {
                stopped = true;
                return false;
            }
        }

        let since = std::mem::replace(&mut last_position, write.position);

        let Some(range) = shadow.clip(write.offset, write.bytes.len()) else {
            return true;
        };

        // The first check is by far the cheapest.
        if writes_since_scan >= interval
            && dirty.overlaps(range.clone())
            && shadow.any_non_zero(range.clone())
        {
            scan(
                shadow.data(),
                Moment {
                    position: writes.before(write.position, since),
                    since,
                    until: Some(write.position),
                    entropy_drop: tracker
                        .as_mut()
                        .and_then(Tracker::largest_drop),
                },
            );
            dirty.clear();
            writes_since_scan = 0;
        }

        if let Some(tracker) = &mut tracker {
            tracker.write(
                shadow.data(),
                range.clone(),
                write.bytes,
                since,
                write.position,
            );
        }
        shadow.apply(range.clone(), write.bytes);
        dirty.add(range);
        writes_since_scan += 1;
        true
    });

    if !stopped && writes_since_scan > 0 && shadow.has_non_zero() {
        scan(
            shadow.data(),
            Moment {
                position: last_position,
                since: last_position,
                until: None,
                entropy_drop: tracker.as_mut().and_then(Tracker::largest_drop),
            },
        );
    }

    !stopped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writes::Write;

    struct Log(Vec<(u64, usize, Vec<u8>)>);

    impl Writes for Log {
        fn count(&self) -> u64 {
            self.0.len() as u64
        }
        fn for_each(&self, mut f: impl FnMut(Write<'_>) -> bool) {
            for (sequence, offset, bytes) in &self.0 {
                let position = at(*sequence);
                if !f(Write { position, offset: *offset, bytes }) {
                    return;
                }
            }
        }
    }

    fn at(sequence: u64) -> Position {
        Position { sequence, steps: 0 }
    }

    fn scans(
        log: &Log,
        initial: Vec<u8>,
        executable: bool,
        schedule: Schedule,
    ) -> Vec<(Vec<u8>, u64)> {
        let mut scans = vec![];
        assert!(run(
            log,
            initial,
            at(0),
            schedule.interval(log.count(), executable),
            None,
            || false,
            |data, moment| scans
                .push((data.to_vec(), moment.position.sequence)),
        ));
        scans
    }

    fn all(log: &Log, size: usize) -> Vec<(Vec<u8>, u64)> {
        scans(log, vec![0; size], true, Schedule::FULL)
    }

    #[test]
    fn interval() {
        let balanced = Schedule::BALANCED;
        assert_eq!(balanced.interval(100, true), 1);
        assert_eq!(balanced.interval(100, false), 50);
        assert_eq!(balanced.interval(256, true), 1);
        // Rounded up, otherwise the limit would be exceeded.
        assert_eq!(balanced.interval(257, true), 2);
        assert_eq!(balanced.interval(256_000, false), 1000);
        assert_eq!(balanced.interval(0, false), 50);
        assert_eq!(Schedule::FULL.interval(1_000_000, false), 1);
    }

    #[test]
    fn nothing_written() {
        assert!(all(&Log(vec![]), 16).is_empty());
        assert!(all(&Log(vec![(1, 0, vec![0; 4])]), 16).is_empty());
    }

    #[test]
    fn filling_a_region_scans_it_once() {
        let log = Log((0..8)
            .map(|i| (10 + i, i as usize, vec![i as u8 + 1]))
            .collect());
        assert_eq!(all(&log, 8), [(vec![1, 2, 3, 4, 5, 6, 7, 8], 17)]);
    }

    #[test]
    fn in_place_decryption_scans_both_states() {
        let mut log = Log(vec![(1, 0, vec![0xAA, 0xBB, 0xCC, 0xDD])]);
        for (i, c) in b"abcd".iter().enumerate() {
            log.0.push((2 + i as u64, i, vec![*c]));
        }
        assert_eq!(
            all(&log, 4),
            [(vec![0xAA, 0xBB, 0xCC, 0xDD], 2), (b"abcd".to_vec(), 5)]
        );
    }

    #[test]
    fn wiped_payload_is_scanned() {
        let log = Log(vec![(1, 0, vec![1, 2, 3, 4]), (2, 0, vec![0; 4])]);
        assert_eq!(all(&log, 4), [(vec![1, 2, 3, 4], 2)]);
    }

    #[test]
    fn overwriting_zeros_does_not_scan() {
        let log = Log(vec![(1, 0, vec![0, 0]), (2, 0, vec![5, 6])]);
        assert_eq!(all(&log, 4).len(), 1);
    }

    #[test]
    fn interval_holds_back_scans() {
        let log =
            Log((0..100).map(|i| (i + 1, 0, vec![i as u8 + 1])).collect());
        let schedule = Schedule { data_interval: 10, max_scans: 0 };
        assert_eq!(scans(&log, vec![0; 4], true, schedule).len(), 100);
        let data = scans(&log, vec![0; 4], false, schedule);
        assert_eq!(data.len(), 10);
        assert_eq!(data[9].0[0], 100);
    }

    #[test]
    fn number_of_scans_is_limited() {
        let log = Log((0..1000)
            .map(|i| (i + 1, 0, vec![(i % 200) as u8 + 1]))
            .collect());
        let schedule = Schedule { data_interval: 1, max_scans: 8 };
        assert!(scans(&log, vec![0; 4], true, schedule).len() <= 8);
    }

    #[test]
    fn writes_are_clipped() {
        let log = Log(vec![(1, 2, vec![1, 2, 3, 4]), (2, 9, vec![9])]);
        let scans = all(&log, 4);
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].0, [0, 0, 1, 2]);
    }

    #[test]
    fn initial_contents_are_scanned_once() {
        let initial = vec![9, 9, 9, 9];
        let full = Schedule::FULL;
        assert_eq!(
            scans(&Log(vec![]), initial.clone(), true, full),
            [(initial.clone(), 0)]
        );
        // Unpacking over the initial contents: only the result is new.
        let log = Log(vec![(1, 0, vec![1, 2]), (2, 2, vec![3, 4])]);
        assert_eq!(
            scans(&log, initial.clone(), true, full),
            [(initial, 0), (vec![1, 2, 3, 4], 2)]
        );
    }

    /// Decrypting many bytes at a time happens between two scans, and the
    /// decrease must be known in the second one.
    #[test]
    fn entropy() {
        let encrypted = (0..0x1000).map(|i: u32| (i * i / 7 + i) as u8 | 1);
        let log = Log(vec![
            (1, 0, encrypted.collect()),
            (2, 0, b"decrypted".repeat(0x1000 / 9)),
        ]);
        let mut drops = vec![];
        run(
            &log,
            vec![0; 0x1000],
            at(0),
            1,
            Some(Tracker::new(0x1000, 256)),
            || false,
            |_, moment| drops.push(moment.entropy_drop),
        );
        assert_eq!(drops.len(), 2);
        assert_eq!(drops[0], None);
        let drop = drops[1].unwrap();
        assert!(drop.amount() > 3.0);
        assert_eq!((drop.from, drop.to), (at(1), at(2)));
    }

    #[test]
    fn moments() {
        let log = Log(vec![
            (5, 0, vec![1, 2, 3, 4]),
            (9, 0, vec![5]),
            (12, 1, vec![6]),
        ]);
        let mut moments = vec![];
        run(
            &log,
            vec![7; 4],
            at(1),
            1,
            None,
            || false,
            |_, m| {
                moments.push((
                    m.position.sequence,
                    m.since.sequence,
                    m.until.map(|until| until.sequence),
                ))
            },
        );
        assert_eq!(
            moments,
            [(1, 1, Some(5)), (9, 5, Some(9)), (12, 12, None)]
        );
    }

    #[test]
    fn stops() {
        let log = Log((0..200_000).map(|i| (i, 0, vec![1])).collect());
        let mut scans = 0;
        assert!(!run(
            &log,
            vec![0; 4],
            at(0),
            u64::MAX,
            None,
            || true,
            |_, _| scans += 1
        ));
        assert_eq!(scans, 0);
    }
}
