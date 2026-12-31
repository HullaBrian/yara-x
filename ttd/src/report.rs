use std::ops::Range;
use std::path::PathBuf;

use yara_x::{Rule, ScanResults};

use crate::Position;

/// The result of scanning a trace.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Report {
    /// The regions found, sorted by address and then by age. Regions share
    /// addresses when memory was freed and allocated again.
    pub regions: Vec<RegionReport>,
}

/// A memory region and the rules that matched in it.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct RegionReport {
    /// Address where the region starts.
    pub base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Every `PAGE_*` protection the region had, combined.
    pub protection: u32,
    /// True if this is the recorded program's own image.
    pub is_image: bool,
    /// When the region was allocated.
    pub allocated_at: Position,
    /// When the region was freed, if it was.
    pub freed_at: Option<Position>,
    /// Number of writes to the region.
    pub writes: u64,
    /// Number of states that were scanned.
    pub scans: u64,
    /// The rules that matched in some state, in the order they first did.
    pub rules: Vec<RuleMatch>,
    /// The state that was written to a file, if requested with
    /// [`crate::TraceScanner::dump`].
    pub dump: Option<Dump>,
}

/// A file with the contents that a region had at some moment.
#[derive(Debug)]
#[non_exhaustive]
pub struct Dump {
    /// Path to the file.
    pub path: PathBuf,
    /// When the region had those contents.
    pub position: Position,
}

impl RegionReport {
    /// True if the region was executable at any time.
    pub fn is_executable(&self) -> bool {
        is_executable(self.protection)
    }
}

pub(crate) fn is_executable(protection: u32) -> bool {
    // All the PAGE_EXECUTE_* constants are in this nibble.
    protection & 0xF0 != 0
}

/// A rule that matched in some region.
#[derive(Debug)]
#[non_exhaustive]
pub struct RuleMatch {
    /// The rule's namespace.
    pub namespace: String,
    /// The rule's name.
    pub identifier: String,
    /// Position of the first scanned state that matched the rule.
    pub first_seen: Position,
    /// Number of scanned states that matched the rule.
    pub scans: u64,
    /// The pattern matches in the first of those states. Empty unless
    /// requested with [`crate::TraceScanner::capture_matches`].
    pub matches: Vec<Match>,
}

/// A pattern match.
#[derive(Debug)]
#[non_exhaustive]
pub struct Match {
    /// The pattern's identifier.
    pub identifier: String,
    /// The pattern's kind.
    pub kind: yara_x::PatternKind,
    /// Where the match is, relative to the start of the region.
    pub range: Range<usize>,
    /// The data that matched, truncated to the requested size.
    pub data: Vec<u8>,
    /// The XOR key, if the pattern has the `xor` modifier.
    pub xor_key: Option<u8>,
}

/// Merges the results of every scan of a region.
///
/// Scans can be added in any order. Each has an index that tells when it
/// happened with respect to the others, and the result is always the same.
#[derive(Default)]
pub(crate) struct Aggregator {
    entries: Vec<Entry>,
}

struct Entry {
    rule: RuleMatch,
    /// Index of the first scan where the rule matched, and the rule's place
    /// among those that matched in that scan.
    first: (u64, usize),
}

impl Aggregator {
    pub fn add(
        &mut self,
        results: &ScanResults,
        index: u64,
        position: Position,
        match_size: Option<usize>,
    ) {
        for (rank, rule) in results.matching_rules().enumerate() {
            self.add_rule(
                rule.namespace(),
                rule.identifier(),
                (index, rank),
                position,
                || match_size.map_or(vec![], |size| matches(&rule, size)),
            )
        }
    }

    fn add_rule(
        &mut self,
        namespace: &str,
        identifier: &str,
        first: (u64, usize),
        position: Position,
        matches: impl FnOnce() -> Vec<Match>,
    ) {
        let existing = self.entries.iter_mut().find(|entry| {
            entry.rule.identifier == identifier
                && entry.rule.namespace == namespace
        });

        match existing {
            Some(entry) => {
                entry.rule.scans += 1;
                if first < entry.first {
                    entry.first = first;
                    entry.rule.first_seen = position;
                    entry.rule.matches = matches();
                }
            }
            None => self.entries.push(Entry {
                first,
                rule: RuleMatch {
                    namespace: namespace.to_owned(),
                    identifier: identifier.to_owned(),
                    first_seen: position,
                    scans: 1,
                    matches: matches(),
                },
            }),
        }
    }

    pub fn finish(mut self) -> Vec<RuleMatch> {
        self.entries.sort_by_key(|entry| entry.first);
        self.entries.into_iter().map(|entry| entry.rule).collect()
    }
}

fn matches(rule: &Rule, size: usize) -> Vec<Match> {
    rule.patterns()
        .flat_map(|pattern| {
            let identifier = pattern.identifier();
            let kind = pattern.kind();
            pattern.matches().map(move |m| {
                let data = m.data();
                Match {
                    identifier: identifier.to_owned(),
                    kind,
                    range: m.range(),
                    data: data[..data.len().min(size)].to_vec(),
                    xor_key: m.xor_key(),
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(
        aggregator: &mut Aggregator,
        namespace: &str,
        rules: &[&str],
        index: u64,
    ) {
        for (rank, rule) in rules.iter().enumerate() {
            aggregator.add_rule(
                namespace,
                rule,
                (index, rank),
                Position { sequence: 100 + index, steps: 0 },
                Vec::new,
            );
        }
    }

    fn finish(aggregator: Aggregator) -> Vec<(String, u64, u64)> {
        aggregator
            .finish()
            .into_iter()
            .map(|r| {
                let name = format!("{}:{}", r.namespace, r.identifier);
                (name, r.first_seen.sequence, r.scans)
            })
            .collect()
    }

    #[test]
    fn order_of_scans_does_not_matter() {
        let scans: [(u64, &[&str]); 4] =
            [(0, &["b"]), (1, &["a", "b"]), (2, &["c", "a"]), (3, &["a"])];
        let expected = [("n:b", 100, 2), ("n:a", 101, 3), ("n:c", 102, 1)]
            .map(|(name, first, scans)| (name.to_owned(), first, scans));

        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
            let mut aggregator = Aggregator::default();
            for i in order {
                add(&mut aggregator, "n", scans[i].1, scans[i].0);
            }
            assert_eq!(finish(aggregator), expected);
        }
    }

    #[test]
    fn namespaces_keep_rules_apart() {
        let mut aggregator = Aggregator::default();
        add(&mut aggregator, "x", &["a"], 0);
        add(&mut aggregator, "y", &["a"], 1);
        assert_eq!(finish(aggregator).len(), 2);
    }
}
