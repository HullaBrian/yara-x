/*! Scanning of Time Travel Debugging traces with the `scan` command. */
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Arg, ArgAction, ArgMatches, arg, value_parser};
use crossbeam::channel::Sender;
use yansi::Color::Yellow;
use yansi::Paint;

use yara_x::errors::ScanError;
use yara_x::{Rule, Rules};
use yara_x_ttd::{Error, LogLevel, RegionReport, RuleMatch, Schedule};

use super::output_handler::OutputHandler;
use super::{ScanState, get_external_vars};
use crate::help;
use crate::walk::Message;

pub(super) fn args() -> Vec<Arg> {
    vec![
        arg!(--"dump")
            .help("Write the matching memory regions of TTD traces to files")
            .long_help(help::TTD_DUMP_LONG_HELP)
            .conflicts_with("negate")
            .action(ArgAction::SetTrue),
        arg!(--"dump-dir" <DIR>)
            .help("Directory for the files written by --dump, implies --dump")
            .conflicts_with("negate")
            .value_parser(value_parser!(PathBuf)),
        arg!(--"no-ttd")
            .help("Scan TTD traces as if they were any other file")
            .action(ArgAction::SetTrue),
        arg!(--"ttd-entropy-interval" <BYTES>)
            .help("How often the entropy of memory in TTD traces is measured")
            .long_help(help::TTD_ENTROPY_INTERVAL_LONG_HELP)
            .default_value("256")
            .value_parser(value_parser!(u32).range(1..)),
        arg!(--"ttd-mode" <MODE>)
            .help("How thoroughly TTD traces are scanned (0 to 3)")
            .long_help(help::TTD_MODE_LONG_HELP)
            .default_value("1")
            .value_parser(value_parser!(u8).range(0..=3)),
        arg!(--"ttd-rebuild-index")
            .help("Replace the index of TTD traces when it can't be used")
            .action(ArgAction::SetTrue),
        arg!(--"ttd-runtime" <DIR>)
            .help("Directory containing TTDReplay.dll")
            .long_help(help::TTD_RUNTIME_LONG_HELP)
            .env("YRX_TTD_RUNTIME")
            .value_parser(value_parser!(PathBuf)),
    ]
}

/// A rule that matched in some region of a trace.
pub(super) struct TraceMatch<'a> {
    pub rule: Rule<'a, 'a>,
    /// Where it matched, `None` with `--negate`.
    pub found: Option<(&'a RegionReport, &'a RuleMatch)>,
}

/// The JSON that describes where a rule matched. Numbers that can have 64 bits
/// are strings, some parsers would round them.
#[derive(serde::Serialize, Clone)]
pub(super) struct TraceJson {
    region: String,
    size: u64,
    executable: bool,
    image: bool,
    /// As expected by the `!tt` command in WinDbg. In Sogen's traces the first
    /// half is the number of instructions executed, in hex.
    position: String,
    allocated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    freed_at: Option<String>,
    /// File with the contents of the region. They are those at the position
    /// where the first of the region's rules matched, maybe not this one.
    #[serde(skip_serializing_if = "Option::is_none")]
    dump: Option<String>,
    /// Number of snapshots of the region in which the rule matched.
    scans: u64,
}

impl From<(&RegionReport, &RuleMatch)> for TraceJson {
    fn from((region, hit): (&RegionReport, &RuleMatch)) -> Self {
        Self {
            region: format!("{:#x}", region.base),
            size: region.size,
            executable: region.is_executable(),
            image: region.is_image,
            position: hit.first_seen.to_string(),
            allocated_at: region.allocated_at.to_string(),
            freed_at: region.freed_at.map(|p| p.to_string()),
            dump: region
                .dump
                .as_ref()
                .map(|dump| dump.path.to_string_lossy().into_owned()),
            scans: hit.scans,
        }
    }
}

pub(super) struct TraceScanner<'r> {
    rules: &'r Rules,
    enabled: bool,
    schedule: Schedule,
    entropy_interval: usize,
    runtime: Option<PathBuf>,
    rebuild_index: bool,
    timeout: Option<Duration>,
    external_vars: Option<Vec<(String, serde_json::Value)>>,
    fast_scan: bool,
    max_matches_per_pattern: Option<usize>,
    print_strings: Option<usize>,
    count: bool,
    negate: bool,
    only_tag: Option<String>,
    console_logs: bool,
    module_data: bool,
    dump: Option<PathBuf>,
    /// Scanning a trace takes all the CPUs and a good amount of memory, so
    /// they are scanned one at a time.
    turn: Mutex<()>,
}

impl<'r> TraceScanner<'r> {
    pub fn new(args: &ArgMatches, rules: &'r Rules) -> Self {
        Self {
            rules,
            enabled: !args.get_flag("no-ttd"),
            schedule: match args.get_one::<u8>("ttd-mode") {
                Some(0) => Schedule::FAST,
                Some(2) => Schedule::THOROUGH,
                Some(3) => Schedule::FULL,
                _ => Schedule::BALANCED,
            },
            entropy_interval: args
                .get_one::<u32>("ttd-entropy-interval")
                .map_or(256, |bytes| *bytes as usize),
            runtime: args.get_one::<PathBuf>("ttd-runtime").cloned(),
            rebuild_index: args.get_flag("ttd-rebuild-index"),
            timeout: args
                .get_one::<u64>("timeout")
                .map(|t| Duration::from_secs(*t)),
            external_vars: get_external_vars(args),
            fast_scan: args.get_flag("fast-scan"),
            max_matches_per_pattern: args
                .get_one::<usize>("max-matches-per-pattern")
                .copied(),
            print_strings: args.get_one::<usize>("print-strings").copied(),
            count: args.get_flag("count"),
            negate: args.get_flag("negate"),
            only_tag: args.get_one::<String>("tag").cloned(),
            console_logs: !args.get_flag("disable-console-logs"),
            module_data: args.contains_id("module-data"),
            dump: args
                .get_one::<PathBuf>("dump-dir")
                .cloned()
                .or_else(|| args.get_flag("dump").then(|| PathBuf::from("."))),
            turn: Mutex::new(()),
        }
    }

    /// True if the file must be scanned as a trace.
    ///
    /// Files that can't be read are not, so that the error is reported as
    /// with any other file.
    pub fn accepts(&self, path: &Path) -> bool {
        self.enabled && yara_x_ttd::is_trace(path).unwrap_or(false)
    }

    pub fn scan(
        &self,
        path: &Path,
        state: &ScanState,
        output_handler: &dyn OutputHandler,
        output: &Sender<Message>,
    ) -> anyhow::Result<()> {
        let _turn = self.turn.lock().unwrap();

        state
            .files_in_progress
            .lock()
            .unwrap()
            .push((path.to_path_buf(), Instant::now()));

        let report = self.scan_trace(path, state, output);

        state.files_in_progress.lock().unwrap().retain(|(p, _)| p != path);

        let report = match report {
            Err(Error::Timeout) => {
                state.timed_out.store(true, Ordering::Relaxed);
                Err(ScanError::Timeout.into())
            }
            result => result.map_err(anyhow::Error::from),
        }
        .with_context(|| format!("scanning {path:?}"))?;

        state.num_scanned_files.fetch_add(1, Ordering::Relaxed);

        for region in &report.regions {
            if let Some(dump) = &region.dump {
                // Not in the standard output, which contains only matches.
                output.send(Message::Error(format!(
                    "{}: region {:#x} @ {} written to {}",
                    path.display(),
                    region.base,
                    dump.position,
                    dump.path.display()
                )))?;
            }
        }

        let matches = self.select_matches(&report);

        if output_handler.on_trace_scanned(path, &matches, output) {
            state.num_matching_files.fetch_add(1, Ordering::Relaxed);
        }

        Ok(())
    }

    fn scan_trace(
        &self,
        path: &Path,
        state: &ScanState,
        output: &Sender<Message>,
    ) -> Result<yara_x_ttd::Report, Error> {
        let file = path.display().to_string();
        let mut scanner = yara_x_ttd::TraceScanner::new(self.rules);

        scanner
            .schedule(self.schedule)
            .entropy_interval(self.entropy_interval)
            .rebuild_index(self.rebuild_index);

        if let Some(runtime) = &self.runtime {
            scanner.runtime(runtime);
        }

        if let Some(timeout) = self.timeout {
            // The timeout is for all the files, not for each one.
            scanner
                .timeout(timeout.saturating_sub(state.start_time.elapsed()));
        }

        if let Some(size) = self.print_strings {
            scanner.capture_matches(size);
        }

        if let Some(directory) = &self.dump {
            scanner.dump(directory, |rule| self.is_wanted(rule));
        }

        let warn = {
            let output = output.clone();
            let file = file.clone();
            move |msg: &str| {
                // Fails only when the scan is being aborted.
                let _ = output.send(Message::Error(format!(
                    "{}: {}",
                    file.paint(Yellow),
                    msg.paint(Yellow)
                )));
            }
        };

        if self.module_data {
            warn("--module-data is ignored when scanning TTD traces");
        }

        let console_log = warn.clone();

        scanner.on_log(move |level, msg| {
            if level <= LogLevel::Warning {
                warn(msg)
            }
        });

        scanner.configure(move |scanner| {
            for (ident, value) in self.external_vars.iter().flatten() {
                scanner.set_global(ident.as_str(), value)?;
            }
            if self.fast_scan {
                scanner.fast_scan(true);
            }
            if let Some(n) = self.max_matches_per_pattern {
                scanner.max_matches_per_pattern(n);
            }
            if self.console_logs {
                let console_log = console_log.clone();
                scanner.console_log(move |msg| console_log(&msg));
            }
            Ok(())
        });

        scanner.scan(path)
    }

    /// False if `--tag` excludes the rule.
    fn is_wanted(&self, rule: &Rule) -> bool {
        self.only_tag.as_ref().is_none_or(|only_tag| {
            rule.tags().any(|tag| tag.identifier() == only_tag)
        })
    }

    /// Returns what must be shown to the user.
    fn select_matches<'a>(
        &'a self,
        report: &'a yara_x_ttd::Report,
    ) -> Vec<TraceMatch<'a>> {
        let hits = report
            .regions
            .iter()
            .flat_map(|region| region.rules.iter().map(move |r| (region, r)));

        if self.negate {
            let matching: HashSet<_> = hits
                .map(|(_, r)| (r.namespace.as_str(), r.identifier.as_str()))
                .collect();

            return self
                .rules
                .iter()
                .filter(|rule| !rule.is_private())
                .filter(|rule| {
                    !matching.contains(&(rule.namespace(), rule.identifier()))
                })
                .filter(|rule| self.is_wanted(rule))
                .map(|rule| TraceMatch { rule, found: None })
                .collect();
        }

        let mut rules: HashMap<_, _> = self
            .rules
            .iter()
            .filter(|rule| self.is_wanted(rule))
            .map(|rule| ((rule.namespace(), rule.identifier()), rule))
            .collect();

        hits.filter_map(|(region, hit)| {
            let key = (hit.namespace.as_str(), hit.identifier.as_str());
            // When counting, a rule counts once no matter in how many regions
            // it matched.
            let rule = if self.count {
                rules.remove(&key)?
            } else {
                rules.get(&key)?.clone()
            };
            Some(TraceMatch { rule, found: Some((region, hit)) })
        })
        .collect()
    }
}
