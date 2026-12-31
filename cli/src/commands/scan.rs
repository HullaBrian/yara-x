use std::borrow::Cow;
use std::cmp::min;
use std::fs::File;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Error, bail};
use clap::{
    Arg, ArgAction, ArgMatches, Command, ValueEnum, arg, value_parser,
};
use crossbeam::channel::Sender;
use itertools::Itertools;
use yansi::Color::{Cyan, Green, Red, Yellow};
use yansi::Paint;

use yara_x::errors::ScanError;
use yara_x::{MetaValue, Patterns, Rule, Rules, ScanOptions, Scanner};

use crate::commands::{
    compilation_args, compile_rules, get_external_vars,
    meta_file_value_parser, path_with_namespace_parser,
    truncate_with_ellipsis,
};
use crate::console::Draw;
use crate::walk::Message;
use crate::{EXIT_TIMEOUT, help, walk};

#[cfg(feature = "ttd")]
mod ttd;

#[derive(Clone, ValueEnum)]
enum OutputFormats {
    /// Default output format.
    Text,
    /// Newline delimited JSON (i.e: one JSON object per line).
    Ndjson,
    /// JSON output (i.e: one JSON object for all results, only printed out at the end).
    Json,
}

#[rustfmt::skip]
pub fn scan() -> Command {
    let command = super::command("scan")
        .about("Scan a file or directory")
        .long_about(help::SCAN_LONG_HELP)
        .arg(
            Arg::new("[NAMESPACE:]RULES_PATH")
                .required(true)
                .help("Path to a YARA source file or directory (optionally prefixed with a namespace)")
                .value_parser(path_with_namespace_parser)
                .action(ArgAction::Append)
        )
        .arg(
            arg!(<TARGET_PATH>)
                .help("Path to the file or directory that will be scanned")
                .value_parser(value_parser!(PathBuf))
        )
        .args(itertools::merge(compilation_args(), [
            arg!(-C --"compiled-rules")
                .help("Indicate that RULES_PATH is a file with compiled rules")
                .long_help(help::COMPILED_RULES_LONG_HELP),
            arg!(-c --"count")
                .help("Print only the number of matches per file"),
            arg!(--"cpu-limit" <PERCENTAGE>)
                .help("Limit the CPU usage of the scan (percentage from 1 to 99)")
                .value_parser(value_parser!(u8).range(1..=99)),
            arg!(--"disable-console-logs")
                .help("Disable printing console log messages"),
            arg!(--"exclude" <PATH>)
                .help("Exclude a file or directory from scanning")
                .long_help(help::SCAN_EXCLUDE_LONG_HELP)
                .value_parser(value_parser!(PathBuf))
                .action(ArgAction::Append),
            arg!(-f --"fast-scan")
                .help("Enable fast-scan mode")
                .long_help(help::FAST_SCAN_LONG_HELP),
            arg!(--"max-matches-per-pattern" <MATCHES>)
                .help("Maximum number of matches per pattern")
                .long_help(help::MAX_MATCHES_PER_PATTERN_LONG_HELP)
                .value_parser(value_parser!(usize)),
            arg!(-x --"module-data")
                .help("Pass FILE's content as extra data to MODULE")
                .long_help(help::MODULE_DATA_LONG_HELP)
                .required(false)
                .value_name("MODULE=FILE")
                .value_parser(meta_file_value_parser)
                .action(ArgAction::Append),
            arg!(-n --"negate")
                .help("Print non-satisfied rules only"),
            arg!(--"no-mmap")
                .help("Don't use memory-mapped files")
                .long_help(help::NO_MMAP_LONG_HELP),
            arg!(-o --"output-format" <FORMAT>)
                .help("Output format for results")
                .long_help(help::OUTPUT_FORMAT_LONG_HELP)
                .value_parser(value_parser!(OutputFormats)),
            arg!(-m --"print-meta")
                .help("Print rule metadata"),
            arg!(-e --"print-namespace")
                .help("Print rule namespace"),
            arg!(-s --"print-strings" [N])
                .help("Print matching patterns")
                .long_help(help::SCAN_PRINT_STRING_LONG_HELP)
                .default_missing_value("120")
                .require_equals(true)
                .value_parser(value_parser!(usize)),
            arg!(-g --"print-tags")
                .help("Print rule tags"),
            arg!(--"profiling")
                .help("Show profiling information"),
            arg!(-r --"recursive" [MAX_DEPTH])
                .help("Scan directories recursively")
                .long_help(help::SCAN_RECURSIVE_LONG_HELP)
                .default_missing_value("1000")
                .require_equals(true)
                .value_parser(value_parser!(usize)),
            arg!(--"scan-list")
                .help("Indicate that TARGET_PATH is a file containing the paths to be scanned")
                .long_help(help::SCAN_LIST_LONG_HELP),
            arg!(-z --"skip-larger" <FILE_SIZE>)
                .help("Skip files larger than the given size")
                .value_parser(value_parser!(u64)),
            arg!(-t --"tag" <TAG>)
                .help("Print only rules tagged as TAG")
                .value_parser(value_parser!(String)),
            arg!(-p --"threads" <NUM_THREADS>)
                .help("Use the given number of threads")
                .long_help(help::THREADS_LONG_HELP)
                .value_parser(value_parser!(u8).range(1..)),
            arg!(-a --"timeout" <SECONDS>)
                .help("Abort scanning after the given number of seconds")
                .long_help(help::TIMEOUT_LONG_HELP)
                .value_parser(value_parser!(u64).range(1..))
    ]));

    #[cfg(feature = "ttd")]
    let command = command.args(ttd::args());

    command
}

#[cfg(feature = "rules-profiling")]
struct ProfilingData {
    pub namespace: String,
    pub rule: String,
    pub condition_exec_time: Duration,
    pub pattern_matching_time: Duration,
    pub total_time: Duration,
}

#[cfg(feature = "rules-profiling")]
impl From<yara_x::ProfilingData<'_>> for ProfilingData {
    fn from(value: yara_x::ProfilingData) -> Self {
        Self {
            namespace: value.namespace.to_string(),
            rule: value.rule.to_string(),
            condition_exec_time: value.condition_exec_time,
            pattern_matching_time: value.pattern_matching_time,
            total_time: value.condition_exec_time
                + value.pattern_matching_time,
        }
    }
}

struct OutputOptions {
    count_only: bool,
    include_namespace: bool,
    include_meta: bool,
    include_tags: bool,
    include_strings: Option<usize>,
}

impl From<&ArgMatches> for OutputOptions {
    fn from(args: &ArgMatches) -> Self {
        Self {
            count_only: args.get_flag("count"),
            include_namespace: args.get_flag("print-namespace"),
            include_meta: args.get_flag("print-meta"),
            include_tags: args.get_flag("print-tags"),
            include_strings: args.get_one::<usize>("print-strings").cloned(),
        }
    }
}

pub fn exec_scan(args: &ArgMatches, config: &Config) -> anyhow::Result<()> {
    let mut rules_path = args
        .get_many::<(Option<String>, PathBuf)>("[NAMESPACE:]RULES_PATH")
        .unwrap();

    let target_path = args.get_one::<PathBuf>("TARGET_PATH").unwrap();
    let compiled_rules = args.get_flag("compiled-rules");
    let profiling = args.get_flag("profiling");
    let num_threads = args.get_one::<u8>("threads");

    let cpu_limit = args.get_one::<u8>("cpu-limit");
    let skip_larger = args.get_one::<u64>("skip-larger");
    let disable_console_logs = args.get_flag("disable-console-logs");
    let scan_list = args.get_flag("scan-list");
    let recursive = args.get_one::<usize>("recursive");
    let no_mmap = args.get_flag("no-mmap");
    let fast_scan = args.get_flag("fast-scan");
    let only_tag = args.get_one::<String>("tag");
    let max_matches_per_pattern =
        args.get_one::<usize>("max-matches-per-pattern");

    let timeout =
        args.get_one::<u64>("timeout").map(|t| Duration::from_secs(*t));

    let external_vars = get_external_vars(args);

    let metadata = args
        .get_many::<(String, PathBuf)>("module-data")
        .into_iter()
        .flatten()
        // collect to eagerly call the parser on each element
        .collect::<Vec<_>>();

    if profiling && !cfg!(feature = "rules-profiling") {
        bail!(
            "{} requires that YARA-X is built with profiling support.\n\nUse {}.",
            Paint::bold("--profiling"),
            Paint::cyan("`cargo build --release --features=rules-profiling`")
        );
    }

    // Validate exclusions before compiling rules, and avoid inspecting the
    // target at all when it is excluded.
    let mut exclusions = walk::Exclusions::default();

    if let Some(excluded_paths) = args.get_many::<PathBuf>("exclude") {
        exclusions = walk::Exclusions::new();
        for path in excluded_paths {
            exclusions.add(path)?;
        }
    }

    let target_excluded = !scan_list && exclusions.contains(target_path);

    if recursive.is_some() && !target_excluded && target_path.is_file() {
        bail!(
            "can't use '{}' when <TARGET_PATH> is a file",
            Paint::bold("--recursive")
        );
    }

    let rules = if compiled_rules {
        if rules_path.len() > 1 {
            bail!(
                "can't use '{}' with more than one RULES_PATH",
                Paint::bold("--compiled-rules")
            );
        }

        let (namespace, rules_path) = rules_path.next().unwrap();

        if namespace.is_some() {
            bail!(
                "can't use namespace with '{}'",
                Paint::bold("--compiled-rules")
            );
        }

        let file = File::open(rules_path)
            .with_context(|| format!("can not open {:?}", rules_path))?;

        let rules = Rules::deserialize_from(file)?;

        // If the user is defining external variables, make sure that these
        // variables are valid. A scanner is created only with the purpose
        // of validating the variables.
        if let Some(ref vars) = external_vars {
            let mut scanner = Scanner::new(&rules);
            for (ident, value) in vars {
                scanner.set_global(ident.as_str(), value)?;
            }
        }

        rules
    } else {
        compile_rules(rules_path, args, config)?.0
    };

    let rules_ref = &rules;

    let mut w = if scan_list {
        walk::ParWalker::file_list(target_path)
    } else {
        walk::ParWalker::path(target_path)
    };

    w.exclusions(exclusions);

    if let Some(num_threads) = num_threads {
        w.num_threads(*num_threads);
    }

    if let Some(limit) = cpu_limit {
        w.cpu_limit(*limit);
    }

    if let Some(max_file_size) = skip_larger {
        w.metadata_filter(|metadata| metadata.len() <= *max_file_size);
    }

    w.max_depth(*recursive.unwrap_or(&0));

    let start_time = Instant::now();
    let state = ScanState::new(start_time);

    let all_metadata = metadata
        .into_iter()
        .map(|(module_full_name, metadata_path)| {
            std::fs::read(Path::new(metadata_path))
                .map(|meta| (module_full_name.to_string(), meta))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let output_handler = match args.get_one::<OutputFormats>("output-format") {
        Some(OutputFormats::Json) => {
            Box::new(JsonOutputHandler::new(args.into()))
                as Box<dyn OutputHandler>
        }
        Some(OutputFormats::Ndjson) => {
            Box::new(NdjsonOutputHandler::new(args.into()))
        }
        None | Some(OutputFormats::Text) => {
            Box::new(TextOutputHandler::new(args.into()))
        }
    };

    #[cfg(feature = "ttd")]
    let trace_scanner = ttd::TraceScanner::new(args, rules_ref);

    #[cfg(feature = "rules-profiling")]
    let slowest_rules: Mutex<Vec<ProfilingData>> = Mutex::new(Vec::new());

    let state = w
        .walk(
            state,
            // Initialization
            |_, _| {
                let mut scanner = Scanner::new(rules_ref);

                if let Some(ref vars) = external_vars {
                    for (ident, value) in vars {
                        // It's ok to use `unwrap()`, this can not fail because
                        // we already verified that external variables are correct.
                        scanner.set_global(ident.as_str(), value).unwrap();
                    }
                }

                if no_mmap {
                    scanner.use_mmap(false);
                }

                if fast_scan {
                    scanner.fast_scan(true);
                }

                if let Some(max_matches_per_pattern) = max_matches_per_pattern
                {
                    scanner.max_matches_per_pattern(*max_matches_per_pattern);
                }

                scanner
            },
            // File handler. Called for every file found while walking the path.
            |state, output, file_path, scanner| {
                #[cfg(feature = "ttd")]
                if trace_scanner.accepts(&file_path) {
                    return trace_scanner.scan(
                        &file_path,
                        state,
                        output_handler.as_ref(),
                        output,
                    );
                }

                if !disable_console_logs {
                    let output = output.clone();
                    let path = file_path.display().to_string();
                    scanner.console_log(move |msg| {
                        output
                            .send(Message::Error(format!(
                                "{}: {}",
                                path.paint(Yellow),
                                msg.paint(Yellow)
                            )))
                            .unwrap();
                    });
                }

                let elapsed_time = Instant::elapsed(&start_time);

                if let Some(timeout) = timeout {
                    // Discount the already elapsed time from the timeout passed to
                    // the scanner.
                    if let Some(timeout) = timeout.checked_sub(elapsed_time) {
                        scanner.set_timeout(timeout);
                    } else {
                        state.timed_out.store(true, Ordering::Relaxed);
                        return Err(Error::from(ScanError::Timeout));
                    }
                }

                let now = Instant::now();

                state
                    .files_in_progress
                    .lock()
                    .unwrap()
                    .push((file_path.to_path_buf(), now));

                let scan_options = all_metadata.iter().fold(
                    ScanOptions::new(),
                    |acc, (module_name, meta)| {
                        acc.set_module_metadata(module_name, meta)
                    },
                );

                let scan_results = scanner
                    .scan_file_with_options(file_path.as_path(), scan_options);

                if matches!(scan_results, Err(ScanError::Timeout)) {
                    state.timed_out.store(true, Ordering::Relaxed);
                }

                let scan_results = scan_results
                    .with_context(|| format!("scanning {:?}", file_path));

                state
                    .files_in_progress
                    .lock()
                    .unwrap()
                    .retain(|(p, _)| !file_path.eq(p));

                let scan_results = scan_results?;
                let mut wanted_rules = match args.get_flag("negate") {
                    true => Box::new(scan_results.non_matching_rules())
                        as Box<dyn Iterator<Item = Rule>>,
                    false => Box::new(scan_results.matching_rules()),
                }
                .filter(|rule| {
                    only_tag.is_none_or(|only_tag| {
                        rule.tags().any(|tag| tag.identifier() == only_tag)
                    })
                });

                state.num_scanned_files.fetch_add(1, Ordering::Relaxed);

                // The number of matching files is incremented only if
                // `on_file_scanned` returns `true`, which indicates that the
                // match is actually included in the output and not ignored.
                if output_handler.on_file_scanned(
                    &file_path,
                    &mut wanted_rules,
                    output,
                ) {
                    state.num_matching_files.fetch_add(1, Ordering::Relaxed);
                }

                Ok(())
            },
            // Finalization
            #[allow(unused_variables)]
            |scanner, _| {
                #[cfg(feature = "rules-profiling")]
                if profiling {
                    let mut mer = slowest_rules.lock().unwrap();
                    for profiling_data in scanner.slowest_rules(1000) {
                        if let Some(r) = mer.iter_mut().find(|r| {
                            r.rule == profiling_data.rule
                                && r.namespace == profiling_data.namespace
                        }) {
                            r.condition_exec_time +=
                                profiling_data.condition_exec_time;
                            r.pattern_matching_time +=
                                profiling_data.pattern_matching_time;
                            r.total_time += profiling_data.condition_exec_time
                                + profiling_data.pattern_matching_time;
                        } else {
                            mer.push(profiling_data.into());
                        }
                    }
                }
            },
            // Error handler
            |err, output| {
                let error = err.to_string();
                let root_cause = err.root_cause().to_string();
                let msg = if error != root_cause {
                    format!(
                        "{}{error}: {root_cause}",
                        "error: ".paint(Red).bold(),
                    )
                } else {
                    format!("{}{error}", "error: ".paint(Red).bold())
                };

                let _ = output.send(Message::Error(msg));

                // In case of timeout walk is aborted.
                if let Ok(scan_err) = err.downcast::<ScanError>()
                    && matches!(scan_err, ScanError::Timeout)
                {
                    return Err(scan_err.into());
                }

                Ok(())
            },
        )
        .unwrap();

    output_handler.on_done();

    #[cfg(feature = "rules-profiling")]
    if profiling {
        let mut mer = slowest_rules.lock().unwrap();

        println!("\n«««««««««««« PROFILING INFORMATION »»»»»»»»»»»»");

        if mer.is_empty() {
            println!(
                "\n{}",
                "No profiling information gathered, all rules were very fast."
                    .paint(Green)
                    .bold()
            );
        } else {
            // Sort by total time in descending order.
            mer.sort_by(|a, b| b.total_time.cmp(&a.total_time));
            println!("\n{}", "Slowest rules:".paint(Red).bold());
            for r in mer.iter().take(10) {
                println!(
                    r#"
* rule                 : {}
  namespace            : {}
  pattern matching     : {:?}
  condition evaluation : {:?}
  TOTAL                : {:?}"#,
                    r.rule,
                    r.namespace,
                    r.pattern_matching_time,
                    r.condition_exec_time,
                    r.total_time
                );
            }
        }
    }

    if state.timed_out.into_inner() {
        process::exit(EXIT_TIMEOUT);
    }

    Ok(())
}

#[derive(Debug)]
struct ScanState {
    start_time: Instant,
    num_scanned_files: AtomicUsize,
    num_matching_files: AtomicUsize,
    files_in_progress: Mutex<Vec<(PathBuf, Instant)>>,
    timed_out: AtomicBool,
}

impl ScanState {
    fn new(start_time: Instant) -> Self {
        Self {
            start_time,
            num_scanned_files: AtomicUsize::new(0),
            num_matching_files: AtomicUsize::new(0),
            files_in_progress: Mutex::new(Vec::new()),
            timed_out: AtomicBool::new(false),
        }
    }
}

// superconsole will not print any string that contains Unicode characters that
// are spaces but are not the ASCII space character, so we replace them all.
// See https://github.com/VirusTotal/yara-x/pull/163 for discussion.
fn replace_whitespace(path: &Path) -> Cow<'_, str> {
    let mut s = path.to_string_lossy();
    if s.chars().any(|c| c != ' ' && c.is_whitespace()) {
        let mut r = String::with_capacity(s.len());
        for c in s.chars() {
            if c.is_whitespace() { r.push(' ') } else { r.push(c) }
        }
        s = Cow::Owned(r);
    }
    s
}

impl Draw for ScanState {
    fn draw(&self, width: usize) -> String {
        let mut output = String::new();

        output.push_str(&"─".repeat(width));
        output.push('\n');

        let scanned = format!(
            " {} file(s) scanned in {:.1}s. ",
            self.num_scanned_files.load(Ordering::Relaxed),
            self.start_time.elapsed().as_secs_f32()
        );

        let num_matching_files =
            self.num_matching_files.load(Ordering::Relaxed);

        let matched = format!("{num_matching_files} file(s) matched.");

        output.push_str(&scanned);
        if num_matching_files > 0 {
            output.push_str(&format!("{}", matched.paint(Red).bold()));
        } else {
            output.push_str(&format!("{}", matched.paint(Green).bold()));
        }
        output.push('\n');

        output.push_str(&"╶".repeat(width));

        for (file, start_time) in self.files_in_progress.lock().unwrap().iter()
        {
            output.push('\n');

            let max_path_with = width.saturating_sub(7);

            let (path, path_width) = truncate_with_ellipsis(
                replace_whitespace(file),
                max_path_with,
            );

            let spaces = " ".repeat(max_path_with.saturating_sub(path_width));

            let line = format!(
                "{}{}{:6.1}s",
                path,
                spaces,
                Instant::elapsed(start_time).as_secs_f32()
            );
            output.push_str(&line);
        }

        output
    }
}

use crate::config::Config;
use output_handler::*;

mod output_handler {
    use super::*;
    use std::collections::HashMap;
    use yara_x::PatternKind;

    #[derive(serde::Serialize, Clone)]
    struct PatternJson {
        identifier: String,
        offset: usize,
        r#match: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        xor_key: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        plaintext: Option<String>,
    }

    #[derive(serde::Serialize)]
    struct RuleJson {
        identifier: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        meta: Option<serde_json::Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tags: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strings: Option<Vec<PatternJson>>,
        #[cfg(feature = "ttd")]
        #[serde(skip_serializing_if = "Option::is_none")]
        ttd: Option<ttd::TraceJson>,
    }

    #[derive(serde::Serialize)]
    struct JsonOutput<'a> {
        path: &'a str,
        rules: &'a [RuleJson],
    }

    #[derive(serde::Serialize)]
    struct JsonCountOutput<'a> {
        path: &'a str,
        count: usize,
    }

    fn rules_to_json(
        output_options: &OutputOptions,
        scan_results: &mut dyn Iterator<Item = Rule>,
    ) -> Vec<RuleJson> {
        scan_results
            .map(move |rule| RuleJson {
                identifier: rule.identifier().to_string(),
                namespace: output_options
                    .include_namespace
                    .then(|| rule.namespace().to_string()),
                meta: output_options
                    .include_meta
                    .then(|| rule.metadata().into_json()),
                tags: output_options.include_tags.then(|| {
                    rule.tags()
                        .map(|t| t.identifier().to_string())
                        .collect::<Vec<_>>()
                }),
                strings: output_options
                    .include_strings
                    .map(|limit| patterns_to_json(rule.patterns(), limit)),
                #[cfg(feature = "ttd")]
                ttd: None,
            })
            .collect()
    }

    fn patterns_to_json(
        patterns: Patterns<'_, '_>,
        string_limit: usize,
    ) -> Vec<PatternJson> {
        patterns
            .flat_map(|pattern| {
                let identifier = pattern.identifier();

                pattern.matches().map(move |pattern_match| {
                    let data = pattern_match.data();
                    match_to_json(
                        identifier,
                        pattern_match.range(),
                        &data[..min(data.len(), string_limit)],
                        pattern_match.xor_key(),
                    )
                })
            })
            .collect()
    }

    /// Returns the JSON for a match at `range`. `data` can be shorter than the
    /// range if the matching data was truncated.
    fn match_to_json(
        identifier: &str,
        range: Range<usize>,
        data: &[u8],
        xor_key: Option<u8>,
    ) -> PatternJson {
        let mut string = data.escape_ascii().to_string();

        if range.len() > data.len() {
            string.push_str(&format!(
                " ... {} more bytes",
                range.len() - data.len()
            ));
        }

        PatternJson {
            identifier: identifier.to_owned(),
            offset: range.start,
            r#match: string,
            xor_key,
            plaintext: xor_key.map(|xor_key| {
                data.iter()
                    .flat_map(|b| (b ^ xor_key).escape_ascii())
                    .map(|c| c as char)
                    .collect()
            }),
        }
    }

    #[cfg(feature = "ttd")]
    fn trace_patterns_to_json(
        output_options: &OutputOptions,
        trace_match: &ttd::TraceMatch,
    ) -> Option<Vec<PatternJson>> {
        output_options.include_strings.map(|_| {
            trace_match
                .found
                .iter()
                .flat_map(|(_, hit)| &hit.matches)
                .map(|m| {
                    match_to_json(
                        &m.identifier,
                        m.range.clone(),
                        &m.data,
                        m.xor_key,
                    )
                })
                .collect()
        })
    }

    /// Trait implemented by all output handlers like [`TextOutputHandler`],
    /// [`NdjsonOutputHandler`] and [`JsonOutputHandler`].
    pub(super) trait OutputHandler: Sync {
        /// Called for each scanned file.
        ///
        /// Must return `true` when the file was included in the output,
        /// or `false` if the file was ignored.
        fn on_file_scanned(
            &self,
            file_path: &Path,
            scan_results: &mut dyn Iterator<Item = Rule>,
            output: &Sender<Message>,
        ) -> bool;

        /// Like [`OutputHandler::on_file_scanned`], but for traces.
        #[cfg(feature = "ttd")]
        fn on_trace_scanned(
            &self,
            file_path: &Path,
            matches: &[ttd::TraceMatch],
            output: &Sender<Message>,
        ) -> bool;

        /// Called when the last file has been scanned.
        fn on_done(&self) {}
    }

    pub(super) struct TextOutputHandler {
        output_options: OutputOptions,
    }

    impl TextOutputHandler {
        pub(super) fn new(output_options: OutputOptions) -> Self {
            Self { output_options }
        }

        /// Returns the rule's name, and the rest of the information about the
        /// rule that the user asked for.
        fn rule_to_string(&self, matching_rule: &Rule) -> String {
            let mut msg = if self.output_options.include_namespace {
                format!(
                    "{}:{}",
                    matching_rule.namespace().paint(Cyan).bold(),
                    matching_rule.identifier().paint(Cyan).bold()
                )
            } else {
                format!("{}", matching_rule.identifier().paint(Cyan).bold())
            };

            let tags = matching_rule.tags();

            if self.output_options.include_tags && !tags.is_empty() {
                msg.push_str(" [");
                for (pos, tag) in tags.with_position() {
                    msg.push_str(tag.identifier());
                    if !pos.is_last {
                        msg.push(',');
                    }
                }
                msg.push(']');
            }

            let metadata = matching_rule.metadata();

            if self.output_options.include_meta && !metadata.is_empty() {
                msg.push_str(" [");
                for (pos, (m, v)) in metadata.with_position() {
                    match v {
                        MetaValue::Bool(v) => {
                            msg.push_str(&format!("{m}={v}"))
                        }
                        MetaValue::Integer(v) => {
                            msg.push_str(&format!("{m}={v}"))
                        }
                        MetaValue::Float(v) => {
                            msg.push_str(&format!("{m}={v}"))
                        }
                        MetaValue::String(v) => {
                            msg.push_str(&format!("{m}=\"{v}\""))
                        }
                        MetaValue::Bytes(v) => msg.push_str(&format!(
                            "{}=\"{}\"",
                            m,
                            v.escape_ascii()
                        )),
                    };
                    if !pos.is_last {
                        msg.push(',');
                    }
                }
                msg.push(']');
            }

            msg
        }
    }

    /// Returns the line that describes a match, preceded by a newline. `data`
    /// can be shorter than `range` if the matching data was truncated.
    fn match_to_string(
        identifier: &str,
        kind: PatternKind,
        range: Range<usize>,
        data: &[u8],
        xor_key: Option<u8>,
    ) -> String {
        let mut match_str =
            format!("\n{:#x}:{}:{identifier}", range.start, range.len());

        match xor_key {
            Some(k) => {
                let plaintext = data.iter().map(|b| b ^ k).collect::<Vec<_>>();
                match_str.push_str(&format!(
                    " xor({k:#x},{}): ",
                    plaintext.escape_ascii()
                ));
            }
            None => match_str.push_str(": "),
        }

        match kind {
            PatternKind::Text | PatternKind::Regexp => {
                match_str.push_str(&data.escape_ascii().to_string());
            }
            PatternKind::Hex => {
                match_str.push_str(
                    &data.iter().map(|b| format!("{b:02x}")).join(" "),
                );
            }
        }

        if range.len() > data.len() {
            match_str.push_str(&format!(
                " ... {} more bytes",
                range.len() - data.len()
            ));
        }

        match_str
    }

    impl OutputHandler for TextOutputHandler {
        fn on_file_scanned(
            &self,
            file_path: &Path,
            scan_results: &mut dyn Iterator<Item = Rule>,
            output: &Sender<Message>,
        ) -> bool {
            if self.output_options.count_only {
                let count = scan_results.count();

                if count > 0 {
                    output
                        .send(Message::Info(format!(
                            "{}: {}",
                            file_path.display(),
                            count
                        )))
                        .unwrap();
                }

                return count > 0;
            }

            let mut result = false;

            for matching_rule in scan_results {
                result = true;

                let mut msg = self.rule_to_string(&matching_rule);

                msg.push(' ');
                msg.push_str(&file_path.display().to_string());

                if let Some(limit) = self.output_options.include_strings {
                    for p in matching_rule.patterns() {
                        for m in p.matches() {
                            let data = m.data();
                            msg.push_str(&match_to_string(
                                p.identifier(),
                                p.kind(),
                                m.range(),
                                &data[..min(data.len(), limit)],
                                m.xor_key(),
                            ));
                        }
                    }
                }

                output.send(Message::Info(msg)).unwrap();
            }

            result
        }

        #[cfg(feature = "ttd")]
        fn on_trace_scanned(
            &self,
            file_path: &Path,
            matches: &[ttd::TraceMatch],
            output: &Sender<Message>,
        ) -> bool {
            if self.output_options.count_only {
                if !matches.is_empty() {
                    output
                        .send(Message::Info(format!(
                            "{}: {}",
                            file_path.display(),
                            matches.len()
                        )))
                        .unwrap();
                }
                return !matches.is_empty();
            }

            for m in matches {
                let mut msg = self.rule_to_string(&m.rule);

                msg.push(' ');
                msg.push_str(&file_path.display().to_string());

                if let Some((region, hit)) = m.found {
                    msg.push_str(&format!(
                        " {:#x} @ {}",
                        region.base, hit.first_seen
                    ));

                    for p in &hit.matches {
                        msg.push_str(&match_to_string(
                            &p.identifier,
                            p.kind,
                            p.range.clone(),
                            &p.data,
                            p.xor_key,
                        ));
                    }
                }

                output.send(Message::Info(msg)).unwrap();
            }

            !matches.is_empty()
        }
    }

    pub(super) struct NdjsonOutputHandler {
        output_options: OutputOptions,
    }

    impl NdjsonOutputHandler {
        pub(super) fn new(output_options: OutputOptions) -> Self {
            Self { output_options }
        }
    }

    impl OutputHandler for NdjsonOutputHandler {
        fn on_file_scanned(
            &self,
            file_path: &Path,
            scan_results: &mut dyn Iterator<Item = Rule>,
            output: &Sender<Message>,
        ) -> bool {
            // Paths are not guaranteed to be valid UTF-8, use a lossy
            // conversion instead of panicking when they are not.
            let path = file_path.to_string_lossy();
            let path = path.as_ref();

            if self.output_options.count_only {
                let count = scan_results.count();

                if count > 0 {
                    output
                        .send(Message::Info(
                            serde_json::to_string(&JsonCountOutput {
                                count,
                                path,
                            })
                            .unwrap(),
                        ))
                        .unwrap();
                }

                return count > 0;
            }

            let matching_rules =
                rules_to_json(&self.output_options, scan_results);

            if matching_rules.is_empty() {
                return false;
            }

            let line = serde_json::to_string(&JsonOutput {
                path,
                rules: matching_rules.as_slice(),
            })
            .unwrap();

            output.send(Message::Info(line)).unwrap();

            true
        }

        #[cfg(feature = "ttd")]
        fn on_trace_scanned(
            &self,
            file_path: &Path,
            matches: &[ttd::TraceMatch],
            output: &Sender<Message>,
        ) -> bool {
            if matches.is_empty() {
                return false;
            }

            let path = file_path.to_string_lossy();
            let path = path.as_ref();

            let line = if self.output_options.count_only {
                serde_json::to_string(&JsonCountOutput {
                    count: matches.len(),
                    path,
                })
            } else {
                let rules = matches
                    .iter()
                    .flat_map(|m| {
                        let mut rules = rules_to_json(
                            &self.output_options,
                            &mut std::iter::once(m.rule.clone()),
                        );
                        for rule in rules.iter_mut() {
                            rule.ttd = m.found.map(Into::into);
                            rule.strings = trace_patterns_to_json(
                                &self.output_options,
                                m,
                            );
                        }
                        rules
                    })
                    .collect::<Vec<_>>();

                serde_json::to_string(&JsonOutput {
                    path,
                    rules: rules.as_slice(),
                })
            };

            output.send(Message::Info(line.unwrap())).unwrap();

            true
        }
    }

    #[derive(serde::Serialize, Clone)]
    struct MatchJson {
        rule: String,
        file: String,
        #[serde(skip)]
        raw_path: PathBuf,
        #[serde(skip_serializing_if = "Option::is_none")]
        meta: Option<HashMap<String, serde_json::Value>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tags: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strings: Option<Vec<PatternJson>>,
        #[cfg(feature = "ttd")]
        #[serde(skip_serializing_if = "Option::is_none")]
        ttd: Option<ttd::TraceJson>,
    }

    #[derive(serde::Serialize)]
    struct OutputJson {
        version: String,
        matches: Vec<MatchJson>,
    }

    pub(super) struct JsonOutputHandler {
        output_options: OutputOptions,
        output_buffer: std::sync::Arc<std::sync::Mutex<Vec<MatchJson>>>,
    }

    impl JsonOutputHandler {
        pub(super) fn new(output_options: OutputOptions) -> Self {
            let output_buffer = Default::default();
            Self { output_options, output_buffer }
        }

        // Falls back to the lossy conversion of non-UTF-8 paths, so that they
        // are reported instead of becoming "".
        fn rule_to_json(&self, rule: &Rule, path: &Path) -> MatchJson {
            let meta = self.output_options.include_meta.then(|| {
                // Group metadata by key to handle duplicate keys.
                let mut grouped: HashMap<String, Vec<serde_json::Value>> =
                    HashMap::new();

                for (meta_key, meta_val) in rule.metadata() {
                    let key = meta_key.to_owned();
                    let val = serde_json::to_value(meta_val)
                        .expect("Derived Serialize impl should never fail");
                    grouped.entry(key).or_default().push(val);
                }

                // Single values stay as-is, multiple values become arrays.
                grouped
                    .into_iter()
                    .map(|(k, mut v)| {
                        let val = if v.len() == 1 {
                            v.pop().unwrap()
                        } else {
                            serde_json::Value::Array(v)
                        };
                        (k, val)
                    })
                    .collect::<HashMap<_, _>>()
            });

            let file = path.to_string_lossy().into_owned();

            let tags = self.output_options.include_tags.then(|| {
                rule.tags()
                    .map(|t| t.identifier().to_string())
                    .collect::<Vec<_>>()
            });

            let strings =
                self.output_options.include_strings.map(|strings_limit| {
                    patterns_to_json(rule.patterns(), strings_limit)
                });

            MatchJson {
                rule: rule.identifier().to_string(),
                meta,
                file,
                raw_path: path.to_path_buf(),
                tags,
                strings,
                #[cfg(feature = "ttd")]
                ttd: None,
            }
        }
    }

    impl OutputHandler for JsonOutputHandler {
        fn on_file_scanned(
            &self,
            file_path: &Path,
            scan_results: &mut dyn Iterator<Item = Rule>,
            _output: &Sender<Message>,
        ) -> bool {
            let mut matching_rules = scan_results.peekable();

            if matching_rules.peek().is_none() {
                return false;
            }

            // Fall back to the scanned path if canonicalize fails.
            let canonical_path = dunce::canonicalize(file_path)
                .unwrap_or_else(|_| file_path.to_path_buf());

            // prepare the increment *outside* the critical section
            let matching_rules = matching_rules
                .map(|rule| self.rule_to_json(&rule, &canonical_path));

            {
                let mut output = self.output_buffer.lock().unwrap();
                output.extend(matching_rules);
            }

            true
        }

        fn on_done(&self) {
            let matches = {
                let mut lock = self.output_buffer.lock().unwrap();
                std::mem::take(&mut *lock)
            };
            let version = env!("CARGO_PKG_VERSION").to_string();

            let rendered_json = match self.output_options.count_only {
                true => {
                    // Group by the original raw path so distinct non-UTF-8
                    // file names whose lossy UTF-8 strings collide are not
                    // merged into a single entry.
                    let json_output = matches
                        .iter()
                        .fold(HashMap::new(), |mut acc, it| {
                            let entry = acc
                                .entry(&it.raw_path)
                                .or_insert((&it.file, 0));
                            entry.1 += 1;
                            acc
                        })
                        .into_iter()
                        .map(|(_, (path, count))| JsonCountOutput {
                            path,
                            count,
                        })
                        .collect::<Vec<_>>();

                    serde_json::to_string_pretty(&json_output)
                }
                false => {
                    let output_json = OutputJson { matches, version };

                    serde_json::to_string_pretty(&output_json)
                }
            }
            .expect("Derived Serialize impl should never fail");

            println!("{rendered_json}");
        }

        #[cfg(feature = "ttd")]
        fn on_trace_scanned(
            &self,
            file_path: &Path,
            matches: &[ttd::TraceMatch],
            _output: &Sender<Message>,
        ) -> bool {
            let canonical_path = dunce::canonicalize(file_path)
                .unwrap_or_else(|_| file_path.to_path_buf());

            let results = matches.iter().map(|m| MatchJson {
                ttd: m.found.map(Into::into),
                strings: trace_patterns_to_json(&self.output_options, m),
                ..self.rule_to_json(&m.rule, &canonical_path)
            });

            self.output_buffer.lock().unwrap().extend(results);

            !matches.is_empty()
        }
    }
}
