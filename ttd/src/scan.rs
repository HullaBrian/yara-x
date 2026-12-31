use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use yara_x::errors::ScanError;
use yara_x::{Rule, Rules, ScanOptions, Scanner};

use crate::entropy::Tracker;
use crate::facts::Facts;
use crate::protection::{self, Protections};
use crate::report::{Aggregator, Dump, RegionReport, Report};
use crate::schedule::{self, Moment, Schedule};
use crate::source::{Log, Region, Session};
use crate::writes::Writes;
use crate::{Error, LogFn, LogLevel, Position};

/// Regions whose writes are collected in the same replay. Watching more of
/// them is free, while each replay is expensive.
const REGIONS_PER_REPLAY: usize = 256;
/// Memory that the writes collected in one replay can use. If they need more,
/// the largest regions get a replay of their own.
const WRITES_BUDGET: u64 = 1 << 30;

const MAX_SCAN_THREADS: usize = 16;
/// Rebuilding memory is mostly copying it, a few threads are enough. Each one
/// holds a whole region.
const MAX_BUILD_THREADS: usize = 4;
/// Memory that states waiting to be scanned can use. Those larger than a
/// quarter of this are scanned in the thread that built them, without copying.
const MAX_QUEUED_BYTES: usize = 256 << 20;
const MAX_QUEUED_STATES: usize = 1024;

type SetupFn<'r> =
    Box<dyn Fn(&mut Scanner<'r>) -> Result<(), Error> + Send + Sync + 'r>;

/// Where to write the matching states, and which rules make them worth it.
struct DumpOptions<'r> {
    directory: PathBuf,
    filter: Box<dyn Fn(&Rule) -> bool + Send + Sync + 'r>,
}

/// Scans traces.
pub struct TraceScanner<'r> {
    rules: &'r Rules,
    schedule: Schedule,
    runtime: Option<PathBuf>,
    rebuild_index: bool,
    timeout: Option<Duration>,
    match_size: Option<usize>,
    entropy_interval: usize,
    dump: Option<DumpOptions<'r>>,
    log: LogFn,
    setup: SetupFn<'r>,
}

impl<'r> TraceScanner<'r> {
    /// Creates a scanner that uses the given rules.
    pub fn new(rules: &'r Rules) -> Self {
        Self {
            rules,
            schedule: Schedule::default(),
            runtime: None,
            rebuild_index: false,
            timeout: None,
            match_size: None,
            entropy_interval: 256,
            dump: None,
            log: Arc::new(|_, _| {}),
            setup: Box::new(|_| Ok(())),
        }
    }

    /// Sets how many states of each region are scanned.
    pub fn schedule(&mut self, schedule: Schedule) -> &mut Self {
        self.schedule = schedule;
        self
    }

    /// Sets the directory containing `TTDReplay.dll` and `TTDReplayCPU.dll`,
    /// which only Microsoft's traces need.
    ///
    /// By default they are looked for in the directory of the current program.
    /// They are part of WinDbg, but Windows doesn't allow loading them from
    /// where it's installed, they must be copied somewhere else. Once loaded
    /// they stay so, changing this later has no effect.
    pub fn runtime<P: Into<PathBuf>>(&mut self, directory: P) -> &mut Self {
        self.runtime = Some(directory.into());
        self
    }

    /// If true, replaces the trace's index (an `.idx` file next to the trace)
    /// when it can't be used. An index is always created if there is none. Has
    /// no effect in Sogen's traces.
    pub fn rebuild_index(&mut self, yes: bool) -> &mut Self {
        self.rebuild_index = yes;
        self
    }

    /// Sets a time limit for scanning a trace.
    ///
    /// Building the trace's index can't be interrupted, if there is none the
    /// limit can be exceeded.
    pub fn timeout(&mut self, timeout: Duration) -> &mut Self {
        self.timeout = Some(timeout);
        self
    }

    /// Includes pattern matches in the report, with up to `size` bytes of
    /// matching data each.
    pub fn capture_matches(&mut self, size: usize) -> &mut Self {
        self.match_size = Some(size);
        self
    }

    /// Sets how often the entropy of memory is measured, for finding out where
    /// it decreased.
    ///
    /// Each block of 4096 bytes is measured whenever this many bytes were
    /// written to it, and before every scan. The default is 256. It doesn't
    /// change how many states are scanned, see [`TraceScanner::schedule`] for
    /// that, and has no effect if the rules don't use the `ttd` module.
    pub fn entropy_interval(&mut self, bytes: usize) -> &mut Self {
        self.entropy_interval = bytes;
        self
    }

    /// Writes to `directory` the contents of every region where some rule
    /// accepted by `filter` matched, as they were the first time that happened.
    ///
    /// The directory is created if it doesn't exist, and existing files are
    /// replaced. Files are named after the trace, the address of the region
    /// and the position. If writing a file fails the scan continues, and the
    /// problem is reported to the function set with [`TraceScanner::on_log`].
    pub fn dump<P: Into<PathBuf>>(
        &mut self,
        directory: P,
        filter: impl Fn(&Rule) -> bool + Send + Sync + 'r,
    ) -> &mut Self {
        self.dump = Some(DumpOptions {
            directory: directory.into(),
            filter: Box::new(filter),
        });
        self
    }

    /// Sets a function that receives messages about the scan's progress and
    /// problems. It's called from multiple threads.
    pub fn on_log(
        &mut self,
        f: impl Fn(LogLevel, &str) + Send + Sync + 'static,
    ) -> &mut Self {
        self.log = Arc::new(f);
        self
    }

    /// Sets a function that is called with every [`Scanner`] created during
    /// the scan, for setting global variables and the like.
    pub fn configure(
        &mut self,
        f: impl Fn(&mut Scanner<'r>) -> Result<(), Error> + Send + Sync + 'r,
    ) -> &mut Self {
        self.setup = Box::new(f);
        self
    }

    /// Scans the trace at `path`.
    ///
    /// Uses many threads and possibly a lot of memory. Scanning more than one
    /// trace at the same time is possible, but rarely a good idea.
    pub fn scan<P: AsRef<Path>>(&self, path: P) -> Result<Report, Error> {
        // A timeout too long for being represented is no timeout.
        let deadline =
            self.timeout.and_then(|t| Instant::now().checked_add(t));

        let mut session = Session::open(
            path.as_ref(),
            self.runtime.as_deref(),
            self.rebuild_index,
            move || deadline.is_some_and(|d| Instant::now() >= d),
            self.log.clone(),
        )?;

        // Knowing what the program did needs additional work, which is useful
        // only for rules that ask about it.
        let uses_module = self.rules.imports().any(|module| module == "ttd");
        let regions = session.discover(uses_module)?;
        #[cfg(feature = "module")]
        let facts = uses_module.then(|| session.facts());
        #[cfg(not(feature = "module"))]
        let facts = None;

        let pool = Pool {
            scanner: self,
            trace_name: path
                .as_ref()
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            deadline,
            facts,
            queues: Mutex::default(),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
        };

        let threads = thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(MAX_SCAN_THREADS);

        thread::scope(|scope| {
            // Stops the threads no matter how this function is left.
            let _guard = StopGuard(&pool);
            for _ in 0..(threads / 2).clamp(1, MAX_BUILD_THREADS) {
                scope.spawn(|| pool.build_loop());
            }
            for _ in 0..threads {
                scope.spawn(|| pool.scan_loop());
            }
            self.scan_regions(&session, &regions, &pool)
        })
    }

    fn scan_regions(
        &self,
        session: &Session,
        regions: &[Region],
        pool: &Pool,
    ) -> Result<Report, Error> {
        let mut report = Report::default();
        let indexes: Vec<usize> = (0..regions.len()).collect();

        let submit = |index: usize, log: Log| -> Result<Arc<Job>, Error> {
            let region = &regions[index];
            let initial = if region.has_contents {
                Some(session.read_initial(index, region.size as usize)?)
            } else {
                None
            };
            Ok(pool.submit(region, initial, log))
        };

        for batch in indexes.chunks(REGIONS_PER_REPLAY) {
            let first = batch[0];
            let mut writes =
                session.collect(first, batch.len(), WRITES_BUDGET)?;

            let mut jobs = Vec::with_capacity(batch.len());
            for i in 0..batch.len() {
                jobs.push(match writes.take(i) {
                    Some(log) => Some(submit(first + i, log)?),
                    None => None,
                });
            }

            for (i, job) in jobs.into_iter().enumerate() {
                let job = match job {
                    Some(job) => job,
                    // This one had too many writes for being collected with
                    // the rest. Done now, so that only one of these is in
                    // memory at a time.
                    None => {
                        let mut writes = session.collect(first + i, 1, 0)?;
                        let log = writes
                            .take(0)
                            .expect("nothing is left out without a budget");
                        submit(first + i, log)?
                    }
                };
                report.regions.push(pool.wait(&job)?);
            }
        }

        Ok(report)
    }
}

/// A region being processed.
struct Job {
    base: u64,
    size: usize,
    executable: bool,
    allocated_at: Position,
    /// What the `ttd` module says while scanning this region.
    facts: Mutex<Option<Facts>>,
    state: Mutex<JobState>,
}

#[derive(Default)]
struct JobState {
    report: RegionReport,
    matches: Aggregator,
    /// First state that must be dumped, among those already scanned.
    snapshot: Option<Snapshot>,
    error: Option<Error>,
}

struct Snapshot {
    index: u64,
    position: Position,
    data: Vec<u8>,
}

struct Build {
    job: Arc<Job>,
    initial: Option<Vec<u8>>,
    log: Log,
}

struct State {
    job: Arc<Job>,
    data: Vec<u8>,
    index: u64,
    moment: Moment,
}

#[derive(Default)]
struct Queues {
    builds: VecDeque<Build>,
    states: VecDeque<State>,
    /// Size of the states in the queue or being scanned.
    bytes: usize,
}

struct Pool<'a, 'r> {
    scanner: &'a TraceScanner<'r>,
    trace_name: String,
    deadline: Option<Instant>,
    /// Present only if rules use the `ttd` module.
    facts: Option<Facts>,
    queues: Mutex<Queues>,
    /// Notified on every change to `queues`, when a job is done, and when
    /// `stop` is set.
    changed: Condvar,
    stop: AtomicBool,
}

/// Stops the pool when dropped, even by a panic. Without this a panic in one
/// thread would leave the others waiting forever.
struct StopGuard<'p, 'a, 'r>(&'p Pool<'a, 'r>);

impl Drop for StopGuard<'_, '_, '_> {
    fn drop(&mut self) {
        let _queues = self.0.lock();
        self.0.stop.store(true, Ordering::Relaxed);
        self.0.changed.notify_all();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns the protections of a region along time.
fn protections(region: &Region, initial: Option<&[u8]>) -> Protections {
    let changes = &region.protections;
    let from = changes.partition_point(|c| c.at < region.allocated_at);
    let to = region.freed_at.map_or(changes.len(), |freed_at| {
        changes.partition_point(|c| c.at <= freed_at)
    });
    let changes = &changes[from..to.max(from)];
    let end = region.base.saturating_add(region.size);

    // What an image is loaded with is not a change.
    let loaded = match initial {
        Some(image)
            if region.is_image
                && !changes.iter().any(|c| {
                    c.at == region.allocated_at
                        && c.start < end
                        && region.base < c.end
                }) =>
        {
            protection::of_image(image, region.base, region.allocated_at)
        }
        _ => Vec::new(),
    };

    Protections::new(
        loaded.into_iter().chain(changes.iter().copied()),
        region.base,
        end,
    )
}

impl Pool<'_, '_> {
    fn lock(&self) -> MutexGuard<'_, Queues> {
        lock(&self.queues)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Waits until `ready` returns something. Returns `None` if stopped.
    fn wait_for<T>(
        &self,
        mut ready: impl FnMut(&mut Queues) -> Option<T>,
    ) -> Option<T> {
        let mut queues = self.lock();
        loop {
            if self.stopped() {
                return None;
            }
            if let Some(value) = ready(&mut queues) {
                return Some(value);
            }
            queues = self
                .changed
                .wait(queues)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn submit(
        &self,
        region: &Region,
        initial: Option<Vec<u8>>,
        log: Log,
    ) -> Arc<Job> {
        let protections = protections(region, initial.as_deref());

        let report = RegionReport {
            base: region.base,
            size: region.size,
            protection: region.protection | protections.all(),
            is_image: region.is_image,
            allocated_at: region.allocated_at,
            freed_at: region.freed_at,
            ..Default::default()
        };

        let facts =
            self.facts.as_ref().map(|f| f.for_region(&report, protections));

        let job = Arc::new(Job {
            base: region.base,
            size: region.size as usize,
            executable: report.is_executable(),
            allocated_at: region.allocated_at,
            facts: Mutex::new(facts),
            state: Mutex::new(JobState { report, ..Default::default() }),
        });

        self.lock().builds.push_back(Build { job: job.clone(), initial, log });
        self.changed.notify_all();
        job
    }

    /// Waits for a region to be completely scanned.
    ///
    /// Everything in progress holds a reference to the job, so it's done when
    /// the caller's is the only one left.
    fn wait(&self, job: &Arc<Job>) -> Result<RegionReport, Error> {
        self.wait_for(|_| (Arc::strong_count(job) == 1).then_some(()))
            .ok_or_else(|| {
                Error::Replay("a scanning thread failed".to_owned())
            })?;

        let mut state = lock(&job.state);
        if let Some(err) = state.error.take() {
            return Err(err);
        }
        let mut report = std::mem::take(&mut state.report);
        report.rules = std::mem::take(&mut state.matches).finish();
        Ok(report)
    }

    /// Drops a reference to a job, letting know [`Pool::wait`].
    fn release(&self, job: Arc<Job>, bytes: usize) {
        let mut queues = self.lock();
        queues.bytes -= bytes;
        self.changed.notify_all();
        // The other reference is the one in `scan_regions`. As references are
        // dropped with the queues locked, only one thread gets here last.
        if Arc::strong_count(&job) == 2 {
            drop(queues);
            self.write_dump(&job);
            queues = self.lock();
        }
        drop(job);
        drop(queues);
        self.changed.notify_all();
    }

    /// Writes the job's snapshot, if there's any.
    fn write_dump(&self, job: &Job) {
        let mut state = lock(&job.state);
        let Some(snapshot) = state.snapshot.take() else { return };
        let Some(options) = &self.scanner.dump else { return };
        if state.error.is_some() {
            return;
        }

        let position = snapshot.position;
        let path = options.directory.join(format!(
            "{}_{:x}_{:x}_{:x}.bin",
            self.trace_name, job.base, position.sequence, position.steps
        ));

        match std::fs::create_dir_all(&options.directory)
            .and_then(|_| std::fs::write(&path, &snapshot.data))
        {
            Ok(()) => state.report.dump = Some(Dump { path, position }),
            Err(err) => (self.scanner.log)(
                LogLevel::Error,
                &format!("can't write {}: {err}", path.display()),
            ),
        }
    }

    fn fail(&self, job: &Job, err: Error) {
        lock(&job.state).error.get_or_insert(err);
    }

    fn build_loop(&self) {
        let _guard = StopOnPanic(self);
        let mut scanner = None;
        while let Some(build) = self.wait_for(|q| q.builds.pop_front()) {
            let job = build.job.clone();
            if let Err(err) = self.build(build, &mut scanner) {
                self.fail(&job, err);
            }
            self.release(job, 0);
        }
    }

    fn build<'s>(
        &'s self,
        build: Build,
        scanner: &mut Option<Scanner<'s>>,
    ) -> Result<(), Error> {
        let Build { job, initial, mut log } = build;
        log.merge()?;

        let writes = log.count();
        if let Some(facts) = lock(&job.facts).as_mut() {
            facts.set_writes(writes);
        }

        let interval = self.scanner.schedule.interval(writes, job.executable);
        let mut scans = 0;
        // Only the module can tell.
        let tracker = self
            .facts
            .is_some()
            .then(|| Tracker::new(job.size, self.scanner.entropy_interval));

        // Without contents and writes there is nothing to scan, and regions
        // that were only reserved can be large.
        if writes > 0 || initial.is_some() {
            schedule::run(
                &log,
                initial.unwrap_or_else(|| vec![0; job.size]),
                job.allocated_at,
                interval,
                tracker,
                || self.stopped(),
                |data, moment| {
                    let index = scans;
                    scans += 1;
                    if data.len() > MAX_QUEUED_BYTES / 4 {
                        self.scan(scanner, &job, data, index, moment);
                    } else {
                        self.enqueue(&job, data, index, moment);
                    }
                },
            );
        }

        let mut state = lock(&job.state);
        state.report.writes = writes;
        state.report.scans = scans;
        drop(state);

        (self.scanner.log)(
            LogLevel::Debug,
            &format!(
                "region {:#x} ({:#x} bytes): {writes} write(s), {scans} \
                 scan(s), one every {interval} write(s) or more",
                job.base, job.size
            ),
        );
        Ok(())
    }

    fn enqueue(
        &self,
        job: &Arc<Job>,
        data: &[u8],
        index: u64,
        moment: Moment,
    ) {
        let reserved = self.wait_for(|queues| {
            let fits = queues.bytes + data.len() <= MAX_QUEUED_BYTES
                && queues.states.len() < MAX_QUEUED_STATES;
            fits.then(|| queues.bytes += data.len())
        });
        if reserved.is_none() {
            return;
        }
        // Copying takes a while, it must be done without holding the lock.
        let state =
            State { job: job.clone(), data: data.to_vec(), index, moment };
        self.lock().states.push_back(state);
        self.changed.notify_all();
    }

    fn scan_loop(&self) {
        let _guard = StopOnPanic(self);
        let mut scanner = None;
        while let Some(state) = self.wait_for(|q| q.states.pop_front()) {
            let State { job, data, index, moment } = state;
            self.scan(&mut scanner, &job, &data, index, moment);
            let bytes = data.len();
            drop(data);
            self.release(job, bytes);
        }
    }

    fn scan<'s>(
        &'s self,
        scanner: &mut Option<Scanner<'s>>,
        job: &Job,
        data: &[u8],
        index: u64,
        moment: Moment,
    ) {
        // Once something fails the whole scan does, don't waste time.
        if lock(&job.state).error.is_some() {
            return;
        }
        if let Err(err) = self.try_scan(scanner, job, data, index, moment) {
            self.fail(job, err);
        }
    }

    fn try_scan<'s>(
        &'s self,
        scanner: &mut Option<Scanner<'s>>,
        job: &Job,
        data: &[u8],
        index: u64,
        moment: Moment,
    ) -> Result<(), Error> {
        let scanner = match scanner {
            Some(scanner) => scanner,
            None => {
                let mut new = Scanner::new(self.scanner.rules);
                (self.scanner.setup)(&mut new)?;
                scanner.insert(new)
            }
        };

        if let Some(deadline) = self.deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            scanner.set_timeout(left);
        }

        let mut options = ScanOptions::new();
        if let Some(facts) = lock(&job.facts).as_ref() {
            options = facts.apply(scanner, options, moment)?;
        }

        match scanner.scan_with_options(data, options) {
            Ok(results) => {
                if results.matching_rules().len() == 0 {
                    return Ok(());
                }

                let dump = self.scanner.dump.as_ref().is_some_and(|dump| {
                    results.matching_rules().any(|rule| (dump.filter)(&rule))
                });

                let mut state = lock(&job.state);
                state.matches.add(
                    &results,
                    index,
                    moment.position,
                    self.scanner.match_size,
                );

                // States can be scanned out of order.
                if dump
                    && state.snapshot.as_ref().is_none_or(|s| index < s.index)
                {
                    state.snapshot = Some(Snapshot {
                        index,
                        position: moment.position,
                        data: data.to_vec(),
                    });
                }
                Ok(())
            }
            Err(ScanError::Timeout) => Err(Error::Timeout),
            Err(err) => Err(err.into()),
        }
    }
}

/// Like [`StopGuard`], but only for panics.
struct StopOnPanic<'p, 'a, 'r>(&'p Pool<'a, 'r>);

impl Drop for StopOnPanic<'_, '_, '_> {
    fn drop(&mut self) {
        if thread::panicking() {
            drop(StopGuard(self.0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scans each state in the given order, and returns the resulting dump
    /// with the file's contents.
    fn dump(
        states: &[(u64, &[u8])],
        directory: &Path,
    ) -> Option<(u64, Vec<u8>)> {
        let rules = yara_x::compile(
            r#"
            rule wanted { strings: $a = "foo" condition: $a }
            rule other { strings: $a = "bar" condition: $a }"#,
        )
        .unwrap();

        let mut scanner = TraceScanner::new(&rules);
        scanner.dump(directory, |rule| rule.identifier() == "wanted");

        let pool = Pool {
            scanner: &scanner,
            trace_name: "test".to_owned(),
            deadline: None,
            facts: None,
            queues: Mutex::default(),
            changed: Condvar::new(),
            stop: AtomicBool::new(false),
        };
        let job = Job {
            base: 0x1000,
            size: 3,
            executable: false,
            allocated_at: Position::default(),
            facts: Mutex::new(None),
            state: Mutex::default(),
        };

        let mut yara_scanner = None;
        for (index, data) in states {
            let position = Position { sequence: 0x10 + index, steps: 0xa };
            let moment = Moment {
                position,
                since: position,
                until: None,
                entropy_drop: None,
            };
            pool.scan(&mut yara_scanner, &job, data, *index, moment);
        }
        pool.write_dump(&job);

        let state = lock(&job.state);
        assert!(state.error.is_none());
        state.report.dump.as_ref().map(|dump| {
            let name = format!("test_1000_{:x}_a.bin", dump.position.sequence);
            assert_eq!(dump.path, directory.join(name));
            (dump.position.sequence, std::fs::read(&dump.path).unwrap())
        })
    }

    #[test]
    fn dumps_first_matching_state() {
        let directory = std::env::temp_dir()
            .join(format!("yara-x-ttd-test-{}", std::process::id()));

        // Nothing is written, not even the directory, if no rule accepted by
        // the filter matches.
        assert_eq!(dump(&[(0, b"bar"), (1, b"baz")], &directory), None);
        assert!(!directory.exists());

        // The first state is chosen no matter in which order they are scanned.
        let expected = Some((0x11, b"foo1".to_vec()));
        for states in [
            [(0, b"bar_"), (1, b"foo1"), (2, b"foo2")],
            [(2, b"foo2"), (1, b"foo1"), (0, b"bar_")],
        ] {
            let states = states.map(|(i, data)| (i, data.as_slice()));
            assert_eq!(dump(&states, &directory), expected);
        }

        std::fs::remove_dir_all(&directory).unwrap();
    }
}
