/*! The recorders whose traces can be scanned, behind a common interface. */
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "module")]
use crate::facts::Facts;
use crate::protection::Change;
use crate::writes::{Write, Writes};
use crate::{Error, LogFn, Position, TraceKind, session, sogen};

/// Memory that the recorded program allocated, or its own image.
pub(crate) struct Region {
    pub base: u64,
    pub size: u64,
    pub protection: u32,
    /// Changes of protection in the region or somewhere else, by position.
    /// Those of an image can start after it was loaded.
    pub protections: Arc<[Change]>,
    pub is_image: bool,
    /// True if it had contents since its start, see [`Session::read_initial`].
    pub has_contents: bool,
    pub allocated_at: Position,
    pub freed_at: Option<Position>,
}

/// A trace being scanned.
pub(crate) enum Session {
    Microsoft(session::Session),
    Sogen(Box<sogen::Session>),
}

impl Session {
    pub fn open(
        trace: &Path,
        runtime: Option<&Path>,
        rebuild_index: bool,
        stop: impl Fn() -> bool + Send + Sync + 'static,
        log: LogFn,
    ) -> Result<Self, Error> {
        match crate::trace_kind(trace) {
            Ok(Some(TraceKind::Sogen)) => {
                sogen::Session::open(trace, stop, log)
                    .map(|session| Self::Sogen(Box::new(session)))
            }
            // The replay engine explains what is wrong with other files.
            _ => session::Session::open(
                trace,
                runtime,
                rebuild_index,
                stop,
                log,
            )
            .map(Self::Microsoft),
        }
    }

    /// Finds the regions, sorted by address. If `behavior` is true it also
    /// finds which system calls and API calls the program made.
    pub fn discover(&mut self, behavior: bool) -> Result<Vec<Region>, Error> {
        match self {
            Self::Microsoft(session) => session.discover(behavior),
            Self::Sogen(session) => session.discover(behavior),
        }
    }

    /// Returns what the `ttd` module needs to know about the whole trace.
    #[cfg(feature = "module")]
    pub fn facts(&self) -> Facts {
        match self {
            Self::Microsoft(session) => session.facts(),
            Self::Sogen(session) => session.facts(),
        }
    }

    /// Returns the contents that a region had at its start.
    pub fn read_initial(
        &self,
        region: usize,
        size: usize,
    ) -> Result<Vec<u8>, Error> {
        match self {
            Self::Microsoft(session) => session.read_initial(region, size),
            Self::Sogen(session) => session.read_initial(region),
        }
    }

    /// Collects the writes to `count` regions. Some can be left out if they
    /// need more memory than `budget`, unless it's zero.
    pub fn collect(
        &self,
        first: usize,
        count: usize,
        budget: u64,
    ) -> Result<Batch, Error> {
        match self {
            Self::Microsoft(session) => {
                session.collect(first, count, budget).map(Batch::Microsoft)
            }
            Self::Sogen(session) => {
                session.collect(first, count, budget).map(Batch::Sogen)
            }
        }
    }
}

/// The writes to some regions.
pub(crate) enum Batch {
    Microsoft(session::Batch),
    /// Has `None` for the regions that were left out.
    Sogen(Vec<Option<sogen::Log>>),
}

impl Batch {
    /// Returns the writes to a region, `None` if it was left out.
    pub fn take(&mut self, index: usize) -> Option<Log> {
        match self {
            Self::Microsoft(batch) => (!batch.is_demoted(index))
                .then(|| Log::Microsoft(batch.take(index))),
            Self::Sogen(logs) => logs[index].take().map(Log::Sogen),
        }
    }
}

/// The writes to one region.
pub(crate) enum Log {
    Microsoft(session::Log),
    Sogen(sogen::Log),
}

impl Log {
    /// Must be called before using the log. It can take a while.
    pub fn merge(&mut self) -> Result<(), Error> {
        match self {
            Self::Microsoft(log) => log.merge(),
            Self::Sogen(_) => Ok(()),
        }
    }
}

impl Writes for Log {
    fn count(&self) -> u64 {
        match self {
            Self::Microsoft(log) => log.count(),
            Self::Sogen(log) => log.count(),
        }
    }

    fn before(&self, position: Position, previous: Position) -> Position {
        match self {
            Self::Microsoft(log) => log.before(position, previous),
            Self::Sogen(log) => log.before(position, previous),
        }
    }

    fn for_each(&self, f: impl FnMut(Write<'_>) -> bool) {
        match self {
            Self::Microsoft(log) => log.for_each(f),
            Self::Sogen(log) => log.for_each(f),
        }
    }
}
