/*! Stands in for the replay engine in platforms that lack it. */
use std::path::Path;

#[cfg(feature = "module")]
use crate::facts::Facts;
use crate::source::Region;
use crate::writes::{Write, Writes};
use crate::{Error, LogFn};

/// None of these can exist, because [`Session::open`] always fails.
pub(crate) enum Session {}
pub(crate) enum Batch {}
pub(crate) enum Log {}

impl Session {
    pub fn open(
        _trace: &Path,
        _runtime: Option<&Path>,
        _rebuild_index: bool,
        _stop: impl Fn() -> bool + Send + Sync + 'static,
        _log: LogFn,
    ) -> Result<Self, Error> {
        Err(Error::Unsupported)
    }
    pub fn discover(&mut self, _: bool) -> Result<Vec<Region>, Error> {
        match *self {}
    }
    #[cfg(feature = "module")]
    pub fn facts(&self) -> Facts {
        match *self {}
    }
    pub fn read_initial(&self, _: usize, _: usize) -> Result<Vec<u8>, Error> {
        match *self {}
    }
    pub fn collect(&self, _: usize, _: usize, _: u64) -> Result<Batch, Error> {
        match *self {}
    }
}

impl Batch {
    pub fn is_demoted(&self, _: usize) -> bool {
        match *self {}
    }
    pub fn take(&mut self, _: usize) -> Log {
        match *self {}
    }
}

impl Log {
    pub fn merge(&mut self) -> Result<(), Error> {
        match *self {}
    }
}

impl Writes for Log {
    fn count(&self) -> u64 {
        match *self {}
    }
    fn for_each(&self, _: impl FnMut(Write<'_>) -> bool) {
        match *self {}
    }
}
