/*! What the `ttd` module needs to know for each scan. */
use yara_x::{ScanOptions, Scanner};

use crate::report::RegionReport;
use crate::{Error, Position};

#[cfg(feature = "module")]
mod imp {
    use std::sync::Arc;

    use yara_x::mods::ttd;
    use yara_x::mods::ttd::Ttd;
    use yara_x::mods::ttd_trace::Trace;

    use super::*;

    #[derive(Clone)]
    pub(crate) struct Facts {
        output: Ttd,
        trace: Arc<Trace>,
    }

    impl Facts {
        #[cfg_attr(not(ttd_replay), allow(dead_code))]
        pub fn new(output: Ttd, trace: Trace) -> Self {
            Self { output, trace: Arc::new(trace) }
        }

        /// Returns the facts for scanning some region.
        pub fn for_region(&self, report: &RegionReport) -> Self {
            let mut region = ttd::Region::new();
            region.set_base(report.base);
            region.set_size(report.size);
            region.set_protection(report.protection);
            region.set_executable(report.is_executable());
            region.set_is_image(report.is_image);
            region.allocated_at = Some(report.allocated_at.into()).into();
            region.freed_at = report.freed_at.map(Into::into).into();

            let mut facts = self.clone();
            facts.output.region = Some(region).into();
            facts
        }

        pub fn set_writes(&mut self, writes: u64) {
            self.output.region.mut_or_insert_default().set_writes(writes);
        }

        /// Prepares a scan of the region as it was at `position`.
        pub fn apply<'a>(
            &self,
            scanner: &mut Scanner,
            options: ScanOptions<'a>,
            position: Position,
        ) -> Result<ScanOptions<'a>, Error> {
            let mut output = self.output.clone();
            output.position = Some(position.into()).into();
            scanner.set_module_output(Box::new(output))?;
            Ok(options.set_ttd_trace(self.trace.clone()))
        }
    }

    impl From<Position> for ttd::Position {
        fn from(position: Position) -> Self {
            let mut result = ttd::Position::new();
            result.set_sequence(position.sequence);
            result.set_steps(position.steps);
            result
        }
    }
}

#[cfg(not(feature = "module"))]
mod imp {
    use super::*;

    /// Never exists, rules can't import the module.
    #[derive(Clone)]
    pub(crate) enum Facts {}

    impl Facts {
        pub fn for_region(&self, _: &RegionReport) -> Self {
            match *self {}
        }
        pub fn set_writes(&mut self, _: u64) {
            match *self {}
        }
        pub fn apply<'a>(
            &self,
            _: &mut Scanner,
            _: ScanOptions<'a>,
            _: Position,
        ) -> Result<ScanOptions<'a>, Error> {
            match *self {}
        }
    }
}

pub(crate) use imp::Facts;
