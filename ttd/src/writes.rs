use crate::Position;

/// One write to a region.
pub(crate) struct Write<'a> {
    pub position: Position,
    /// Relative to the start of the region.
    pub offset: usize,
    pub bytes: &'a [u8],
}

/// All the writes to a region, in trace order.
pub(crate) trait Writes {
    /// Number of writes.
    fn count(&self) -> u64;

    /// Calls `f` with each write until it returns false.
    fn for_each(&self, f: impl FnMut(Write<'_>) -> bool);
}
