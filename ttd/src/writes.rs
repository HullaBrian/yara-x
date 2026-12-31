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

    /// Returns the position where the region has the contents that a write at
    /// `position` is about to change. `previous` is the position of the write
    /// before that one.
    fn before(&self, position: Position, previous: Position) -> Position {
        // In Microsoft's traces a position is the state before executing the
        // instruction located there.
        let _ = previous;
        position
    }

    /// Calls `f` with each write until it returns false.
    fn for_each(&self, f: impl FnMut(Write<'_>) -> bool);
}
