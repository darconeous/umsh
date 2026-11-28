//! A value borrowed for change, which notes whether it was changed.

use core::ops::{Deref, DerefMut};

/// `value`, borrowed to change, with `changed` set when it is: what is on
/// screen is built again from a changed state.
///
/// A change that shows nothing is made through
/// [`untracked`](Self::untracked); one whose effect is checked first is
/// marked with [`mark_changed`](Self::mark_changed) only when it shows.
#[derive(Debug)]
pub struct Tracked<'a, T> {
    value: &'a mut T,
    changed: &'a mut bool,
}

impl<'a, T> Tracked<'a, T> {
    /// `value`, setting `changed` when it is changed.
    pub fn new(value: &'a mut T, changed: &'a mut bool) -> Self {
        Self { value, changed }
    }

    /// Whether it has been marked changed.
    #[must_use]
    pub fn has_changed(&self) -> bool {
        *self.changed
    }

    /// Marks it changed.
    pub fn mark_changed(&mut self) {
        *self.changed = true;
    }

    /// The value, to change without marking it changed.
    pub fn untracked(&mut self) -> &mut T {
        self.value
    }
}

impl<T> Deref for Tracked<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
    }
}

impl<T> DerefMut for Tracked<'_, T> {
    /// The value, to change: marks it changed.
    fn deref_mut(&mut self) -> &mut T {
        *self.changed = true;
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::Tracked;

    #[test]
    fn only_a_tracked_change_is_marked() {
        let (mut value, mut changed) = (1, false);
        let mut tracked = Tracked::new(&mut value, &mut changed);
        *tracked.untracked() = 2;
        assert_eq!(*tracked, 2);
        assert!(!tracked.has_changed());
        *tracked = 3;
        assert!(tracked.has_changed());
        assert_eq!(value, 3);
        assert!(changed);
    }

    #[test]
    fn a_mark_needs_no_change() {
        let (mut value, mut changed) = (1, false);
        let mut tracked = Tracked::new(&mut value, &mut changed);
        tracked.mark_changed();
        assert!(tracked.has_changed());
        assert_eq!(value, 1);
    }
}
