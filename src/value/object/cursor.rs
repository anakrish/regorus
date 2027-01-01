// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resumable, self-owned cursor over an [`Object`]'s entries.

use core::ops::Bound;

use super::{Object, Repr};
use crate::value::Value;

impl Object {
    /// Create a resumable cursor over entries in implementation-defined
    /// order. Stable for the lifetime of `&self`. O(1).
    #[inline]
    pub const fn cursor(&self) -> ObjectCursor {
        ObjectCursor {
            inner: ObjectCursorInner::Start,
        }
    }

    /// Like [`Object::cursor`], but resumes `Frozen` storage by position
    /// (O(1), no key clone) instead of by last-yielded key.
    ///
    /// The caller must not mutate the object between `next` calls (e.g. the
    /// RVM iterates a shared `Rc<Object>`; mutation goes through
    /// `Rc::make_mut`, which copies). If that is violated the cursor still
    /// never panics and terminates, but may skip or repeat entries.
    #[cfg(feature = "bench-fast-loop")]
    #[inline]
    #[allow(clippy::unused_self)] // Mirrors `cursor()`; ties the cursor to an object at call sites.
    pub(crate) const fn pinned_cursor(&self) -> ObjectCursor {
        ObjectCursor {
            inner: ObjectCursorInner::PinnedStart,
        }
    }

    /// Advance `cursor` and yield the next entry.
    pub fn next<'a>(&'a self, cursor: &mut ObjectCursor) -> Option<(&'a Value, &'a Value)> {
        match (&self.repr, &mut cursor.inner) {
            (Repr::Empty, _) => None,
            (Repr::Frozen(v), ObjectCursorInner::Start) => {
                if let Some((k, val)) = v.first() {
                    cursor.inner = ObjectCursorInner::Key(k.clone());
                    Some((k, val))
                } else {
                    None
                }
            }
            #[cfg(feature = "bench-fast-loop")]
            (Repr::Frozen(v), ObjectCursorInner::PinnedStart) => {
                let (k, val) = v.first()?;
                cursor.inner = ObjectCursorInner::Pos(0);
                Some((k, val))
            }
            #[cfg(feature = "bench-fast-loop")]
            (Repr::Frozen(v), ObjectCursorInner::Pos(prev)) => {
                let i = prev.checked_add(1)?;
                let (k, val) = v.get(i)?;
                *prev = i;
                Some((k, val))
            }
            // Pinned-cursor contract violated (the object was thawed through
            // `&mut`): fall back to positional resume over sorted entries.
            #[cfg(feature = "bench-fast-loop")]
            (Repr::BTree(m), ObjectCursorInner::Pos(prev)) => {
                let i = prev.checked_add(1)?;
                let (k, val) = m.iter().nth(i)?;
                cursor.inner = ObjectCursorInner::Key(k.clone());
                Some((k, val))
            }
            #[cfg(feature = "bench-fast-loop")]
            (Repr::BTree(m), ObjectCursorInner::PinnedStart) => {
                let (k, val) = m.iter().next()?;
                cursor.inner = ObjectCursorInner::Key(k.clone());
                Some((k, val))
            }
            (Repr::Frozen(v), ObjectCursorInner::Key(prev)) => {
                let i = match v.binary_search_by(|(k, _)| k.cmp(prev)) {
                    Ok(i) => i.saturating_add(1),
                    Err(i) => i,
                };
                if let Some((k, val)) = v.get(i) {
                    cursor.inner = ObjectCursorInner::Key(k.clone());
                    Some((k, val))
                } else {
                    None
                }
            }
            (Repr::BTree(m), ObjectCursorInner::Start) => {
                let (k, val) = m.iter().next()?;
                cursor.inner = ObjectCursorInner::Key(k.clone());
                Some((k, val))
            }
            #[cfg(not(feature = "bench-fast-loop"))]
            (Repr::BTree(m), ObjectCursorInner::Key(prev)) => {
                let (k, val) = m
                    .range((Bound::Excluded(prev.clone()), Bound::Unbounded))
                    .next()?;
                cursor.inner = ObjectCursorInner::Key(k.clone());
                Some((k, val))
            }
            #[cfg(feature = "bench-fast-loop")]
            (Repr::BTree(m), ObjectCursorInner::Key(prev)) => {
                // Borrowed resume bound: no clone to build the range.
                let (k, val) = m
                    .range::<Value, _>((Bound::Excluded(&*prev), Bound::Unbounded))
                    .next()?;
                *prev = k.clone();
                Some((k, val))
            }
        }
    }
}

/// Opaque resumable cursor over an [`Object`]'s entries in
/// implementation-defined order.
///
/// Self-owned: holds no borrow on the `Object`, so it can be stored as a
/// field of a long-lived state struct (e.g. an RVM iteration frame).
#[derive(Debug, Clone)]
pub struct ObjectCursor {
    inner: ObjectCursorInner,
}

#[derive(Debug, Clone)]
enum ObjectCursorInner {
    Start,
    Key(Value),
    /// Start state of [`Object::pinned_cursor`].
    #[cfg(feature = "bench-fast-loop")]
    PinnedStart,
    /// Index of the last entry yielded from `Repr::Frozen` storage by a
    /// pinned cursor.
    #[cfg(feature = "bench-fast-loop")]
    Pos(usize),
}
