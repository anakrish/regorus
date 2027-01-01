// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use crate::Value;

const NO_POSITION: usize = usize::MAX;

#[derive(Debug)]
pub(super) struct Field {
    pub(super) key: Value,
    position: AtomicUsize,
}

impl Clone for Field {
    fn clone(&self) -> Self {
        Self::new(self.key.clone())
    }
}

impl Field {
    pub(super) const fn new(key: Value) -> Self {
        Self {
            key,
            position: AtomicUsize::new(NO_POSITION),
        }
    }

    #[inline]
    pub(super) fn read<'value>(&self, root: &'value Value) -> &'value Value {
        let Value::Object(ref object) = *root else {
            return &root[&self.key];
        };
        let Value::String(ref expected) = self.key else {
            return &root[&self.key];
        };
        let Some(entries) = object.frozen_entries() else {
            return &root[&self.key];
        };
        let position = self.position.load(Relaxed);
        // The position certifies only this field, and only after checking
        // the actual object's key. Values are never retained across requests.
        if let Some(&(Value::String(ref actual), ref value)) = entries.get(position) {
            if actual.as_bytes() == expected.as_bytes() {
                return value;
            }
        }
        self.learn(entries)
    }

    #[cold]
    fn learn<'value>(&self, entries: &'value [(Value, Value)]) -> &'value Value {
        let Ok(found) = entries.binary_search_by(|entry| entry.0.cmp(&self.key)) else {
            return &Value::Undefined;
        };
        self.position.store(found, Relaxed);
        entries
            .get(found)
            .map_or(&Value::Undefined, |entry| &entry.1)
    }
}
