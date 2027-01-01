// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hash tables over large objects in `data` for decision plans
//! (`bench-fold-inline`).
//!
//! Plans know the constant `data` paths that they look up computed keys in.
//! When data or a program is set, the VM builds one table for each of those
//! paths that leads to a large object. A table only holds positions in the
//! object's entries, and every hit is checked against the entry, so the object
//! stays the source of truth. The VM never changes its data in place.

use crate::value::{Object, Value};
use crate::Rc;
use alloc::vec;
use alloc::vec::Vec;

/// Smaller objects are searched without a table.
const MIN_KEYS: usize = 17;
/// Most keys in all tables of one kind together. A key takes 16 to 32 bytes, or up
/// to 128 if a table needs more room to avoid long probes.
const MAX_TOTAL_KEYS: usize = 1 << 20;
/// Slots per key, before rounding up to a power of two. The next one is tried
/// when lookups would inspect more than `MAX_PROBES` slots.
const SLOTS_PER_KEY: [usize; 3] = [2, 4, 8];
/// Most slots inspected by one lookup. Objects for which that is never enough,
/// such as those with chosen colliding keys, get no table.
const MAX_PROBES: usize = 12;
const EMPTY: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct Slot {
    hash: u32,
    /// Position in the object's entries, or [`EMPTY`].
    position: u32,
}

#[derive(Debug)]
pub struct Table {
    /// The length is a power of two.
    slots: Vec<Slot>,
}

pub fn hash(text: &Rc<str>) -> u32 {
    const FACTOR: u64 = 0x9e37_79b9_7f4a_7c15;
    let mix = |state: u64, word: u64| (state.rotate_left(23) ^ word).wrapping_mul(FACTOR);
    let mut bytes = text.as_bytes();
    let mut state = u64::try_from(bytes.len()).unwrap_or(0);
    while let Some((&word, rest)) = bytes.split_first_chunk() {
        state = mix(state, u64::from_le_bytes(word));
        bytes = rest;
    }
    let mut last = 0;
    for &byte in bytes {
        last = (last << 8) | u64::from(byte);
    }
    state = mix(state, last);
    u32::try_from(state >> 32).unwrap_or(0)
}

/// For tables in which equal strings are the same allocation.
#[cfg(feature = "bench-prepared-input")]
pub fn hash_address(text: &Rc<str>) -> u32 {
    let address = Rc::as_ptr(text).cast::<u8>().addr();
    let mixed = u64::try_from(address)
        .unwrap_or(0)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    u32::try_from(mixed >> 32).unwrap_or(0)
}

impl Table {
    /// `None` if the object is not stored as a slice, or keys collide too much.
    fn new(object: &Object, hash: fn(&Rc<str>) -> u32) -> Option<Self> {
        let entries = object.entry_slice()?;
        SLOTS_PER_KEY
            .iter()
            .find_map(|&slots_per_key| Self::with_slots(entries, slots_per_key, hash))
    }

    fn with_slots(
        entries: &[(Value, Value)],
        slots_per_key: usize,
        hash: fn(&Rc<str>) -> u32,
    ) -> Option<Self> {
        let empty = Slot {
            hash: 0,
            position: EMPTY,
        };
        let length = entries
            .len()
            .checked_mul(slots_per_key)?
            .checked_next_power_of_two()?;
        let mut slots = vec![empty; length];
        for (position, entry) in entries.iter().enumerate() {
            // Other keys are not looked up here.
            let Value::String(ref text) = entry.0 else {
                continue;
            };
            let slot = Slot {
                hash: hash(text),
                position: u32::try_from(position).ok()?,
            };
            let free = probe(length, slot.hash)
                .find(|&at| slots.get(at).is_some_and(|free| free.position == EMPTY))?;
            *slots.get_mut(free)? = slot;
        }
        Some(Self { slots })
    }

    /// Looks up a string key of the object that the table was built for.
    pub fn get<'a>(&self, object: &'a Object, text: &Rc<str>) -> Option<&'a Value> {
        self.find(object, hash(text), |key| crate::value::same_text(key, text))
    }

    /// [`Table::get`] in a table built with [`hash_address`].
    #[cfg(feature = "bench-prepared-input")]
    pub fn get_shared<'a>(&self, object: &'a Object, text: &Rc<str>) -> Option<&'a Value> {
        self.find(object, hash_address(text), |key| Rc::ptr_eq(key, text))
    }

    #[inline]
    fn find<'a>(
        &self,
        object: &'a Object,
        hash: u32,
        is_key: impl Fn(&Rc<str>) -> bool,
    ) -> Option<&'a Value> {
        let entries = object.entry_slice()?;
        for at in probe(self.slots.len(), hash) {
            let slot = self.slots.get(at)?;
            if slot.position == EMPTY {
                return None;
            }
            if slot.hash == hash {
                let entry = entries.get(usize::try_from(slot.position).ok()?)?;
                if matches!(entry.0, Value::String(ref key) if is_key(key)) {
                    return Some(&entry.1);
                }
            }
        }
        None
    }
}

/// Slots that can hold a key, in order.
fn probe(length: usize, hash: u32) -> impl Iterator<Item = usize> {
    let mask = length.wrapping_sub(1);
    let start = usize::try_from(hash).unwrap_or(0);
    (0..MAX_PROBES).map(move |offset| start.wrapping_add(offset) & mask)
}

/// Builds the table for each path, if it leads to a large object.
pub fn build(data: &Value, paths: &[Vec<Value>], hash: fn(&Rc<str>) -> u32) -> Vec<Option<Table>> {
    let mut keys_left = MAX_TOTAL_KEYS;
    let mut build_one = |path: &Vec<Value>| {
        let object = object_at(data, path)?;
        if object.len() < MIN_KEYS {
            return None;
        }
        keys_left = keys_left.checked_sub(object.len())?;
        Table::new(object, hash)
    };
    paths.iter().map(&mut build_one).collect()
}

/// Returns the value at each path, or undefined.
pub fn roots(data: &Value, paths: &[Vec<Value>]) -> Vec<Value> {
    let root = |path: &Vec<Value>| path.iter().fold(data, |value, key| &value[key]).clone();
    paths.iter().map(root).collect()
}

fn object_at<'a>(data: &'a Value, path: &[Value]) -> Option<&'a Rc<Object>> {
    let mut value = data;
    for key in path {
        let Value::Object(ref object) = *value else {
            return None;
        };
        value = object.get(key)?;
    }
    match *value {
        Value::Object(ref object) => Some(object),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn object(keys: impl Iterator<Item = Value>) -> Object {
        let entries = keys.enumerate().map(|(index, key)| (key, index.into()));
        entries.collect::<Object>().freeze()
    }

    #[test]
    fn tables_agree_with_the_object() {
        for count in [1_usize, 17, 100, 5_000] {
            let mut keys: Vec<Value> = (0..count)
                .map(|index| format!("User::\"u{index}\"").into())
                .collect();
            keys.extend([Value::from(3), Value::Null, "".into(), "12345678".into()]);
            let object = object(keys.iter().cloned());
            let table = Table::new(&object, hash).expect("table");
            keys.extend(["User::\"u\"".into(), "123456789".into(), "1234567".into()]);
            for key in &keys {
                if let Value::String(ref text) = *key {
                    assert_eq!(table.get(&object, text), object.get(key), "{key}");
                }
            }
        }
    }

    #[test]
    fn crowded_tables_get_more_room() {
        for count in [64_usize, 131_072] {
            let object = object((0..count).map(|index| format!("User::\"u{index}\"").into()));
            let entries = object.entry_slice().expect("entries");
            assert!(Table::with_slots(entries, 2, hash).is_none(), "{count}");
            assert!(Table::new(&object, hash).is_some(), "{count}");
        }
    }

    #[test]
    fn colliding_keys_and_thawed_objects_have_no_table() {
        let mut buckets = alloc::collections::BTreeMap::<u32, Vec<Value>>::new();
        let colliding = (0..).find_map(|index| {
            let key = format!("key{index}");
            let bucket = buckets.entry(hash(&key.as_str().into()) & 127).or_default();
            bucket.push(key.into());
            (bucket.len() > MAX_PROBES).then(|| core::mem::take(bucket))
        });
        let colliding = object(colliding.expect("keys").into_iter());
        assert!(Table::new(&colliding, hash).is_none());

        let thawed: Object = (0..20)
            .map(|index| (format!("{index}").into(), Value::Null))
            .collect();
        assert!(Table::new(&thawed, hash).is_none());
    }

    #[test]
    fn only_large_objects_on_paths_are_indexed() {
        let large = object((0..40).map(|index| format!("{index}").into())).into_value();
        let small = object((0..16).map(|index| format!("{index}").into())).into_value();
        let data: Object = [("large".into(), large), ("small".into(), small)]
            .into_iter()
            .collect();
        let data = data.into_value();
        let paths = [
            Vec::from(["large".into()]),
            Vec::from(["small".into()]),
            Vec::from(["missing".into()]),
            Vec::from(["large".into(), "1".into()]),
            Vec::new(),
        ];
        let built: Vec<bool> = build(&data, &paths, hash)
            .iter()
            .map(Option::is_some)
            .collect();
        assert_eq!(built, [true, false, false, false, false]);
        assert!(build(&Value::Undefined, &paths, hash)
            .iter()
            .all(Option::is_none));
    }
}
