// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Inputs prepared for the data and program of a VM (`bench-prepared-input`).
//!
//! When data or a program with decision plans is set, the VM makes equal
//! strings in its data and in the constants of the plans share one allocation.
//! [`RegoVM::prepare_input`] does the same for an input. While the VM runs on
//! such an input, two strings from any of these places are equal exactly if
//! they are the same allocation, so plans compare and look up strings without
//! reading their text, also when they differ.
//!
//! Nothing else changes: the rewritten values are equal to the original ones
//! and numbers keep their representation. Values too large or too deep to
//! rewrite stay as they are, and the VM then compares text as usual.

use crate::value::{Array, Object, Set, Value};
use crate::Rc;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::machine::RegoVM;

/// Most distinct strings in data and plans together.
const MAX_STRINGS: usize = 1 << 20;
/// Most values visited in one document, counting shared ones every time.
const MAX_VISITED: usize = 1 << 21;
/// Deepest nesting, which bounds the recursion.
const MAX_DEPTH: usize = 64;

/// An input for [`RegoVM::set_prepared_input`], made by
/// [`RegoVM::prepare_input`].
///
/// Results never depend on the preparation. It only has an effect in the VM
/// that made it, until that VM gets other data or another program; otherwise
/// this is an ordinary input.
#[derive(Clone, Debug)]
pub struct PreparedInput {
    value: Value,
    /// The [`Domain`] whose strings the value shares.
    domain: Option<Rc<()>>,
}

impl PreparedInput {
    /// The input, which is equal to the one that was prepared.
    pub const fn as_value(&self) -> &Value {
        &self.value
    }

    pub fn into_value(self) -> Value {
        self.value
    }
}

/// Distinct strings, each with the allocation that equal strings share.
#[derive(Clone, Debug, Default)]
pub struct Strings(BTreeSet<Rc<str>>);

/// A document exceeds one of the limits.
#[derive(Debug)]
pub struct TooLarge;

impl Strings {
    /// Returns the shared string equal to `text`, which may become it.
    pub fn share(&mut self, text: &Rc<str>) -> Result<Rc<str>, TooLarge> {
        if let Some(shared) = self.0.get(&**text) {
            return Ok(shared.clone());
        }
        if self.0.len() >= MAX_STRINGS {
            return Err(TooLarge);
        }
        self.0.insert(text.clone());
        Ok(text.clone())
    }

    /// Returns `value` with shared strings.
    pub fn share_all(&mut self, value: &Value) -> Result<Value, TooLarge> {
        rewrite(value, &mut |text| self.share(text))
    }
}

/// Returns the string to use instead of an equal one.
type Replace<'r> = dyn FnMut(&Rc<str>) -> Result<Rc<str>, TooLarge> + 'r;

/// Replaces all strings in a value by equal ones.
fn rewrite(value: &Value, replace: &mut Replace<'_>) -> Result<Value, TooLarge> {
    let mut rewriter = Rewriter {
        replace,
        visits_left: MAX_VISITED,
    };
    Ok(rewriter
        .visit(value, MAX_DEPTH)?
        .unwrap_or_else(|| value.clone()))
}

struct Rewriter<'a, 'r> {
    replace: &'a mut Replace<'r>,
    visits_left: usize,
}

impl Rewriter<'_, '_> {
    /// Returns `None` if all strings are the right ones already.
    fn visit(&mut self, value: &Value, depth: usize) -> Result<Option<Value>, TooLarge> {
        self.visits_left = self.visits_left.checked_sub(1).ok_or(TooLarge)?;
        let inner = || depth.checked_sub(1).ok_or(TooLarge);
        Ok(match *value {
            Value::String(ref text) => {
                let shared = (self.replace)(text)?;
                (!Rc::ptr_eq(&shared, text)).then_some(Value::String(shared))
            }
            Value::Array(ref items) => self
                .visit_all(|| items.iter(), inner()?)?
                .map(|items| items.into_iter().collect::<Array>().into_value()),
            Value::Set(ref items) => self
                .visit_all(|| items.iter(), inner()?)?
                .map(|items| items.into_iter().collect::<Set>().into_value()),
            Value::Object(ref entries) => {
                let inner_depth = inner()?;
                let keys = self.visit_all(|| entries.keys(), inner_depth)?;
                let values = self.visit_all(|| entries.values(), inner_depth)?;
                if keys.is_none() && values.is_none() {
                    return Ok(None);
                }
                let keys = keys.unwrap_or_else(|| entries.keys().cloned().collect());
                let values = values.unwrap_or_else(|| entries.values().cloned().collect());
                Some(
                    keys.into_iter()
                        .zip(values)
                        .collect::<Object>()
                        .into_value(),
                )
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Undefined => None,
        })
    }

    fn visit_all<'v, I: Iterator<Item = &'v Value>>(
        &mut self,
        values: impl Fn() -> I,
        depth: usize,
    ) -> Result<Option<Vec<Value>>, TooLarge> {
        let mut rewritten: Option<Vec<Value>> = None;
        for (position, value) in values().enumerate() {
            let replaced = self.visit(value, depth)?;
            if replaced.is_some() && rewritten.is_none() {
                rewritten = Some(values().take(position).cloned().collect());
            }
            if let Some(ref mut rewritten) = rewritten {
                rewritten.push(replaced.unwrap_or_else(|| value.clone()));
            }
        }
        Ok(rewritten)
    }
}

/// The strings of the data and the decision plans of a VM.
#[derive(Debug)]
pub(super) struct Domain {
    /// Identifies the domain to the inputs prepared for it.
    token: Rc<()>,
    strings: Strings,
}

impl RegoVM {
    /// Makes equal strings in data and plans share their allocation.
    pub(super) fn share_data_strings(&mut self) {
        self.input_is_prepared = false;
        self.domain = None;
        if !self.derived_plans_current {
            return;
        }
        let derived = &self.program.derived;
        if derived.decision_plans.iter().all(Option::is_none) {
            return;
        }
        let Some(mut strings) = derived.plan_strings.clone() else {
            return;
        };
        if let Ok(data) = strings.share_all(&self.data) {
            self.data = data;
            self.domain = Some(Domain {
                token: Rc::new(()),
                strings,
            });
        }
    }

    /// Prepares an input for repeated or latency-sensitive evaluation with
    /// [`RegoVM::set_prepared_input`]. Call this after setting data and program.
    ///
    /// This costs more than it saves in a single evaluation.
    pub fn prepare_input(&self, input: Value) -> PreparedInput {
        let prepared = self.domain.as_ref().and_then(|domain| {
            // Equal strings that occur only in the input must be shared too.
            let mut own = Strings::default();
            let value = rewrite(&input, &mut |text| {
                let shared = domain.strings.0.get(&**text);
                shared.map_or_else(|| own.share(text), |shared| Ok(shared.clone()))
            });
            Some((value.ok()?, domain.token.clone()))
        });
        match prepared {
            Some((value, token)) => PreparedInput {
                value,
                domain: Some(token),
            },
            None => PreparedInput {
                value: input,
                domain: None,
            },
        }
    }

    /// Sets the global input object like [`RegoVM::set_input`].
    pub fn set_prepared_input(&mut self, input: &PreparedInput) {
        self.set_input(input.value.clone());
        self.input_is_prepared = match (&input.domain, &self.domain) {
            (&Some(ref token), &Some(ref domain)) => Rc::ptr_eq(token, &domain.token),
            _ => false,
        };
    }
}
