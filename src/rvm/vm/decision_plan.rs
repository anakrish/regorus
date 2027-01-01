// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in load-time decision plans for rules and functions (`bench-fold-inline`).
//!
//! A rule qualifies when its definitions, and transitively those of every rule
//! and function it calls, are straight-line code made of literals, `input` and
//! `data` lookups, comparisons, membership tests, negation and guards. Such
//! code has no observable effect besides its result. It is decoded into a
//! graph of pure terms in which equal expressions are the same term:
//!
//! - Rules and functions are inlined; each call becomes a [`Node`] that keeps
//!   the original definition order, conflict, `else` and default semantics.
//! - Rules with a constant value and operations on constants are folded.
//! - The branches and `Any` loops over constants that rule grouping emits
//!   become [`Op::Either`], [`Op::AnyKey`] or, for a few rows, one definition
//!   per row.
//! - A term used more than once is computed on first use and remembered for
//!   the rest of the evaluation, including when it is undefined.
//! - An entry point that only calls a rule with a plan skips the setup that
//!   instructions need.
//! - Computed keys in large objects at constant `data` paths are found with
//!   the hash tables of [`super::data_index`].
//! - On an input prepared for the VM's data, strings are compared by address (see
//!   `prepared_input`).
//! - Definitions of a node that require one `input` path to be one of a few
//!   strings are indexed on that path. Guards the index answers are dropped.
//! - Cheap guards of a rule body are tested first. This is not observable: an
//!   error in the body of a rule or function only fails that body.
//! - Definitions that all give the same constant run until the first success.
//! - A call that is only tested and whose definitions have one guard each is
//!   replaced by these guards.
//!
//! Evaluation borrows from `input`, `data` and the plan and does not touch the
//! VM until it has a result. Whenever it cannot finish (instruction limit) or
//! a precondition does not hold (see `run_decision_plan`), the VM runs the
//! original instructions from an unchanged state, so errors are always raised
//! by the original instructions.
//!
//! Results are the same as without plans, and errors are of the same kind,
//! except near the instruction limit: plans charge fewer instructions, so an
//! execution that would exceed the limit can get further. It then succeeds,
//! exceeds the limit at a later instruction, or fails with a later error. That
//! outcome is the one the original instructions have with a higher limit.
//!
//! A plan may skip calls whose result does not matter. The original would have
//! cached those results, and a later call at a greater depth would not have
//! run the rule again. Plans are therefore used only if no chain of calls in
//! the whole program can reach the call depth limit.
//!
//! Evaluation charges one instruction per entered definition and per entered
//! `else` body, which the original instructions always exceed. Calls that are
//! only tested and reduce to their guards are not charged.

use crate::rvm::instructions::{
    FunctionCallParams, GuardMode, Instruction, LiteralOrRegister, LoopMode, LoopStartParams,
};
use crate::rvm::program::{Program, RuleInfo, RuleType};
use crate::value::{compare_unchecked, Value};
use crate::Rc;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::mem;

use super::data_index::Table;
use super::execution_model::ExecutionState;
use super::machine::RegoVM;
use super::rules::MAX_SUPPORTED_NATIVE_RULE_DEPTH;

type TermId = u32;

/// `Term::slot` of terms that are not remembered.
const NO_SLOT: u32 = u32::MAX;
/// Instructions and loop rows decoded for all plans of a program, counting
/// every inlined copy.
const MAX_DECODED_INSTRUCTIONS: usize = 262_144;
/// Deepest nesting of terms, which bounds the recursion of the evaluator.
const MAX_TERM_DEPTH: usize = 96;
/// Longest chain of calls in programs with plans. Bounds the recursion of the
/// builder; the VM's own limit is not higher.
const MAX_CALL_CHAIN: usize = 17;
/// Largest set of strings tracked for one `input` path of one definition.
const MAX_KEYS_PER_DEFINITION: usize = 256;
/// Smallest number of definitions for which an index is built.
const MIN_INDEXED_DEFINITIONS: usize = 2;
/// Most rows of a loop that are turned into definitions.
const MAX_UNROLLED_ROWS: usize = 32;
/// Deepest nesting of branches and loops in one body.
const MAX_NESTING: usize = 8;
/// Symbol tables up to this size are scanned; larger ones use binary search.
const MAX_SCANNED_SYMBOLS: usize = 16;
/// Arguments a `FunctionCall` instruction can pass.
const MAX_ARGUMENTS: usize = 8;
/// Estimated cost of every term that contains a call.
const CALL_COST: u32 = 1 << 16;
/// Deepest search for an argument in a term.
const MAX_ARGUMENT_DEPTH: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Comparison {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Comparison {
    /// Whether the comparison raises an error for values of different types
    /// when builtin errors are strict.
    const fn is_ordering(self) -> bool {
        !matches!(self, Self::Eq | Self::Ne)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Op {
    /// Index into `Plan::constants`.
    Constant(u32),
    Input,
    Data,
    /// Argument of the planned function itself.
    Argument(u8),
    Index {
        container: TermId,
        key: TermId,
    },
    /// `Index` at a constant path in `data`. Only in finished plans.
    DataIndex {
        key: TermId,
        /// Index into `RegoVM::data_roots` and `RegoVM::data_tables`.
        table: u16,
    },
    /// `Index` of `input` with a constant key, by index into
    /// `Plan::constants`. Only in finished plans.
    Field(u32),
    Compare {
        comparison: Comparison,
        left: TermId,
        right: TermId,
    },
    /// Equality or inequality with a constant string, by index into
    /// `Plan::constants`. Only in finished plans.
    IsText {
        value: TermId,
        text: u32,
        expected: bool,
    },
    Contains {
        collection: TermId,
        value: TermId,
    },
    Not(TermId),
    /// Whether `first` is `true` or `second` passes as a condition.
    Either {
        first: TermId,
        second: TermId,
    },
    /// Whether `container[key]` passes as a condition for an element `key` of
    /// the constant set `keys`.
    AnyKey {
        container: TermId,
        keys: TermId,
    },
    /// Index into `Plan::nodes`.
    Call(u32),
}

#[derive(Clone, Copy, Debug)]
struct Term {
    op: Op,
    slot: u32,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Guard(TermId, GuardMode),
    /// Evaluates a term whose error must fail this body even if the value is
    /// never needed.
    Check(TermId),
}

impl Step {
    const fn term(self) -> TermId {
        match self {
            Self::Guard(term, _) | Self::Check(term) => term,
        }
    }
}

#[derive(Debug)]
struct Body {
    steps: Vec<Step>,
    value: TermId,
}

/// Bodies after the first are `else` bodies.
#[derive(Debug)]
struct Definition {
    /// Checks of the parameter patterns. If one fails, no body runs.
    parameters: Vec<Step>,
    bodies: Vec<Body>,
}

impl Definition {
    /// Terms the definition depends on directly.
    fn terms(&self) -> impl Iterator<Item = TermId> + '_ {
        let in_bodies = self.bodies.iter().flat_map(|body| {
            let tested = body.steps.iter().map(|step| step.term());
            tested.chain([body.value])
        });
        let in_parameters = self.parameters.iter().map(|step| step.term());
        in_parameters.chain(in_bodies)
    }
}

/// One inlined rule, or one function with its arguments substituted.
#[derive(Debug)]
struct Node {
    /// Rule index for the rule cache; `None` for functions.
    rule: Option<u16>,
    /// Arguments that could be undefined, which makes the call undefined.
    arguments: Vec<TermId>,
    definitions: Vec<Definition>,
    index: Option<Index>,
    /// Constant term for the default value.
    default: Option<TermId>,
    early_exit: bool,
    /// Part of the calling body (a loop): an error fails that body too.
    inline: bool,
}

/// Selects definitions by the string at an `input` path.
#[derive(Debug)]
struct Index {
    key: TermId,
    /// Index into `Plan::tables`.
    table: u32,
    /// Ordinals of definitions per symbol, both ascending.
    buckets: Vec<(u32, Box<[u32]>)>,
    /// Ordinals of the other definitions, ascending.
    always: Box<[u32]>,
}

/// Strings with their symbols, sorted by [`table_order`].
type SymbolTable = Vec<(Rc<str>, u32)>;

/// Addresses of the same strings with their symbols, sorted.
#[cfg(feature = "bench-prepared-input")]
type AddressTable = Vec<(usize, u32)>;

fn table_order(a: &str, b: &str) -> core::cmp::Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

#[derive(Debug)]
pub struct Plan {
    terms: Vec<Term>,
    constants: Vec<Value>,
    nodes: Vec<Node>,
    tables: Vec<SymbolTable>,
    /// As `tables`; empty if equal strings in plans can be different allocations.
    #[cfg(feature = "bench-prepared-input")]
    address_tables: Vec<AddressTable>,
    root: TermId,
    /// Number of remembered terms.
    slots: usize,
    /// Rules other than the root whose results go to the rule cache.
    cached_rules: Vec<(u32, u16)>,
    /// Longest chain of calls in the whole program.
    call_chain: usize,
    argument_count: Option<usize>,
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// Evaluation stopped: an error was raised or, if `Session::fallback` is set,
/// the original instructions must run. Has no size, so that the results of the
/// evaluator fit in a register.
struct Stopped;

type Evaluated<T> = Result<T, Stopped>;

/// `SHARED`: equal strings are always the same allocation (see
/// `prepared_input`). A parameter, so that other inputs do not pay for it.
struct Session<'a, 's, const SHARED: bool> {
    plan: &'a Plan,
    input: &'a Value,
    data: &'a Value,
    data_tables: &'a [Option<Table>],
    /// Values at the same paths as the tables.
    data_roots: &'a [Value],
    /// Tables by address. Only used if `SHARED`.
    #[cfg(feature = "bench-prepared-input")]
    address_tables: &'a [Option<Table>],
    arguments: [&'a Value; MAX_ARGUMENTS],
    rule_cache: &'a [(bool, Value)],
    strict: bool,
    slots: &'s mut [Option<&'a Value>],
    /// Last symbol lookup: table and symbol.
    symbol: Option<(u32, Option<u32>)>,
    charged: usize,
    budget: usize,
    fallback: bool,
}

const fn boolean(value: bool) -> &'static Value {
    if value {
        &Value::Bool(true)
    } else {
        &Value::Bool(false)
    }
}

const fn guard_passes(value: &Value, mode: GuardMode) -> bool {
    match mode {
        GuardMode::Condition => !matches!(*value, Value::Bool(false) | Value::Undefined),
        GuardMode::Not => matches!(*value, Value::Bool(false) | Value::Undefined),
        GuardMode::NotUndefined => !matches!(*value, Value::Undefined),
    }
}

/// The comparison, lookups and membership tests for strings that are equal only
/// if they are the same allocation.
#[cfg(feature = "bench-prepared-input")]
mod shared {
    use super::{as_text, guard_passes, GuardMode};
    use crate::{Rc, Value};

    /// Larger sets and objects are searched in order.
    const MAX_SCANNED: usize = 16;

    pub fn is(value: &Value, text: &Rc<str>) -> bool {
        as_text(value).is_some_and(|other| Rc::ptr_eq(other, text))
    }

    pub fn contains(collection: &Value, value: &Value) -> bool {
        let Some(text) = as_text(value) else {
            return super::contains(collection, value);
        };
        match *collection {
            Value::Set(ref items) if items.len() <= MAX_SCANNED => {
                items.iter().any(|item| is(item, text))
            }
            Value::Array(ref items) => items.iter().any(|item| is(item, text)),
            _ => super::contains(collection, value),
        }
    }

    pub fn lookup<'a>(container: &'a Value, key: &Value) -> &'a Value {
        if let (&Value::Object(ref object), Some(text)) = (container, as_text(key)) {
            if let Some(entries) = object.entry_slice() {
                if entries.len() <= MAX_SCANNED {
                    return entries
                        .iter()
                        .find(|entry| is(&entry.0, text))
                        .map_or(&Value::Undefined, |entry| &entry.1);
                }
            }
        }
        super::lookup(container, key)
    }

    pub fn any_key(container: &Value, keys: &Value) -> bool {
        match (container, keys) {
            (&Value::Object(ref entries), &Value::Set(ref all)) if entries.len() < all.len() => {
                entries.iter().any(|(key, value)| {
                    guard_passes(value, GuardMode::Condition) && contains(keys, key)
                })
            }
            (&Value::Object(_), &Value::Set(ref keys)) => keys
                .iter()
                .any(|key| guard_passes(lookup(container, key), GuardMode::Condition)),
            _ => super::any_key(container, keys),
        }
    }
}

fn contains(collection: &Value, value: &Value) -> bool {
    match *collection {
        Value::Set(ref items) => items.contains(value),
        Value::Array(ref items) => items.contains(value),
        Value::Object(ref items) => items.values().any(|item| item == value),
        _ => false,
    }
}

fn lookup<'a>(container: &'a Value, key: &Value) -> &'a Value {
    match *container {
        Value::Object(ref entries) => as_text(key)
            .map_or_else(|| entries.get(key), |text| entries.get_text(key, text))
            .unwrap_or(&Value::Undefined),
        _ => &container[key],
    }
}

fn any_key(container: &Value, keys: &Value) -> bool {
    let passes = |value: &Value| guard_passes(value, GuardMode::Condition);
    match (container, keys) {
        (&Value::Undefined, _) => false,
        (&Value::Object(ref entries), &Value::Set(ref keys)) if entries.len() < keys.len() => {
            entries
                .iter()
                .any(|(key, value)| passes(value) && keys.contains(key))
        }
        (_, &Value::Set(ref keys)) => keys.iter().any(|key| passes(lookup(container, key))),
        _ => false,
    }
}

const fn is_undefined(value: &Value) -> bool {
    matches!(*value, Value::Undefined)
}

fn at<T>(items: &[T], index: u32) -> Option<&T> {
    items.get(usize::try_from(index).ok()?)
}

impl<'a, const SHARED: bool> Session<'a, '_, SHARED> {
    #[cold]
    const fn fall_back(&mut self) -> Stopped {
        self.fallback = true;
        Stopped
    }

    fn constant(&mut self, index: u32) -> Evaluated<&'a Value> {
        at(&self.plan.constants, index).ok_or_else(|| self.fall_back())
    }

    /// Inlined, so that constants and known values do not pay for a call.
    #[inline(always)]
    fn value(&mut self, id: TermId) -> Evaluated<&'a Value> {
        let Some(term) = at(&self.plan.terms, id) else {
            return Err(self.fall_back());
        };
        if let Op::Constant(index) = term.op {
            return self.constant(index);
        }
        if let Some(&Some(value)) = at(self.slots, term.slot) {
            return Ok(value);
        }
        self.evaluate(term)
    }

    #[inline(never)]
    fn evaluate(&mut self, term: &Term) -> Evaluated<&'a Value> {
        let Term { op, slot } = *term;
        if slot == NO_SLOT {
            return self.compute(op);
        }
        let value = self.compute(op)?;
        let known = usize::try_from(slot)
            .ok()
            .and_then(|slot| self.slots.get_mut(slot));
        let Some(known) = known else {
            return Err(self.fall_back());
        };
        *known = Some(value);
        Ok(value)
    }

    fn lookup(container: &'a Value, key: &Value) -> &'a Value {
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            return shared::lookup(container, key);
        }
        lookup(container, key)
    }

    fn lookup_data(&self, container: &'a Value, key: &Value, table: u16) -> &'a Value {
        let (&Value::Object(ref object), &Value::String(ref text)) = (container, key) else {
            return lookup(container, key);
        };
        let table = usize::from(table);
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            if let Some(&Some(ref table)) = self.address_tables.get(table) {
                return table.get_shared(object, text).unwrap_or(&Value::Undefined);
            }
        }
        match self.data_tables.get(table) {
            Some(&Some(ref table)) => table.get(object, text).unwrap_or(&Value::Undefined),
            _ => Self::lookup(container, key),
        }
    }

    /// Looks up an undefined key. Plans assume that there is nothing under it;
    /// only objects made by the host can have one.
    #[cold]
    #[inline(never)]
    fn lookup_undefined(&mut self, container: &Value) -> Evaluated<&'a Value> {
        if is_undefined(lookup(container, &Value::Undefined)) {
            Ok(&Value::Undefined)
        } else {
            Err(self.fall_back())
        }
    }

    fn same_text(value: &Value, text: &Value) -> bool {
        let (Some(value), Some(text)) = (as_text(value), as_text(text)) else {
            return false;
        };
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            return Rc::ptr_eq(value, text);
        }
        crate::value::same_text(value, text)
    }

    fn contains(collection: &Value, value: &Value) -> bool {
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            return shared::contains(collection, value);
        }
        contains(collection, value)
    }

    fn any_key(container: &Value, keys: &Value) -> bool {
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            return shared::any_key(container, keys);
        }
        any_key(container, keys)
    }

    fn symbol_of(&self, text: &Rc<str>, table: u32) -> Option<u32> {
        #[cfg(feature = "bench-prepared-input")]
        if SHARED {
            if let Some(table) = at(&self.plan.address_tables, table) {
                let address = address_of(text);
                let found = match table.len() {
                    0..=8 => table.iter().find(|entry| entry.0 == address),
                    _ => table
                        .binary_search_by_key(&address, |entry| entry.0)
                        .ok()
                        .and_then(|position| table.get(position)),
                };
                return found.map(|entry| entry.1);
            }
        }
        let table = at(&self.plan.tables, table)?;
        if table.len() <= MAX_SCANNED_SYMBOLS {
            return table
                .iter()
                .find(|entry| crate::value::same_text(&entry.0, text))
                .map(|entry| entry.1);
        }
        let position = table
            .binary_search_by(|entry| table_order(&entry.0, text))
            .ok()?;
        table.get(position).map(|entry| entry.1)
    }

    #[inline(always)]
    fn compute(&mut self, op: Op) -> Evaluated<&'a Value> {
        Ok(match op {
            Op::Constant(index) => return self.constant(index),
            Op::Input => self.input,
            Op::Data => self.data,
            Op::Argument(index) => match self.arguments.get(usize::from(index)) {
                Some(&argument) => argument,
                None => return Err(self.fall_back()),
            },
            Op::Field(key) => {
                let key = self.constant(key)?;
                Self::lookup(self.input, key)
            }
            Op::IsText {
                value,
                text,
                expected,
            } => {
                let value = self.value(value)?;
                if is_undefined(value) {
                    return Ok(&Value::Undefined);
                }
                let text = self.constant(text)?;
                boolean(Self::same_text(value, text) == expected)
            }
            Op::Index { container, key } => {
                let container = self.value(container)?;
                if is_undefined(container) {
                    return Ok(&Value::Undefined);
                }
                let key = self.value(key)?;
                if is_undefined(key) {
                    return self.lookup_undefined(container);
                }
                Self::lookup(container, key)
            }
            Op::DataIndex { key, table } => {
                let Some(container) = self.data_roots.get(usize::from(table)) else {
                    return Err(self.fall_back());
                };
                if is_undefined(container) {
                    return Ok(&Value::Undefined);
                }
                let key = self.value(key)?;
                if is_undefined(key) {
                    return self.lookup_undefined(container);
                }
                self.lookup_data(container, key, table)
            }
            Op::Compare {
                comparison,
                left,
                right,
            } => return self.compare(comparison, left, right),
            Op::Contains { collection, value } => {
                let collection = self.value(collection)?;
                if is_undefined(collection) {
                    return Ok(&Value::Undefined);
                }
                let value = self.value(value)?;
                if is_undefined(value) {
                    return Ok(&Value::Undefined);
                }
                boolean(Self::contains(collection, value))
            }
            Op::Not(operand) => boolean(guard_passes(self.value(operand)?, GuardMode::Not)),
            Op::Either { first, second } => boolean(
                matches!(*self.value(first)?, Value::Bool(true))
                    || guard_passes(self.value(second)?, GuardMode::Condition),
            ),
            Op::AnyKey { container, keys } => {
                let container = self.value(container)?;
                let keys = self.value(keys)?;
                boolean(Self::any_key(container, keys))
            }
            Op::Call(node) => {
                let Some(node) = at(&self.plan.nodes, node) else {
                    return Err(self.fall_back());
                };
                return self.call(node);
            }
        })
    }

    #[inline(never)]
    fn compare(
        &mut self,
        comparison: Comparison,
        left: TermId,
        right: TermId,
    ) -> Evaluated<&'a Value> {
        let left = self.value(left)?;
        if is_undefined(left) {
            return Ok(&Value::Undefined);
        }
        let right = self.value(right)?;
        if is_undefined(right) {
            return Ok(&Value::Undefined);
        }
        if self.strict
            && comparison.is_ordering()
            && mem::discriminant(left) != mem::discriminant(right)
        {
            return Err(Stopped);
        }
        #[cfg(feature = "bench-prepared-input")]
        if SHARED && !comparison.is_ordering() {
            if let (Some(left), Some(right)) = (as_text(left), as_text(right)) {
                let is_equal = Rc::ptr_eq(left, right);
                return Ok(boolean(is_equal == (comparison == Comparison::Eq)));
            }
        }
        if !comparison.is_ordering() {
            if let (Some(left), Some(right)) = (as_text(left), as_text(right)) {
                let is_equal = crate::value::same_text(left, right);
                return Ok(boolean(is_equal == (comparison == Comparison::Eq)));
            }
        }
        let order = compare_unchecked(left, right, !comparison.is_ordering());
        Ok(boolean(match comparison {
            Comparison::Eq => order.is_eq(),
            Comparison::Ne => order.is_ne(),
            Comparison::Lt => order.is_lt(),
            Comparison::Le => order.is_le(),
            Comparison::Gt => order.is_gt(),
            Comparison::Ge => order.is_ge(),
        }))
    }

    #[inline(never)]
    fn call(&mut self, node: &'a Node) -> Evaluated<&'a Value> {
        if let Some(rule) = node.rule {
            if let Some(&(true, ref value)) = self.rule_cache.get(usize::from(rule)) {
                return Ok(value);
            }
        }
        for &argument in &node.arguments {
            if is_undefined(self.value(argument)?) {
                return Ok(&Value::Undefined);
            }
        }

        let result = match node.index {
            Some(ref index) => {
                let order = self.definition_order(index)?;
                let definitions = &node.definitions;
                self.definitions(node, order.filter_map(|ordinal| at(definitions, ordinal)))?
            }
            None => self.definitions(node, node.definitions.iter())?,
        };
        match (result, node.default) {
            (Some(value), _) => Ok(value),
            (None, Some(default)) => self.value(default),
            (None, None) => Ok(&Value::Undefined),
        }
    }

    /// Returns the value of the definitions, or `None` if none succeeds.
    #[inline]
    fn definitions(
        &mut self,
        node: &Node,
        definitions: impl Iterator<Item = &'a Definition>,
    ) -> Evaluated<Option<&'a Value>> {
        let mut result: Option<&'a Value> = None;
        for definition in definitions {
            let Some(value) = self.definition(definition, node.inline)? else {
                continue;
            };
            if node.early_exit {
                return Ok(Some(value));
            }
            match result {
                None => result = Some(value),
                // Conflicting values are undefined, without the default.
                Some(first) if first != value => return Ok(Some(&Value::Undefined)),
                Some(_) => {}
            }
        }
        Ok(result)
    }

    fn definition_order(&mut self, index: &'a Index) -> Evaluated<Order<'a>> {
        let symbol = match self.symbol {
            Some((table, symbol)) if table == index.table => symbol,
            _ => {
                let symbol = match *self.value(index.key)? {
                    Value::String(ref text) => self.symbol_of(text, index.table),
                    _ => None,
                };
                self.symbol = Some((index.table, symbol));
                symbol
            }
        };
        let keyed = symbol
            .and_then(|symbol| {
                let position = index
                    .buckets
                    .binary_search_by_key(&symbol, |bucket| bucket.0)
                    .ok()?;
                index.buckets.get(position)
            })
            .map_or(&[][..], |bucket| &bucket.1);
        Ok(Order {
            keyed,
            always: &index.always,
        })
    }

    /// Returns the value of the first body that succeeds.
    fn definition(
        &mut self,
        definition: &'a Definition,
        inline: bool,
    ) -> Evaluated<Option<&'a Value>> {
        self.charge()?;
        match self.steps(&definition.parameters) {
            Ok(true) => {}
            Err(Stopped) if inline || self.fallback => return Err(Stopped),
            Ok(false) | Err(Stopped) => return Ok(None),
        }
        for (position, body) in definition.bodies.iter().enumerate() {
            if position > 0 {
                self.charge()?;
            }
            match self.body(body) {
                Ok(value) if !is_undefined(value) => return Ok(Some(value)),
                Err(Stopped) if inline || self.fallback => return Err(Stopped),
                Ok(_) | Err(Stopped) => {}
            }
        }
        Ok(None)
    }

    const fn charge(&mut self) -> Evaluated<()> {
        self.charged = self.charged.saturating_add(1);
        if self.charged > self.budget {
            return Err(self.fall_back());
        }
        Ok(())
    }

    /// Returns undefined if the body fails.
    fn body(&mut self, body: &'a Body) -> Evaluated<&'a Value> {
        if self.steps(&body.steps)? {
            self.value(body.value)
        } else {
            Ok(&Value::Undefined)
        }
    }

    /// Returns whether all guards pass.
    #[inline]
    fn steps(&mut self, steps: &[Step]) -> Evaluated<bool> {
        for step in steps {
            match *step {
                Step::Guard(term, mode) => {
                    if !guard_passes(self.value(term)?, mode) {
                        return Ok(false);
                    }
                }
                Step::Check(term) => {
                    self.value(term)?;
                }
            }
        }
        Ok(true)
    }
}

/// Definitions that an index selects, in original order.
struct Order<'a> {
    keyed: &'a [u32],
    always: &'a [u32],
}

impl Iterator for Order<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let take_keyed = match (self.keyed.first(), self.always.first()) {
            (Some(k), Some(a)) => k < a,
            (k, _) => k.is_some(),
        };
        let list = if take_keyed {
            &mut self.keyed
        } else {
            &mut self.always
        };
        let (&first, rest) = list.split_first()?;
        *list = rest;
        Some(first)
    }
}

fn store_flag(target: &mut Value, flag: bool) {
    match *target {
        Value::Bool(ref mut old) => *old = flag,
        _ => *target = Value::Bool(flag),
    }
}

/// The execution state after a planned entry point.
fn planned_state(completes: bool, value: &Value) -> ExecutionState {
    if completes {
        ExecutionState::Completed {
            result: value.clone(),
        }
    } else {
        ExecutionState::Ready
    }
}

pub(super) enum PlannedEntry {
    Finished(Value),
    Ineligible,
    Declined,
}

impl RegoVM {
    #[inline]
    fn planned_entry_dispatch(&mut self, pc: usize) -> Option<(usize, usize, usize)> {
        let return_pc = pc.checked_add(1)?;
        let (dest, rule) = match (
            self.program.instructions.get(pc)?,
            self.program.instructions.get(return_pc)?,
        ) {
            (&Instruction::CallRule { dest, rule_index }, &Instruction::Return { value })
                if dest == value =>
            {
                (usize::from(dest), usize::from(rule_index))
            }
            _ => return None,
        };
        self.program.derived.decision_plans.get(rule)?.as_ref()?;
        if !self.skipped_work_unobservable()
            || self.program_tree_error.is_some()
            || self.max_native_rule_call_depth > MAX_SUPPORTED_NATIVE_RULE_DEPTH
            || dest >= self.base_register_count
            || self.effective_execution_timer_config().is_some()
        {
            return None;
        }

        Some((return_pc, dest, rule))
    }

    /// Executes an entry point that only calls a rule with a decision plan.
    /// `completes` controls whether success publishes a completed state.
    #[inline(always)]
    pub(super) fn run_planned_entry_point(&mut self, pc: usize, completes: bool) -> PlannedEntry {
        let Some((return_pc, dest, rule)) = self.planned_entry_dispatch(pc) else {
            return PlannedEntry::Ineligible;
        };
        if self.planned_register != Some(dest) {
            self.release_previous_execution_state();
            self.reset_execution_timer_state();
            self.start_planned_execution();
        }
        #[cfg(feature = "explanations")]
        self.explain_reset_identity();
        self.executed_instructions = 1;
        let Some(plan) = self
            .program
            .derived
            .decision_plans
            .get(rule)
            .and_then(Option::as_ref)
        else {
            return PlannedEntry::Declined;
        };
        if plan.argument_count.is_some() || plan.call_chain > self.max_native_rule_call_depth {
            return PlannedEntry::Declined;
        }
        let Some((value, charged)) = self.evaluate_plan(plan, None, None) else {
            return PlannedEntry::Declined;
        };
        // Booleans are stored in place and returned without a move: reading
        // back a value just after its parts were written stalls.
        let value = match *value {
            Value::Bool(flag) => Ok(flag),
            ref other => Err(other.clone()),
        };
        let executed = charged.saturating_add(1);
        if executed >= self.max_instructions {
            return PlannedEntry::Declined;
        }
        let Some(register) = self.registers.get_mut(dest) else {
            return PlannedEntry::Declined;
        };
        self.executed_instructions = executed.saturating_add(1);
        self.pc = return_pc;
        self.planned_register = Some(dest);
        match value {
            Ok(flag) => {
                store_flag(register, flag);
                match self.execution_state {
                    ExecutionState::Completed { ref mut result } if completes => {
                        store_flag(result, flag);
                    }
                    ExecutionState::Ready if !completes => {}
                    _ => self.execution_state = planned_state(completes, &Value::Bool(flag)),
                }
                PlannedEntry::Finished(Value::Bool(flag))
            }
            Err(value) => {
                *register = value.clone();
                self.execution_state = planned_state(completes, &value);
                PlannedEntry::Finished(value)
            }
        }
    }

    /// Evaluates the decision plan of a rule or function, if there is one and
    /// it applies. On `None` nothing has changed and the original instructions
    /// must run.
    pub(super) fn run_decision_plan(
        &mut self,
        rule_index: usize,
        call: Option<&FunctionCallParams>,
    ) -> Option<Value> {
        self.program
            .derived
            .decision_plans
            .get(rule_index)?
            .as_ref()?;
        let mut commits = mem::take(&mut self.decision_plan_results);
        commits.clear();
        let outcome = self.evaluate_decision_plan(rule_index, call, &mut commits);
        if let Some((_, charged)) = outcome {
            self.executed_instructions = self.executed_instructions.saturating_add(charged);
            for (rule, value) in commits.drain(..) {
                if let Some(entry) = self.rule_cache.get_mut(usize::from(rule)) {
                    *entry = (true, value);
                }
            }
        }
        self.decision_plan_results = commits;
        outcome.map(|(value, _)| value)
    }

    /// Returns the result and the number of instructions to charge, and
    /// collects the results of the rules evaluated on the way.
    fn evaluate_decision_plan(
        &self,
        rule_index: usize,
        call: Option<&FunctionCallParams>,
        commits: &mut Vec<(u16, Value)>,
    ) -> Option<(Value, usize)> {
        let plan = self
            .program
            .derived
            .decision_plans
            .get(rule_index)?
            .as_ref()?;
        // With suspendable frames below, this is a package read. Leave those
        // to the original instructions.
        if !self.skipped_work_unobservable()
            || !self.execution_stack.is_empty()
            || plan.argument_count != call.map(FunctionCallParams::arg_count)
            || plan.call_chain > self.max_native_rule_call_depth
        {
            return None;
        }
        self.evaluate_plan(plan, call, Some(commits))
            .map(|(value, charged)| (value.clone(), charged))
    }

    #[inline]
    fn evaluate_plan<'a>(
        &'a self,
        plan: &'a Plan,
        call: Option<&FunctionCallParams>,
        commits: Option<&mut Vec<(u16, Value)>>,
    ) -> Option<(&'a Value, usize)> {
        // Arguments and cached results can hold strings made at run time.
        #[cfg(feature = "bench-prepared-input")]
        if self.input_is_prepared && call.is_none() && self.rule_cache.is_empty() {
            return self.allocate_slots::<true>(plan, call, commits);
        }
        self.allocate_slots::<false>(plan, call, commits)
    }

    #[inline]
    fn allocate_slots<'a, const SHARED: bool>(
        &'a self,
        plan: &'a Plan,
        call: Option<&FunctionCallParams>,
        commits: Option<&mut Vec<(u16, Value)>>,
    ) -> Option<(&'a Value, usize)> {
        match plan.slots {
            0..=8 => self.run_session::<SHARED>(plan, call, &mut [None; 8], commits),
            9..=32 => self.run_session::<SHARED>(plan, call, &mut [None; 32], commits),
            33..=128 => self.run_session::<SHARED>(plan, call, &mut [None; 128], commits),
            count => self.run_session::<SHARED>(plan, call, &mut vec![None; count], commits),
        }
    }

    fn run_session<'a, const SHARED: bool>(
        &'a self,
        plan: &'a Plan,
        call: Option<&FunctionCallParams>,
        slots: &mut [Option<&'a Value>],
        commits: Option<&mut Vec<(u16, Value)>>,
    ) -> Option<(&'a Value, usize)> {
        let mut session = Session::<SHARED> {
            plan,
            input: &self.input,
            data: &self.data,
            data_tables: &self.data_tables,
            data_roots: &self.data_roots,
            #[cfg(feature = "bench-prepared-input")]
            address_tables: &self.address_tables,
            arguments: [&Value::Undefined; MAX_ARGUMENTS],
            rule_cache: &self.rule_cache,
            strict: self.strict_builtin_errors,
            slots,
            symbol: None,
            charged: 0,
            fallback: false,
            budget: self
                .max_instructions
                .saturating_sub(self.executed_instructions),
        };
        if let Some(call) = call {
            for (slot, &register) in session.arguments.iter_mut().zip(call.arg_registers()) {
                *slot = self.registers.get(usize::from(register))?;
            }
        }
        let value = session.value(plan.root).ok()?;
        if let Some(commits) = commits.filter(|_| !self.rule_cache.is_empty()) {
            for &(slot, rule) in &plan.cached_rules {
                if let Some(&Some(result)) = at(session.slots, slot) {
                    commits.push((rule, result.clone()));
                }
            }
        }
        Some((value, session.charged))
    }
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

/// Strings an `input` path must be one of for something to succeed.
#[derive(Clone)]
struct Constraint {
    keys: BTreeSet<Rc<str>>,
    /// Whether that is also sufficient.
    exact: bool,
}

type Constraints = BTreeMap<TermId, Constraint>;

#[derive(Clone, Copy)]
struct TermInfo {
    depth: usize,
    /// Whether the term is `input` or a constant path below it.
    input_path: bool,
    /// Whether computing the term can raise an error.
    fallible: bool,
}

struct Builder<'p> {
    program: &'p Program,
    decoded: &'p mut usize,
    terms: Vec<Op>,
    infos: Vec<TermInfo>,
    ids: BTreeMap<Op, TermId>,
    constants: Vec<Value>,
    literals: BTreeMap<u16, TermId>,
    nodes: Vec<Node>,
    /// What a node being truthy requires.
    summaries: Vec<Constraints>,
    /// Results of `any_guard`, which looks at all definitions of a function.
    guards: BTreeMap<TermId, Option<TermId>>,
    #[cfg(test)]
    guard_searches: usize,
    calls: BTreeMap<(u16, Option<Vec<TermId>>), TermId>,
    symbols: BTreeMap<TermId, (u32, BTreeMap<Rc<str>, u32>)>,
    undefined: TermId,
    truth: [TermId; 2],
}

fn index_of(length: usize) -> Option<u32> {
    u32::try_from(length).ok().filter(|&index| index != NO_SLOT)
}

const fn as_text(value: &Value) -> Option<&Rc<str>> {
    match *value {
        Value::String(ref text) => Some(text),
        _ => None,
    }
}

const fn is_plain_rule(info: &RuleInfo) -> bool {
    matches!(info.rule_type, RuleType::Complete)
}

impl<'p> Builder<'p> {
    fn new(program: &'p Program, decoded: &'p mut usize) -> Option<Self> {
        let mut builder = Self {
            program,
            decoded,
            terms: Vec::new(),
            infos: Vec::new(),
            ids: BTreeMap::new(),
            constants: Vec::new(),
            literals: BTreeMap::new(),
            nodes: Vec::new(),
            summaries: Vec::new(),
            guards: BTreeMap::new(),
            #[cfg(test)]
            guard_searches: 0,
            calls: BTreeMap::new(),
            symbols: BTreeMap::new(),
            undefined: 0,
            truth: [0, 0],
        };
        builder.undefined = builder.new_constant(Value::Undefined)?;
        builder.truth = [
            builder.new_constant(Value::Bool(false))?,
            builder.new_constant(Value::Bool(true))?,
        ];
        Some(builder)
    }

    const fn boolean(&self, value: bool) -> TermId {
        let [falsity, truth] = self.truth;
        if value {
            truth
        } else {
            falsity
        }
    }

    /// Undefined and booleans have one term each, which other code compares
    /// with. Other constants are not merged by value: equal numbers can differ
    /// in representation.
    fn constant(&mut self, value: Value) -> Option<TermId> {
        match value {
            Value::Undefined => Some(self.undefined),
            Value::Bool(value) => Some(self.boolean(value)),
            value => self.new_constant(value),
        }
    }

    fn new_constant(&mut self, value: Value) -> Option<TermId> {
        let index = index_of(self.constants.len())?;
        self.constants.push(value);
        self.term(Op::Constant(index))
    }

    fn literal(&mut self, index: u16) -> Option<TermId> {
        if let Some(&term) = self.literals.get(&index) {
            return Some(term);
        }
        let value = self.program.literals.get(usize::from(index))?.clone();
        let term = self.constant(value)?;
        self.literals.insert(index, term);
        Some(term)
    }

    fn constant_value(&self, term: TermId) -> Option<&Value> {
        match *at(&self.terms, term)? {
            Op::Constant(index) => at(&self.constants, index),
            _ => None,
        }
    }

    fn term(&mut self, op: Op) -> Option<TermId> {
        if let Some(&term) = self.ids.get(&op) {
            return Some(term);
        }
        let info = |term: TermId| at(&self.infos, term).copied();
        let mut fallible = false;
        let (depth, input_path) = match op {
            Op::Input => (0, true),
            Op::Constant(_) | Op::Data | Op::Argument(_) => (0, false),
            Op::Index { container, key } => {
                let (container, key_info) = (info(container)?, info(key)?);
                fallible = container.fallible || key_info.fallible;
                (
                    container.depth.max(key_info.depth),
                    container.input_path && self.constant_value(key).is_some(),
                )
            }
            Op::Compare {
                left: a, right: b, ..
            }
            | Op::Contains {
                collection: a,
                value: b,
            }
            | Op::Either {
                first: a,
                second: b,
            }
            | Op::AnyKey {
                container: a,
                keys: b,
            } => {
                let (a, b) = (info(a)?, info(b)?);
                fallible = a.fallible
                    || b.fallible
                    || matches!(op, Op::Compare { comparison, .. } if comparison.is_ordering());
                (a.depth.max(b.depth), false)
            }
            // Made by `specialize`, after which there are no new terms.
            Op::Field(_) | Op::IsText { .. } | Op::DataIndex { .. } => return None,
            Op::Not(operand) => {
                let operand = info(operand)?;
                fallible = operand.fallible;
                (operand.depth, false)
            }
            Op::Call(node) => {
                let node = at(&self.nodes, node)?;
                let mut depth = 0;
                for term in node.definitions.iter().flat_map(Definition::terms) {
                    let info = info(term)?;
                    depth = info.depth.max(depth);
                    fallible = fallible || (node.inline && info.fallible);
                }
                for &argument in &node.arguments {
                    let info = info(argument)?;
                    depth = info.depth.max(depth);
                    fallible = fallible || info.fallible;
                }
                (depth, false)
            }
        };
        let depth = depth.checked_add(1)?;
        if depth > MAX_TERM_DEPTH {
            return None;
        }
        let id = index_of(self.terms.len())?;
        self.terms.push(op);
        self.infos.push(TermInfo {
            depth,
            input_path,
            fallible,
        });
        self.ids.insert(op, id);
        Some(id)
    }

    fn index(&mut self, container: TermId, key: TermId) -> Option<TermId> {
        if container == self.undefined {
            return Some(self.undefined);
        }
        if let (Some(container), Some(key)) =
            (self.constant_value(container), self.constant_value(key))
        {
            let value = container[key].clone();
            return self.constant(value);
        }
        self.term(Op::Index { container, key })
    }

    fn compare(&mut self, comparison: Comparison, left: TermId, right: TermId) -> Option<TermId> {
        if left == self.undefined || right == self.undefined {
            return Some(self.undefined);
        }
        if comparison.is_ordering() {
            return self.term(Op::Compare {
                comparison,
                left,
                right,
            });
        }
        if let (Some(a), Some(b)) = (self.constant_value(left), self.constant_value(right)) {
            return Some(self.boolean((a == b) == (comparison == Comparison::Eq)));
        }
        // Equality is symmetric: use one term for both operand orders.
        self.term(Op::Compare {
            comparison,
            left: left.min(right),
            right: left.max(right),
        })
    }

    fn contains(&mut self, collection: TermId, value: TermId) -> Option<TermId> {
        if collection == self.undefined || value == self.undefined {
            return Some(self.undefined);
        }
        if let (Some(c), Some(v)) = (self.constant_value(collection), self.constant_value(value)) {
            return Some(self.boolean(contains(c, v)));
        }
        self.term(Op::Contains { collection, value })
    }

    fn not(&mut self, operand: TermId) -> Option<TermId> {
        if let Some(value) = self.constant_value(operand) {
            return Some(self.boolean(guard_passes(value, GuardMode::Not)));
        }
        self.term(Op::Not(operand))
    }

    fn either(&mut self, first: TermId, second: TermId) -> Option<TermId> {
        if first == self.boolean(true) {
            return Some(first);
        }
        self.term(Op::Either { first, second })
    }

    fn is_fallible(&self, term: TermId) -> bool {
        at(&self.infos, term).is_none_or(|info| info.fallible)
    }

    fn count_decoded(&mut self, count: usize) -> Option<()> {
        *self.decoded = self.decoded.checked_add(count)?;
        (*self.decoded <= MAX_DECODED_INSTRUCTIONS).then_some(())
    }

    /// Inlines a call, or returns the term of an equal earlier one.
    /// `arguments` is `None` for rules.
    fn call(&mut self, rule: u16, arguments: Option<Vec<TermId>>) -> Option<TermId> {
        if arguments
            .as_ref()
            .is_some_and(|arguments| arguments.contains(&self.undefined))
        {
            return Some(self.undefined);
        }
        let key = (rule, arguments);
        if let Some(&term) = self.calls.get(&key) {
            return Some(term);
        }
        let term = self.inline(rule, key.1.as_deref())?;
        self.calls.insert(key, term);
        Some(term)
    }

    fn inline(&mut self, rule: u16, arguments: Option<&[TermId]>) -> Option<TermId> {
        let program = self.program;
        let info = program.rule_infos.get(usize::from(rule))?;
        if !is_plain_rule(info) || info.function_info.is_some() != arguments.is_some() {
            return None;
        }
        let default = match info.default_literal_index {
            Some(index) => Some(self.literal(index)?),
            None => None,
        };

        let mut definitions = Vec::with_capacity(info.definitions.len());
        for (ordinal, entries) in info.definitions.iter().enumerate() {
            let block = info.destructuring_blocks.get(ordinal).copied().flatten();
            let Some((decoder, parameters)) = self.parameters(info, arguments, block)? else {
                continue;
            };
            let mut bodies = Vec::with_capacity(entries.len());
            for &entry in entries {
                bodies.extend(self.body(decoder.clone(), entry)?);
            }
            if !bodies.is_empty() {
                definitions.push(Definition { parameters, bodies });
            }
        }
        if info.definitions.is_empty() && arguments.is_some() {
            return None;
        }

        let arguments: Vec<TermId> = arguments
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|&argument| self.constant_value(argument).is_none())
            .collect();
        if arguments.is_empty() {
            let constant = match *definitions.as_slice() {
                [] => Some(default.unwrap_or(self.undefined)),
                [ref definition] if definition.parameters.is_empty() => {
                    match *definition.bodies.as_slice() {
                        [ref body] if body.steps.is_empty() => {
                            self.constant_value(body.value).map(|_| body.value)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if constant.is_some() {
                return constant;
            }
        }

        self.add_node(Node {
            rule: info.function_info.is_none().then_some(rule),
            arguments,
            definitions,
            index: None,
            default,
            early_exit: info.early_exit_on_first_success,
            inline: false,
        })
    }

    fn add_node(&mut self, mut node: Node) -> Option<TermId> {
        let constraints: Vec<Constraints> = node
            .definitions
            .iter()
            .map(|definition| self.definition_constraints(definition))
            .collect();
        let summary = self.summarize(&node, &constraints);
        self.index_definitions(&mut node, &constraints)?;

        let id = index_of(self.nodes.len())?;
        self.nodes.push(node);
        self.summaries.push(summary);
        self.term(Op::Call(id))
    }

    /// Decodes the parameter patterns of a definition. Returns the state in
    /// which each of its bodies starts and the checks, or `Some(None)` if the
    /// patterns never match.
    fn parameters(
        &mut self,
        info: &RuleInfo,
        arguments: Option<&[TermId]>,
        block: Option<u32>,
    ) -> Option<Option<(Decoder, Vec<Step>)>> {
        let mut registers: Vec<Option<TermId>> =
            vec![Some(self.undefined); usize::from(info.num_registers)];
        // Registers that keep their value from one body to the next: the
        // result, unreadable until `RuleInit` resets it, and the arguments,
        // which must not be written.
        let retained = match arguments {
            Some(arguments) => {
                *registers.first_mut()? = None;
                for (position, &argument) in arguments.iter().enumerate() {
                    *registers.get_mut(position.checked_add(1)?)? = Some(argument);
                }
                arguments.len()
            }
            None => 0,
        };
        let mut decoder = Decoder {
            registers,
            retained,
            result: info.result_reg,
            initialized: false,
            written: false,
            changed: vec![false; usize::from(info.num_registers)],
            nesting: 0,
            steps: Vec::new(),
        };
        let end = match block {
            Some(block) => self.block(&mut decoder, block, Region::Parameters)?,
            None => BlockEnd::Passed,
        };
        let steps = mem::take(&mut decoder.steps);
        Some(matches!(end, BlockEnd::Passed).then_some((decoder, steps)))
    }

    /// Decodes one body. Returns `Some(None)` if it never succeeds.
    fn body(&mut self, mut decoder: Decoder, entry: u32) -> Option<Option<Body>> {
        let end = self.block(&mut decoder, entry, Region::Body)?;
        let value = decoder.read(decoder.result);
        let body = match end {
            BlockEnd::Passed if value? != self.undefined => Some(Body {
                steps: decoder.steps,
                value: value?,
            }),
            _ => None,
        };
        Some(body)
    }

    fn block(&mut self, decoder: &mut Decoder, entry: u32, region: Region) -> Option<BlockEnd> {
        let program = self.program;
        let entry = usize::try_from(entry).ok()?;
        let is_parameter_block = matches!(region, Region::Parameters);
        let mut next = entry;
        loop {
            let pc = next;
            next = pc.checked_add(1)?;
            if matches!(region, Region::Nested { end } if pc == end) {
                return Some(BlockEnd::Passed);
            }
            let instruction = program.instructions.get(pc)?;
            self.count_decoded(1)?;
            if (pc == entry && matches!(region, Region::Body))
                != matches!(*instruction, Instruction::RuleInit { .. })
            {
                return None;
            }
            match *instruction {
                Instruction::RuleInit { result_reg, .. } => {
                    if result_reg != decoder.result {
                        return None;
                    }
                    decoder.initialized = true;
                    decoder.write(result_reg, self.undefined)?;
                    decoder.written = false;
                }
                Instruction::DestructuringSuccess {} => {
                    return is_parameter_block.then_some(BlockEnd::Passed);
                }
                Instruction::RuleReturn {} => {
                    return matches!(region, Region::Body).then_some(BlockEnd::Passed);
                }
                Instruction::Load { dest, literal_idx } => {
                    let term = self.literal(literal_idx)?;
                    decoder.write(dest, term)?;
                }
                Instruction::LoadTrue { dest } => decoder.write(dest, self.boolean(true))?,
                Instruction::LoadFalse { dest } => decoder.write(dest, self.boolean(false))?,
                Instruction::LoadBool { dest, value } => {
                    decoder.write(dest, self.boolean(value))?;
                }
                Instruction::LoadNull { dest } => {
                    let term = self.constant(Value::Null)?;
                    decoder.write(dest, term)?;
                }
                Instruction::LoadData { dest } => {
                    let term = self.term(Op::Data)?;
                    decoder.write(dest, term)?;
                }
                Instruction::LoadInput { dest } => {
                    let term = self.term(Op::Input)?;
                    decoder.write(dest, term)?;
                }
                Instruction::Move { dest, src } => {
                    let term = decoder.read(src)?;
                    decoder.write(dest, term)?;
                }
                Instruction::Index {
                    dest,
                    container,
                    key,
                } => {
                    let term = self.index(decoder.read(container)?, decoder.read(key)?)?;
                    decoder.write(dest, term)?;
                }
                Instruction::IndexLiteral {
                    dest,
                    container,
                    literal_idx,
                } => {
                    let key = self.literal(literal_idx)?;
                    let term = self.index(decoder.read(container)?, key)?;
                    decoder.write(dest, term)?;
                }
                Instruction::ChainedIndex { params_index } => {
                    let params = program
                        .instruction_data
                        .get_chained_index_params(params_index)?;
                    let mut term = decoder.read(params.root)?;
                    for component in &params.path_components {
                        let key = match *component {
                            LiteralOrRegister::Literal(index) => self.literal(index)?,
                            LiteralOrRegister::Register(register) => decoder.read(register)?,
                        };
                        term = self.index(term, key)?;
                    }
                    decoder.write(params.dest, term)?;
                }
                Instruction::SetCreate { params_index } => {
                    let params = program
                        .instruction_data
                        .get_set_create_params(params_index)?;
                    let mut elements = BTreeSet::new();
                    for &register in params.element_registers() {
                        elements.insert(self.constant_value(decoder.read(register)?)?.clone());
                    }
                    let term = if elements.contains(&Value::Undefined) {
                        self.undefined
                    } else {
                        self.constant(Value::from(elements))?
                    };
                    decoder.write(params.dest, term)?;
                }
                Instruction::Eq { dest, left, right } => {
                    self.comparison(decoder, Comparison::Eq, dest, left, right)?;
                }
                Instruction::Ne { dest, left, right } => {
                    self.comparison(decoder, Comparison::Ne, dest, left, right)?;
                }
                Instruction::Lt { dest, left, right } => {
                    self.comparison(decoder, Comparison::Lt, dest, left, right)?;
                }
                Instruction::Le { dest, left, right } => {
                    self.comparison(decoder, Comparison::Le, dest, left, right)?;
                }
                Instruction::Gt { dest, left, right } => {
                    self.comparison(decoder, Comparison::Gt, dest, left, right)?;
                }
                Instruction::Ge { dest, left, right } => {
                    self.comparison(decoder, Comparison::Ge, dest, left, right)?;
                }
                Instruction::Contains {
                    dest,
                    collection,
                    value,
                } => {
                    let term = self.contains(decoder.read(collection)?, decoder.read(value)?)?;
                    decoder.write(dest, term)?;
                }
                Instruction::Not { dest, operand } => {
                    let term = self.not(decoder.read(operand)?)?;
                    decoder.write(dest, term)?;
                }
                Instruction::AssertEq { left, right } => {
                    let term =
                        self.compare(Comparison::Eq, decoder.read(left)?, decoder.read(right)?)?;
                    if !self.guard(decoder, term, GuardMode::Condition)? {
                        return Some(BlockEnd::Dead);
                    }
                }
                Instruction::Guard { register, mode } => {
                    let term = decoder.read(register)?;
                    if !self.guard(decoder, term, mode)? {
                        return Some(BlockEnd::Dead);
                    }
                }
                Instruction::CallRule { dest, rule_index } => {
                    let term = self.call(rule_index, None)?;
                    decoder.write(dest, term)?;
                }
                Instruction::FunctionCall { params_index } => {
                    let params = program
                        .instruction_data
                        .get_function_call_params(params_index)?;
                    let arguments = params
                        .arg_registers()
                        .iter()
                        .map(|&register| decoder.read(register))
                        .collect::<Option<Vec<_>>>()?;
                    let term = self.call(params.func_rule_index, Some(arguments))?;
                    decoder.write(params.dest, term)?;
                }
                Instruction::AnyOfNext {
                    check,
                    result,
                    end_pc,
                } => {
                    // Skips the block up to `end_pc` if `check` is `true`.
                    let end = usize::from(end_pc).checked_add(1)?;
                    if check != result || end < next {
                        return None;
                    }
                    let first = decoder.read(check)?;
                    let second = self.branch(decoder, next, end)?;
                    let term = self.either(first, second)?;
                    if !self.guard(decoder, term, GuardMode::Condition)? {
                        return Some(BlockEnd::Dead);
                    }
                    next = end;
                }
                Instruction::LoopStart { params_index } => {
                    let params = program.instruction_data.get_loop_params(params_index)?;
                    let end = usize::from(params.loop_end);
                    let is_simple = params.mode == LoopMode::Any
                        && usize::from(params.body_start) == next
                        && end > next
                        && matches!(
                            *program.instructions.get(end.checked_sub(1)?)?,
                            Instruction::LoopNext { .. }
                        );
                    if !is_simple {
                        return None;
                    }
                    self.any_loop(decoder, params)?;
                    next = end;
                }
                _ => return None,
            }
        }
    }

    /// Decodes a block that only checks one condition and returns that
    /// condition. Registers the block writes are not readable afterwards.
    fn branch(&mut self, decoder: &mut Decoder, start: usize, end: usize) -> Option<TermId> {
        let mut inner = decoder.nested()?;
        let passed = self.nested_block(&mut inner, start, end)?;
        decoder.forget_writes(&inner)?;
        match (passed, inner.steps.as_slice()) {
            (false, _) => Some(self.boolean(false)),
            (true, &[]) => Some(self.boolean(true)),
            (true, &[Step::Guard(term, GuardMode::Condition)]) => Some(term),
            _ => None,
        }
    }

    /// Returns whether the block can pass.
    fn nested_block(&mut self, inner: &mut Decoder, start: usize, end: usize) -> Option<bool> {
        let region = Region::Nested { end };
        match self.block(inner, u32::try_from(start).ok()?, region)? {
            BlockEnd::Passed => Some(true),
            // An error before the failing guard would fail more than the block.
            BlockEnd::Dead => {
                let mut terms = inner.steps.iter().map(|step| step.term());
                (!terms.any(|term| self.is_fallible(term))).then_some(false)
            }
        }
    }

    /// Decodes an `Any` loop over a constant array.
    fn any_loop(&mut self, decoder: &mut Decoder, params: &LoopStartParams) -> Option<()> {
        let collection = decoder.read(params.collection)?;
        let Value::Array(ref rows) = *self.constant_value(collection)? else {
            return None;
        };
        let rows = rows.clone();
        self.count_decoded(rows.len())?;
        let start = usize::from(params.body_start);
        let end = usize::from(params.loop_end).checked_sub(1)?;

        if let Some((container, dest)) = self.key_probe(params, start, end) {
            let container = decoder.read(container)?;
            let keys: BTreeSet<Value> = rows.iter().cloned().collect();
            let keys = self.constant(Value::from(keys))?;
            let term = self.term(Op::AnyKey { container, keys })?;
            for register in [params.key_reg, params.value_reg, dest] {
                decoder.forget(register)?;
            }
            return decoder.write(params.result_reg, term);
        }

        if rows.len() > MAX_UNROLLED_ROWS {
            return None;
        }
        decoder.write(params.result_reg, self.boolean(false))?;
        let mut definitions = Vec::with_capacity(rows.len());
        for (position, row) in rows.iter().enumerate() {
            let mut inner = decoder.nested()?;
            if params.key_reg != params.value_reg {
                let key = self.constant(Value::from(position))?;
                inner.write(params.key_reg, key)?;
            }
            let value = self.constant(row.clone())?;
            inner.write(params.value_reg, value)?;
            if self.nested_block(&mut inner, start, end)? {
                definitions.push(Definition {
                    parameters: Vec::new(),
                    bodies: vec![Body {
                        steps: mem::take(&mut inner.steps),
                        value: self.boolean(true),
                    }],
                });
            }
            decoder.forget_writes(&inner)?;
        }
        let term = self.add_node(Node {
            rule: None,
            arguments: Vec::new(),
            definitions,
            index: None,
            default: Some(self.boolean(false)),
            early_exit: true,
            inline: true,
        })?;
        if self.is_fallible(term) {
            decoder.step(Step::Check(term))?;
        }
        decoder.write(params.result_reg, term)
    }

    /// Recognizes the loop body `dest := container[value]; guard dest` and
    /// returns the registers of the container and of `dest`.
    fn key_probe(&self, params: &LoopStartParams, start: usize, end: usize) -> Option<(u8, u8)> {
        let &[Instruction::Index {
            dest,
            container,
            key,
        }, Instruction::Guard {
            register,
            mode: GuardMode::Condition,
        }] = self.program.instructions.get(start..end)?
        else {
            return None;
        };
        let written = [params.key_reg, params.value_reg, params.result_reg, dest];
        let is_probe = key == params.value_reg
            && register == dest
            && dest != params.result_reg
            && !written.contains(&container);
        is_probe.then_some((container, dest))
    }

    fn comparison(
        &mut self,
        decoder: &mut Decoder,
        comparison: Comparison,
        dest: u8,
        left: u8,
        right: u8,
    ) -> Option<()> {
        let term = self.compare(comparison, decoder.read(left)?, decoder.read(right)?)?;
        if comparison.is_ordering() && term != self.undefined {
            decoder.step(Step::Check(term))?;
        }
        decoder.write(dest, term)
    }

    /// Adds a guard. Returns whether it can pass.
    fn guard(&self, decoder: &mut Decoder, term: TermId, mode: GuardMode) -> Option<bool> {
        // A failure would leave the written result behind.
        if decoder.written {
            return None;
        }
        if let Some(value) = self.constant_value(term) {
            return Some(guard_passes(value, mode));
        }
        // The guard itself raises the error of the comparison it tests.
        if matches!(decoder.steps.last(), Some(&Step::Check(checked)) if checked == term) {
            decoder.steps.pop();
        }
        decoder.step(Step::Guard(term, mode))?;
        Some(true)
    }

    /// What `term` being truthy requires.
    fn constraints(&self, term: TermId) -> Constraints {
        let is_input_path =
            |path: TermId| at(&self.infos, path).is_some_and(|info| info.input_path);
        let single = |key: TermId, keys: BTreeSet<Rc<str>>| {
            Constraints::from([(key, Constraint { keys, exact: true })])
        };
        match at(&self.terms, term).copied() {
            Some(Op::Compare {
                comparison: Comparison::Eq,
                left,
                right,
            }) => {
                for (key, other) in [(left, right), (right, left)] {
                    if let Some(text) = self.constant_value(other).and_then(as_text) {
                        if is_input_path(key) {
                            return single(key, BTreeSet::from([text.clone()]));
                        }
                    }
                }
                Constraints::new()
            }
            Some(Op::Contains { collection, value }) if is_input_path(value) => {
                let keys: Option<BTreeSet<Rc<str>>> =
                    match *self.constant_value(collection).unwrap_or(&Value::Undefined) {
                        Value::Set(ref items) if items.len() <= MAX_KEYS_PER_DEFINITION => items
                            .iter_sorted()
                            .map(|item| as_text(item).cloned())
                            .collect(),
                        Value::Array(ref items) if items.len() <= MAX_KEYS_PER_DEFINITION => {
                            items.iter().map(|item| as_text(item).cloned()).collect()
                        }
                        _ => None,
                    };
                keys.map_or_else(Constraints::new, |keys| single(value, keys))
            }
            Some(Op::Call(node)) => at(&self.summaries, node).cloned().unwrap_or_default(),
            _ => Constraints::new(),
        }
    }

    fn definition_constraints(&self, definition: &Definition) -> Constraints {
        let mut result: Option<Constraints> = None;
        for body in &definition.bodies {
            let mut required = Constraints::new();
            let mut exact = true;
            for step in definition.parameters.iter().chain(&body.steps) {
                let Step::Guard(term, GuardMode::Condition) = *step else {
                    exact = false;
                    continue;
                };
                let constraints = self.constraints(term);
                exact = exact && constraints.len() == 1;
                for (key, constraint) in constraints {
                    required
                        .entry(key)
                        .and_modify(|known| {
                            known.keys.retain(|text| constraint.keys.contains(text));
                            known.exact = known.exact && constraint.exact;
                        })
                        .or_insert(constraint);
                }
            }
            exact = exact && required.len() == 1;
            for constraint in required.values_mut() {
                constraint.exact = constraint.exact && exact;
            }
            result = Some(match result {
                Some(known) => either(known, &required),
                None => required,
            });
        }
        result.unwrap_or_default()
    }

    /// What the node being truthy requires.
    fn summarize(&self, node: &Node, definitions: &[Constraints]) -> Constraints {
        let falsy_default = node.default.is_none_or(|default| {
            self.constant_value(default)
                .is_some_and(|value| guard_passes(value, GuardMode::Not))
        });
        let mut remaining = definitions.iter();
        let Some(first) = remaining.next().filter(|_| falsy_default) else {
            return Constraints::new();
        };
        let mut summary = first.clone();
        for constraints in remaining {
            if summary.is_empty() {
                return summary;
            }
            summary = either(summary, constraints);
        }

        // Every success must give the same truthy value.
        let mut values = node
            .definitions
            .iter()
            .flat_map(|definition| &definition.bodies)
            .map(|body| self.constant_value(body.value));
        let result = values.next().flatten();
        let truthy = result.is_some_and(|value| guard_passes(value, GuardMode::Condition));
        let exact = node.arguments.is_empty() && truthy && values.all(|value| value == result);
        for constraint in summary.values_mut() {
            constraint.exact = constraint.exact && exact;
        }
        summary
    }

    /// Indexes the definitions on the path that selects the most of them.
    fn index_definitions(&mut self, node: &mut Node, definitions: &[Constraints]) -> Option<()> {
        // Skipping a row must not skip an error it raises.
        if node.inline {
            let mut terms = node.definitions.iter().flat_map(Definition::terms);
            if terms.any(|term| self.is_fallible(term)) {
                return Some(());
            }
        }
        let mut counts: BTreeMap<TermId, usize> = BTreeMap::new();
        for key in definitions.iter().flat_map(BTreeMap::keys) {
            let count = counts.entry(*key).or_default();
            *count = count.checked_add(1)?;
        }
        let best = counts
            .into_iter()
            .max_by_key(|&(key, count)| (count, core::cmp::Reverse(key)));
        let Some((key, _)) = best.filter(|&(_, count)| count >= MIN_INDEXED_DEFINITIONS) else {
            return Some(());
        };

        let next_table = index_of(self.symbols.len())?;
        let &mut (table, ref mut symbols) = self
            .symbols
            .entry(key)
            .or_insert_with(|| (next_table, BTreeMap::new()));
        let mut buckets: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut always = Vec::new();
        for (position, constraints) in definitions.iter().enumerate() {
            let ordinal = index_of(position)?;
            let Some(constraint) = constraints.get(&key) else {
                always.push(ordinal);
                continue;
            };
            for text in &constraint.keys {
                let next = index_of(symbols.len())?;
                let symbol = *symbols.entry(text.clone()).or_insert(next);
                buckets.entry(symbol).or_default().push(ordinal);
            }
        }
        node.index = Some(Index {
            key,
            table,
            buckets: buckets
                .into_iter()
                .map(|(symbol, ordinals)| (symbol, ordinals.into_boxed_slice()))
                .collect(),
            always: always.into_boxed_slice(),
        });

        // The index runs a single-body definition only for strings that pass
        // all its guards that depend on nothing else.
        for definition in &mut node.definitions {
            if let [ref mut body] = *definition.bodies.as_mut_slice() {
                let is_needed = |step: &Step| match *step {
                    Step::Guard(term, GuardMode::Condition) => {
                        let required = self.constraints(term);
                        required.len() != 1
                            || !required
                                .get(&key)
                                .is_some_and(|constraint| constraint.exact)
                    }
                    _ => true,
                };
                definition.parameters.retain(is_needed);
                body.steps.retain(is_needed);
            }
        }
        Some(())
    }

    /// Makes the finished graph cheaper to evaluate.
    fn simplify(&mut self) {
        // Terms only depend on earlier ones.
        for position in 0..self.terms.len() {
            let simplified = match self.terms.get(position).copied() {
                Some(Op::Not(operand)) => Op::Not(self.condition(operand)),
                Some(Op::Either { first, second }) => Op::Either {
                    first,
                    second: self.condition(second),
                },
                Some(Op::Call(node)) => {
                    self.simplify_node(node);
                    continue;
                }
                _ => continue,
            };
            if let Some(op) = self.terms.get_mut(position) {
                *op = simplified;
            }
        }
        self.order_guards();
    }

    fn simplify_node(&mut self, index: u32) {
        let Ok(index) = usize::try_from(index) else {
            return;
        };
        let Some(node) = self.nodes.get_mut(index) else {
            return;
        };
        let mut definitions = mem::take(&mut node.definitions);
        // The call itself has checked its arguments.
        for definition in &mut definitions {
            definition.parameters.retain(|step| {
                !matches!(*step, Step::Guard(term, GuardMode::NotUndefined)
                    if node.arguments.contains(&term))
            });
        }
        for body in definitions.iter_mut().flat_map(|d| &mut d.bodies) {
            for step in &mut body.steps {
                if let Step::Guard(ref mut term, GuardMode::Condition | GuardMode::Not) = *step {
                    *term = self.condition(*term);
                }
            }
        }
        // Later definitions cannot conflict, and their errors only fail them.
        let is_settled = self.common_value(&definitions).is_some();
        if let Some(tested) = self.nodes.get_mut(index) {
            tested.early_exit |= is_settled && !tested.inline;
            tested.definitions = definitions;
        }
    }

    /// The constant that every success of the definitions returns.
    fn common_value(&self, definitions: &[Definition]) -> Option<&Value> {
        let mut values = definitions
            .iter()
            .flat_map(|definition| &definition.bodies)
            .map(|body| self.constant_value(body.value));
        let first = values.next()??;
        values.all(|value| value == Some(first)).then_some(first)
    }

    /// Returns a term that passes as a condition exactly if `term` does.
    fn condition(&mut self, term: TermId) -> TermId {
        let depth = |this: &Self, id| at(&this.infos, id).map(|info| info.depth);
        if !matches!(at(&self.terms, term), Some(&Op::Call(_))) {
            return term;
        }
        let guard = match self.guards.get(&term) {
            Some(&known) => known,
            None => {
                let guard = self.any_guard(term);
                self.guards.insert(term, guard);
                guard
            }
        };
        match guard {
            Some(guard) if depth(self, guard) <= depth(self, term) => guard,
            _ => term,
        }
    }

    /// For a call of a function such as `f(x) if g`, `f(x) if h`: whether `g`
    /// or `h` passes.
    fn any_guard(&mut self, term: TermId) -> Option<TermId> {
        let Op::Call(node) = *at(&self.terms, term)? else {
            return None;
        };
        #[cfg(test)]
        {
            self.guard_searches = self.guard_searches.saturating_add(1);
        }
        let node = at(&self.nodes, node)?;
        let fails = |value: &Value| guard_passes(value, GuardMode::Not);
        let default_passes = node
            .default
            .is_some_and(|default| !self.constant_value(default).is_some_and(fails));
        if node.rule.is_some()
            || node.index.is_some()
            || default_passes
            || self.is_fallible(term)
            || self.common_value(&node.definitions).is_none_or(fails)
        {
            return None;
        }
        let mut guards = Vec::with_capacity(node.definitions.len());
        for definition in &node.definitions {
            let [ref body] = *definition.bodies.as_slice() else {
                return None;
            };
            let [Step::Guard(guard, GuardMode::Condition)] = *body.steps.as_slice() else {
                return None;
            };
            // An undefined argument makes the call undefined.
            let mut arguments = node.arguments.iter();
            if !definition.parameters.is_empty()
                || self.is_fallible(guard)
                || !arguments.all(|&argument| self.fails_without(guard, argument))
            {
                return None;
            }
            guards.push(guard);
        }
        let (&last, others) = guards.split_last()?;
        // `Either` tests its first operand for `true`.
        if !others.iter().all(|&guard| self.is_boolean(guard)) {
            return None;
        }
        let mut others = others.iter().copied();
        let Some(mut any) = others.next() else {
            return Some(last);
        };
        for guard in others.chain([last]) {
            any = self.term(Op::Either {
                first: any,
                second: guard,
            })?;
        }
        Some(any)
    }

    /// Whether the value of a term is a boolean or undefined.
    fn is_boolean(&self, term: TermId) -> bool {
        matches!(
            at(&self.terms, term),
            Some(
                &(Op::Compare { .. }
                    | Op::Contains { .. }
                    | Op::Not(_)
                    | Op::Either { .. }
                    | Op::AnyKey { .. })
            )
        )
    }

    /// Whether `term` cannot pass as a condition if `argument` is undefined.
    fn fails_without(&self, term: TermId, argument: TermId) -> bool {
        match at(&self.terms, term) {
            Some(&Op::Either { first, second }) => [first, second]
                .iter()
                .all(|&operand| self.is_undefined_without(operand, argument, 0)),
            _ => self.is_undefined_without(term, argument, 0),
        }
    }

    /// Whether `term` is undefined if `argument` is. Lookups of undefined keys
    /// find nothing (see
    /// `Session::lookup_undefined`).
    fn is_undefined_without(&self, term: TermId, argument: TermId, depth: usize) -> bool {
        if term == argument {
            return true;
        }
        match at(&self.terms, term) {
            Some(
                &(Op::Index {
                    container: a,
                    key: b,
                }
                | Op::Compare {
                    left: a, right: b, ..
                }
                | Op::Contains {
                    collection: a,
                    value: b,
                }),
            ) if depth < MAX_ARGUMENT_DEPTH => {
                let depth = depth.saturating_add(1);
                self.is_undefined_without(a, argument, depth)
                    || self.is_undefined_without(b, argument, depth)
            }
            _ => false,
        }
    }

    /// Estimates the cost of a term, as if nothing were remembered.
    fn cost(&self, term: TermId, known: &mut BTreeMap<TermId, u32>) -> u32 {
        if let Some(&cost) = known.get(&term) {
            return cost;
        }
        let (own, operands) = match at(&self.terms, term) {
            None | Some(&Op::Call(_)) => (CALL_COST, [None, None]),
            Some(&(Op::Constant(_) | Op::Input | Op::Data | Op::Argument(_) | Op::Field(_))) => {
                (0, [None, None])
            }
            Some(&Op::Index { container, key }) => {
                let is_constant = self.constant_value(key).is_some();
                let own = if is_constant { 1 } else { 4 };
                (own, [Some(container), Some(key)])
            }
            Some(&Op::DataIndex { key, .. }) => (4, [Some(key), None]),
            Some(&(Op::IsText { value, .. } | Op::Not(value))) => (1, [Some(value), None]),
            Some(&Op::Compare { left, right, .. }) => (1, [Some(left), Some(right)]),
            Some(&Op::Contains { collection, value }) => (2, [Some(collection), Some(value)]),
            Some(&Op::Either { first, second }) => (1, [Some(first), Some(second)]),
            Some(&Op::AnyKey { container, keys }) => (8, [Some(container), Some(keys)]),
        };
        let cost = operands
            .into_iter()
            .flatten()
            .fold(own, |sum: u32, operand| {
                sum.saturating_add(self.cost(operand, known)).min(CALL_COST)
            });
        known.insert(term, cost);
        cost
    }

    /// Moves cheap guards before expensive ones where only the conjunction
    /// matters. Guards with calls come last, in their original order, so that no
    /// call runs that the original instructions skip.
    fn order_guards(&mut self) {
        let mut known = BTreeMap::new();
        let mut nodes = mem::take(&mut self.nodes);
        for node in nodes.iter_mut().filter(|node| !node.inline) {
            for body in node.definitions.iter_mut().flat_map(|d| &mut d.bodies) {
                body.steps
                    .sort_by_cached_key(|step| self.cost(step.term(), &mut known));
            }
        }
        self.nodes = nodes;
    }

    /// Returns the constant path from `data` to `term`.
    fn data_path(&self, mut term: TermId) -> Option<Vec<Value>> {
        let mut path = Vec::new();
        loop {
            match *at(&self.terms, term)? {
                Op::Data => break,
                Op::Index { container, key } => {
                    let key = self.constant_value(key)?;
                    // See `Session::lookup_undefined`.
                    if is_undefined(key) {
                        return None;
                    }
                    path.push(key.clone());
                    term = container;
                }
                _ => return None,
            }
        }
        path.reverse();
        Some(path)
    }

    /// Returns a term's index into `Plan::constants` if it is a string.
    fn constant_text(&self, term: TermId) -> Option<u32> {
        match *at(&self.terms, term)? {
            Op::Constant(index) => as_text(at(&self.constants, index)?).map(|_| index),
            _ => None,
        }
    }

    /// Replaces common operations with cheaper ones.
    fn specialize(&self, op: Op, paths: &mut DataPaths) -> Op {
        let (container, key) = match op {
            Op::Index { container, key } => (container, key),
            Op::Compare {
                comparison: comparison @ (Comparison::Eq | Comparison::Ne),
                left,
                right,
            } => {
                let sides = self
                    .constant_text(right)
                    .map(|text| (left, text))
                    .or_else(|| self.constant_text(left).map(|text| (right, text)));
                return sides.map_or(op, |(value, text)| Op::IsText {
                    value,
                    text,
                    expected: comparison == Comparison::Eq,
                });
            }
            _ => return op,
        };
        if self.constant_value(key).is_some() {
            return match (at(&self.terms, container), self.constant_text(key)) {
                (Some(&Op::Input), Some(key)) => Op::Field(key),
                _ => op,
            };
        }
        let table = self.data_path(container).and_then(|path| {
            let next = u16::try_from(paths.len()).ok()?;
            Some(*paths.entry(path).or_insert(next))
        });
        table.map_or(op, |table| Op::DataIndex { key, table })
    }

    /// Assigns slots to the terms reachable from `root` that need one.
    fn finish(
        self,
        root: TermId,
        paths: &mut DataPaths,
        call_chain: usize,
        argument_count: Option<usize>,
    ) -> Option<Plan> {
        let mut uses = vec![0_u32; self.terms.len()];
        let mut pending = vec![root];
        while let Some(term) = pending.pop() {
            let count = uses.get_mut(usize::try_from(term).ok()?)?;
            *count = count.saturating_add(1);
            if *count > 1 {
                continue;
            }
            match *at(&self.terms, term)? {
                Op::Constant(_) | Op::Input | Op::Data | Op::Argument(_) | Op::Field(_) => {}
                Op::IsText { value: key, .. } | Op::DataIndex { key, .. } => pending.push(key),
                // `specialize` drops the container.
                Op::Index { container, key }
                    if self.constant_value(key).is_none()
                        && self.data_path(container).is_some() =>
                {
                    pending.push(key);
                }
                Op::Index {
                    container: a,
                    key: b,
                }
                | Op::Compare {
                    left: a, right: b, ..
                }
                | Op::Contains {
                    collection: a,
                    value: b,
                }
                | Op::Either {
                    first: a,
                    second: b,
                }
                | Op::AnyKey {
                    container: a,
                    keys: b,
                } => pending.extend([a, b]),
                Op::Not(operand) => pending.push(operand),
                Op::Call(node) => {
                    let node = at(&self.nodes, node)?;
                    pending.extend(&node.arguments);
                    pending.extend(node.index.as_ref().map(|index| index.key));
                    pending.extend(node.definitions.iter().flat_map(Definition::terms));
                }
            }
        }

        let mut next_slot = 0_u32;
        let mut cached_rules = Vec::new();
        let mut terms = Vec::with_capacity(self.terms.len());
        for (position, (&op, &count)) in self.terms.iter().zip(&uses).enumerate() {
            let rule = match op {
                Op::Call(node) => at(&self.nodes, node)?.rule,
                _ => None,
            };
            let is_leaf = matches!(op, Op::Constant(_) | Op::Input | Op::Data | Op::Argument(_));
            let is_root = index_of(position) == Some(root);
            let mut slot = NO_SLOT;
            if !is_root && ((count > 1 && !is_leaf) || (count > 0 && rule.is_some())) {
                slot = next_slot;
                next_slot = next_slot.checked_add(1)?;
                if let Some(rule) = rule {
                    cached_rules.push((slot, rule));
                }
            }
            let op = if count > 0 {
                self.specialize(op, paths)
            } else {
                op
            };
            terms.push(Term { op, slot });
        }

        let mut tables = vec![SymbolTable::new(); self.symbols.len()];
        for (index, symbols) in self.symbols.into_values() {
            let mut table: SymbolTable = symbols.into_iter().collect();
            table.sort_unstable_by(|a, b| table_order(&a.0, &b.0));
            *tables.get_mut(usize::try_from(index).ok()?)? = table;
        }
        Some(Plan {
            terms,
            constants: self.constants,
            nodes: self.nodes,
            tables,
            #[cfg(feature = "bench-prepared-input")]
            address_tables: Vec::new(),
            root,
            slots: usize::try_from(next_slot).ok()?,
            cached_rules,
            call_chain,
            argument_count,
        })
    }
}

/// Constant paths in `data` with their position in `RegoVM::data_tables`.
type DataPaths = BTreeMap<Vec<Value>, u16>;

/// What holds if `a` or `b` holds.
fn either(mut a: Constraints, b: &Constraints) -> Constraints {
    a.retain(|key, constraint| {
        let Some(other) = b.get(key) else {
            return false;
        };
        constraint.keys.extend(other.keys.iter().cloned());
        constraint.exact = constraint.exact && other.exact;
        constraint.keys.len() <= MAX_KEYS_PER_DEFINITION
    });
    a
}

enum BlockEnd {
    Passed,
    /// A guard never passes.
    Dead,
}

/// Code to decode and where it ends.
#[derive(Clone, Copy)]
enum Region {
    /// Ends with `DestructuringSuccess`.
    Parameters,
    /// Starts with `RuleInit` and ends with `RuleReturn`.
    Body,
    /// Part of another region, up to but excluding `end`.
    Nested { end: usize },
}

#[derive(Clone)]
struct Decoder {
    /// Terms held by the registers; `None` is not readable.
    registers: Vec<Option<TermId>>,
    /// Number of arguments, in registers from 1.
    retained: usize,
    result: u8,
    initialized: bool,
    /// Whether the result has been written since `RuleInit`.
    written: bool,
    /// Registers that have held another value at some point of this block. A
    /// guard can leave the block there, even if they are restored later.
    changed: Vec<bool>,
    /// Number of enclosing branches and loops.
    nesting: usize,
    steps: Vec<Step>,
}

impl Decoder {
    /// State at the start of a nested block, without the steps before it.
    fn nested(&self) -> Option<Self> {
        let nesting = self.nesting.checked_add(1)?;
        (nesting <= MAX_NESTING).then(|| Self {
            registers: self.registers.clone(),
            changed: vec![false; self.changed.len()],
            nesting,
            steps: Vec::new(),
            ..*self
        })
    }

    /// Makes the registers that a nested block has changed unreadable. `None`
    /// if it has written the result.
    fn forget_writes(&mut self, inner: &Self) -> Option<()> {
        let registers = self.registers.iter_mut().zip(&mut self.changed);
        for ((register, changed), _) in registers.zip(&inner.changed).filter(|entry| *entry.1) {
            *register = None;
            *changed = true;
        }
        (inner.written == self.written).then_some(())
    }

    fn forget(&mut self, register: u8) -> Option<()> {
        self.write(register, 0)?;
        *self.registers.get_mut(usize::from(register))? = None;
        *self.changed.get_mut(usize::from(register))? = true;
        Some(())
    }

    fn read(&self, register: u8) -> Option<TermId> {
        self.registers.get(usize::from(register)).copied().flatten()
    }

    fn write(&mut self, register: u8, term: TermId) -> Option<()> {
        let index = usize::from(register);
        if (1..=self.retained).contains(&index) {
            return None;
        }
        if register == self.result {
            self.written = true;
        }
        if !self.initialized && (register == self.result || index == 0) {
            return None;
        }
        let value = self.registers.get_mut(index)?;
        if *value != Some(term) {
            *value = Some(term);
            *self.changed.get_mut(index)? = true;
        }
        Some(())
    }

    fn step(&mut self, step: Step) -> Option<()> {
        // A failure would leave the written result behind.
        if self.written {
            return None;
        }
        self.steps.push(step);
        Some(())
    }
}

/// The rule or function called by an instruction, and the number of arguments.
fn callee_of(program: &Program, instruction: &Instruction) -> Option<(u16, Option<usize>)> {
    match *instruction {
        Instruction::CallRule { rule_index, .. } => Some((rule_index, None)),
        Instruction::FunctionCall { params_index } => program
            .instruction_data
            .get_function_call_params(params_index)
            .map(|params| (params.func_rule_index, Some(params.arg_count()))),
        _ => None,
    }
}

/// Returns the length of the longest chain of calls, or `None` if it is not
/// bounded by [`MAX_CALL_CHAIN`].
fn longest_call_chain(program: &Program) -> Option<usize> {
    fn chain_from(
        callees: &[BTreeSet<u16>],
        known: &mut BTreeMap<u16, usize>,
        rule: u16,
        active: usize,
    ) -> Option<usize> {
        if let Some(&length) = known.get(&rule) {
            return Some(length);
        }
        // Also ends the recursion for recursive rules.
        if active >= MAX_CALL_CHAIN {
            return None;
        }
        let mut length = 0;
        for &callee in callees.get(usize::from(rule))? {
            length = length.max(chain_from(callees, known, callee, active.checked_add(1)?)?);
        }
        length = length.checked_add(1)?;
        known.insert(rule, length);
        Some(length)
    }

    // Code belongs to the rule with the closest entry before it.
    let mut entries: BTreeMap<usize, usize> = BTreeMap::new();
    for (rule, info) in program.rule_infos.iter().enumerate() {
        let blocks = info.destructuring_blocks.iter().flatten();
        for &entry in info.definitions.iter().flatten().chain(blocks) {
            entries.insert(usize::try_from(entry).ok()?, rule);
        }
    }
    let mut callees = vec![BTreeSet::new(); program.rule_infos.len()];
    for (pc, instruction) in program.instructions.iter().enumerate() {
        // Calls rules found at run time.
        if matches!(*instruction, Instruction::VirtualDataDocumentLookup { .. }) {
            return None;
        }
        if let (Some((callee, _)), Some((_, &rule))) = (
            callee_of(program, instruction),
            entries.range(..=pc).next_back(),
        ) {
            callees.get_mut(rule)?.insert(callee);
        }
    }

    let mut known = BTreeMap::new();
    let mut longest = 0;
    for rule in 0..program.rule_infos.len() {
        let length = chain_from(&callees, &mut known, u16::try_from(rule).ok()?, 0)?;
        longest = longest.max(length);
    }
    (longest <= MAX_CALL_CHAIN).then_some(longest)
}

/// A rule that consists of supported instructions, transitively.
struct Supported {
    instructions: Vec<usize>,
    /// Length of the longest chain of calls that starts with this rule.
    call_chain: usize,
}

/// Finds the supported rules.
///
/// Loaded programs need not look like compiled ones. Rules can share code,
/// which [`longest_call_chain`] counts only for one of them, so recursion and
/// total work are bounded here as well.
struct Support<'p> {
    program: &'p Program,
    /// `None` for unsupported rules and while a rule is being scanned.
    known: BTreeMap<u16, Option<Supported>>,
    /// Number of calls being scanned.
    active: usize,
    /// Instructions that can still be scanned.
    budget: usize,
}

impl<'p> Support<'p> {
    const fn new(program: &'p Program) -> Self {
        Self {
            program,
            known: BTreeMap::new(),
            active: 0,
            // Enough if no instruction belongs to more than one rule.
            budget: program.instructions.len(),
        }
    }

    /// Returns the length of the longest chain of calls from a supported rule.
    fn rule(&mut self, rule: u16) -> Option<usize> {
        if !self.known.contains_key(&rule) {
            let active = self.active;
            if active >= MAX_CALL_CHAIN {
                return None;
            }
            self.known.insert(rule, None);
            self.active = active.checked_add(1)?;
            let supported = self.scan(rule);
            self.active = active;
            self.known.insert(rule, supported);
        }
        let supported = self.known.get(&rule)?.as_ref()?;
        Some(supported.call_chain)
    }

    fn scan(&mut self, rule: u16) -> Option<Supported> {
        let program = self.program;
        let mut call_chain = 1_usize;
        let info = program.rule_infos.get(usize::from(rule))?;
        if !is_plain_rule(info) {
            return None;
        }
        let mut own = Vec::new();
        let blocks = info.destructuring_blocks.iter().flatten();
        for &entry in info.definitions.iter().flatten().chain(blocks) {
            let mut pc = usize::try_from(entry).ok()?;
            loop {
                let instruction = program.instructions.get(pc)?;
                self.budget = self.budget.checked_sub(1)?;
                own.push(pc);
                match *instruction {
                    Instruction::RuleReturn {} | Instruction::DestructuringSuccess {} => break,
                    Instruction::CallRule { .. } | Instruction::FunctionCall { .. } => {
                        let callee = self.rule(callee_of(program, instruction)?.0)?;
                        call_chain = call_chain.max(callee.checked_add(1)?);
                        if call_chain > MAX_CALL_CHAIN {
                            return None;
                        }
                    }
                    Instruction::RuleInit { .. }
                    | Instruction::Load { .. }
                    | Instruction::LoadTrue { .. }
                    | Instruction::LoadFalse { .. }
                    | Instruction::LoadBool { .. }
                    | Instruction::LoadNull { .. }
                    | Instruction::LoadData { .. }
                    | Instruction::LoadInput { .. }
                    | Instruction::Move { .. }
                    | Instruction::Index { .. }
                    | Instruction::IndexLiteral { .. }
                    | Instruction::ChainedIndex { .. }
                    | Instruction::SetCreate { .. }
                    | Instruction::Eq { .. }
                    | Instruction::Ne { .. }
                    | Instruction::Lt { .. }
                    | Instruction::Le { .. }
                    | Instruction::Gt { .. }
                    | Instruction::Ge { .. }
                    | Instruction::Contains { .. }
                    | Instruction::Not { .. }
                    | Instruction::AssertEq { .. }
                    | Instruction::Guard { .. }
                    | Instruction::AnyOfNext { .. }
                    | Instruction::LoopStart { .. }
                    | Instruction::LoopNext { .. } => {}
                    _ => return None,
                }
                pc = pc.checked_add(1)?;
            }
        }
        Some(Supported {
            instructions: own,
            call_chain,
        })
    }
}

fn plan_rule(
    program: &Program,
    rule: u16,
    argument_count: Option<usize>,
    call_chain: usize,
    decoded: &mut usize,
    paths: &mut DataPaths,
) -> Option<Plan> {
    let mut builder = Builder::new(program, decoded)?;
    let arguments = match argument_count {
        Some(count) if count > MAX_ARGUMENTS => return None,
        Some(count) => Some(
            (0..u8::try_from(count).ok()?)
                .map(|index| builder.term(Op::Argument(index)))
                .collect::<Option<Vec<_>>>()?,
        ),
        None => None,
    };
    let root = builder.call(rule, arguments)?;
    builder.simplify();
    builder.finish(root, paths, call_chain, argument_count)
}

/// Builds plans for the supported rules and functions that are called from
/// entry points or from rules without a plan. Also returns the paths in `data`
/// that the plans use tables for.
pub fn build_plans(program: &Program) -> (Vec<Option<Plan>>, Vec<Vec<Value>>) {
    let mut plans: Vec<Option<Plan>> = program.rule_infos.iter().map(|_| None).collect();
    let Some(call_chain) = longest_call_chain(program) else {
        return (plans, Vec::new());
    };
    let mut paths = DataPaths::new();
    let mut support = Support::new(program);
    for rule in 0..program.rule_infos.len() {
        if let Ok(rule) = u16::try_from(rule) {
            support.rule(rule);
        }
    }

    let covered: BTreeSet<usize> = support
        .known
        .values()
        .flatten()
        .flat_map(|supported| supported.instructions.iter().copied())
        .collect();
    let callee_at = |pc: usize| callee_of(program, program.instructions.get(pc)?);
    let mut pending: Vec<_> = (0..program.instructions.len())
        .filter(|pc| !covered.contains(pc))
        .filter_map(callee_at)
        .collect();
    let mut attempted = BTreeSet::new();
    let mut decoded = 0;
    while let Some((rule, argument_count)) = pending.pop() {
        let Some(supported) = support.known.get(&rule).and_then(Option::as_ref) else {
            continue;
        };
        if !attempted.insert(rule) {
            continue;
        }
        let plan = plan_rule(
            program,
            rule,
            argument_count,
            call_chain,
            &mut decoded,
            &mut paths,
        );
        if plan.is_none() {
            // The original instructions run and call these.
            let code = supported.instructions.iter().copied();
            pending.extend(code.filter_map(callee_at));
        }
        if let Some(entry) = plans.get_mut(usize::from(rule)) {
            *entry = plan;
        }
    }
    let mut paths: Vec<_> = paths.into_iter().collect();
    paths.sort_unstable_by_key(|path| path.1);
    (plans, paths.into_iter().map(|path| path.0).collect())
}

#[cfg(feature = "bench-prepared-input")]
fn address_of(text: &Rc<str>) -> usize {
    Rc::as_ptr(text).cast::<u8>().addr()
}

/// Makes equal strings in all plans the same allocation. Returns these strings,
/// or `None` if there are too many.
#[cfg(feature = "bench-prepared-input")]
pub fn share_strings(plans: &mut [Option<Plan>]) -> Option<super::prepared_input::Strings> {
    let mut strings = super::prepared_input::Strings::default();
    for plan in plans.iter_mut().flatten() {
        for constant in &mut plan.constants {
            *constant = strings.share_all(constant).ok()?;
        }
        for table in &mut plan.tables {
            let mut addresses = AddressTable::with_capacity(table.len());
            for &mut (ref mut text, symbol) in table {
                *text = strings.share(text).ok()?;
                addresses.push((address_of(text), symbol));
            }
            addresses.sort_unstable();
            plan.address_tables.push(addresses);
        }
    }
    Some(strings)
}

// Builds with enforced allocator limits have no derived plans.
#[cfg(all(test, not(all(feature = "allocator-memory-limits", not(miri)))))]
mod tests;
