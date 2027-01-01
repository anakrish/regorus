// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Load-time derived execution plans (`bench-rule-index`, `bench-input-slots`,
//! `bench-rule-group-lower`, `bench-fold-inline`).
//!
//! The plans are built once per program (after compilation and after
//! deserialization, see [`Program::initialize_derived_plans`]) so that VM
//! instantiation does not pay the build cost. They are never serialized.
//!
//! Because every `Program` field is public, a program can be edited after its
//! plans were built. The plans therefore carry a snapshot of exactly the
//! program parts they were derived from, and `RegoVM::load_program` verifies
//! that snapshot against the loaded program ([`DerivedPlans::is_current`]).
//! Verification is a linear comparison without allocation, much cheaper than
//! rebuilding. If it fails the VM ignores the plans and executes the plain
//! instructions, which is always correct.

#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use super::Program;
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use crate::number::Number;
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use crate::rvm::instructions::{ChainedIndexParams, Instruction};
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use crate::value::Value;
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use alloc::vec::Vec;
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
use core::mem;

#[cfg(feature = "bench-rule-index")]
use super::{RuleInfo, RuleType};
#[cfg(feature = "bench-fold-inline")]
use crate::rvm::instructions::{FunctionCallParams, LoopStartParams, SetCreateParams};

/// Execution plans derived from a [`Program`]'s instructions.
///
/// Opaque and not serialized; [`Default`] is an empty set of plans that the VM
/// never uses. Rebuild with [`Program::initialize_derived_plans`] after
/// editing a program. Always empty without the features above and in builds
/// with enforced allocator limits.
#[derive(Clone, Debug, Default)]
pub struct DerivedPlans {
    /// Definition index per rule.
    #[cfg(feature = "bench-rule-index")]
    pub(crate) rule_index_plans: Vec<Option<crate::Rc<crate::rvm::vm::rule_index::RulePlan>>>,
    /// Load-time superinstructions and input-path slot assignments.
    #[cfg(feature = "bench-input-slots")]
    pub(crate) fused_ops: crate::rvm::vm::fused::FusedOps,
    /// Row indexes of lowered relation joins.
    #[cfg(feature = "bench-rule-group-lower")]
    pub(crate) join_plans:
        alloc::collections::BTreeMap<usize, crate::Rc<crate::rvm::vm::join_rows::JoinPlan>>,
    /// Decision plan per rule.
    #[cfg(feature = "bench-fold-inline")]
    pub(crate) decision_plans: Vec<Option<crate::Rc<crate::rvm::vm::decision_plan::Plan>>>,
    /// Paths in `data` where decision plans look up computed keys.
    #[cfg(feature = "bench-fold-inline")]
    pub(crate) data_paths: Vec<Vec<Value>>,
    /// Strings in the plans, where equal ones are the same allocation. `None`
    /// if they are not.
    #[cfg(feature = "bench-prepared-input")]
    pub(crate) plan_strings: Option<crate::rvm::vm::prepared_input::Strings>,
    #[cfg(any(
        feature = "bench-rule-index",
        feature = "bench-input-slots",
        feature = "bench-rule-group-lower"
    ))]
    source: Option<SourceSnapshot>,
    _private: (),
}

/// The program parts the plans depend on.
#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
#[derive(Clone, Debug)]
struct SourceSnapshot {
    instructions: Vec<Instruction>,
    chained_index_params: Vec<ChainedIndexParams>,
    /// Shares the program's `Rc`s, so unchanged literals compare by pointer.
    literals: Vec<Value>,
    #[cfg(feature = "bench-rule-index")]
    rules: Vec<RuleShape>,
    #[cfg(feature = "bench-fold-inline")]
    function_call_params: Vec<FunctionCallParams>,
    #[cfg(feature = "bench-fold-inline")]
    set_create_params: Vec<SetCreateParams>,
    #[cfg(feature = "bench-fold-inline")]
    loop_params: Vec<LoopStartParams>,
}

/// The `RuleInfo` fields that rule-index plans depend on.
#[cfg(feature = "bench-rule-index")]
#[derive(Clone, Debug)]
struct RuleShape {
    rule_type: RuleType,
    is_function: bool,
    definitions: crate::Rc<Vec<Vec<u32>>>,
    default_literal_index: Option<u16>,
    result_reg: u8,
    num_registers: u8,
    destructuring_blocks: Vec<Option<u32>>,
    else_bodies: Vec<Vec<bool>>,
    early_exit_on_first_success: bool,
}

#[cfg(feature = "bench-rule-index")]
impl RuleShape {
    fn of(info: &RuleInfo) -> Self {
        Self {
            rule_type: info.rule_type.clone(),
            is_function: info.function_info.is_some(),
            definitions: info.definitions.clone(),
            default_literal_index: info.default_literal_index,
            result_reg: info.result_reg,
            num_registers: info.num_registers,
            destructuring_blocks: info.destructuring_blocks.clone(),
            else_bodies: info.else_bodies.clone(),
            early_exit_on_first_success: info.early_exit_on_first_success,
        }
    }

    fn matches(&self, info: &RuleInfo) -> bool {
        self.rule_type == info.rule_type
            && self.is_function == info.function_info.is_some()
            && (crate::Rc::ptr_eq(&self.definitions, &info.definitions)
                || self.definitions == info.definitions)
            && self.default_literal_index == info.default_literal_index
            && self.result_reg == info.result_reg
            && self.num_registers == info.num_registers
            && self.destructuring_blocks == info.destructuring_blocks
            && self.else_bodies == info.else_bodies
            && self.early_exit_on_first_success == info.early_exit_on_first_success
    }
}

#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
fn shared_ptr(v: &Value) -> Option<*const u8> {
    match *v {
        Value::String(ref x) => Some(crate::Rc::as_ptr(x).cast::<u8>()),
        Value::Array(ref x) => Some(crate::Rc::as_ptr(x).cast::<u8>()),
        Value::Set(ref x) => Some(crate::Rc::as_ptr(x).cast::<u8>()),
        Value::Object(ref x) => Some(crate::Rc::as_ptr(x).cast::<u8>()),
        _ => None,
    }
}

#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
/// Whether the literals are equal including the representation of numbers, on
/// which arithmetic depends.
fn same_literal(a: &Value, b: &Value) -> bool {
    if matches!((shared_ptr(a), shared_ptr(b)), (Some(x), Some(y)) if x == y) {
        return true;
    }
    match *a {
        Value::Number(ref a) => matches!(*b, Value::Number(ref b) if same_number(a, b)),
        Value::Array(ref a) => matches!(*b, Value::Array(ref b)
            if a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same_literal(a, b))),
        Value::Set(ref a) => matches!(*b, Value::Set(ref b)
            if a.len() == b.len()
                && a.iter_sorted().zip(b.iter_sorted()).all(|(a, b)| same_literal(a, b))),
        Value::Object(ref a) => matches!(*b, Value::Object(ref b)
            if a.len() == b.len()
                && a.iter_sorted()
                    .zip(b.iter_sorted())
                    .all(|(a, b)| same_literal(a.0, b.0) && same_literal(a.1, b.1))),
        _ => a == b,
    }
}

#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
fn same_number(a: &Number, b: &Number) -> bool {
    match *a {
        Number::Float(a) => matches!(*b, Number::Float(b) if a.to_bits() == b.to_bits()),
        _ => mem::discriminant(a) == mem::discriminant(b) && a == b,
    }
}

#[cfg(any(
    feature = "bench-rule-index",
    feature = "bench-input-slots",
    feature = "bench-rule-group-lower"
))]
impl DerivedPlans {
    /// Builds all plans for `program` together with the snapshot they depend on.
    pub(crate) fn build(program: &Program) -> Self {
        #[cfg(feature = "bench-fold-inline")]
        let (plans, data_paths) = crate::rvm::vm::decision_plan::build_plans(program);
        #[cfg(feature = "bench-prepared-input")]
        let (plans, plan_strings) = {
            let mut plans = plans;
            let strings = crate::rvm::vm::decision_plan::share_strings(&mut plans);
            (plans, strings)
        };
        Self {
            #[cfg(feature = "bench-rule-index")]
            rule_index_plans: crate::rvm::vm::rule_index::build_plans(program),
            #[cfg(feature = "bench-input-slots")]
            fused_ops: crate::rvm::vm::fused::build(program),
            #[cfg(feature = "bench-rule-group-lower")]
            join_plans: crate::rvm::vm::join_rows::build_plans(program),
            #[cfg(feature = "bench-fold-inline")]
            decision_plans: plans
                .into_iter()
                .map(|plan| plan.map(crate::Rc::new))
                .collect(),
            #[cfg(feature = "bench-fold-inline")]
            data_paths,
            #[cfg(feature = "bench-prepared-input")]
            plan_strings,
            source: Some(SourceSnapshot {
                instructions: program.instructions.clone(),
                chained_index_params: program.instruction_data.chained_index_params.clone(),
                literals: program.literals.clone(),
                #[cfg(feature = "bench-rule-index")]
                rules: program.rule_infos.iter().map(RuleShape::of).collect(),
                #[cfg(feature = "bench-fold-inline")]
                function_call_params: program.instruction_data.function_call_params.clone(),
                #[cfg(feature = "bench-fold-inline")]
                set_create_params: program.instruction_data.set_create_params.clone(),
                #[cfg(feature = "bench-fold-inline")]
                loop_params: program.instruction_data.loop_params.clone(),
            }),
            _private: (),
        }
    }

    /// Returns whether the plans were built from exactly `program`'s current
    /// instructions, the instruction parameters they use, literals and rule shapes.
    pub(crate) fn is_current(&self, program: &Program) -> bool {
        let Some(source) = self.source.as_ref() else {
            return false;
        };
        #[cfg(feature = "bench-rule-index")]
        if source.rules.len() != program.rule_infos.len()
            || !source
                .rules
                .iter()
                .zip(&program.rule_infos)
                .all(|(shape, info)| shape.matches(info))
        {
            return false;
        }
        #[cfg(feature = "bench-fold-inline")]
        if source.function_call_params != program.instruction_data.function_call_params
            || source.set_create_params != program.instruction_data.set_create_params
            || source.loop_params != program.instruction_data.loop_params
        {
            return false;
        }
        source.instructions == program.instructions
            && source.chained_index_params == program.instruction_data.chained_index_params
            && source.literals.len() == program.literals.len()
            && source
                .literals
                .iter()
                .zip(&program.literals)
                .all(|(a, b)| same_literal(a, b))
    }
}
