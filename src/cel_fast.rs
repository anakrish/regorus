// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL fast evaluator: a dedicated tight-loop executor over the compiled
//! RVM `Program` for CEL expressions.
//!
//! # Design
//!
//! The CEL compiler emits a well-bounded instruction subset of the RVM
//! `Instruction` set (no `Rego`/`Set`/`Partial` rule machinery beyond
//! function rules, no host calls, no Azure-specific flags). This evaluator
//! executes that subset with a single flat dispatch loop:
//!
//! - no per-instruction memory/timer/budget checks (the CEL public API does
//!   not expose execution limits — see `CelProgram::evaluate`);
//! - no per-evaluation Rego execution-state reset (rule/loop/comprehension
//!   stacks are plain `Vec`s local to this evaluator);
//! - pre-resolved builtin function pointers (name resolution happens once at
//!   [`CelFastEvaluator::new`], not per call);
//! - a cached dummy `Span`; builtins receive an empty expr slice (CEL
//!   builtins never index it).
//!
//! It shares the compiler, program format, value model, and builtin
//! implementations with the RVM, so semantics (including CEL's value-based
//! error model: failures produce `Undefined`) are identical by
//! construction. Comprehension/quantifier loops, guard handling, and
//! function-rule (ternary / `has`) calls replicate the RVM's
//! run-to-completion protocol exactly
//! (`src/rvm/vm/{loops,comprehension,rules}.rs`).
//!
//! Differential tests (`tests/cel_fast_differential.rs`) run the expression
//! corpus through both evaluators and compare results.

#![allow(clippy::pattern_type_mismatch)]

// The dispatcher mirrors the RVM's reference-binding match style, so the
// pattern-shape lint is allowed at module scope (module-level lint allows
// are used elsewhere in the crate, e.g. `azure_rbac/parser/primary.rs`).

use crate::builtins::cel::{cel_binary_op, cel_in_op, cel_string_op, cel_unary_op};
use crate::builtins::BuiltinFcn;
use crate::languages::cel::error::CelError;
use crate::lexer::{Source, Span};
use crate::rvm::instructions::{
    ComprehensionMode, GuardMode, Instruction, LiteralOrRegister, LoopMode,
};
use crate::rvm::program::Program;
use crate::value::{Array, Object, ObjectCursor, Set, SetCursor, Value};
use crate::Map;
use crate::Rc;

use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use core::mem;

/// One frame of a quantifier loop (`all` / `exists` over a collection).
/// Mirrors the RVM's `LoopContext` (run-to-completion subset).
#[derive(Debug)]
struct LoopFrame {
    mode: LoopMode,
    iter: Iter,
    key_reg: u8,
    value_reg: u8,
    result_reg: u8,
    body_start: usize,
    loop_end: usize,
    success_count: usize,
    total_iterations: usize,
    current_iteration_failed: bool,
}

/// One frame of a comprehension (list / map / set builder).
/// Mirrors the RVM's `ComprehensionContext`.
#[derive(Debug)]
struct CompFrame {
    mode: ComprehensionMode,
    result_reg: u8,
    key_reg: u8,
    value_reg: u8,
    body_start: usize,
    comp_end: usize,
    iter: Option<Iter>,
}

/// One active function-rule call (ternary `? :` / `has`).
/// Holds the caller's swapped-out state plus the flattened list of body
/// entry points to try in order (RVM definition/backtracking semantics).
#[derive(Debug)]
struct CallFrame {
    return_pc: usize,
    dest: u8,
    result_reg: u8,
    num_registers: usize,
    default_literal_idx: Option<u16>,
    args: Vec<Value>,
    entries: Vec<usize>,
    entry_idx: usize,
    saved_registers: Vec<Value>,
    saved_loop_stack: Vec<LoopFrame>,
    saved_comp_stack: Vec<CompFrame>,
}

/// Resumable collection iterator (mirrors the RVM's `IterationState`,
/// excluding the Azure-only `Single` virtual element).
#[derive(Debug)]
enum Iter {
    Array {
        items: Rc<Array>,
        index: usize,
    },
    Object {
        obj: Rc<Object>,
        cursor: ObjectCursor,
    },
    Set {
        items: Rc<Set>,
        cursor: SetCursor,
    },
}

impl Iter {
    /// Advance the cursor. Arrays advance the index; object/set cursors
    /// advance inside `next` (same convention as the RVM).
    const fn advance(&mut self) {
        match self {
            Self::Array { index, .. } => *index = index.saturating_add(1),
            Self::Object { .. } | Self::Set { .. } => {}
        }
    }
}

/// CEL fast evaluator over a compiled [`Program`].
///
/// Reusable across evaluations (context identity makes the variable-slot
/// resolution a pointer compare), matching the hot-path shape of the RVM.
#[derive(Debug)]
pub struct CelFastEvaluator {
    program: Rc<Program>,
    entry_point_pc: usize,
    /// Builtin function pointer per `builtin_info_table` slot (copied out of
    /// the resolved table at construction; `None` = unresolvable).
    pre_resolved: Vec<Option<BuiltinFcn>>,
    registers: Vec<Value>,
    loop_stack: Vec<LoopFrame>,
    comp_stack: Vec<CompFrame>,
    call_stack: Vec<CallFrame>,
    var_slots: Vec<Value>,
    var_slots_ctx: Option<Rc<Object>>,
    context: Value,
    input: Value,
    dummy_span: Option<Span>,
}

impl CelFastEvaluator {
    /// Create the evaluator for a compiled CEL program. Pre-resolves the
    /// builtin table once; cheap (O(builtins) pointer copies).
    pub fn new(program: Rc<Program>, entry_point_pc: usize) -> Self {
        let builtin_count = u16::try_from(program.builtin_info_table.len()).unwrap_or(u16::MAX);
        let pre_resolved: Vec<Option<BuiltinFcn>> = (0..builtin_count)
            .map(|i| program.get_resolved_builtin(i).copied())
            .collect();
        let max_registers = usize::from(program.dispatch_window_size).max(2);
        let var_slots_count = program.var_slots.len();
        Self {
            program,
            entry_point_pc,
            pre_resolved,
            registers: vec![Value::Undefined; max_registers],
            loop_stack: Vec::new(),
            comp_stack: Vec::new(),
            call_stack: Vec::new(),
            var_slots: vec![Value::Undefined; var_slots_count],
            var_slots_ctx: None,
            context: Value::Undefined,
            input: Value::Null,
            dummy_span: None,
        }
    }

    /// Set the evaluation context (variables), converting the name map to a
    /// `Value::Object` exactly like the RVM path does.
    pub fn set_context(&mut self, context: Map<String, Value>) {
        let obj: Object = context
            .iter()
            .map(|(k, v)| (Value::from(k.clone()), v.clone()))
            .collect();
        self.context = Value::Object(Rc::new(obj));
    }

    /// Set the evaluation context directly from a pre-built `Value::Object`.
    ///
    /// Zero-rebuild hot path: the evaluator takes an `Rc` reference to the
    /// object, so per-iteration `Rc`-cloned contexts skip the map-to-object
    /// conversion, and the variable-slot fast path (pointer identity) skips
    /// re-resolution when the object is unchanged.
    pub fn set_context_value(&mut self, context: Value) {
        self.context = context;
    }

    /// Set the `input` value.
    pub fn set_input(&mut self, input: Value) {
        self.input = input;
    }
    /// Run the program from its entry point and return the result.
    ///
    /// CEL semantic errors surface as `Ok(Value::Undefined)` (matching the
    /// RVM); [`CelError::Vm`] is returned only for malformed-bytecode
    /// conditions (which the compiler never produces) and limit errors.
    pub fn evaluate(&mut self) -> Result<Value, CelError> {
        self.resolve_var_slots();
        // Reset any stacks left by a previous failed run.
        self.loop_stack.clear();
        self.comp_stack.clear();
        self.call_stack.clear();
        let program = self.program.clone();
        let instructions = &program.instructions;
        let mut pc = self.entry_point_pc;
        loop {
            let instr = instructions.get(pc).ok_or_else(|| {
                CelError::Vm(alloc::format!(
                    "pc {pc} out of range ({})",
                    instructions.len()
                ))
            })?;
            match instr {
                Instruction::Load { dest, literal_idx } => {
                    let v = program
                        .literals
                        .get(usize::from(*literal_idx))
                        .ok_or_else(|| {
                            CelError::Vm(alloc::format!("literal {literal_idx} out of range"))
                        })?
                        .clone();
                    self.set_reg(*dest, v)?;
                }
                Instruction::LoadVar { dest, var_slot } => {
                    let v = self
                        .var_slots
                        .get(usize::from(*var_slot))
                        .cloned()
                        .unwrap_or(Value::Undefined);
                    self.set_reg(*dest, v)?;
                }
                Instruction::LoadInput { dest } => {
                    self.set_reg(*dest, self.input.clone())?;
                }
                Instruction::Move { dest, src } => {
                    let v = self.get_reg(*src)?.clone();
                    self.set_reg(*dest, v)?;
                }
                Instruction::CoalesceUndefinedToNull { register } => {
                    if matches!(self.get_reg(*register)?, Value::Undefined) {
                        self.set_reg(*register, Value::Null)?;
                    }
                }
                Instruction::CelBinary {
                    dest,
                    left,
                    right,
                    op,
                } => {
                    let l = self.get_reg(*left)?;
                    let r = self.get_reg(*right)?;
                    // Mirror the RVM's pre-check (and `execute_builtin_call`
                    // semantics): an `Undefined` operand short-circuits to
                    // `Undefined` without evaluating the operator (CEL error
                    // propagation).
                    let result = if l == &Value::Undefined || r == &Value::Undefined {
                        Value::Undefined
                    } else {
                        cel_binary_op(*op, l, r)
                    };
                    self.set_reg(*dest, result)?;
                }
                Instruction::CelString {
                    dest,
                    left,
                    right,
                    op,
                } => {
                    let l = self.get_reg(*left)?;
                    let r = self.get_reg(*right)?;
                    self.set_reg(
                        *dest,
                        cel_string_op(*op, l, r)
                            .map_err(|e| CelError::Vm(alloc::format!("{e}")))?,
                    )?;
                }
                Instruction::CelUnary { dest, src, op } => {
                    let s = self.get_reg(*src)?;
                    self.set_reg(
                        *dest,
                        cel_unary_op(*op, s).map_err(|e| CelError::Vm(alloc::format!("{e}")))?,
                    )?;
                }
                Instruction::CelIn {
                    dest,
                    key,
                    container,
                } => {
                    let k = self.get_reg(*key)?;
                    let c = self.get_reg(*container)?;
                    self.set_reg(
                        *dest,
                        cel_in_op(k, c).map_err(|e| CelError::Vm(alloc::format!("{e}")))?,
                    )?;
                }
                Instruction::ChainedIndex { params_index } => {
                    let p = program
                        .instruction_data
                        .get_chained_index_params(*params_index)
                        .ok_or_else(|| {
                            CelError::Vm(alloc::format!(
                                "chained index params {params_index} out of range"
                            ))
                        })?;
                    let mut cur = self.get_reg(p.root)?.clone();
                    for component in &p.path_components {
                        let key = match component {
                            LiteralOrRegister::Literal(idx) => program
                                .literals
                                .get(usize::from(*idx))
                                .ok_or_else(|| CelError::Vm("literal out of range".into()))?,
                            LiteralOrRegister::Register(reg) => self.get_reg(*reg)?,
                        };
                        cur = cur[key].clone();
                        if cur == Value::Undefined {
                            break;
                        }
                    }
                    self.set_reg(p.dest, cur)?;
                }
                Instruction::ArrayCreate { params_index } => {
                    let p = program
                        .instruction_data
                        .get_array_create_params(*params_index)
                        .ok_or_else(|| {
                            CelError::Vm(alloc::format!(
                                "array create params {params_index} out of range"
                            ))
                        })?;
                    let mut arr = Array::new();
                    for &r in p.element_registers() {
                        arr.push(self.get_reg(r)?.clone());
                    }
                    self.set_reg(p.dest, Value::Array(Rc::new(arr)))?;
                }
                Instruction::BuiltinCall { params_index } => {
                    self.exec_builtin_call(&program, *params_index)?;
                }
                Instruction::Guard { register, mode } => {
                    if let Some(next_pc) = self.exec_guard(&program, *register, *mode)? {
                        pc = next_pc;
                        continue;
                    }
                }
                Instruction::LoopStart { params_index } => {
                    pc = self.exec_loop_start(&program, *params_index)?;
                    continue;
                }
                Instruction::LoopNext {
                    body_start,
                    loop_end,
                } => {
                    pc = self.exec_loop_next(usize::from(*body_start), usize::from(*loop_end))?;
                    continue;
                }
                Instruction::ComprehensionBegin { params_index } => {
                    if let Some(next_pc) = self.exec_comp_begin(&program, *params_index)? {
                        pc = next_pc;
                        continue;
                    }
                }
                Instruction::ComprehensionYield { value_reg, key_reg } => {
                    pc = self.exec_comp_yield(*value_reg, *key_reg)?;
                    continue;
                }
                Instruction::ComprehensionEnd {} => {
                    self.comp_stack
                        .pop()
                        .ok_or_else(|| CelError::Vm("no active comprehension context".into()))?;
                }
                Instruction::FunctionCall { params_index } => {
                    pc = self.exec_function_call(&program, *params_index, pc)?;
                    continue;
                }
                Instruction::RuleReturn {} => {
                    pc = self.exec_rule_return(&program)?;
                    continue;
                }
                Instruction::Return { value } => {
                    if self.call_stack.is_empty() {
                        return Ok(self.get_reg(*value)?.clone());
                    }
                    // Defensive: a `Return` inside a rule body ends the body
                    // (the RVM's `jump_to` treats it the same way; the result
                    // still comes from the rule's result register).
                    pc = self.exec_rule_return(&program)?;
                    continue;
                }
                _ => {
                    return Err(CelError::Vm(alloc::format!(
                        "unsupported instruction in CEL fast path: {instr:?}"
                    )));
                }
            }
            // No-op on any valid program (pcs are dense `0..n`); the
            // top-of-loop bounds check turns a corrupted value into an
            // error rather than a wraparound.
            pc = pc.saturating_add(1);
        }
    }

    // ----- variable slots (identical fast path to the RVM) ------------------

    fn resolve_var_slots(&mut self) {
        if self.program.var_slots.is_empty() {
            return;
        }
        let current = if let Value::Object(ref obj) = self.context {
            Some(obj)
        } else {
            None
        };
        match (current, self.var_slots_ctx.as_ref()) {
            // Same object as the last resolution: slots are still valid.
            (Some(cur), Some(saved)) if Rc::ptr_eq(cur, saved) => return,
            // Both non-object: slots are (and stay) all `Undefined`.
            (None, None) => return,
            _ => {}
        }
        let names = self.program.var_slots.clone();
        for (slot, name) in names.iter().enumerate() {
            let key = Value::from(name.as_str());
            if let Some(value) = self.var_slots.get_mut(slot) {
                *value = self.context[&key].clone();
            }
        }
        // Pin the resolved-from object so its address can never be reused
        // while this evaluator is alive (see `var_slots_ctx`).
        self.var_slots_ctx = if let Value::Object(ref obj) = self.context {
            Some(obj.clone())
        } else {
            None
        };
    }

    // ----- builtin calls -----------------------------------------------------

    fn exec_builtin_call(&mut self, program: &Program, params_index: u16) -> Result<(), CelError> {
        let p = program
            .instruction_data
            .get_builtin_call_params(params_index)
            .ok_or_else(|| CelError::Vm(alloc::format!("builtin params {params_index}")))?;
        // The authoritative arity is the program's builtin info table (the
        // RVM checks against it; the registered tuple's second element is a
        // registration-time hint that may disagree).
        let expected_args = program
            .builtin_info_table
            .get(usize::from(p.builtin_index))
            .ok_or_else(|| CelError::Vm("builtin info index out of range".into()))?
            .num_args;
        let fcn = self
            .pre_resolved
            .get(usize::from(p.builtin_index))
            .ok_or_else(|| CelError::Vm("builtin index out of range".into()))?
            .ok_or_else(|| CelError::Vm("builtin not resolved".into()))?;

        let mut args: Vec<Value> = Vec::with_capacity(p.arg_count());
        for &r in p.arg_registers() {
            // Direct field access so the register borrow and the vec borrow
            // never overlap.
            let v = self
                .registers
                .get(usize::from(r))
                .cloned()
                .ok_or_else(|| CelError::Vm(alloc::format!("register {r} out of range")))?;
            args.push(v);
        }
        if args.len() != usize::from(expected_args) {
            return Err(CelError::Vm(alloc::format!(
                "builtin arg mismatch: expected {expected_args}, got {}",
                args.len()
            )));
        }
        // CEL's value-based error model: an Undefined argument short-circuits
        // to an Undefined result (same pre-check as the RVM).
        if args.iter().any(|a| matches!(a, Value::Undefined)) {
            return self.set_reg(p.dest, Value::Undefined);
        }

        let span = self.get_dummy_span()?;
        // Non-strict mode (CEL always runs non-strict): semantic errors
        // become `Undefined`; limit errors still propagate.
        let result = match fcn.0(span, &[], &args, false) {
            Ok(value) => value,
            Err(e) if e.downcast_ref::<crate::LimitError>().is_some() => {
                return Err(CelError::Vm(e.to_string()));
            }
            Err(_) => Value::Undefined,
        };
        self.set_reg(p.dest, result)
    }

    /// Get or create the cached dummy span for builtin calls.
    fn get_dummy_span(&mut self) -> Result<&Span, CelError> {
        if self.dummy_span.is_none() {
            let source = Source::from_contents("<cel-fast>".into(), String::new())
                .map_err(|e| CelError::Vm(alloc::format!("failed to create dummy source: {e}")))?;
            self.dummy_span = Some(Span {
                source,
                line: 1,
                col: 1,
                start: 0,
                end: 0,
            });
        }
        self.dummy_span
            .as_ref()
            .ok_or_else(|| CelError::Vm("dummy span not initialized".into()))
    }

    // ----- guard / condition handling ----------------------------------------

    /// Evaluate a `Guard` and, on failure, apply the RVM's
    /// `handle_condition` run-to-completion protocol.
    /// Returns `Some(next_pc)` when control must jump.
    fn exec_guard(
        &mut self,
        program: &Program,
        register: u8,
        mode: GuardMode,
    ) -> Result<Option<usize>, CelError> {
        let value = self.get_reg(register)?;
        let passed = match mode {
            GuardMode::Not => match *value {
                Value::Undefined => true,
                Value::Bool(b) => !b,
                _ => false,
            },
            GuardMode::Condition => match *value {
                Value::Bool(b) => b,
                Value::Undefined => false,
                _ => true,
            },
            GuardMode::NotUndefined => !matches!(value, Value::Undefined),
        };
        if passed {
            return Ok(None);
        }
        // Condition failed.
        if let Some(top) = self.loop_stack.last() {
            let (loop_mode, result_reg, loop_end) = (top.mode, top.result_reg, top.loop_end);
            return Ok(Some(match loop_mode {
                LoopMode::Every => {
                    self.loop_stack.pop();
                    self.set_reg(result_reg, Value::Bool(false))?;
                    loop_end
                }
                // Any/ForEach: mark the iteration failed and skip to the
                // `LoopNext` instruction (at `loop_end - 1`).
                _ => {
                    if let Some(f) = self.loop_stack.last_mut() {
                        f.current_iteration_failed = true;
                    }
                    loop_end.saturating_sub(1)
                }
            }));
        }
        if let Some(comp) = self.comp_stack.last_mut() {
            return Ok(Some(Self::advance_comprehension(
                &mut self.registers,
                comp,
            )?));
        }
        if !self.call_stack.is_empty() {
            // Guard failure inside a rule body: this definition failed; try
            // the next body entry (RVM backtracking semantics).
            return Ok(Some(self.advance_definition(program)?));
        }
        Err(CelError::Vm(
            "guard failure outside loop/comprehension/rule context".into(),
        ))
    }

    // ----- quantifier loops ----------------------------------------------------

    fn exec_loop_start(&mut self, program: &Program, params_index: u16) -> Result<usize, CelError> {
        let p = program
            .instruction_data
            .get_loop_params(params_index)
            .ok_or_else(|| CelError::Vm(alloc::format!("loop params {params_index}")))?;
        self.set_reg(p.result_reg, Value::Bool(false))?;
        let source = self.get_reg(p.collection)?.clone();
        let mut iter = match source {
            Value::Array(items) if !items.is_empty() => Iter::Array { items, index: 0 },
            Value::Object(obj) if !obj.is_empty() => {
                let cursor = obj.cursor();
                Iter::Object { obj, cursor }
            }
            Value::Set(set) if !set.is_empty() => {
                let cursor = set.cursor();
                Iter::Set { items: set, cursor }
            }
            // Empty collection: vacuous results (RVM `handle_empty_collection`).
            Value::Array(_) | Value::Object(_) | Value::Set(_) => {
                return self.empty_loop_result(p.mode, p.result_reg, usize::from(p.loop_end));
            }
            // Non-collection: `every` is Undefined, `any`/`forEach` false.
            _ => {
                let result = match p.mode {
                    LoopMode::Every => Value::Undefined,
                    LoopMode::Any | LoopMode::ForEach => Value::Bool(false),
                };
                self.set_reg(p.result_reg, result)?;
                return Ok(usize::from(p.loop_end));
            }
        };
        if Self::setup_next(&mut self.registers, &mut iter, p.key_reg, p.value_reg)? {
            self.loop_stack.push(LoopFrame {
                mode: p.mode,
                iter,
                key_reg: p.key_reg,
                value_reg: p.value_reg,
                result_reg: p.result_reg,
                body_start: usize::from(p.body_start),
                loop_end: usize::from(p.loop_end),
                success_count: 0,
                total_iterations: 0,
                current_iteration_failed: false,
            });
            Ok(usize::from(p.body_start))
        } else {
            // Defensive: a non-empty source always has a first element.
            self.empty_loop_result(p.mode, p.result_reg, usize::from(p.loop_end))
        }
    }

    fn empty_loop_result(
        &mut self,
        mode: LoopMode,
        result_reg: u8,
        loop_end: usize,
    ) -> Result<usize, CelError> {
        let result = match mode {
            LoopMode::Any | LoopMode::ForEach => Value::Bool(false),
            LoopMode::Every => Value::Bool(true),
        };
        self.set_reg(result_reg, result)?;
        Ok(loop_end)
    }

    fn exec_loop_next(&mut self, _body_start: usize, loop_end: usize) -> Result<usize, CelError> {
        let Some(mut frame) = self.loop_stack.pop() else {
            // Malformed stream: no active loop. The RVM jumps to `loop_end`.
            return Ok(loop_end);
        };
        frame.total_iterations = frame.total_iterations.saturating_add(1);
        let succeeded = !frame.current_iteration_failed;
        if succeeded {
            frame.success_count = frame.success_count.saturating_add(1);
        }
        match (frame.mode, succeeded) {
            (LoopMode::Any, true) => {
                self.set_reg(frame.result_reg, Value::Bool(true))?;
                return Ok(frame.loop_end);
            }
            (LoopMode::Every, false) => {
                self.set_reg(frame.result_reg, Value::Bool(false))?;
                return Ok(frame.loop_end);
            }
            _ => {}
        }
        frame.iter.advance();
        if Self::setup_next(
            &mut self.registers,
            &mut frame.iter,
            frame.key_reg,
            frame.value_reg,
        )? {
            let body = frame.body_start;
            frame.current_iteration_failed = false;
            self.loop_stack.push(frame);
            Ok(body)
        } else {
            let final_result = match frame.mode {
                LoopMode::Any | LoopMode::ForEach => Value::Bool(frame.success_count > 0),
                LoopMode::Every => Value::Bool(frame.success_count == frame.total_iterations),
            };
            self.set_reg(frame.result_reg, final_result)?;
            Ok(frame.loop_end)
        }
    }

    /// Write the next iteration's key/value into the registers.
    /// Returns `true` when an element was available.
    fn setup_next(
        registers: &mut [Value],
        state: &mut Iter,
        key_reg: u8,
        value_reg: u8,
    ) -> Result<bool, CelError> {
        fn put(registers: &mut [Value], index: u8, value: Value) -> Result<(), CelError> {
            let len = registers.len();
            registers.get_mut(usize::from(index)).map_or_else(
                || {
                    Err(CelError::Vm(alloc::format!(
                        "register {index} out of range ({len})"
                    )))
                },
                |slot| {
                    *slot = value;
                    Ok(())
                },
            )
        }
        match state {
            Iter::Array { items, index } => {
                if *index < items.len() {
                    if key_reg != value_reg {
                        put(registers, key_reg, Value::from(*index))?;
                    }
                    match items.get(*index).cloned() {
                        Some(item) => {
                            put(registers, value_reg, item)?;
                            Ok(true)
                        }
                        None => Ok(false),
                    }
                } else {
                    Ok(false)
                }
            }
            Iter::Object { obj, cursor } => match obj.next(cursor) {
                Some((key, value)) => {
                    if key_reg != value_reg {
                        put(registers, key_reg, key.clone())?;
                    }
                    put(registers, value_reg, value.clone())?;
                    Ok(true)
                }
                None => Ok(false),
            },
            Iter::Set { items, cursor } => match items.next(cursor) {
                Some(item) => {
                    if key_reg != value_reg {
                        put(registers, key_reg, item.clone())?;
                    }
                    put(registers, value_reg, item.clone())?;
                    Ok(true)
                }
                None => Ok(false),
            },
        }
    }

    // ----- comprehensions ------------------------------------------------------

    fn exec_comp_begin(
        &mut self,
        program: &Program,
        params_index: u16,
    ) -> Result<Option<usize>, CelError> {
        let p = program
            .instruction_data
            .get_comprehension_begin_params(params_index)
            .ok_or_else(|| {
                CelError::Vm(alloc::format!(
                    "comprehension params {params_index} out of range"
                ))
            })?;
        let initial_result = match p.mode {
            ComprehensionMode::Set => Value::new_set(),
            ComprehensionMode::Array => Value::new_array(),
            ComprehensionMode::Object => Object::new().into_value(),
        };
        self.set_reg(p.result_reg, initial_result)?;

        let auto_iterate = p.collection_reg != p.result_reg;
        let initial_iter: Option<Iter> = if auto_iterate {
            let source = self.get_reg(p.collection_reg)?.clone();
            match source {
                Value::Array(items) if !items.is_empty() => Some(Iter::Array { items, index: 0 }),
                Value::Object(obj) if !obj.is_empty() => {
                    let cursor = obj.cursor();
                    Some(Iter::Object { obj, cursor })
                }
                Value::Set(set) if !set.is_empty() => {
                    let cursor = set.cursor();
                    Some(Iter::Set { items: set, cursor })
                }
                _ => None,
            }
        } else {
            None
        };

        let mut frame = CompFrame {
            mode: p.mode.clone(),
            result_reg: p.result_reg,
            key_reg: p.key_reg,
            value_reg: p.value_reg,
            body_start: usize::from(p.body_start),
            comp_end: usize::from(p.comprehension_end),
            iter: initial_iter,
        };

        if !auto_iterate {
            // No iteration: the body runs once and falls through (the RVM
            // leaves `pc` unchanged here).
            self.comp_stack.push(frame);
            return Ok(None);
        }
        let next_pc = match frame.iter.as_mut() {
            Some(iter) => {
                if Self::setup_next(&mut self.registers, iter, frame.key_reg, frame.value_reg)? {
                    frame.body_start
                } else {
                    frame.iter = None;
                    frame.comp_end
                }
            }
            None => frame.comp_end,
        };
        self.comp_stack.push(frame);
        Ok(Some(next_pc))
    }

    /// Advance a comprehension to its next element (guard-failure path).
    fn advance_comprehension(
        registers: &mut [Value],
        frame: &mut CompFrame,
    ) -> Result<usize, CelError> {
        match frame.iter.as_mut() {
            Some(iter) => {
                iter.advance();
                if Self::setup_next(registers, iter, frame.key_reg, frame.value_reg)? {
                    Ok(frame.body_start)
                } else {
                    frame.iter = None;
                    Ok(frame.comp_end)
                }
            }
            None => Ok(frame.comp_end),
        }
    }

    fn exec_comp_yield(&mut self, value_reg: u8, key_reg: Option<u8>) -> Result<usize, CelError> {
        let Some(mut frame) = self.comp_stack.pop() else {
            return Err(CelError::Vm("no active comprehension".into()));
        };
        let value_to_add = self.get_reg(value_reg)?.clone();
        let key_value = match key_reg {
            Some(k) => Some(self.get_reg(k)?.clone()),
            None if matches!(frame.mode, ComprehensionMode::Object) => {
                Some(self.get_reg(frame.key_reg)?.clone())
            }
            _ => None,
        };

        let mut inserted = false;
        match (
            frame.mode.clone(),
            self.registers.get_mut(usize::from(frame.result_reg)),
        ) {
            (ComprehensionMode::Array, Some(Value::Array(arr))) => {
                crate::Rc::make_mut(arr).push(value_to_add);
                inserted = true;
            }
            (ComprehensionMode::Object, Some(Value::Object(obj))) => {
                if let Some(key) = key_value {
                    crate::Rc::make_mut(obj).insert(key, value_to_add);
                    inserted = true;
                }
            }
            (ComprehensionMode::Set, Some(Value::Set(set))) => {
                crate::Rc::make_mut(set).insert(value_to_add);
                inserted = true;
            }
            _ => {}
        }
        if !inserted {
            self.comp_stack.push(frame);
            return Err(CelError::Vm(
                "comprehension yield on non-matching result type".into(),
            ));
        }

        let next_pc = if let Some(iter) = frame.iter.as_mut() {
            iter.advance();
            if Self::setup_next(&mut self.registers, iter, frame.key_reg, frame.value_reg)? {
                frame.body_start
            } else {
                frame.iter = None;
                frame.comp_end
            }
        } else {
            frame.comp_end
        };
        self.comp_stack.push(frame);
        Ok(next_pc)
    }

    // ----- function rules (ternary / has) --------------------------------------

    fn exec_function_call(
        &mut self,
        program: &Program,
        params_index: u16,
        call_pc: usize,
    ) -> Result<usize, CelError> {
        let p = program
            .instruction_data
            .get_function_call_params(params_index)
            .ok_or_else(|| CelError::Vm(alloc::format!("function call params {params_index}")))?;
        let rule = program
            .rule_infos
            .get(usize::from(p.func_rule_index))
            .ok_or_else(|| CelError::Vm("rule index out of range".into()))?;
        let mut args: Vec<Value> = Vec::with_capacity(p.arg_count());
        for &r in p.arg_registers() {
            args.push(self.get_reg(r)?.clone());
        }
        let mut entries: Vec<usize> = Vec::new();
        for defs in rule.definitions.iter() {
            for &e in defs.iter() {
                entries.push(
                    usize::try_from(e).map_err(|_| CelError::Vm("bad body entry pc".into()))?,
                );
            }
        }

        // Swap out the caller's state (RVM register-window protocol).
        let saved_registers = mem::take(&mut self.registers);
        let saved_loop_stack = mem::take(&mut self.loop_stack);
        let saved_comp_stack = mem::take(&mut self.comp_stack);
        self.call_stack.push(CallFrame {
            return_pc: call_pc.saturating_add(1),
            dest: p.dest,
            result_reg: rule.result_reg,
            num_registers: usize::from(rule.num_registers),
            default_literal_idx: rule.default_literal_index,
            args,
            entries,
            entry_idx: 0,
            saved_registers,
            saved_loop_stack,
            saved_comp_stack,
        });
        self.begin_entry(program)
    }

    /// Build the register window for `frame.entry_idx` and return its entry
    /// pc; or finalize the call (default value) when no entries remain.
    fn begin_entry(&mut self, program: &Program) -> Result<usize, CelError> {
        let Some(frame) = self.call_stack.last_mut() else {
            return Err(CelError::Vm("no active call frame".into()));
        };
        match frame.entries.get(frame.entry_idx) {
            Some(&entry) => {
                let mut window = Vec::with_capacity(frame.num_registers);
                window.push(Value::Undefined);
                for a in &frame.args {
                    window.push(a.clone());
                }
                window.resize(frame.num_registers, Value::Undefined);
                self.registers = window;
                Ok(entry)
            }
            None => {
                // No compiled bodies: default literal or Undefined (RVM's
                // empty-definitions path).
                let result = frame
                    .default_literal_idx
                    .and_then(|idx| program.literals.get(usize::from(idx)).cloned())
                    .unwrap_or(Value::Undefined);
                self.finalize_call(result)
            }
        }
    }

    /// This definition failed (guard failure / Undefined result): try the
    /// next body entry, or finalize the call with Undefined.
    fn advance_definition(&mut self, program: &Program) -> Result<usize, CelError> {
        let Some(frame) = self.call_stack.last_mut() else {
            return Err(CelError::Vm("no active call frame".into()));
        };
        frame.entry_idx = frame.entry_idx.saturating_add(1);
        if frame.entry_idx < frame.entries.len() {
            self.begin_entry(program)
        } else {
            self.finalize_call(Value::Undefined)
        }
    }

    /// `RuleReturn`: the body finished; the result comes from the rule's
    /// result register (an Undefined result means "definition failed" — try
    /// the next entry, matching the RVM's first-success semantics).
    fn exec_rule_return(&mut self, program: &Program) -> Result<usize, CelError> {
        let Some(frame) = self.call_stack.last() else {
            return Err(CelError::Vm("rule return without call frame".into()));
        };
        let result = self
            .registers
            .get(usize::from(frame.result_reg))
            .cloned()
            .unwrap_or(Value::Undefined);
        if result == Value::Undefined {
            self.advance_definition(program)
        } else {
            self.finalize_call(result)
        }
    }

    /// Pop the call frame, restore the caller's state, and write the result.
    fn finalize_call(&mut self, result: Value) -> Result<usize, CelError> {
        let Some(frame) = self.call_stack.pop() else {
            return Err(CelError::Vm("call stack underflow".into()));
        };
        self.registers = frame.saved_registers;
        self.loop_stack = frame.saved_loop_stack;
        self.comp_stack = frame.saved_comp_stack;
        self.set_reg(frame.dest, result)?;
        Ok(frame.return_pc)
    }

    // ----- register access ------------------------------------------------------

    fn get_reg(&self, index: u8) -> Result<&Value, CelError> {
        self.registers.get(usize::from(index)).ok_or_else(|| {
            CelError::Vm(alloc::format!(
                "register {index} out of range ({})",
                self.registers.len()
            ))
        })
    }

    fn set_reg(&mut self, index: u8, value: Value) -> Result<(), CelError> {
        match self.registers.get_mut(usize::from(index)) {
            Some(slot) => {
                *slot = value;
                Ok(())
            }
            None => Err(CelError::Vm(alloc::format!(
                "register {index} out of range ({})",
                self.registers.len()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cel::compile_cel;

    fn eval_fast(expr: &str, vars: &[(&str, Value)], input: Value) -> Result<Value, CelError> {
        let prog = compile_cel(expr).map_err(|e| CelError::Compile(e.to_string()))?;
        let mut ev = CelFastEvaluator::new(prog.program.clone(), 0);
        let mut ctx = Map::new();
        for (k, v) in vars {
            ctx.insert(k.to_string(), v.clone());
        }
        ev.set_context(ctx);
        ev.set_input(input);
        // Map Undefined -> Runtime exactly like `CelProgram::evaluate(_fast)`
        // does, so both sides compare at the public-API level.
        ev.evaluate().and_then(|v| {
            if matches!(v, Value::Undefined) {
                Err(CelError::Runtime("expression evaluated to an error".into()))
            } else {
                Ok(v)
            }
        })
    }

    fn eval_rego(expr: &str, vars: &[(&str, Value)], input: Value) -> Result<Value, CelError> {
        let prog = compile_cel(expr).map_err(|e| CelError::Compile(e.to_string()))?;
        let mut ctx = Map::new();
        for (k, v) in vars {
            ctx.insert(k.to_string(), v.clone());
        }
        prog.evaluate(ctx, input)
    }

    fn same(a: &Result<Value, CelError>, b: &Result<Value, CelError>) -> bool {
        match (a, b) {
            (Ok(x), Ok(y)) => x == y,
            (Err(_), Err(_)) => true,
            _ => false,
        }
    }

    fn assert_both(expr: &str, vars: &[(&str, Value)]) {
        let a = eval_fast(expr, vars, Value::Null);
        let b = eval_rego(expr, vars, Value::Null);
        assert!(
            same(&a, &b),
            "mismatch for {expr:?} with {vars:?}: fast={a:?} rego={b:?}"
        );
    }

    #[test]
    fn fast_matches_rego_vm_smoke() {
        assert_both("x1 + x2", &[("x1", Value::from(1)), ("x2", Value::from(2))]);
        assert_both("b ? 1 : 2", &[("b", Value::from(true))]);
        assert_both("b ? 1 : 2", &[("b", Value::from(false))]);
        assert_both("s.startsWith(\"c\")", &[("s", Value::from("cel"))]);
        assert_both("[x | x in [1, 2, 3], x > 1]", &[]);
        assert_both("1 ? 2 : 3", &[]);
        let a = eval_fast("1 / 0 > 0 ? 1 : 2", &[], Value::Null);
        let b = eval_rego("1 / 0 > 0 ? 1 : 2", &[], Value::Null);
        assert!(
            same(&a, &b),
            "ternary over error should match: fast={a:?} rego={b:?}"
        );
    }
}
