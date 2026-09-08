// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! CEL → RVM compiler.
//!
//! Strategy (see CEL-PLAN.md):
//! - A flat `main` stream (entry point PC 0) for the top-level expression.
//! - All operators go through `cel.*` builtins, which implement the
//!   value-based error model (`Ok(Value::Undefined)` on failure).
//! - Ternaries compile to 1-argument *function rules* with two guarded body
//!   entry points (true/false), called via `FunctionCall`.
//! - Context variables compile to `LoadVar`: one lookup per distinct
//!   variable per execution (slots resolved at entry), not per reference.
//
// This is a hand-written code generator: it necessarily tracks instruction
// offsets (arithmetic) and indexes the literal/parameter tables it builds.
// The crate's global denies for these lints are relaxed here, matching the
// targeted allows used by the other language compilers.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::shadow_unrelated
)]

use crate::languages::cel::ast::{CelBinaryOp, CelExpr, CelUnaryOp, LiteralKind, MacroKind};
use crate::languages::cel::error::CelError;
use crate::lexer::Span;
use crate::rvm::instructions::{
    ArrayCreateParams, BuiltinCallParams, ChainedIndexParams, ComprehensionBeginParams,
    ComprehensionMode, FunctionCallParams, GuardMode, LiteralOrRegister, LoopMode, LoopStartParams,
};
use crate::rvm::program::{BuiltinInfo, Program, RuleInfo, RuleType, SpanInfo};
use crate::rvm::Instruction;
use crate::{Map, Rc, Value};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;

/// Window slot of the branch condition (function argument 0; slot 0 is the
/// VM's padding register).
const COND_SLOT: u8 = 1;

/// What a comprehension body yields for each successful iteration.
enum CompResult<'a> {
    /// A compiled result expression (list comprehension / map transform).
    Expr(&'a CelExpr),
    /// The iteration value itself.
    IterValue,
    /// A key/value pair (map comprehension).
    Map {
        key: &'a CelExpr,
        value: &'a CelExpr,
    },
}

/// Which quantifier macro a fold loop lowers (`all`, `exists`,
/// `exists_one`); see [`Compiler::emit_quantifier_loop`].
#[derive(Clone, Copy)]
enum QuantKind {
    All,
    Exists,
    ExistsOne,
}

/// Compile a parsed CEL expression to an RVM program with a `main` entry
/// point at PC 0.
pub fn compile(ast: &CelExpr) -> Result<Program, CelError> {
    let mut c = Compiler::new();
    c.compile_root(ast)?;
    c.finish()
}

/// A pending guarded function rule (ternary or `has` check).
struct BranchRule {
    name: String,
    /// Entry point PCs of the two body definitions.
    bodies: [u32; 2],
    /// Window register that receives each body's result.
    result_reg: u8,
    /// What the rule computes (guards key off argument slot 1).
    kind: BranchKind,
    span: Span,
}

/// The two guarded definitions of a branch rule.
#[derive(Clone)]
enum BranchKind {
    /// `c ? a : b`: slot 1 is the condition; body 0 guards on `true`, body 1
    /// on `false`; an errored (`Undefined`) condition matches neither.
    Ternary {
        if_true: Box<CelExpr>,
        if_false: Box<CelExpr>,
    },
    /// `has(e)`: slot 1 is the probed value; body 0 (any concrete value,
    /// including `null` and `false`) yields `true`, body 1 (only
    /// `Undefined`) yields `false`.
    Has,
}

struct Compiler {
    program: Program,
    register_counter: u8,
    high_water: u8,
    builtin_index: Map<(String, u16), u16>,
    source_index: Option<usize>,
    branches: Vec<BranchRule>,
    branch_counter: u32,
    /// Loop-variable bindings for comprehension/quantifier bodies:
    /// variable name → register holding the iteration value.
    var_bindings: Vec<(String, u8)>,
}

impl Compiler {
    fn new() -> Self {
        Self {
            program: Program::default(),
            register_counter: 0,
            high_water: 0,
            builtin_index: Map::new(),
            source_index: None,
            branches: Vec::new(),
            branch_counter: 0,
            var_bindings: Vec::new(),
        }
    }

    // ── infrastructure ────────────────────────────────────────────────

    fn alloc(&mut self) -> Result<u8, CelError> {
        if self.register_counter == u8::MAX {
            return Err(CelError::Compile(
                "register file exhausted (256 registers)".into(),
            ));
        }
        let r = self.register_counter;
        self.register_counter = self.register_counter.saturating_add(1);
        if self.register_counter > self.high_water {
            self.high_water = self.register_counter;
        }
        Ok(r)
    }

    fn span_info(&mut self, span: &Span) -> SpanInfo {
        let idx = match self.source_index {
            Some(i) => i,
            None => {
                let i = self.program.add_source(
                    span.source.get_path().to_string(),
                    span.source.get_contents().to_string(),
                );
                self.source_index = Some(i);
                i
            }
        };
        SpanInfo::from_lexer_span(span, idx)
    }

    fn emit(&mut self, instr: Instruction, span: &Span) {
        let si = self.span_info(span);
        self.program.add_instruction(instr, Some(si));
    }

    const fn pc(&self) -> u32 {
        self.program.instructions.len() as u32
    }

    fn load_literal(&mut self, v: Value, span: &Span) -> Result<u8, CelError> {
        let idx = u16::try_from(self.program.add_literal_typed(v))
            .map_err(|_| CelError::Compile("literal table exceeds u16 index space".into()))?;
        let dest = self.alloc()?;
        self.emit(
            Instruction::Load {
                dest,
                literal_idx: idx,
            },
            span,
        );
        Ok(dest)
    }

    /// Emit a `cel.*` builtin call; the destination register holds the
    /// result (or `Undefined` for a CEL error).
    fn builtin(&mut self, name: &str, args: &[u8], span: &Span) -> Result<u8, CelError> {
        // Fast path: 2-argument string builtins become `CelString`
        // register-to-register instructions, bypassing the builtin-call
        // machinery (identical semantics, including `Undefined` on
        // non-string operands).
        if args.len() == 2 {
            use crate::rvm::instructions::{CelStringOp, Instruction as Ins};
            if name == "cel.in" {
                // `x in y`: membership over lists/maps/sets.
                if let (Some(key), Some(container)) = (args.first(), args.get(1)) {
                    let dest = self.alloc()?;
                    self.emit(
                        Ins::CelIn {
                            dest,
                            key: *key,
                            container: *container,
                        },
                        span,
                    );
                    return Ok(dest);
                }
            }
            let op = match name {
                "cel.starts_with" => Some(CelStringOp::StartsWith),
                "cel.contains" => Some(CelStringOp::Contains),
                "cel.ends_with" => Some(CelStringOp::EndsWith),
                _ => None,
            };
            if let (Some(op), Some(left), Some(right)) = (op, args.first(), args.get(1)) {
                let dest = self.alloc()?;
                self.emit(
                    Ins::CelString {
                        dest,
                        left: *left,
                        right: *right,
                        op,
                    },
                    span,
                );
                return Ok(dest);
            }
        }
        // Fast path: 1-argument builtins become `CelUnary` instructions.
        if args.len() == 1 {
            use crate::rvm::instructions::{CelUnaryOp, Instruction as Ins};
            let op = match name {
                "cel.size" => Some(CelUnaryOp::Size),
                "cel.isEmpty" => Some(CelUnaryOp::IsEmpty),
                _ => None,
            };
            if let (Some(op), Some(src)) = (op, args.first()) {
                let dest = self.alloc()?;
                self.emit(
                    Ins::CelUnary {
                        dest,
                        src: *src,
                        op,
                    },
                    span,
                );
                return Ok(dest);
            }
        }
        if args.len() > 8 {
            return Err(CelError::Compile(format!(
                "call to `{name}` exceeds the 8-argument limit"
            )));
        }
        let num_args = u16::try_from(args.len()).unwrap_or(u16::MAX);
        let key = (name.to_string(), num_args);
        let bidx = match self.builtin_index.get(&key) {
            Some(i) => *i,
            None => {
                let i = self.program.add_builtin_info(BuiltinInfo {
                    name: name.to_string(),
                    num_args,
                });
                self.builtin_index.insert(key, i);
                i
            }
        };
        let dest = self.alloc()?;
        let mut slots = [0_u8; 8];
        for (slot, a) in slots.iter_mut().zip(args.iter()) {
            *slot = *a;
        }
        let params_index = self.program.add_builtin_call_params(BuiltinCallParams {
            dest,
            builtin_index: bidx,
            num_args: args.len() as u8,
            args: slots,
        });
        self.emit(Instruction::BuiltinCall { params_index }, span);
        Ok(dest)
    }

    /// Emit a `CelBinary` fast-path instruction for a pure (non-short-circuit)
    /// CEL binary operator: evaluated directly register-to-register in the
    /// VM, bypassing the builtin-call machinery.
    fn cel_binary(
        &mut self,
        op: crate::rvm::instructions::CelBinaryOp,
        l: u8,
        r: u8,
        span: &Span,
    ) -> Result<u8, CelError> {
        let dest = self.alloc()?;
        self.emit(
            Instruction::CelBinary {
                dest,
                left: l,
                right: r,
                op,
            },
            span,
        );
        Ok(dest)
    }

    /// Like [`builtin`] but writes the result into the given register,
    /// which may also appear among the arguments (in-place folds).
    fn builtin_into(
        &mut self,
        name: &str,
        dest: u8,
        args: &[u8],
        span: &Span,
    ) -> Result<(), CelError> {
        if args.len() > 8 {
            return Err(CelError::Compile(format!(
                "call to `{name}` exceeds the 8-argument limit"
            )));
        }
        let num_args = u16::try_from(args.len()).unwrap_or(u16::MAX);
        let key = (name.to_string(), num_args);
        let bidx = match self.builtin_index.get(&key) {
            Some(i) => *i,
            None => {
                let i = self.program.add_builtin_info(BuiltinInfo {
                    name: name.to_string(),
                    num_args,
                });
                self.builtin_index.insert(key, i);
                i
            }
        };
        let mut slots = [0_u8; 8];
        for (slot, a) in slots.iter_mut().zip(args.iter()) {
            *slot = *a;
        }
        let params_index = self.program.add_builtin_call_params(BuiltinCallParams {
            dest,
            builtin_index: bidx,
            num_args: args.len() as u8,
            args: slots,
        });
        self.emit(Instruction::BuiltinCall { params_index }, span);
        Ok(())
    }

    /// Slot for a context variable: the index of its name in the program's
    /// `var_slots` table (appended on first sight). `LoadVar` copies the
    /// resolved slot value into a register — one context lookup per
    /// distinct variable per execution, instead of one per reference.
    fn var_slot(&mut self, name: &str) -> Result<u16, CelError> {
        if let Some(i) = self.program.var_slots.iter().position(|n| n == name) {
            return u16::try_from(i)
                .map_err(|_| CelError::Compile("too many context variables".into()));
        }
        let i = self.program.var_slots.len();
        self.program.var_slots.push(name.to_string());
        u16::try_from(i).map_err(|_| CelError::Compile("too many context variables".into()))
    }

    /// Load the VM input value (bound to CEL's conventional `input` variable).
    fn load_input(&mut self, span: &Span) -> Result<u8, CelError> {
        let dest = self.alloc()?;
        self.emit(Instruction::LoadInput { dest }, span);
        Ok(dest)
    }

    /// Chained index: a root register plus literal and/or register keys.
    /// Lenient: a missing key yields `Undefined` (the CEL error value).
    fn chained_index(
        &mut self,
        root: u8,
        path: Vec<LiteralOrRegister>,
        span: &Span,
    ) -> Result<u8, CelError> {
        let dest = self.alloc()?;
        let params_index =
            self.program
                .instruction_data
                .add_chained_index_params(ChainedIndexParams {
                    dest,
                    root,
                    path_components: path,
                });
        self.emit(Instruction::ChainedIndex { params_index }, span);
        Ok(dest)
    }

    /// Build a list value from registers (variadic-argument wrappers such
    /// as `concat`). Any `Undefined` element propagates to the result.
    fn array_from_regs(&mut self, regs: &[u8], span: &Span) -> Result<u8, CelError> {
        let dest = self.alloc()?;
        let params_index =
            self.program
                .instruction_data
                .add_array_create_params(ArrayCreateParams {
                    dest,
                    elements: regs.to_vec(),
                });
        self.emit(Instruction::ArrayCreate { params_index }, span);
        Ok(dest)
    }

    // ── entry point ───────────────────────────────────────────────────

    fn compile_root(&mut self, ast: &CelExpr) -> Result<(), CelError> {
        let reg = self.emit_expr(ast)?;
        self.emit(Instruction::Return { value: reg }, ast.span());
        Ok(())
    }

    fn finish(mut self) -> Result<Program, CelError> {
        // Emit branch-rule bodies after the main stream. A body may itself
        // contain a ternary/`has`, which appends a new branch while emitting
        // (the rule index is reserved up front), so keep going until every
        // branch — including ones added mid-emission — has a body.
        let mut i = 0;
        while i < self.branches.len() {
            let (b0, b1) = self.emit_branch_bodies(i)?;
            self.branches[i].bodies = [b0, b1];
            i += 1;
        }

        let hwm = self.high_water.max(2);
        for (i, branch) in self.branches.iter().enumerate() {
            self.program.rule_infos[i] = RuleInfo::new_function(
                branch.name.clone(),
                RuleType::Complete,
                Rc::new(vec![vec![branch.bodies[0]], vec![branch.bodies[1]]]),
                vec!["cond".to_string()],
                branch.result_reg,
                hwm,
            );
        }

        self.program.main_entry_point = 0;
        self.program.entry_points.insert("main".to_string(), 0);
        self.program.dispatch_window_size = hwm;
        self.program.max_rule_window_size = hwm;

        if !self.program.builtin_info_table.is_empty() {
            self.program
                .initialize_resolved_builtins()
                .map_err(|e| CelError::Compile(e.to_string()))?;
        }

        self.program.validate_limits().map_err(CelError::Compile)?;

        Ok(self.program)
    }

    // ── branch rules (ternaries) ──────────────────────────────────────

    /// Compile `c ? a : b` as a function-rule call with guarded bodies.
    fn compile_ternary(
        &mut self,
        cond: &CelExpr,
        if_true: &CelExpr,
        if_false: &CelExpr,
        span: &Span,
    ) -> Result<u8, CelError> {
        let c = self.emit_expr(cond)?;
        let cb = self.builtin("cel.to_bool", &[c], span)?;

        let rule_index = self.program.rule_infos.len() as u16;
        let result_reg = self.alloc()?;
        self.branch_counter += 1;
        let name = format!("__cel_branch_{}", self.branch_counter);
        self.branches.push(BranchRule {
            name: name.clone(),
            bodies: [0, 0],
            result_reg,
            kind: BranchKind::Ternary {
                if_true: Box::new(if_true.clone()),
                if_false: Box::new(if_false.clone()),
            },
            span: span.clone(),
        });
        // Reserve the rule slot; `finish` fills in the bodies.
        self.program.rule_infos.push(RuleInfo::new_function(
            name,
            RuleType::Complete,
            Rc::new(Vec::new()),
            vec!["cond".to_string()],
            result_reg,
            2,
        ));

        let dest = self.alloc()?;
        let mut slots = [0_u8; 8];
        slots[0] = cb;
        let params_index = self.program.add_function_call_params(FunctionCallParams {
            dest,
            func_rule_index: rule_index,
            num_args: 1,
            args: slots,
        });
        self.emit(Instruction::FunctionCall { params_index }, span);
        Ok(dest)
    }

    /// Emit the two guarded bodies of branch `i`. Returns the body start
    /// PCs.
    fn emit_branch_bodies(&mut self, i: usize) -> Result<(u32, u32), CelError> {
        let span = self.branches[i].span.clone();
        let result_reg = self.branches[i].result_reg;
        let kind = self.branches[i].kind.clone();

        match kind {
            BranchKind::Has => {
                // Body 0: the probed value is a concrete value (present).
                let b0 = self.pc();
                self.emit(
                    Instruction::Guard {
                        register: COND_SLOT,
                        mode: GuardMode::NotUndefined,
                    },
                    &span,
                );
                let v = self.load_literal(Value::Bool(true), &span)?;
                self.emit(
                    Instruction::Move {
                        dest: result_reg,
                        src: v,
                    },
                    &span,
                );
                self.emit(Instruction::RuleReturn {}, &span);

                // Body 1: only reached for `Undefined` (absent/errored).
                // `Not` passes on `Undefined` and never re-matches a value
                // (body 0 always wins first).
                let b1 = self.pc();
                self.emit(
                    Instruction::Guard {
                        register: COND_SLOT,
                        mode: GuardMode::Not,
                    },
                    &span,
                );
                let v = self.load_literal(Value::Bool(false), &span)?;
                self.emit(
                    Instruction::Move {
                        dest: result_reg,
                        src: v,
                    },
                    &span,
                );
                self.emit(Instruction::RuleReturn {}, &span);

                Ok((b0, b1))
            }
            BranchKind::Ternary { if_true, if_false } => {
                // Body 0: condition is `true`.
                let b0 = self.pc();
                self.emit(
                    Instruction::Guard {
                        register: COND_SLOT,
                        mode: GuardMode::Condition,
                    },
                    &span,
                );
                let v = self.emit_expr(if_true.as_ref())?;
                self.emit(
                    Instruction::Move {
                        dest: result_reg,
                        src: v,
                    },
                    &span,
                );
                self.emit(Instruction::RuleReturn {}, &span);

                // Body 1: condition is `false` (both guards fail on
                // `Undefined`, so an errored condition yields the CEL error
                // value).
                let b1 = self.pc();
                self.emit(
                    Instruction::Guard {
                        register: COND_SLOT,
                        mode: GuardMode::NotUndefined,
                    },
                    &span,
                );
                self.emit(
                    Instruction::Guard {
                        register: COND_SLOT,
                        mode: GuardMode::Not,
                    },
                    &span,
                );
                let v = self.emit_expr(if_false.as_ref())?;
                self.emit(
                    Instruction::Move {
                        dest: result_reg,
                        src: v,
                    },
                    &span,
                );
                self.emit(Instruction::RuleReturn {}, &span);

                Ok((b0, b1))
            }
        }
    }

    // ── `has` presence checks ─────────────────────────────────────────

    /// Compile `has(e)` as a function-rule call: the probed value is passed
    /// as the argument; the guarded bodies distinguish a concrete value
    /// (present → `true`) from the `Undefined` error value (absent →
    /// `false`). A builtin cannot be used because the VM short-circuits
    /// builtin calls whose arguments are `Undefined`.
    fn compile_has(&mut self, value: u8, span: &Span) -> Result<u8, CelError> {
        let rule_index = self.program.rule_infos.len() as u16;
        let result_reg = self.alloc()?;
        self.branch_counter += 1;
        let name = format!("__cel_has_{}", self.branch_counter);
        self.branches.push(BranchRule {
            name: name.clone(),
            bodies: [0, 0],
            result_reg,
            kind: BranchKind::Has,
            span: span.clone(),
        });
        self.program.rule_infos.push(RuleInfo::new_function(
            name,
            RuleType::Complete,
            Rc::new(Vec::new()),
            vec!["value".to_string()],
            result_reg,
            2,
        ));

        let dest = self.alloc()?;
        let mut slots = [0_u8; 8];
        slots[0] = value;
        let params_index = self.program.add_function_call_params(FunctionCallParams {
            dest,
            func_rule_index: rule_index,
            num_args: 1,
            args: slots,
        });
        self.emit(Instruction::FunctionCall { params_index }, span);
        Ok(dest)
    }

    // ── expression compilation ────────────────────────────────────────

    fn emit_expr(&mut self, e: &CelExpr) -> Result<u8, CelError> {
        match e {
            CelExpr::Literal(kind, span) => match kind {
                LiteralKind::Bool(b) => self.load_literal(Value::Bool(*b), span),
                LiteralKind::Null => self.load_literal(Value::Null, span),
                LiteralKind::Number(n) => self.load_literal(n.clone(), span),
                LiteralKind::String(s) => self.load_literal(Value::String(s.clone().into()), span),
            },
            CelExpr::Ident(name, span) => {
                // Loop variables (comprehensions/quantifiers) resolve to the
                // register bound for them; `input` loads the VM input value;
                // anything else is a context variable resolved once per
                // execution via its `var_slots` slot.
                if let Some((_, reg)) = self.var_bindings.iter().rev().find(|(n, _)| n == name) {
                    return Ok(*reg);
                }
                if name == "input" {
                    return self.load_input(span);
                }
                let var_slot = self.var_slot(name)?;
                let dest = self.alloc()?;
                self.emit(Instruction::LoadVar { dest, var_slot }, span);
                Ok(dest)
            }
            CelExpr::List { elements, span } => {
                // The VM caps a single builtin call at 8 arguments; build
                // longer literals in 8-element chunks (chunked list_create
                // + list_extend) instead of one append per element.
                if elements.len() <= 8 {
                    let mut regs = Vec::with_capacity(elements.len());
                    for elem in elements {
                        regs.push(self.emit_expr(elem)?);
                    }
                    match regs.is_empty() {
                        true => self.load_literal(Value::new_array(), span),
                        false => Ok(self.builtin("cel.list_create", &regs, span)?),
                    }
                } else {
                    let mut regs: Vec<u8> = Vec::new();
                    let mut cur: Option<u8> = None;
                    for elem in elements {
                        regs.push(self.emit_expr(elem)?);
                        if regs.len() == 8 {
                            let chunk = self.builtin("cel.list_create", &regs, span)?;
                            cur = Some(match cur {
                                Some(c) => self.builtin("cel.list_extend", &[c, chunk], span)?,
                                None => chunk,
                            });
                            regs.clear();
                        }
                    }
                    if !regs.is_empty() {
                        let chunk = self.builtin("cel.list_create", &regs, span)?;
                        cur = Some(match cur {
                            Some(c) => self.builtin("cel.list_extend", &[c, chunk], span)?,
                            None => chunk,
                        });
                    }
                    cur.map_or_else(|| self.load_literal(Value::new_array(), span), Ok)
                }
            }
            CelExpr::Map { pairs, span } => {
                // The VM caps a single builtin call at 8 arguments (4 pairs);
                // build larger literals by merging one-pair maps.
                if pairs.len() <= 4 {
                    let mut regs = Vec::with_capacity(pairs.len() * 2);
                    for (k, v) in pairs {
                        regs.push(self.emit_expr(k)?);
                        regs.push(self.emit_expr(v)?);
                    }
                    self.builtin("cel.map_create", &regs, span)
                } else {
                    let mut regs = Vec::new();
                    for (k, v) in pairs.iter().take(4) {
                        regs.push(self.emit_expr(k)?);
                        regs.push(self.emit_expr(v)?);
                    }
                    let mut cur = self.builtin("cel.map_create", &regs, span)?;
                    for (k, v) in pairs.iter().skip(4) {
                        let kreg = self.emit_expr(k)?;
                        let vreg = self.emit_expr(v)?;
                        let pair = self.builtin("cel.map_create", &[kreg, vreg], span)?;
                        cur = self.builtin("cel.merge", &[cur, pair], span)?;
                    }
                    Ok(cur)
                }
            }
            CelExpr::Unary { op, operand, span } => {
                let a = self.emit_expr(operand)?;
                self.builtin(
                    match op {
                        CelUnaryOp::Neg => "cel.neg",
                        CelUnaryOp::Not => "cel.not",
                    },
                    &[a],
                    span,
                )
            }
            CelExpr::Binary { op, lhs, rhs, span } => {
                let l = self.emit_expr(lhs)?;
                let r = self.emit_expr(rhs)?;
                if let Some(vop) = vm_binary_op(*op) {
                    // Pure operators take the `CelBinary` fast path: direct
                    // register-to-register evaluation in the VM with the
                    // same CEL operator cores (no builtin-call overhead).
                    self.cel_binary(vop, l, r, span)
                } else {
                    // `&&` / `||`: the VM short-circuits a builtin call when
                    // any argument is `Undefined`. Coalesce *both*
                    // operands' error value to the `Null` sentinel;
                    // `cel.and` / `cel.or` use it to implement CEL's
                    // error-absorbing semantics: `false && e` -> false,
                    // `true || e` -> true, and an errored LHS absorbs to the
                    // RHS (`e || true` -> true).
                    self.emit(Instruction::CoalesceUndefinedToNull { register: l }, span);
                    self.emit(Instruction::CoalesceUndefinedToNull { register: r }, span);
                    self.builtin(binary_name(*op), &[l, r], span)
                }
            }
            CelExpr::In {
                subject,
                container,
                span,
            } => {
                let s = self.emit_expr(subject)?;
                let c = self.emit_expr(container)?;
                self.builtin("cel.in", &[s, c], span)
            }
            CelExpr::Field {
                target,
                fields,
                span,
            } => {
                let root = self.emit_expr(target)?;
                let mut path = Vec::with_capacity(fields.len());
                for f in fields {
                    path.push(LiteralOrRegister::Literal(
                        u16::try_from(self.program.add_literal_typed(Value::from(f.as_str())))
                            .map_err(|_| CelError::Compile("literal table full".into()))?,
                    ));
                }
                self.chained_index(root, path, span)
            }
            CelExpr::Index {
                target,
                indices,
                span,
            } => {
                let mut cur = self.emit_expr(target)?;
                for idx in indices {
                    let key = self.emit_expr(idx)?;
                    cur = self.builtin("cel.index_op", &[cur, key], span)?;
                }
                Ok(cur)
            }
            CelExpr::Call {
                function,
                args,
                span,
            } => {
                let mut regs = Vec::with_capacity(args.len());
                for a in args {
                    regs.push(self.emit_expr(a)?);
                }
                if function == "concat" {
                    // `concat` is variadic in CEL; the builtin consumes a
                    // list, so gather the arguments first.
                    let list = self.array_from_regs(&regs, span)?;
                    return self.builtin("cel.concat", &[list], span);
                }
                let name = cel_call_name(function, args.len());
                if crate::builtins::BUILTINS.get(name.as_str()).is_none() {
                    // Unknown function: a *runtime* error (CEL reports
                    // unresolved calls at evaluation time), so `&&`/`||`
                    // error absorption can still apply.
                    let name_reg = self.load_literal(Value::from(function.to_string()), span)?;
                    return self.builtin("cel.missing", &[name_reg], span);
                }
                self.builtin(&name, &regs, span)
            }
            CelExpr::Ternary {
                condition,
                if_true,
                if_false,
                span,
            } => self.compile_ternary(condition, if_true, if_false, span),
            CelExpr::Has {
                target,
                fields,
                index,
                span,
            } => {
                let root = self.emit_expr(target)?;
                let mut path = Vec::new();
                for f in fields {
                    path.push(LiteralOrRegister::Literal(
                        u16::try_from(self.program.add_literal_typed(Value::from(f.as_str())))
                            .map_err(|_| CelError::Compile("literal table full".into()))?,
                    ));
                }
                if let Some(idx) = index {
                    path.push(LiteralOrRegister::Register(self.emit_expr(idx)?));
                }
                let v = if path.is_empty() {
                    root
                } else {
                    self.chained_index(root, path, span)?
                };
                self.compile_has(v, span)
            }
            CelExpr::Comprehension {
                iter_var,
                iter_target,
                result,
                value,
                predicates,
                span,
            } => {
                let collection = self.emit_expr(iter_target)?;
                let value_reg = self.alloc()?;
                // Predicate errors must propagate: fold them into an error
                // state and finalize it after the comprehension.
                let state_reg = self.load_literal(Value::from(false), span)?;
                let comp = match value {
                    Some(v) => self.emit_comprehension(
                        collection,
                        iter_var,
                        value_reg,
                        CompResult::Map {
                            key: result,
                            value: v,
                        },
                        predicates,
                        true,
                        Some(state_reg),
                        span,
                    )?,
                    None => self.emit_comprehension(
                        collection,
                        iter_var,
                        value_reg,
                        CompResult::Expr(result),
                        predicates,
                        false,
                        Some(state_reg),
                        span,
                    )?,
                };
                let finished = self.builtin("cel.filter_finish", &[state_reg, comp], span)?;
                // A comprehension over a non-collection target is a CEL
                // error; the machinery would otherwise yield an empty result.
                let chk = self.builtin("cel.is_iterable", &[collection], span)?;
                self.builtin("cel.select", &[chk, finished], span)
            }
            CelExpr::Macro {
                kind,
                target,
                iter_var,
                body,
                filter,
                span,
            } => self.compile_macro(*kind, target, iter_var, body, filter.as_deref(), span),
        }
    }

    // ── comprehensions ────────────────────────────────────────────────

    /// Emit a comprehension over a pre-compiled collection. The iteration
    /// value is bound to `value_reg` (and to the loop variable `iter_var` for
    /// the duration of the body); a failing predicate guard skips the
    /// yield (handled by the comprehension machinery).
    #[allow(clippy::too_many_arguments)]
    fn emit_comprehension(
        &mut self,
        collection: u8,
        iter_var: &str,
        value_reg: u8,
        result: CompResult<'_>,
        predicates: &[CelExpr],
        is_map: bool,
        fold_state: Option<u8>,
        span: &Span,
    ) -> Result<u8, CelError> {
        let result_reg = self.alloc()?;
        let key_reg = self.alloc()?;

        let mode = if is_map {
            ComprehensionMode::Object
        } else {
            ComprehensionMode::Array
        };
        let params_index = self
            .program
            .add_comprehension_begin_params(ComprehensionBeginParams {
                mode,
                collection_reg: collection,
                result_reg,
                key_reg,
                value_reg,
                body_start: 0,
                comprehension_end: 0,
            });
        self.emit(Instruction::ComprehensionBegin { params_index }, span);

        let body_start = self.pc() as u16;
        // The iteration variable is the entry key for maps and the element
        // otherwise (CEL spec); dispatch per iteration.
        let var_reg = self.builtin("cel.entry", &[collection, key_reg, value_reg], span)?;
        self.var_bindings.push((iter_var.to_string(), var_reg));
        for pred in predicates {
            let pv = self.emit_expr(pred)?;
            if let Some(state) = fold_state {
                // Coalesce an errored predicate to `Null` and record it in
                // the error state before the guard discards it.
                self.emit(Instruction::CoalesceUndefinedToNull { register: pv }, span);
                self.builtin_into("cel.filter_fold", state, &[state, pv], span)?;
            }
            self.emit(
                Instruction::Guard {
                    register: pv,
                    mode: GuardMode::Condition,
                },
                span,
            );
        }
        let (rv, kv) = match &result {
            CompResult::Expr(e) => (self.emit_expr(e)?, None),
            CompResult::IterValue => {
                let dest = self.alloc()?;
                self.emit(Instruction::Move { dest, src: var_reg }, span);
                (dest, None)
            }
            CompResult::Map { key, value } => {
                let k = self.emit_expr(key)?;
                let v = self.emit_expr(value)?;
                (v, Some(k))
            }
        };
        self.var_bindings.pop();
        if let Some(state) = fold_state {
            // An errored transform result must poison the error state
            // (CEL: "any evaluation error for any element causes the
            // macro to raise an error").
            let mut poison = |pv: u8| -> Result<(), CelError> {
                self.emit(Instruction::CoalesceUndefinedToNull { register: pv }, span);
                self.builtin_into("cel.filter_fold", state, &[state, pv], span)
            };
            poison(rv)?;
            if let Some(k) = kv {
                poison(k)?;
            }
        }
        if let Some(k) = kv {
            self.emit(
                Instruction::ComprehensionYield {
                    value_reg: rv,
                    key_reg: Some(k),
                },
                span,
            );
        } else {
            self.emit(
                Instruction::ComprehensionYield {
                    value_reg: rv,
                    key_reg: None,
                },
                span,
            );
        }
        self.emit(Instruction::ComprehensionEnd {}, span);
        let comprehension_end = self.pc() as u16;

        self.program
            .update_comprehension_begin_params(params_index, |p| {
                p.body_start = body_start;
                p.comprehension_end = comprehension_end;
            });

        Ok(result_reg)
    }

    /// A `ForEach` quantifier loop: `LoopStart` + a fold body. Each
    /// predicate result (coalesced: error -> `Null`) is folded into a state
    /// register with the CEL error-absorbing semantics of the macro, and the
    /// final state is resolved by the matching `*_finish` builtin:
    ///   all:        false > error > true     (identity: true)
    ///   exists:     true  > error > false    (identity: false)
    ///   exists_one: exactly one true and the rest false; any error is an
    ///                error (state: 0/1/2 true-count, error -> `Null`)
    /// Non-collection targets are handled by the caller's `cel.is_iterable`
    /// wrapper, which does produce the CEL error value.
    fn emit_quantifier_loop(
        &mut self,
        collection: u8,
        iter_var: &str,
        predicate: &CelExpr,
        kind: QuantKind,
        span: &Span,
    ) -> Result<u8, CelError> {
        let (identity, fold, finish) = match kind {
            QuantKind::All => (Value::from(true), "cel.all_fold", "cel.all_finish"),
            QuantKind::Exists => (Value::from(false), "cel.exists_fold", "cel.exists_finish"),
            QuantKind::ExistsOne => (
                Value::from(0),
                "cel.exists_one_fold",
                "cel.exists_one_finish",
            ),
        };
        let state_reg = self.load_literal(identity, span)?;
        let key_reg = self.alloc()?;
        let value_reg = self.alloc()?;
        let result_reg = self.alloc()?;

        let params_index = self.program.add_loop_params(LoopStartParams {
            mode: LoopMode::ForEach,
            collection,
            key_reg,
            value_reg,
            result_reg,
            body_start: 0,
            loop_end: 0,
        });
        self.emit(Instruction::LoopStart { params_index }, span);

        let body_start = self.pc() as u16;
        // The iteration variable is the entry key for maps and the element
        // otherwise (CEL spec); dispatch per iteration.
        let var_reg = self.builtin("cel.entry", &[collection, key_reg, value_reg], span)?;
        self.var_bindings.push((iter_var.to_string(), var_reg));
        let pv = self.emit_expr(predicate)?;
        self.var_bindings.pop();
        // An errored predicate (Undefined) is coalesced to a `Null`
        // sentinel so the fold builtin sees it without being
        // short-circuited by the VM.
        self.emit(Instruction::CoalesceUndefinedToNull { register: pv }, span);
        self.builtin_into(fold, state_reg, &[state_reg, pv], span)?;

        let loop_end = self.pc().saturating_add(1) as u16;
        self.emit(
            Instruction::LoopNext {
                body_start,
                loop_end,
            },
            span,
        );
        self.program.update_loop_params(params_index, |p| {
            p.body_start = body_start;
            p.loop_end = loop_end;
        });

        self.builtin(finish, &[state_reg], span)
    }

    // ── quantifier / transform macros ─────────────────────────────────

    fn compile_macro(
        &mut self,
        kind: MacroKind,
        target: &CelExpr,
        iter_var: &str,
        body: &CelExpr,
        filter: Option<&CelExpr>,
        span: &Span,
    ) -> Result<u8, CelError> {
        let collection = self.emit_expr(target)?;
        // Non-iteration targets must error, not silently yield false/empty.
        let chk = self.builtin("cel.is_iterable", &[collection], span)?;

        let core = match kind {
            MacroKind::All => {
                self.emit_quantifier_loop(collection, iter_var, body, QuantKind::All, span)?
            }
            MacroKind::Exists => {
                self.emit_quantifier_loop(collection, iter_var, body, QuantKind::Exists, span)?
            }
            MacroKind::ExistsOne => {
                self.emit_quantifier_loop(collection, iter_var, body, QuantKind::ExistsOne, span)?
            }
            MacroKind::Filter | MacroKind::Map => {
                // [x | x in e : p] / [t | x in e : p?]: the comprehension
                // folds predicate errors into the state register; finalize
                // them afterwards so an errored predicate is a CEL error.
                let value_reg = self.alloc()?;
                let state_reg = self.load_literal(Value::from(false), span)?;
                let comp = match kind {
                    MacroKind::Filter => self.emit_comprehension(
                        collection,
                        iter_var,
                        value_reg,
                        CompResult::IterValue,
                        core::slice::from_ref(body),
                        false,
                        Some(state_reg),
                        span,
                    )?,
                    _ => {
                        let preds: Vec<CelExpr> =
                            filter.map(|f| vec![f.clone()]).unwrap_or_default();
                        self.emit_comprehension(
                            collection,
                            iter_var,
                            value_reg,
                            CompResult::Expr(body),
                            &preds,
                            false,
                            Some(state_reg),
                            span,
                        )?
                    }
                };
                self.builtin("cel.filter_finish", &[state_reg, comp], span)?
            }
        };

        self.builtin("cel.select", &[chk, core], span)
    }
}

/// The `cel.*` builtin implementing a binary CEL operator.
const fn binary_name(op: CelBinaryOp) -> &'static str {
    match op {
        CelBinaryOp::Add => "cel.add",
        CelBinaryOp::Sub => "cel.sub",
        CelBinaryOp::Mul => "cel.mul",
        CelBinaryOp::Div => "cel.div",
        CelBinaryOp::Mod => "cel.mod",
        CelBinaryOp::Lt => "cel.lt",
        CelBinaryOp::Le => "cel.le",
        CelBinaryOp::Gt => "cel.gt",
        CelBinaryOp::Ge => "cel.ge",
        CelBinaryOp::Eq => "cel.eq",
        CelBinaryOp::Ne => "cel.ne",
        CelBinaryOp::And => "cel.and",
        CelBinaryOp::Or => "cel.or",
    }
}

/// Map a CEL AST binary operator to the VM `CelBinary` op code. Returns
/// `None` for `&&`/`||`, which keep the builtin path (error-absorbing
/// short-circuit semantics via `CoalesceUndefinedToNull`).
const fn vm_binary_op(op: CelBinaryOp) -> Option<crate::rvm::instructions::CelBinaryOp> {
    use crate::rvm::instructions::CelBinaryOp as VmOp;
    Some(match op {
        CelBinaryOp::Add => VmOp::Add,
        CelBinaryOp::Sub => VmOp::Sub,
        CelBinaryOp::Mul => VmOp::Mul,
        CelBinaryOp::Div => VmOp::Div,
        CelBinaryOp::Mod => VmOp::Mod,
        CelBinaryOp::Lt => VmOp::Lt,
        CelBinaryOp::Le => VmOp::Le,
        CelBinaryOp::Gt => VmOp::Gt,
        CelBinaryOp::Ge => VmOp::Ge,
        CelBinaryOp::Eq => VmOp::Eq,
        CelBinaryOp::Ne => VmOp::Ne,
        CelBinaryOp::And | CelBinaryOp::Or => return None,
    })
}

/// Map a CEL function name (possibly with an implicit subject argument) to
/// its `cel.*` builtin.
fn cel_call_name(function: &str, argc: usize) -> String {
    match function {
        // The parser already prepends the subject for `e.f(...)` calls, so
        // these map directly.
        "size" => "cel.size".to_string(),
        "int" => "cel.int".to_string(),
        "uint" => "cel.uint".to_string(),
        "double" => "cel.double".to_string(),
        "string" => "cel.string".to_string(),
        "bool" => "cel.bool".to_string(),
        "type" => "cel.type".to_string(),
        "ip" => "cel.ip".to_string(),
        "ip_address" => "cel.ip_address".to_string(),
        "email" => "cel.email".to_string(),
        "create_list" => "cel.list_create".to_string(),
        "create_map" => "cel.map_create".to_string(),
        "get" => "cel.get".to_string(),
        "append" => "cel.append".to_string(),
        "isEmpty" => "cel.isEmpty".to_string(),
        "subList" => "cel.subList".to_string(),
        "values" => "cel.values".to_string(),
        "merge" => "cel.merge".to_string(),
        "index" => "cel.index".to_string(),
        "range" => {
            // Two overloads: `range(upper)` and `range(lower, upper)`.
            if argc == 1 {
                "cel.range1".to_string()
            } else {
                "cel.range".to_string()
            }
        }
        "concat" => "cel.concat".to_string(),
        "contains" => "cel.contains".to_string(),
        "startsWith" => "cel.starts_with".to_string(),
        "endsWith" => "cel.ends_with".to_string(),
        "lower" => "cel.lower".to_string(),
        "upper" => "cel.upper".to_string(),
        "trim" => "cel.trim".to_string(),
        "trimPrefix" => "cel.trim_prefix".to_string(),
        "trimSuffix" => "cel.trim_suffix".to_string(),
        "replace" => "cel.replace".to_string(),
        "split" => "cel.split".to_string(),
        "padStart" => "cel.pad_start".to_string(),
        "padEnd" => "cel.pad_end".to_string(),
        "quote" => "cel.quote".to_string(),
        "unquote" => "cel.unquote".to_string(),
        "matches" => "cel.matches".to_string(),
        "match" => "cel.match".to_string(),
        other => format!("cel.{other}"),
    }
}
