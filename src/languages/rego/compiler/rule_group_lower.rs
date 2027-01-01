// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Lowering of rule groups planned by [`crate::compiler::rule_group`]
//! (feature `bench-rule-group-lower`).
//!
//! The definitions of a group are compiled as one definition whose single
//! body runs the planned items in the rule frame: shared conjuncts are
//! compiled once, a P1 discriminator becomes a lookup in a literal set or
//! table (row columns live in registers), relation helpers
//! (`f(a, b) if a == b` / `f(a, b) if data.R[a][b]`) are inlined and P4
//! relation joins become one inline `Any` loop over the rows in definition
//! order. No helper rule or function is called. Holes are substituted by
//! pre-binding the hole expressions in `loop_expr_register_map`; any hole the
//! compiler does not consume makes the group fall back to normal compilation.
//!
//! Instruction counts matter: a lowered body must not need more instructions
//! than the definitions it replaces (see `rule_group`). For a definition
//! `f(x, k)` that is the first to match, the original needs `x + 10`
//! instructions if `x == k` and `x + 14` if `data.R[x][k]`.

use super::{Compiler, CompilerError, Register, Result};
use crate::ast::{Expr, ExprRef, LiteralStmt, Rule};
use crate::compiler::rule_group::{
    plan_lowering, ref_path, LItem, LStmt, Lowered, Slot, SMALL_KEY_SET,
};
use crate::lexer::Span;
use crate::rvm::instructions::{
    ChainedIndexParams, GuardMode, LiteralOrRegister, LoopMode, LoopStartParams,
};
use crate::rvm::program::Program;
use crate::rvm::Instruction;
use crate::{CompiledPolicy, Value};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString as _};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;

/// Plans whose lowering failed, with the reason.
pub(super) type FailedPlans = Rc<RefCell<BTreeMap<usize, String>>>;

/// Lowered groups by plan index (`None`: failed, compile normally) and the
/// plan of every member rule (by address).
#[derive(Default)]
pub(super) struct Plans<'a> {
    groups: Vec<Option<Rc<Lowered<'a>>>>,
    members: BTreeMap<*const Rule, (usize, Emit)>,
}

/// What to compile in place of a member of a lowered group.
#[derive(Clone, Copy)]
pub(super) enum Emit {
    Group,
    /// This member, unchanged.
    Rule(*const Rule),
    Nothing,
}

impl<'a> Plans<'a> {
    fn new(groups: &[Option<Rc<Lowered<'a>>>]) -> Self {
        let mut members = BTreeMap::new();
        for (i, plan) in groups.iter().enumerate() {
            let rules = plan.iter().flat_map(|p| p.members.iter().enumerate());
            members.extend(rules.map(|(pos, rule)| {
                let emit = match (pos, plan.as_ref().and_then(|p| p.fallback)) {
                    (0, _) => Emit::Group,
                    (1, Some(fallback)) => Emit::Rule(fallback),
                    _ => Emit::Nothing,
                };
                (core::ptr::from_ref::<Rule>(rule), (i, emit))
            }));
        }
        Self {
            groups: groups.to_vec(),
            members,
        }
    }
}

fn general(message: String) -> crate::languages::rego::compiler::SpannedCompilerError {
    CompilerError::General { message }.into()
}

/// Columns of the current row, loaded on first use.
#[derive(Default)]
struct Cols {
    row: Option<Register>,
    /// The row is the (only) column itself.
    single: bool,
    loaded: BTreeMap<usize, Register>,
}

impl Cols {
    const fn of(row: Register, single: bool) -> Self {
        Self {
            row: Some(row),
            single,
            loaded: BTreeMap::new(),
        }
    }
}

impl<'a> Compiler<'a> {
    /// Compile with the rule groups of `policy` lowered in place.
    pub(super) fn compile_rule_group_lowered(
        policy: &'a CompiledPolicy,
        entry_points: &[&str],
        host_await_builtins: &[(&str, usize)],
    ) -> Result<Arc<Program>> {
        let (result, report) =
            Self::compile_lowered_with_report(policy, entry_points, host_await_builtins);
        #[cfg(feature = "std")]
        #[allow(clippy::print_stderr)]
        if std::env::var_os("REGORUS_RULE_GROUP_REPORT").is_some() {
            for line in &report {
                std::eprintln!("{line}");
            }
        }
        #[cfg(not(feature = "std"))]
        let _ = report;
        result
    }

    /// [`Self::compile_from_policy_with_host_await`] that also returns the rule
    /// grouping report of the compilation: one line per lowered or skipped
    /// rule and per group that fell back. For tests and benchmarks.
    #[doc(hidden)]
    pub fn compile_from_policy_with_rule_group_report(
        policy: &'a CompiledPolicy,
        entry_points: &[&str],
        host_await_builtins: &[(&str, usize)],
    ) -> (Result<Arc<Program>>, Vec<String>) {
        if policy.inner.rule_group_lower {
            return Self::compile_lowered_with_report(policy, entry_points, host_await_builtins);
        }
        (
            Self::compile_from_policy_with_host_await(policy, entry_points, host_await_builtins),
            Vec::new(),
        )
    }

    /// Compile with lowering; also returns the planning report plus one line
    /// per group that had to fall back. Compiles at most three times: with all
    /// groups, without those that failed, and without any.
    pub(crate) fn compile_lowered_with_report(
        policy: &'a CompiledPolicy,
        entry_points: &[&str],
        host_await_builtins: &[(&str, usize)],
    ) -> (Result<Arc<Program>>, Vec<String>) {
        let host: Vec<&str> = host_await_builtins.iter().map(|h| h.0).collect();
        let (plans, mut report) = plan_lowering(&policy.inner.modules, &host);
        let mut plans: Vec<Option<Rc<Lowered<'a>>>> =
            plans.into_iter().map(|p| Some(Rc::new(p))).collect();
        for _ in 0..2_u8 {
            if plans.iter().all(Option::is_none) {
                break;
            }
            let failed = FailedPlans::default();
            let mut compiler = Compiler::with_policy(policy);
            compiler.rg_plans = Plans::new(&plans);
            compiler.rg_failed = Rc::clone(&failed);
            let result = compiler.compile_entry_points(entry_points, host_await_builtins);
            let failed = failed.take();
            if failed.is_empty() {
                match result {
                    Ok(program) => return (Ok(program), report),
                    Err(e) => report.push(format!(
                        "rule-group-lower: compilation failed with lowered groups, falling back: {e}"
                    )),
                }
                break;
            }
            for (i, reason) in failed {
                report.push(format!(
                    "rule-group-lower: group {i} not lowered (falls back to normal compilation): {reason}"
                ));
                if let Some(plan) = plans.get_mut(i) {
                    *plan = None;
                }
            }
        }
        let result =
            Compiler::with_policy(policy).compile_entry_points(entry_points, host_await_builtins);
        (result, report)
    }

    /// Plan index and what to emit if `rule` belongs to a lowered group.
    pub(super) fn rg_plan_for(&self, rule: &Rule) -> Option<(usize, Emit)> {
        self.rg_plans
            .members
            .get(&core::ptr::from_ref::<Rule>(rule))
            .copied()
    }

    /// Emit the body of lowered group `plan_idx` (between `RuleInit` and
    /// `RuleReturn`). A failure is recorded; the program is then discarded.
    pub(super) fn compile_lowered_body(&mut self, plan_idx: usize, span: &Span) -> Result<()> {
        let Some(plan) = self.rg_plans.groups.get(plan_idx).cloned().flatten() else {
            return Err(general(format!("missing lowered group {plan_idx}")));
        };
        for path in &plan.keep_rules {
            self.get_or_assign_rule_index(path)?;
        }
        self.push_scope();
        let saved_roots = (self.current_input_register, self.current_data_register);
        let result = self.with_soft_assert_mode(false, |c| c.rg_items(&plan, span));
        (self.current_input_register, self.current_data_register) = saved_roots;
        self.pop_scope();
        if let Err(e) = result {
            self.rg_failed.borrow_mut().insert(plan_idx, e.to_string());
        }
        Ok(())
    }

    fn rg_items(&mut self, plan: &Lowered<'a>, span: &Span) -> Result<()> {
        let mut cols = Cols::default();
        let mut in_loop: Vec<&LStmt<'a>> = Vec::new();
        for item in &plan.items {
            match *item {
                LItem::Stmt(ref st) if st.in_loop => in_loop.push(st),
                LItem::Stmt(ref st) => self.rg_stmt(st, &mut cols)?,
                LItem::InSet { x, ref set } => {
                    let xr = self.compile_rego_expr(x)?;
                    let sr = self.rg_load(set.clone(), span)?;
                    let found = self.rg_contains(sr, xr, x.span())?;
                    self.rg_guard(found, GuardMode::Condition, x.span());
                }
                LItem::Table {
                    x,
                    ref table,
                    width,
                } => {
                    let xr = self.compile_rego_expr(x)?;
                    let tr = self.rg_load(table.clone(), span)?;
                    let row = self.rg_index(tr, xr, x.span())?;
                    self.rg_guard(row, GuardMode::NotUndefined, x.span());
                    cols = Cols::of(row, width <= 1);
                }
                LItem::Relation {
                    x,
                    base,
                    ref rows,
                    ref per_row,
                    operands_first,
                } => {
                    if per_row.is_empty() {
                        self.rg_relation_keys(x, base, rows, span)?;
                    } else {
                        let mut operands = Vec::new();
                        if operands_first {
                            for st in per_row {
                                self.rg_operands(st, &mut operands)?;
                            }
                        }
                        let result = self.rg_relation_rows(x, base, rows, per_row, span);
                        for e in &operands {
                            self.loop_expr_register_map.remove(e);
                        }
                        result?;
                    }
                }
            }
        }
        if in_loop.is_empty() {
            return self.hoist_loops_and_emit_context_yield();
        }
        // Conjuncts that followed an expanded `some v in const` and may raise
        // (planned last): run them in a one-iteration loop that also produces
        // the value, so that an error is raised or absorbed as inside the
        // original loop.
        let once = self.rg_load(Value::from(alloc::vec![Value::from(0_u64)]), span)?;
        self.rg_loop(once, span, |c, _| {
            for st in in_loop {
                c.rg_stmt(st, &mut cols)?;
            }
            c.hoist_loops_and_emit_context_yield()
        })?;
        Ok(())
    }

    fn rg_load(&mut self, value: Value, span: &Span) -> Result<Register> {
        let literal_idx = self.add_literal(value);
        let dest = self.alloc_register()?;
        self.emit_instruction(Instruction::Load { dest, literal_idx }, span);
        Ok(dest)
    }

    fn rg_guard(&mut self, register: Register, mode: GuardMode, span: &Span) {
        self.emit_instruction(Instruction::Guard { register, mode }, span);
    }

    fn rg_contains(
        &mut self,
        collection: Register,
        value: Register,
        span: &Span,
    ) -> Result<Register> {
        let dest = self.alloc_register()?;
        self.emit_instruction(
            Instruction::Contains {
                dest,
                collection,
                value,
            },
            span,
        );
        Ok(dest)
    }

    fn rg_eq(&mut self, left: Register, right: Register, span: &Span) -> Result<Register> {
        let dest = self.alloc_register()?;
        self.emit_instruction(Instruction::Eq { dest, left, right }, span);
        Ok(dest)
    }

    fn rg_index(&mut self, container: Register, key: Register, span: &Span) -> Result<Register> {
        let dest = self.alloc_register()?;
        self.emit_instruction(
            Instruction::Index {
                dest,
                container,
                key,
            },
            span,
        );
        Ok(dest)
    }

    /// Register holding `data`. Not cached: the caller may emit it in code
    /// that a branch skips.
    fn rg_data(&mut self, span: &Span) -> Result<Register> {
        if let Some(r) = self.current_data_register {
            return Ok(r);
        }
        let dest = self.alloc_register()?;
        self.emit_instruction(Instruction::LoadData { dest }, span);
        Ok(dest)
    }

    /// `base[keys...]` for a static `data` path, as one instruction.
    fn rg_probe(
        &mut self,
        data: Register,
        base: &Expr,
        keys: &[Register],
        span: &Span,
    ) -> Result<Register> {
        let path = ref_path(base).ok_or_else(|| general("relation path is not static".into()))?;
        let dest = self.alloc_register()?;
        let mut path_components = Vec::with_capacity(path.len().saturating_add(keys.len()));
        for name in path.iter().skip(1) {
            let literal = self.add_literal(Value::from(name.as_str()));
            path_components.push(LiteralOrRegister::Literal(literal));
        }
        path_components.extend(keys.iter().copied().map(LiteralOrRegister::Register));
        let params = &mut self.program.instruction_data.chained_index_params;
        let params_index =
            u16::try_from(params.len()).map_err(|_| general("program too large".into()))?;
        params.push(ChainedIndexParams {
            dest,
            root: data,
            path_components,
        });
        self.emit_instruction(Instruction::ChainedIndex { params_index }, span);
        Ok(dest)
    }

    /// Emit a branch taken if `check` is `true`; its target is the position of
    /// the matching [`Self::rg_land`].
    fn rg_branch_if(&mut self, check: Register, span: &Span) -> usize {
        let at = self.program.instructions.len();
        self.emit_instruction(
            Instruction::AnyOfNext {
                check,
                result: check,
                end_pc: 0,
            },
            span,
        );
        at
    }

    /// Make the branch at `at` continue with the next instruction emitted.
    fn rg_land(&mut self, at: usize) -> Result<()> {
        let end = self
            .program
            .instructions
            .len()
            .checked_sub(1)
            .and_then(|pc| u16::try_from(pc).ok())
            .ok_or_else(|| general("program too large".into()))?;
        match self.program.instructions.get_mut(at) {
            Some(&mut Instruction::AnyOfNext { ref mut end_pc, .. }) => {
                *end_pc = end;
                Ok(())
            }
            _ => Err(general("branch is missing".into())),
        }
    }

    fn rg_column(&mut self, cols: &mut Cols, j: usize, span: &Span) -> Result<Register> {
        let row = cols
            .row
            .ok_or_else(|| general(format!("missing row column {j}")))?;
        if cols.single {
            return Ok(row);
        }
        if let Some(r) = cols.loaded.get(&j) {
            return Ok(*r);
        }
        let literal_idx = self.add_literal(Value::from(j));
        let dest = self.alloc_register()?;
        self.emit_instruction(
            Instruction::IndexLiteral {
                dest,
                container: row,
                literal_idx,
            },
            span,
        );
        cols.loaded.insert(j, dest);
        Ok(dest)
    }

    /// Compile a conjunct with its holes bound to their slots.
    fn rg_stmt(&mut self, st: &LStmt<'a>, cols: &mut Cols) -> Result<()> {
        let stmt: &LiteralStmt = st.stmt;
        if !self.get_statement_loops(stmt)?.is_empty() {
            return Err(general("lowered conjunct contains a loop".into()));
        }
        let mut regs = Vec::with_capacity(st.holes.len());
        for hole in &st.holes {
            let (node, slot) = (hole.0, &hole.1);
            let reg = match *slot {
                Slot::Const(ref v) => self.rg_load(v.clone(), node.span())?,
                Slot::Col(j) => self.rg_column(cols, j, node.span())?,
            };
            regs.push((node, reg));
        }
        for &(node, reg) in &regs {
            self.loop_expr_register_map.insert(node.clone(), reg);
            self.rg_pending.insert(node.clone());
        }
        let result = match st.relation {
            Some((a, b, base)) => self.rg_relation_call(a, b, base, &stmt.span),
            None => self.compile_single_statement(stmt),
        };
        let unconsumed = !self.rg_pending.is_empty();
        for &(node, _) in &regs {
            self.loop_expr_register_map.remove(node);
            self.rg_pending.remove(node);
        }
        result?;
        if unconsumed {
            return Err(general(format!(
                "constant of `{}` was not substituted",
                stmt.span.text()
            )));
        }
        Ok(())
    }

    /// Compute the operands of a relation conjunct that do not depend on the
    /// row, for later use by [`Self::rg_relation_call`].
    fn rg_operands(&mut self, st: &LStmt<'a>, done: &mut Vec<ExprRef>) -> Result<()> {
        let Some((a, b, _)) = st.relation else {
            return Ok(());
        };
        for e in [a, b] {
            if is_constant(e) || st.holes.iter().any(|h| h.0 == e) {
                continue;
            }
            let reg = self.compile_rego_expr(e)?;
            self.rg_guard(reg, GuardMode::NotUndefined, e.span());
            self.loop_expr_register_map.insert(e.clone(), reg);
            done.push(e.clone());
        }
        Ok(())
    }

    /// `f(a, b)` for a relation `f`: `a == b` or `base[a][b]`. Undefined
    /// arguments fail, as they do for the call.
    fn rg_relation_call(
        &mut self,
        a: &ExprRef,
        b: &ExprRef,
        base: &ExprRef,
        span: &Span,
    ) -> Result<()> {
        let mut args: [Register; 2] = [0, 0];
        for (slot, e) in args.iter_mut().zip([a, b]) {
            // Row columns and operands computed earlier are defined.
            let defined = is_constant(e) || self.loop_expr_register_map.contains_key(e);
            *slot = self.compile_rego_expr(e)?;
            if !defined {
                self.rg_guard(*slot, GuardMode::NotUndefined, e.span());
            }
        }
        let [ar, br] = args;
        let eq = self.rg_eq(ar, br, span)?;
        let branch = self.rg_branch_if(eq, span);
        let data = self.rg_data(span)?;
        let related = self.rg_probe(data, base, &[ar, br], span)?;
        self.rg_guard(related, GuardMode::Condition, span);
        self.rg_land(branch)
    }

    /// `Any` loop over `collection`; `body` gets the value register. Returns
    /// the loop's boolean result register.
    fn rg_loop<F>(&mut self, collection: Register, span: &Span, body: F) -> Result<Register>
    where
        F: FnOnce(&mut Self, Register) -> Result<()>,
    {
        let key_reg = self.alloc_register()?;
        let value_reg = self.alloc_register()?;
        let result_reg = self.alloc_register()?;
        let params_index = self.program.add_loop_params(LoopStartParams {
            mode: LoopMode::Any,
            collection,
            key_reg,
            value_reg,
            result_reg,
            body_start: 0,
            loop_end: 0,
        });
        self.emit_instruction(Instruction::LoopStart { params_index }, span);
        let body_start = u16::try_from(self.program.instructions.len())
            .map_err(|_| general("program too large".into()))?;
        let saved_roots = (self.current_input_register, self.current_data_register);
        self.push_scope();
        let result = body(self, value_reg);
        self.pop_scope();
        (self.current_input_register, self.current_data_register) = saved_roots;
        result?;
        self.emit_instruction(
            Instruction::LoopNext {
                body_start,
                loop_end: 0,
            },
            span,
        );
        let next_idx = self.program.instructions.len().saturating_sub(1);
        let loop_end = u16::try_from(self.program.instructions.len())
            .map_err(|_| general("program too large".into()))?;
        self.program.update_loop_params(params_index, |params| {
            params.body_start = body_start;
            params.loop_end = loop_end;
        });
        if let Some(&mut Instruction::LoopNext {
            loop_end: ref mut end,
            ..
        }) = self.program.instructions.get_mut(next_idx)
        {
            *end = loop_end;
        }
        Ok(result_reg)
    }

    /// Relation join without row columns: `x` is one of `keys`, or
    /// `base[x][k]` for one of them. Needs `x + 4` instructions for an equal
    /// key and at most `x + 9 + 3 * i` if the `i`-th key is related.
    fn rg_relation_keys(
        &mut self,
        x: &ExprRef,
        base: &ExprRef,
        keys: &Value,
        span: &Span,
    ) -> Result<()> {
        let Value::Array(ref items) = *keys else {
            return Err(general("relation keys are not an array".into()));
        };
        let xr = self.compile_rego_expr(x)?;
        self.rg_guard(xr, GuardMode::NotUndefined, x.span());
        let small = items.len() <= SMALL_KEY_SET;
        let lookup = if small {
            keys.clone()
        } else {
            Value::from(items.iter().cloned().collect::<BTreeSet<Value>>())
        };
        let lookup = self.rg_load(lookup, span)?;
        let equal = self.rg_contains(lookup, xr, span)?;
        let branch = self.rg_branch_if(equal, span);
        let list = if small {
            lookup
        } else {
            self.rg_load(keys.clone(), span)?
        };
        let data = self.rg_data(span)?;
        let related = self.rg_probe(data, base, &[xr], span)?;
        let holds = self.rg_loop(list, span, |c, k| {
            let p = c.rg_index(related, k, span)?;
            c.rg_guard(p, GuardMode::Condition, span);
            Ok(())
        })?;
        self.rg_guard(holds, GuardMode::Condition, span);
        self.rg_land(branch)
    }

    /// Relation join with row columns: some row `[k, columns...]` with
    /// `x == k` or `base[x][k]` satisfies `per_row`. For the first row it
    /// needs `x + 10` instructions (equal) or `x + 12` (related), and 6 for
    /// every row that does not match.
    fn rg_relation_rows(
        &mut self,
        x: &ExprRef,
        base: &ExprRef,
        rows: &Value,
        per_row: &[LStmt<'a>],
        span: &Span,
    ) -> Result<()> {
        let xr = self.compile_rego_expr(x)?;
        self.rg_guard(xr, GuardMode::NotUndefined, x.span());
        let data = self.rg_data(span)?;
        self.current_data_register = Some(data);
        let related = self.rg_probe(data, base, &[xr], span)?;
        let rows = self.rg_load(rows.clone(), span)?;
        let holds = self.rg_loop(rows, span, |c, row| {
            let mut cols = Cols::of(row, false);
            let k = c.rg_column(&mut cols, 0, span)?;
            let equal = c.rg_eq(xr, k, span)?;
            let branch = c.rg_branch_if(equal, span);
            let p = c.rg_index(related, k, span)?;
            c.rg_guard(p, GuardMode::Condition, span);
            c.rg_land(branch)?;
            for st in per_row {
                c.rg_stmt(st, &mut cols)?;
            }
            Ok(())
        })?;
        self.rg_guard(holds, GuardMode::Condition, span);
        Ok(())
    }
}

/// A literal, which is always defined.
fn is_constant(e: &Expr) -> bool {
    matches!(
        *e,
        Expr::String { .. }
            | Expr::RawString { .. }
            | Expr::Number { .. }
            | Expr::Bool { .. }
            | Expr::Null { .. }
    )
}
