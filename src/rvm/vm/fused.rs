// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Load-time superinstructions and per-execution input-path slots
//! (`bench-input-slots`).
//!
//! `build` derives a table parallel to `Program::instructions` (never
//! serialized) that pre-decodes straight-line, non-branching instructions into
//! `MicroOp`s. Every pc with a micro op also records the length of the maximal
//! run of micro ops starting there, so `jump_to` can execute the whole run
//! without returning to the generic dispatch chain.
//!
//! Invariants (all required for results, errors and accounting to be identical
//! to unfused execution):
//! - Original instructions are untouched, and every pc inside a run is itself
//!   the start of the run's suffix, so jumps into the middle of a run (loop
//!   back-edges, guard redirects) behave exactly like unfused dispatch.
//! - Each micro op implements exactly one instruction with the same register
//!   writes and errors. Before every micro op after the first, `self.pc` is
//!   set to that op's pc and the normal per-instruction prologue runs
//!   (`charge_instruction`), so instruction limits, executed counts, timer
//!   ticks, memory checks and error pcs match.
//! - Runs never contain branching instructions. A failing guard calls
//!   `handle_condition` (which may redirect `self.pc` or error) and ends the
//!   run; `RuleReturn` ends the run with `Break`.
//! - Literal and chained-index parameter indexes are validated at build time;
//!   instructions that would fail those checks are left unfused.
//! - Only used when nothing observes individual instructions (see
//!   `fused_usable`) and only when the table length matches the program.
//!
//! Input slots: literal index paths (`IndexLiteral` with a literal key and
//! `ChainedIndex` with only literal components) that occur at least twice in
//! the program get a slot. At runtime a slot is used only when the container
//! register is pointer-identical to `self.input`; the first lookup computes the
//! value normally and stores it (`Some(Undefined)` records a computed
//! undefined, `None` means not computed). Slots are cleared on every execution
//! start and on `set_input`. Values are immutable behind shared `Rc`s and the
//! VM holds a strong reference to the input, so identity implies equal
//! contents for the lifetime of the slot table.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::rvm::instructions::{ChainedIndexParams, GuardMode, Instruction, LiteralOrRegister};
use crate::rvm::program::Program;
use crate::value::Value;

use super::dispatch::InstructionOutcome;
use super::errors::{Result, VmError};
use super::machine::RegoVM;

const NO_SLOT: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
pub enum MicroOp {
    Plain,
    LoadInput {
        dest: u8,
    },
    Load {
        dest: u8,
        literal_idx: u16,
    },
    LoadBool {
        dest: u8,
        value: bool,
    },
    Move {
        dest: u8,
        src: u8,
    },
    IndexLiteral {
        dest: u8,
        container: u8,
        literal_idx: u16,
        slot: u32,
    },
    /// `ChainedIndex` whose components are all (valid) literals.
    ChainedLiteral {
        params_index: u16,
        slot: u32,
    },
    /// `Eq`/`Ne`/`Lt`/`Le`/`Gt`/`Ge`, executed by the comparison arm.
    Compare(Instruction),
    Guard {
        register: u8,
        mode: GuardMode,
    },
    AssertEq {
        left: u8,
        right: u8,
    },
    RuleReturn,
}

#[derive(Clone, Copy, Debug)]
pub struct FusedOp {
    op: MicroOp,
    /// Micro ops in the run starting at this pc (0 for `Plain`).
    run_len: u16,
}

#[derive(Clone, Debug, Default)]
pub struct FusedOps {
    ops: Vec<FusedOp>,
    input_slot_count: usize,
}

impl FusedOps {
    pub const fn input_slot_count(&self) -> usize {
        self.input_slot_count
    }
}

enum Step {
    Next,
    /// A guard failed; `handle_condition` already positioned `self.pc`.
    Stop,
    Break,
}

fn literal_path(program: &Program, op: &MicroOp) -> Option<Vec<Value>> {
    match *op {
        MicroOp::IndexLiteral { literal_idx, .. } => Some(alloc::vec![program
            .literals
            .get(usize::from(literal_idx))?
            .clone()]),
        MicroOp::ChainedLiteral { params_index, .. } => {
            let params = program
                .instruction_data
                .get_chained_index_params(params_index)?;
            params
                .path_components
                .iter()
                .map(|component| match *component {
                    LiteralOrRegister::Literal(idx) => {
                        program.literals.get(usize::from(idx)).cloned()
                    }
                    LiteralOrRegister::Register(_) => None,
                })
                .collect()
        }
        _ => None,
    }
}

fn decode(program: &Program, instruction: Instruction) -> MicroOp {
    use Instruction::*;
    let literal_ok = |idx: u16| usize::from(idx) < program.literals.len();
    match instruction {
        LoadInput { dest } => MicroOp::LoadInput { dest },
        Load { dest, literal_idx } if literal_ok(literal_idx) => {
            MicroOp::Load { dest, literal_idx }
        }
        LoadBool { dest, value } => MicroOp::LoadBool { dest, value },
        LoadTrue { dest } => MicroOp::LoadBool { dest, value: true },
        LoadFalse { dest } => MicroOp::LoadBool { dest, value: false },
        Move { dest, src } => MicroOp::Move { dest, src },
        IndexLiteral {
            dest,
            container,
            literal_idx,
        } if literal_ok(literal_idx) => MicroOp::IndexLiteral {
            dest,
            container,
            literal_idx,
            slot: NO_SLOT,
        },
        ChainedIndex { params_index } => {
            let all_literal = program
                .instruction_data
                .get_chained_index_params(params_index)
                .is_some_and(|params| {
                    params.path_components.iter().all(|component| {
                        matches!(*component, LiteralOrRegister::Literal(idx) if literal_ok(idx))
                    })
                });
            if all_literal {
                MicroOp::ChainedLiteral {
                    params_index,
                    slot: NO_SLOT,
                }
            } else {
                MicroOp::Plain
            }
        }
        Eq { .. } | Ne { .. } | Lt { .. } | Le { .. } | Gt { .. } | Ge { .. } => {
            MicroOp::Compare(instruction)
        }
        Guard { register, mode } => MicroOp::Guard { register, mode },
        AssertEq { left, right } => MicroOp::AssertEq { left, right },
        RuleReturn {} => MicroOp::RuleReturn,
        _ => MicroOp::Plain,
    }
}

/// Builds the superinstruction table for `program`.
pub fn build(program: &Program) -> FusedOps {
    let mut ops: Vec<MicroOp> = program
        .instructions
        .iter()
        .map(|&instruction| decode(program, instruction))
        .collect();

    let mut path_counts: BTreeMap<Vec<Value>, u32> = BTreeMap::new();
    for op in &ops {
        if let Some(path) = literal_path(program, op) {
            let count = path_counts.entry(path).or_default();
            *count = count.saturating_add(1);
        }
    }
    let mut slots: BTreeMap<Vec<Value>, u32> = BTreeMap::new();
    for (path, count) in path_counts {
        if count >= 2 {
            let next = u32::try_from(slots.len()).unwrap_or(NO_SLOT);
            if next == NO_SLOT {
                break;
            }
            slots.insert(path, next);
        }
    }
    for op in &mut ops {
        let assigned = literal_path(program, op).and_then(|path| slots.get(&path).copied());
        if let (
            Some(assigned),
            &mut (MicroOp::IndexLiteral { ref mut slot, .. }
            | MicroOp::ChainedLiteral { ref mut slot, .. }),
        ) = (assigned, op)
        {
            *slot = assigned;
        }
    }

    let mut next_run: u16 = 0;
    let mut fused: Vec<FusedOp> = ops
        .iter()
        .rev()
        .map(|&op| {
            let run_len = match op {
                MicroOp::Plain => 0,
                MicroOp::RuleReturn => 1,
                _ => next_run.saturating_add(1),
            };
            next_run = run_len;
            FusedOp { op, run_len }
        })
        .collect();
    fused.reverse();

    FusedOps {
        ops: fused,
        input_slot_count: slots.len(),
    }
}

fn same_rc(a: &Value, b: &Value) -> bool {
    match *a {
        Value::Object(ref x) => matches!(*b, Value::Object(ref y) if crate::Rc::ptr_eq(x, y)),
        Value::Array(ref x) => matches!(*b, Value::Array(ref y) if crate::Rc::ptr_eq(x, y)),
        Value::Set(ref x) => matches!(*b, Value::Set(ref y) if crate::Rc::ptr_eq(x, y)),
        Value::String(ref x) => matches!(*b, Value::String(ref y) if crate::Rc::ptr_eq(x, y)),
        _ => false,
    }
}
/// Same traversal as the `ChainedIndex` arm for all-literal paths.
fn walk_literal_path(
    root: &Value,
    params: &ChainedIndexParams,
    literals: &[Value],
    pc: usize,
) -> Result<Value> {
    let mut current = root;
    for component in &params.path_components {
        let key = match *component {
            LiteralOrRegister::Literal(idx) => literals
                .get(usize::from(idx))
                .ok_or(VmError::LiteralIndexOutOfBounds { index: idx, pc })?,
            // `decode` only admits all-literal paths.
            LiteralOrRegister::Register(_) => {
                return Err(VmError::UnhandledInstruction {
                    instruction: "ChainedIndex with register component".into(),
                    pc,
                })
            }
        };
        current = &current[key];
        if *current == Value::Undefined {
            break;
        }
    }
    Ok(current.clone())
}

impl RegoVM {
    /// Same conditions as `skipped_work_unobservable` minus the checked-comparison
    /// condition: fused ops call the same comparison code, so limits and
    /// budgets are observed identically.
    pub(super) fn fused_usable(&self, program: &Program) -> bool {
        if cfg!(feature = "bench-opcode-profile") {
            return false;
        }
        #[cfg(feature = "explanations")]
        if self.explain_enabled() || self.pe.is_some() {
            return false;
        }
        self.derived_plans_current
            && !self.step_mode
            && self.breakpoints.is_empty()
            && program.derived.fused_ops.ops.len() == program.instructions.len()
    }

    #[inline(always)]
    fn input_slot_usable(&self, slot: u32, register: u8) -> Result<bool> {
        let Ok(slot) = usize::try_from(slot) else {
            return Ok(false);
        };
        Ok(slot < self.input_slots.len() && same_rc(self.get_register(register)?, &self.input))
    }

    /// Returns the slot value, computing it from `self.input` on first use.
    #[inline(always)]
    fn input_slot_get_or_insert(
        &mut self,
        slot: u32,
        compute: impl FnOnce(&Value) -> Result<Value>,
    ) -> Result<Value> {
        let slot = usize::try_from(slot).unwrap_or(usize::MAX);
        if let Some(cached) = self.input_slots.get(slot).and_then(Option::as_ref) {
            return Ok(cached.clone());
        }
        let value = compute(&self.input)?;
        if let Some(entry) = self.input_slots.get_mut(slot) {
            *entry = Some(value.clone());
        }
        Ok(value)
    }

    /// Returns the run length at `pc`, or 0 if `pc` must be dispatched plainly.
    #[inline(always)]
    pub(super) fn fused_run_len(program: &Program, pc: usize) -> u16 {
        program
            .derived
            .fused_ops
            .ops
            .get(pc)
            .map_or(0, |op| op.run_len)
    }

    /// Executes the run starting at `self.pc`, whose first instruction has
    /// already been charged by the caller. Leaves `self.pc` on the last
    /// executed instruction (or where `handle_condition` redirected it).
    pub(super) fn execute_fused_run(
        &mut self,
        program: &Program,
        run_len: u16,
    ) -> Result<InstructionOutcome> {
        let end = self.pc.saturating_add(usize::from(run_len));
        loop {
            let op = program
                .derived
                .fused_ops
                .ops
                .get(self.pc)
                .map_or(MicroOp::Plain, |fused| fused.op);
            match self.execute_micro_op(program, op)? {
                Step::Next => {}
                Step::Stop => return Ok(InstructionOutcome::Continue),
                Step::Break => return Ok(InstructionOutcome::Break),
            }
            let next = self.pc.saturating_add(1);
            if next >= end {
                return Ok(InstructionOutcome::Continue);
            }
            self.pc = next;
            self.charge_instruction()?;
        }
    }

    #[inline(always)]
    fn execute_micro_op(&mut self, program: &Program, op: MicroOp) -> Result<Step> {
        match op {
            MicroOp::LoadInput { dest } => {
                self.set_register(dest, self.input.clone())?;
            }
            MicroOp::Load { dest, literal_idx } => {
                let value = program.literals.get(usize::from(literal_idx)).ok_or(
                    VmError::LiteralIndexOutOfBounds {
                        index: literal_idx,
                        pc: self.pc,
                    },
                )?;
                self.set_register(dest, value.clone())?;
            }
            MicroOp::LoadBool { dest, value } => {
                self.set_register(dest, Value::Bool(value))?;
            }
            MicroOp::Move { dest, src } => {
                let value = self.get_register(src)?.clone();
                self.set_register(dest, value)?;
            }
            MicroOp::IndexLiteral {
                dest,
                container,
                literal_idx,
                slot,
            } => {
                let key = program.literals.get(usize::from(literal_idx)).ok_or(
                    VmError::LiteralIndexOutOfBounds {
                        index: literal_idx,
                        pc: self.pc,
                    },
                )?;
                let result = if self.input_slot_usable(slot, container)? {
                    self.input_slot_get_or_insert(slot, |input| Ok(input[key].clone()))?
                } else {
                    self.get_register(container)?[key].clone()
                };
                self.set_register(dest, result)?;
            }
            MicroOp::ChainedLiteral { params_index, slot } => {
                let params = program
                    .instruction_data
                    .get_chained_index_params(params_index)
                    .ok_or(VmError::InvalidChainedIndexParams {
                        index: params_index,
                        pc: self.pc,
                        available: program.instruction_data.chained_index_params.len(),
                    })?;
                let pc = self.pc;
                let result = if self.input_slot_usable(slot, params.root)? {
                    self.input_slot_get_or_insert(slot, |input| {
                        walk_literal_path(input, params, &program.literals, pc)
                    })?
                } else {
                    walk_literal_path(
                        self.get_register(params.root)?,
                        params,
                        &program.literals,
                        pc,
                    )?
                };
                self.set_register(params.dest, result)?;
            }
            MicroOp::Compare(instruction) => {
                self.execute_comparison_instruction(program, instruction)?;
            }
            MicroOp::Guard { register, mode } => {
                let value = self.get_register(register)?;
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
                self.handle_condition(passed)?;
                if !passed {
                    return Ok(Step::Stop);
                }
            }
            MicroOp::AssertEq { left, right } => {
                let a = self.get_register(left)?;
                let b = self.get_register(right)?;
                let passed = a != &Value::Undefined
                    && b != &Value::Undefined
                    && self.compare_registers(left, right, true)?.is_eq();
                self.handle_condition(passed)?;
                if !passed {
                    return Ok(Step::Stop);
                }
            }
            MicroOp::RuleReturn => {
                self.execute_rule_return()?;
                return Ok(Step::Break);
            }
            MicroOp::Plain => {
                return Err(VmError::UnhandledInstruction {
                    instruction: alloc::format!("{:?}", program.instructions.get(self.pc)),
                    pc: self.pc,
                });
            }
        }
        Ok(Step::Next)
    }
}

// Builds with enforced allocator limits have no derived plans.
#[cfg(all(test, not(all(feature = "allocator-memory-limits", not(miri)))))]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::pattern_type_mismatch
)]
mod tests {
    use super::FusedOps;
    use crate::rvm::{Program, RegoVM};
    use crate::{Engine, Value};
    use alloc::format;
    use alloc::string::{String, ToString as _};
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    fn compile(policy: &str) -> Arc<Program> {
        let mut engine = Engine::new();
        engine
            .add_policy("p.rego".to_string(), policy.to_string())
            .expect("policy");
        let compiled = engine
            .compile_with_entrypoint(&"data.p.allow".into())
            .expect("compile");
        crate::languages::rego::compiler::Compiler::compile_from_policy(
            &compiled,
            &["data.p.allow"],
        )
        .expect("rvm compile")
    }

    fn unfused(program: &Arc<Program>) -> Arc<Program> {
        let mut plain = (**program).clone();
        plain.derived.fused_ops = FusedOps::default();
        Arc::new(plain)
    }

    fn run(program: &Arc<Program>, inputs: &[&str], limit: Option<usize>) -> Vec<(String, usize)> {
        let mut vm = RegoVM::new();
        if let Some(limit) = limit {
            vm.set_max_instructions(limit);
        }
        vm.load_program(program.clone());
        // Reusing one VM across inputs also covers slot invalidation.
        inputs
            .iter()
            .map(|input| {
                vm.set_input(Value::from_json_str(input).expect("input"));
                let result = vm.execute();
                (format!("{result:?}"), vm.executed_instructions)
            })
            .collect()
    }

    const POLICIES: &[&str] = &[
        // scope_eq shape: LoadInput; IndexLiteral; Load; Eq; Assert; epilogue.
        r#"allow if { input.action == "view"; input.resource == "photo" }"#,
        // Repeated input paths across definitions get slots.
        r#"allow if { input.user.role == "admin"; input.user.id != "blocked" }
allow if { input.user.role == "editor"; input.user.id == "u1" }
allow if { input.user.role == "viewer"; input.context.count < 3 }"#,
        // Chained literal paths, numeric comparisons, non-boolean conditions.
        r#"allow if { input.context.count >= 2; input.context.count <= 5; input.context.flag }
allow if { input.a.b.c > input.a.b.d }"#,
        // Guards inside loops, every, and comprehensions redirect the pc.
        r#"allow if { some x in input.items; x.name == "a"; x.size > 1 }
allow if { every x in input.items { x.size > 0; x.name != "bad" }; count(input.items) > 2 }
allow if { names := [x.name | some x in input.items; x.size == 2]; count(names) == 1; input.user.role == "admin" }"#,
        // Helper rules, functions, defaults and else.
        r#"default allow := false
is_admin if input.user.role == "admin"
ok(x) if x.size == 3
allow if { is_admin; input.user.id == "u1" }
allow if { some x in input.items; ok(x) }
level := 1 if input.context.count > 4 else := 2 if input.context.count > 1
allow if level == 2"#,
    ];

    const INPUTS: &[&str] = &[
        r#"{"action": "view", "resource": "photo"}"#,
        r#"{"action": "view", "resource": "album"}"#,
        r#"{"user": {"role": "admin", "id": "u1"}, "context": {"count": 2, "flag": true}}"#,
        r#"{"user": {"role": "editor", "id": "u1"}, "context": {"count": 7, "flag": false}}"#,
        r#"{"user": {"role": "viewer", "id": "u2"}, "context": {"count": 1, "flag": 1}}"#,
        r#"{"user": {"role": "viewer"}, "context": {"count": "x"}, "a": {"b": {"c": 2, "d": 1}}}"#,
        r#"{"items": [{"name": "a", "size": 2}, {"name": "b", "size": 3}, {"name": "c", "size": 1}]}"#,
        r#"{"items": [{"name": "bad", "size": 2}], "user": {"role": "admin", "id": "u9"}}"#,
        r#"{"items": [{"name": "a", "size": 1}], "user": {"role": "admin"}}"#,
        r#"{"user": "admin", "context": 3, "items": "nope"}"#,
        r#"[1, 2, 3]"#,
        r#""just a string""#,
        r#"{}"#,
    ];

    fn policy(body: &str) -> String {
        format!("package p\nimport rego.v1\n{body}\n")
    }

    #[test]
    fn fused_matches_unfused() {
        // Global timer/memory limits set by other tests would perturb results.
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        for body in POLICIES {
            let program = compile(&policy(body));
            assert!(
                program
                    .derived
                    .fused_ops
                    .ops
                    .iter()
                    .any(|op| op.run_len > 1),
                "expected fused runs for {body}"
            );
            let plain = unfused(&program);
            assert_eq!(
                run(&program, INPUTS, None),
                run(&plain, INPUTS, None),
                "{body}"
            );
        }
    }

    #[test]
    fn instruction_limit_matches_unfused() {
        // Global timer/memory limits set by other tests would perturb results.
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        for body in POLICIES {
            let program = compile(&policy(body));
            let plain = unfused(&program);
            let full = run(&plain, INPUTS, None);
            let max = full
                .iter()
                .map(|(_, executed)| *executed)
                .max()
                .unwrap_or(0);
            for limit in 0..=max + 1 {
                assert_eq!(
                    run(&program, INPUTS, Some(limit)),
                    run(&plain, INPUTS, Some(limit)),
                    "{body} limit {limit}"
                );
            }
        }
    }

    #[test]
    fn repeated_input_paths_get_slots_and_follow_input_changes() {
        // Global timer/memory limits set by other tests would perturb results.
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        let program = compile(&policy(POLICIES[1]));
        assert!(program.derived.fused_ops.input_slot_count() > 0);
        let mut vm = RegoVM::new();
        vm.load_program(program);
        let admin = Value::from_json_str(r#"{"user": {"role": "admin", "id": "u1"}}"#).unwrap();
        let viewer = Value::from_json_str(r#"{"user": {"role": "viewer", "id": "u1"}}"#).unwrap();
        for (input, expected) in [
            (&admin, true),
            (&admin, true),
            (&viewer, false),
            (&admin, true),
        ] {
            vm.set_input(input.clone());
            let result = vm.execute().expect("execute");
            assert_eq!(result == Value::from(true), expected);
        }
    }

    #[test]
    fn serialization_is_unchanged_and_table_is_rebuilt() {
        // Global timer/memory limits set by other tests would perturb results.
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        let program = compile(&policy(POLICIES[1]));
        let bytes = program.serialize_binary().expect("serialize");
        assert_eq!(
            bytes,
            unfused(&program).serialize_binary().expect("serialize")
        );
        let restored = match Program::deserialize_binary(&bytes).expect("deserialize") {
            crate::rvm::program::DeserializationResult::Complete(p) => p,
            crate::rvm::program::DeserializationResult::Partial(_) => panic!("partial"),
        };
        assert_eq!(
            restored.derived.fused_ops.ops.len(),
            restored.instructions.len()
        );
        assert_eq!(
            restored.derived.fused_ops.input_slot_count(),
            program.derived.fused_ops.input_slot_count()
        );
        assert_eq!(restored.serialize_binary().expect("serialize"), bytes);
    }

    #[test]
    fn stale_plans_are_ignored_after_instruction_edit() {
        use crate::rvm::Instruction;
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        let mut program = Program::new();
        program.add_instruction(Instruction::LoadTrue { dest: 0 }, None);
        program.add_instruction(Instruction::Return { value: 0 }, None);
        program.dispatch_window_size = 1;
        program.initialize_derived_plans();
        program.instructions[0] = Instruction::LoadFalse { dest: 0 };

        let mut vm = RegoVM::new();
        vm.load_program(Arc::new(program.clone()));
        assert_eq!(vm.execute().expect("execute"), Value::from(false));

        // Rebuilding makes the plans current again.
        program.initialize_derived_plans();
        vm.load_program(Arc::new(program));
        assert!(vm.derived_plans_current);
        assert_eq!(vm.execute().expect("execute"), Value::from(false));
    }

    #[test]
    fn stale_slot_assignment_is_ignored_after_path_edit() {
        use crate::rvm::instructions::LiteralOrRegister;
        use crate::rvm::Instruction;
        let _lock = crate::utils::limits::acquire_limits_test_lock();
        let program = compile(&policy(POLICIES[1]));
        assert!(program.derived.fused_ops.input_slot_count() > 0);
        // Redirect one `input.user.role` read to `input.user.id`; the stale
        // plan would still share the `role` slot with it.
        let mut edited = (*program).clone();
        let index_of = |value: &str| {
            let idx = edited
                .literals
                .iter()
                .position(|v| *v == Value::from(value));
            u16::try_from(idx.expect("literal")).unwrap()
        };
        let (role, id) = (index_of("role"), index_of("id"));
        let redirected = edited
            .instruction_data
            .chained_index_params
            .iter_mut()
            .flat_map(|params| params.path_components.iter_mut())
            .find(|component| matches!(**component, LiteralOrRegister::Literal(idx) if idx == role))
            .map(|component| *component = LiteralOrRegister::Literal(id))
            .is_some()
            || edited
                .instructions
                .iter_mut()
                .find_map(|instruction| match *instruction {
                    Instruction::IndexLiteral {
                        ref mut literal_idx,
                        ..
                    } if *literal_idx == role => {
                        *literal_idx = id;
                        Some(())
                    }
                    _ => None,
                })
                .is_some();
        assert!(redirected);
        let mut rebuilt = edited.clone();
        rebuilt.initialize_derived_plans();
        // Instruction counts are compared with the stale program, which has
        // no usable decision plans.
        #[cfg(feature = "bench-fold-inline")]
        rebuilt.derived.decision_plans.clear();
        let (edited, rebuilt) = (Arc::new(edited), Arc::new(rebuilt));
        assert_eq!(run(&edited, INPUTS, None), run(&rebuilt, INPUTS, None));
        assert_eq!(
            run(&edited, INPUTS, None),
            run(&unfused(&rebuilt), INPUTS, None)
        );
    }
}
