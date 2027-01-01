// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Skips the rows of a lowered relation join that cannot match
//! (`bench-rule-group-lower`).
//!
//! Rule-group lowering joins a relation with a literal table whose rows are
//! `[key, columns...]`, trying the rows in definition order:
//!
//! ```text
//! LoopStart Any row in rows
//!   k := row[0]
//!   e := x == k; if e goto related
//!   p := related[k]; guard p
//! related:
//!   ...
//! LoopNext
//! ```
//!
//! A row whose key is neither `x` nor in `related` fails at the guard after
//! [`ROW_COST`] instructions without any other observable work. The VM finds
//! the rows that can pass from the (usually few) elements of `related` and
//! jumps over the others. A jump charges the instructions of the rows it
//! skips and leaves registers and loop counters as the last of them would, so
//! only the elapsed time differs. Candidate rows run in full.

use super::context::{IterationState, LoopContext};
use super::errors::Result;
use super::loops::LoopParams;
use super::machine::RegoVM;
use crate::rvm::instructions::{GuardMode, Instruction, LoopMode};
use crate::rvm::program::Program;
use crate::value::{Array, Value};
use crate::Rc;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

/// Instructions of a row that does not match, including its `LoopNext`.
const ROW_COST: usize = 6;
/// Smallest table for which a plan is built.
const MIN_ROWS: usize = 8;

#[cfg(test)]
extern crate std;

#[cfg(test)]
std::thread_local! {
    /// Rows skipped by this thread.
    static SKIPPED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[derive(Debug)]
pub struct JoinPlan {
    params: LoopParams,
    rows: Rc<Array>,
    /// Ordinals of the rows with a key, ascending.
    rows_by_key: BTreeMap<String, Vec<usize>>,
    x: u8,
    related: u8,
    key: u8,
    equal: u8,
    probe: u8,
}

/// Join state of an active loop.
#[derive(Debug, Clone)]
pub struct JoinState {
    plan: Rc<JoinPlan>,
    candidates: Option<Candidates>,
}

#[derive(Debug, Clone)]
struct Candidates {
    x: Value,
    related: Value,
    /// Rows that can match, ascending.
    rows: Vec<usize>,
    /// Position in `rows` of the first one not yet passed.
    next: usize,
}

/// Plans by the program counter of their `LoopStart`.
pub fn build_plans(program: &Program) -> BTreeMap<usize, Rc<JoinPlan>> {
    (0..program.instructions.len())
        .filter_map(|pc| Some((pc, Rc::new(recognize(program, pc)?))))
        .collect()
}

fn recognize(program: &Program, pc: usize) -> Option<JoinPlan> {
    let at = |offset: usize| program.instructions.get(pc.checked_add(offset)?).copied();
    let Instruction::LoopStart { params_index } = at(0)? else {
        return None;
    };
    let loop_params = program.instruction_data.get_loop_params(params_index)?;
    let params = LoopParams {
        collection: loop_params.collection,
        key_reg: loop_params.key_reg,
        value_reg: loop_params.value_reg,
        result_reg: loop_params.result_reg,
        body_start: loop_params.body_start,
        loop_end: loop_params.loop_end,
    };
    let Instruction::Load { dest, literal_idx } = *program.instructions.get(pc.checked_sub(1)?)?
    else {
        return None;
    };
    let Value::Array(ref rows) = *program.literals.get(usize::from(literal_idx))? else {
        return None;
    };
    let Instruction::IndexLiteral {
        dest: key,
        container,
        literal_idx: column,
    } = at(1)?
    else {
        return None;
    };
    let Instruction::Eq {
        dest: equal,
        left: x,
        right,
    } = at(2)?
    else {
        return None;
    };
    let Instruction::AnyOfNext {
        check,
        result,
        end_pc,
    } = at(3)?
    else {
        return None;
    };
    let Instruction::Index {
        dest: probe,
        container: related,
        key: probe_key,
    } = at(4)?
    else {
        return None;
    };
    let Instruction::Guard {
        register,
        mode: GuardMode::Condition,
    } = at(5)?
    else {
        return None;
    };

    let next_pc = usize::from(params.loop_end).checked_sub(1)?;
    let shape = loop_params.mode == LoopMode::Any
        && dest == params.collection
        && usize::from(params.body_start) == pc.checked_add(1)?
        && next_pc >= pc.checked_add(6)?
        && matches!(
            program.instructions.get(next_pc),
            Some(&Instruction::LoopNext { .. })
        )
        && container == params.value_reg
        && *program.literals.get(usize::from(column))? == Value::from(0)
        && right == key
        && check == equal
        && result == equal
        && usize::from(end_pc) == pc.checked_add(5)?
        && probe_key == key
        && register == probe;
    // The registers a row writes are distinct from each other and from the
    // operands, so no row sees what another one left behind.
    let registers = [
        params.key_reg,
        params.value_reg,
        params.result_reg,
        key,
        equal,
        probe,
    ];
    let distinct = registers.iter().enumerate().all(|(i, r)| {
        *r != x && *r != related && !registers.iter().skip(i.saturating_add(1)).any(|o| o == r)
    });
    if !shape || !distinct || rows.len() < MIN_ROWS {
        return None;
    }

    let mut rows_by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        // Strings only: comparing them with a string `x` cannot fail in
        // strict mode, and their equality is plain.
        rows_by_key
            .entry(row_key(row)?.to_string())
            .or_default()
            .push(i);
    }
    Some(JoinPlan {
        params,
        rows: rows.clone(),
        rows_by_key,
        x,
        related,
        key,
        equal,
        probe,
    })
}

fn row_key(row: &Value) -> Option<&str> {
    match *row {
        Value::Array(ref columns) => match *columns.get(0)? {
            Value::String(ref key) => Some(key),
            _ => None,
        },
        _ => None,
    }
}

/// Whether both are the same shared value, or undefined.
fn same_value(a: &Value, b: &Value) -> bool {
    match *a {
        Value::Object(ref x) => matches!(*b, Value::Object(ref y) if Rc::ptr_eq(x, y)),
        Value::Set(ref x) => matches!(*b, Value::Set(ref y) if Rc::ptr_eq(x, y)),
        Value::String(ref x) => matches!(*b, Value::String(ref y) if Rc::ptr_eq(x, y)),
        Value::Undefined => matches!(*b, Value::Undefined),
        _ => false,
    }
}

impl JoinPlan {
    /// Rows after `current` that can match, or `None` if the operands are not
    /// of the types the index covers.
    fn candidates(&self, x: &Value, related: &Value, current: usize) -> Option<Candidates> {
        let Value::String(ref x_key) = *x else {
            return None;
        };
        let size = related_len(related)?;
        let mut rows: Vec<usize> = Vec::new();
        let after = |r: &usize| *r > current;
        if size <= self.rows.len() {
            let mut add = |key: &Value| {
                if let Value::String(ref s) = *key {
                    if let Some(found) = self.rows_by_key.get(&**s) {
                        rows.extend(found.iter().copied().filter(after));
                    }
                }
            };
            add(x);
            match *related {
                Value::Object(ref o) => o.keys().for_each(&mut add),
                Value::Set(ref s) => s.iter().for_each(&mut add),
                _ => {}
            }
        } else {
            for (key, found) in &self.rows_by_key {
                let probe = Value::from(key.as_str());
                if **key == **x_key || related[&probe] != Value::Undefined {
                    rows.extend(found.iter().copied().filter(after));
                }
            }
        }
        rows.sort_unstable();
        rows.dedup();
        Some(Candidates {
            x: x.clone(),
            related: related.clone(),
            rows,
            next: 0,
        })
    }
}

fn related_len(related: &Value) -> Option<usize> {
    match *related {
        Value::Object(ref o) => Some(o.len()),
        Value::Set(ref s) => Some(s.len()),
        Value::Undefined => Some(0),
        _ => None,
    }
}

impl RegoVM {
    /// Join state for the loop that starts at the current instruction.
    pub(super) fn join_state(
        &self,
        params: &LoopParams,
        iteration: &IterationState,
    ) -> Option<JoinState> {
        let plans = &self.program.derived.join_plans;
        if plans.is_empty() {
            return None;
        }
        let plan = plans.get(&self.pc)?;
        let same_rows = matches!(*iteration, IterationState::Array { ref items, .. } if Rc::ptr_eq(items, &plan.rows));
        (same_rows && plan.params == *params && self.skipped_work_unobservable()).then(|| {
            JoinState {
                plan: plan.clone(),
                candidates: None,
            }
        })
    }

    /// Called at a `LoopNext` before it is executed: if the next rows cannot
    /// match, makes the last of them the current one.
    #[inline(always)]
    pub(super) fn skip_join_rows(&mut self) -> Result<()> {
        match self.loop_stack.last() {
            Some(ctx) if ctx.join.is_some() && ctx.current_iteration_failed => {
                self.skip_join_rows_slow()
            }
            _ => Ok(()),
        }
    }

    fn skip_join_rows_slow(&mut self) -> Result<()> {
        let Some(&mut LoopContext {
            iteration_state:
                IterationState::Array {
                    ref items,
                    ref mut index,
                },
            ref mut join,
            ref mut total_iterations,
            ..
        }) = self.loop_stack.last_mut()
        else {
            return Ok(());
        };
        let Some(state) = join.as_mut() else {
            return Ok(());
        };
        let plan = state.plan.clone();
        let (Some(x), Some(related)) = (
            self.registers.get(usize::from(plan.x)),
            self.registers.get(usize::from(plan.related)),
        ) else {
            return Ok(());
        };

        if state.candidates.is_none() {
            // Looking up the elements of `related` pays off only after a
            // comparable number of rows; an early match should stay cheap.
            let size = related_len(related).unwrap_or(0).min(items.len());
            if index.saturating_add(1).saturating_mul(2) < size {
                return Ok(());
            }
            state.candidates = plan.candidates(x, related, *index);
        }
        let Some(candidates) = state
            .candidates
            .as_mut()
            .filter(|c| same_value(&c.x, x) && same_value(&c.related, related))
        else {
            *join = None;
            return Ok(());
        };

        while candidates
            .rows
            .get(candidates.next)
            .is_some_and(|r| *r <= *index)
        {
            candidates.next = candidates.next.saturating_add(1);
        }
        let next = candidates
            .rows
            .get(candidates.next)
            .copied()
            .unwrap_or_else(|| items.len());
        let last = next.saturating_sub(1);
        let skipped = last.saturating_sub(*index);
        if skipped == 0 {
            return Ok(());
        }
        let executed = self
            .executed_instructions
            .saturating_add(skipped.saturating_mul(ROW_COST));
        // Let the plain rows find the exact place where the limit is hit.
        if executed > self.max_instructions {
            return Ok(());
        }
        let Some(row) = items.get(last).cloned() else {
            return Ok(());
        };
        let key = row[&Value::from(0)].clone();
        let probe = related[&key].clone();

        #[cfg(test)]
        SKIPPED.with(|s| s.set(s.get().saturating_add(skipped)));
        *index = last;
        *total_iterations = total_iterations.saturating_add(skipped);
        self.executed_instructions = executed;
        self.set_register(plan.params.key_reg, Value::from(last))?;
        self.set_register(plan.params.value_reg, row)?;
        self.set_register(plan.key, key)?;
        self.set_register(plan.equal, Value::Bool(false))?;
        self.set_register(plan.probe, probe)
    }
}

// Builds with enforced allocator limits have no derived plans.
#[cfg(all(test, not(all(feature = "allocator-memory-limits", not(miri)))))]
mod tests {
    use super::SKIPPED;
    use crate::languages::rego::compiler::Compiler;
    use crate::rvm::program::{DeserializationResult, Program};
    use crate::rvm::vm::{ExecutionMode, RegoVM};
    use crate::utils::limits::ExecutionTimerConfig;
    use crate::{Engine, Rc, Value};
    use alloc::format;
    use alloc::string::{String, ToString as _};
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    /// 24 definitions over `keys` different groups, with a per-row conjunct.
    fn compile(keys: usize) -> Arc<Program> {
        let mut policy = String::from(
            "package t\nimport rego.v1\ndefault allow := false\nwithin(c, p) if c == p\nwithin(c, p) if data.anc[c][p]\n",
        );
        for i in 0..24 {
            policy.push_str(&format!(
                "allow if {{\n  within(input.p, \"g{}\")\n  within(input.n, \"n{}\")\n}}\n",
                i % keys,
                i / 4
            ));
        }
        let mut engine = Engine::new();
        engine.add_policy("t.rego".to_string(), policy).unwrap();
        engine.set_rule_grouping(true);
        let compiled = engine
            .compile_with_entrypoint(&Rc::from("data.t.allow"))
            .unwrap();
        let (program, report) =
            Compiler::compile_lowered_with_report(&compiled, &["data.t.allow"], &[]);
        #[cfg_attr(not(feature = "bench-fold-inline"), allow(unused_mut))]
        let mut program = program.unwrap();
        assert_eq!(program.derived.join_plans.len(), 1, "{report:#?}");
        // A decision plan would run instead of the loop.
        #[cfg(feature = "bench-fold-inline")]
        Arc::make_mut(&mut program).derived.decision_plans.clear();
        program
    }

    /// Everything a run leaves behind.
    fn run(
        program: &Arc<Program>,
        data: &Value,
        input: &Value,
        limit: usize,
        setup: fn(&mut RegoVM),
    ) -> (String, usize, Vec<Value>) {
        let mut vm = RegoVM::new();
        vm.set_max_instructions(limit);
        vm.load_program(program.clone());
        vm.set_data(data.clone()).unwrap();
        vm.set_input(input.clone());
        setup(&mut vm);
        let result = format!("{:?}", vm.execute());
        (result, vm.executed_instructions, vm.registers.clone())
    }

    fn plain(program: &Arc<Program>) -> Arc<Program> {
        let mut plain = (**program).clone();
        plain.derived.join_plans.clear();
        Arc::new(plain)
    }

    fn skipped(f: impl FnOnce()) -> usize {
        SKIPPED.with(|s| s.set(0));
        f();
        SKIPPED.with(|s| s.get())
    }

    fn datasets() -> Vec<Value> {
        let all: String = (0..24).map(|i| format!("\"g{i}\": true, ")).collect();
        let many: String = (0..90).map(|i| format!("\"g{}\": true, ", i * 7)).collect();
        let mut data: Vec<Value> = [
            "{}".to_string(),
            r#"{"g0": true}"#.to_string(),
            r#"{"g5": true, "g23": true, "other": true}"#.to_string(),
            r#"{"g5": false, "g6": null, "g11": 0}"#.to_string(),
            format!("{{{all} \"z\": true}}"),
            format!("{{{many} \"g3\": false}}"),
            r#"["g5", "g6"]"#.to_string(),
            "\"g5\"".to_string(),
            "7".to_string(),
        ]
        .iter()
        .map(|anc| {
            Value::from_json_str(&format!(
                r#"{{"anc": {{"u": {anc}, "g5": {anc}, "g23": {{"g9": true}}}}}}"#
            ))
            .unwrap()
        })
        .collect();
        // A set of ancestors cannot come from JSON.
        let set = Value::from_set(["g2", "g20"].map(Value::from).into_iter().collect());
        let mut of_set = Value::from_json_str(r#"{"anc": {}}"#).unwrap();
        *of_set
            .as_object_mut()
            .unwrap()
            .get_mut(&Value::from("anc"))
            .unwrap() = Value::from_map([(Value::from("u"), set)].into_iter().collect());
        data.push(of_set);
        data
    }

    /// Results, errors, instruction counts and registers are those of the
    /// plain loop, at every instruction limit.
    #[test]
    fn skipping_rows_is_unobservable() {
        for keys in [24, 12] {
            let program = compile(keys);
            let plain = plain(&program);
            let count = skipped(|| {
                for data in datasets() {
                    for p in ["\"u\"", "\"g5\"", "\"g23\"", "\"nobody\"", "3", "null"] {
                        for n in ["\"n0\"", "\"n1\"", "\"n2\"", "\"n5\"", "\"x\"", "7"] {
                            let input =
                                Value::from_json_str(&format!("{{\"p\": {p}, \"n\": {n}}}"))
                                    .unwrap();
                            let full = run(&plain, &data, &input, 100_000, |_| {});
                            let end = full.1;
                            let expected =
                                core::iter::once((100_000, full)).chain((0..=end).map(|limit| {
                                    (limit, run(&plain, &data, &input, limit, |_| {}))
                                }));
                            for (limit, expected) in expected {
                                let actual = run(&program, &data, &input, limit, |_| {});
                                assert_eq!(actual, expected, "{limit} {input} {data}");
                            }
                        }
                    }
                }
            });
            assert!(count > 0, "no rows were skipped");
        }
    }

    #[test]
    fn plain_rows_when_work_could_be_observed() {
        let program = compile(24);
        let data = datasets().swap_remove(2);
        let input = Value::from_json_str(r#"{"p": "u", "n": "n5"}"#).unwrap();
        let count = |setup: fn(&mut RegoVM)| {
            skipped(|| {
                let (result, _, _) = run(&program, &data, &input, 100_000, setup);
                assert_eq!(result, "Ok(Bool(true))");
            })
        };
        assert!(count(|_| {}) > 0);
        assert_eq!(
            count(
                |vm| vm.set_execution_timer_config(Some(ExecutionTimerConfig {
                    limit: core::time::Duration::from_secs(3600),
                    check_interval: core::num::NonZeroU32::MIN,
                }))
            ),
            0
        );
        assert_eq!(
            count(|vm| vm.set_execution_mode(ExecutionMode::Suspendable)),
            0
        );
    }

    #[test]
    fn plans_follow_the_program() {
        let program = compile(24);
        let bytes = program.serialize_binary().unwrap();
        let DeserializationResult::Complete(restored) =
            Program::deserialize_binary(&bytes).unwrap()
        else {
            panic!("partial");
        };
        assert_eq!(restored.derived.join_plans.len(), 1);

        // Swap the keys of the table after the plans were built.
        let data = datasets().swap_remove(2);
        let input = Value::from_json_str(r#"{"p": "u", "n": "n5"}"#).unwrap();
        let mut edited = (*program).clone();
        for literal in &mut edited.literals {
            let rows = literal.as_array().ok().filter(|rows| rows.len() == 24);
            if let Some(rows) = rows.cloned() {
                *literal = Value::from_json_str(
                    &Value::from(rows.iter().cloned().collect::<Vec<_>>())
                        .to_string()
                        .replace("\"g23\"", "\"gone\""),
                )
                .unwrap();
            }
        }
        let count = skipped(|| {
            let (result, _, _) = run(&Arc::new(edited), &data, &input, 100_000, |_| {});
            assert_eq!(result, "Ok(Bool(false))");
        });
        assert_eq!(count, 0, "stale plans are not used");

        // Loop parameters are not part of the snapshot but checked on use.
        let mut edited = (*program).clone();
        let other = edited.instruction_data.loop_params[0]
            .collection
            .wrapping_add(1);
        edited.instruction_data.loop_params[0].collection = other;
        let edited = Arc::new(edited);
        assert_eq!(
            run(&edited, &data, &input, 100_000, |_| {}),
            run(&plain(&edited), &data, &input, 100_000, |_| {})
        );
    }
}
