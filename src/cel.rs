// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Public API for the CEL (Common Expression Language) frontend.
//!
//! CEL expressions are parsed, compiled to RVM bytecode, and evaluated by
//! the RVM. Runtime CEL errors surface as the [`CelError::Runtime`] variant.
//!
//! # Example
//!
//! ```
//! use regorus::cel::compile_cel;
//! use regorus::Value;
//! use std::collections::HashMap;
//!
//! let program = compile_cel("a + b * 2").unwrap();
//! let mut context: HashMap<String, Value> = HashMap::new();
//! context.insert("a".to_string(), Value::from(1));
//! context.insert("b".to_string(), Value::from(10));
//! assert_eq!(program.evaluate(context, Value::Null).unwrap(), Value::from(21));
//! ```

#![allow(clippy::indexing_slicing)]
#![allow(clippy::expect_used)]

use crate::languages::cel::ast::CelExpr;
use crate::languages::cel::error::CelError;
use crate::number::Number;
use crate::rvm::program::Program;
use crate::rvm::vm::RegoVM;
use crate::{Map, Rc, Source, Value};
use alloc::string::{String, ToString as _};

/// A compiled CEL expression ready for evaluation.
#[derive(Clone, Debug)]
pub struct CelProgram {
    /// The RVM program (entry point `main` at PC 0).
    pub program: Rc<Program>,
    /// The original expression text (for error reporting).
    pub source_text: String,
    /// Resolved `main` entry-point PC, so evaluation skips the per-call
    /// name lookup.
    entry_point_pc: usize,
}

impl CelProgram {
    /// Evaluate the expression with the given context (variables) and input.
    ///
    /// Returns the result as a [`Value`]. A CEL runtime error (any
    /// expression that failed) returns [`CelError::Runtime`].
    pub fn evaluate(&self, context: Map<String, Value>, input: Value) -> Result<Value, CelError> {
        let mut vm = RegoVM::new();
        vm.load_program(self.program.clone());
        // CEL runs non-strictly: builtin failures produce Undefined rather
        // than aborting, and Undefined propagates as the CEL error value.
        vm.set_strict_builtin_errors(false);
        vm.set_context(context_to_value(&context));
        vm.set_input(input.clone());
        match vm.execute_entry_point_at(self.entry_point_pc) {
            Ok(value) => {
                if matches!(value, Value::Undefined) {
                    Err(CelError::Runtime("expression evaluated to an error".into()))
                } else {
                    Ok(value)
                }
            }
            Err(e) => Err(CelError::Vm(e.to_string())),
        }
    }

    /// Evaluate with a JSON-serializable context and return the result as a
    /// [`Value`].
    pub fn evaluate_json(
        &self,
        context: Map<String, Value>,
        input: Value,
    ) -> Result<Value, CelError> {
        self.evaluate(context, input)
    }

    /// Evaluate the expression with the dedicated CEL fast evaluator.
    ///
    /// Same semantics as [`evaluate`](Self::evaluate) (identical compiler,
    /// value model, and builtins) but runs a tight dispatch loop without the
    /// RVM's generic execution-state apparatus. Useful when the expression
    /// is evaluated repeatedly: create a `CelFastEvaluator` once and call
    /// [`CelFastEvaluator::evaluate`](crate::cel_fast::CelFastEvaluator::evaluate)
    /// per evaluation.
    pub fn evaluate_fast(
        &self,
        context: Map<String, Value>,
        input: Value,
    ) -> Result<Value, CelError> {
        let mut ev =
            crate::cel_fast::CelFastEvaluator::new(self.program.clone(), self.entry_point_pc);
        ev.set_context(context);
        ev.set_input(input);
        match ev.evaluate() {
            Ok(Value::Undefined) => {
                Err(CelError::Runtime("expression evaluated to an error".into()))
            }
            other => other,
        }
    }

    /// Create a reusable [`CelFastEvaluator`](crate::cel_fast::CelFastEvaluator)
    /// for this program (avoids per-evaluation evaluator construction).
    pub fn fast_evaluator(&self) -> crate::cel_fast::CelFastEvaluator {
        crate::cel_fast::CelFastEvaluator::new(self.program.clone(), self.entry_point_pc)
    }
}

/// Convert a variable map into the VM context value (a JSON object keyed
/// by the variable names).
fn context_to_value(context: &Map<String, Value>) -> Value {
    let obj: crate::value::Object = context
        .iter()
        .map(|(k, v)| (Value::from(k.clone()), v.clone()))
        .collect();
    Value::Object(Rc::new(obj))
}

/// Compile a CEL expression to a [`CelProgram`].
///
/// # Errors
///
/// Returns [`CelError::Parse`] if the expression cannot be parsed, or
/// [`CelError::Compile`] if it cannot be compiled.
pub fn compile_cel(expression: &str) -> Result<CelProgram, CelError> {
    let source = Source::from_contents("cel_expression".into(), expression.to_string())
        .map_err(|e| CelError::Parse(e.to_string()))?;
    let ast: CelExpr = crate::languages::cel::parser::parse_cel(source)?;
    let program = crate::languages::cel::compiler::compile(&ast)?;
    let entry_point_pc = program
        .get_entry_point("main")
        .ok_or(CelError::Compile("missing 'main' entry point".into()))?;
    Ok(CelProgram {
        program: Rc::new(program),
        source_text: expression.to_string(),
        entry_point_pc,
    })
}

/// Recursively normalize unsigned 64-bit numbers that fit in `i64` to signed
/// [`Number::Int`], descending into arrays and objects.
///
/// JSON/YAML integer values are 64-bit signed by convention, but `serde`
/// surfaces non-negative integers as unsigned, so a file-loaded value like
/// `1` arrives as `uint`. CEL's default numeric type is `int`, and mixing
/// `int` and `uint` operands is a CEL type error (`1 + 1u`). Applying this to
/// values loaded from external data makes them behave as the `int` literals a
/// user would expect. Values that already fit `int` (or exceed it) and all
/// non-numeric values are left unchanged.
pub fn normalize_numbers(v: Value) -> Value {
    match v {
        // Convert unsigned integers that fit in `i64` to signed `int`; larger
        // unsigned values keep their type.
        Value::Number(Number::UInt(u)) => i64::try_from(u)
            .map(Number::Int)
            .map_or(Value::Number(Number::UInt(u)), Value::Number),
        Value::Array(arr) => {
            let items: alloc::vec::Vec<Value> = arr
                .iter()
                .map(|item| normalize_numbers(item.clone()))
                .collect();
            Value::from(items)
        }
        Value::Object(obj) => {
            let mut out = crate::value::Object::new();
            for (k, val) in obj.iter() {
                out.insert(normalize_numbers(k.clone()), normalize_numbers(val.clone()));
            }
            Value::Object(Rc::new(out))
        }
        other => other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::shadow_unrelated)]
mod tests {
    use super::*;

    fn ctx(pairs: &[(&str, Value)]) -> Map<String, Value> {
        pairs
            .iter()
            .map(|pair| (pair.0.to_string(), pair.1.clone()))
            .collect()
    }

    /// Repeated evaluations with the same context object must return the
    /// same result (slot resolution skipped), and switching to a different
    /// context object must re-resolve (no stale slots).
    #[test]
    fn load_var_context_identity() {
        let prog = compile_cel("x1 + 1").unwrap();
        let obj1 = {
            let mut o = crate::value::Object::new();
            o.insert(Value::from("x1"), Value::from(41));
            o
        };
        let ctx1 = Value::Object(Rc::new(obj1.clone()));
        let ctx2 = ctx1.clone(); // same underlying object (Rc clone)
        let obj3 = {
            let mut o = crate::value::Object::new();
            o.insert(Value::from("x1"), Value::from(99));
            o
        };
        let ctx3 = Value::Object(Rc::new(obj3)); // different object, same key

        let mut vm = RegoVM::new();
        vm.load_program(prog.program.clone());
        vm.set_strict_builtin_errors(false);
        vm.set_input(Value::Null);

        vm.set_context(ctx1.clone());
        assert_eq!(
            vm.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::from(42)
        );
        // Same object again (skipped resolution) — same result.
        vm.set_context(ctx2.clone());
        assert_eq!(
            vm.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::from(42)
        );
        // Different object holding a different value — must re-resolve.
        vm.set_context(ctx3.clone());
        assert_eq!(
            vm.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::from(100)
        );
        // Back to the first object — re-resolve again.
        vm.set_context(ctx1.clone());
        assert_eq!(
            vm.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::from(42)
        );
    }

    /// `LoadVar` slot resolution: values come from the context, a missing
    /// variable resolves to `Undefined` (surfacing as a CEL runtime error),
    /// and repeated references share one slot.
    #[test]
    fn load_var_slot_resolution() {
        let prog = compile_cel("x1 * x1 + 1").unwrap();
        // One slot per distinct variable, not per reference.
        assert_eq!(prog.program.var_slots, alloc::vec!["x1".to_string()]);

        let mut vm = RegoVM::new();
        vm.load_program(prog.program.clone());
        vm.set_strict_builtin_errors(false);
        vm.set_context(Value::Object(Rc::new({
            let mut o = crate::value::Object::new();
            o.insert(Value::from("x1"), Value::from(6));
            o
        })));
        vm.set_input(Value::Null);
        assert_eq!(
            vm.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::from(37)
        );

        // Missing variable -> Undefined slot -> CEL error.
        let mut vm2 = RegoVM::new();
        vm2.load_program(prog.program.clone());
        vm2.set_strict_builtin_errors(false);
        vm2.set_context(Value::new_object());
        vm2.set_input(Value::Null);
        assert_eq!(
            vm2.execute_entry_point_at(prog.entry_point_pc).unwrap(),
            Value::Undefined
        );
        // A missing variable must surface as a CEL runtime error.
        compile_cel("x1")
            .unwrap()
            .evaluate(ctx(&[]), Value::Null)
            .unwrap_err();
    }

    /// The `CelString` fast path: 2-argument string builtins are emitted as
    /// `CelString` instructions (no `BuiltinCall` params) and evaluate with
    /// builtin-identical semantics, including errors on non-string operands.
    #[test]
    fn cel_string_fast_path() {
        use crate::rvm::instructions::{CelStringOp, Instruction};

        let prog =
            compile_cel("s.startsWith(\"a\") && s.contains(\"b\") && s.endsWith(\"c\")").unwrap();
        let mut starts = 0_usize;
        let mut contains = 0_usize;
        let mut ends = 0_usize;
        for instruction in prog.program.instructions.iter() {
            if let Instruction::CelString { op, .. } = *instruction {
                match op {
                    CelStringOp::StartsWith => starts += 1,
                    CelStringOp::Contains => contains += 1,
                    CelStringOp::EndsWith => ends += 1,
                }
            }
        }
        assert_eq!((starts, contains, ends), (1, 1, 1));
        // The fast-pathed builtins leave no entries in the builtin info
        // table (the remaining params are the `&&` conjunction calls).
        let fast_pathed_in_table = prog.program.builtin_info_table.iter().any(|info| {
            matches!(
                info.name.as_str(),
                "cel.starts_with" | "cel.contains" | "cel.ends_with"
            )
        });
        assert!(!fast_pathed_in_table);

        let abc = Value::from("abc");
        assert_eq!(
            compile_cel("s.startsWith(\"a\")")
                .unwrap()
                .evaluate(ctx(&[("s", abc.clone())]), Value::Null)
                .unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            compile_cel("s.contains(\"b\")")
                .unwrap()
                .evaluate(ctx(&[("s", abc.clone())]), Value::Null)
                .unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            compile_cel("s.endsWith(\"c\")")
                .unwrap()
                .evaluate(ctx(&[("s", abc.clone())]), Value::Null)
                .unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            compile_cel("s.startsWith(\"z\")")
                .unwrap()
                .evaluate(ctx(&[("s", abc.clone())]), Value::Null)
                .unwrap(),
            Value::Bool(false)
        );
        // Non-string operand: same error behavior as the builtin path.
        let non_string = compile_cel("s.startsWith(\"a\")")
            .unwrap()
            .evaluate(ctx(&[("s", Value::from(1))]), Value::Null);
        let is_error = non_string.is_err();
        assert!(is_error, "non-string operand must surface as a CEL error");
    }

    /// The `CelUnary`/`CelIn` fast paths: `size`/`isEmpty`/`in` are emitted
    /// as dedicated instructions and evaluate with builtin-identical
    /// semantics.
    #[test]
    fn cel_unary_in_fast_path() {
        use crate::rvm::instructions::{CelUnaryOp, Instruction};

        let prog = compile_cel("s.size() > 0 && !s.isEmpty() && \"k\" in m").unwrap();
        let mut unaries = alloc::vec::Vec::new();
        let mut ins = 0_usize;
        for instruction in prog.program.instructions.iter() {
            if let Instruction::CelUnary { op, .. } = *instruction {
                unaries.push(op);
            } else if matches!(instruction, Instruction::CelIn { .. }) {
                ins += 1;
            }
        }
        assert_eq!(unaries, alloc::vec![CelUnaryOp::Size, CelUnaryOp::IsEmpty]);
        assert_eq!(ins, 1);

        let abc = Value::from("abc");
        let m = Value::Object(Rc::new({
            let mut o = crate::value::Object::new();
            o.insert(Value::from("k"), Value::from(1));
            o
        }));
        let full = ctx(&[("s", abc.clone()), ("m", m.clone())]);
        assert_eq!(
            compile_cel("s.size()")
                .unwrap()
                .evaluate(full.clone(), Value::Null)
                .unwrap(),
            Value::from(3)
        );
        assert_eq!(
            compile_cel("s.isEmpty()")
                .unwrap()
                .evaluate(full.clone(), Value::Null)
                .unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            compile_cel("\"k\" in m")
                .unwrap()
                .evaluate(full.clone(), Value::Null)
                .unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            compile_cel("\"z\" in m")
                .unwrap()
                .evaluate(full.clone(), Value::Null)
                .unwrap(),
            Value::Bool(false)
        );
        // `in` over a list: element membership.
        assert_eq!(
            compile_cel("\"b\" in [\"a\", \"b\"]")
                .unwrap()
                .evaluate(ctx(&[]), Value::Null)
                .unwrap(),
            Value::Bool(true)
        );
        // Unsupported operands: same error behavior as the builtin path.
        let non_container = compile_cel("\"k\" in 1")
            .unwrap()
            .evaluate(ctx(&[]), Value::Null);
        let is_error = non_container.is_err();
        assert!(
            is_error,
            "non-container operand must surface as a CEL error"
        );
        let bad_size = compile_cel("s.size()")
            .unwrap()
            .evaluate(ctx(&[("s", Value::from(1))]), Value::Null);
        let is_error = bad_size.is_err();
        assert!(
            is_error,
            "size on a non-string/list/map/set must surface as a CEL error"
        );
    }
}
