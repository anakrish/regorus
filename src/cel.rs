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
//! use regorus::cel::{compile_cel, CelProgram};
//! use regorus::Value;
//!
//! let program: CelProgram = compile_cel("a + b * 2").unwrap();
//! let mut context = regorus::Map::new();
//! context.insert("a".into(), Value::Number(1.into()));
//! context.insert("b".into(), Value::Number(10.into()));
//! assert_eq!(program.evaluate_json(context, Value::Null).unwrap(), 21);
//! ```

#![allow(clippy::indexing_slicing)]
#![allow(clippy::expect_used)]

use crate::languages::cel::ast::CelExpr;
use crate::languages::cel::error::CelError;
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
        match vm.execute_entry_point_by_name("main") {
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
    Ok(CelProgram {
        program: Rc::new(program),
        source_text: expression.to_string(),
    })
}
