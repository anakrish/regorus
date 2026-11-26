// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::errors::{Result, VmError};
use super::{ExecutionMode, RegoVM};
use crate::languages::cedar::authorization::{
    Authorizer, Decision, EvaluationError, PolicyDiagnostic, Response,
};
use crate::rvm::instructions::GuardMode;
use crate::rvm::Instruction;
use crate::{Rc, Value};
use alloc::collections::BTreeSet;
use alloc::string::ToString as _;
use alloc::vec::Vec;

impl RegoVM {
    pub(crate) fn authorize_cedar(
        &mut self,
        authorizer: &Authorizer,
        input: Value,
    ) -> Result<Response> {
        crate::utils::limits::without_memory_budget_scope(|| {
            Self::ensure_memory_budget_execution_mode()?;
            let strict = self.strict_builtin_errors;
            let previous_cache = self.cedar_cache.take();
            // Membership cache keys do not contain the entity store. Never reuse
            // an externally supplied cache across authorization inputs.
            self.strict_builtin_errors = true;
            self.execution_mode = ExecutionMode::RunToCompletion;
            self.set_input(input);
            let result = self.authorize_cedar_inner(authorizer);
            self.strict_builtin_errors = strict;
            self.cedar_cache = previous_cache;
            match result {
                Ok(response) => {
                    self.finish_implicit_memory_budget_execution();
                    Ok(response)
                }
                Err(error) => {
                    let error = self.apply_memory_budget_precedence(error);
                    Err(self.fail_run_to_completion(error))
                }
            }
        })
    }

    fn authorize_cedar_inner(&mut self, authorizer: &Authorizer) -> Result<Response> {
        self.reset_run_to_completion_state()?;
        self.reset_execution_timer_state();
        self.cedar_cache = Some(Rc::new(crate::languages::cedar::cache::CedarCache::new()));
        let mut permits = BTreeSet::new();
        let mut forbids = BTreeSet::new();
        let mut diagnostics = Vec::new();
        for policy in &authorizer.policies {
            // Only policy-local machine state is reset. In particular neither
            // the timer, instruction count nor memory baseline is replenished.
            let executed = self.executed_instructions;
            self.release_previous_execution_state();
            self.load_program(policy.program.clone());
            self.initialize_execution_state();
            self.executed_instructions = executed;
            self.validate_vm_state()?;
            self.check_initial_memory_limit()?;
            match self.jump_to(0) {
                Ok(value) if value == Value::from(1) => {
                    if policy.forbid {
                        forbids.insert(policy.id.clone());
                    } else {
                        permits.insert(policy.id.clone());
                    }
                }
                Ok(value) if value == Value::from(0) => {}
                Ok(_) => {
                    return Err(VmError::Internal {
                        message: "Cedar policy predicate returned a non-boolean decision".into(),
                        pc: self.pc,
                    })
                }
                Err(error) => {
                    let error = self.apply_memory_budget_precedence(error);
                    let evaluation_error = match error {
                        VmError::CedarEvaluation { error, .. } => error,
                        VmError::AssertionFailed { pc } => {
                            // Only the compiler's explicit boolean/missing-value
                            // guards are Cedar errors. Other assertions are fatal.
                            let builtin = pc
                                .checked_sub(1)
                                .and_then(|previous| self.program.instructions.get(previous))
                                .and_then(|instruction| match *instruction {
                                    Instruction::BuiltinCall { params_index } => self
                                        .program
                                        .instruction_data
                                        .builtin_call_params
                                        .get(usize::from(params_index)),
                                    _ => None,
                                })
                                .and_then(|params| {
                                    self.program.get_builtin_info(params.builtin_index)
                                })
                                .map(|info| info.name.as_str());
                            match (self.program.instructions.get(pc), builtin) {
                                (
                                    Some(&Instruction::Guard {
                                        mode: GuardMode::Condition,
                                        ..
                                    }),
                                    Some("is_boolean"),
                                ) => EvaluationError::ExpectedBoolean,
                                (
                                    Some(&Instruction::Guard {
                                        mode: GuardMode::NotUndefined,
                                        ..
                                    }),
                                    Some("cedar.attr"),
                                ) => EvaluationError::MissingValue,
                                _ => return Err(VmError::AssertionFailed { pc }),
                            }
                        }
                        other => return Err(other),
                    };
                    let span = self
                        .program
                        .instruction_spans
                        .get(self.pc)
                        .cloned()
                        .flatten();
                    let source = span
                        .as_ref()
                        .and_then(|span| span.get_source_name(&self.program.sources))
                        .map(|name| name.to_string());
                    diagnostics.push(PolicyDiagnostic {
                        policy_id: policy.id.clone(),
                        error: evaluation_error,
                        source,
                        span,
                    });
                }
            }
            self.memory_check()?;
        }
        let (decision, reasons) = if forbids.is_empty() {
            (
                if permits.is_empty() {
                    Decision::Deny
                } else {
                    Decision::Allow
                },
                permits,
            )
        } else {
            (Decision::Deny, forbids)
        };
        self.check_memory_budget()?;
        Ok(Response {
            decision,
            reasons,
            diagnostics,
        })
    }
}
