// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cedar skip-on-error authorization over independently compiled policy programs.
//!
//! The ordinary VM entry point remains fail-fast. Only this API recovers from
//! explicitly classified policy evaluation errors; execution failures are fatal.

use super::ast::{Effect, Policy};
use super::compiler::{compile_to_program, CompilerError, SpannedCompilerError};
use crate::rvm::program::{Program, SpanInfo};
use crate::rvm::vm::{RegoVM, VmError};
use crate::Value;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::sync::Arc;
use alloc::vec::Vec;
use thiserror::Error;

const POLICY_ID: &str = "cedar.authorization.policy_id";
const POLICY_EFFECT: &str = "cedar.authorization.effect";
const CONTRACT: &str = "cedar.authorization.version";

/// Recoverable Cedar expression errors, never resource or VM integrity errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EvaluationError {
    #[error("{message}")]
    InvalidValue { message: String },
    #[error("numeric overflow in Cedar {operation}")]
    IntegerOverflow { operation: &'static str },
    #[error("Assertion failed: missing Cedar attribute or value")]
    MissingValue,
    #[error("Assertion failed: Cedar condition must be boolean")]
    ExpectedBoolean,
}

/// A policy evaluation diagnostic, including the original source location.
#[derive(Debug, Clone)]
pub struct PolicyDiagnostic {
    pub policy_id: String,
    pub error: EvaluationError,
    pub source: Option<String>,
    pub span: Option<SpanInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub decision: Decision,
    /// Matching forbids on deny, matching permits on allow, empty on default deny.
    pub reasons: BTreeSet<String>,
    /// All errored policies, even if another policy already determines the decision.
    pub diagnostics: Vec<PolicyDiagnostic>,
}

/// Failures outside Cedar's skip-on-error policy boundary.
#[derive(Debug, Error)]
pub enum AuthorizationError {
    #[error("invalid normalized Cedar input: {}", crate::utils::diagnostic::bounded(format_args!("{error}")))]
    Input {
        #[source]
        error: anyhow::Error,
    },
    #[error("invalid Cedar authorization artifact: {0}")]
    Artifact(String),
    #[error(transparent)]
    Execution(#[from] VmError),
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledPolicy {
    pub id: String,
    pub forbid: bool,
    pub program: Arc<Program>,
}

/// An immutable authorization bundle. Each policy has a clean register/cache
/// context, but all policies share one authorization resource budget.
#[derive(Debug, Clone)]
pub struct Authorizer {
    pub(crate) policies: Vec<CompiledPolicy>,
}

impl Authorizer {
    /// Assign `policy0`, `policy1`, ... in source order, as Cedar's text parser does.
    pub fn compile(policies: &[Policy]) -> Result<Self, SpannedCompilerError> {
        Self::compile_with_ids(
            policies
                .iter()
                .enumerate()
                .map(|(index, policy)| (format!("policy{index}"), policy)),
        )
    }

    /// Compile policies with caller-provided identities (not annotation values).
    pub fn compile_with_ids<'a>(
        policies: impl IntoIterator<Item = (String, &'a Policy)>,
    ) -> Result<Self, SpannedCompilerError> {
        let mut compiled = Vec::new();
        let mut ids = BTreeSet::new();
        let mut instructions = 0_usize;
        for (id, policy) in policies {
            crate::utils::limits::enforce_memory_limit().map_err(CompilerError::from)?;
            if !ids.insert(id.clone()) {
                return Err(CompilerError::General {
                    message: format!("duplicate Cedar policy ID: {id}"),
                }
                .into());
            }
            // Compile the predicate with permit effect so its result is 0 or 1,
            // independently of the policy's actual effect.
            let mut predicate = policy.clone();
            predicate.effect = Effect::Permit;
            let mut program = compile_to_program(core::slice::from_ref(&predicate))?;
            instructions = instructions.saturating_add(program.instructions.len());
            if compiled.len() >= Program::MAX_ENTRY_POINTS
                || instructions > Program::MAX_INSTRUCTIONS
            {
                return Err(CompilerError::General {
                    message: String::from("Cedar authorization bundle exceeds program limits"),
                }
                .into());
            }
            let forbid = matches!(policy.effect, Effect::Forbid);
            program
                .metadata
                .annotations
                .insert(POLICY_ID.into(), id.clone().into());
            program.metadata.annotations.insert(
                POLICY_EFFECT.into(),
                Value::from(if forbid { "forbid" } else { "permit" }),
            );
            program
                .metadata
                .annotations
                .insert(CONTRACT.into(), Value::from(1));
            compiled.push(CompiledPolicy {
                id,
                forbid,
                program: Arc::new(program),
            });
        }
        Ok(Self { policies: compiled })
    }

    /// Reconstitute a bundle after each program's typed JSON/binary round trip.
    /// Policy IDs and effects live in the existing serialized metadata section;
    /// no bytecode or typed-value format change is necessary.
    pub fn from_programs(
        programs: impl IntoIterator<Item = Arc<Program>>,
    ) -> Result<Self, AuthorizationError> {
        let mut policies = Vec::new();
        let mut ids = BTreeSet::new();
        let mut instructions = 0_usize;
        for program in programs {
            crate::utils::limits::enforce_memory_limit().map_err(|error| {
                AuthorizationError::Execution(anyhow::Error::from(error).into())
            })?;
            program
                .validate_limits()
                .map_err(AuthorizationError::Artifact)?;
            let annotations = &program.metadata.annotations;
            let id = annotations.get(POLICY_ID).and_then(|v| v.as_string().ok());
            let effect = annotations
                .get(POLICY_EFFECT)
                .and_then(|v| v.as_string().ok());
            let (Some(id), Some(effect)) = (id, effect) else {
                return Err(AuthorizationError::Artifact(
                    "missing policy identity/effect".into(),
                ));
            };
            if program.metadata.language != "cedar"
                || program.needs_recompilation
                || annotations.get(CONTRACT) != Some(&Value::from(1))
                || !matches!(effect.as_ref(), "permit" | "forbid")
                || program.get_entry_point("cedar.authorize") != Some(0)
                || !ids.insert(id.to_string())
            {
                return Err(AuthorizationError::Artifact(
                    "invalid policy contract".into(),
                ));
            }
            instructions = instructions.saturating_add(program.instructions.len());
            if policies.len() >= Program::MAX_ENTRY_POINTS
                || instructions > Program::MAX_INSTRUCTIONS
            {
                return Err(AuthorizationError::Artifact(
                    "bundle exceeds program limits".into(),
                ));
            }
            policies.push(CompiledPolicy {
                id: id.to_string(),
                forbid: effect.as_ref() == "forbid",
                program,
            });
        }
        Ok(Self { policies })
    }

    pub fn programs(&self) -> impl ExactSizeIterator<Item = &Arc<Program>> {
        self.policies.iter().map(|policy| &policy.program)
    }

    /// Authorize normalized input using the supplied VM's resource settings.
    ///
    /// Runs synchronously, with strict builtins regardless of the VM's ordinary
    /// execution mode/strictness. Normalization is not full schema validation.
    pub fn authorize(&self, vm: &mut RegoVM, input: Value) -> Result<Response, AuthorizationError> {
        validate_input(&input).map_err(|error| AuthorizationError::Input { error })?;
        vm.authorize_cedar(self, input)
            .map_err(AuthorizationError::Execution)
    }
}

fn validate_input(input: &Value) -> anyhow::Result<()> {
    crate::utils::depth::check_value(input, crate::utils::depth::MAX_DEPTH)?;
    let fields = input.as_object()?;
    for name in ["principal", "action", "resource"] {
        anyhow::ensure!(
            matches!(fields.get(&Value::from(name)), Some(Value::Entity(_, _))),
            "expected normalized {name} entity UID"
        );
    }
    anyhow::ensure!(
        matches!(fields.get(&Value::from("context")), Some(Value::Object(_))),
        "expected context record"
    );
    super::input::validate_entities(
        fields
            .get(&Value::from("entities"))
            .ok_or_else(|| anyhow::anyhow!("missing entities"))?,
    )
}
