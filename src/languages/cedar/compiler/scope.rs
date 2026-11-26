// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::error::{CompilerError, Result};
use super::helpers::path_to_string;
use super::Compiler;
use crate::languages::cedar::ast::*;

impl Compiler {
    pub(super) fn compile_scope(&mut self, scope: &Scope) -> Result<u8> {
        self.with_register_scope(|this| this.compile_scope_inner(scope))
    }

    fn compile_scope_inner(&mut self, scope: &Scope) -> Result<u8> {
        self.with_span(&scope.span, |this| {
            let principal_match = this.compile_principal(&scope.principal)?;
            this.compile_short_circuit(principal_match, false, |this| {
                let action_match = this.compile_action(&scope.action)?;
                this.compile_short_circuit(action_match, false, |this| {
                    this.compile_resource(&scope.resource)
                })
            })
        })
    }

    fn compile_principal(&mut self, principal: &Principal) -> Result<u8> {
        self.with_span(&principal.span, |this| {
            let principal_reg = this.get_principal_register()?;
            this.compile_qualifier(principal_reg, principal.qualifier.as_ref(), true)
        })
    }

    fn compile_action(&mut self, action: &Action) -> Result<u8> {
        let action_reg = self.get_action_register()?;
        match *action {
            Action::All => self.emit_load_bool(true),
            Action::Equals {
                ref span,
                ref entity,
            } => self.with_span(span, |this| {
                let entity_reg = this.compile_entity(entity)?;
                this.emit_eq(action_reg, entity_reg)
            }),
            Action::In {
                ref span,
                ref entities,
            } => self.with_span(span, |this| {
                let list_reg = this.compile_entity_list(entities)?;
                this.emit_cedar_in_set(action_reg, list_reg)
            }),
        }
    }

    fn compile_resource(&mut self, resource: &Resource) -> Result<u8> {
        self.with_span(&resource.span, |this| {
            let resource_reg = this.get_resource_register()?;
            this.compile_qualifier(resource_reg, resource.qualifier.as_ref(), false)
        })
    }

    fn compile_qualifier(
        &mut self,
        subject_reg: u8,
        qualifier: Option<&Qualifier>,
        is_principal: bool,
    ) -> Result<u8> {
        let Some(qualifier) = qualifier else {
            return self.emit_load_bool(true);
        };

        self.with_span(qualifier.span(), |this| match *qualifier {
            Qualifier::Equals { ref category, .. } => {
                let entity_reg = this.compile_entity_or_template(category, is_principal)?;
                this.emit_eq(subject_reg, entity_reg)
            }
            Qualifier::In { ref category, .. } => {
                let entity_reg = this.compile_entity_or_template(category, is_principal)?;
                this.emit_cedar_in(subject_reg, entity_reg)
            }
            Qualifier::IsIn {
                ref path,
                ref category,
                ..
            } => {
                let type_reg = this.emit_load_literal(path_to_string(path)?)?;
                let is_reg = this.emit_cedar_is(subject_reg, type_reg)?;
                category.as_ref().map_or(Ok(is_reg), |category| {
                    this.compile_short_circuit(is_reg, false, |this| {
                        let entity_reg = this.compile_entity_or_template(category, is_principal)?;
                        this.emit_cedar_in(subject_reg, entity_reg)
                    })
                })
            }
        })
    }

    pub(super) fn compile_conditions(&mut self, conditions: &[Condition]) -> Result<u8> {
        self.with_register_scope(|this| this.compile_conditions_inner(conditions))
    }

    fn compile_conditions_inner(&mut self, conditions: &[Condition]) -> Result<u8> {
        let registers = self.live_registers;
        let mut conditions = conditions.iter();
        let Some(first) = conditions.next() else {
            return self.emit_load_bool(true);
        };
        let mut combined = self.compile_condition(first)?;
        for condition in conditions {
            combined = self.with_span(&condition.span, |this| {
                this.compile_short_circuit(combined, false, |this| {
                    this.compile_condition(condition)
                })
            })?;
            self.restore_registers(registers, combined);
        }
        Ok(combined)
    }

    fn compile_condition(&mut self, condition: &Condition) -> Result<u8> {
        self.with_register_scope(|this| this.compile_condition_inner(condition))
    }

    fn compile_condition_inner(&mut self, condition: &Condition) -> Result<u8> {
        let registers = self.live_registers;
        self.with_span(&condition.span, |this| {
            let mut exprs = condition.exprs.iter();
            let mut body = match exprs.next() {
                Some(expr) => this.compile_expr(expr)?,
                None => this.emit_load_bool(true)?,
            };
            this.emit_assert_boolean(body)?;
            for expr in exprs {
                body = this.with_span(expr.span(), |this| {
                    this.compile_short_circuit(body, false, |this| this.compile_expr(expr))
                })?;
                this.restore_registers(registers, body);
            }
            match condition.ctype {
                ConditionType::When => Ok(body),
                ConditionType::Unless => this.emit_not(body),
            }
        })
    }

    fn compile_entity_or_template(
        &mut self,
        entity: &EntityOrTemplate,
        _is_principal: bool,
    ) -> Result<u8> {
        match *entity {
            EntityOrTemplate::Entity { ref entity } => self.compile_entity(entity),
            EntityOrTemplate::Template { .. } => Err(CompilerError::TemplateUnsupported.into()),
        }
    }
}
