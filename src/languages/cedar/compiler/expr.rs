// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::error::{CompilerError, Result};
use crate::languages::cedar::ast::*;
use crate::rvm::Instruction;
use crate::Value;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::helpers::{path_to_entity, path_to_name, path_to_string};
use super::Compiler;

impl Compiler {
    pub(super) fn compile_expr(&mut self, expr: &Expr) -> Result<u8> {
        self.with_register_scope(|this| this.compile_expr_inner(expr))
    }

    fn compile_expr_inner(&mut self, expr: &Expr) -> Result<u8> {
        self.with_span(expr.span(), |this| match *expr {
            Expr::Bool { ref value, .. } => Ok(this.emit_load_literal(value.clone())?),
            Expr::Str { ref value, .. } => Ok(this.emit_load_literal(value.clone())?),
            Expr::Number { ref value, .. } => Ok(this.emit_load_literal(value.clone())?),
            Expr::Ident { ref name, .. } => Ok(this.emit_load_literal(name.clone())?),
            Expr::Var { ref name, .. } => name.as_string().map_or_else(
                |_| Err(CompilerError::InvalidVariable.into()),
                |name| match name.as_ref() {
                    "principal" => this.get_principal_register(),
                    "action" => this.get_action_register(),
                    "resource" => this.get_resource_register(),
                    "context" => this.get_context_register(),
                    _ => Err(CompilerError::UnsupportedVariable {
                        name: String::from(name.as_ref()),
                    }
                    .into()),
                },
            ),
            Expr::Entity { ref path, .. } => Ok(this.emit_load_literal(path_to_entity(path)?)?),
            Expr::List { ref exprs, .. } => this.compile_list(exprs),
            Expr::Record { ref fields, .. } => this.compile_record(fields),
            Expr::Unary {
                ref expr, ref op, ..
            } => {
                let inner = this.compile_expr(expr)?;
                match *op {
                    UnaryOp::Not => Ok(this.emit_not(inner)?),
                    UnaryOp::Minus => {
                        let zero = this.emit_load_literal(Value::from(0_u64))?;
                        Ok(this.emit_sub(zero, inner)?)
                    }
                }
            }
            Expr::Bin {
                ref left,
                ref right,
                ref op,
                ..
            } => {
                let left_reg = this.compile_expr(left)?;
                if matches!(op, BinOp::And | BinOp::Or) {
                    return this.compile_short_circuit(left_reg, matches!(op, BinOp::Or), |this| {
                        this.compile_expr(right)
                    });
                }
                let right_reg = this.compile_expr(right)?;
                match *op {
                    BinOp::Or => Ok(this.emit_or(left_reg, right_reg)?),
                    BinOp::And => Ok(this.emit_and(left_reg, right_reg)?),
                    BinOp::Less => Ok(this.emit_lt(left_reg, right_reg)?),
                    BinOp::LessEqual => Ok(this.emit_le(left_reg, right_reg)?),
                    BinOp::Greater => Ok(this.emit_gt(left_reg, right_reg)?),
                    BinOp::GreaterEqual => Ok(this.emit_ge(left_reg, right_reg)?),
                    BinOp::NotEqual => Ok(this.emit_ne(left_reg, right_reg)?),
                    BinOp::Equal => Ok(this.emit_eq(left_reg, right_reg)?),
                    BinOp::Add => Ok(this.emit_add(left_reg, right_reg)?),
                    BinOp::Sub => Ok(this.emit_sub(left_reg, right_reg)?),
                    BinOp::Mul => Ok(this.emit_mul(left_reg, right_reg)?),
                    BinOp::Like => this.emit_cedar_like(left_reg, right_reg),
                    BinOp::In => this.emit_cedar_in(left_reg, right_reg),
                }
            }
            Expr::IsIn {
                ref left,
                ref path,
                ref in_expr,
                ..
            } => {
                let left_reg = this.compile_expr(left)?;
                let type_reg = this.emit_load_literal(path_to_string(path)?)?;
                let is_reg = this.emit_cedar_is(left_reg, type_reg)?;
                in_expr.as_ref().map_or(Ok(is_reg), |in_expr| {
                    this.compile_short_circuit(is_reg, false, |this| {
                        let in_value_reg = this.compile_expr(in_expr)?;
                        this.emit_cedar_in(left_reg, in_value_reg)
                    })
                })
            }
            Expr::Has {
                ref expr,
                ref attrs,
                ..
            } => this.compile_has(expr, attrs),
            Expr::Member {
                ref expr,
                ref access,
                ..
            } => {
                let registers = this.live_registers;
                let mut current = this.compile_expr(expr)?;
                if access.is_empty() {
                    return Ok(current);
                }

                for access_item in access {
                    match *access_item {
                        Access::Field { ref field, .. } => {
                            let field_reg = this.emit_load_literal(field.clone())?;
                            current = this.emit_cedar_attr(current, field_reg)?;
                        }
                        Access::Call {
                            ref name, ref args, ..
                        } => {
                            let name = name
                                .as_string()
                                .map_err(|_| CompilerError::MemberCallUnsupported)?;
                            if let Some(builtin) = match name.as_ref() {
                                "hasTag" => Some("cedar.hasTag"),
                                "getTag" => Some("cedar.getTag"),
                                _ => None,
                            } {
                                let mut values = alloc::vec![current];
                                for arg in args {
                                    values.push(this.compile_expr(arg)?);
                                }
                                let frame = this.emit_list(values)?;
                                let entities = this.get_entities_register()?;
                                current = this.emit_ctx_builtin(builtin, &[frame, entities])?;
                                this.restore_registers(registers, current);
                                continue;
                            }
                            let extension_builtin = match name.as_ref() {
                                "isIpv4" => Some("cedar.isIpv4"),
                                "isIpv6" => Some("cedar.isIpv6"),
                                "isLoopback" => Some("cedar.isLoopback"),
                                "isMulticast" => Some("cedar.isMulticast"),
                                "isInRange" => Some("cedar.isInRange"),
                                "lessThan" => Some("cedar.lessThan"),
                                "lessThanOrEqual" => Some("cedar.lessThanOrEqual"),
                                "greaterThan" => Some("cedar.greaterThan"),
                                "greaterThanOrEqual" => Some("cedar.greaterThanOrEqual"),
                                "offset" => Some("cedar.offset"),
                                "durationSince" => Some("cedar.durationSince"),
                                "toDate" => Some("cedar.toDate"),
                                "toTime" => Some("cedar.toTime"),
                                "toMilliseconds" => Some("cedar.toMilliseconds"),
                                "toSeconds" => Some("cedar.toSeconds"),
                                "toMinutes" => Some("cedar.toMinutes"),
                                "toHours" => Some("cedar.toHours"),
                                "toDays" => Some("cedar.toDays"),
                                _ => None,
                            };
                            if let Some(builtin) = extension_builtin {
                                let mut values = alloc::vec![current];
                                for arg in args {
                                    values.push(this.compile_expr(arg)?);
                                }
                                // An evaluated argument frame preserves lazy runtime arity
                                // errors and variadic calls without widening packed operands.
                                let frame = this.emit_list(values)?;
                                current = this.emit_ctx_builtin(builtin, &[frame])?;
                                this.restore_registers(registers, current);
                                continue;
                            }
                            let (builtin, arity) = match name.as_ref() {
                                "contains" => ("cedar.contains", 1),
                                "containsAll" => ("cedar.containsAll", 1),
                                "containsAny" => ("cedar.containsAny", 1),
                                "isEmpty" => ("cedar.isEmpty", 0),
                                _ => return Err(CompilerError::MemberCallUnsupported.into()),
                            };
                            if args.len() != arity {
                                return Err(CompilerError::General {
                                    message: format!("`{name}` expects {arity} argument(s)"),
                                }
                                .into());
                            }
                            let mut arg_regs = Vec::new();
                            arg_regs.push(current);
                            for arg in args {
                                arg_regs.push(this.compile_expr(arg)?);
                            }
                            current = this.emit_ctx_builtin(builtin, &arg_regs)?;
                        }
                    }
                    this.restore_registers(registers, current);
                }

                this.emit_assert_not_undefined(current);
                Ok(current)
            }
            Expr::ExtFcnCall {
                ref path, ref args, ..
            } => {
                let name = path_to_name(path)?;
                let builtin = match name.as_str() {
                    "ip" => "cedar.ip",
                    "decimal" => "cedar.decimal",
                    "datetime" => "cedar.datetime",
                    "duration" => "cedar.duration",
                    _ => {
                        return Err(CompilerError::General {
                            message: format!("unsupported Cedar extension constructor `{name}`"),
                        }
                        .into())
                    }
                };
                let frame = this.compile_list(args)?;
                this.emit_ctx_builtin(builtin, &[frame])
            }
            Expr::If {
                ref condition,
                ref then_expr,
                ref else_expr,
                ..
            } => this.compile_if(condition, then_expr, else_expr),
        })
    }

    fn compile_has(&mut self, expr: &Expr, attrs: &[Value]) -> Result<u8> {
        let registers = self.live_registers;
        let mut attrs = attrs.iter();
        let first = attrs.next().ok_or_else(|| CompilerError::General {
            message: String::from("`has` expects a nonempty attribute path"),
        })?;
        let mut current = self.compile_expr(expr)?;
        let mut previous = self.emit_load_literal(first.clone())?;
        let mut present = self.emit_cedar_has(current, previous)?;
        for attr in attrs {
            // RFC 62: only traverse a hop after its presence check succeeded.
            present = self.compile_short_circuit(present, false, |this| {
                current = this.emit_cedar_attr(current, previous)?;
                previous = this.emit_load_literal(attr.clone())?;
                this.emit_cedar_has(current, previous)
            })?;
            // These traversal values escape the conditional closure, but are
            // only read by a later hop when the preceding hop was present.
            self.restore_registers(registers, present);
            self.retain_register(current);
            self.retain_register(previous);
        }
        Ok(present)
    }

    fn compile_if(&mut self, condition: &Expr, then_expr: &Expr, else_expr: &Expr) -> Result<u8> {
        let condition_reg = self.compile_expr(condition)?;
        let branch = self.with_span(condition.span(), |this| this.emit_not(condition_reg))?;
        let dest = self.alloc_register()?;
        let inputs = self.input_registers();
        let registers = self.live_registers;
        let skip_then = self.program.instructions.len();
        self.emit_instruction(Instruction::AnyOfNext {
            check: branch,
            result: branch,
            end_pc: 0,
        });

        let then_reg = self.compile_expr(then_expr)?;
        self.emit_instruction(Instruction::Move {
            dest,
            src: then_reg,
        });
        self.emit_instruction(Instruction::LoadBool {
            dest: branch,
            value: true,
        });
        let skip_else = self.program.instructions.len();
        self.emit_instruction(Instruction::AnyOfNext {
            check: branch,
            result: branch,
            end_pc: 0,
        });
        self.patch_forward_jump(skip_then)?;

        // Loads first emitted in one arm do not dominate the other arm or the join.
        self.restore_input_registers(inputs);
        self.restore_registers(registers, dest);
        let else_reg = self.compile_expr(else_expr)?;
        self.emit_instruction(Instruction::Move {
            dest,
            src: else_reg,
        });
        self.patch_forward_jump(skip_else)?;
        self.restore_input_registers(inputs);
        self.restore_registers(registers, dest);
        Ok(dest)
    }

    pub(super) fn compile_short_circuit(
        &mut self,
        left: u8,
        short_value: bool,
        right: impl FnOnce(&mut Self) -> Result<u8>,
    ) -> Result<u8> {
        self.emit_assert_boolean(left)?;
        let dest = self.alloc_register()?;
        self.emit_instruction(Instruction::Move { dest, src: left });
        let check = if short_value {
            left
        } else {
            self.emit_not(left)?
        };
        let inputs = self.input_registers();
        let skip_right = self.program.instructions.len();
        // AnyOfNext writes true to result: keep that write out of the value destination.
        self.emit_instruction(Instruction::AnyOfNext {
            check,
            result: check,
            end_pc: 0,
        });
        let right = right(self)?;
        self.emit_assert_boolean(right)?;
        self.emit_instruction(Instruction::Move { dest, src: right });
        self.patch_forward_jump(skip_right)?;
        self.restore_input_registers(inputs);
        Ok(dest)
    }

    fn patch_forward_jump(&mut self, index: usize) -> Result<()> {
        // AnyOfNext resumes *after* end_pc in both VM execution modes.
        let end_pc = self
            .program
            .instructions
            .len()
            .checked_sub(1)
            .and_then(|pc| u16::try_from(pc).ok())
            .ok_or_else(|| CompilerError::General {
                message: String::from("conditional jump target overflow"),
            })?;
        match self.program.instructions.get_mut(index) {
            Some(&mut Instruction::AnyOfNext {
                end_pc: ref mut target,
                ..
            }) => {
                *target = end_pc;
                Ok(())
            }
            _ => Err(CompilerError::General {
                message: String::from("invalid conditional jump"),
            }
            .into()),
        }
    }

    fn compile_record(&mut self, fields: &[(Value, Expr)]) -> Result<u8> {
        let mut value_regs = BTreeMap::new();
        for field in fields {
            value_regs.insert(field.0.clone(), self.compile_expr(&field.1)?);
        }

        let mut template = BTreeMap::new();
        let mut literal_key_fields = Vec::new();
        for (key, value_reg) in value_regs {
            template.insert(key.clone(), Value::Undefined);
            literal_key_fields.push((self.add_literal(key), value_reg));
        }
        let template_literal_idx = self.add_literal(Value::from(template));
        let dest = self.alloc_register()?;
        let params = crate::rvm::instructions::ObjectCreateParams {
            dest,
            template_literal_idx,
            literal_key_fields,
            fields: Vec::new(),
        };
        let params_index = self
            .program
            .instruction_data
            .add_object_create_params(params);
        self.emit_instruction(Instruction::ObjectCreate { params_index });
        self.emit_assert_not_undefined(dest);
        Ok(dest)
    }

    fn compile_list(&mut self, exprs: &[Expr]) -> Result<u8> {
        let mut element_regs = Vec::new();
        for expr in exprs {
            element_regs.push(self.compile_expr(expr)?);
        }

        self.emit_list(element_regs)
    }

    fn emit_list(&mut self, element_regs: Vec<u8>) -> Result<u8> {
        let dest = self.alloc_register()?;
        let params = crate::rvm::instructions::ArrayCreateParams {
            dest,
            elements: element_regs,
        };
        let params_index = self
            .program
            .instruction_data
            .add_array_create_params(params);
        self.emit_instruction(crate::rvm::Instruction::ArrayCreate { params_index });
        Ok(dest)
    }

    pub(super) fn compile_entity(&mut self, entity: &Entity) -> Result<u8> {
        let value = path_to_entity(&entity.path)?;
        self.emit_load_literal(value)
    }

    pub(super) fn compile_entity_list(&mut self, entities: &[Entity]) -> Result<u8> {
        let mut elements = Vec::new();
        for entity in entities {
            let value = path_to_entity(&entity.path)?;
            elements.push(self.emit_load_literal(value)?);
        }

        let dest = self.alloc_register()?;
        let params = crate::rvm::instructions::ArrayCreateParams { dest, elements };
        let params_index = self
            .program
            .instruction_data
            .add_array_create_params(params);
        self.emit_instruction(crate::rvm::Instruction::ArrayCreate { params_index });
        Ok(dest)
    }
}
