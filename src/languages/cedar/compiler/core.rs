// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![allow(clippy::as_conversions)]

use super::error::{CompilerError, Result};
use crate::languages::cedar::ast::{Effect, Policy};
use crate::lexer::{Source, Span};
use crate::rvm::program::Program;
use crate::rvm::Instruction;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString as _};

pub(super) type RegisterSet = [bool; u8::MAX as usize];

#[derive(Debug)]
pub struct Compiler {
    pub(super) program: Program,
    pub(super) register_high_water: u8,
    pub(super) live_registers: RegisterSet,
    pub(super) builtin_index_map: BTreeMap<String, u16>,
    pub(super) source_to_index: BTreeMap<String, usize>,
    pub(super) current_span: Option<Span>,
    pub(super) input_reg: Option<u8>,
    pub(super) principal_reg: Option<u8>,
    pub(super) action_reg: Option<u8>,
    pub(super) resource_reg: Option<u8>,
    pub(super) context_reg: Option<u8>,
    pub(super) entities_reg: Option<u8>,
    pub(super) boolean_check_reg: Option<u8>,
}

impl Default for Compiler {
    fn default() -> Self {
        Self::new()
    }
}

impl Compiler {
    pub fn new() -> Self {
        let mut program = Program::new();
        program.metadata.language = String::from("cedar");
        Self {
            program,
            register_high_water: 0,
            live_registers: [false; u8::MAX as usize],
            builtin_index_map: BTreeMap::new(),
            source_to_index: BTreeMap::new(),
            current_span: None,
            input_reg: None,
            principal_reg: None,
            action_reg: None,
            resource_reg: None,
            context_reg: None,
            entities_reg: None,
            boolean_check_reg: None,
        }
    }

    pub fn compile(mut self, policies: &[Policy]) -> Result<Program> {
        let permit_any = self.emit_load_bool(false)?;
        let deny_any = self.emit_load_bool(false)?;

        for policy in policies {
            self.with_register_scope(|this| {
                let match_reg = this.with_span(&policy.span, |this| {
                    let scope_reg = this.compile_scope(&policy.scope)?;
                    this.compile_short_circuit(scope_reg, false, |this| {
                        this.compile_conditions(&policy.conditions)
                    })
                })?;
                let aggregate = match policy.effect {
                    Effect::Permit => permit_any,
                    Effect::Forbid => deny_any,
                };
                let combined = this.emit_or(aggregate, match_reg)?;
                this.emit_instruction(Instruction::Move {
                    dest: aggregate,
                    src: combined,
                });
                Ok(aggregate)
            })?;
        }

        self.current_span = None;
        let deny_not = self.emit_not(deny_any)?;
        let permit_exclusive = self.emit_and(permit_any, deny_not)?;

        let decision_reg = self.emit_to_number(permit_exclusive)?;

        self.emit_instruction(Instruction::Return {
            value: decision_reg,
        });

        self.program.main_entry_point = 0;
        self.program.dispatch_window_size = self.register_high_water;
        self.program.max_rule_window_size = self.register_high_water;
        self.program
            .entry_points
            .insert(String::from("cedar.authorize"), 0);

        if !self.program.builtin_info_table.is_empty() {
            self.program.initialize_resolved_builtins().map_err(|err| {
                super::error::SpannedCompilerError::from(super::error::CompilerError::General {
                    message: format!("{err}"),
                })
            })?;
        }

        self.program.validate_limits().map_err(|message| {
            super::error::SpannedCompilerError::from(CompilerError::General { message })
        })?;

        Ok(self.program)
    }

    pub(super) fn alloc_register(&mut self) -> Result<u8> {
        let (index, live) = self
            .live_registers
            .iter_mut()
            .enumerate()
            .find(|entry| !*entry.1)
            .ok_or(CompilerError::RegisterOverflow)?;
        let reg = u8::try_from(index).map_err(|_| CompilerError::RegisterOverflow)?;
        *live = true;
        self.register_high_water = self.register_high_water.max(reg.saturating_add(1));
        Ok(reg)
    }

    /// Outer values are borrowed, not consumed. Only temporaries created by this
    /// scope die; its result and dominating cached loads escape to the caller.
    pub(super) fn with_register_scope(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<u8>,
    ) -> Result<u8> {
        let saved = self.live_registers;
        let result = f(self)?;
        self.restore_registers(saved, result);
        Ok(result)
    }

    pub(super) fn restore_registers(&mut self, saved: RegisterSet, result: u8) {
        self.live_registers = saved;
        for reg in self
            .input_registers()
            .into_iter()
            .flatten()
            .chain(self.boolean_check_reg)
            .chain(core::iter::once(result))
        {
            self.retain_register(reg);
        }
    }

    pub(super) fn retain_register(&mut self, reg: u8) {
        if let Some(live) = self.live_registers.get_mut(usize::from(reg)) {
            *live = true;
        }
    }

    pub(super) const fn input_registers(&self) -> [Option<u8>; 6] {
        [
            self.input_reg,
            self.principal_reg,
            self.action_reg,
            self.resource_reg,
            self.context_reg,
            self.entities_reg,
        ]
    }

    pub(super) const fn restore_input_registers(&mut self, registers: [Option<u8>; 6]) {
        [
            self.input_reg,
            self.principal_reg,
            self.action_reg,
            self.resource_reg,
            self.context_reg,
            self.entities_reg,
        ] = registers;
    }

    pub(super) fn with_span<T, F>(&mut self, span: &Span, f: F) -> Result<T>
    where
        F: FnOnce(&mut Self) -> Result<T>,
    {
        let previous = self.current_span.clone();
        self.current_span = Some(span.clone());
        let result = f(self);
        self.current_span = previous;
        result
    }

    pub(super) fn get_or_create_source_index(&mut self, source: &Source) -> usize {
        let source_path = source.get_path().to_string();
        if let Some(&index) = self.source_to_index.get(&source_path) {
            return index;
        }

        let index = self
            .program
            .add_source(source_path.clone(), source.get_contents().to_string());
        self.source_to_index.insert(source_path, index);
        index
    }
}
