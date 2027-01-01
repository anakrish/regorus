// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use alloc::vec;
use alloc::vec::Vec;
use core::mem;

use crate::rvm::instructions::{GuardMode, Instruction, LiteralOrRegister};
use crate::rvm::program::Program;
use crate::value::compare_unchecked;
use crate::Value;

use super::{Field, RegoVM};

const MAX_PATH_KEYS: usize = 8;

#[derive(Clone, Debug)]
pub(super) struct PathChecks {
    guards: Vec<(usize, Predicate)>,
    full_cost: usize,
}

#[derive(Clone, Debug)]
struct Path {
    from_data: bool,
    keys: Vec<Key>,
    bound_data: Option<(usize, Value)>,
}

#[derive(Clone, Debug)]
enum Key {
    Literal(Field),
    Input(Field),
}

#[derive(Clone, Copy, Debug)]
enum Comparison {
    Eq,
    Lt,
    Le,
    Ge,
    Gt,
}

#[derive(Clone, Debug)]
enum Predicate {
    Truth(Path),
    Compare(Path, Comparison, Value),
}

#[derive(Clone, Debug)]
enum Register {
    Path(Path),
    Literal(Value),
    Predicate(Predicate),
}

impl Path {
    fn bind_data(&mut self, data: &Value) {
        if !self.from_data {
            return;
        }
        let mut prefix = 0_usize;
        let mut value = data;
        for key in &self.keys {
            let Key::Literal(ref field) = *key else {
                break;
            };
            value = &value[&field.key];
            prefix = prefix.saturating_add(1);
        }
        self.bound_data = (prefix != 0).then(|| (prefix, value.clone()));
    }

    fn read<'vm>(&'vm self, vm: &'vm RegoVM) -> &'vm Value {
        let (mut value, keys) = if let Some((prefix, ref bound)) = self.bound_data {
            (bound, self.keys.get(prefix..).unwrap_or_default())
        } else if self.from_data {
            (&vm.data, self.keys.as_slice())
        } else {
            (&vm.input, self.keys.as_slice())
        };
        for key in keys {
            value = match *key {
                Key::Literal(ref field) => field.read(value),
                Key::Input(ref field) => &value[field.read(&vm.input)],
            };
            if matches!(value, Value::Undefined) {
                break;
            }
        }
        value
    }
}

impl Predicate {
    fn evaluate(&self, vm: &RegoVM) -> Option<bool> {
        match *self {
            Self::Truth(ref path) => Some(!matches!(
                path.read(vm),
                Value::Undefined | Value::Bool(false)
            )),
            Self::Compare(ref path, op, ref rhs) => {
                let lhs = path.read(vm);
                if matches!(lhs, Value::Undefined) {
                    return Some(false);
                }
                let equality = matches!(op, Comparison::Eq);
                if !equality
                    && vm.strict_builtin_errors
                    && mem::discriminant(lhs) != mem::discriminant(rhs)
                {
                    // Let dispatch report the comparison error at its original PC,
                    // before charging the guard.
                    return None;
                }
                let order = compare_unchecked(lhs, rhs, equality);
                Some(match op {
                    Comparison::Eq => order.is_eq(),
                    Comparison::Lt => order.is_lt(),
                    Comparison::Le => order.is_le(),
                    Comparison::Ge => order.is_ge(),
                    Comparison::Gt => order.is_gt(),
                })
            }
        }
    }
}

impl PathChecks {
    #[cfg(feature = "bench-fold-inline")]
    pub(super) fn reads_data(&self) -> bool {
        self.guards.iter().any(|(_, guard)| match guard {
            Predicate::Truth(path) | Predicate::Compare(path, _, _) => path.from_data,
        })
    }

    pub(super) fn build(
        program: &Program,
        instructions: &[Instruction],
        result: u8,
        count: u8,
    ) -> Option<Self> {
        use Instruction::*;

        let (
            prefix,
            &[LoadBool {
                dest: answer,
                value: true,
            }, Guard {
                register: tail_guard,
                mode: GuardMode::NotUndefined,
            }, Move {
                dest: tail_result,
                src: tail_source,
            }, RuleReturn {}],
        ) = instructions.split_last_chunk::<4>()?
        else {
            return None;
        };
        if answer >= count || tail_guard != answer || tail_source != answer || tail_result != result
        {
            return None;
        }

        // Resolve operand provenance once. No instruction before the tail may
        // write the result, and every read must reach a verified definition.
        let mut registers = vec![None; usize::from(count)];
        let mut guards = Vec::new();
        let mut pending_comparison = None;
        let literal = |index| {
            let value = program.literals.get(usize::from(index))?;
            (!matches!(value, Value::Undefined)).then(|| value.clone())
        };
        for (offset, &instruction) in prefix.iter().enumerate() {
            if let Some(dest) = pending_comparison.take() {
                if !matches!(instruction, Guard { register, mode: GuardMode::Condition } if register == dest)
                {
                    // An ordering error can end the body even if the result
                    // of the comparison is never used.
                    return None;
                }
            }
            let read = |reg| registers.get(usize::from(reg)).and_then(Option::as_ref);
            let path = |reg| match *read(reg)? {
                Register::Path(ref path) => Some(path.clone()),
                _ => None,
            };
            let (dest, operand) = match instruction {
                LoadInput { dest } | LoadData { dest } => (
                    dest,
                    Register::Path(Path {
                        from_data: matches!(instruction, LoadData { .. }),
                        keys: Vec::new(),
                        bound_data: None,
                    }),
                ),
                IndexLiteral {
                    dest,
                    container,
                    literal_idx,
                } => {
                    let mut base = path(container)?;
                    if base.keys.len() >= MAX_PATH_KEYS {
                        return None;
                    }
                    base.keys
                        .push(Key::Literal(Field::new(literal(literal_idx)?)));
                    (dest, Register::Path(base))
                }
                ChainedIndex { params_index } => {
                    let params = program
                        .instruction_data
                        .get_chained_index_params(params_index)?;
                    let mut base = path(params.root)?;
                    if base.keys.len().saturating_add(params.path_components.len()) > MAX_PATH_KEYS
                    {
                        return None;
                    }
                    for component in &params.path_components {
                        let key = match *component {
                            LiteralOrRegister::Literal(idx) => {
                                Key::Literal(Field::new(literal(idx)?))
                            }
                            LiteralOrRegister::Register(reg) => match *read(reg)? {
                                Register::Literal(ref value) => {
                                    Key::Literal(Field::new(value.clone()))
                                }
                                Register::Path(ref key) if !key.from_data => {
                                    let &[Key::Literal(ref key_literal)] = key.keys.as_slice()
                                    else {
                                        return None;
                                    };
                                    Key::Input(key_literal.clone())
                                }
                                _ => return None,
                            },
                        };
                        base.keys.push(key);
                    }
                    (params.dest, Register::Path(base))
                }
                Load { dest, literal_idx } => (dest, Register::Literal(literal(literal_idx)?)),
                Eq { dest, left, right }
                | Lt { dest, left, right }
                | Le { dest, left, right }
                | Ge { dest, left, right }
                | Gt { dest, left, right } => {
                    let Register::Literal(ref rhs) = *read(right)? else {
                        return None;
                    };
                    let op = match instruction {
                        Eq { .. } => Comparison::Eq,
                        Lt { .. } => Comparison::Lt,
                        Le { .. } => Comparison::Le,
                        Ge { .. } => Comparison::Ge,
                        Gt { .. } => Comparison::Gt,
                        _ => return None,
                    };
                    pending_comparison = Some(dest);
                    (
                        dest,
                        Register::Predicate(Predicate::Compare(path(left)?, op, rhs.clone())),
                    )
                }
                Guard {
                    register,
                    mode: GuardMode::Condition,
                } => {
                    let predicate = match *read(register)? {
                        Register::Path(ref source) => Predicate::Truth(source.clone()),
                        Register::Predicate(ref predicate) => predicate.clone(),
                        Register::Literal(_) => return None,
                    };
                    guards.push((offset.saturating_add(2), predicate)); // RuleInit and this guard
                    continue;
                }
                _ => return None,
            };
            if dest == result {
                return None;
            }
            *registers.get_mut(usize::from(dest))? = Some(operand);
        }
        (!guards.is_empty() && pending_comparison.is_none()).then(|| Self {
            guards,
            full_cost: instructions.len().saturating_add(1),
        })
    }

    pub(super) fn evaluate(&self, vm: &RegoVM, limit: usize) -> Option<(bool, usize)> {
        if self.full_cost > limit {
            return None;
        }
        for &(cost, ref predicate) in &self.guards {
            if !predicate.evaluate(vm)? {
                return Some((false, cost));
            }
        }
        Some((true, self.full_cost))
    }

    pub(super) fn bind_data(&mut self, data: &Value) {
        for guard in &mut self.guards {
            match guard.1 {
                Predicate::Truth(ref mut path) | Predicate::Compare(ref mut path, _, _) => {
                    path.bind_data(data);
                }
            }
        }
    }
}
