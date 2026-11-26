// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Strict, request-independent Cedar policy validation.
//!
//! The checker enumerates schema request *types*, never concrete requests or
//! entity stores. Entity references remain nominal, so recursive entity shapes
//! do not recursively expand. Capabilities describe successful `has`/`hasTag`
//! checks; only true edges carry them. Singleton booleans control reachability,
//! not constant execution of arbitrary policy expressions.

use super::{Schema, Type};
use crate::languages::cedar::ast::{
    Access, Action, BinOp, ConditionType, EntityOrTemplate, Expr, Policy, Qualifier, UnaryOp,
};
use crate::lexer::Span;
use crate::value::{CedarDatetime, CedarDecimal, CedarDuration, CedarIp};
use crate::Value;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use thiserror::Error;

/// Types inferred in strict mode. `Bool(Some(_))` is a singleton boolean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyType {
    Bool(Option<bool>),
    Long,
    String,
    Entity(String),
    Extension(String),
    Set(Box<Self>),
    Record(BTreeMap<String, PolicyField>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyField {
    pub ty: PolicyType,
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyValidationKind {
    UndeclaredEntityType(String),
    UndeclaredAction {
        ty: String,
        id: String,
    },
    InvalidEnumId {
        ty: String,
        id: String,
    },
    TypeMismatch {
        expected: String,
        actual: PolicyType,
    },
    IncompatibleTypes {
        left: PolicyType,
        right: PolicyType,
    },
    MissingAttribute(String),
    UnsafeOptionalAttribute(String),
    UnsafeTagAccess,
    EmptySet,
    UnknownFunction(String),
    WrongArity {
        expected: usize,
        actual: usize,
    },
    InvalidExtensionArgument(String),
    InvalidIntegerLiteral,
}

/// Diagnostics retain production AST provenance, including JSON EST locations.
#[derive(Clone, Debug, Error)]
#[error("{kind:?} in policy `{policy_id}`")]
pub struct PolicyValidationError {
    pub policy_id: String,
    pub span: Span,
    pub kind: PolicyValidationKind,
}

#[derive(Clone, Debug)]
pub struct PolicyValidation {
    pub errors: Vec<PolicyValidationError>,
}

impl PolicyValidation {
    pub const fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Infrastructure/unsupported failures must never satisfy an invalidity
/// expectation. Compilation and authorization do not call this validator.
#[derive(Debug, Error)]
pub enum PolicyValidationFailure {
    #[error("policy validation resource/depth limit: {0}")]
    Resource(#[source] anyhow::Error),
    #[error("linked schema invariant: {0}")]
    Schema(#[source] anyhow::Error),
    #[error("static validation does not support template slots")]
    Template,
}

type Ty = PolicyType;
type Result<T> = core::result::Result<T, PolicyValidationFailure>;
type Uid = (String, String);
type Key = Vec<Value>;
type Capabilities = BTreeSet<Key>;

struct Typed {
    ty: Ty,
    caps: Capabilities,
}

impl Typed {
    const fn new(ty: Ty) -> Self {
        Self {
            ty,
            caps: Capabilities::new(),
        }
    }
}

struct Environment<'a> {
    principal: &'a str,
    action: &'a Uid,
    resource: &'a str,
    context: &'a Type,
}

#[derive(Clone, Copy)]
struct Site<'a, 'schema> {
    env: &'a Environment<'schema>,
    caps: &'a Capabilities,
    span: &'a Span,
    depth: usize,
}

struct Checker<'a> {
    schema: &'a Schema,
    id: &'a str,
    errors: Vec<PolicyValidationError>,
    remaining: usize,
}

fn name(path: &[Value]) -> String {
    path.iter()
        .filter_map(|v| v.as_string().ok())
        .map(|s| s.as_ref())
        .collect::<Vec<_>>()
        .join("::")
}

fn entity_uid(path: &[Value]) -> Option<Uid> {
    let (id, ty) = path.split_last()?;
    Some((name(ty), id.as_string().ok()?.to_string()))
}

fn action_type(ty: &str) -> bool {
    ty.rsplit("::").next() == Some("Action")
}

fn disjoint(left: &Ty, right: &Ty) -> bool {
    match *left {
        Ty::Entity(ref left) => matches!(*right, Ty::Entity(ref right) if left != right),
        _ => false,
    }
}

fn bare(mut expr: &Expr) -> &Expr {
    while let Expr::Member {
        expr: ref inner,
        ref access,
        ..
    } = *expr
    {
        if !access.is_empty() {
            break;
        }
        expr = inner;
    }
    expr
}

fn union(left: &Capabilities, right: &Capabilities) -> Capabilities {
    left.union(right).cloned().collect()
}

fn intersection(left: &Capabilities, right: &Capabilities) -> Capabilities {
    left.intersection(right).cloned().collect()
}

impl Schema {
    /// Validate one static policy using strict Cedar typing and this linked
    /// schema. IDs are diagnostic labels, never inputs to inference.
    ///
    /// All schema action/principal/resource alternatives are considered.
    /// Missing entities and run-time errors do not imply static invalidity.
    /// Templates are explicitly unsupported; a resource failure is not a
    /// semantic rejection. Diagnostics are not promised to be exhaustive.
    pub fn validate_policy(&self, policy_id: &str, policy: &Policy) -> Result<PolicyValidation> {
        let mut checker = Checker {
            schema: self,
            id: policy_id,
            errors: Vec::new(),
            remaining: 1_000_000,
        };
        let heads = scope_expressions(policy)?;
        for head in &heads {
            checker.references(head, 0)?;
        }
        for condition in &policy.conditions {
            for expr in &condition.exprs {
                checker.references(expr, 0)?;
            }
        }
        if !checker.errors.is_empty() {
            return Ok(PolicyValidation {
                errors: checker.errors,
            });
        }
        for (uid, action) in &self.actions {
            for principal in &action.principals {
                for resource in &action.resources {
                    checker.step(0)?;
                    let env = Environment {
                        principal: &principal.name,
                        action: uid,
                        resource: &resource.name,
                        context: &action.context,
                    };
                    let mut caps = Capabilities::new();
                    let mut reachable = true;
                    for head in &heads {
                        let typed = checker.expr(head, &env, &caps, 0)?;
                        checker
                            .expect(&typed.ty, "Bool", head.span(), |t| matches!(t, Ty::Bool(_)));
                        if typed.ty == Ty::Bool(Some(false)) {
                            reachable = false;
                            break;
                        }
                        caps = union(&caps, &typed.caps);
                    }
                    if reachable {
                        for condition in &policy.conditions {
                            for expr in &condition.exprs {
                                let mut typed = checker.expr(expr, &env, &caps, 0)?;
                                checker.expect(&typed.ty, "Bool", expr.span(), |t| {
                                    matches!(t, Ty::Bool(_))
                                });
                                if matches!(condition.ctype, ConditionType::Unless) {
                                    typed = negate(typed);
                                }
                                if typed.ty == Ty::Bool(Some(false)) {
                                    reachable = false;
                                    break;
                                }
                                caps = union(&caps, &typed.caps);
                            }
                            if !reachable {
                                break;
                            }
                        }
                    }
                    if !checker.errors.is_empty() {
                        return Ok(PolicyValidation {
                            errors: checker.errors,
                        });
                    }
                }
            }
        }
        // Current Cedar reports impossible scope applicability as a warning,
        // not an error. Empty request-type products therefore validate too.
        Ok(PolicyValidation {
            errors: checker.errors,
        })
    }
}

fn scope_expressions(policy: &Policy) -> Result<Vec<Expr>> {
    fn var(span: &Span, value: &str) -> Expr {
        Expr::Var {
            span: span.clone(),
            name: Value::from(value),
        }
    }
    fn literal(span: &Span, entity: &crate::languages::cedar::ast::Entity) -> Expr {
        Expr::Entity {
            span: span.clone(),
            path: entity.path.clone(),
        }
    }
    fn qualified(span: &Span, slot: &str, qualifier: &Option<Qualifier>) -> Result<Expr> {
        let (op, category) = match *qualifier {
            Some(Qualifier::Equals { ref category, .. }) => (BinOp::Equal, category),
            Some(Qualifier::In { ref category, .. }) => (BinOp::In, category),
            Some(Qualifier::IsIn {
                ref path,
                ref category,
                ..
            }) => {
                let in_expr = match *category {
                    Some(EntityOrTemplate::Entity { ref entity }) => {
                        Some(Box::new(literal(span, entity)))
                    }
                    Some(EntityOrTemplate::Template { .. }) => {
                        return Err(PolicyValidationFailure::Template)
                    }
                    None => None,
                };
                return Ok(Expr::IsIn {
                    span: span.clone(),
                    left: Box::new(var(span, slot)),
                    path: path.clone(),
                    in_expr,
                });
            }
            None => {
                return Ok(Expr::Bool {
                    span: span.clone(),
                    value: Value::Bool(true),
                })
            }
        };
        match *category {
            EntityOrTemplate::Entity { ref entity } => Ok(Expr::Bin {
                span: span.clone(),
                left: Box::new(var(span, slot)),
                right: Box::new(literal(span, entity)),
                op,
            }),
            EntityOrTemplate::Template { .. } => Err(PolicyValidationFailure::Template),
        }
    }
    let span = &policy.scope.span;
    let action = match policy.scope.action {
        Action::All => Expr::Bool {
            span: span.clone(),
            value: Value::Bool(true),
        },
        Action::Equals { ref entity, .. } => Expr::Bin {
            span: span.clone(),
            left: Box::new(var(span, "action")),
            right: Box::new(literal(span, entity)),
            op: BinOp::Equal,
        },
        Action::In { ref entities, .. } => Expr::Bin {
            span: span.clone(),
            left: Box::new(var(span, "action")),
            right: Box::new(Expr::List {
                span: span.clone(),
                exprs: entities.iter().map(|e| literal(span, e)).collect(),
            }),
            op: BinOp::In,
        },
    };
    Ok(vec![
        qualified(span, "principal", &policy.scope.principal.qualifier)?,
        action,
        qualified(span, "resource", &policy.scope.resource.qualifier)?,
    ])
}

fn negate(typed: Typed) -> Typed {
    Typed::new(match typed.ty {
        Ty::Bool(value) => Ty::Bool(value.map(|b| !b)),
        _ => Ty::Bool(None),
    })
}

impl Checker<'_> {
    fn step(&mut self, depth: usize) -> Result<()> {
        super::check_depth(depth).map_err(PolicyValidationFailure::Resource)?;
        self.remaining = self.remaining.checked_sub(1).ok_or_else(|| {
            PolicyValidationFailure::Resource(anyhow::anyhow!("static analysis work limit"))
        })?;
        Ok(())
    }

    fn error(&mut self, span: &Span, kind: PolicyValidationKind) {
        // The API intentionally reports a bounded, non-exhaustive error list.
        if self.errors.len() < 64 {
            self.errors.push(PolicyValidationError {
                policy_id: self.id.to_string(),
                span: span.clone(),
                kind,
            });
        }
    }

    fn expect(&mut self, ty: &Ty, expected: &str, span: &Span, matches: impl FnOnce(&Ty) -> bool) {
        if !matches(ty) {
            self.error(
                span,
                PolicyValidationKind::TypeMismatch {
                    expected: expected.to_string(),
                    actual: ty.clone(),
                },
            );
        }
    }

    fn schema_type(&mut self, ty: &Type, depth: usize) -> Result<Ty> {
        self.step(depth)?;
        let ty = self
            .schema
            .resolve(ty, depth)
            .map_err(PolicyValidationFailure::Schema)?;
        Ok(match *ty {
            Type::Bool => Ty::Bool(None),
            Type::Long => Ty::Long,
            Type::String => Ty::String,
            Type::Extension(ref name) => Ty::Extension(name.clone()),
            Type::Entity(ref name) => Ty::Entity(name.clone()),
            Type::EntityRef(ref reference) => Ty::Entity(
                self.schema
                    .entity_name(&reference.namespace, &reference.name)
                    .ok_or_else(|| {
                        PolicyValidationFailure::Schema(anyhow::anyhow!("unlinked entity"))
                    })?
                    .clone(),
            ),
            Type::Ref(ref namespace, ref name) => {
                if let Some(name) = self.schema.entity_name(namespace, name) {
                    Ty::Entity(name.clone())
                } else {
                    return self.schema_type(
                        &super::builtin(name).ok_or_else(|| {
                            PolicyValidationFailure::Schema(anyhow::anyhow!("unlinked type"))
                        })?,
                        depth.saturating_add(1),
                    );
                }
            }
            Type::Set(ref element) => Ty::Set(Box::new(
                self.schema_type(element, depth.saturating_add(1))?,
            )),
            Type::Record(ref fields) => {
                let mut record = BTreeMap::new();
                for (name, field) in fields {
                    record.insert(
                        name.clone(),
                        PolicyField {
                            ty: self.schema_type(&field.ty, depth.saturating_add(1))?,
                            required: field.required,
                        },
                    );
                }
                Ty::Record(record)
            }
        })
    }

    fn check_type_name(&mut self, span: &Span, ty: &str) {
        if !action_type(ty) && !self.schema.entities.contains_key(ty) {
            self.error(
                span,
                PolicyValidationKind::UndeclaredEntityType(ty.to_string()),
            );
        }
    }

    fn check_uid(&mut self, span: &Span, path: &[Value]) {
        if let Some((ty, id)) = entity_uid(path) {
            self.check_type_name(span, &ty);
            if action_type(&ty) {
                if !self.schema.actions.contains_key(&(ty.clone(), id.clone())) {
                    self.error(span, PolicyValidationKind::UndeclaredAction { ty, id });
                }
            } else if self
                .schema
                .entities
                .get(&ty)
                .and_then(|e| e.enum_ids.as_ref())
                .is_some_and(|ids| !ids.contains(&id))
            {
                self.error(span, PolicyValidationKind::InvalidEnumId { ty, id });
            }
        }
    }

    // This pass is deliberately independent of reachability, as in Cedar's
    // entity/action/enum reference validation before expression typechecking.
    fn references(&mut self, expression: &Expr, depth: usize) -> Result<()> {
        self.step(depth)?;
        let next = depth.saturating_add(1);
        match *expression {
            Expr::Entity { ref span, ref path } => self.check_uid(span, path),
            Expr::IsIn {
                ref span,
                ref left,
                ref path,
                ref in_expr,
            } => {
                self.check_type_name(span, &name(path));
                self.references(left, next)?;
                if let Some(ref expr) = *in_expr {
                    self.references(expr, next)?;
                }
            }
            Expr::If {
                ref condition,
                ref then_expr,
                ref else_expr,
                ..
            } => {
                self.references(condition, next)?;
                self.references(then_expr, next)?;
                self.references(else_expr, next)?;
            }
            Expr::Bin {
                ref left,
                ref right,
                ..
            } => {
                self.references(left, next)?;
                self.references(right, next)?;
            }
            Expr::Has { ref expr, .. } | Expr::Unary { ref expr, .. } => {
                self.references(expr, next)?;
            }
            Expr::Member {
                ref expr,
                access: ref accesses,
                ..
            } => {
                self.references(expr, next)?;
                for access in accesses {
                    if let Access::Call { ref args, .. } = *access {
                        for argument in args {
                            self.references(argument, next)?;
                        }
                    }
                }
            }
            Expr::List { ref exprs, .. }
            | Expr::ExtFcnCall {
                args: ref exprs, ..
            } => {
                for expr in exprs {
                    self.references(expr, next)?;
                }
            }
            Expr::Record { ref fields, .. } => {
                for field in fields {
                    self.references(&field.1, next)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn descendant(&mut self, child: &str, parent: &str) -> Result<bool> {
        let mut todo = vec![child.to_string()];
        let mut seen = BTreeSet::new();
        while let Some(ty) = todo.pop() {
            self.step(0)?;
            if ty == parent {
                return Ok(true);
            }
            if seen.insert(ty.clone()) {
                if let Some(entity) = self.schema.entities.get(&ty) {
                    todo.extend(entity.parents.iter().map(|p| p.name.clone()));
                }
            }
        }
        Ok(false)
    }

    fn action_descendant(&mut self, child: &Uid, parent: &Uid) -> Result<bool> {
        let mut todo = vec![child.clone()];
        let mut seen = BTreeSet::new();
        while let Some(uid) = todo.pop() {
            self.step(0)?;
            if &uid == parent {
                return Ok(true);
            }
            if seen.insert(uid.clone()) {
                if let Some(action) = self.schema.actions.get(&uid) {
                    todo.extend(
                        action
                            .parents
                            .iter()
                            .map(|p| (p.ty.name.clone(), p.id.clone())),
                    );
                }
            }
        }
        Ok(false)
    }

    fn join(&mut self, left: &Ty, right: &Ty, depth: usize) -> Result<Option<Ty>> {
        self.step(depth)?;
        if left == right {
            return Ok(Some(left.clone()));
        }
        Ok(match *left {
            Ty::Bool(_) => matches!(right, Ty::Bool(_)).then_some(Ty::Bool(None)),
            Ty::Set(ref element) => match *right {
                Ty::Set(ref other) => self
                    .join(element, other, depth.saturating_add(1))?
                    .map(|ty| Ty::Set(Box::new(ty))),
                _ => None,
            },
            Ty::Record(ref left) => {
                let Ty::Record(ref right) = *right else {
                    return Ok(None);
                };
                if !left.keys().eq(right.keys()) {
                    return Ok(None);
                }
                let mut fields = BTreeMap::new();
                for (name, field) in left {
                    let other = right.get(name).ok_or_else(|| {
                        PolicyValidationFailure::Schema(anyhow::anyhow!("record join key"))
                    })?;
                    let Some(ty) = self.join(&field.ty, &other.ty, depth.saturating_add(1))? else {
                        return Ok(None);
                    };
                    fields.insert(
                        name.clone(),
                        PolicyField {
                            ty,
                            required: field.required && other.required,
                        },
                    );
                }
                Some(Ty::Record(fields))
            }
            _ => None,
        })
    }

    fn compatible(&mut self, left: &Ty, right: &Ty, span: &Span) -> Result<Ty> {
        self.join(left, right, 0)?.map_or_else(
            || {
                self.error(
                    span,
                    PolicyValidationKind::IncompatibleTypes {
                        left: left.clone(),
                        right: right.clone(),
                    },
                );
                Ok(left.clone())
            },
            Ok,
        )
    }

    fn literal(expr: &Expr, env: &Environment<'_>) -> Option<Value> {
        match *bare(expr) {
            Expr::Entity { ref path, .. } => {
                let (ty, id) = entity_uid(path)?;
                Some(Value::Entity(ty.into(), id.into()))
            }
            Expr::Var { ref name, .. } | Expr::Ident { ref name, .. }
                if name.as_string().is_ok_and(|s| s.as_ref() == "action") =>
            {
                Some(Value::Entity(
                    env.action.0.clone().into(),
                    env.action.1.clone().into(),
                ))
            }
            Expr::Bool { ref value, .. }
            | Expr::Number { ref value, .. }
            | Expr::Str { ref value, .. } => Some(value.clone()),
            _ => None,
        }
    }

    fn literal_uids(expr: &Expr, env: &Environment<'_>) -> Option<Vec<Uid>> {
        if let Some(Value::Entity(ty, id)) = Self::literal(expr, env) {
            Some(vec![(ty.to_string(), id.to_string())])
        } else if let Expr::List { ref exprs, .. } = *bare(expr) {
            exprs
                .iter()
                .map(|e| match Self::literal(e, env)? {
                    Value::Entity(ty, id) => Some((ty.to_string(), id.to_string())),
                    _ => None,
                })
                .collect()
        } else {
            None
        }
    }

    fn membership(
        &mut self,
        left: &Ty,
        right: &Ty,
        lhs: &Expr,
        rhs: &Expr,
        env: &Environment<'_>,
        span: &Span,
    ) -> Result<Ty> {
        self.expect(left, "Entity", span, |t| matches!(t, Ty::Entity(_)));
        let right = match *right {
            Ty::Set(ref element) => element.as_ref(),
            _ => right,
        };
        self.expect(right, "Entity or Set<Entity>", span, |t| {
            matches!(t, Ty::Entity(_))
        });
        if let Some(Value::Entity(ty, id)) = Self::literal(lhs, env) {
            if action_type(&ty) {
                if let Some(ancestors) = Self::literal_uids(rhs, env) {
                    let mut found = false;
                    for ancestor in ancestors {
                        found |=
                            self.action_descendant(&(ty.to_string(), id.to_string()), &ancestor)?;
                    }
                    return Ok(Ty::Bool(Some(found)));
                }
            }
        }
        if let Ty::Entity(ref child) = *left {
            if let Ty::Entity(ref parent) = *right {
                if !self.descendant(child, parent)? {
                    return Ok(Ty::Bool(Some(false)));
                }
            }
        }
        Ok(Ty::Bool(None))
    }

    fn expr(
        &mut self,
        expression: &Expr,
        env: &Environment<'_>,
        caps: &Capabilities,
        depth: usize,
    ) -> Result<Typed> {
        self.step(depth)?;
        let next = depth.saturating_add(1);
        let span = expression.span();
        Ok(match *expression {
            Expr::Bool { ref value, .. } => Typed::new(Ty::Bool(value.as_bool().ok().copied())),
            Expr::Number { ref value, .. } => {
                if !matches!(*value, Value::Number(ref n)
                    if !matches!(*n, crate::number::Number::Float(_)) && n.as_i64().is_some())
                {
                    self.error(span, PolicyValidationKind::InvalidIntegerLiteral);
                }
                Typed::new(Ty::Long)
            }
            Expr::Str { .. } => Typed::new(Ty::String),
            Expr::Entity { ref path, .. } => Typed::new(Ty::Entity(
                entity_uid(path).map_or_else(String::new, |u| u.0),
            )),
            Expr::Var { ref name, .. } | Expr::Ident { ref name, .. } => {
                let ty = match name.as_string().map(|s| s.as_ref()) {
                    Ok("principal") => Ty::Entity(env.principal.to_string()),
                    Ok("resource") => Ty::Entity(env.resource.to_string()),
                    Ok("action") => Ty::Entity(env.action.0.clone()),
                    Ok("context") => self.schema_type(env.context, next)?,
                    _ => {
                        self.error(
                            span,
                            PolicyValidationKind::UnknownFunction(name.to_string()),
                        );
                        Ty::Bool(None)
                    }
                };
                Typed::new(ty)
            }
            Expr::Unary {
                ref expr, ref op, ..
            } => {
                let typed = self.expr(expr, env, caps, next)?;
                match *op {
                    UnaryOp::Not => {
                        self.expect(&typed.ty, "Bool", span, |t| matches!(t, Ty::Bool(_)));
                        negate(typed)
                    }
                    UnaryOp::Minus => {
                        self.expect(&typed.ty, "Long", span, |t| matches!(t, Ty::Long));
                        Typed::new(Ty::Long)
                    }
                }
            }
            Expr::If {
                ref condition,
                ref then_expr,
                ref else_expr,
                ..
            } => {
                let test = self.expr(condition, env, caps, next)?;
                self.expect(&test.ty, "Bool", span, |t| matches!(t, Ty::Bool(_)));
                let then_caps = union(caps, &test.caps);
                match test.ty {
                    Ty::Bool(Some(true)) => {
                        let mut typed = self.expr(then_expr, env, &then_caps, next)?;
                        typed.caps = union(&test.caps, &typed.caps);
                        typed
                    }
                    Ty::Bool(Some(false)) => self.expr(else_expr, env, caps, next)?,
                    _ => {
                        let left = self.expr(then_expr, env, &then_caps, next)?;
                        let right = self.expr(else_expr, env, caps, next)?;
                        Typed {
                            ty: self.compatible(&left.ty, &right.ty, span)?,
                            caps: intersection(&union(&test.caps, &left.caps), &right.caps),
                        }
                    }
                }
            }
            Expr::Bin {
                ref left,
                ref right,
                ref op,
                ..
            } => {
                let lhs = self.expr(left, env, caps, next)?;
                if matches!(op, BinOp::And | BinOp::Or) {
                    self.expect(&lhs.ty, "Bool", left.span(), |t| matches!(t, Ty::Bool(_)));
                    if (matches!(op, BinOp::And) && lhs.ty == Ty::Bool(Some(false)))
                        || (matches!(op, BinOp::Or) && lhs.ty == Ty::Bool(Some(true)))
                    {
                        Typed::new(lhs.ty)
                    } else {
                        let rhs_caps = if matches!(op, BinOp::And) {
                            union(caps, &lhs.caps)
                        } else {
                            caps.clone()
                        };
                        let rhs = self.expr(right, env, &rhs_caps, next)?;
                        self.expect(&rhs.ty, "Bool", right.span(), |t| matches!(t, Ty::Bool(_)));
                        logical(lhs, rhs, matches!(op, BinOp::And))
                    }
                } else {
                    let rhs = self.expr(right, env, caps, next)?;
                    let ty = match *op {
                        BinOp::Equal | BinOp::NotEqual => {
                            let literal = Self::literal(left, env).zip(Self::literal(right, env));
                            let value = if let Some((lhs_value, rhs_value)) = literal {
                                Some(lhs_value == rhs_value)
                            } else if disjoint(&lhs.ty, &rhs.ty) {
                                Some(false)
                            } else {
                                self.compatible(&lhs.ty, &rhs.ty, span)?;
                                None
                            };
                            Ty::Bool(
                                value.map(|v| if matches!(op, BinOp::NotEqual) { !v } else { v }),
                            )
                        }
                        BinOp::In => self.membership(&lhs.ty, &rhs.ty, left, right, env, span)?,
                        BinOp::Like => {
                            self.expect(&lhs.ty, "String", span, |t| matches!(t, Ty::String));
                            self.expect(&rhs.ty, "String", span, |t| matches!(t, Ty::String));
                            Ty::Bool(None)
                        }
                        BinOp::Less | BinOp::LessEqual | BinOp::Greater | BinOp::GreaterEqual => {
                            self.expect(&lhs.ty, "Long, datetime or duration", span, |t| {
                                matches!(t, Ty::Long)
                                    || matches!(*t, Ty::Extension(ref n) if n == "datetime" || n == "duration")
                            });
                            self.compatible(&lhs.ty, &rhs.ty, span)?;
                            Ty::Bool(None)
                        }
                        _ => {
                            self.expect(&lhs.ty, "Long", span, |t| matches!(t, Ty::Long));
                            self.expect(&rhs.ty, "Long", span, |t| matches!(t, Ty::Long));
                            Ty::Long
                        }
                    };
                    Typed::new(ty)
                }
            }
            Expr::IsIn {
                ref left,
                ref path,
                ref in_expr,
                ..
            } => {
                let lhs = self.expr(left, env, caps, next)?;
                self.expect(&lhs.ty, "Entity", span, |t| matches!(t, Ty::Entity(_)));
                let target = name(path);
                let value = matches!(lhs.ty, Ty::Entity(ref actual) if actual == &target);
                if value {
                    if let Some(ref right) = *in_expr {
                        let rhs = self.expr(right, env, caps, next)?;
                        Typed::new(self.membership(&lhs.ty, &rhs.ty, left, right, env, span)?)
                    } else {
                        Typed::new(Ty::Bool(Some(true)))
                    }
                } else {
                    Typed::new(Ty::Bool(Some(false)))
                }
            }
            Expr::List { ref exprs, .. } => {
                let mut element = None;
                for expr in exprs {
                    let ty = self.expr(expr, env, caps, next)?.ty;
                    element = Some(match element {
                        None => ty,
                        Some(previous) => self.compatible(&previous, &ty, span)?,
                    });
                }
                if element.is_none() {
                    self.error(span, PolicyValidationKind::EmptySet);
                }
                Typed::new(Ty::Set(Box::new(element.unwrap_or(Ty::Bool(None)))))
            }
            Expr::Record { ref fields, .. } => {
                let mut record = BTreeMap::new();
                for field in fields {
                    let (name, expr) = (&field.0, &field.1);
                    record.insert(
                        name.as_string()
                            .map_or_else(|_| name.to_string(), |s| s.to_string()),
                        PolicyField {
                            ty: self.expr(expr, env, caps, next)?.ty,
                            required: true,
                        },
                    );
                }
                Typed::new(Ty::Record(record))
            }
            Expr::Has {
                ref expr,
                ref attrs,
                ..
            } => {
                let mut typed = self.expr(expr, env, caps, next)?;
                let mut key = self.key(expr, 0)?;
                let mut learned = Capabilities::new();
                let mut always = true;
                for attr in attrs {
                    let field = attr
                        .as_string()
                        .map_or_else(|_| attr.to_string(), |s| s.to_string());
                    let fields = self.attributes(&typed.ty, span, next)?;
                    let mut access_key = key.clone();
                    access_key.extend([Value::from("field"), Value::from(field.clone())]);
                    let present = caps.contains(&access_key) || learned.contains(&access_key);
                    match fields.get(&field) {
                        Some(field) => {
                            always &=
                                present || (field.required && matches!(typed.ty, Ty::Record(_)));
                            typed.ty = field.ty.clone();
                            learned.insert(access_key.clone());
                            key = access_key;
                        }
                        None => {
                            return Ok(Typed::new(Ty::Bool(Some(false))));
                        }
                    }
                }
                Typed {
                    ty: Ty::Bool(always.then_some(true)),
                    caps: learned,
                }
            }
            Expr::Member {
                ref expr,
                access: ref accesses,
                ..
            } => {
                let mut typed = self.expr(expr, env, caps, next)?;
                let mut key = self.key(expr, 0)?;
                for access in accesses {
                    match *access {
                        Access::Field {
                            span: ref access_span,
                            ref field,
                        } => {
                            let field = field
                                .as_string()
                                .map_or_else(|_| field.to_string(), |s| s.to_string());
                            key.extend([Value::from("field"), Value::from(field.clone())]);
                            let fields = self.attributes(&typed.ty, access_span, next)?;
                            typed = match fields.get(&field) {
                                Some(attr) => {
                                    if !attr.required && !caps.contains(&key) {
                                        self.error(
                                            access_span,
                                            PolicyValidationKind::UnsafeOptionalAttribute(field),
                                        );
                                    }
                                    Typed::new(attr.ty.clone())
                                }
                                None => {
                                    self.error(
                                        access_span,
                                        PolicyValidationKind::MissingAttribute(field),
                                    );
                                    Typed::new(Ty::Bool(None))
                                }
                            };
                        }
                        Access::Call {
                            span: ref access_span,
                            ref name,
                            ref args,
                        } => {
                            let method = name
                                .as_string()
                                .map_or_else(|_| name.to_string(), |s| s.to_string());
                            typed = self.method(
                                &method,
                                typed.ty,
                                &key,
                                args,
                                Site {
                                    env,
                                    caps,
                                    span: access_span,
                                    depth: next,
                                },
                            )?;
                            self.call_key(&mut key, &method, args, next)?;
                        }
                    }
                }
                typed
            }
            Expr::ExtFcnCall {
                ref path, ref args, ..
            } => {
                let function = name(path);
                self.extension(
                    &function,
                    None,
                    args,
                    Site {
                        env,
                        caps,
                        span,
                        depth: next,
                    },
                )?
            }
        })
    }

    fn attributes(
        &mut self,
        ty: &Ty,
        span: &Span,
        depth: usize,
    ) -> Result<BTreeMap<String, PolicyField>> {
        match *ty {
            Ty::Record(ref fields) => Ok(fields.clone()),
            Ty::Entity(ref name) => {
                if let Some(entity) = self.schema.entities.get(name) {
                    if let Ty::Record(fields) = self.schema_type(&entity.shape, depth)? {
                        return Ok(fields);
                    }
                } else if action_type(name) {
                    return Ok(BTreeMap::new());
                }
                Err(PolicyValidationFailure::Schema(anyhow::anyhow!(
                    "entity shape"
                )))
            }
            _ => {
                self.expect(ty, "Entity or Record", span, |_| false);
                Ok(BTreeMap::new())
            }
        }
    }

    fn method(
        &mut self,
        method: &str,
        receiver: Ty,
        key: &Key,
        args: &[Expr],
        site: Site<'_, '_>,
    ) -> Result<Typed> {
        let Site {
            env,
            caps,
            span,
            depth,
        } = site;
        self.step(depth)?;
        match method {
            "contains" | "containsAll" | "containsAny" => {
                self.arity(args.len(), 1, span);
                self.expect(&receiver, "Set", span, |t| matches!(t, Ty::Set(_)));
                for arg in args {
                    let arg = self.expr(arg, env, caps, depth.saturating_add(1))?;
                    if method == "contains" {
                        if let Ty::Set(ref element) = receiver {
                            self.compatible(element, &arg.ty, span)?;
                        }
                    } else {
                        self.expect(&arg.ty, "Set", span, |t| matches!(t, Ty::Set(_)));
                        self.compatible(&receiver, &arg.ty, span)?;
                    }
                }
                Ok(Typed::new(Ty::Bool(None)))
            }
            "isEmpty" => {
                self.arity(args.len(), 0, span);
                self.expect(&receiver, "Set", span, |t| matches!(t, Ty::Set(_)));
                Ok(Typed::new(Ty::Bool(None)))
            }
            "hasTag" | "getTag" => {
                self.arity(args.len(), 1, span);
                self.expect(&receiver, "Entity", span, |t| matches!(t, Ty::Entity(_)));
                let mut tag_key = key.clone();
                tag_key.push(Value::from("tag"));
                for arg in args {
                    let tag = self.expr(arg, env, caps, depth.saturating_add(1))?;
                    self.expect(&tag.ty, "String", span, |t| matches!(t, Ty::String));
                    tag_key.extend(self.key(arg, depth.saturating_add(1))?);
                }
                let tag_type = match receiver {
                    Ty::Entity(ref ty) => {
                        self.schema.entities.get(ty).and_then(|e| e.tags.as_ref())
                    }
                    _ => None,
                };
                if method == "hasTag" {
                    let present = caps.contains(&tag_key);
                    Ok(Typed {
                        ty: Ty::Bool(if tag_type.is_none() {
                            Some(false)
                        } else if present {
                            Some(true)
                        } else {
                            None
                        }),
                        caps: BTreeSet::from([tag_key]),
                    })
                } else {
                    if !caps.contains(&tag_key) || tag_type.is_none() {
                        self.error(span, PolicyValidationKind::UnsafeTagAccess);
                    }
                    Ok(Typed::new(match tag_type {
                        Some(ty) => self.schema_type(ty, depth.saturating_add(1))?,
                        None => Ty::Bool(None),
                    }))
                }
            }
            _ => self.extension(method, Some(receiver), args, site),
        }
    }

    fn arity(&mut self, actual: usize, expected: usize, span: &Span) {
        if actual != expected {
            self.error(span, PolicyValidationKind::WrongArity { expected, actual });
        }
    }

    fn extension(
        &mut self,
        function: &str,
        receiver: Option<Ty>,
        args: &[Expr],
        site: Site<'_, '_>,
    ) -> Result<Typed> {
        let Site {
            env,
            caps,
            span,
            depth,
        } = site;
        self.step(depth)?;
        let ext = |name: &str| Ty::Extension(name.to_string());
        let signature = match function {
            "ip" => (vec![Ty::String], ext("ipaddr"), true),
            "decimal" => (vec![Ty::String], ext("decimal"), true),
            "datetime" => (vec![Ty::String], ext("datetime"), true),
            "duration" => (vec![Ty::String], ext("duration"), true),
            "isIpv4" | "isIpv6" | "isLoopback" | "isMulticast" => {
                (vec![ext("ipaddr")], Ty::Bool(None), false)
            }
            "isInRange" => (vec![ext("ipaddr"), ext("ipaddr")], Ty::Bool(None), false),
            "lessThan" | "lessThanOrEqual" | "greaterThan" | "greaterThanOrEqual" => {
                (vec![ext("decimal"), ext("decimal")], Ty::Bool(None), false)
            }
            "offset" => (
                vec![ext("datetime"), ext("duration")],
                ext("datetime"),
                false,
            ),
            "durationSince" => (
                vec![ext("datetime"), ext("datetime")],
                ext("duration"),
                false,
            ),
            "toDate" => (vec![ext("datetime")], ext("datetime"), false),
            "toTime" => (vec![ext("datetime")], ext("duration"), false),
            "toMilliseconds" | "toSeconds" | "toMinutes" | "toHours" | "toDays" => {
                (vec![ext("duration")], Ty::Long, false)
            }
            _ => {
                self.error(
                    span,
                    PolicyValidationKind::UnknownFunction(function.to_string()),
                );
                (Vec::new(), Ty::Bool(None), false)
            }
        };
        let (expected, result, constructor) = signature;
        let mut actual_types = Vec::new();
        if let Some(ty) = receiver {
            actual_types.push(ty);
        }
        for arg in args {
            actual_types.push(self.expr(arg, env, caps, depth.saturating_add(1))?.ty);
        }
        let variadic = function == "isInRange";
        if !variadic || actual_types.len() < expected.len() {
            self.arity(actual_types.len(), expected.len(), span);
        }
        for (index, actual) in actual_types.iter().enumerate() {
            let Some(expected) =
                expected
                    .get(index)
                    .or_else(|| if variadic { expected.last() } else { None })
            else {
                continue;
            };
            if self.join(actual, expected, 0)?.is_none() {
                self.error(
                    span,
                    PolicyValidationKind::TypeMismatch {
                        expected: format!("{expected:?}"),
                        actual: actual.clone(),
                    },
                );
            }
        }
        if constructor {
            let valid = actual_types.len() == 1
                && args.first().is_some_and(|arg| match *bare(arg) {
                    Expr::Str { ref value, .. } => {
                        value.as_string().is_ok_and(|s| match function {
                            "ip" => s.parse::<CedarIp>().is_ok(),
                            "decimal" => s.parse::<CedarDecimal>().is_ok(),
                            "datetime" => s.parse::<CedarDatetime>().is_ok(),
                            "duration" => s.parse::<CedarDuration>().is_ok(),
                            _ => false,
                        })
                    }
                    _ => false,
                });
            if !valid {
                self.error(
                    span,
                    PolicyValidationKind::InvalidExtensionArgument(function.to_string()),
                );
            }
        }
        Ok(Typed::new(result))
    }

    // Structural keys ignore source spelling/spans and normalize nested member
    // chains. Thus a JSON guard, parenthesized expression and Cedar text access
    // earn exactly the same capability without conflating different paths.
    fn key(&mut self, expression: &Expr, depth: usize) -> Result<Key> {
        self.step(depth)?;
        let next = depth.saturating_add(1);
        let mut key = Vec::new();
        match *expression {
            Expr::Member {
                ref expr,
                access: ref accesses,
                ..
            } => {
                key = self.key(expr, next)?;
                for access in accesses {
                    match *access {
                        Access::Field { ref field, .. } => {
                            key.extend([Value::from("field"), field.clone()]);
                        }
                        Access::Call {
                            ref name, ref args, ..
                        } => self.call_key(
                            &mut key,
                            &name
                                .as_string()
                                .map_or_else(|_| name.to_string(), |s| s.to_string()),
                            args,
                            next,
                        )?,
                    }
                }
            }
            Expr::Var { ref name, .. } | Expr::Ident { ref name, .. } => {
                key.extend([Value::from("var"), name.clone()]);
            }
            Expr::Bool { ref value, .. }
            | Expr::Number { ref value, .. }
            | Expr::Str { ref value, .. } => {
                key.extend([Value::from("literal"), value.clone()]);
            }
            Expr::Entity { ref path, .. } => {
                key.push(Value::from("entity"));
                key.push(Value::from(path.len()));
                key.extend(path.iter().cloned());
            }
            Expr::Bin {
                ref left,
                ref right,
                ref op,
                ..
            } => {
                key.push(Value::from(format!("bin:{op:?}")));
                self.child_key(&mut key, left, next)?;
                self.child_key(&mut key, right, next)?;
            }
            Expr::Unary {
                ref expr, ref op, ..
            } => {
                key.push(Value::from(format!("unary:{op:?}")));
                self.child_key(&mut key, expr, next)?;
            }
            Expr::If {
                ref condition,
                ref then_expr,
                ref else_expr,
                ..
            } => {
                key.push(Value::from("if"));
                for child in [condition, then_expr, else_expr] {
                    self.child_key(&mut key, child, next)?;
                }
            }
            Expr::Has {
                ref expr,
                ref attrs,
                ..
            } => {
                key.push(Value::from("has"));
                self.child_key(&mut key, expr, next)?;
                key.extend(attrs.iter().cloned());
            }
            Expr::IsIn {
                ref left,
                ref path,
                ref in_expr,
                ..
            } => {
                key.push(Value::from("is"));
                self.child_key(&mut key, left, next)?;
                key.push(Value::from(path.len()));
                key.extend(path.iter().cloned());
                if let Some(ref expr) = *in_expr {
                    self.child_key(&mut key, expr, next)?;
                }
            }
            Expr::ExtFcnCall {
                ref path, ref args, ..
            } => {
                key.push(Value::from("extension"));
                self.call_key(&mut key, &name(path), args, next)?;
            }
            Expr::List { ref exprs, .. } => {
                key.push(Value::from("set"));
                for expr in exprs {
                    self.child_key(&mut key, expr, next)?;
                }
            }
            Expr::Record { ref fields, .. } => {
                key.push(Value::from("record"));
                // Record field order is not semantically significant.
                let ordered: BTreeMap<_, _> =
                    fields.iter().map(|field| (&field.0, &field.1)).collect();
                for (name, expr) in ordered {
                    key.push(name.clone());
                    self.child_key(&mut key, expr, next)?;
                }
            }
        }
        Ok(key)
    }

    fn child_key(&mut self, key: &mut Key, expr: &Expr, depth: usize) -> Result<()> {
        let child = self.key(expr, depth)?;
        key.push(Value::from(child.len()));
        key.extend(child);
        Ok(())
    }

    fn call_key(&mut self, key: &mut Key, method: &str, args: &[Expr], depth: usize) -> Result<()> {
        key.extend([
            Value::from("call"),
            Value::from(method),
            Value::from(args.len()),
        ]);
        for expr in args {
            self.child_key(key, expr, depth.saturating_add(1))?;
        }
        Ok(())
    }
}

fn logical(left: Typed, right: Typed, and: bool) -> Typed {
    if and {
        match (&left.ty, &right.ty) {
            (_, &Ty::Bool(Some(false))) => Typed::new(Ty::Bool(Some(false))),
            (_, &Ty::Bool(Some(true))) => Typed {
                ty: left.ty,
                caps: union(&left.caps, &right.caps),
            },
            (&Ty::Bool(Some(true)), _) => Typed {
                ty: right.ty,
                caps: union(&left.caps, &right.caps),
            },
            _ => Typed {
                ty: Ty::Bool(None),
                caps: union(&left.caps, &right.caps),
            },
        }
    } else {
        match (&left.ty, &right.ty) {
            (_, &Ty::Bool(Some(true))) => Typed {
                ty: Ty::Bool(Some(true)),
                caps: right.caps,
            },
            (_, &Ty::Bool(Some(false))) => left,
            (&Ty::Bool(Some(false)), _) => right,
            _ => Typed {
                ty: Ty::Bool(None),
                caps: intersection(&left.caps, &right.caps),
            },
        }
    }
}
