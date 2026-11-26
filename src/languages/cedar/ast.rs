// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use crate::lexer::Span;
use crate::Value;
use alloc::boxed::Box;
use alloc::vec::Vec;

#[derive(Debug, Clone)]
pub struct Policy {
    pub span: Span,
    pub annotations: Vec<Annotation>,
    pub effect: Effect,
    pub scope: Scope,
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone)]
pub enum Effect {
    Permit,
    Forbid,
}

#[derive(Debug, Clone)]
pub struct Scope {
    pub span: Span,
    pub principal: Principal,
    pub action: Action,
    pub resource: Resource,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub span: Span,
    pub qualifier: Option<Qualifier>,
}

#[derive(Debug, Clone)]
pub enum Qualifier {
    IsIn {
        span: Span,
        path: Vec<Value>,
        category: Option<EntityOrTemplate>,
    },
    In {
        span: Span,
        category: EntityOrTemplate,
    },
    Equals {
        span: Span,
        category: EntityOrTemplate,
    },
}

#[derive(Debug, Clone)]
pub enum Action {
    All,
    Equals { span: Span, entity: Entity },
    In { span: Span, entities: Vec<Entity> },
}

#[derive(Debug, Clone)]
pub struct Resource {
    pub span: Span,
    pub qualifier: Option<Qualifier>,
}

#[derive(Debug, Clone)]
pub struct Annotation {
    pub span: Span,
    pub key: Value,
    pub value: Value,
}

#[derive(Debug, Clone)]
pub struct Condition {
    pub span: Span,
    pub ctype: ConditionType,
    pub exprs: Vec<Expr>,
}

#[derive(Debug, Clone)]
pub enum ConditionType {
    When,
    Unless,
}

#[derive(Debug, Clone)]
pub struct Entity {
    pub path: Vec<Value>,
}

#[derive(Debug, Clone)]
pub enum EntityOrTemplate {
    Entity { entity: Entity },
    Template { span: Span },
}

#[derive(Debug, Clone)]
pub enum BinOp {
    Or,
    And,
    Like,
    Less,
    LessEqual,
    GreaterEqual,
    Greater,
    NotEqual,
    Equal,
    In,
    Add,
    Sub,
    Mul,
}

#[derive(Debug, Clone)]
pub enum UnaryOp {
    Not,
    Minus,
}

#[derive(Debug, Clone)]
pub enum Expr {
    If {
        span: Span,
        condition: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    Bin {
        span: Span,
        left: Box<Expr>,
        right: Box<Expr>,
        op: BinOp,
    },
    IsIn {
        span: Span,
        left: Box<Expr>,
        path: Vec<Value>,
        in_expr: Option<Box<Expr>>,
    },
    Has {
        span: Span,
        expr: Box<Expr>,
        attrs: Vec<Value>,
    },
    Unary {
        span: Span,
        expr: Box<Expr>,
        op: UnaryOp,
    },
    Member {
        span: Span,
        expr: Box<Expr>,
        access: Vec<Access>,
    },
    ExtFcnCall {
        span: Span,
        path: Vec<Value>,
        args: Vec<Expr>,
    },
    List {
        span: Span,
        exprs: Vec<Expr>,
    },
    Record {
        span: Span,
        fields: Vec<(Value, Expr)>,
    },
    Entity {
        span: Span,
        path: Vec<Value>,
    },
    Ident {
        span: Span,
        name: Value,
    },
    Var {
        span: Span,
        name: Value,
    },
    Str {
        span: Span,
        value: Value,
    },
    Number {
        span: Span,
        value: Value,
    },
    Bool {
        span: Span,
        value: Value,
    },
}

#[derive(Debug, Clone)]
pub enum Access {
    Field {
        span: Span,
        field: Value,
    },
    Call {
        span: Span,
        name: Value,
        args: Vec<Expr>,
    },
}

impl Qualifier {
    pub const fn span(&self) -> &Span {
        match *self {
            Qualifier::IsIn { ref span, .. } => span,
            Qualifier::In { ref span, .. } => span,
            Qualifier::Equals { ref span, .. } => span,
        }
    }
}

impl Expr {
    pub const fn span(&self) -> &Span {
        match *self {
            Expr::If { ref span, .. } => span,
            Expr::Bin { ref span, .. } => span,
            Expr::IsIn { ref span, .. } => span,
            Expr::Has { ref span, .. } => span,
            Expr::Unary { ref span, .. } => span,
            Expr::Member { ref span, .. } => span,
            Expr::ExtFcnCall { ref span, .. } => span,
            Expr::List { ref span, .. } => span,
            Expr::Record { ref span, .. } => span,
            Expr::Entity { ref span, .. } => span,
            Expr::Ident { ref span, .. } => span,
            Expr::Var { ref span, .. } => span,
            Expr::Str { ref span, .. } => span,
            Expr::Number { ref span, .. } => span,
            Expr::Bool { ref span, .. } => span,
        }
    }
}
