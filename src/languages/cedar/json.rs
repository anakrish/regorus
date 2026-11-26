// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cedar JSON external syntax tree (EST) policies, lowered directly to the shared
//! AST. Static policy sets preserve their JSON map keys as policy IDs.
//! Templates, template links and slots are explicitly unsupported.
//!
//! The reader rejects duplicate keys, unknown fields/operators and malformed
//! shapes. Limits: 16 MiB, 100000 JSON nodes, 64 JSON nesting levels, plus the
//! global memory limit. Spans refer to original JSON values, not generated text.

mod node;

use super::ast::*;
use crate::lexer::{Source, Span};
use crate::Value;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec;
use alloc::vec::Vec;
use node::{memory_limit, Kind, Node};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JsonPolicyError {
    #[error("invalid Cedar JSON syntax: {0}")]
    Syntax(#[from] serde_json::Error),
    #[error("invalid Cedar JSON at {}:{}: {message}", .span.line, .span.col)]
    Invalid { message: String, span: Span },
    #[error("Cedar JSON resource limit: {message}")]
    Resource { message: String },
}

type Result<T> = core::result::Result<T, JsonPolicyError>;

pub(super) fn check_structure(source: &Source) -> Result<()> {
    Node::read(source).map(|_| ())
}

/// Read one static policy in the official EST policy format.
pub fn parse_policy(source: &Source) -> Result<Policy> {
    let node = Node::read(source)?;
    let policy = policy(&node)?;
    memory_limit()?;
    Ok(policy)
}

/// Read an EST policy set. Identities come from `staticPolicies`, not annotations
/// or map iteration order. Nonempty templates/links and all slots are rejected.
pub fn parse_policy_set(source: &Source) -> Result<Vec<(String, Policy)>> {
    let node = Node::read(source)?;
    node.fields(&["templates", "staticPolicies", "templateLinks"], &[])?;
    if !node.get("templates")?.object()?.is_empty()
        || !node.get("templateLinks")?.array()?.is_empty()
    {
        return Err(node.error("Cedar JSON templates and template links are unsupported"));
    }
    let mut policies = Vec::new();
    for (id, value) in node.get("staticPolicies")?.object()? {
        memory_limit()?;
        policies.push((id.clone(), policy(value)?));
    }
    memory_limit()?;
    Ok(policies)
}

fn policy(node: &Node) -> Result<Policy> {
    memory_limit()?;
    node.fields(
        &["effect", "principal", "action", "resource", "conditions"],
        &["annotations"],
    )?;
    let effect = match node.get("effect")?.string()? {
        "permit" => Effect::Permit,
        "forbid" => Effect::Forbid,
        _ => {
            return Err(node
                .get("effect")?
                .error("expected permit or forbid effect"))
        }
    };
    let principal = node.get("principal")?;
    let resource = node.get("resource")?;
    let mut annotations = Vec::new();
    if let Some(values) = node.optional("annotations")? {
        for (key, value) in values.object()? {
            memory_limit()?;
            if !identifier(key) {
                return Err(value.error("invalid Cedar annotation identifier"));
            }
            annotations.push(Annotation {
                span: value.span.clone(),
                key: key.as_str().into(),
                // A null annotation is Cedar's valueless annotation (empty string).
                value: if value.is_null() {
                    Value::from("")
                } else {
                    Value::from(value.string()?)
                },
            });
        }
    }
    let mut conditions = Vec::new();
    for clause in node.get("conditions")?.array()? {
        clause.fields(&["kind", "body"], &[])?;
        let ctype = match clause.get("kind")?.string()? {
            "when" => ConditionType::When,
            "unless" => ConditionType::Unless,
            _ => return Err(clause.error("expected when or unless condition")),
        };
        conditions.push(Condition {
            span: clause.span.clone(),
            ctype,
            exprs: vec![expression(clause.get("body")?)?],
        });
    }
    Ok(Policy {
        span: node.span.clone(),
        annotations,
        effect,
        scope: Scope {
            span: node.span.clone(),
            principal: Principal {
                span: principal.span.clone(),
                qualifier: qualifier(principal)?,
            },
            action: action(node.get("action")?)?,
            resource: Resource {
                span: resource.span.clone(),
                qualifier: qualifier(resource)?,
            },
        },
        conditions,
    })
}

fn identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn type_path(node: &Node) -> Result<Vec<Value>> {
    let name = node.string()?;
    super::input::validate_name(name, false).map_err(|error| node.error(error.to_string()))?;
    let mut path = Vec::new();
    for part in name.split("::") {
        memory_limit()?;
        path.push(Value::from(part));
    }
    Ok(path)
}

fn entity(node: &Node) -> Result<Entity> {
    let value = if let Some(value) = node.optional("__entity")? {
        node.fields(&["__entity"], &[])?;
        value
    } else {
        node
    };
    value.fields(&["type", "id"], &[])?;
    let mut path = type_path(value.get("type")?)?;
    path.push(Value::from(value.get("id")?.string()?));
    Ok(Entity { path })
}

fn category(node: &Node) -> Result<EntityOrTemplate> {
    if node.optional("slot")?.is_some() {
        return Err(node.error("Cedar JSON template slots are unsupported"));
    }
    node.fields(&["entity"], &[])?;
    Ok(EntityOrTemplate::Entity {
        entity: entity(node.get("entity")?)?,
    })
}

fn qualifier(node: &Node) -> Result<Option<Qualifier>> {
    if node.optional("slot")?.is_some() {
        return Err(node.error("Cedar JSON template slots are unsupported"));
    }
    let span = node.span.clone();
    match node.get("op")?.string()? {
        "All" | "all" => {
            node.fields(&["op"], &[])?;
            Ok(None)
        }
        op @ ("==" | "in") => {
            node.fields(&["op", "entity"], &[])?;
            let category = EntityOrTemplate::Entity {
                entity: entity(node.get("entity")?)?,
            };
            Ok(Some(if op == "==" {
                Qualifier::Equals { span, category }
            } else {
                Qualifier::In { span, category }
            }))
        }
        "is" => {
            node.fields(&["op", "entity_type"], &["in"])?;
            Ok(Some(Qualifier::IsIn {
                span,
                path: type_path(node.get("entity_type")?)?,
                category: node
                    .optional("in")?
                    .filter(|value| !value.is_null())
                    .map(category)
                    .transpose()?,
            }))
        }
        _ => Err(node.error("unsupported Cedar JSON scope operator")),
    }
}

fn action(node: &Node) -> Result<Action> {
    let span = node.span.clone();
    let result = match node.get("op")?.string()? {
        "All" | "all" => {
            node.fields(&["op"], &[])?;
            Action::All
        }
        "==" => {
            node.fields(&["op", "entity"], &[])?;
            Action::Equals {
                span,
                entity: entity(node.get("entity")?)?,
            }
        }
        "in" => {
            let entities = if let Some(entities) = node.optional("entities")? {
                node.fields(&["op", "entities"], &[])?;
                entities
                    .array()?
                    .iter()
                    .map(entity)
                    .collect::<Result<_>>()?
            } else {
                node.fields(&["op", "entity"], &[])?;
                vec![entity(node.get("entity")?)?]
            };
            Action::In { span, entities }
        }
        _ => return Err(node.error("unsupported Cedar JSON action constraint")),
    };
    // Cedar's action scope requires Action, including namespaced Action UIDs.
    let check = |entity: &Entity| {
        if entity.path.iter().rev().nth(1) != Some(&Value::from("Action")) {
            Err(node.error("action scope UID must have type Action"))
        } else {
            Ok(())
        }
    };
    match result {
        Action::All => {}
        Action::Equals { ref entity, .. } => check(entity)?,
        Action::In { ref entities, .. } => {
            for entity in entities {
                check(entity)?;
            }
        }
    }
    Ok(result)
}

fn member(span: Span, expr: Expr, access: Access) -> Expr {
    Expr::Member {
        span,
        expr: Box::new(expr),
        access: vec![access],
    }
}

fn expression(node: &Node) -> Result<Expr> {
    memory_limit()?;
    let fields = node.object()?;
    if fields.len() != 1 {
        return Err(node.error("Cedar JSON expression must have exactly one operator"));
    }
    let (op, arg) = fields
        .iter()
        .next()
        .ok_or_else(|| node.error("missing expression operator"))?;
    let span = node.span.clone();
    let binary = match op.as_str() {
        "==" => Some(BinOp::Equal),
        "!=" => Some(BinOp::NotEqual),
        "in" => Some(BinOp::In),
        "<" => Some(BinOp::Less),
        "<=" => Some(BinOp::LessEqual),
        ">" => Some(BinOp::Greater),
        ">=" => Some(BinOp::GreaterEqual),
        "&&" => Some(BinOp::And),
        "||" => Some(BinOp::Or),
        "+" => Some(BinOp::Add),
        "-" => Some(BinOp::Sub),
        "*" => Some(BinOp::Mul),
        _ => None,
    };
    if let Some(binary_op) = binary {
        arg.fields(&["left", "right"], &[])?;
        return Ok(Expr::Bin {
            span,
            left: Box::new(expression(arg.get("left")?)?),
            right: Box::new(expression(arg.get("right")?)?),
            op: binary_op,
        });
    }
    Ok(match op.as_str() {
        "Value" => return literal(arg),
        "Var" => {
            let name = arg.string()?;
            if !matches!(name, "principal" | "action" | "resource" | "context") {
                return Err(arg.error("invalid Cedar request variable"));
            }
            Expr::Var {
                span,
                name: name.into(),
            }
        }
        "Slot" => return Err(node.error("Cedar JSON template slots are unsupported")),
        "!" | "neg" => {
            arg.fields(&["arg"], &[])?;
            Expr::Unary {
                span,
                expr: Box::new(expression(arg.get("arg")?)?),
                op: if op == "!" {
                    UnaryOp::Not
                } else {
                    UnaryOp::Minus
                },
            }
        }
        "Set" => Expr::List {
            span,
            exprs: arg.array()?.iter().map(expression).collect::<Result<_>>()?,
        },
        "Record" => record(arg, false)?,
        "if-then-else" => {
            arg.fields(&["if", "then", "else"], &[])?;
            Expr::If {
                span,
                condition: Box::new(expression(arg.get("if")?)?),
                then_expr: Box::new(expression(arg.get("then")?)?),
                else_expr: Box::new(expression(arg.get("else")?)?),
            }
        }
        "." | "has" => {
            arg.fields(&["left", "attr"], &[])?;
            let expr = expression(arg.get("left")?)?;
            let attr = Value::from(arg.get("attr")?.string()?);
            if op == "has" {
                Expr::Has {
                    span,
                    expr: Box::new(expr),
                    attrs: vec![attr],
                }
            } else {
                member(span.clone(), expr, Access::Field { span, field: attr })
            }
        }
        "is" => {
            arg.fields(&["left", "entity_type"], &["in"])?;
            Expr::IsIn {
                span,
                left: Box::new(expression(arg.get("left")?)?),
                path: type_path(arg.get("entity_type")?)?,
                in_expr: arg
                    .optional("in")?
                    .filter(|value| !value.is_null())
                    .map(|value| expression(value).map(Box::new))
                    .transpose()?,
            }
        }
        "like" => {
            arg.fields(&["left", "pattern"], &[])?;
            let mut pattern = String::new();
            for element in arg.get("pattern")?.array()? {
                memory_limit()?;
                if element.string().ok() == Some("Wildcard") {
                    pattern.push('*');
                } else {
                    element.fields(&["Literal"], &[])?;
                    for ch in element.get("Literal")?.string()?.chars() {
                        if matches!(ch, '*' | '?' | '\\') {
                            pattern.push('\\');
                        }
                        pattern.push(ch);
                    }
                }
            }
            Expr::Bin {
                span: span.clone(),
                left: Box::new(expression(arg.get("left")?)?),
                right: Box::new(Expr::Str {
                    span,
                    value: Value::from(pattern),
                }),
                op: BinOp::Like,
            }
        }
        "contains" | "containsAll" | "containsAny" | "getTag" | "hasTag" => {
            arg.fields(&["left", "right"], &[])?;
            member(
                span.clone(),
                expression(arg.get("left")?)?,
                Access::Call {
                    span,
                    name: op.as_str().into(),
                    args: vec![expression(arg.get("right")?)?],
                },
            )
        }
        name => {
            let args = arg
                .array()?
                .iter()
                .map(expression)
                .collect::<Result<Vec<_>>>()?;
            extension(node, name, args)?
        }
    })
}

fn extension(node: &Node, name: &str, mut args: Vec<Expr>) -> Result<Expr> {
    let span = node.span.clone();
    match name {
        "ip" | "decimal" | "datetime" | "duration" => Ok(Expr::ExtFcnCall {
            span,
            path: vec![name.into()],
            args,
        }),
        "isIpv4" | "isIpv6" | "isLoopback" | "isMulticast" | "isInRange" | "lessThan"
        | "lessThanOrEqual" | "greaterThan" | "greaterThanOrEqual" | "offset" | "durationSince"
        | "toDate" | "toTime" | "toMilliseconds" | "toSeconds" | "toMinutes" | "toHours"
        | "toDays" => {
            if args.is_empty() {
                return Err(node.error("extension method requires a receiver"));
            }
            let receiver = args.remove(0);
            Ok(member(
                span.clone(),
                receiver,
                Access::Call {
                    span,
                    name: name.into(),
                    args,
                },
            ))
        }
        _ => Err(node.error(format!(
            "unsupported Cedar JSON operator or extension `{name}`"
        ))),
    }
}

fn record(node: &Node, literals: bool) -> Result<Expr> {
    memory_limit()?;
    let mut fields = Vec::new();
    for (key, value) in node.object()? {
        fields.push((
            Value::from(key.as_str()),
            if literals {
                literal(value)?
            } else {
                expression(value)?
            },
        ));
    }
    Ok(Expr::Record {
        span: node.span.clone(),
        fields,
    })
}

fn literal(node: &Node) -> Result<Expr> {
    memory_limit()?;
    let span = node.span.clone();
    Ok(match node.kind {
        Kind::Scalar(serde_json::Value::Bool(value)) => Expr::Bool {
            span,
            value: Value::from(value),
        },
        Kind::Scalar(serde_json::Value::String(ref value)) => Expr::Str {
            span,
            value: Value::from(value.as_str()),
        },
        Kind::Scalar(serde_json::Value::Number(ref value)) => {
            Expr::Number {
                span,
                value: Value::from(value.as_i64().ok_or_else(|| {
                    node.error("Cedar integer must be a signed i64, not a float")
                })?),
            }
        }
        Kind::Array(ref elements) => Expr::List {
            span,
            exprs: elements.iter().map(literal).collect::<Result<_>>()?,
        },
        Kind::Object(ref fields) => {
            if let Some(value) = fields.get("__entity") {
                node.fields(&["__entity"], &[])?;
                value.fields(&["type", "id"], &[])?;
                Expr::Entity {
                    span,
                    path: entity(value)?.path,
                }
            } else if let Some(value) = fields.get("__extn") {
                node.fields(&["__extn"], &[])?;
                value.fields(&["fn", "arg"], &[])?;
                let name = value.get("fn")?.string()?;
                if !matches!(name, "ip" | "decimal" | "datetime" | "duration") {
                    return Err(value.error("unsupported Cedar extension value constructor"));
                }
                extension(node, name, vec![literal(value.get("arg")?)?])?
            } else if fields.contains_key("__expr") {
                return Err(node.error("removed Cedar __expr escape is unsupported"));
            } else {
                record(node, true)?
            }
        }
        _ => return Err(node.error("null is not a Cedar value")),
    })
}
