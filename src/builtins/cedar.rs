// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![allow(clippy::pattern_type_mismatch)]

use crate::ast::{Expr, Ref};
use crate::builtins;
use crate::builtins::utils::{enforce_limit, ensure_args_count};
use crate::languages::cedar::authorization::EvaluationError;
use crate::lexer::Span;
use crate::value::Object;
use crate::value::{CedarDatetime, CedarDecimal, CedarDuration, CedarIp, ExtensionValue};
use crate::Rc;
use crate::Value;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::format;
use alloc::string::ToString as _;
use anyhow::{bail, Result};

fn invalid_value(message: &str) -> anyhow::Error {
    EvaluationError::InvalidValue {
        message: crate::utils::diagnostic::bounded(format_args!("{message}")).to_string(),
    }
    .into()
}

pub fn register(m: &mut builtins::BuiltinsMap<&'static str, builtins::BuiltinCtxFcn>) {
    for (name, operation) in [
        ("cedar.add", "addition"),
        ("cedar.sub", "subtraction"),
        ("cedar.mul", "multiplication"),
    ] {
        let function: builtins::BuiltinCtxFcn = match operation {
            "addition" => (
                (|_, span, params, args, _| cedar_arithmetic("addition", span, params, args)),
                2,
            ),
            "subtraction" => (
                (|_, span, params, args, _| cedar_arithmetic("subtraction", span, params, args)),
                2,
            ),
            _ => (
                (|_, span, params, args, _| cedar_arithmetic("multiplication", span, params, args)),
                2,
            ),
        };
        m.insert(name, function);
    }
    m.insert("cedar.entity", (cedar_entity, 1));
    m.insert("cedar.entities", (cedar_entities, 1));
    m.insert("cedar.in", (cedar_in, 3));
    m.insert("cedar.in_set", (cedar_in_set, 3));
    m.insert("cedar.has", (cedar_has, 3));
    m.insert("cedar.attr", (cedar_attr, 3));
    m.insert(
        "cedar.hasTag",
        (
            (|_, span, params, args, _| cedar_tag("cedar.hasTag", span, params, args, false)),
            2,
        ),
    );
    m.insert(
        "cedar.getTag",
        (
            (|_, span, params, args, _| cedar_tag("cedar.getTag", span, params, args, true)),
            2,
        ),
    );
    m.insert("cedar.like", (cedar_like, 2));
    m.insert("cedar.is", (cedar_is, 2));
    m.insert("cedar.contains", (cedar_contains, 2));
    m.insert("cedar.containsAll", (cedar_contains_all, 2));
    m.insert("cedar.containsAny", (cedar_contains_any, 2));
    m.insert("cedar.isEmpty", (cedar_is_empty, 1));
    m.insert("cedar.eq", (cedar_eq, 2));
    m.insert("cedar.ne", (cedar_ne, 2));
    m.insert("cedar.orderable", (cedar_orderable, 2));
    m.insert("cedar.ip", (cedar_ip, 1));
    m.insert("cedar.decimal", (cedar_decimal, 1));
    m.insert("cedar.datetime", (cedar_datetime, 1));
    m.insert("cedar.duration", (cedar_duration, 1));
    macro_rules! time_method {
        ($name:literal) => {
            m.insert(
                concat!("cedar.", $name),
                (
                    (|_, span, params, args, _| cedar_time_method($name, span, params, args)),
                    1,
                ),
            );
        };
    }
    time_method!("offset");
    time_method!("durationSince");
    time_method!("toDate");
    time_method!("toTime");
    time_method!("toMilliseconds");
    time_method!("toSeconds");
    time_method!("toMinutes");
    time_method!("toHours");
    time_method!("toDays");
    m.insert(
        "cedar.lessThan",
        (
            (|_, span, params, args, _| {
                cedar_decimal_compare("cedar.lessThan", span, params, args, CedarDecimal::lt)
            }),
            1,
        ),
    );
    m.insert(
        "cedar.lessThanOrEqual",
        (
            (|_, span, params, args, _| {
                cedar_decimal_compare(
                    "cedar.lessThanOrEqual",
                    span,
                    params,
                    args,
                    CedarDecimal::le,
                )
            }),
            1,
        ),
    );
    m.insert(
        "cedar.greaterThan",
        (
            (|_, span, params, args, _| {
                cedar_decimal_compare("cedar.greaterThan", span, params, args, CedarDecimal::gt)
            }),
            1,
        ),
    );
    m.insert(
        "cedar.greaterThanOrEqual",
        (
            (|_, span, params, args, _| {
                cedar_decimal_compare(
                    "cedar.greaterThanOrEqual",
                    span,
                    params,
                    args,
                    CedarDecimal::ge,
                )
            }),
            1,
        ),
    );
    m.insert("cedar.isInRange", (cedar_ip_in_range, 1));
    m.insert(
        "cedar.isIpv4",
        (
            (|_, span, params, args, _| {
                cedar_ip_unary("cedar.isIpv4", span, params, args, CedarIp::is_ipv4)
            }),
            1,
        ),
    );
    m.insert(
        "cedar.isIpv6",
        (
            (|_, span, params, args, _| {
                cedar_ip_unary("cedar.isIpv6", span, params, args, CedarIp::is_ipv6)
            }),
            1,
        ),
    );
    m.insert(
        "cedar.isLoopback",
        (
            (|_, span, params, args, _| {
                cedar_ip_unary("cedar.isLoopback", span, params, args, CedarIp::is_loopback)
            }),
            1,
        ),
    );
    m.insert(
        "cedar.isMulticast",
        (
            (|_, span, params, args, _| {
                cedar_ip_unary(
                    "cedar.isMulticast",
                    span,
                    params,
                    args,
                    CedarIp::is_multicast,
                )
            }),
            1,
        ),
    );
}

fn cedar_arithmetic(
    operation: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
) -> Result<Value> {
    ensure_args_count(span, operation, params, args, 2)?;
    let integer = |value: &Value| -> Result<i64> {
        match value {
            Value::Number(number) if !matches!(number, crate::number::Number::Float(_)) => number
                .as_i64()
                .ok_or_else(|| invalid_value("Cedar arithmetic requires signed 64-bit integers")),
            _ => Err(invalid_value("Cedar arithmetic requires integers")),
        }
    };
    let left = integer(&args[0])?;
    let right = integer(&args[1])?;
    let result = match operation {
        "addition" => left.checked_add(right),
        "subtraction" => left.checked_sub(right),
        _ => left.checked_mul(right),
    };
    result
        .map(Value::from)
        .ok_or_else(|| EvaluationError::IntegerOverflow { operation }.into())
}

fn cedar_datetime(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let values = extension_call_args("cedar.datetime", span, params, args, Some(1))?;
    let text = expect_string_value("cedar.datetime", &params[0], &values[0])?;
    let value = text
        .parse::<CedarDatetime>()
        .map_err(|error| invalid_value(&format!("`cedar.datetime`: {error}")))?;
    Ok(Value::Extension(Rc::new(ExtensionValue::Datetime(value))))
}

fn cedar_duration(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let values = extension_call_args("cedar.duration", span, params, args, Some(1))?;
    let text = expect_string_value("cedar.duration", &params[0], &values[0])?;
    let value = text
        .parse::<CedarDuration>()
        .map_err(|error| invalid_value(&format!("`cedar.duration`: {error}")))?;
    Ok(Value::Extension(Rc::new(ExtensionValue::Duration(value))))
}

fn cedar_time_method(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
) -> Result<Value> {
    let values = extension_call_args(
        name,
        span,
        params,
        args,
        Some(if matches!(name, "offset" | "durationSince") {
            2
        } else {
            1
        }),
    )?;
    let extension = |value: &Value| -> Result<ExtensionValue> {
        match value {
            Value::Extension(value) => Ok(value.as_ref().clone()),
            _ => bail!(invalid_value(&format!(
                "`{name}` expects a typed time extension"
            ))),
        }
    };
    let result: Result<Value> = (|| match extension(&values[0])? {
        ExtensionValue::Datetime(datetime) => {
            let result = match name {
                "offset" => match extension(&values[1])? {
                    ExtensionValue::Duration(duration) => {
                        ExtensionValue::Datetime(datetime.offset(&duration).map_err(time_error)?)
                    }
                    _ => bail!(invalid_value("offset expects a duration argument")),
                },
                "durationSince" => match extension(&values[1])? {
                    ExtensionValue::Datetime(other) => ExtensionValue::Duration(
                        datetime.duration_since(&other).map_err(time_error)?,
                    ),
                    _ => bail!(invalid_value("durationSince expects a datetime argument")),
                },
                "toDate" => ExtensionValue::Datetime(datetime.to_date().map_err(time_error)?),
                "toTime" => ExtensionValue::Duration(datetime.to_time()),
                _ => bail!(invalid_value(
                    "duration conversion expects a duration receiver"
                )),
            };
            Ok(Value::Extension(Rc::new(result)))
        }
        ExtensionValue::Duration(duration) => {
            let factor = match name {
                "toMilliseconds" => 1,
                "toSeconds" => 1_000,
                "toMinutes" => 60_000,
                "toHours" => 3_600_000,
                "toDays" => 86_400_000,
                _ => bail!(invalid_value("datetime method expects a datetime receiver")),
            };
            Ok(Value::from(
                duration.whole_units(factor).map_err(time_error)?,
            ))
        }
        _ => bail!(invalid_value("expected a datetime or duration receiver")),
    })();
    result
}

fn time_error(error: crate::value::InvalidCedarTime) -> anyhow::Error {
    invalid_value(&format!("{error}"))
}

fn cedar_decimal(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.decimal";
    let values = extension_call_args(name, span, params, args, Some(1))?;
    let text = expect_string_value(name, &params[0], &values[0])?;
    let decimal = text
        .parse::<CedarDecimal>()
        .map_err(|error| invalid_value(&format!("`{name}`: {error}")))?;
    Ok(Value::Extension(Rc::new(ExtensionValue::Decimal(decimal))))
}

fn expect_decimal<'a>(name: &str, param: &Expr, value: &'a Value) -> Result<&'a CedarDecimal> {
    if let Value::Extension(extension) = value {
        if let ExtensionValue::Decimal(decimal) = extension.as_ref() {
            return Ok(decimal);
        }
    }
    let _ = param;
    bail!(invalid_value(&format!(
        "`{name}` expects Cedar decimal value"
    )))
}

fn cedar_decimal_compare(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    predicate: fn(&CedarDecimal, &CedarDecimal) -> bool,
) -> Result<Value> {
    let values = extension_call_args(name, span, params, args, Some(2))?;
    Ok(Value::Bool(predicate(
        expect_decimal(name, &params[0], &values[0])?,
        expect_decimal(name, &params[0], &values[1])?,
    )))
}

fn cedar_ip(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let values = extension_call_args("cedar.ip", span, params, args, Some(1))?;
    let text = expect_string_value("cedar.ip", &params[0], &values[0])?;
    let ip = text
        .parse::<CedarIp>()
        .map_err(|error| invalid_value(&format!("`cedar.ip`: {error}")))?;
    Ok(Value::Extension(Rc::new(ExtensionValue::Ip(ip))))
}

fn expect_ip<'a>(name: &str, param: &Expr, value: &'a Value) -> Result<&'a CedarIp> {
    if let Value::Extension(extension) = value {
        if let ExtensionValue::Ip(ip) = extension.as_ref() {
            return Ok(ip);
        }
    }
    let _ = param;
    bail!(invalid_value(&format!(
        "`{name}` expects Cedar ipaddr value"
    )))
}

fn extension_call_args<'a>(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &'a [Value],
    expected: Option<usize>,
) -> Result<&'a [Value]> {
    ensure_args_count(span, name, params, args, 1)?;
    let values = args[0].as_array()?;
    if let Some(expected) = expected {
        if values.len() != expected {
            bail!(invalid_value(&format!(
                "`{name}` expects {expected} argument value(s)"
            )));
        }
    } else if values.len() < 2 {
        bail!(invalid_value("`isInRange` expects at least 1 argument"));
    }
    Ok(values.as_slice())
}

fn cedar_ip_unary(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    predicate: fn(&CedarIp) -> bool,
) -> Result<Value> {
    let values = extension_call_args(name, span, params, args, Some(1))?;
    Ok(Value::Bool(predicate(expect_ip(
        name, &params[0], &values[0],
    )?)))
}

fn cedar_ip_in_range(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.isInRange";
    let values = extension_call_args(name, span, params, args, None)?;
    let child = expect_ip(name, &params[0], &values[0])?;
    let mut matched = false;
    for parent in values.iter().skip(1) {
        enforce_limit()?;
        // Even after a match, every parent must have the extension's type.
        matched |= child.is_in_range(expect_ip(name, &params[0], parent)?);
    }
    Ok(Value::Bool(matched))
}

fn cedar_entity(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    ensure_args_count(span, "cedar.entity", params, args, 1)?;
    entity_key_from_value("cedar.entity", &params[0], &args[0])
}

fn cedar_orderable(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.orderable";
    ensure_args_count(span, name, params, args, 2)?;
    if let (Value::Extension(left), Value::Extension(right)) = (&args[0], &args[1]) {
        if matches!(
            (left.as_ref(), right.as_ref()),
            (ExtensionValue::Datetime(_), ExtensionValue::Datetime(_))
                | (ExtensionValue::Duration(_), ExtensionValue::Duration(_))
        ) {
            return Ok(Value::Bool(true));
        }
    }
    if core::mem::discriminant(&args[0]) != core::mem::discriminant(&args[1]) {
        bail!(invalid_value("cannot compare values of different types"));
    }
    for (param, value) in params.iter().zip(args) {
        if !matches!(value, Value::Number(number) if !matches!(number, crate::number::Number::Float(_)) && number.as_i64().is_some())
        {
            let _ = param;
            bail!(invalid_value("Cedar ordering requires integers or matching datetime/duration types; use extension comparison methods for decimals"));
        }
    }
    Ok(Value::Bool(true))
}

fn cedar_eq(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    cedar_equal("cedar.eq", span, params, args, true)
}

fn cedar_ne(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    cedar_equal("cedar.ne", span, params, args, false)
}

fn cedar_equal(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    equal: bool,
) -> Result<Value> {
    ensure_args_count(span, name, params, args, 2)?;
    let left = cedar_equality_value(name, &params[0], &args[0])?;
    let right = cedar_equality_value(name, &params[1], &args[1])?;
    Ok(Value::Bool((left == right) == equal))
}

fn cedar_entities(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    ensure_args_count(span, "cedar.entities", params, args, 1)?;
    crate::languages::cedar::input::validate_entities(&args[0]).map_err(|error| {
        params[0]
            .span()
            .error(&format!("invalid Cedar entity store: {error}"))
    })?;
    Ok(args[0].clone())
}

fn cedar_contains(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.contains";
    ensure_args_count(span, name, params, args, 2)?;
    let elements = cedar_equality_set(name, &params[0], &args[0])?;
    let element = cedar_equality_value(name, &params[1], &args[1])?;
    Ok(Value::Bool(elements.contains(&element)))
}

fn cedar_contains_all(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    cedar_contains_set("cedar.containsAll", span, params, args, true)
}

fn cedar_contains_any(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    cedar_contains_set("cedar.containsAny", span, params, args, false)
}

fn cedar_contains_set(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    all: bool,
) -> Result<Value> {
    ensure_args_count(span, name, params, args, 2)?;
    // Validate both complete sets before any subset/intersection shortcut.
    let receiver = cedar_equality_set(name, &params[0], &args[0])?;
    let argument = cedar_equality_set(name, &params[1], &args[1])?;
    for element in argument.iter() {
        enforce_limit()?;
        if receiver.contains(element) != all {
            return Ok(Value::Bool(!all));
        }
    }
    Ok(Value::Bool(all))
}

fn cedar_is_empty(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.isEmpty";
    ensure_args_count(span, name, params, args, 1)?;
    let elements = cedar_equality_set(name, &params[0], &args[0])?;
    Ok(Value::Bool(elements.is_empty()))
}

fn cedar_equality_set(name: &str, param: &Expr, value: &Value) -> Result<Rc<crate::value::Set>> {
    if matches!(value, Value::Array(_) | Value::Set(_)) {
        if let Value::Set(elements) = cedar_equality_value(name, param, value)? {
            return Ok(elements);
        }
    }
    bail!(invalid_value(&format!(
        "`{name}` expects array or set receiver/argument"
    )))
}

// Arrays represent Cedar sets. Normalize recursively only for this comparison;
// ordinary RVM array equality and Cedar hierarchy membership are unchanged.
fn cedar_equality_value(name: &str, _param: &Expr, value: &Value) -> Result<Value> {
    crate::utils::depth::check_value(value, crate::utils::depth::MAX_DEPTH)?;
    normalize_cedar_equality_value(name, value)
}

fn normalize_cedar_equality_value(name: &str, value: &Value) -> Result<Value> {
    enforce_limit()?;
    match value {
        Value::Array(values) => {
            let mut elements = BTreeSet::new();
            for value in values.iter() {
                elements.insert(normalize_cedar_equality_value(name, value)?);
            }
            Ok(Value::from(elements))
        }
        Value::Set(values) => {
            let mut elements = BTreeSet::new();
            for value in values.iter() {
                elements.insert(normalize_cedar_equality_value(name, value)?);
            }
            Ok(Value::from(elements))
        }
        Value::Object(values) => {
            let mut fields = Object::new();
            for (key, value) in values.iter() {
                if !matches!(key, Value::String(_)) {
                    bail!(invalid_value(&format!(
                        "`{name}` expects string record keys"
                    )));
                }
                fields.insert(key.clone(), normalize_cedar_equality_value(name, value)?);
            }
            Ok(Value::from(fields))
        }
        Value::Bool(_) | Value::String(_) | Value::Entity(_, _) | Value::Extension(_) => {
            Ok(value.clone())
        }
        Value::Number(number)
            if !matches!(number, crate::number::Number::Float(_)) && number.as_i64().is_some() =>
        {
            Ok(value.clone())
        }
        _ => bail!(invalid_value(&format!("`{name}` expects a Cedar value"))),
    }
}

fn cedar_in(
    ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    strict: bool,
) -> Result<Value> {
    let name = "cedar.in";
    ensure_args_count(span, name, params, args, 3)?;

    if matches!(&args[1], Value::Array(_) | Value::Set(_)) {
        return cedar_in_set(ctx, span, params, args, strict);
    }

    let entity = entity_key_from_value(name, &params[0], &args[0])?;
    let target = entity_key_from_value(name, &params[1], &args[1])?;
    let entities = expect_object(name, &params[2], &args[2])?;

    Ok(Value::Bool(cedar_in_impl(
        ctx, span, &entity, &target, entities, strict,
    )?))
}

fn cedar_in_set(
    ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    strict: bool,
) -> Result<Value> {
    let name = "cedar.in_set";
    ensure_args_count(span, name, params, args, 3)?;

    let entity = entity_key_from_value(name, &params[0], &args[0])?;
    let entities = expect_object(name, &params[2], &args[2])?;

    let mut matched = false;
    let mut check_target = |target: &Value| -> Result<()> {
        let target_key = entity_key_from_value(name, &params[1], target)?;
        // Cedar checks every element, including invalid targets after a match.
        matched |= cedar_in_impl(ctx, span, &entity, &target_key, entities, strict)?;
        Ok(())
    };
    match &args[1] {
        Value::Array(targets) => targets.iter().try_for_each(&mut check_target)?,
        Value::Set(targets) => targets.iter().try_for_each(&mut check_target)?,
        _ => bail!(invalid_value(&format!(
            "`{name}` expects array or set argument"
        ))),
    }

    Ok(Value::Bool(matched))
}

fn cedar_has(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.has";
    ensure_args_count(span, name, params, args, 3)?;

    let entity = &args[0];
    let attr = expect_string_value(name, &params[1], &args[1])?;
    let entities = expect_object(name, &params[2], &args[2])?;

    if let Ok(obj) = entity.as_object() {
        let key = Value::String(attr.clone());
        return Ok(Value::Bool(obj.contains_key(&key)));
    }

    let entity_key = entity_key_from_value(name, &params[0], entity)?;
    let entity_record = match entities.get(&entity_key) {
        Some(Value::Object(map)) => map,
        _ => return Ok(Value::Bool(false)),
    };

    let attrs_key = Value::from("attrs");
    match entity_record.get(&attrs_key) {
        Some(Value::Object(attrs)) => Ok(Value::Bool(attrs.contains_key(&Value::String(attr)))),
        _ => Ok(Value::Bool(false)),
    }
}

fn cedar_attr(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.attr";
    ensure_args_count(span, name, params, args, 3)?;

    let entity = &args[0];
    let attr = expect_string_value(name, &params[1], &args[1])?;
    let entities = expect_object(name, &params[2], &args[2])?;

    if matches!(entity, Value::Undefined) {
        return Ok(Value::Undefined);
    }

    let attr_key = Value::String(attr.clone());

    if let Ok(obj) = entity.as_object() {
        return Ok(obj.get(&attr_key).cloned().unwrap_or(Value::Undefined));
    }

    let entity_key = entity_key_from_value(name, &params[0], entity)?;
    let entity_record = match entities.get(&entity_key) {
        Some(Value::Object(map)) => map,
        _ => return Ok(Value::Undefined),
    };

    let attrs_field_key = Value::from("attrs");
    match entity_record.get(&attrs_field_key) {
        Some(Value::Object(attrs)) => Ok(attrs.get(&attr_key).cloned().unwrap_or(Value::Undefined)),
        _ => Ok(Value::Undefined),
    }
}

fn cedar_tag(
    name: &'static str,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    get: bool,
) -> Result<Value> {
    ensure_args_count(span, name, params, args, 2)?;
    let values = args[0].as_array()?;
    if values.len() != 2 {
        bail!(invalid_value(&format!(
            "`{name}` expects exactly 1 tag key argument"
        )));
    }
    let entity = entity_key_from_value(name, &params[0], &values[0])?;
    let tag = expect_string_value(name, &params[0], &values[1])?;
    let entities = expect_object(name, &params[1], &args[1])?;
    let record = match entities.get(&entity) {
        Some(Value::Object(record)) => record,
        _ if !get => return Ok(Value::Bool(false)),
        _ => bail!(invalid_value(&format!(
            "`{name}`: entity {entity:?} does not exist"
        ))),
    };
    let value = match record.get(&Value::from("tags")) {
        Some(Value::Object(tags)) => tags.get(&Value::String(tag.clone())),
        _ => None,
    };
    if !get {
        return Ok(Value::Bool(value.is_some()));
    }
    value.cloned().ok_or_else(|| {
        invalid_value(&format!(
            "`{name}`: entity {entity:?} does not have tag `{tag}`"
        ))
    })
}

fn cedar_like(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.like";
    ensure_args_count(span, name, params, args, 2)?;

    let input = expect_string_value(name, &params[0], &args[0])?;
    let pattern = expect_string_value(name, &params[1], &args[1])?;

    Ok(Value::Bool(wildcard_match(
        input.as_ref(),
        pattern.as_ref(),
    )))
}

fn cedar_is(
    _ctx: &builtins::BuiltinContext,
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "cedar.is";
    ensure_args_count(span, name, params, args, 2)?;

    let entity = &args[0];
    let type_name = expect_string_value(name, &params[1], &args[1])?;

    let entity = entity_key_from_value(name, &params[0], entity)?;
    let Value::Entity(entity_type, _) = entity else {
        bail!("`cedar.is` expects entity");
    };
    Ok(Value::Bool(entity_type.as_ref() == type_name.as_ref()))
}

fn entity_key_from_value(name: &str, param: &Expr, value: &Value) -> Result<Value> {
    match value {
        Value::Entity(_, _) => Ok(value.clone()),
        _ => {
            let _ = param;
            bail!(invalid_value(&format!("`{name}` expects entity UID")))
        }
    }
}

fn expect_object<'a>(name: &str, param: &Expr, value: &'a Value) -> Result<&'a Object> {
    value.as_object().map_err(|_| {
        param
            .span()
            .error(format!("`{name}` expects object argument").as_str())
    })
}

fn expect_string_value(name: &str, param: &Expr, value: &Value) -> Result<Rc<str>> {
    let _ = param;
    value
        .as_string()
        .cloned()
        .map_err(|_| invalid_value(&format!("`{name}` expects string argument")))
}

fn bfs_entity_membership(
    entity: &Value,
    target: &Value,
    entities: &Object,
    _strict: bool,
    span: &Span,
) -> Result<bool> {
    let mut queue: VecDeque<Value> = VecDeque::new();
    let mut visited: BTreeSet<Value> = BTreeSet::new();

    queue.push_back(entity.clone());
    visited.insert(entity.clone());

    while let Some(current) = queue.pop_front() {
        enforce_limit()?;
        if &current == target {
            return Ok(true);
        }

        let Some(Value::Object(node)) = entities.get(&current) else {
            continue;
        };

        let parents_key = Value::from("parents");
        let Some(Value::Array(parents)) = node.get(&parents_key) else {
            continue;
        };

        for parent in parents.iter() {
            enforce_limit()?;
            let Value::Entity(_, _) = parent else {
                bail!(span.error("`cedar.in` expects parent entity UIDs"));
            };
            let parent_value = parent.clone();
            if visited.insert(parent_value.clone()) {
                queue.push_back(parent_value);
            }
        }
    }

    Ok(false)
}

fn cedar_in_impl(
    ctx: &builtins::BuiltinContext,
    span: &Span,
    entity: &Value,
    target: &Value,
    entities: &Object,
    strict: bool,
) -> Result<bool> {
    if entity == target {
        return Ok(true);
    }

    if let Some(cache) = ctx.cedar_cache.as_ref() {
        if let Some(hit) = cache.get_membership(entity, target) {
            return Ok(hit);
        }
    }

    let result = bfs_entity_membership(entity, target, entities, strict, span)?;

    if let Some(cache) = ctx.cedar_cache.as_ref() {
        cache.insert_membership(entity.clone(), target.clone(), result);
    }

    Ok(result)
}

fn wildcard_match(input: &str, pattern: &str) -> bool {
    let (mut i, mut p) = (0_usize, 0_usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0_usize;
    let input_bytes = input.as_bytes();
    let pattern_bytes = pattern.as_bytes();

    while i < input_bytes.len() {
        if pattern_bytes.get(p) == Some(&b'\\') {
            if pattern_bytes.get(p + 1) == input_bytes.get(i) {
                i += 1;
                p += 2;
                continue;
            }
        } else if p < pattern_bytes.len()
            && (pattern_bytes[p] == b'?' || pattern_bytes[p] == input_bytes[i])
        {
            i += 1;
            p += 1;
            continue;
        } else if p < pattern_bytes.len() && pattern_bytes[p] == b'*' {
            star_idx = Some(p);
            match_idx = i;
            p += 1;
            continue;
        }
        if let Some(star) = star_idx {
            p = star + 1;
            match_idx += 1;
            i = match_idx;
        } else {
            return false;
        }
    }

    while p < pattern_bytes.len() && pattern_bytes[p] == b'*' {
        p += 1;
    }

    p == pattern_bytes.len()
}
