// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![allow(clippy::pattern_type_mismatch)]

use crate::ast::{Expr, Ref};
use crate::builtins;
use crate::builtins::utils::{enforce_limit, ensure_args_count, ensure_array, ensure_object};
use crate::lexer::Span;
use crate::Rc;
use crate::Value;
use crate::*;

use alloc::collections::{BTreeMap, BTreeSet};
use core::iter::Iterator;

use anyhow::{bail, Result};

pub fn register(m: &mut builtins::BuiltinsMap<&'static str, builtins::BuiltinFcn>) {
    m.insert("json.filter", (json_filter, 2));
    m.insert("json.remove", (json_remove, 2));
    m.insert("object.filter", (filter, 2));
    m.insert("object.get", (get, 3));
    m.insert("object.keys", (keys, 1));
    m.insert("object.remove", (remove, 2));
    m.insert("object.subset", (subset, 2));
    m.insert("object.union", (object_union, 2));
    m.insert("object.union_n", (object_union_n, 1));

    #[cfg(feature = "jsonschema")]
    {
        m.insert("json.match_schema", (json_match_schema, 2));
        m.insert("json.verify_schema", (json_verify_schema, 1));
    }

    #[cfg(feature = "jsonpatch")]
    {
        m.insert("json.patch", (json_patch, 2));
    }
}

fn json_filter_impl(v: &Value, filter: &Value, remaining: usize) -> Result<Value> {
    let filters = match filter {
        Value::Object(fields) if fields.len() == 1 && filter[&Value::Null] == Value::Null => {
            return Ok(v.clone())
        }
        Value::Object(fields) if !fields.is_empty() => fields,
        _ => return Ok(v.clone()),
    };

    let remaining = crate::utils::depth::descend(remaining)?;
    match v {
        Value::Array(_) => {
            let mut items = vec![];
            for (idx, filter) in filters.iter() {
                // The string index must be parseable as a number.
                // TODO: support integer indexes?
                if let Value::String(idx) = idx {
                    if let Ok(idx) = Value::from_json_str(idx) {
                        let item = json_filter_impl(&v[&idx], filter, remaining)?;
                        if item != Value::Undefined {
                            items.push(item);
                            // Guard array growth while filtering nested structures.
                            enforce_limit()?;
                        }
                    }
                }
            }
            Ok(Value::from_array(items))
        }

        Value::Set(s) => {
            let mut items = BTreeSet::new();
            for (item, filter) in filters.iter() {
                if s.contains(item) {
                    let item = json_filter_impl(item, filter, remaining)?;
                    if item != Value::Undefined {
                        items.insert(item);
                        // Guard set growth when preserving matched entries.
                        enforce_limit()?;
                    }
                }
            }
            Ok(Value::from_set(items))
        }

        Value::Object(_) => {
            let mut items = BTreeMap::new();
            for (key, filter) in filters.iter() {
                let item = json_filter_impl(&v[key], filter, remaining)?;
                if item != Value::Undefined {
                    items.insert(key.clone(), item);
                    // Guard map growth as filtered keys accumulate.
                    enforce_limit()?;
                }
            }

            Ok(Value::from_map(items))
        }

        _ => Ok(Value::Undefined),
    }
}

fn json_remove_impl(v: &Value, filter: &Value, remaining: usize) -> Result<Value> {
    let filters = match filter {
        Value::Object(fields) if !fields.is_empty() => fields,
        _ => return Ok(v.clone()),
    };

    if filter[&Value::Null] == Value::Null {
        return Ok(Value::Undefined);
    }

    let remaining = crate::utils::depth::descend(remaining)?;
    match v {
        Value::Array(a) => {
            let mut items = vec![];
            for (idx, item) in a.iter().enumerate() {
                let idx = Value::String(format!("{idx}").into());
                if let Some(f) = filters.get(&idx) {
                    let v = json_remove_impl(item, f, remaining)?;
                    if v != Value::Undefined {
                        items.push(v);
                        // Guard array size while removing JSON paths.
                        enforce_limit()?;
                    }
                } else {
                    // Retain the item.
                    items.push(item.clone());
                    // Guard array size while copying retained entries.
                    enforce_limit()?;
                }
            }
            Ok(Value::from_array(items))
        }

        Value::Set(s) => {
            let mut items = BTreeSet::new();
            for item in s.iter() {
                if let Some(f) = filters.get(item) {
                    let v = json_remove_impl(item, f, remaining)?;
                    if v != Value::Undefined {
                        items.insert(v);
                        // Guard set size during filtered retention.
                        enforce_limit()?;
                    }
                } else {
                    // Retain the item.
                    items.insert(item.clone());
                    // Guard set size when keeping unmatched entries.
                    enforce_limit()?;
                }
            }
            Ok(Value::from_set(items))
        }

        Value::Object(obj) => {
            let mut items = BTreeMap::new();
            for (key, value) in obj.iter() {
                if let Some(f) = filters.get(key) {
                    let v = json_remove_impl(value, f, remaining)?;
                    if v != Value::Undefined {
                        items.insert(key.clone(), v);
                        // Guard map size as filtered properties accumulate.
                        enforce_limit()?;
                    }
                } else {
                    items.insert(key.clone(), value.clone());
                    // Guard map size while copying retained properties.
                    enforce_limit()?;
                }
            }
            Ok(Value::from_map(items))
        }

        _ => Ok(Value::Undefined),
    }
}

fn merge_filters(
    name: &str,
    param: &Expr,
    itr: &mut dyn Iterator<Item = &Value>,
    mut filters: Value,
) -> Result<Value> {
    loop {
        match itr.next() {
            Some(Value::String(s)) => {
                let mut fc = filters;
                let mut f = &mut fc;
                for p in s.split('/') {
                    let vref = f.make_or_get_value_mut(&[p])?;
                    if *vref == Value::Undefined {
                        *vref = Value::new_object();
                    }
                    f = vref;
                    // Guard recursive filter construction as path objects materialize.
                    enforce_limit()?;
                }
                if let Ok(f) = f.as_object_mut() {
                    f.insert(Value::Null, Value::Null);
                    // Guard filter map growth when marking terminal entries.
                    enforce_limit()?;
                };
                filters = fc;
            }
            Some(Value::Array(a)) => {
                let mut fc = filters;
                let mut f = &mut fc;
                for p in a.iter() {
                    let vref = match f {
                        Value::Object(obj) => {
                            let obj = Rc::make_mut(obj);
                            let entry = obj.get_or_insert_with(p.clone(), Value::new_object);
                            // Guard filter map growth when creating nested objects.
                            enforce_limit()?;
                            entry
                        }
                        _ => break,
                    };
                    f = vref;
                    // Guard recursive descent as additional path components attach.
                    enforce_limit()?;
                }
                if let Ok(f) = f.as_object_mut() {
                    f.insert(Value::Null, Value::Null);
                    // Guard filter map growth when sealing terminal markers.
                    enforce_limit()?;
                };
                filters = fc;
            }
            Some(_) => {
                let span = param.span();
                bail!(span.error(
		    format!("`{name}` requires path to be '/' separated string or array of path components.").as_str()));
            }
            None => break,
        }
    }

    Ok(filters)
}

fn json_filter(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "json.filter";
    ensure_args_count(span, name, params, args, 2)?;
    ensure_object(name, &params[0], args[0].clone())?;

    let filters = match &args[1] {
        Value::Array(a) => merge_filters(name, &params[1], &mut a.iter(), Value::new_object())?,
        Value::Set(s) => merge_filters(name, &params[1], &mut s.iter(), Value::new_object())?,
        _ => bail!(span.error(format!("`{name}` requires set/array argument").as_str())),
    };

    if let Ok(v) = filters.as_object() {
        if v.is_empty() {
            return Ok(Value::new_object());
        }
    }

    json_filter_impl(&args[0], &filters, crate::utils::depth::MAX_DEPTH)
}

fn json_remove(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "json.remove";
    ensure_args_count(span, name, params, args, 2)?;
    ensure_object(name, &params[0], args[0].clone())?;

    let filters = match &args[1] {
        Value::Array(a) => merge_filters(name, &params[1], &mut a.iter(), Value::new_object())?,
        Value::Set(s) => merge_filters(name, &params[1], &mut s.iter(), Value::new_object())?,
        _ => bail!(span.error(format!("`{name}` requires set/array argument").as_str())),
    };

    json_remove_impl(&args[0], &filters, crate::utils::depth::MAX_DEPTH)
}

fn filter(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.filter";
    ensure_args_count(span, name, params, args, 2)?;
    let mut obj = ensure_object(name, &params[0], args[0].clone())?;
    let obj_ref = Rc::make_mut(&mut obj);
    match &args[1] {
        Value::Array(a) => {
            let keys: BTreeSet<&Value> = a.iter().collect();
            obj_ref.retain(|k, _| keys.contains(k))
        }
        Value::Set(s) => obj_ref.retain(|k, _| s.contains(k)),
        Value::Object(o) => obj_ref.retain(|k, _| o.contains_key(k)),
        _ => bail!(span.error(format!("`{name}` requires array/object/set argument").as_str())),
    };

    Ok(Value::Object(obj))
}

fn get(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.get";
    ensure_args_count(span, name, params, args, 3)?;
    let obj = ensure_object(name, &params[0], args[0].clone())?;
    let default = &args[2];

    Ok(match &args[1] {
        Value::Array(keys) => {
            let mut v = &args[0];
            for a in keys.iter() {
                v = &v[a];
                if v == &Value::Undefined {
                    v = default;
                    break;
                }
            }
            v.clone()
        }
        key => match obj.get(key) {
            Some(v) => v.clone(),
            _ => default.clone(),
        },
    })
}

fn keys(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.keys";
    ensure_args_count(span, name, params, args, 1)?;
    let obj = ensure_object(name, &params[0], args[0].clone())?;
    Ok(Value::from_set(obj.keys().cloned().collect()))
}

fn remove(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.remove";
    ensure_args_count(span, name, params, args, 2)?;
    let mut obj = ensure_object(name, &params[0], args[0].clone())?;
    let obj_ref = Rc::make_mut(&mut obj);
    match &args[1] {
        Value::Array(a) => {
            let keys: BTreeSet<&Value> = a.iter().collect();
            obj_ref.retain(|k, _| !keys.contains(k))
        }
        Value::Set(s) => obj_ref.retain(|k, _| !s.contains(k)),
        Value::Object(o) => obj_ref.retain(|k, _| !o.contains_key(k)),
        _ => bail!(span.error(format!("`{name}` requires array/object/set argument").as_str())),
    };

    Ok(Value::Object(obj))
}

fn is_subset(sup: &Value, sub: &Value) -> Result<bool> {
    let mut pending = vec![(sup, sub)];
    while let Some((sup, sub)) = pending.pop() {
        enforce_limit()?;
        let matches = match (sup, sub) {
            (Value::Object(sup), Value::Object(sub)) => {
                for (key, value) in sub.iter() {
                    match sup.get(key) {
                        Some(parent) => {
                            pending.push((parent, value));
                            enforce_limit()?;
                        }
                        None => return Ok(false),
                    }
                }
                true
            }
            (Value::Set(sup), Value::Set(sub)) => sub.is_subset(sup),
            (Value::Array(sup), Value::Array(sub)) => {
                sub.is_empty()
                    || sup
                        .as_slice()
                        .windows(sub.len())
                        .any(|w| w == sub.as_slice())
            }
            (Value::Array(sup), Value::Set(sub)) => sub.iter().all(|value| sup.contains(value)),
            (sup, sub) => sup == sub,
        };
        if !matches {
            return Ok(false);
        }
    }
    Ok(true)
}

fn subset(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.subset";
    ensure_args_count(span, name, params, args, 2)?;

    Ok(Value::Bool(is_subset(&args[0], &args[1])?))
}

fn union(obj1: &Value, obj2: &Value) -> Result<Value> {
    union_impl(obj1, obj2, crate::utils::depth::MAX_DEPTH)
}

fn union_impl(obj1: &Value, obj2: &Value, remaining: usize) -> Result<Value> {
    match (obj1, obj2) {
        (Value::Object(m1), Value::Object(m2)) => {
            let remaining = crate::utils::depth::descend(remaining)?;
            let mut u = obj1.clone();
            let um = u.as_object_mut()?;

            for (key2, value2) in m2.iter() {
                let vm = match m1.get(key2) {
                    Some(value1) => union_impl(value1, value2, remaining)?,
                    _ => value2.clone(),
                };
                um.insert(key2.clone(), vm);
                enforce_limit()?;
            }
            Ok(u)
        }
        _ => Ok(obj2.clone()),
    }
}

fn object_union(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "object.union";
    ensure_args_count(span, name, params, args, 2)?;

    let _ = ensure_object(name, &params[0], args[0].clone())?;
    let _ = ensure_object(name, &params[1], args[1].clone())?;

    let result = union(&args[0], &args[1])?;
    Ok(result)
}

fn object_union_n(
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    strict: bool,
) -> Result<Value> {
    let name = "object.union_n";
    ensure_args_count(span, name, params, args, 1)?;

    let arr = ensure_array(name, &params[0], args[0].clone())?;

    let mut u = Value::new_object();
    for (idx, a) in arr.iter().enumerate() {
        if a.as_object().is_err() {
            if strict {
                bail!(params[0]
                    .span()
                    .error(&format!("item at index {idx} is not an object")));
            }
            return Ok(Value::Undefined);
        }
        u = union(&u, a)?;
    }

    Ok(u)
}

#[cfg(feature = "jsonschema")]
fn to_schema_json(arg: &Value) -> Result<serde_json::Value> {
    crate::utils::depth::check_value(arg, crate::utils::depth::MAX_DEPTH)
        .map_err(crate::utils::depth::DepthCheckError::into_anyhow)?;
    let json = arg.json_string(false)?;
    crate::utils::json::from_str(&json, crate::utils::depth::MAX_DEPTH)
        .map_err(crate::utils::json::JsonError::into_anyhow)
}

// Mirrors OPA's loader: strings hold raw JSON; only objects and arrays are
// converted. The error texts are OPA's.
#[cfg(feature = "jsonschema")]
fn load_schema_json(arg: &Value) -> Result<serde_json::Value> {
    match arg {
        Value::String(json) => crate::utils::json::from_str(json, crate::utils::depth::MAX_DEPTH)
            .map_err(|error| {
                let error = error.into_anyhow();
                if crate::interpreter::is_evaluation_limit_error(&error) {
                    error
                } else {
                    anyhow::anyhow!("invalid JSON string")
                }
            }),
        Value::Object(_) | Value::Array(_) => to_schema_json(arg),
        _ => bail!("wrong type, expected string or object"),
    }
}

#[cfg(feature = "jsonschema")]
fn compile_json_schema(schema: &Value) -> Result<jsonschema::Validator> {
    let schema = load_schema_json(schema)?;
    if !matches!(
        schema,
        serde_json::Value::Object(_) | serde_json::Value::Bool(_)
    ) {
        bail!("schema is invalid");
    }
    // OPA's gojsonschema implements drafts 4 to 7 and always asserts formats.
    let mut options = jsonschema::options().should_validate_formats(true);
    if !matches!(&schema, serde_json::Value::Object(o) if o.contains_key("$schema")) {
        options = options.with_draft(jsonschema::Draft::Draft7);
    }
    options.build(&schema).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(feature = "jsonschema")]
fn json_verify_schema(
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "json.verify_schema";
    ensure_args_count(span, name, params, args, 1)?;

    Ok(Value::from_array(
        match compile_json_schema(&args[0]) {
            Ok(_) => [Value::Bool(true), Value::Null],
            Err(e) if crate::interpreter::is_evaluation_limit_error(&e) => return Err(e),
            Err(e) => [Value::Bool(false), Value::from(format!("jsonschema: {e}"))],
        }
        .to_vec(),
    ))
}

#[cfg(feature = "jsonschema")]
fn json_match_schema(
    span: &Span,
    params: &[Ref<Expr>],
    args: &[Value],
    _strict: bool,
) -> Result<Value> {
    let name = "json.match_schema";
    ensure_args_count(span, name, params, args, 2)?;

    let span_error = |param: &Ref<Expr>, error: anyhow::Error| {
        if crate::interpreter::is_evaluation_limit_error(&error) {
            error
        } else {
            param.span().error(&format!("{name}: {error}"))
        }
    };
    let document = load_schema_json(&args[0]).map_err(|e| span_error(&params[0], e))?;
    let schema = compile_json_schema(&args[1]).map_err(|e| span_error(&params[1], e))?;

    let found: Vec<_> = schema.iter_errors(&document).collect();
    // gojsonschema stops checking a value against a subschema once its type
    // mismatches, so drop what that subschema reports at or below the value.
    let mut mismatches: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for error in &found {
        if matches!(
            error.kind(),
            jsonschema::error::ValidationErrorKind::Type { .. }
        ) {
            enforce_limit()?;
            let parent = error
                .schema_path()
                .as_str()
                .rsplit_once('/')
                .map_or("", |(parent, _)| parent);
            mismatches
                .entry(error.instance_path().as_str())
                .or_default()
                .push(parent);
        }
    }
    let mut errors = vec![];
    for error in &found {
        enforce_limit()?;
        let shadowed = !mismatches.is_empty()
            && !matches!(
                error.kind(),
                jsonschema::error::ValidationErrorKind::Type { .. }
            )
            && pointer_ancestors(error.instance_path().as_str()).any(|instance| {
                mismatches.get(instance).is_some_and(|parents| {
                    parents
                        .iter()
                        .any(|parent| pointer_within(error.schema_path().as_str(), parent))
                })
            });
        if !shadowed {
            schema_errors(error, &mut errors)?;
        }
    }
    Ok(Value::from_array(
        [Value::Bool(found.is_empty()), Value::from_array(errors)].to_vec(),
    ))
}

// Renders a validation error the way OPA's gojsonschema does. Combinators and
// keywords without a gojsonschema counterpart may differ in wording and count.
#[cfg(feature = "jsonschema")]
fn schema_errors(error: &jsonschema::ValidationError<'_>, out: &mut Vec<Value>) -> Result<()> {
    use jsonschema::error::{TypeKind, ValidationErrorKind as Kind};

    let mut field = String::new();
    for segment in error.instance_path().segments() {
        if !field.is_empty() {
            field.push('.');
        }
        field.push_str(&segment.to_string());
    }
    if field.is_empty() {
        field.push_str("(Root)");
    }

    let mut push = |ty: &str, desc: String| {
        let mut obj = BTreeMap::new();
        obj.insert(
            Value::from("error"),
            Value::from(format!("{field}: {desc}")),
        );
        obj.insert(Value::from("type"), Value::from(ty));
        obj.insert(Value::from("field"), Value::from(field.as_str()));
        obj.insert(Value::from("desc"), Value::from(desc));
        out.push(Value::from_map(obj));
    };

    let instance: &serde_json::Value = error.instance();
    match error.kind() {
        Kind::AdditionalItems { .. } => push(
            "array_no_additional_items",
            "No additional items allowed on array".into(),
        ),
        Kind::AdditionalProperties { unexpected } => {
            for property in unexpected {
                push(
                    "additional_property_not_allowed",
                    format!("Additional property {property} is not allowed"),
                );
            }
        }
        Kind::AnyOf { .. } => push(
            "number_any_of",
            "Must validate at least one schema (anyOf)".into(),
        ),
        Kind::Constant { expected_value } => {
            let allowed = go_json(expected_value)?;
            push("const", format!("{field} does not match: {allowed}"));
        }
        Kind::Contains => push("contains", "At least one of the items must match".into()),
        Kind::Enum { options } => {
            let mut allowed = vec![];
            if let serde_json::Value::Array(options) = options.as_ref() {
                for option in options {
                    allowed.push(go_json(option)?);
                }
            }
            let allowed = allowed.join(", ");
            push(
                "enum",
                format!("{field} must be one of the following: {allowed}"),
            );
        }
        Kind::ExclusiveMaximum { limit } => push("number_lt", format!("Must be less than {limit}")),
        Kind::ExclusiveMinimum { limit } => {
            push("number_gt", format!("Must be greater than {limit}"))
        }
        Kind::FalseSchema => push("false", "False always fails validation".into()),
        Kind::Format { format } => push("format", format!("Does not match format '{format}'")),
        Kind::MaxItems { limit } => push(
            "array_max_items",
            format!("Array must have at most {limit} items"),
        ),
        Kind::Maximum { limit } => push(
            "number_lte",
            format!("Must be less than or equal to {limit}"),
        ),
        Kind::MaxLength { limit } => push(
            "string_lte",
            format!("String length must be less than or equal to {limit}"),
        ),
        Kind::MaxProperties { limit } => push(
            "array_max_properties",
            format!("Must have at most {limit} properties"),
        ),
        Kind::MinItems { limit } => push(
            "array_min_items",
            format!("Array must have at least {limit} items"),
        ),
        Kind::Minimum { limit } => push(
            "number_gte",
            format!("Must be greater than or equal to {limit}"),
        ),
        Kind::MinLength { limit } => push(
            "string_gte",
            format!("String length must be greater than or equal to {limit}"),
        ),
        Kind::MinProperties { limit } => push(
            "array_min_properties",
            format!("Must have at least {limit} properties"),
        ),
        Kind::MultipleOf { multiple_of } => push(
            "multiple_of",
            format!("Must be a multiple of {multiple_of}"),
        ),
        Kind::Not { .. } => push("number_not", "Must not validate the schema (not)".into()),
        Kind::OneOfMultipleValid { .. } | Kind::OneOfNotValid { .. } => push(
            "number_one_of",
            "Must validate one and only one schema (oneOf)".into(),
        ),
        Kind::Pattern { pattern } => push("pattern", format!("Does not match pattern '{pattern}'")),
        Kind::PropertyNames { error } => {
            let property = match error.instance().as_ref() {
                serde_json::Value::String(property) => property.clone(),
                other => other.to_string(),
            };
            push(
                "invalid_property_name",
                format!("Property name of \"{property}\" does not match"),
            )
        }
        Kind::Required { property } => {
            let property = match property {
                serde_json::Value::String(property) => property.clone(),
                other => other.to_string(),
            };
            push("required", format!("{property} is required"))
        }
        Kind::Type { kind } => {
            let expected = match kind {
                TypeKind::Single(ty) => ty.to_string(),
                TypeKind::Multiple(types) => {
                    let types: Vec<String> = types.iter().map(|ty| ty.to_string()).collect();
                    format!("[{}]", types.join(","))
                }
            };
            let given = match instance {
                serde_json::Value::Null => "null",
                serde_json::Value::Bool(_) => "boolean",
                serde_json::Value::Number(n)
                    if n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0) =>
                {
                    "integer"
                }
                serde_json::Value::Number(_) => "number",
                serde_json::Value::String(_) => "string",
                serde_json::Value::Array(_) => "array",
                serde_json::Value::Object(_) => "object",
            };
            push(
                "invalid_type",
                format!("Invalid type. Expected: {expected}, given: {given}"),
            )
        }
        Kind::UniqueItems => {
            let mut reported = false;
            if let serde_json::Value::Array(items) = instance {
                let mut seen: BTreeMap<String, usize> = BTreeMap::new();
                for (j, item) in items.iter().enumerate() {
                    enforce_limit()?;
                    let mut key = String::new();
                    unique_key(item, &mut key)?;
                    if let Some(i) = seen.insert(key, j) {
                        push("unique", format!("array items[{i},{j}] must be unique"));
                        reported = true;
                    }
                }
            }
            if !reported {
                push("unique", "array items must be unique".into());
            }
        }
        kind => push(kind.keyword(), error.to_string()),
    }
    Ok(())
}

// gojsonschema compares items by their JSON after a float64 round trip.
#[cfg(feature = "jsonschema")]
fn unique_key(value: &serde_json::Value, out: &mut String) -> Result<()> {
    use core::fmt::Write as _;
    match value {
        serde_json::Value::Null => out.push('n'),
        serde_json::Value::Bool(b) => out.push(if *b { 't' } else { 'f' }),
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(f) => write!(out, "#{:x}", f.to_bits())?,
            None => write!(out, "#{n}")?,
        },
        serde_json::Value::String(s) => out.push_str(&serde_json::to_string(s)?),
        serde_json::Value::Array(items) => {
            out.push('[');
            for item in items {
                enforce_limit()?;
                unique_key(item, out)?;
                out.push(',');
            }
            out.push(']');
        }
        serde_json::Value::Object(fields) => {
            let mut fields: Vec<_> = fields.iter().collect();
            fields.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (name, field) in fields {
                enforce_limit()?;
                out.push_str(&serde_json::to_string(name)?);
                out.push(':');
                unique_key(field, out)?;
                out.push(',');
            }
            out.push('}');
        }
    }
    Ok(())
}

// The pointer itself, then each of its parents up to the root.
#[cfg(feature = "jsonschema")]
fn pointer_ancestors(pointer: &str) -> impl Iterator<Item = &str> {
    core::iter::successors(Some(pointer), |p| {
        (!p.is_empty()).then(|| p.rsplit_once('/').map_or("", |(parent, _)| parent))
    })
}

#[cfg(feature = "jsonschema")]
fn pointer_within(pointer: &str, prefix: &str) -> bool {
    pointer
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// Go's encoding/json output: compact, with HTML-sensitive characters escaped.
#[cfg(feature = "jsonschema")]
fn go_json(value: &serde_json::Value) -> Result<String> {
    Ok(serde_json::to_string(value)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026"))
}

// Note: matching OPA's own `builtinJSONPatch`, any failure while applying the
// patch (bad path, missing attribute, failed `test`, ...) yields Undefined
// rather than a hard error -- this builtin never errors on a malformed patch,
// regardless of the `strict-builtin-errors` setting.
#[cfg(feature = "jsonpatch")]
fn json_patch(span: &Span, params: &[Ref<Expr>], args: &[Value], _strict: bool) -> Result<Value> {
    let name = "json.patch";
    ensure_args_count(span, name, params, args, 2)?;
    ensure_array(name, &params[1], args[1].clone())?;

    let ops = args[1].as_array()?;

    let patched = super::json_patch::apply(&args[0], ops.as_slice());
    match patched {
        Ok(patched) => Ok(patched),
        // Resource-limit errors must propagate rather than look like an
        // invalid patch, so callers cannot bypass configured limits.
        Err(err) if crate::interpreter::is_evaluation_limit_error(&err) => Err(err),
        Err(_) => Ok(Value::Undefined),
    }
}
