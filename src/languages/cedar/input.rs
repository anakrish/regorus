// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Cedar JSON input adaptation. Bare records imply entities only in UID positions
//! or positions declared as entities by a schema.

mod schema;
pub(super) use schema::validate_name;
pub use schema::validation;
pub use schema::{
    RequestValidation, RequestValidationError, RequestValidationFailure, RequestValidationKind,
    Schema,
};

use crate::value::Object;
use crate::Value;
use alloc::vec::Vec;
use anyhow::{bail, Context as _, Result};

/// Adapt a Cedar request for the VM.
///
/// UIDs use `{"__entity":{"type":"Ns::User","id":"alice"}}` escapes, including
/// principal/action/resource and parents. Those UID positions also accept bare
/// `{type,id}` objects, without a schema. `entities` is an array of records with
/// `uid`, `attrs`, `parents`, and optional `tags` fields. Tags are a separate
/// string-keyed metadata map, not attributes. Native callers may instead supply an
/// object keyed by `Value::Entity`. Bare `{type,id}` attribute/context/tag values
/// remain records unless a schema declares an entity type at that position.
/// IP and decimal values use `{"__extn":{"fn":"ip","arg":"127.0.0.1"}}` and
/// `{"__extn":{"fn":"decimal","arg":"1.0"}}`. Datetime and duration use the
/// same explicit envelope with `fn` equal to `datetime` or `duration`.
/// Other extension constructors
/// and malformed escapes are rejected, not treated as records.
pub fn from_value(input: Value) -> Result<Value> {
    from_value_impl(input, None)
}

/// Adapt input using schema-declared entity attributes, tags and action context.
///
/// This performs input normalization, not policy or request validation. In
/// particular it does not check required/extra attributes, entity ancestry,
/// enumerated IDs, action applicability, or primitive/nominal attribute types.
/// Use [`Schema::validate_request`] separately on the normalized request.
pub fn from_value_with_schema(input: Value, schema: &Schema) -> Result<Value> {
    from_value_impl(input, Some(schema))
}

fn from_value_impl(input: Value, schema: Option<&Schema>) -> Result<Value> {
    crate::utils::depth::check_value(&input, crate::utils::depth::MAX_DEPTH)?;
    let mut fields = input.as_object()?.clone();
    for name in ["principal", "action", "resource"] {
        let value = fields
            .get_mut(&Value::from(name))
            .context("missing request UID")?;
        *value = adapt_uid(value)?;
    }
    for (name, value) in fields.iter_mut() {
        if name != &Value::from("entities") {
            *value = adapt(value)?;
        }
    }
    for name in ["principal", "action", "resource"] {
        require_entity(
            fields
                .get(&Value::from(name))
                .context("missing request UID")?,
        )?;
    }
    if let Some(schema) = schema {
        let action = fields
            .get(&Value::from("action"))
            .context("missing action")?;
        let context = fields
            .get(&Value::from("context"))
            .context("missing context")?;
        let context = schema.context(action, context)?;
        fields.insert(Value::from("context"), context);
    }
    let entities = fields
        .get(&Value::from("entities"))
        .context("missing entities")?;
    let mut store = Object::new();
    let mut insert = |uid: &Value, record: &Value| -> Result<()> {
        require_entity(uid)?;
        if let Some(schema) = schema {
            schema.check_entity(uid)?;
        }
        let mut record_fields = Object::new();
        for (key, value) in record.as_object()?.iter() {
            let value = if key == &Value::from("uid") {
                adapt_uid(value)?
            } else if key == &Value::from("parents") {
                value
                    .as_array()?
                    .iter()
                    .map(adapt_uid)
                    .collect::<Result<Vec<_>>>()?
                    .into()
            } else if let Some(schema) = schema {
                if key == &Value::from("attrs") {
                    schema.attributes(uid, value)?
                } else if key == &Value::from("tags") {
                    schema.tags(uid, value)?
                } else {
                    adapt(value)?
                }
            } else if key == &Value::from("tags") {
                // Tag names are arbitrary strings, even reserved JSON escape names.
                let mut tags = Object::new();
                for (tag_key, tag_value) in value.as_object()?.iter() {
                    tags.insert(tag_key.clone(), adapt(tag_value)?);
                }
                Value::from(tags)
            } else {
                adapt(value)?
            };
            record_fields.insert(key.clone(), value);
        }
        let adapted_record = Value::from(record_fields);
        validate_record(&adapted_record)?;
        if store.insert(uid.clone(), adapted_record).is_some() {
            bail!("duplicate Cedar entity UID");
        }
        Ok(())
    };
    match *entities {
        Value::Array(ref entities) => {
            for record in entities.iter() {
                let uid = record
                    .as_object()?
                    .get(&Value::from("uid"))
                    .context("missing entity uid")?;
                insert(&adapt_uid(uid)?, record)?;
            }
        }
        Value::Object(ref entities) => {
            for (uid, record) in entities.iter() {
                insert(uid, record)?;
            }
        }
        _ => bail!("Cedar entities must be an array or an entity-keyed object"),
    }
    fields.insert(Value::from("entities"), Value::from(store));
    Ok(Value::from(fields))
}

fn require_entity(value: &Value) -> Result<()> {
    if let Value::Entity(ref entity_type, _) = *value {
        schema::validate_name(entity_type, false)?;
    } else {
        bail!("expected Cedar entity UID");
    }
    Ok(())
}

fn adapt_uid(value: &Value) -> Result<Value> {
    let adapted = if let Value::Object(ref fields) = *value {
        if fields.contains_key(&Value::from("__entity")) {
            adapt(value)?
        } else {
            let mut envelope = Object::new();
            envelope.insert(Value::from("__entity"), value.clone());
            adapt(&Value::from(envelope))?
        }
    } else {
        value.clone()
    };
    require_entity(&adapted)?;
    Ok(adapted)
}

pub(crate) fn validate_entities(value: &Value) -> Result<()> {
    crate::utils::depth::check_value(value, crate::utils::depth::MAX_DEPTH)?;
    for (uid, record) in value.as_object()?.iter() {
        require_entity(uid)?;
        validate_record(record)?;
    }
    Ok(())
}

fn validate_record(value: &Value) -> Result<()> {
    let record = value.as_object()?;
    if let Some(parents) = record.get(&Value::from("parents")) {
        for parent in parents.as_array()?.iter() {
            require_entity(parent)?;
        }
    }
    if let Some(attrs) = record.get(&Value::from("attrs")) {
        attrs.as_object()?;
    }
    if let Some(tags) = record.get(&Value::from("tags")) {
        for (key, tag_value) in tags.as_object()?.iter() {
            key.as_string()?;
            validate_tag_value(tag_value)?;
        }
    }
    Ok(())
}

fn validate_tag_value(value: &Value) -> Result<()> {
    crate::utils::limits::enforce_memory_limit()?;
    match *value {
        Value::Bool(_) | Value::String(_) | Value::Entity(_, _) | Value::Extension(_) => Ok(()),
        Value::Number(ref number)
            if !matches!(*number, crate::number::Number::Float(_))
                && number.as_i64().is_some() => Ok(()),
        Value::Array(ref values) => values.iter().try_for_each(validate_tag_value),
        Value::Set(ref values) => values.iter().try_for_each(validate_tag_value),
        Value::Object(ref fields) => {
            for (key, field_value) in fields.iter() {
                if matches!(key.as_string()?.as_ref(), "__entity" | "__extn" | "__expr") {
                    bail!("reserved Cedar JSON escape in tag record");
                }
                validate_tag_value(field_value)?;
            }
            Ok(())
        }
        _ => bail!("expected a Cedar tag value (boolean, integer, string, set, record, entity or extension)"),
    }
}

fn adapt(value: &Value) -> Result<Value> {
    crate::utils::limits::enforce_memory_limit()?;
    match *value {
        Value::Object(ref fields) => {
            if fields.contains_key(&Value::from("__extn")) {
                if fields.len() != 1 {
                    bail!("extension escape must contain only '__extn'");
                }
                let extension = fields
                    .get(&Value::from("__extn"))
                    .context("missing extension escape")?
                    .as_object()?;
                if extension.len() != 2 {
                    bail!("extension escape must contain only 'fn' and 'arg'");
                }
                let function = extension
                    .get(&Value::from("fn"))
                    .context("missing extension fn")?
                    .as_string()?;
                let text = extension
                    .get(&Value::from("arg"))
                    .context("missing extension arg")?
                    .as_string()?;
                let typed = match function.as_ref() {
                    "ip" => crate::value::ExtensionValue::Ip(text.parse()?),
                    "decimal" => crate::value::ExtensionValue::Decimal(text.parse()?),
                    "datetime" => crate::value::ExtensionValue::Datetime(text.parse()?),
                    "duration" => crate::value::ExtensionValue::Duration(text.parse()?),
                    _ => bail!("unsupported Cedar input extension constructor `{function}`"),
                };
                return Ok(Value::Extension(crate::Rc::new(typed)));
            }
            if let Some(uid) = fields.get(&Value::from("__entity")) {
                if fields.len() != 1 {
                    bail!("entity escape must contain only '__entity'");
                }
                let uid = uid.as_object()?;
                if uid.len() != 2 {
                    bail!("entity UID must contain only 'type' and 'id'");
                }
                let entity_type = uid
                    .get(&Value::from("type"))
                    .context("missing entity type")?;
                let id = uid.get(&Value::from("id")).context("missing entity id")?;
                schema::validate_name(entity_type.as_string()?, false)?;
                return Ok(Value::Entity(
                    entity_type.as_string()?.clone(),
                    id.as_string()?.clone(),
                ));
            }
            let mut result = Object::new();
            for (key, field) in fields.iter() {
                result.insert(key.clone(), adapt(field)?);
            }
            Ok(Value::from(result))
        }
        Value::Array(ref values) => values
            .iter()
            .map(adapt)
            .collect::<Result<Vec<_>>>()
            .map(Value::from),
        Value::Set(ref values) => values
            .iter()
            .map(adapt)
            .collect::<Result<alloc::collections::BTreeSet<_>>>()
            .map(Value::from),
        _ => Ok(value.clone()),
    }
}
