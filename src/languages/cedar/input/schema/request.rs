// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{builtin, Schema, Type};
use crate::value::ExtensionValue;
use crate::Value;
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use thiserror::Error;

/// Semantic request errors, independent of parsing and execution failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestValidationKind {
    MissingUid,
    UndeclaredEntityType,
    UndeclaredAction,
    InapplicableType,
    MissingField,
    UnexpectedField,
    TypeMismatch,
}

/// A request error location is a sequence of field names / set element indices.
/// Keeping segments separate preserves arbitrary record keys without ambiguity.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind:?} at {location:?}: expected {expected}")]
pub struct RequestValidationError {
    pub location: Vec<String>,
    pub kind: RequestValidationKind,
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestValidation {
    pub errors: Vec<RequestValidationError>,
}

impl RequestValidation {
    pub const fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// These failures are never an `invalid request` result. In particular callers
/// must not match resource exhaustion against a negative validation expectation.
#[derive(Debug, Error)]
pub enum RequestValidationFailure {
    #[error("request validation resource/depth limit: {0}")]
    Resource(#[source] anyhow::Error),
    #[error("request validator requires a normalized input object")]
    Input,
    #[error("linked schema invariant: {0}")]
    Schema(#[source] anyhow::Error),
}

type Result<T> = core::result::Result<T, RequestValidationFailure>;

fn limit(depth: usize) -> Result<()> {
    super::check_depth(depth).map_err(RequestValidationFailure::Resource)
}

fn error(
    location: &[String],
    kind: RequestValidationKind,
    expected: impl Into<String>,
) -> RequestValidationError {
    RequestValidationError {
        location: location.to_vec(),
        kind,
        expected: expected.into(),
    }
}

fn uid(value: &Value) -> Option<(&str, &str)> {
    match *value {
        Value::Entity(ref ty, ref id) => Some((ty.as_ref(), id.as_ref())),
        _ => None,
    }
}

impl Schema {
    /// Validate a concrete, production-normalized request against this schema.
    ///
    /// Matches the pinned Cedar `Request::new(..., Some(schema))` checks:
    /// declared principal/resource types, a declared action, exact (not ancestor)
    /// applicability, and the action's own context type (not inherited).
    /// Empty applicability lists permit no concrete type. UIDs need not exist
    /// in an entity store. Enum ID membership and entity attributes/ancestry are
    /// entity-store conformance, not checks made by that upstream request API.
    ///
    /// Call `input::from_value_with_schema` first for JSON inputs; this method
    /// never guesses entities/extensions from strings or record shapes. Missing
    /// UIDs are invalid concrete requests, not partial-evaluation unknowns.
    pub fn validate_request(&self, input: &Value) -> Result<RequestValidation> {
        limit(0)?;
        crate::utils::depth::check_value(input, crate::utils::depth::MAX_DEPTH)
            .map_err(|error| RequestValidationFailure::Resource(error.into()))?;
        let fields = input
            .as_object()
            .map_err(|_| RequestValidationFailure::Input)?;
        let mut errors = Vec::new();
        let mut principal = None;
        let mut resource = None;
        for (key, slot) in [("principal", &mut principal), ("resource", &mut resource)] {
            let location = alloc::vec![key.into()];
            match fields.get(&Value::from(key)).map(uid) {
                Some(Some((ty, _))) => {
                    if self.entities.contains_key(ty) {
                        *slot = Some(ty);
                    } else {
                        errors.push(error(
                            &location,
                            RequestValidationKind::UndeclaredEntityType,
                            "declared entity type",
                        ));
                    }
                }
                None => errors.push(error(
                    &location,
                    RequestValidationKind::MissingUid,
                    "concrete entity UID",
                )),
                Some(None) => errors.push(error(
                    &location,
                    RequestValidationKind::TypeMismatch,
                    "concrete entity UID",
                )),
            }
        }
        let location = alloc::vec!["action".into()];
        match fields.get(&Value::from("action")).map(uid) {
            Some(Some((ty, id))) => match self.actions.get(&(ty.to_string(), id.to_string())) {
                Some(action) => {
                    for (key, actual, allowed) in [
                        ("principal", principal, &action.principals),
                        ("resource", resource, &action.resources),
                    ] {
                        if let Some(actual) = actual {
                            if !allowed
                                .iter()
                                .any(|allowed_type| allowed_type.name == actual)
                            {
                                errors.push(error(
                                    &alloc::vec![key.into()],
                                    RequestValidationKind::InapplicableType,
                                    format!("one of {allowed:?}"),
                                ));
                            }
                        }
                    }
                    let mut context_location = alloc::vec!["context".into()];
                    if let Some(context) = fields.get(&Value::from("context")) {
                        if let Some(error) =
                            self.validate_value(context, &action.context, &mut context_location, 0)?
                        {
                            errors.push(error);
                        }
                    } else {
                        errors.push(error(
                            &context_location,
                            RequestValidationKind::MissingField,
                            "context record",
                        ));
                    }
                }
                None => errors.push(error(
                    &location,
                    RequestValidationKind::UndeclaredAction,
                    "declared action UID",
                )),
            },
            None => errors.push(error(
                &location,
                RequestValidationKind::MissingUid,
                "concrete action UID",
            )),
            Some(None) => errors.push(error(
                &location,
                RequestValidationKind::TypeMismatch,
                "concrete action UID",
            )),
        }
        limit(0)?;
        Ok(RequestValidation { errors })
    }

    fn validate_value(
        &self,
        value: &Value,
        ty: &Type,
        location: &mut Vec<String>,
        depth: usize,
    ) -> Result<Option<RequestValidationError>> {
        limit(depth)?;
        let next = depth.saturating_add(1);
        let ty = self
            .resolve(ty, depth)
            .map_err(RequestValidationFailure::Schema)?;
        let matches = match *ty {
            Type::Ref(ref namespace, ref name) => {
                let resolved = self
                    .entity_name(namespace, name)
                    .map(|name| Type::Entity(name.clone()))
                    .or_else(|| builtin(name))
                    .ok_or_else(|| {
                        RequestValidationFailure::Schema(anyhow::anyhow!(
                            "unresolved type `{name}`"
                        ))
                    })?;
                return self.validate_value(value, &resolved, location, next);
            }
            Type::Bool => matches!(value, Value::Bool(_)),
            Type::Long => matches!(value, Value::Number(number)
                if !matches!(*number, crate::number::Number::Float(_)) && number.as_i64().is_some()),
            Type::String => matches!(value, Value::String(_)),
            Type::Entity(ref expected) => {
                matches!(value, Value::Entity(actual, _) if actual.as_ref() == expected)
            }
            Type::EntityRef(ref name) => {
                let expected = self
                    .entity_name(&name.namespace, &name.name)
                    .cloned()
                    .ok_or_else(|| {
                        RequestValidationFailure::Schema(anyhow::anyhow!("unresolved entity type"))
                    })?;
                matches!(value, Value::Entity(actual, _) if actual.as_ref() == expected.as_str())
            }
            Type::Extension(ref expected) => matches!(value, Value::Extension(actual) if matches!(
                (expected.as_str(), actual.as_ref()),
                ("ipaddr", ExtensionValue::Ip(_))
                | ("decimal", ExtensionValue::Decimal(_))
                | ("datetime", ExtensionValue::Datetime(_))
                | ("duration", ExtensionValue::Duration(_))
            )),
            Type::Set(ref element) => {
                let values: alloc::boxed::Box<dyn Iterator<Item = &Value> + '_> = match *value {
                    Value::Array(ref values) => alloc::boxed::Box::new(values.iter()),
                    Value::Set(ref values) => alloc::boxed::Box::new(values.iter()),
                    _ => {
                        return Ok(Some(error(
                            location,
                            RequestValidationKind::TypeMismatch,
                            "set",
                        )))
                    }
                };
                for (index, element_value) in values.enumerate() {
                    location.push(index.to_string());
                    let result = self.validate_value(element_value, element, location, next)?;
                    location.pop();
                    if result.is_some() {
                        return Ok(result);
                    }
                }
                true
            }
            Type::Record(ref expected) => {
                let Value::Object(ref fields) = *value else {
                    return Ok(Some(error(
                        location,
                        RequestValidationKind::TypeMismatch,
                        "record",
                    )));
                };
                for (key, field_value) in fields.iter() {
                    limit(next)?;
                    let key = key
                        .as_string()
                        .map_err(|_| RequestValidationFailure::Input)?;
                    location.push(key.to_string());
                    let result = match expected.get(key.as_ref()) {
                        Some(field) => {
                            self.validate_value(field_value, &field.ty, location, next)?
                        }
                        None => Some(error(
                            location,
                            RequestValidationKind::UnexpectedField,
                            "declared record field",
                        )),
                    };
                    location.pop();
                    if result.is_some() {
                        return Ok(result);
                    }
                }
                for (key, field) in expected {
                    limit(next)?;
                    if field.required && !fields.contains_key(&Value::from(key.clone())) {
                        location.push(key.clone());
                        let result = error(
                            location,
                            RequestValidationKind::MissingField,
                            format!("{:?}", field.ty),
                        );
                        location.pop();
                        return Ok(Some(result));
                    }
                }
                true
            }
        };
        Ok((!matches).then(|| {
            error(
                location,
                RequestValidationKind::TypeMismatch,
                format!("{ty:?}"),
            )
        }))
    }
}
