// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Linked schema types for normalization and request/static policy validation.
//! Uses the policy lexer so names, comments and string escapes share Cedar syntax.

use super::{adapt, adapt_uid, Object, Value};
use crate::lexer::{decode_cedar_string, Lexer, Token, TokenKind};
use crate::Source;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use anyhow::{bail, Context as _, Result};
use core::num::NonZeroU32;

mod request;
pub mod validation;
pub use request::{
    RequestValidation, RequestValidationError, RequestValidationFailure, RequestValidationKind,
};

#[derive(Clone, Debug)]
enum Type {
    Bool,
    Long,
    String,
    Entity(String),
    EntityRef(Name),
    Extension(String),
    Set(Box<Self>),
    Record(BTreeMap<String, Field>),
    Ref(String, String),
}

#[derive(Clone, Debug)]
struct Field {
    ty: Type,
    required: bool,
}

#[derive(Clone, Debug)]
struct Name {
    namespace: String,
    name: String,
}

#[derive(Clone, Debug)]
struct Entity {
    shape: Type,
    tags: Option<Type>,
    parents: Vec<Name>,
    enum_ids: Option<BTreeSet<String>>,
}

#[derive(Clone, Debug)]
struct Action {
    context: Type,
    principals: Vec<Name>,
    resources: Vec<Name>,
    parents: Vec<ActionParent>,
}

#[derive(Clone, Debug)]
struct ActionParent {
    ty: Name,
    id: String,
}

/// The entity shapes, common types and action contexts needed to interpret JSON.
///
/// Supports Cedar schema definitions (including annotations, namespaces,
/// enumerated entity declarations and common types), and their JSON form.
/// Local and cross-namespace references are linked before use. `external`
/// declarations are not supported. Request and strict static policy validation
/// are explicit APIs; this is not full entity-store conformance.
#[derive(Clone, Debug, Default)]
pub struct Schema {
    entities: BTreeMap<String, Entity>,
    aliases: BTreeMap<String, Type>,
    actions: BTreeMap<(String, String), Action>,
}

pub fn validate_name(name: &str, reserved: bool) -> Result<()> {
    if name.is_empty()
        || name.split("::").any(|part| {
            let mut chars = part.chars();
            !chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
                || (!reserved && part == "__cedar")
        })
    {
        bail!("invalid normalized Cedar type name `{name}`");
    }
    Ok(())
}

fn qualify(namespace: &str, name: &str) -> String {
    if namespace.is_empty() || name.contains("::") {
        name.to_string()
    } else {
        format!("{namespace}::{name}")
    }
}

fn insert<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<()> {
    if map.insert(key, value).is_some() {
        bail!("duplicate schema declaration");
    }
    Ok(())
}

fn check_fields(fields: &Object, allowed: &[&str]) -> Result<()> {
    for key in fields.keys() {
        if !allowed.contains(&key.as_string()?.as_ref()) {
            bail!("unsupported schema field {key}");
        }
        if let Some(annotations) = fields.get(&Value::from("annotations")) {
            for (annotation_key, value) in annotations.as_object()?.iter() {
                annotation_key.as_string()?;
                if !matches!(value, Value::Null | Value::String(_)) {
                    bail!("schema annotation must be a string or null");
                }
            }
        }
    }
    Ok(())
}

impl Schema {
    /// Parse the human-readable Cedar schema format.
    pub fn from_cedar_str(text: &str) -> Result<Self> {
        let source = Source::from_contents("<input-schema>".into(), text.into())?;
        let mut parser = SchemaParser::new(&source)?;
        let mut schema = Self::default();
        parser.declarations(&mut schema, "", 0)?;
        schema.link()?;
        schema.check()?;
        Ok(schema)
    }

    /// Parse a Cedar JSON schema (not JSON Schema).
    pub fn from_json_str(text: &str) -> Result<Self> {
        let source = Source::from_contents("<input-schema>".into(), text.into())?;
        super::super::json::check_structure(&source)?;
        let value = Value::from_json_str(text)?;
        crate::utils::depth::check_value(&value, crate::utils::depth::MAX_DEPTH)?;
        let mut schema = Self::default();
        for (namespace, fragment) in value.as_object()?.iter() {
            let namespace = namespace.as_string()?;
            if !namespace.is_empty() {
                validate_name(namespace, false)?;
            }
            let fragment = fragment.as_object()?;
            check_fields(
                fragment,
                &["entityTypes", "commonTypes", "actions", "annotations"],
            )?;
            if let Some(aliases) = fragment.get(&Value::from("commonTypes")) {
                for (name, ty) in aliases.as_object()?.iter() {
                    let name = name.as_string()?;
                    validate_name(name, false)?;
                    if name.contains("::") {
                        bail!("schema declaration name must be unqualified");
                    }
                    insert(
                        &mut schema.aliases,
                        qualify(namespace, name),
                        json_type(ty, namespace)?,
                    )?;
                }
            }
            if let Some(entities) = fragment.get(&Value::from("entityTypes")) {
                for (name, entity) in entities.as_object()?.iter() {
                    let name = name.as_string()?;
                    validate_name(name, false)?;
                    if name.contains("::") {
                        bail!("schema declaration name must be unqualified");
                    }
                    let entity = entity.as_object()?;
                    check_fields(
                        entity,
                        &["shape", "tags", "memberOfTypes", "enum", "annotations"],
                    )?;
                    let shape = entity
                        .get(&Value::from("shape"))
                        .map(|v| json_type(v, namespace))
                        .transpose()?
                        .unwrap_or_else(|| Type::Record(BTreeMap::new()));
                    let tags = entity
                        .get(&Value::from("tags"))
                        .map(|v| json_type(v, namespace))
                        .transpose()?;
                    insert(
                        &mut schema.entities,
                        qualify(namespace, name),
                        Entity {
                            shape,
                            tags,
                            parents: json_names(
                                entity.get(&Value::from("memberOfTypes")),
                                namespace,
                            )?,
                            enum_ids: entity
                                .get(&Value::from("enum"))
                                .map(json_enum)
                                .transpose()?,
                        },
                    )?;
                }
            }
            if let Some(actions) = fragment.get(&Value::from("actions")) {
                for (id, action) in actions.as_object()?.iter() {
                    let definition = action.as_object()?;
                    check_fields(
                        definition,
                        &["appliesTo", "memberOf", "attributes", "annotations"],
                    )?;
                    if definition.contains_key(&Value::from("attributes")) {
                        bail!("schema action attributes are unsupported");
                    }
                    let applies = definition.get(&Value::from("appliesTo"));
                    let mut principals = Vec::new();
                    let mut resources = Vec::new();
                    let context = match applies {
                        Some(applies) => {
                            let applies = applies.as_object()?;
                            check_fields(applies, &["principalTypes", "resourceTypes", "context"])?;
                            for required in ["principalTypes", "resourceTypes"] {
                                if !applies.contains_key(&Value::from(required)) {
                                    bail!("missing appliesTo field `{required}`");
                                }
                            }
                            principals =
                                json_names(applies.get(&Value::from("principalTypes")), namespace)?;
                            resources =
                                json_names(applies.get(&Value::from("resourceTypes")), namespace)?;
                            applies
                                .get(&Value::from("context"))
                                .map(|v| json_type(v, namespace))
                                .transpose()?
                        }
                        None => None,
                    }
                    .unwrap_or_else(|| Type::Record(BTreeMap::new()));
                    insert(
                        &mut schema.actions,
                        (qualify(namespace, "Action"), id.as_string()?.to_string()),
                        Action {
                            context,
                            principals,
                            resources,
                            parents: json_action_parents(
                                definition.get(&Value::from("memberOf")),
                                namespace,
                            )?,
                        },
                    )?;
                }
            }
        }
        schema.link()?;
        schema.check()?;
        Ok(schema)
    }

    fn link(&mut self) -> Result<()> {
        let names = self.entities.keys().cloned().collect::<BTreeSet<_>>();
        let actions = self.actions.keys().cloned().collect::<BTreeSet<_>>();
        let link = |name: &mut Name| -> Result<()> {
            check_depth(0)?;
            let local = qualify(&name.namespace, &name.name);
            name.name = if names.contains(&local) {
                local
            } else {
                name.name.clone()
            };
            name.namespace.clear();
            Ok(())
        };
        for entity in self.entities.values_mut() {
            for name in &mut entity.parents {
                link(name)?;
            }
        }
        for action in self.actions.values_mut() {
            for name in action.principals.iter_mut().chain(&mut action.resources) {
                link(name)?;
            }
            for parent in &mut action.parents {
                check_depth(0)?;
                let local = (
                    qualify(&parent.ty.namespace, &parent.ty.name),
                    parent.id.clone(),
                );
                if actions.contains(&local) {
                    parent.ty.name = local.0;
                }
                parent.ty.namespace.clear();
            }
        }
        Ok(())
    }

    fn resolve<'a>(&'a self, ty: &'a Type, depth: usize) -> Result<&'a Type> {
        check_depth(depth)?;
        if let Type::Ref(ref namespace, ref name) = *ty {
            let local = qualify(namespace, name);
            if let Some(alias) = self.aliases.get(&local).or_else(|| self.aliases.get(name)) {
                return self.resolve(alias, depth.saturating_add(1));
            }
        }
        Ok(ty)
    }

    fn check_type(&self, ty: &Type, depth: usize) -> Result<()> {
        check_depth(depth)?;
        let next = depth.saturating_add(1);
        match *self.resolve(ty, depth)? {
            Type::Ref(ref namespace, ref name) => {
                if self.entity_name(namespace, name).is_none() && builtin(name).is_none() {
                    bail!("undeclared schema type `{name}` in namespace `{namespace}`");
                }
            }
            Type::Entity(ref name) if !self.entities.contains_key(name) => {
                bail!("undeclared schema entity type `{name}`");
            }
            Type::EntityRef(ref name) => {
                if self.entity_name(&name.namespace, &name.name).is_none() {
                    bail!("undeclared schema entity type `{}`", name.name);
                }
            }
            Type::Set(ref element) => self.check_type(element, next)?,
            Type::Record(ref fields) => {
                for field in fields.values() {
                    self.check_type(&field.ty, next)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn check(&self) -> Result<()> {
        let names = self
            .entities
            .keys()
            .chain(self.aliases.keys())
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        for name in &names {
            check_depth(0)?;
            validate_name(name, false)?;
            if let Some((_, short)) = name.rsplit_once("::") {
                if names.contains(short) {
                    bail!("schema definition shadows empty-namespace type `{short}`");
                }
            }
        }
        let root_actions = self
            .actions
            .keys()
            .filter(|uid| uid.0 == "Action")
            .map(|uid| uid.1.as_str())
            .collect::<BTreeSet<_>>();
        for uid in self.actions.keys() {
            check_depth(0)?;
            if uid.0 != "Action" && root_actions.contains(uid.1.as_str()) {
                bail!("schema action shadows empty-namespace action `{}`", uid.1);
            }
        }
        for ty in self.aliases.values() {
            self.check_type(ty, 0)?;
        }
        for (name, entity) in &self.entities {
            if is_action(name) {
                bail!("entity type conflicts with Action type `{name}`");
            }
            self.check_type(&entity.shape, 0)?;
            if !matches!(self.resolve(&entity.shape, 0)?, Type::Record(_)) {
                bail!("entity shape must be a record");
            }
            if let Some(ref tags) = entity.tags {
                self.check_type(tags, 0)?;
            }
            if let Some(ref ids) = entity.enum_ids {
                if ids.is_empty()
                    || !entity.parents.is_empty()
                    || entity.tags.is_some()
                    || !matches!(self.resolve(&entity.shape, 0)?, Type::Record(fields) if fields.is_empty())
                {
                    bail!("enumerated entity must have IDs and cannot have shape, parents or tags");
                }
            }
            for parent in &entity.parents {
                if !self.entities.contains_key(&parent.name) {
                    bail!("undeclared entity parent `{}`", parent.name);
                }
            }
        }
        let mut linked_actions = BTreeSet::new();
        for (uid, action) in &self.actions {
            self.check_type(&action.context, 0)?;
            if !matches!(self.resolve(&action.context, 0)?, Type::Record(_)) {
                bail!("action context must be a record");
            }
            for name in action.principals.iter().chain(&action.resources) {
                if !self.entities.contains_key(&name.name) {
                    bail!("undeclared appliesTo entity type `{}`", name.name);
                }
            }
            self.check_action_parents(uid, &mut BTreeSet::new(), &mut linked_actions)?;
        }
        Ok(())
    }

    fn check_action_parents(
        &self,
        uid: &(String, String),
        path: &mut BTreeSet<(String, String)>,
        linked: &mut BTreeSet<(String, String)>,
    ) -> Result<()> {
        check_depth(path.len())?;
        if linked.contains(uid) {
            return Ok(());
        }
        if !path.insert(uid.clone()) {
            bail!("action hierarchy cycle");
        }
        for parent in &self
            .actions
            .get(uid)
            .context("undeclared action parent")?
            .parents
        {
            self.check_action_parents(&(parent.ty.name.clone(), parent.id.clone()), path, linked)?;
        }
        path.remove(uid);
        linked.insert(uid.clone());
        Ok(())
    }

    fn entity_name<'a>(&'a self, namespace: &str, name: &str) -> Option<&'a String> {
        let local = qualify(namespace, name);
        self.entities
            .get_key_value(&local)
            .or_else(|| self.entities.get_key_value(name))
            .map(|(key, _)| key)
    }

    fn normalize(&self, value: &Value, ty: &Type, depth: usize) -> Result<Value> {
        check_depth(depth)?;
        let next = depth.saturating_add(1);
        match *self.resolve(ty, depth)? {
            Type::Ref(ref namespace, ref name) => {
                if let Some(entity) = self.entity_name(namespace, name) {
                    self.normalize(value, &Type::Entity(entity.clone()), next)
                } else {
                    let builtin_type = builtin(name).context("undeclared schema type")?;
                    self.normalize(value, &builtin_type, next)
                }
            }
            Type::Entity(_) | Type::EntityRef(_) => {
                let uid = adapt_uid(value)?;
                self.check_entity(&uid)?;
                Ok(uid)
            }
            Type::Extension(ref name) => {
                if matches!(value, Value::Extension(_)) {
                    return Ok(value.clone());
                }
                let constructor = match name.as_str() {
                    "ipaddr" => "ip",
                    "decimal" => "decimal",
                    "datetime" => "datetime",
                    "duration" => "duration",
                    _ => bail!("unsupported schema extension `{name}`"),
                };
                let escaped = match *value {
                    Value::Object(ref fields) if fields.contains_key(&Value::from("__extn")) => {
                        value.clone()
                    }
                    Value::Object(_) => {
                        Value::from(BTreeMap::from([(Value::from("__extn"), value.clone())]))
                    }
                    Value::String(_) => Value::from(BTreeMap::from([(
                        Value::from("__extn"),
                        Value::from(BTreeMap::from([
                            (Value::from("fn"), Value::from(constructor)),
                            (Value::from("arg"), value.clone()),
                        ])),
                    )])),
                    _ => bail!("expected schema-guided extension string or constructor"),
                };
                adapt(&escaped)
            }
            Type::Set(ref element) => match *value {
                Value::Array(ref values) => values
                    .iter()
                    .map(|v| self.normalize(v, element, next))
                    .collect::<Result<Vec<_>>>()
                    .map(Value::from),
                Value::Set(ref values) => values
                    .iter()
                    .map(|v| self.normalize(v, element, next))
                    .collect::<Result<BTreeSet<_>>>()
                    .map(Value::from),
                _ => bail!("expected schema-guided set"),
            },
            Type::Record(ref expected) => {
                let mut fields = Object::new();
                for (key, field_value) in value.as_object()?.iter() {
                    let name = key.as_string()?;
                    let normalized = match expected.get(name.as_ref()) {
                        Some(field) => self.normalize(field_value, &field.ty, next)?,
                        None => adapt(field_value)?,
                    };
                    fields.insert(key.clone(), normalized);
                }
                Ok(Value::from(fields))
            }
            Type::Bool | Type::Long | Type::String => adapt(value),
        }
    }

    fn entity(&self, uid: &Value) -> Result<Option<&Entity>> {
        let Value::Entity(ref name, _) = *uid else {
            bail!("expected Cedar entity UID")
        };
        match self.entities.get(name.as_ref()) {
            Some(entity) => Ok(Some(entity)),
            None if is_action(name) => Ok(None),
            None => bail!("undeclared entity type `{name}`"),
        }
    }

    pub(super) fn check_entity(&self, uid: &Value) -> Result<()> {
        self.entity(uid).map(|_| ())
    }

    pub(super) fn attributes(&self, uid: &Value, value: &Value) -> Result<Value> {
        self.entity(uid)?.map_or_else(
            || adapt(value),
            |entity| self.normalize(value, &entity.shape, 0),
        )
    }

    pub(super) fn tags(&self, uid: &Value, value: &Value) -> Result<Value> {
        let ty = self.entity(uid)?.and_then(|entity| entity.tags.as_ref());
        let mut tags = Object::new();
        for (key, tag_value) in value.as_object()?.iter() {
            key.as_string()?;
            tags.insert(
                key.clone(),
                match ty {
                    Some(ty) => self.normalize(tag_value, ty, 0)?,
                    None => adapt(tag_value)?,
                },
            );
        }
        Ok(Value::from(tags))
    }

    pub(super) fn context(&self, action: &Value, value: &Value) -> Result<Value> {
        let Value::Entity(ref name, ref id) = *action else {
            bail!("expected action UID")
        };
        let ty = self
            .actions
            .get(&(name.to_string(), id.to_string()))
            .context("undeclared schema action")?;
        self.normalize(value, &ty.context, 0)
    }
}

fn is_action(name: &str) -> bool {
    name == "Action" || name.ends_with("::Action")
}

fn check_depth(depth: usize) -> Result<()> {
    crate::utils::limits::enforce_memory_limit()?;
    if depth > crate::utils::depth::MAX_DEPTH {
        bail!("schema nesting or common-type cycle exceeds depth limit");
    }
    Ok(())
}

fn json_names(value: Option<&Value>, namespace: &str) -> Result<Vec<Name>> {
    value.map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .as_array()?
                .iter()
                .map(|name| {
                    check_depth(0)?;
                    let name = name.as_string()?;
                    validate_name(name, false)?;
                    Ok(Name {
                        namespace: namespace.into(),
                        name: name.to_string(),
                    })
                })
                .collect()
        },
    )
}

fn json_enum(value: &Value) -> Result<BTreeSet<String>> {
    let mut ids = BTreeSet::new();
    for id in value.as_array()?.iter() {
        check_depth(0)?;
        ids.insert(id.as_string()?.to_string());
    }
    Ok(ids)
}

fn json_action_parents(value: Option<&Value>, namespace: &str) -> Result<Vec<ActionParent>> {
    value.map_or_else(
        || Ok(Vec::new()),
        |value| {
            value
                .as_array()?
                .iter()
                .map(|parent| {
                    let parent = parent.as_object()?;
                    check_fields(parent, &["type", "id"])?;
                    let ty = parent
                        .get(&Value::from("type"))
                        .map(Value::as_string)
                        .transpose()?;
                    let ty = ty.map_or_else(|| "Action".into(), |ty| ty.to_string());
                    if !is_action(&ty) {
                        bail!("action parent must have an Action type");
                    }
                    Ok(ActionParent {
                        ty: Name {
                            namespace: namespace.into(),
                            name: ty,
                        },
                        id: parent
                            .get(&Value::from("id"))
                            .context("missing parent action ID")?
                            .as_string()?
                            .to_string(),
                    })
                })
                .collect()
        },
    )
}

fn builtin(name: &str) -> Option<Type> {
    match name.strip_prefix("__cedar::").unwrap_or(name) {
        "Bool" => Some(Type::Bool),
        "Long" => Some(Type::Long),
        "String" => Some(Type::String),
        name @ ("ipaddr" | "decimal" | "datetime" | "duration") => {
            Some(Type::Extension(name.into()))
        }
        _ => None,
    }
}

fn json_type(value: &Value, namespace: &str) -> Result<Type> {
    json_type_impl(value, namespace, false)
}

fn json_type_impl(value: &Value, namespace: &str, attribute: bool) -> Result<Type> {
    let fields = value.as_object()?;
    if !attribute && fields.contains_key(&Value::from("required")) {
        bail!("required is only valid on record attributes");
    }
    let type_name = fields
        .get(&Value::from("type"))
        .context("missing schema type")?
        .as_string()?;
    let allowed: &[&str] = match type_name.as_ref() {
        "Entity" | "EntityOrCommon" | "Extension" => &["type", "name", "required", "annotations"],
        "Set" => &["type", "element", "required", "annotations"],
        "Record" => &[
            "type",
            "attributes",
            "additionalAttributes",
            "required",
            "annotations",
        ],
        _ => &["type", "required", "annotations"],
    };
    check_fields(fields, allowed)?;
    for key in ["required", "additionalAttributes"] {
        if let Some(flag) = fields.get(&Value::from(key)) {
            if *flag.as_bool()? && key == "additionalAttributes" {
                bail!("open schema records (additionalAttributes) are unsupported");
            }
        }
    }
    Ok(match type_name.as_ref() {
        "Boolean" => Type::Bool,
        "Long" => Type::Long,
        "String" => Type::String,
        "Entity" => {
            let name = fields
                .get(&Value::from("name"))
                .context("missing entity type name")?
                .as_string()?;
            validate_name(name, false)?;
            Type::EntityRef(Name {
                namespace: namespace.into(),
                name: name.to_string(),
            })
        }
        "EntityOrCommon" => {
            let name = fields
                .get(&Value::from("name"))
                .context("missing schema type name")?
                .as_string()?;
            validate_name(name, true)?;
            Type::Ref(namespace.into(), name.to_string())
        }
        "Extension" => {
            let name = fields
                .get(&Value::from("name"))
                .context("missing extension type name")?
                .as_string()?;
            match builtin(name) {
                Some(ty @ Type::Extension(_)) => ty,
                _ => bail!("unknown schema extension `{name}`"),
            }
        }
        "Set" => Type::Set(Box::new(json_type(
            fields
                .get(&Value::from("element"))
                .context("missing set element type")?,
            namespace,
        )?)),
        "Record" => {
            let mut attrs = BTreeMap::new();
            for (key, field_type) in fields
                .get(&Value::from("attributes"))
                .context("missing record attributes")?
                .as_object()?
                .iter()
            {
                insert(
                    &mut attrs,
                    key.as_string()?.to_string(),
                    Field {
                        ty: json_type_impl(field_type, namespace, true)?,
                        required: field_type
                            .as_object()?
                            .get(&Value::from("required"))
                            .map(Value::as_bool)
                            .transpose()?
                            .copied()
                            .unwrap_or(true),
                    },
                )?;
            }
            Type::Record(attrs)
        }
        _ => {
            validate_name(type_name, true)?;
            Type::Ref(namespace.into(), type_name.to_string())
        }
    })
}

struct SchemaParser<'a> {
    lexer: Lexer<'a>,
    token: Token,
}

impl<'a> SchemaParser<'a> {
    fn new(source: &'a Source) -> Result<Self> {
        let mut lexer = Lexer::new(source);
        lexer.set_max_col(NonZeroU32::MAX);
        lexer.set_unknown_char_is_symbol(true);
        lexer.set_comment_starts_with_double_slash(true);
        lexer.set_double_colon_token(true);
        lexer.set_cedar_strings(true);
        let token = lexer.next_token()?;
        Ok(Self { lexer, token })
    }

    fn at(&self, text: &str) -> bool {
        self.token.0 != TokenKind::String && self.token.1.text() == text
    }

    fn advance(&mut self) -> Result<()> {
        self.token = self.lexer.next_token()?;
        Ok(())
    }

    fn eat(&mut self, text: &str) -> Result<bool> {
        if self.at(text) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect(&mut self, text: &str) -> Result<()> {
        if !self.eat(text)? {
            bail!("expected `{text}` in schema, got {:?}", self.token);
        }
        Ok(())
    }

    fn ident(&mut self) -> Result<String> {
        if self.token.0 != TokenKind::Ident {
            bail!("expected schema identifier, got {:?}", self.token);
        }
        let name = self.token.1.text().to_string();
        self.advance()?;
        Ok(name)
    }

    fn label(&mut self) -> Result<String> {
        if self.token.0 == TokenKind::String {
            let name = decode_cedar_string(self.token.1.text(), false)?;
            self.advance()?;
            Ok(name)
        } else {
            self.ident()
        }
    }

    fn name(&mut self) -> Result<String> {
        let mut name = self.ident()?;
        while self.eat("::")? {
            name.push_str("::");
            name.push_str(&self.ident()?);
        }
        validate_name(&name, true)?;
        Ok(name)
    }

    fn annotations(&mut self) -> Result<()> {
        while self.eat("@")? {
            self.ident()?;
            if self.eat("(")? {
                if self.token.0 != TokenKind::String {
                    bail!("annotation value must be a string");
                }
                self.label()?;
                self.expect(")")?;
            }
        }
        Ok(())
    }

    fn ty(&mut self, namespace: &str, depth: usize) -> Result<Type> {
        check_depth(depth)?;
        let next = depth.saturating_add(1);
        if self.eat("{")? {
            let mut fields = BTreeMap::new();
            while !self.eat("}")? {
                self.annotations()?;
                let key = self.label()?;
                let required = !self.eat("?")?;
                self.expect(":")?;
                insert(
                    &mut fields,
                    key,
                    Field {
                        ty: self.ty(namespace, next)?,
                        required,
                    },
                )?;
                if !self.eat(",")? {
                    self.expect("}")?;
                    break;
                }
            }
            Ok(Type::Record(fields))
        } else {
            let name = self.name()?;
            if name == "Set" || name == "__cedar::Set" {
                self.expect("<")?;
                let element = self.ty(namespace, next)?;
                self.expect(">")?;
                Ok(Type::Set(Box::new(element)))
            } else {
                Ok(Type::Ref(namespace.into(), name))
            }
        }
    }

    fn entity_parents(&mut self, namespace: &str) -> Result<Vec<Name>> {
        let mut names = Vec::new();
        if self.eat("[")? {
            while !self.eat("]")? {
                names.push(Name {
                    namespace: namespace.into(),
                    name: self.name()?,
                });
                if !self.eat(",")? {
                    self.expect("]")?;
                    break;
                }
            }
        } else {
            names.push(Name {
                namespace: namespace.into(),
                name: self.name()?,
            });
        }
        Ok(names)
    }

    fn action_parent(&mut self, namespace: &str) -> Result<ActionParent> {
        if self.token.0 == TokenKind::String {
            Ok(ActionParent {
                ty: Name {
                    namespace: namespace.into(),
                    name: "Action".into(),
                },
                id: self.label()?,
            })
        } else {
            let mut ty = self.ident()?;
            while self.eat("::")? {
                if self.token.0 == TokenKind::String {
                    if !is_action(&ty) {
                        bail!("action parent must have an Action type");
                    }
                    return Ok(ActionParent {
                        ty: Name {
                            namespace: namespace.into(),
                            name: ty,
                        },
                        id: self.label()?,
                    });
                }
                ty.push_str("::");
                ty.push_str(&self.ident()?);
            }
            bail!("expected action parent UID");
        }
    }

    fn declarations(&mut self, schema: &mut Schema, namespace: &str, depth: usize) -> Result<()> {
        check_depth(depth)?;
        let mut namespaces = BTreeSet::new();
        while self.token.0 != TokenKind::Eof && !self.at("}") {
            self.annotations()?;
            if self.eat("namespace")? {
                if !namespace.is_empty() {
                    bail!("nested schema namespace");
                }
                let name = self.name()?;
                validate_name(&name, false)?;
                if !namespaces.insert(name.clone()) {
                    bail!("duplicate schema namespace");
                }
                self.expect("{")?;
                self.declarations(schema, &name, depth.saturating_add(1))?;
                self.expect("}")?;
            } else if self.eat("type")? {
                let name = self.ident()?;
                self.expect("=")?;
                let ty = self.ty(namespace, 0)?;
                insert(&mut schema.aliases, qualify(namespace, &name), ty)?;
                self.expect(";")?;
            } else if self.eat("entity")? {
                let mut names = alloc::vec![self.ident()?];
                while self.eat(",")? {
                    names.push(self.ident()?);
                }
                let parents = if self.eat("in")? {
                    self.entity_parents(namespace)?
                } else {
                    Vec::new()
                };
                let shape = if self.eat("=")? || self.at("{") {
                    self.ty(namespace, 0)?
                } else {
                    Type::Record(BTreeMap::new())
                };
                let enum_ids = if self.eat("enum")? {
                    let mut ids = BTreeSet::new();
                    self.expect("[")?;
                    while !self.eat("]")? {
                        if self.token.0 != TokenKind::String {
                            bail!("enum ID must be a string");
                        }
                        ids.insert(self.label()?);
                        if !self.eat(",")? {
                            self.expect("]")?;
                            break;
                        }
                    }
                    Some(ids)
                } else {
                    None
                };
                let tags = if self.eat("tags")? {
                    Some(self.ty(namespace, 0)?)
                } else {
                    None
                };
                self.expect(";")?;
                for name in names {
                    validate_name(&name, false)?;
                    insert(
                        &mut schema.entities,
                        qualify(namespace, &name),
                        Entity {
                            shape: shape.clone(),
                            tags: tags.clone(),
                            parents: parents.clone(),
                            enum_ids: enum_ids.clone(),
                        },
                    )?;
                }
            } else if self.eat("action")? {
                let mut names = alloc::vec![self.label()?];
                while self.eat(",")? {
                    names.push(self.label()?);
                }
                let mut parents = Vec::new();
                if self.eat("in")? {
                    if self.eat("[")? {
                        while !self.eat("]")? {
                            parents.push(self.action_parent(namespace)?);
                            if !self.eat(",")? {
                                self.expect("]")?;
                                break;
                            }
                        }
                    } else {
                        parents.push(self.action_parent(namespace)?);
                    }
                }
                let mut context = Type::Record(BTreeMap::new());
                let mut principals = Vec::new();
                let mut resources = Vec::new();
                if self.eat("appliesTo")? {
                    self.expect("{")?;
                    let mut keys = BTreeSet::new();
                    while !self.eat("}")? {
                        let key = self.ident()?;
                        if !keys.insert(key.clone()) {
                            bail!("duplicate appliesTo field");
                        }
                        self.expect(":")?;
                        match key.as_str() {
                            "principal" => principals = self.entity_parents(namespace)?,
                            "resource" => resources = self.entity_parents(namespace)?,
                            "context" => context = self.ty(namespace, 0)?,
                            _ => bail!("unknown action appliesTo field `{key}`"),
                        }
                        if !self.eat(",")? {
                            self.expect("}")?;
                            break;
                        }
                    }
                    for required in ["principal", "resource"] {
                        if !keys.contains(required) {
                            bail!("missing appliesTo field `{required}`");
                        }
                    }
                }
                self.expect(";")?;
                for id in names {
                    insert(
                        &mut schema.actions,
                        (qualify(namespace, "Action"), id),
                        Action {
                            context: context.clone(),
                            principals: principals.clone(),
                            resources: resources.clone(),
                            parents: parents.clone(),
                        },
                    )?;
                }
            } else {
                bail!(
                    "unsupported or malformed schema declaration {:?}",
                    self.token
                );
            }
        }
        if namespace.is_empty() && self.token.0 != TokenKind::Eof {
            bail!("unexpected schema closing brace");
        }
        Ok(())
    }
}
