// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{JsonPolicyError, Result};
use crate::lexer::{Source, Span};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

const MAX_BYTES: usize = 16_777_216;
const MAX_NODES: usize = 100_000;
const MAX_DEPTH: usize = 64;

pub(super) struct Node {
    pub span: Span,
    pub kind: Kind,
}

pub(super) enum Kind {
    Scalar(serde_json::Value),
    Array(Vec<Node>),
    Object(BTreeMap<String, Node>),
}

impl Node {
    pub fn read(source: &Source) -> Result<Self> {
        if source.contents().len() > MAX_BYTES {
            return Err(JsonPolicyError::Resource {
                message: String::from("JSON policy exceeds 16 MiB"),
            });
        }
        let mut reader = Reader {
            source,
            lines: vec![0],
            tabs: Vec::new(),
            remaining: MAX_NODES,
        };
        for (index, byte) in source.contents().bytes().enumerate() {
            match byte {
                b'\n' => reader.lines.push(index.saturating_add(1)),
                b'\t' => reader.tabs.push(index),
                _ => continue,
            }
            memory_limit()?;
        }
        let raw: &RawValue = serde_json::from_str(source.contents())?;
        reader.node(raw, 0)
    }

    pub fn error(&self, message: impl Into<String>) -> JsonPolicyError {
        JsonPolicyError::Invalid {
            message: message.into(),
            span: self.span.clone(),
        }
    }

    pub fn object(&self) -> Result<&BTreeMap<String, Self>> {
        match self.kind {
            Kind::Object(ref fields) => Ok(fields),
            _ => Err(self.error("expected JSON object")),
        }
    }

    pub fn fields(&self, required: &[&str], optional: &[&str]) -> Result<()> {
        for key in self.object()?.keys() {
            if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
                return Err(self.error(format!("unknown JSON field `{key}`")));
            }
        }
        for key in required {
            self.get(key)?;
        }
        Ok(())
    }

    pub fn get(&self, key: &str) -> Result<&Self> {
        self.object()?
            .get(key)
            .ok_or_else(|| self.error(format!("missing required JSON field `{key}`")))
    }

    pub fn optional(&self, key: &str) -> Result<Option<&Self>> {
        Ok(self.object()?.get(key))
    }

    pub fn array(&self) -> Result<&[Self]> {
        match self.kind {
            Kind::Array(ref elements) => Ok(elements),
            _ => Err(self.error("expected JSON array")),
        }
    }

    pub fn string(&self) -> Result<&str> {
        match self.kind {
            Kind::Scalar(serde_json::Value::String(ref value)) => Ok(value),
            _ => Err(self.error("expected JSON string")),
        }
    }

    pub const fn is_null(&self) -> bool {
        matches!(self.kind, Kind::Scalar(serde_json::Value::Null))
    }
}

struct Reader<'a> {
    source: &'a Source,
    lines: Vec<usize>,
    tabs: Vec<usize>,
    remaining: usize,
}

impl Reader<'_> {
    fn node(&mut self, raw: &RawValue, depth: usize) -> Result<Node> {
        memory_limit()?;
        self.remaining =
            self.remaining
                .checked_sub(1)
                .ok_or_else(|| JsonPolicyError::Resource {
                    message: String::from("JSON policy exceeds 100000 nodes"),
                })?;
        if depth > MAX_DEPTH {
            return Err(JsonPolicyError::Resource {
                message: String::from("JSON policy nesting exceeds 64 levels"),
            });
        }
        // RawValue borrows slices of the original JSON, even for nested values.
        // Retain original byte offsets; no Cedar text is synthesized.
        let start = raw
            .get()
            .as_ptr()
            .addr()
            .checked_sub(self.source.contents().as_ptr().addr())
            .ok_or_else(|| JsonPolicyError::Resource {
                message: String::from("invalid JSON source offset"),
            })?;
        let end = start.saturating_add(raw.get().len());
        let line = self.lines.partition_point(|offset| *offset <= start);
        let line_start = self.lines.get(line.saturating_sub(1)).copied().unwrap_or(0);
        let tabs = self
            .tabs
            .partition_point(|offset| *offset < start)
            .saturating_sub(self.tabs.partition_point(|offset| *offset < line_start));
        let col = start
            .saturating_sub(line_start)
            .saturating_add(tabs.saturating_mul(3))
            .saturating_add(1);
        let position = |value| {
            u32::try_from(value).map_err(|_| JsonPolicyError::Resource {
                message: String::from("JSON source offset exceeds u32"),
            })
        };
        let span = Span {
            source: self.source.clone(),
            line: position(line)?,
            col: position(col)?,
            start: position(start)?,
            end: position(end)?,
        };
        let kind = match raw.get().as_bytes().first().copied() {
            Some(b'{' | b'[') => match serde_json::from_str::<Container<'_>>(raw.get())? {
                Container::Object(fields) => {
                    let mut nodes = BTreeMap::new();
                    for (key, value) in fields {
                        nodes.insert(key, self.node(value, depth.saturating_add(1))?);
                    }
                    Kind::Object(nodes)
                }
                Container::Array(elements) => {
                    let mut nodes = Vec::new();
                    for value in elements {
                        nodes.push(self.node(value, depth.saturating_add(1))?);
                    }
                    Kind::Array(nodes)
                }
            },
            _ => Kind::Scalar(serde_json::from_str(raw.get())?),
        };
        memory_limit()?;
        Ok(Node { span, kind })
    }
}

pub(super) fn memory_limit() -> Result<()> {
    crate::utils::limits::enforce_memory_limit().map_err(|error| JsonPolicyError::Resource {
        message: format!("{error}"),
    })
}

enum Container<'a> {
    Object(Vec<(String, &'a RawValue)>),
    Array(Vec<&'a RawValue>),
}

impl<'de> Deserialize<'de> for Container<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct ContainerVisitor;
        impl<'de> Visitor<'de> for ContainerVisitor {
            type Value = Container<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON container")
            }

            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> core::result::Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                let mut seen = BTreeSet::new();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    if !seen.insert(key.clone()) {
                        return Err(M::Error::custom(format!("duplicate JSON key `{key}`")));
                    }
                    if fields.len() >= MAX_NODES {
                        return Err(M::Error::custom("JSON object exceeds node limit"));
                    }
                    memory_limit().map_err(M::Error::custom)?;
                    fields.push((key, value));
                }
                Ok(Container::Object(fields))
            }

            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut seq: S,
            ) -> core::result::Result<Self::Value, S::Error> {
                let mut elements = Vec::new();
                while let Some(value) = seq.next_element::<&RawValue>()? {
                    if elements.len() >= MAX_NODES {
                        return Err(S::Error::custom("JSON array exceeds node limit"));
                    }
                    memory_limit().map_err(S::Error::custom)?;
                    elements.push(value);
                }
                Ok(Container::Array(elements))
            }
        }
        deserializer.deserialize_any(ContainerVisitor)
    }
}
