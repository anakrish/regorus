// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use super::super::metadata::ProgramMetadata;
use super::super::types::{BuiltinInfo, RuleInfo, SourceFile, SpanInfo};
use super::Program;
use crate::rvm::instructions::InstructionData;
use crate::rvm::Instruction;
use crate::value::Value;
use indexmap::IndexMap;

/// Top-level field that is present only if `literals` uses tagged arrays.
///
/// JSON has no sets and only string keys. If some literal needs them, every
/// literal is encoded as follows (without extra nesting, so the depth limit is
/// unaffected); otherwise literals are plain JSON and the field is absent:
/// * set: `["$set", item...]`;
/// * object with a key that is not a string: `["$obj", key, value, ...]`;
/// * array that starts with one of the tags: `["$array", item...]`.
const LITERAL_ENCODING: &str = "literal_encoding";
const TAGGED: &str = "tagged";
const SET_TAG: &str = "$set";
const OBJECT_TAG: &str = "$obj";
const ARRAY_TAG: &str = "$array";

/// Whether plain JSON would change the type of (a part of) `v`.
fn needs_tags(v: &Value) -> bool {
    match *v {
        Value::Array(ref items) => items.iter().any(needs_tags),
        Value::Set(_) => true,
        Value::Object(ref fields) => fields
            .iter()
            .any(|(k, item)| !matches!(*k, Value::String(_)) || needs_tags(item)),
        _ => false,
    }
}

fn check_memory() -> Result<(), String> {
    crate::utils::limits::enforce_memory_limit().map_err(|e| e.to_string())
}

fn encode_literal(v: &Value) -> Result<serde_json::Value, String> {
    check_memory()?;
    let mut out = Vec::new();
    match *v {
        Value::Array(ref items) => {
            let first = items.first().and_then(|item| item.as_string().ok());
            if first.is_some_and(|s| matches!(s.as_ref(), SET_TAG | OBJECT_TAG | ARRAY_TAG)) {
                out.push(ARRAY_TAG.into());
            }
            for item in items.iter() {
                out.push(encode_literal(item)?);
            }
        }
        Value::Set(ref items) => {
            out.push(SET_TAG.into());
            for item in items.iter() {
                out.push(encode_literal(item)?);
            }
        }
        Value::Object(ref fields) => {
            if fields.iter().all(|(k, _)| matches!(*k, Value::String(_))) {
                let mut map = serde_json::Map::new();
                for (k, item) in fields.iter() {
                    if let Value::String(ref key) = *k {
                        map.insert(key.to_string(), encode_literal(item)?);
                    }
                }
                return Ok(serde_json::Value::Object(map));
            }
            out.push(OBJECT_TAG.into());
            for (k, item) in fields.iter() {
                out.push(encode_literal(k)?);
                out.push(encode_literal(item)?);
            }
        }
        _ => return serde_json::to_value(v).map_err(|e| format!("JSON serialization failed: {e}")),
    }
    Ok(serde_json::Value::Array(out))
}

fn decode_literal(v: &serde_json::Value) -> Result<Value, String> {
    check_memory()?;
    match *v {
        serde_json::Value::Array(ref items) => {
            let tag = items.first().and_then(serde_json::Value::as_str);
            let rest = items.get(1..).unwrap_or_default();
            match tag {
                Some(SET_TAG) => rest
                    .iter()
                    .map(decode_literal)
                    .collect::<Result<BTreeSet<_>, _>>()
                    .map(Value::from),
                Some(OBJECT_TAG) => {
                    let mut fields = BTreeMap::new();
                    for pair in rest.chunks(2) {
                        let (Some(key), Some(item)) = (pair.first(), pair.get(1)) else {
                            return Err(format!("`{OBJECT_TAG}` has a key without a value"));
                        };
                        fields.insert(decode_literal(key)?, decode_literal(item)?);
                    }
                    Ok(Value::from(fields))
                }
                _ => {
                    let items = if tag == Some(ARRAY_TAG) { rest } else { items };
                    items
                        .iter()
                        .map(decode_literal)
                        .collect::<Result<Vec<_>, _>>()
                        .map(Value::from)
                }
            }
        }
        serde_json::Value::Object(ref fields) => fields
            .iter()
            .map(|(k, item)| Ok((Value::from(k.as_str()), decode_literal(item)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()
            .map(Value::from),
        _ => serde_json::from_value(v.clone()).map_err(|e| e.to_string()),
    }
}

impl Program {
    /// Serialize to JSON format with complete program information and proper field names
    pub fn serialize_json(&self) -> Result<String, String> {
        self.validate_limits()?;
        self.validate_serialization_depth()?;
        // json! unwraps serialization errors, so convert fallible Value fields first.
        let annotations = serde_json::to_value(&self.metadata.annotations)
            .map_err(|e| format!("JSON serialization failed: {e}"))?;
        let tagged = self.literals.iter().any(needs_tags);
        let literals = if tagged {
            self.literals
                .iter()
                .map(encode_literal)
                .collect::<Result<Vec<_>, _>>()
                .map(serde_json::Value::Array)?
        } else {
            serde_json::to_value(&self.literals)
                .map_err(|e| format!("JSON serialization failed: {e}"))?
        };
        let rule_tree = serde_json::to_value(&self.rule_tree)
            .map_err(|e| format!("JSON serialization failed: {e}"))?;
        let mut json_data = serde_json::json!({
            "metadata": {
                "compiler_version": self.metadata.compiler_version,
                "compiled_at": self.metadata.compiled_at,
                "source_info": self.metadata.source_info,
                "optimization_level": self.metadata.optimization_level,
                "rego_v0": self.rego_v0,
                "needs_runtime_recursion_check": self.needs_runtime_recursion_check,
                "has_host_await": self.has_host_await,
                "needs_recompilation": self.needs_recompilation,
                "language": self.metadata.language,
                "annotations": annotations
            },
            "program_structure": {
                "main_entry_point": self.main_entry_point,
                "max_rule_window_size": self.max_rule_window_size,
                "dispatch_window_size": self.dispatch_window_size,
            },
            "instructions": self.instructions,
            "instruction_data": {
                "loop_params": self.instruction_data.loop_params,
                "builtin_call_params": self.instruction_data.builtin_call_params,
                "function_call_params": self.instruction_data.function_call_params,
                "object_create_params": self.instruction_data.object_create_params,
                "array_create_params": self.instruction_data.array_create_params,
                "set_create_params": self.instruction_data.set_create_params,
                "virtual_data_document_lookup_params": self.instruction_data.virtual_data_document_lookup_params,
                "chained_index_params": self.instruction_data.chained_index_params,
                "comprehension_begin_params": self.instruction_data.comprehension_begin_params
            },
            "literals": literals,
            "builtin_info_table": self.builtin_info_table,
            "entry_points": self.entry_points,
            "sources": self.sources,
            "rule_infos": self.rule_infos,
            "instruction_spans": self.instruction_spans,
            "rule_tree": rule_tree
        });
        if tagged {
            if let Some(fields) = json_data.as_object_mut() {
                fields.insert(LITERAL_ENCODING.to_string(), TAGGED.into());
            }
        }

        serde_json::to_string_pretty(&json_data)
            .map_err(|e| format!("JSON serialization failed: {}", e))
    }

    /// Deserialize program from JSON format
    pub fn deserialize_json(data: &str) -> Result<Program, String> {
        // Leave room for the format envelope around independently bounded values.
        let json_data =
            crate::utils::json::from_str(data, crate::utils::depth::MAX_DEPTH.saturating_add(8))
                .map_err(|e| format!("JSON parsing failed: {e}"))?;

        let metadata = json_data
            .get("metadata")
            .ok_or("Missing metadata section")?;
        let compiler_version = metadata
            .get("compiler_version")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let compiled_at = metadata
            .get("compiled_at")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let source_info = metadata
            .get("source_info")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let optimization_level = metadata
            .get("optimization_level")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(0);
        let language = metadata
            .get("language")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        #[allow(clippy::needless_borrowed_reference)]
        let annotations: alloc::collections::BTreeMap<String, Value> = match metadata
            .get("annotations")
        {
            Some(&serde_json::Value::Object(ref map)) => {
                let mut result = alloc::collections::BTreeMap::new();
                for (k, json_val) in map {
                    let val = serde_json::from_value::<Value>(json_val.clone())
                        .map_err(|e| format!("Annotation '{}' deserialization failed: {}", k, e))?;
                    result.insert(k.clone(), val);
                }
                result
            }
            _ => alloc::collections::BTreeMap::new(),
        };
        let rego_v0 = metadata
            .get("rego_v0")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let needs_runtime_recursion_check = metadata
            .get("needs_runtime_recursion_check")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let has_host_await = metadata
            .get("has_host_await")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let needs_recompilation = metadata
            .get("needs_recompilation")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let program_structure = json_data
            .get("program_structure")
            .ok_or("Missing program_structure section")?;
        let main_entry_point = program_structure
            .get("main_entry_point")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let max_rule_window_size = program_structure
            .get("max_rule_window_size")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(0);
        let dispatch_window_size = program_structure
            .get("dispatch_window_size")
            .and_then(|v| v.as_u64())
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(0);

        let instructions: Vec<Instruction> = serde_json::from_value(
            json_data
                .get("instructions")
                .ok_or("Missing instructions section")?
                .clone(),
        )
        .map_err(|e| format!("Failed to deserialize instructions: {}", e))?;

        let instruction_data_json = json_data
            .get("instruction_data")
            .ok_or("Missing instruction_data section")?;
        let instruction_data: InstructionData =
            serde_json::from_value(instruction_data_json.clone())
                .map_err(|e| format!("Failed to deserialize instruction_data: {}", e))?;

        let literals: Vec<Value> = match json_data.get(LITERAL_ENCODING) {
            None => json_data
                .get("literals")
                .map(|v| serde_json::from_value(v.clone()))
                .transpose()
                .map_err(|e| format!("Literals deserialization failed: {e}"))?
                .unwrap_or_default(),
            Some(encoding) if encoding.as_str() == Some(TAGGED) => json_data
                .get("literals")
                .and_then(serde_json::Value::as_array)
                .ok_or("Literals deserialization failed: expected an array")?
                .iter()
                .map(decode_literal)
                .collect::<Result<_, _>>()
                .map_err(|e| format!("Literals deserialization failed: {e}"))?,
            Some(encoding) => return Err(format!("Unsupported literal encoding {encoding}")),
        };

        let builtin_info_table: Vec<BuiltinInfo> = json_data
            .get("builtin_info_table")
            .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
            .unwrap_or_default();

        let entry_points: IndexMap<String, usize> = json_data
            .get("entry_points")
            .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
            .unwrap_or_default();

        let sources: Vec<SourceFile> = json_data
            .get("sources")
            .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
            .unwrap_or_default();

        let rule_infos: Vec<RuleInfo> = json_data
            .get("rule_infos")
            .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
            .unwrap_or_default();

        let instruction_spans: Vec<Option<SpanInfo>> = json_data
            .get("instruction_spans")
            .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
            .unwrap_or_default();

        let rule_tree: Value = json_data
            .get("rule_tree")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|e| format!("Rule tree deserialization failed: {e}"))?
            .unwrap_or_else(Value::new_object);

        let mut program = Program {
            instructions,
            literals,
            instruction_data,
            builtin_info_table,
            entry_points,
            sources,
            rule_infos,
            instruction_spans,
            main_entry_point,
            max_rule_window_size,
            dispatch_window_size,
            metadata: ProgramMetadata {
                compiler_version,
                compiled_at,
                source_info,
                optimization_level,
                language,
                annotations,
            },
            rule_tree,
            resolved_builtins: Vec::new(),
            needs_runtime_recursion_check,
            has_host_await,
            needs_recompilation,
            rego_v0,
            derived: crate::rvm::program::DerivedPlans::default(),
        };

        // Recompute has_host_await when it was not provided in the JSON input
        // or when the provided value is not a valid boolean.
        if json_data
            .get("metadata")
            .and_then(|m| m.get("has_host_await").and_then(|v| v.as_bool()))
            .is_none()
        {
            program.recompute_host_await_presence();
        }

        program.validate_limits()?;
        program.validate_serialization_depth()?;
        if !program.builtin_info_table.is_empty() {
            let _ = program.initialize_resolved_builtins();
        }
        program.initialize_derived_plans();

        Ok(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn json_round_trip(literals: &[Value]) -> (String, Program) {
        let mut program = Program::new();
        program.literals = literals.to_vec();
        let text = program.serialize_json().unwrap();
        let loaded = Program::deserialize_json(&text).unwrap();
        (text, loaded)
    }

    fn set(items: Vec<Value>) -> Value {
        Value::from(items.into_iter().collect::<BTreeSet<_>>())
    }

    fn object(items: Vec<(Value, Value)>) -> Value {
        Value::from(items.into_iter().collect::<BTreeMap<_, _>>())
    }

    fn number(text: &str) -> Value {
        Value::from_json_str(text).unwrap()
    }

    #[test]
    fn typed_literals_survive_a_round_trip() {
        let big = "170141183460469231731687303715884105728";
        let literals = [
            object(vec![
                (number("1"), "int".into()),
                (number("1.5"), "float".into()),
                (number(big), "big".into()),
                ("1".into(), "string".into()),
                (true.into(), "bool".into()),
                (Value::Null, "null".into()),
                (set(vec![number("1")]), "set".into()),
                (vec![number("1")].into(), "array".into()),
                (object(vec![(number("2"), 3.into())]), "object".into()),
            ]),
            set(vec![
                set(vec![]),
                set(vec![set(vec!["$set".into()])]),
                object(vec![("k".into(), set(vec![number(big)]))]),
            ]),
            // Real values that look like tags.
            object(vec![("$set".into(), vec![number("1")].into())]),
            object(vec![("$obj".into(), set(vec!["$obj".into()]))]),
            vec![Value::from("$set"), 1.into()].into(),
            vec![Value::from("$obj"), 1.into()].into(),
            vec![Value::from("$array")].into(),
            Value::new_array(),
            Value::new_object(),
            number("1.0"),
        ];
        let (text, loaded) = json_round_trip(&literals);
        assert!(text.contains("\"literal_encoding\": \"tagged\""));
        assert_eq!(loaded.literals, literals);
        // `1.0` is the same key as `1`.
        assert_eq!(loaded.literals[0][&number("1.0")], "int".into());
        assert_eq!(loaded.literals[0][&number(big)], "big".into());
    }

    #[test]
    fn plain_literals_are_serialized_as_before() {
        let literals = [
            object(vec![("$set".into(), vec![number("1")].into())]),
            vec![Value::from("$set"), 1.into()].into(),
            object(vec![("1".into(), true.into())]),
        ];
        let (text, loaded) = json_round_trip(&literals);
        assert!(!text.contains(LITERAL_ENCODING));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            json["literals"],
            serde_json::json!([{"$set": [1]}, ["$set", 1], {"1": true}])
        );
        assert_eq!(loaded.literals, literals);
    }

    #[test]
    fn malformed_tagged_literals_are_errors() {
        let (text, _) = json_round_trip(&[set(vec![1.into()])]);
        let load = |field: &str, value: serde_json::Value| {
            let mut json: serde_json::Value = serde_json::from_str(&text).unwrap();
            json[field] = value;
            Program::deserialize_json(&json.to_string()).map(|p| p.literals)
        };
        assert!(load("literals", serde_json::json!([["$obj", 1]])).is_err());
        assert!(load("literals", serde_json::json!({})).is_err());
        assert!(load("literal_encoding", "other".into()).is_err());
        assert!(load("literal_encoding", serde_json::Value::Null).is_err());
        assert_eq!(
            load("literals", serde_json::json!([["$obj"], ["$set"]])),
            Ok(vec![Value::new_object(), Value::new_set()])
        );
    }

    #[test]
    fn tags_do_not_reduce_the_nesting_limit() {
        for depth in [32, 33] {
            let nest = |wrap: &dyn Fn(Value) -> Value| {
                let value = (0..depth).fold(Value::Null, |v, _| wrap(v));
                let mut program = Program::new();
                program.literals.push(value);
                program
            };
            for program in [
                nest(&|v| set(vec![v])),
                nest(&|v| object(vec![(1.into(), v)])),
                nest(&|v| object(vec![(v, 1.into())])),
            ] {
                let text = program.serialize_json();
                assert_eq!(text.is_ok(), depth == 32);
                if let Ok(text) = text {
                    let loaded = Program::deserialize_json(&text).unwrap();
                    assert_eq!(loaded.literals, program.literals);
                }
            }
        }
    }

    #[test]
    fn deep_program_values_return_serialization_errors_without_panicking() {
        for field in 0..3 {
            for depth in [32, 33, 64, 65] {
                let mut value = Value::Null;
                for _ in 0..depth {
                    value = Value::from(vec![value]);
                }
                let mut program = Program::new();
                match field {
                    0 => program.literals.push(value),
                    1 => program.rule_tree = value,
                    _ => {
                        program.metadata.annotations.insert("deep".into(), value);
                    }
                }
                let result = program.serialize_json();
                if depth == 32 {
                    assert!(result.is_ok(), "depth {depth} failed");
                } else {
                    assert!(
                        matches!(result, Err(error) if error.contains("supported nesting limit 32"))
                    );
                }
            }
        }
    }
}
