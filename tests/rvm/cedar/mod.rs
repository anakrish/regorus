// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(all(feature = "cedar", feature = "rvm"))]

use regorus::languages::cedar::cache::CedarCache;
use regorus::languages::cedar::compiler::compile_to_program;
use regorus::languages::cedar::parser::Parser;
use regorus::rvm::program::{generate_assembly_listing, AssemblyListingConfig};
use regorus::rvm::vm::RegoVM;
use regorus::{Rc, Source, Value};
use serde::Deserialize;
use std::fs;
use std::sync::Arc;
use test_generator::test_resources;

mod authorization;
mod policy_validation;
mod request_validation;

#[derive(Debug, Deserialize)]
struct CedarTestCase {
    note: String,
    policies: Vec<String>,
    input: Value,
    want_result: Option<String>,
    error: Option<String>,
    skip: Option<bool>,
    #[serde(default = "default_use_cache")]
    use_cache: bool,
}

#[derive(Debug, Deserialize)]
struct YamlTest {
    cases: Vec<CedarTestCase>,
}

fn default_use_cache() -> bool {
    true
}

#[test]
fn cedar_schema_guided_entities_records_context_tags_and_extensions() -> anyhow::Result<()> {
    use regorus::languages::cedar::input::{from_value_with_schema, Schema};

    let schema = Schema::from_cedar_str(
        r#"
        namespace Demo {
            type Identity = {type: __cedar::String, id: __cedar::String};
            type Users = Set<User>;
            type Nested = {users: Set<Users>, record: Identity};
            type Score = __cedar::decimal;
            @doc("Input shape, not record-shape guessing")
            entity User = {
                manager: User, ordinary: Identity, nested: Nested,
                ip: __cedar::ipaddr, score: Score,
                instant: datetime, elapsed: duration,
            } tags User;
            action read appliesTo {
                principal: User, resource: User,
                context: {delegate: User, ordinary: Identity, ips: Set<ipaddr>}
            };
        }
        "#,
    )?;
    let raw = serde_json::json!({
        "principal": {"type": "Demo::User", "id": "alice::part"},
        "resource": {"__entity": {"type": "Demo::User", "id": "alice::part"}},
        "action": {"type": "Demo::Action", "id": "read"},
        "context": {
            "delegate": {"type": "Demo::User", "id": "alice::part"},
            "ordinary": {"type": "Demo::User", "id": "alice::part"},
            "ips": ["127.0.0.1", {"fn": "ip", "arg": "::1"}]
        },
        "entities": [{
            "uid": {"type": "Demo::User", "id": "alice::part"},
            "parents": [{"type": "Demo::User", "id": "boss"}],
            "attrs": {
                "manager": {"type": "Demo::User", "id": "boss"},
                "ordinary": {"type": "Demo::User", "id": "boss"},
                "nested": {
                    "users": [[{"type": "Demo::User", "id": "alice::part"}]],
                    "record": {"type": "Demo::User", "id": "boss"}
                },
                "ip": "127.0.0.1",
                "score": {"fn": "decimal", "arg": "1.25"},
                "instant": "1970-01-01",
                "elapsed": {"__extn": {"fn": "duration", "arg": "1s"}}
            },
            "tags": {
                "__entity": {"type": "Demo::User", "id": "boss"},
                "manager": {"__entity": {"type": "Demo::User", "id": "boss"}}
            }
        }, {
            "uid": {"type": "Demo::User", "id": "boss"},
            "attrs": {}, "parents": []
        }]
    });
    let input = from_value_with_schema(Value::from(raw), &schema)?;
    assert_eq!(from_value_with_schema(input.clone(), &schema)?, input);
    for expression in [
        r#"principal.manager == Demo::User::"boss""#,
        r#"principal.manager != principal.ordinary"#,
        r#"principal.ordinary.type == "Demo::User""#,
        r#"principal.nested.record.id == "boss""#,
        r#"principal.nested.users.contains([principal])"#,
        r#"principal in principal.manager"#,
        r#"principal.getTag("__entity") == principal.manager"#,
        r#"principal.getTag("manager") == principal.manager"#,
        r#"context.delegate == principal && context.ordinary != principal"#,
        r#"context.ips.contains(ip("::1"))"#,
        r#"principal.ip == ip("127.0.0.1")"#,
        r#"principal.score == decimal("1.2500")"#,
        r#"principal.instant == datetime("1970-01-01")"#,
        r#"principal.elapsed == duration("1000ms")"#,
    ] {
        let policies = parse_policies(&[format!(
            "permit(principal, action, resource) when {{ {expression} }};"
        )])?;
        check_conditional_program(
            compile_to_program(&policies)?,
            &input,
            "cedar.authorize",
            Some(Value::from(1)),
        )?;
    }
    Ok(())
}

#[test]
fn cedar_json_schema_aliases_and_explicit_escape_compatibility() -> anyhow::Result<()> {
    use regorus::languages::cedar::input::{from_value, from_value_with_schema, Schema};
    let schema = Schema::from_json_str(
        r#"{
        "Demo": {
            "commonTypes": {
                "Identity": {"type":"Record","attributes":{
                    "type":{"type":"String"}, "id":{"type":"String"}}},
                "Users": {"type":"Set","element":{"type":"Entity","name":"User"}}
            },
            "entityTypes": {"User":{"shape":{"type":"Record","attributes":{
                "members":{"type":"Users"}, "ordinary":{"type":"Identity"}
            }}}},
            "actions": {"read":{"appliesTo":{"principalTypes":["User"],
                "resourceTypes":["User"],"context":{"type":"Record","attributes":{
                    "delegate":{"type":"Entity","name":"User"},
                    "members":{"type":"Users"}
                }}}}}
        }
    }"#,
    )?;
    let raw = serde_json::json!({
        "principal":{"type":"Demo::User","id":"a"},
        "resource":{"type":"Demo::User","id":"a"},
        "action":{"type":"Demo::Action","id":"read"},
        "context":{"delegate":{"__entity":{"type":"Demo::User","id":"b"}},
            "members":[{"type":"Demo::User","id":"b"}]},
        "entities":[{
            "uid":{"type":"Demo::User","id":"a"}, "parents":[],
            "attrs":{"members":[{"type":"Demo::User","id":"b"}],
                "ordinary":{"type":"Demo::User","id":"b"}}
        }]
    });
    let typed = from_value_with_schema(Value::from(raw.clone()), &schema)?;
    let mut untyped = from_value(Value::from(raw))?;
    let policies = parse_policies(&[r#"permit(principal, action, resource) when {
            principal.members.contains(context.delegate) && context.members.contains(context.delegate) &&
            principal.ordinary != context.delegate
        };"#
    .into()])?;
    check_conditional_program(
        compile_to_program(&policies)?,
        &typed,
        "cedar.authorize",
        Some(Value::from(1)),
    )?;
    check_conditional_program(
        compile_to_program(&policies)?,
        &untyped,
        "cedar.authorize",
        Some(Value::from(0)),
    )?;
    let members = untyped
        .as_object_mut()?
        .get_mut(&Value::from("context"))
        .ok_or_else(|| anyhow::anyhow!("missing context"))?
        .as_object_mut()?
        .get_mut(&Value::from("members"))
        .ok_or_else(|| anyhow::anyhow!("missing members"))?;
    *members = Value::from(
        members
            .as_array()?
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
    );
    let native = from_value_with_schema(untyped, &schema)?;
    check_conditional_program(
        compile_to_program(&policies)?,
        &native,
        "cedar.authorize",
        Some(Value::from(1)),
    )?;
    assert_eq!(from_value_with_schema(native.clone(), &schema)?, native);
    Ok(())
}

#[test]
fn cedar_schema_namespace_and_builtin_disambiguation() -> anyhow::Result<()> {
    use regorus::languages::cedar::input::{from_value_with_schema, Schema};
    let schema = Schema::from_cedar_str(
        r#"
        entity Global;
        type GlobalRef = Global;
        namespace Other { entity User; type Cross = User; }
        namespace Demo {
            entity String;
            type ipaddr = Other::Cross;
            entity User { a: String, b: __cedar::String, c: ipaddr,
                d: GlobalRef, e: __cedar::ipaddr };
            action read;
        }
    "#,
    )?;
    let input = from_value_with_schema(
        Value::from(serde_json::json!({
            "principal":{"type":"Demo::User","id":"a"}, "resource":{"type":"Demo::User","id":"a"},
            "action":{"type":"Demo::Action","id":"read"}, "context":{},
            "entities":[{"uid":{"type":"Demo::User","id":"a"}, "parents":[], "attrs":{
                "a":{"type":"Demo::String","id":"s"}, "b":"Demo::String::s",
                "c":{"type":"Other::User","id":"o"}, "d":{"type":"Global","id":"g"},
                "e":"127.0.0.1"
            }}]
        })),
        &schema,
    )?;
    let policies = parse_policies(&[r#"permit(principal, action, resource) when {
        principal.a == Demo::String::"s" && principal.b == "Demo::String::s" &&
        principal.c == Other::User::"o" && principal.d == Global::"g" &&
        principal.e == ip("127.0.0.1")
    };"#
    .into()])?;
    check_conditional_program(
        compile_to_program(&policies)?,
        &input,
        "cedar.authorize",
        Some(Value::from(1)),
    )?;
    Ok(())
}

#[test]
fn cedar_schema_normalization_rejects_malformed_and_unknown_types() -> anyhow::Result<()> {
    use regorus::languages::cedar::input::{from_value, from_value_with_schema, Schema};
    for text in [
        "entity User = { manager: Missing };",
        "type A = Set<B>; type B = { a: A };",
        "type A = B; type B = A;",
        "entity User = { a: String, a: Long };",
        "entity User; entity User;",
        "namespace __cedar { entity User; }",
        "entity User = { a: String;",
        "entity User; trailing",
        "external entity User;",
    ] {
        assert!(Schema::from_cedar_str(text).is_err(), "{text}");
    }
    for text in [
        r#"{"":{"commonTypes":{"A":{"type":"B"},"B":{"type":"A"}}}}"#,
        r#"{"":{"entityTypes":{"User":{"shape":{"type":"Bogus"}}}}}"#,
        r#"{"":{"entityTypes":{"User":{"shape":{"type":"Record"}}}}}"#,
        r#"{"":{"entityTypes":{"User":{"shape":{"type":"Extension","name":"bogus"}}}}}"#,
        r#"{"":{"entityTypes":{"User":{"external":true}}}}"#,
        r#"{"":{"entityTypes":{"User":{"shape":{"type":"Record","attributes":{},"unknown":true}}}}}"#,
        r#"{"":{"commonTypes":{"A":{"type":"Set","element":{"type":"String"},"required":"yes"}}}}"#,
    ] {
        assert!(Schema::from_json_str(text).is_err(), "{text}");
    }
    let schema = Schema::from_cedar_str(
        "entity User = { manager: User, nested: Set<{user: User}>, address?: ipaddr }; action read;",
    )?;
    let base = serde_json::json!({
        "principal":{"type":"User","id":"a"}, "resource":{"type":"User","id":"a"},
        "action":{"type":"Action","id":"read"}, "context":{},
        "entities":[{"uid":{"type":"User","id":"a"}, "parents":[],
            "attrs":{"manager":{"type":"User","id":"b"}, "nested":[]}}]
    });
    for invalid in [
        serde_json::json!({"type":"User"}),
        serde_json::json!({"type":"User","id":7}),
        serde_json::json!({"type":"User ","id":"a"}),
        serde_json::json!({"type":"User::::Other","id":"a"}),
        serde_json::json!({"type":"__cedar::User","id":"a"}),
        serde_json::json!("User::b"),
        serde_json::json!({"__entity":{"type":"User","id":"a"},"extra":true}),
    ] {
        let mut raw = base.clone();
        raw["entities"][0]["attrs"]["manager"] = invalid.clone();
        assert!(
            from_value_with_schema(Value::from(raw), &schema).is_err(),
            "{invalid}"
        );
        let mut raw = base.clone();
        raw["context"]["explicit"] = serde_json::json!({"__entity":invalid});
        assert!(from_value(Value::from(raw)).is_err(), "{invalid}");
    }
    let mut unknown_reference = base.clone();
    unknown_reference["entities"][0]["attrs"]["manager"] =
        serde_json::json!({"type":"Unknown","id":"a"});
    assert!(from_value_with_schema(Value::from(unknown_reference), &schema).is_err());
    let mut unknown = base.clone();
    unknown["entities"][0]["uid"]["type"] = serde_json::json!("Unknown");
    assert!(from_value_with_schema(Value::from(unknown), &schema).is_err());
    let mut unknown_without_attrs = base.clone();
    unknown_without_attrs["entities"] = serde_json::json!([{"uid":{"type":"Unknown","id":"a"}}]);
    assert!(from_value_with_schema(Value::from(unknown_without_attrs), &schema).is_err());
    for bad in [
        serde_json::json!("not an IP"),
        serde_json::json!({"fn":"unknown","arg":"1s"}),
        serde_json::Value::Null,
    ] {
        let mut raw = base.clone();
        raw["entities"][0]["attrs"]["address"] = bad;
        assert!(from_value_with_schema(Value::from(raw), &schema).is_err());
    }
    let mut nested = base;
    nested["entities"][0]["attrs"]["nested"] = serde_json::json!([{"user":{"id":"b"}}]);
    assert!(from_value_with_schema(Value::from(nested), &schema).is_err());
    Ok(())
}

#[test]
fn cedar_register_lifetimes_across_long_branches_and_frames() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let mut input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Photo", "id": "one"}},
            "context": {"choose": true, "n": 7},
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                 "attrs": {"n": 7}, "tags": {"n": 7}},
                {"uid": {"__entity": {"type": "Photo", "id": "one"}},
                 "attrs": {"n": 11}}
            ]
        }"#,
    )?;
    let term = r#"((if context.choose then
        {a: [principal.n, context.n], b: action, c: resource.n}
        else {a: [context.n], b: principal, c: 0}).a.contains(7)
        && (false || principal.getTag("n") == 7)
        && (if false then context.missing else
            decimal("1.2").lessThan(decimal("2.0"))))"#;
    for choose in [true, false] {
        input
            .as_object_mut()?
            .get_mut(&Value::from("context"))
            .ok_or_else(|| anyhow::anyhow!("missing context"))?
            .as_object_mut()?
            .insert(Value::from("choose"), Value::from(choose));
        let repeated = vec![term; 40].join(" && ");
        for (tail, expected) in [
            ("true", Some(Value::from(1))),
            ("false", Some(Value::from(0))),
            ("context.missing", None),
        ] {
            let policies = parse_policies(&[format!(
                "permit(principal, action, resource) when {{ {repeated} && {tail} }};"
            )])?;
            check_conditional_program(
                compile_to_program(&policies)?,
                &input,
                "cedar.authorize",
                expected,
            )?;
        }

        let addend = "(if context.choose then principal.n else resource.n)";
        let sum = vec![addend; 80].join(" + ");
        let source = Source::from_contents(
            "long-expression.cedar".into(),
            format!("{{sum: {sum}, preserved: [principal, action, resource, context.n]}}"),
        )?;
        let expr = Parser::new(&source)?.parse_expression()?;
        let expected = Value::from(std::collections::BTreeMap::from([
            (
                Value::from("sum"),
                Value::from(if choose { 560 } else { 880 }),
            ),
            (
                Value::from("preserved"),
                Value::from(vec![
                    Value::Entity("User".into(), "alice".into()),
                    Value::Entity("Action".into(), "read".into()),
                    Value::Entity("Photo".into(), "one".into()),
                    Value::from(7),
                ]),
            ),
        ]));
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            Some(expected),
        )?;
    }
    Ok(())
}

#[test]
fn cedar_register_lifetimes_across_long_member_and_has_paths() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let mut nested = Value::from(7);
    for _ in 0..80 {
        nested = Value::from(std::collections::BTreeMap::from([(
            Value::from("a"),
            nested,
        )]));
    }
    let input = Value::from(std::collections::BTreeMap::from([
        (Value::from("context"), nested),
        (
            Value::from("entities"),
            Value::from(std::collections::BTreeMap::<Value, Value>::new()),
        ),
    ]));
    let path = vec!["a"; 80].join(".");
    let offsets = ".offset(duration(\"1ms\"))".repeat(140);
    for (expression, expected) in [
        (format!("context has {path}"), Some(Value::Bool(true))),
        (
            format!("context has {path}.missing"),
            None,
        ),
        (
            format!("context has missing.{path}"),
            Some(Value::Bool(false)),
        ),
        (
            format!("context.{path}"),
            Some(Value::from(7)),
        ),
        (
            format!(
                "datetime(\"2024-01-01T00:00:00Z\"){offsets} == datetime(\"2024-01-01T00:00:00.140Z\")"
            ),
            Some(Value::Bool(true)),
        ),
    ] {
        let source = Source::from_contents("long-path.cedar".into(), expression)?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            expected,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_register_lifetimes_across_many_permits_and_forbids() -> anyhow::Result<()> {
    let input = cedar_input(
        r#"{"principal":{"__entity":{"type":"User","id":"alice"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Photo","id":"one"}},
        "context":{},"entities":[]}"#,
    )?;
    for deny in [false, true] {
        let mut policies =
            vec!["permit(principal, action, resource) when { true };".to_owned(); 140];
        policies.extend(vec![
            "forbid(principal, action, resource) when { false };"
                .to_owned();
            140
        ]);
        if deny {
            policies.push("forbid(principal, action, resource);".to_owned());
        }
        check_conditional_program(
            compile_to_program(&parse_policies(&[policies.join("\n")])?)?,
            &input,
            "cedar.authorize",
            Some(Value::from(if deny { 0 } else { 1 })),
        )?;
    }
    Ok(())
}

#[test]
fn cedar_register_lifetimes_preserve_live_collection_elements() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let input = cedar_input(
        r#"{"principal":{"__entity":{"type":"User","id":"alice"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Photo","id":"one"}},
        "context":{"n":7},"entities":[]}"#,
    )?;
    let elements = (0..160)
        .map(|n| format!("{{v: context.n + {n}, nested: [context.n, {n}]}}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = Source::from_contents("live-elements.cedar".into(), format!("[{elements}]"))?;
    let expr = Parser::new(&source)?.parse_expression()?;
    let expected = Value::from(
        (0..160)
            .map(|n| {
                Value::from(std::collections::BTreeMap::from([
                    (Value::from("v"), Value::from(7 + n)),
                    (
                        Value::from("nested"),
                        Value::from(vec![Value::from(7), Value::from(n)]),
                    ),
                ]))
            })
            .collect::<Vec<_>>(),
    );
    check_conditional_program(
        compile_expr_to_program(&expr)?,
        &input,
        "cedar.evaluate",
        Some(expected),
    )?;

    // ArrayCreate consumes every evaluated element at once; without spilling,
    // a frame exceeding the register window must error, not alias live values.
    let elements = (0..300)
        .map(|n| format!("context.n + {n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = Source::from_contents("oversized-frame.cedar".into(), format!("[{elements}]"))?;
    let expr = Parser::new(&source)?.parse_expression()?;
    let error = compile_expr_to_program(&expr).expect_err("live frame must not be truncated");
    assert!(error.to_string().contains("register overflow"));
    Ok(())
}

fn parse_policies(
    policies: &[String],
) -> anyhow::Result<Vec<regorus::languages::cedar::ast::Policy>> {
    let mut out = Vec::new();
    for (idx, policy) in policies.iter().enumerate() {
        let source = Source::from_contents(format!("policy_{idx}.cedar"), policy.clone())?;
        let mut parser = Parser::new(&source).map_err(|err| anyhow::anyhow!(err))?;
        let mut parsed = parser.parse().map_err(|err| anyhow::anyhow!(err))?;
        out.append(&mut parsed);
    }
    Ok(out)
}

fn run_yaml(file: &str) -> anyhow::Result<()> {
    let yaml_str = fs::read_to_string(file)?;
    let test: YamlTest = yaml_serde::from_str(&yaml_str)?;

    for case in test.cases {
        if case.skip == Some(true) {
            continue;
        }

        let policies = match parse_policies(&case.policies) {
            Ok(policies) => policies,
            Err(err) => {
                if let Some(expected) = case.error.as_ref() {
                    let message = err.to_string();
                    if !message.contains(expected) {
                        anyhow::bail!(
                            "case '{}' error '{}' does not contain '{}'",
                            case.note,
                            message,
                            expected
                        );
                    }
                    continue;
                }
                return Err(err);
            }
        };

        let program = match compile_to_program(&policies) {
            Ok(program) => program,
            Err(err) => {
                if let Some(expected) = case.error.as_ref() {
                    let message = err.to_string();
                    if !message.contains(expected) {
                        anyhow::bail!(
                            "case '{}' error '{}' does not contain '{}'",
                            case.note,
                            message,
                            expected
                        );
                    }
                    continue;
                }
                return Err(err.into());
            }
        };

        let listing = generate_assembly_listing(&program, &AssemblyListingConfig::default());
        println!("\n=== Cedar case: {} ===\n{}", case.note, listing);

        let mut vm = RegoVM::new();
        if case.use_cache {
            vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
        }
        vm.set_strict_builtin_errors(true);
        vm.load_program(Arc::new(program));
        vm.set_input(regorus::languages::cedar::input::from_value(
            case.input.clone(),
        )?);

        let result = vm.execute_entry_point_by_name("cedar.authorize");

        match result {
            Ok(value) => match &case.want_result {
                Some(expected) => {
                    let expected_value = match expected.as_str() {
                        "permit" => Value::from(1u64),
                        "deny" => Value::from(0u64),
                        _ => anyhow::bail!(
                            "case '{}' has unsupported want_result '{}'",
                            case.note,
                            expected
                        ),
                    };

                    if value != expected_value {
                        anyhow::bail!(
                            "case '{}' expected {}, got {}",
                            case.note,
                            expected_value,
                            value
                        );
                    }
                }
                None => {
                    anyhow::bail!("case '{}' expected error but got success", case.note);
                }
            },
            Err(err) => match &case.error {
                Some(expected) => {
                    let message = err.to_string();
                    if !message.contains(expected) {
                        anyhow::bail!(
                            "case '{}' error '{}' does not contain '{}'",
                            case.note,
                            message,
                            expected
                        );
                    }
                }
                None => return Err(err.into()),
            },
        }
    }

    Ok(())
}

#[test_resources("tests/rvm/cedar/**/*.yaml")]
fn run(path: &str) {
    run_yaml(path).unwrap();
}

#[test]
fn cedar_set_contains_uses_element_equality() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};

    let mut input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Photo", "id": "vacation"}},
            "context": {
                "photo": {"filetype": "PNG"},
                "records": [{"tags": [1, 2, 1], "name": "a"}],
                "record": {"name": "a", "tags": [2, 1]},
                "different": {"name": "a", "tags": [1]},
                "extra": {"name": "a", "tags": [1, 2], "extra": true},
                "invalid": [1, null]
            },
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                    "parents": [{"__entity": {"type": "Group", "id": "friends"}}],
                    "attrs": {"formats": ["JPEG", "PNG"]}
                },
                {"uid": {"__entity": {"type": "Group", "id": "friends"}},
                    "parents": [{"__entity": {"type": "Group", "id": "all"}}]}
            ]
        }"#,
    )?;
    let context = input
        .as_object_mut()?
        .get_mut(&Value::from("context"))
        .ok_or_else(|| anyhow::anyhow!("missing context"))?
        .as_object_mut()?;
    context.insert(
        Value::from("nativeSet"),
        Value::from(std::collections::BTreeSet::from([
            Value::from(1),
            Value::from(2),
        ])),
    );

    for (condition, forbid, expected) in [
        (
            "[\"JPEG\", \"PNG\"].contains(context.photo.filetype)",
            false,
            Some(1_u64),
        ),
        ("[\"JPEG\", \"PNG\"].contains(\"RAW\")", false, Some(0)),
        ("[].contains(1)", false, Some(0)),
        ("[1, 1, 2].contains(1)", false, Some(1)),
        ("[1].contains(\"1\")", false, Some(0)),
        ("[1].contains(true)", false, Some(0)),
        ("[false, true].contains(false)", false, Some(1)),
        ("[principal].contains(principal)", false, Some(1)),
        ("[Group::\"friends\"].contains(principal)", false, Some(0)),
        ("[Group::\"all\"].contains(principal)", false, Some(0)),
        ("[principal].contains(Group::\"all\")", false, Some(0)),
        (
            "[User::\"absent\"].contains(User::\"absent\")",
            false,
            Some(1),
        ),
        ("principal.formats.contains(\"PNG\")", false, Some(1)),
        ("context.nativeSet.contains(2)", false, Some(1)),
        ("[[1, 2, 1]].contains([2, 1])", false, Some(1)),
        ("[[1, 2]].contains([1, 2, 3])", false, Some(0)),
        ("[[1, 2]].contains([1])", false, Some(0)),
        ("[[1, 2]].contains(context.nativeSet)", false, Some(1)),
        ("[context.nativeSet].contains([2, 1, 2])", false, Some(1)),
        ("[[[1, 2], [3]]].contains([[3, 3], [2, 1]])", false, Some(1)),
        ("context.records.contains(context.record)", false, Some(1)),
        (
            "context.records.contains(context.different)",
            false,
            Some(0),
        ),
        ("context.records.contains(context.extra)", false, Some(0)),
        ("context.records.contains([context.record])", false, Some(0)),
        ("[\"PNG\"].contains(context.photo.filetype)", true, Some(0)),
        ("[\"JPEG\"].contains(context.photo.filetype)", true, Some(1)),
        ("context.missing.contains(1)", true, None),
        ("[].contains(context.missing)", true, None),
        ("[1, context.missing].contains(1)", true, None),
        ("context.invalid.contains(1)", true, None),
        ("[].contains(context.invalid)", true, None),
        ("(1).contains(1)", true, None),
        ("\"PNG\".contains(\"P\")", true, None),
        ("context.record.contains(\"name\")", true, None),
    ] {
        let effect = if forbid { "forbid" } else { "permit" };
        let mut policies = vec![format!(
            "{effect}(principal, action, resource) when {{ {condition} }};"
        )];
        if forbid {
            policies.push("permit(principal, action, resource);".into());
        }
        let program = compile_to_program(&parse_policies(&policies)?)?;
        let json =
            Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?;
        let binary = match Program::deserialize_binary(
            &program.serialize_binary().map_err(anyhow::Error::msg)?,
        )
        .map_err(anyhow::Error::msg)?
        {
            DeserializationResult::Complete(program) => program,
            DeserializationResult::Partial(_) => anyhow::bail!("unexpected partial program"),
        };
        for program in [program, json, binary] {
            for strict in [false, true] {
                let mut vm = RegoVM::new();
                vm.set_strict_builtin_errors(strict);
                vm.load_program(Arc::new(program.clone()));
                vm.set_input(input.clone());
                let result = vm.execute_entry_point_by_name("cedar.authorize");
                if let Some(expected) = expected {
                    assert_eq!(result?, Value::from(expected), "{condition}");
                } else {
                    assert!(result.is_err(), "{condition}: {result:?}");
                }
            }
        }
    }

    for (condition, expected) in [
        ("[].contains()", "expects 1 argument"),
        ("[].contains(1, 2)", "expects 1 argument"),
        ("\"a\".startsWith(\"a\")", "member call not supported"),
    ] {
        let policies = parse_policies(&[format!(
            "permit(principal, action, resource) when {{ {condition} }};"
        )])?;
        let error = compile_to_program(&policies).expect_err(condition);
        assert!(error.to_string().contains(expected), "{condition}: {error}");
    }
    Ok(())
}

#[test]
fn cedar_remaining_set_methods_use_strict_element_equality() -> anyhow::Result<()> {
    let mut input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice::part"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Photo", "id": "vacation"}},
            "context": {
                "invalid": [1, null],
                "null": null,
                "fraction": 1.5,
                "tooLarge": 9223372036854775808,
                "record": {"type": "User", "id": "alice::part"}
            },
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice::part"}},
                    "parents": [{"__entity": {"type": "Group", "id": "friends"}}],
                    "attrs": {"values": [1, 2]}
                },
                {"uid": {"__entity": {"type": "Group", "id": "friends"}},
                    "parents": [{"__entity": {"type": "Group", "id": "all"}}]}
            ]
        }"#,
    )?;
    let context = input
        .as_object_mut()?
        .get_mut(&Value::from("context"))
        .ok_or_else(|| anyhow::anyhow!("missing context"))?
        .as_object_mut()?;
    context.insert(
        Value::from("native"),
        Value::from(std::collections::BTreeSet::from([
            Value::from(1),
            Value::from(2),
        ])),
    );
    context.insert(
        Value::from("emptyNative"),
        Value::from(std::collections::BTreeSet::<Value>::new()),
    );
    context.insert(Value::from("undefined"), Value::Undefined);
    context.insert(
        Value::from("badKeys"),
        Value::from(std::collections::BTreeMap::from([(
            Value::from(1),
            Value::from(true),
        )])),
    );

    for (condition, expected) in [
        ("[].containsAll([])", true),
        ("[1].containsAll([])", true),
        ("[].containsAll([1])", false),
        ("[].containsAny([])", false),
        ("[1].containsAny([])", false),
        ("[].containsAny([1])", false),
        ("[1, 2, 1].containsAll([2, 1, 2])", true),
        ("[1, 2].containsAll([1, 3])", false),
        ("[1, 2].containsAny([3, 2, 2])", true),
        ("[1, 2].containsAny([3, 4])", false),
        (r#"[1, true, "1"].containsAll(["1", true, 1])"#, true),
        (r#"[1].containsAll(["1"])"#, false),
        ("[1].containsAny([true])", false),
        ("[[1, 2, 1]].containsAll([[2, 1], [1, 2, 2]])", true),
        ("[[[1, 2], [3]]].containsAny([[[3, 3], [2, 1]]])", true),
        ("[[1, 2]].containsAny([[1], [1, 2, 3]])", false),
        (
            r#"[{tags: [1, 2, 1], name: "a"}].containsAll([{name: "a", tags: [2, 1]}])"#,
            true,
        ),
        ("[{a: 1}].containsAny([{a: 1, b: 2}, {}])", false),
        ("[{a: 1}].containsAll([[{a: 1}]])", false),
        ("context.native.containsAll([2, 1, 2])", true),
        ("[1, 2].containsAll(context.native)", true),
        ("context.native.containsAny(context.native)", true),
        ("[context.native].containsAny([[2, 1]])", true),
        ("principal.values.containsAll(context.native)", true),
        ("[principal].containsAll([principal])", true),
        (r#"[User::"absent"].containsAny([User::"absent"])"#, true),
        (r#"[Group::"friends"].containsAny([principal])"#, false),
        (r#"[Group::"all"].containsAll([principal])"#, false),
        (r#"[principal].containsAny(["User::alice::part"])"#, false),
        (r#"["User::alice::part"].containsAll([principal])"#, false),
        ("[principal].containsAny([context.record])", false),
        (
            r#"[[principal, 1]].containsAll([[1, User::"alice::part"]])"#,
            true,
        ),
        (
            r#"[{owner: principal}].containsAny([{owner: "User::alice::part"}])"#,
            false,
        ),
        ("[].isEmpty()", true),
        ("[1, 1].isEmpty()", false),
        ("[[]].isEmpty()", false),
        ("context.emptyNative.isEmpty()", true),
        ("context.native.isEmpty()", false),
        ("principal.values.isEmpty()", false),
        ("[1, {}, [], principal].isEmpty()", false),
        ("false && context.missing.isEmpty()", false),
        ("true || [].containsAll(context.missing)", true),
        (
            "(if [].isEmpty() then context.native else context.missing).containsAll([2])",
            true,
        ),
        (
            "[{a: [1, 2]}].containsAny([{a: [2, 1, 2]}]) && context.native.containsAll([1])",
            true,
        ),
    ] {
        for forbid in [false, true] {
            let effect = if forbid { "forbid" } else { "permit" };
            let mut policies = vec![format!(
                "{effect}(principal, action, resource) when {{ {condition} }};"
            )];
            if forbid {
                policies.push("permit(principal, action, resource);".into());
            }
            let program = compile_to_program(&parse_policies(&policies)?)?;
            check_conditional_program(
                program,
                &input,
                "cedar.authorize",
                Some(Value::from(u64::from(expected != forbid))),
            )
            .map_err(|error| anyhow::anyhow!("{effect}: {condition}: {error:#}"))?;
        }
    }

    for condition in [
        "context.missing.isEmpty()",
        "[context.missing].isEmpty()",
        "[{a: context.missing}].isEmpty()",
        "[1, context.missing].containsAny([1])",
        "[1].containsAny([1, context.missing])",
        "[].containsAll([context.missing])",
        "[].containsAny(context.missing)",
        "context.invalid.containsAll([])",
        "context.invalid.containsAny([1])",
        "[1].containsAny(context.invalid)",
        "[].containsAny(context.invalid)",
        "[].containsAll(context.invalid)",
        "[context.invalid].containsAny([[1]])",
        "[{a: context.invalid}].containsAll([])",
        "context.invalid.isEmpty()",
        "[context.undefined].isEmpty()",
        "[context.badKeys].containsAll([])",
        "[].containsAny([context.badKeys])",
        "[context.fraction].containsAll([])",
        "[].containsAny([context.tooLarge])",
    ]
    .into_iter()
    .map(String::from)
    .chain(
        [
            "1",
            "true",
            "\"\"",
            "{}",
            "principal",
            "context.null",
            "context.undefined",
            "context.fraction",
            "context.tooLarge",
        ]
        .into_iter()
        .flat_map(|value| {
            [
                format!("({value}).containsAll([])"),
                format!("({value}).containsAny([])"),
                format!("[].containsAll({value})"),
                format!("[].containsAny({value})"),
                format!("({value}).isEmpty()"),
            ]
        }),
    ) {
        let policies = parse_policies(&[
            "permit(principal, action, resource);".into(),
            format!("forbid(principal, action, resource) when {{ {condition} }};"),
        ])?;
        check_conditional_program(
            compile_to_program(&policies)?,
            &input,
            "cedar.authorize",
            None,
        )
        .map_err(|error| anyhow::anyhow!("{condition}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_set_methods_reject_wrong_arity() -> anyhow::Result<()> {
    for (condition, expected) in [
        ("[].containsAll()", "`containsAll` expects 1 argument"),
        ("[].containsAll([], [])", "`containsAll` expects 1 argument"),
        ("[].containsAny()", "`containsAny` expects 1 argument"),
        ("[].containsAny([], [])", "`containsAny` expects 1 argument"),
        ("[].isEmpty(1)", "`isEmpty` expects 0 argument"),
        ("[].isEmpty([], [])", "`isEmpty` expects 0 argument"),
    ] {
        let policies = parse_policies(&[format!(
            "permit(principal, action, resource) when {{ {condition} }};"
        )])?;
        let error = compile_to_program(&policies).expect_err(condition);
        assert!(error.to_string().contains(expected), "{condition}: {error}");
    }
    Ok(())
}

#[test]
fn cedar_expression_entity_membership() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};

    let mut input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Photo", "id": "vacation"}},
            "context": {
                "subject": {"__entity": {"type": "User", "id": "alice"}},
                "ancestor": {"__entity": {"type": "Group", "id": "all"}},
                "targets": [{"__entity": {"type": "Group", "id": "other"}},
                    {"__entity": {"type": "Group", "id": "all"}}],
                "invalid": [{"__entity": {"type": "User", "id": "alice"}}, 1]
            },
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                    "parents": [{"__entity": {"type": "Group", "id": "friends"}}],
                    "attrs": {"groups": [{"__entity": {"type": "Group", "id": "all"}}],
                        "manager": {"__entity": {"type": "User", "id": "bob"}}}
                },
                {"uid": {"__entity": {"type": "Group", "id": "friends"}},
                    "parents": [{"__entity": {"type": "Group", "id": "all"}}]},
                {"uid": {"__entity": {"type": "Photo", "id": "vacation"}},
                    "attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}}}
            ]
        }"#,
    )?;
    input
        .as_object_mut()?
        .get_mut(&Value::from("context"))
        .ok_or_else(|| anyhow::anyhow!("missing context"))?
        .as_object_mut()?
        .insert(
            Value::from("nativeSet"),
            Value::from(std::collections::BTreeSet::from([Value::Entity(
                "Group".into(),
                "all".into(),
            )])),
        );

    for (condition, forbid, expected) in [
        ("principal in [User::\"alice\"]", false, Ok(1_u64)),
        ("principal in [User::\"bob\", principal]", false, Ok(1)),
        ("principal in ((([principal])))", false, Ok(1)),
        ("principal in [User::\"bob\"]", false, Ok(0)),
        ("principal in []", false, Ok(0)),
        ("principal in [Group::\"friends\"]", false, Ok(1)),
        ("principal in [Group::\"all\"]", false, Ok(1)),
        ("Group::\"all\" in [principal]", false, Ok(0)),
        ("principal == Group::\"all\"", false, Ok(0)),
        (
            "principal in [Group::\"other\", Group::\"all\", Group::\"all\"]",
            false,
            Ok(1),
        ),
        (
            "principal in [Group::\"all\", Group::\"other\"]",
            false,
            Ok(1),
        ),
        ("User::\"absent\" in [User::\"absent\"]", false, Ok(1)),
        ("User::\"absent\" in [Group::\"all\"]", false, Ok(0)),
        ("context.subject in [context.ancestor]", false, Ok(1)),
        ("resource.owner in [principal]", false, Ok(1)),
        ("principal in context.targets", false, Ok(1)),
        ("principal in context.nativeSet", false, Ok(1)),
        ("principal in principal.groups", false, Ok(1)),
        ("principal.manager in [principal]", false, Ok(0)),
        ("principal is User in [Group::\"all\"]", false, Ok(1)),
        ("principal in [Group::\"all\"]", true, Ok(0)),
        ("principal in [Group::\"other\"]", true, Ok(1)),
        ("principal in [principal, 1]", true, Err("expects entity")),
        ("principal in [1, principal]", true, Err("expects entity")),
        ("principal in context.invalid", true, Err("expects entity")),
        (
            "principal in [principal, context.missing]",
            true,
            Err("Assertion failed"),
        ),
        ("principal in 1", true, Err("expects entity")),
        ("1 in []", true, Err("expects entity")),
        ("principal in [context]", true, Err("expects entity")),
    ] {
        let effect = if forbid { "forbid" } else { "permit" };
        let mut policies = vec![format!(
            "{effect}(principal, action, resource) when {{ {condition} }};"
        )];
        if forbid {
            policies.push("permit(principal, action, resource);".into());
        }
        let program = compile_to_program(&parse_policies(&policies)?)?;
        let json =
            Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?;
        let binary = match Program::deserialize_binary(
            &program.serialize_binary().map_err(anyhow::Error::msg)?,
        )
        .map_err(anyhow::Error::msg)?
        {
            DeserializationResult::Complete(program) => program,
            DeserializationResult::Partial(_) => anyhow::bail!("unexpected partial program"),
        };
        for program in [program, json, binary] {
            for use_cache in [false, true] {
                let mut vm = RegoVM::new();
                if use_cache {
                    vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
                }
                vm.set_strict_builtin_errors(true);
                vm.load_program(Arc::new(program.clone()));
                vm.set_input(input.clone());
                let result = vm.execute_entry_point_by_name("cedar.authorize");
                match expected {
                    Ok(expected) => assert_eq!(result?, Value::from(expected), "{condition}"),
                    Err(expected) => {
                        let error = result.expect_err(condition);
                        assert!(error.to_string().contains(expected), "{condition}: {error}");
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_attribute_chains_preserve_records_entities_and_errors() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Photo", "id": "vacation"}},
            "context": {
                "account": {"__entity": {"type": "Account", "id": "alice"}},
                "record": {"type": "User", "id": "alice"},
                "wrapped": {"attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}}}
            },
            "entities": [
                {"uid": {"__entity": {"type": "Photo", "id": "vacation"}},
                    "attrs": {"account": {"__entity": {"type": "Account", "id": "alice"}}}},
                {"uid": {"__entity": {"type": "Account", "id": "alice"}}, "attrs": {
                    "owner": {"__entity": {"type": "User", "id": "alice"}},
                    "details": {"contact info": {"manager": {"__entity": {"type": "User", "id": "alice"}}}},
                    "missing": {"__entity": {"type": "User", "id": "absent"}}
                }},
                {"uid": {"__entity": {"type": "User", "id": "alice"}}, "attrs": {"name": "Alice"}}
            ]
        }"#,
    )?;
    for (condition, forbid, expected) in [
        (
            "resource.account.owner.name == \"Alice\"",
            false,
            Some(1_u64),
        ),
        (
            "resource[\"account\"].details[\"contact info\"][\"manager\"].name == \"Alice\"",
            false,
            Some(1),
        ),
        ("(context.account).owner == principal", false, Some(1)),
        ("resource.account.owner == principal", true, Some(0)),
        (
            "context.record.type == \"User\" && context.record.id == \"alice\"",
            false,
            Some(1),
        ),
        ("context.wrapped.attrs.owner == principal", false, Some(1)),
        (
            "resource.account.missing == User::\"absent\"",
            false,
            Some(1),
        ),
        ("resource.account has nonexistent", true, Some(1)),
        ("resource.account.missing.name == \"Alice\"", true, None),
        ("resource.account.nonexistent.name == \"Alice\"", true, None),
        (
            "resource.account.details.nonexistent == \"Alice\"",
            true,
            None,
        ),
        ("context.wrapped.owner == principal", true, None),
    ] {
        let effect = if forbid { "forbid" } else { "permit" };
        let mut policies = vec![format!(
            "{effect}(principal, action, resource) when {{ {condition} }};"
        )];
        if forbid {
            policies.push("permit(principal, action, resource);".into());
        }
        let program = compile_to_program(&parse_policies(&policies)?)?;
        let json =
            Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?;
        let binary = match Program::deserialize_binary(
            &program.serialize_binary().map_err(anyhow::Error::msg)?,
        )
        .map_err(anyhow::Error::msg)?
        {
            DeserializationResult::Complete(program) => program,
            DeserializationResult::Partial(_) => anyhow::bail!("unexpected partial program"),
        };
        for program in [program, json, binary] {
            let mut vm = RegoVM::new();
            vm.set_strict_builtin_errors(true);
            vm.load_program(Arc::new(program));
            vm.set_input(input.clone());
            let result = vm.execute_entry_point_by_name("cedar.authorize");
            if let Some(expected) = expected {
                assert_eq!(result?, Value::from(expected), "{condition}");
            } else {
                let error = result.expect_err(condition);
                assert!(
                    error.to_string().contains("Assertion failed"),
                    "{condition}: {error}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_long_lines_preserve_spans_and_round_trip() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    for width in [1023, 1024, 1025, 65_536] {
        let text = format!("{}true", " ".repeat(width - 4));
        let source = Source::from_contents("wide.cedar".into(), text.clone())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        let span = expr.span();
        assert_eq!((span.line, span.col as usize), (1, width - 3));
        assert_eq!((span.start as usize, span.end as usize), (width - 4, width));
        assert_eq!(span.text(), "true");
        let program = compile_expr_to_program(&expr)?;
        assert_eq!(program.sources[0].content, text);
        assert!(program.instruction_spans.iter().flatten().any(|span| {
            span.source_index == 0 && span.line == 1 && span.column == width - 3 && span.length == 4
        }));
        check_conditional_program(
            program,
            &Value::new_object(),
            "cedar.evaluate",
            Some(Value::from(true)),
        )?;
    }
    let policies = parse_policies(&[format!(
        "{}permit(principal, action, resource) when {{ context.missing }};",
        " ".repeat(2048)
    )])?;
    check_conditional_program(
        compile_to_program(&policies)?,
        &Value::from_json_str(r#"{"context": {}}"#)?,
        "cedar.authorize",
        None,
    )?;
    Ok(())
}

#[test]
fn cedar_long_unicode_lines_preserve_byte_offsets_and_newlines() -> anyhow::Result<()> {
    use regorus::languages::cedar::ast::Expr;
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let wide = "é東京😀".repeat(600);
    for newline in ["\n", "\r\n"] {
        // Literal strings may span LF lines; CRLF is whitespace between tokens.
        let literal = format!("\"{wide}\n{wide}\"");
        let text = format!("  {literal}{newline}\t == {literal}");
        let source = Source::from_contents("unicode.cedar".into(), text.clone())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        let Expr::Bin { left, right, .. } = &expr else {
            anyhow::bail!("expected comparison")
        };
        for (expr, start, line, col) in [
            (left, 3, 1, 4),
            (right, 2 + literal.len() + newline.len() + 6, 3, 10),
        ] {
            let Expr::Member { expr, .. } = &**expr else {
                anyhow::bail!("expected member")
            };
            let Expr::Str { span, value } = &**expr else {
                anyhow::bail!("expected string")
            };
            assert_eq!(span.text(), format!("{wide}\n{wide}"));
            assert_eq!(value, &Value::from(format!("{wide}\n{wide}")));
            assert_eq!((span.line, span.col), (line, col));
            assert_eq!(span.start as usize, start);
            assert_eq!(span.end as usize, start + literal.len() - 2);
            assert_eq!(&text[span.start as usize..span.end as usize], span.text());
        }
        let program = compile_expr_to_program(&expr)?;
        assert_eq!(program.sources[0].content, text);
        assert!(program.instruction_spans.iter().flatten().any(|span| {
            span.line == 3 && span.column == 10 && span.length == wide.len() * 2 + 1
        }));
        check_conditional_program(
            program,
            &Value::new_object(),
            "cedar.evaluate",
            Some(Value::from(true)),
        )?;
    }

    let text = format!("\"{wide}\" == true");
    let source = Source::from_contents("unicode.cedar".into(), text)?;
    let Expr::Bin { right, .. } = Parser::new(&source)?.parse_expression()? else {
        anyhow::bail!("expected comparison")
    };
    assert_eq!(right.span().col as usize, wide.len() + 7);
    assert_eq!(right.span().start as usize, wide.len() + 6);
    assert_eq!(right.span().text(), "true");
    Ok(())
}

#[test]
fn cedar_long_line_errors_retain_locations_and_resource_guards() -> anyhow::Result<()> {
    for prefix in [
        " ".repeat(1024),
        format!("//{}\r\n{}", "é".repeat(600), " ".repeat(2048)),
    ] {
        let source = Source::from_contents("error.cedar".into(), format!("{prefix}true false"))?;
        let error = Parser::new(&source)?.parse_expression().unwrap_err();
        let span = error.span.as_ref().unwrap();
        let start = prefix.len() + 5;
        let line = prefix.bytes().filter(|b| *b == b'\n').count() + 1;
        let col = prefix.rsplit('\n').next().unwrap().len() + 6;
        assert_eq!((span.line as usize, span.col as usize), (line, col));
        assert_eq!((span.start as usize, span.end as usize), (start, start + 5));
        assert_eq!(span.text(), "false");
        assert!(error
            .to_string()
            .contains(&format!("error.cedar:{line}:{col}")));

        let source = Source::from_contents("escape.cedar".into(), format!("{prefix}\"\\q\""))?;
        let error = Parser::new(&source).unwrap_err().to_string();
        assert!(error.contains("invalid escape sequence"));
        assert!(error.contains(&format!("escape.cedar:{line}:{}", col - 4)));
    }

    assert!(
        Source::from_contents("big.cedar".into(), " ".repeat(1_048_577))
            .unwrap_err()
            .to_string()
            .contains("maximum allowed policy file size")
    );
    assert!(
        Source::from_contents("lines.cedar".into(), "\n".repeat(20_001))
            .unwrap_err()
            .to_string()
            .contains("maximum allowed line count")
    );
    let source = Source::from_contents(
        "deep.cedar".into(),
        format!(
            "{}{}true{}",
            " ".repeat(2048),
            "(".repeat(40),
            ")".repeat(40)
        ),
    )?;
    assert!(Parser::new(&source)?
        .parse_expression()
        .unwrap_err()
        .to_string()
        .contains("expression nesting exceeds"));
    Ok(())
}

#[test]
fn cedar_string_decoding_and_source_spans() -> anyhow::Result<()> {
    use regorus::languages::cedar::ast::Expr;

    for (literal, expected) in [
        (r#""\0\t\r\n\"\\\'\x41\x7f""#, "\0\t\r\n\"\\'A\x7f"),
        (
            r#""\u{16}\u{000041}\u{1_f600}\u{10ffff}""#,
            "\u{16}A😀\u{10ffff}",
        ),
        (r#""\u{0_}\u{d7ff}\u{e000}""#, "\0\u{d7ff}\u{e000}"),
        (r#""café東京😀""#, "café東京😀"),
        (r#""\\n\\u{41}""#, r"\n\u{41}"),
        ("\"line\n\t\0end\"", "line\n\t\0end"),
    ] {
        let source = Source::from_contents("string.cedar".into(), format!("{literal} == \"\""))?;
        let expr = Parser::new(&source)?.parse_expression()?;
        let Expr::Bin { left, right, .. } = expr else {
            anyhow::bail!("expected comparison")
        };
        let Expr::Member { expr, .. } = *left else {
            anyhow::bail!("expected member")
        };
        let Expr::Str { span, value } = *expr else {
            anyhow::bail!("expected string")
        };
        assert_eq!(value, Value::from(expected), "{literal}");
        assert_eq!(span.text(), &literal[1..literal.len() - 1]);
        assert_eq!((span.line, span.col, span.start), (1, 2, 1));
        assert_eq!(span.end as usize, literal.len() - 1);
        let Expr::Member { expr, .. } = *right else {
            anyhow::bail!("expected right member")
        };
        let Expr::Str { span, .. } = *expr else {
            anyhow::bail!("expected right string")
        };
        let prefix = format!("{literal} == \"");
        assert_eq!(span.start as usize, prefix.len());
        assert_eq!(
            span.line as usize,
            prefix.bytes().filter(|b| *b == b'\n').count() + 1
        );
        assert_eq!(
            span.col as usize,
            prefix.rsplit('\n').next().unwrap().len() + 1
        );
    }

    let policies =
        parse_policies(&[r#"@note("a\n\u{41}\0") permit(principal, action, resource);"#.into()])?;
    assert_eq!(policies[0].annotations[0].value, Value::from("a\nA\0"));
    Ok(())
}

#[test]
fn cedar_strings_reject_invalid_escapes() {
    for literal in [
        r#""\b""#,
        r#""\f""#,
        r#""\/""#,
        r#""\*""#,
        r#""\q""#,
        r#""\x""#,
        r#""\x1""#,
        r#""\xgg""#,
        r#""\x80""#,
        r#""\xff""#,
        r#""\u0041""#,
        r#""\u{}""#,
        r#""\u{_1}""#,
        r#""\u{g}""#,
        r#""\u{1""#,
        r#""\u{0000000}""#,
        r#""\u{d800}""#,
        r#""\u{dfff}""#,
        r#""\u{110000}""#,
        r#""\u{ffffff}""#,
        "\"truncated\\",
        "\"unclosed",
        "\"bare\rcarriage\"",
        "\"a\\\nb\"",
    ] {
        assert!(
            parse_policies(&[format!(
                "permit(principal, action, resource) when {{ {literal} == \"\" }};"
            )])
            .is_err(),
            "{literal:?}"
        );
    }
}

#[test]
fn scope_rejects_missing_components_and_qualifiers() {
    for policy in [
        "permit();",
        "permit(principal);",
        "permit(principal, action);",
        "permit(principal, action,);",
        "permit(principal action, resource);",
        "permit(principal, action resource);",
        "permit(principal, action, resource,);",
        "permit(principal, action, resource;",
        "permit(principal unexpected, action, resource);",
        "permit(principal, action unexpected, resource);",
        "permit(principal, action, resource unexpected);",
        "permit(principal ==, action, resource);",
        "permit(principal, action ==, resource);",
        "permit(principal, action, resource ==);",
        "permit(principal in, action, resource);",
        "permit(principal, action in, resource);",
        "permit(principal, action, resource in);",
        "permit(principal is, action, resource);",
        "permit(principal, action, resource is);",
    ] {
        assert!(parse_policies(&[policy.to_string()]).is_err(), "{policy}");
    }
}

#[test]
fn compiled_cedar_round_trips_with_contexted_builtins_and_source_spans() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};

    let policies = parse_policies(&[
        r#"permit(principal in Group::"editors", action, resource == File::"foo");"#.to_string(),
    ])?;
    let program = compile_to_program(&policies)?;
    let from_json =
        Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
            .map_err(anyhow::Error::msg)?;
    let from_binary =
        match Program::deserialize_binary(&program.serialize_binary().map_err(anyhow::Error::msg)?)
            .map_err(anyhow::Error::msg)?
        {
            DeserializationResult::Complete(program) => program,
            DeserializationResult::Partial(_) => {
                anyhow::bail!("Cedar bytecode needs recompilation")
            }
        };
    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "File", "id": "foo"}},
            "context": {},
            "entities": [{"uid": {"__entity": {"type": "User", "id": "alice"}},
                "parents": [{"__entity": {"type": "Group", "id": "editors"}}]}]
        }"#,
    )?;

    for program in [from_json, from_binary] {
        assert_eq!(program.sources.len(), 1);
        assert!(program
            .instruction_spans
            .iter()
            .flatten()
            .any(|span| { span.source_index == 0 && span.line == 1 && span.length > 0 }));
        let mut vm = RegoVM::new();
        vm.set_strict_builtin_errors(true);
        vm.load_program(Arc::new(program));
        vm.set_input(input.clone());
        assert_eq!(
            vm.execute_entry_point_by_name("cedar.authorize")?,
            Value::from(1_u64)
        );
    }

    Ok(())
}

fn cedar_input(json: &str) -> anyhow::Result<Value> {
    regorus::languages::cedar::input::from_value(Value::from_json_str(json)?)
}

fn cedar_tags_input() -> anyhow::Result<Value> {
    cedar_input(
        r#"{
        "principal":{"__entity":{"type":"Ns::User","id":"alice::part"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Doc","id":"spec"}},
        "context":{
            "key":"shared", "user":{"__entity":{"type":"Ns::User","id":"alice::part"}},
            "ordinary":{"type":"Ns::User","id":"alice::part","tags":{"shared":true}}
        },
        "entities":[
            {"uid":{"__entity":{"type":"Ns::User","id":"alice::part"}},
             "parents":[{"__entity":{"type":"Group","id":"staff"}}],
             "attrs":{"shared":"attribute","attributeOnly":1,"tags":{"ordinary":true}},
             "tags":{
                "shared":false,"tagOnly":0,"": "", "emptySet":[], "emptyRecord":{},
                "__entity":true,"__extn":false,"__expr":0,"a.b":"literal",
                "friend":{"__entity":{"type":"Ns::User::alice","id":"part"}},
                "nested":{"members":[{"__entity":{"type":"Ns::User","id":"alice::part"}}],
                    "values":[{"v":[1,2,1]}, {"v":[3]}]},
                "ip":{"__extn":{"fn":"ip","arg":"::1"}},
                "decimal":{"__extn":{"fn":"decimal","arg":"1.0"}},
                "instant":{"__extn":{"fn":"datetime","arg":"2024-02-29"}},
                "duration":{"__extn":{"fn":"duration","arg":"1h"}}
             }},
            {"uid":{"__entity":{"type":"Ns::User::alice","id":"part"}},
             "attrs":{},"tags":{"shared":true}},
            {"uid":{"__entity":{"type":"Group","id":"staff"}},
             "attrs":{},"tags":{"inherited":true}},
            {"uid":{"__entity":{"type":"Doc","id":"spec"}},
             "attrs":{"owner":{"__entity":{"type":"Ns::User","id":"alice::part"}}}},
            {"uid":{"__entity":{"type":"Doc","id":"empty"}},"attrs":{},"tags":{}}
        ]
    }"#,
    )
}

#[test]
fn cedar_tags_metadata_presence_values_and_computed_receivers() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    let input = cedar_tags_input()?;
    for (expression, expected) in [
        (r#"principal.hasTag(context.key)"#, true),
        (r#"principal.getTag(context.key)"#, false),
        (
            r#"principal.shared == "attribute" && principal.getTag("shared") == false"#,
            true,
        ),
        (r#"principal has tagOnly"#, false),
        (r#"principal.hasTag("attributeOnly")"#, false),
        (r#"principal.hasTag("tags")"#, false),
        (r#"principal.tags.ordinary"#, true),
        (
            r#"principal.hasTag("tagOnly") && principal.getTag("tagOnly") == 0"#,
            true,
        ),
        (
            r#"principal.hasTag("") && principal.getTag("") == """#,
            true,
        ),
        (
            r#"principal.hasTag("emptySet") && principal.getTag("emptySet").isEmpty()"#,
            true,
        ),
        (
            r#"principal.hasTag("emptyRecord") && principal.getTag("emptyRecord") == {}"#,
            true,
        ),
        (
            r#"principal.hasTag("__entity") && principal.getTag("__entity")"#,
            true,
        ),
        (
            r#"principal.hasTag("__extn") && !principal.getTag("__extn")"#,
            true,
        ),
        (
            r#"principal.hasTag("__expr") && principal.getTag("__expr") == 0"#,
            true,
        ),
        (r#"principal.getTag("a.b") == "literal""#, true),
        (r#"principal.hasTag("absent")"#, false),
        (r#"resource.hasTag("shared")"#, false),
        (r#"Doc::"empty".hasTag("shared")"#, false),
        (r#"Ns::User::"missing".hasTag("shared")"#, false),
        (r#"principal.hasTag("inherited")"#, false),
        (r#"principal in Group::"staff""#, true),
        (r#"resource.owner.hasTag("shared")"#, true),
        (r#"context.user.getTag("shared")"#, false),
        (
            r#"principal.getTag("friend") == Ns::User::alice::"part""#,
            true,
        ),
        (r#"principal.getTag("friend") == principal"#, false),
        (r#"principal.getTag("friend").getTag("shared")"#, true),
        (
            r#"principal.getTag("nested").members.contains(principal)"#,
            true,
        ),
        (
            r#"principal.getTag("nested").values == [{v:[3]},{v:[2,1]}]"#,
            true,
        ),
        (r#"principal.getTag("ip") == ip("::1")"#, true),
        (
            r#"principal.getTag("decimal").lessThan(decimal("2.0"))"#,
            true,
        ),
        (
            r#"principal.getTag("instant").offset(principal.getTag("duration")) == datetime("2024-02-29T01:00:00Z")"#,
            true,
        ),
        (r#"context.ordinary.tags.shared"#, true),
        (r#"false && principal.getTag("missing")"#, false),
        (r#"true || principal.getTag()"#, true),
        (
            r#"if principal.hasTag("missing") then principal.getTag("missing") else true"#,
            true,
        ),
        (
            r#"if false then principal.hasTag(1) else principal.hasTag("shared")"#,
            true,
        ),
        (r#"false && principal.hasTag("shared","extra")"#, false),
        (r#"true || principal.getTag("shared","extra")"#, true),
    ] {
        let source = Source::from_contents("tags.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            Some(Value::from(expected)),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_tags_errors_arity_forbids_and_lazy_scope() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    let input = cedar_tags_input()?;
    for expression in [
        r#"principal.getTag("missing")"#,
        r#"principal.getTag("attributeOnly")"#,
        r#"Ns::User::"missing".getTag("shared")"#,
        r#"resource.getTag("shared")"#,
        r#"Doc::"empty".getTag("shared")"#,
        r#"principal.tagOnly"#,
        r#"principal.hasTag()"#,
        r#"principal.getTag()"#,
        r#"principal.hasTag("shared","other")"#,
        r#"principal.getTag("shared","other")"#,
        r#"principal.hasTag(1)"#,
        r#"principal.getTag(false)"#,
        r#"Ns::User::"missing".hasTag(0)"#,
        r#"principal.getTag([])"#,
        r#"principal.hasTag(principal)"#,
        r#"principal.hasTag({key:"shared"})"#,
        r#"principal.getTag(ip("::1"))"#,
        r#"context.ordinary.hasTag("shared")"#,
        r#"context.ordinary.getTag("shared")"#,
        r#""Ns::User::alice::part".hasTag("shared")"#,
        r#"{tags:{shared:true}}.getTag("shared")"#,
        r#"false.hasTag("shared")"#,
        r#"(0).getTag("shared")"#,
        r#"principal.getTag("emptySet").hasTag("shared")"#,
        r#"[].hasTag("tag")"#,
    ] {
        let source = Source::from_contents("invalid-tags.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    for (condition, expected) in [
        (r#"principal.getTag("missing") == 0"#, None),
        (r#"Ns::User::"missing".getTag("shared") == 0"#, None),
        (r#"context.ordinary.hasTag("shared")"#, None),
        (r#"principal.hasTag()"#, None),
        (r#"principal.hasTag("shared")"#, Some(0_u64)),
        (r#"principal.getTag("shared")"#, Some(1)),
        (r#"false && principal.getTag("missing") == 0"#, Some(1)),
        (
            r#"if true then false else principal.getTag() == 0"#,
            Some(1),
        ),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[
                "permit(principal,action,resource);".into(),
                format!("forbid(principal,action,resource) when {{ {condition} }};"),
            ])?)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )?;
    }
    check_conditional_program(
        compile_to_program(&parse_policies(&[
            "permit(principal,action,resource);".into(),
            r#"forbid(principal == Ns::User::"other",action,resource) when { principal.getTag() == 0 };"#.into(),
        ])?)?, &input, "cedar.authorize", Some(Value::from(1_u64)),
    )?;
    Ok(())
}

#[test]
fn cedar_tags_input_validation_native_sets_and_store_updates() -> anyhow::Result<()> {
    use regorus::languages::cedar::{compiler::compile_expr_to_program, input::from_value};
    use std::collections::{BTreeMap, BTreeSet};
    let input = cedar_tags_input()?;
    assert_eq!(from_value(input.clone())?, input);
    let principal = Value::Entity("Ns::User".into(), "alice::part".into());
    let with_tags = |tags: Value| -> anyhow::Result<Value> {
        let mut input = input.clone();
        input
            .as_object_mut()?
            .get_mut(&Value::from("entities"))
            .unwrap()
            .as_object_mut()?
            .get_mut(&principal)
            .unwrap()
            .as_object_mut()?
            .insert(Value::from("tags"), tags);
        Ok(input)
    };
    for tags in [
        Value::Null,
        Value::from(false),
        Value::from(vec![]),
        Value::from("tags"),
    ] {
        assert!(from_value(with_tags(tags)?).is_err());
    }
    for value in [
        Value::Null,
        Value::Undefined,
        Value::from(1.0_f64),
        Value::from(1.5_f64),
        Value::from(9223372036854775808_u64),
        Value::from_json_str(r#"[{"nested":null}]"#)?,
        Value::from_json_str(r#"{"__expr":"principal"}"#)?,
        Value::from_json_str(r#"{"__entity":{"type":"Ns::User","id":0}}"#)?,
        Value::from_json_str(r#"{"__entity":{"type":"Ns::User","id":"x"},"extra":0}"#)?,
        Value::from_json_str(r#"{"__extn":{"fn":"duration","arg":"1s1d"}}"#)?,
        Value::from_json_str(r#"{"__extn":{"fn":"unknown","arg":"1s"}}"#)?,
        Value::from(BTreeMap::from([(Value::from(0), Value::from(true))])),
    ] {
        assert!(from_value(with_tags(Value::from(BTreeMap::from([(
            Value::from("bad"),
            value
        )])))?)
        .is_err());
    }
    assert!(from_value(with_tags(Value::from(BTreeMap::from([(
        Value::from(0),
        Value::from(true)
    )])))?)
    .is_err());
    let tags = Value::from(BTreeMap::from([
        (
            Value::from("members"),
            Value::from(BTreeSet::from([principal.clone()])),
        ),
        (Value::from("shared"), Value::from(true)),
    ]));
    let native = from_value(with_tags(tags)?)?;
    let expression = "principal.getTag(\"members\").contains(principal)";
    let source = Source::from_contents("native-tags.cedar".into(), expression.into())?;
    check_conditional_program(
        compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
        &native,
        "cedar.evaluate",
        Some(Value::from(true)),
    )?;
    let source = Source::from_contents(
        "tag-cache.cedar".into(),
        r#"principal.getTag("shared")"#.into(),
    )?;
    let mut vm = RegoVM::new();
    vm.load_program(Arc::new(compile_expr_to_program(
        &Parser::new(&source)?.parse_expression()?,
    )?));
    vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
    vm.set_strict_builtin_errors(true);
    for (input, expected) in [
        (input.clone(), false),
        (native, true),
        (input.clone(), false),
    ] {
        vm.set_input(input);
        assert_eq!(
            vm.execute_entry_point_by_name("cedar.evaluate")?,
            Value::from(expected)
        );
    }
    let invalid_native = with_tags(Value::from(BTreeMap::from([(
        Value::from("bad"),
        Value::Null,
    )])))?;
    check_conditional_program(
        compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
        &invalid_native,
        "cedar.evaluate",
        None,
    )?;
    Ok(())
}

fn cedar_time_input() -> anyhow::Result<Value> {
    cedar_input(
        r#"{
        "principal":{"__entity":{"type":"User","id":"alice"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Doc","id":"spec"}},
        "context":{
            "instant":{"__extn":{"fn":"datetime","arg":"2024-02-29T01:00:00+0100"}},
            "nested":[{"duration":{"__extn":{"fn":"duration","arg":"-1h2m3s4ms"}}}],
            "ordinary":{"fn":"datetime","arg":"2024-02-29"}
        },
        "entities":[{"uid":{"__entity":{"type":"Doc","id":"spec"}},
            "attrs":{"instant":{"__extn":{"fn":"datetime","arg":"2024-02-29"}},
                "durations":[{"__extn":{"fn":"duration","arg":"-3723004ms"}}]}}]
    }"#,
    )
}

#[test]
fn cedar_time_calendar_identity_ordering_and_official_methods() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    let input = cedar_time_input()?;
    for (expression, expected) in [
        (
            r#"datetime("0000-02-29").offset(duration("1d")) == datetime("0000-03-01")"#,
            true,
        ),
        (
            r#"datetime("1900-02-28").offset(duration("1d")) == datetime("1900-03-01")"#,
            true,
        ),
        (
            r#"datetime("2000-02-28").offset(duration("1d")) == datetime("2000-02-29")"#,
            true,
        ),
        (
            r#"datetime("9999-12-31").offset(duration("1d")).durationSince(datetime("9999-12-31")) == duration("1d")"#,
            true,
        ),
        (
            r#"datetime("0000-01-01T00:00:00+2359").offset(duration("23h59m")) == datetime("0000-01-01")"#,
            true,
        ),
        (
            r#"datetime("2024-01-01T00:00:00.001-2359") == datetime("2024-01-01T23:59:00.001Z")"#,
            true,
        ),
        (
            r#"datetime("1970-01-01T00:00:00.000-0000") == datetime("1970-01-01")"#,
            true,
        ),
        (
            r#"datetime("1969-12-31T23:59:59.999Z").durationSince(datetime("1970-01-01")) == duration("-1ms")"#,
            true,
        ),
        (
            r#"datetime("1969-12-31T23:59:59.999Z").toDate() == datetime("1969-12-31")"#,
            true,
        ),
        (
            r#"datetime("1969-12-31T23:59:59.999Z").toTime() == duration("23h59m59s999ms")"#,
            true,
        ),
        (
            r#"datetime("1969-12-31").toTime() == duration("0ms")"#,
            true,
        ),
        (
            r#"datetime("2024-02-29T01:00:00+0200").toDate() == datetime("2024-02-28")"#,
            true,
        ),
        (
            r#"datetime("2024-02-29T01:00:00+0200").toTime() == duration("23h")"#,
            true,
        ),
        (r#"duration("-0d0h0m0s0ms") == duration("00ms")"#, true),
        (
            r#"duration("1d25h61m61s1001ms") == duration("180122001ms")"#,
            true,
        ),
        (
            r#"duration("-9223372036854775808ms").toMilliseconds() == -9223372036854775808"#,
            true,
        ),
        (
            r#"duration("9223372036854775807ms").toMilliseconds() == 9223372036854775807"#,
            true,
        ),
        (
            r#"duration("106751991167d7h12m55s807ms") == duration("9223372036854775807ms")"#,
            true,
        ),
        (
            r#"duration("-106751991167d7h12m55s808ms") == duration("-9223372036854775808ms")"#,
            true,
        ),
        (r#"duration("00001h00060m") == duration("2h")"#, true),
        (r#"duration("-1999ms").toSeconds() == -1"#, true),
        (r#"duration("-59999ms").toMinutes() == 0"#, true),
        (r#"duration("-3599999ms").toHours() == 0"#, true),
        (r#"duration("-86399999ms").toDays() == 0"#, true),
        (r#"duration("-86400001ms").toDays() == -1"#, true),
        (
            r#"duration("9007199254740993ms").toMilliseconds() == 9007199254740993"#,
            true,
        ),
        (r#"duration("1d2h3m4s5ms").toSeconds() == 93784"#, true),
        (r#"duration("1d2h3m4s5ms").toMinutes() == 1563"#, true),
        (r#"duration("1d2h3m4s5ms").toHours() == 26"#, true),
        (r#"duration("1d2h3m4s5ms").toDays() == 1"#, true),
        (
            r#"datetime("1970-01-01").offset(duration("9223372036854775807ms")).durationSince(datetime("1970-01-01")) == duration("9223372036854775807ms")"#,
            true,
        ),
        (
            r#"datetime("1970-01-01").offset(duration("-9223372036854775808ms")).toTime() == duration("60424192ms")"#,
            true,
        ),
        (r#"datetime("0000-01-01") < datetime("9999-12-31")"#, true),
        (
            r#"datetime("1970-01-01") <= datetime("1970-01-01T01:00:00+0100")"#,
            true,
        ),
        (
            r#"datetime("1970-01-01T00:00:00.001Z") > datetime("1970-01-01")"#,
            true,
        ),
        (r#"datetime("1969-12-31") >= datetime("1970-01-01")"#, false),
        (
            r#"duration("-9223372036854775808ms") < duration("9223372036854775807ms")"#,
            true,
        ),
        (r#"duration("1h") <= duration("60m")"#, true),
        (r#"duration("1ms") >= duration("0ms")"#, true),
        (r#"duration("-1ms") > duration("0ms")"#, false),
        (r#"datetime("1970-01-01") == duration("0ms")"#, false),
        (r#"duration("1ms") == 1"#, false),
        (r#"duration("1ms") == "1ms""#, false),
        (r#"duration("1ms") == Duration::"1ms""#, false),
        (r#"duration("1ms") == decimal("1.0")"#, false),
        (r#"datetime("1970-01-01") == ip("::1")"#, false),
        (r#"datetime("2024-02-29") == context.ordinary"#, false),
        (r#"context.instant == resource.instant"#, true),
        (
            r#"context.nested.contains({duration:duration("-3723004ms")})"#,
            true,
        ),
        (
            r#"resource.durations.contains(duration("-1h2m3s4ms"))"#,
            true,
        ),
        (
            r#"{v:[datetime("2024-02-29"),duration("1h"),duration("60m")]} == {v:[duration("3600s"),datetime("2024-02-29T01:00:00+0100")]}"#,
            true,
        ),
        (
            r#"[duration("1h")].containsAll([duration("60m"),duration("3600s")])"#,
            true,
        ),
        (
            r#"[datetime("1970-01-01")].containsAny([duration("0ms"),0,"1970-01-01"])"#,
            false,
        ),
        (
            r#"if false then datetime("2023-02-29") else datetime("2024-02-29") == context.instant"#,
            true,
        ),
        (r#"true || duration("bad").toSeconds() == 0"#, true),
    ] {
        let source = Source::from_contents("time.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            Some(Value::Bool(expected)),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_time_parse_overflow_types_arity_and_forbid_errors() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    let input = cedar_time_input()?;
    let mut invalid = Vec::new();
    for text in [
        "",
        "2023-02-29",
        "1900-02-29",
        "2024-04-31",
        "2024-00-01",
        "2024-01-00",
        "2024-13-01",
        "10000-01-01",
        "-0001-01-01",
        "2024-1-01",
        "2024-01-1",
        "2024-01-01Z",
        "2024-01-01T00:00:00",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2016-12-31T23:59:60Z",
        "2024-01-01T00:00:00.1Z",
        "2024-01-01T00:00:00.0000Z",
        "2024-01-01T00:00:00+01:00",
        "2024-01-01T00:00:00+2400",
        "2024-01-01T00:00:00-0060",
        "2024-01-01t00:00:00z",
        "2024-01-01T00:00:00ZZ",
        "2024-01-01T00:00:00Zjunk",
        "2024-01-01\n",
        " 2024-01-01",
        "２０２４-01-01",
        "2024-01-01T00:00:00.００１Z",
    ] {
        invalid.push(format!("datetime({})", serde_json::to_string(text)?));
    }
    for text in [
        "",
        "-",
        "+1s",
        "1",
        "1.5s",
        "1S",
        "1w",
        "1s1m",
        "1ms1s",
        "1d1d",
        "1m-1s",
        "1s ",
        "1s\n",
        " 1s",
        "１s",
        "9223372036854775808ms",
        "-9223372036854775809ms",
        "18446744073709551616ms",
        "106751991168d",
        "-106751991168d",
        "9223372036854775s808ms",
        "-9223372036854776s",
        "1s9223372036854775807ms",
        "106751991167d7h12m55s808ms",
        "-106751991167d7h12m55s809ms",
    ] {
        invalid.push(format!("duration({})", serde_json::to_string(text)?));
    }
    invalid.extend([
        "datetime()", "duration()", "datetime(0)", "duration(false)",
        r#"duration(datetime("2026-01-01T00:00:00Z"))"#,
        r#"datetime("1970-01-01","1970-01-02")"#, r#"duration("1s","2s")"#,
        r#"datetime("1970-01-01").offset()"#, r#"datetime("1970-01-01").offset("1ms")"#,
        r#"duration("1ms").offset(duration("1ms"))"#,
        r#"datetime("1970-01-01").durationSince(duration("0ms"))"#,
        r#"datetime("1970-01-01").toDate(1)"#, r#"datetime("1970-01-01").toTime(1)"#,
        r#"duration("0ms").toTime()"#, r#"datetime("1970-01-01").toMilliseconds()"#,
        r#"duration("1ms").toSeconds(1)"#, r#""1ms".toDays()"#,
        r#"duration("1ms").toMinutes(1)"#, r#"duration("1ms").toHours(1)"#,
        r#"datetime("1970-01-01").offset(duration("9223372036854775807ms")).offset(duration("1ms"))"#,
        r#"datetime("1970-01-01").offset(duration("-9223372036854775808ms")).offset(duration("-1ms"))"#,
        r#"datetime("1970-01-01").offset(duration("-9223372036854775808ms")).toDate()"#,
        r#"datetime("1970-01-01").durationSince(datetime("1970-01-01").offset(duration("-9223372036854775808ms")))"#,
        r#"duration("0ms") < datetime("1970-01-01")"#,
        r#"datetime("1970-01-01") >= 0"#, r#"duration("1ms") < decimal("1.0")"#,
        r#"duration("1ms") + duration("1ms")"#, r#"datetime("1970-01-01") - datetime("1970-01-01")"#,
        r#"duration("1ms") * 2"#, r#"-duration("1ms")"#,
    ].into_iter().map(String::from));
    for expression in invalid {
        let source = Source::from_contents("invalid-time.cedar".into(), expression.clone())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    for (condition, expected) in [
        (r#"datetime("2023-02-29") == context.instant"#, None),
        (
            r#"duration("9223372036854775808ms").toSeconds() == 0"#,
            None,
        ),
        (r#"context.instant.offset("1s") == context.instant"#, None),
        (
            r#"context.instant.toTime() == duration("0ms")"#,
            Some(0_u64),
        ),
        (r#"false && duration().toSeconds() == 0"#, Some(1)),
        (
            r#"if false then context.instant.offset() == context.instant else false"#,
            Some(1),
        ),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[
                "permit(principal,action,resource);".into(),
                format!("forbid(principal,action,resource) when {{ {condition} }};"),
            ])?)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )?;
    }
    check_conditional_program(
        compile_to_program(&parse_policies(&[
            "permit(principal,action,resource);".into(),
            r#"forbid(principal == User::"other",action,resource) when { datetime().offset() == 0 };"#.into(),
        ])?)?, &input, "cedar.authorize", Some(Value::from(1_u64)),
    )?;
    Ok(())
}

#[test]
fn cedar_time_explicit_input_and_typed_program_roundtrips() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};
    use regorus::value::ExtensionValue;
    use std::collections::{BTreeMap, BTreeSet};
    let input = cedar_time_input()?;
    assert_eq!(
        regorus::languages::cedar::input::from_value(input.clone())?,
        input
    );
    for extension in [
        serde_json::json!({"__extn":{"fn":"datetime","arg":"2023-02-29"}}),
        serde_json::json!({"__extn":{"fn":"duration","arg":"1s1d"}}),
        serde_json::json!({"__extn":{"fn":"datetime","arg":0}}),
        serde_json::json!({"__extn":{"fn":"duration","arg":"0ms","extra":0}}),
        serde_json::json!({"__extn":{"fn":"unknown","arg":"0ms"}}),
        serde_json::json!({"__extn":{"fn":"datetime","arg":"1970-01-01"},"other":0}),
    ] {
        for field in ["context", "entities"] {
            let mut native = input.clone();
            let value = Value::from_json_str(&extension.to_string())?;
            if field == "context" {
                native.as_object_mut()?.insert(
                    Value::from(field),
                    Value::from(BTreeMap::from([(
                        Value::from("nested"),
                        Value::from(vec![value]),
                    )])),
                );
            } else {
                let entities = native
                    .as_object_mut()?
                    .get_mut(&Value::from(field))
                    .unwrap()
                    .as_object_mut()?;
                let record = entities.iter_mut().next().unwrap().1.as_object_mut()?;
                record.insert(
                    Value::from("attrs"),
                    Value::from(BTreeMap::from([(Value::from("bad"), value)])),
                );
            }
            assert!(regorus::languages::cedar::input::from_value(native).is_err());
        }
    }
    let epoch: regorus::value::CedarDatetime = "1970-01-01".parse()?;
    let scalar = Value::Extension(Rc::new(ExtensionValue::Datetime(epoch.clone())));
    let duration = Value::Extension(Rc::new(ExtensionValue::Duration("0ms".parse()?)));
    let mut values = BTreeSet::from([
        scalar.clone(),
        duration.clone(),
        Value::from(0),
        Value::from("0ms"),
    ]);
    for text in ["-9223372036854775808ms", "9223372036854775807ms"] {
        let duration = text.parse()?;
        values.insert(Value::Extension(Rc::new(ExtensionValue::Datetime(
            epoch.offset(&duration)?,
        ))));
        values.insert(Value::Extension(Rc::new(ExtensionValue::Duration(
            duration,
        ))));
    }
    assert_eq!(values.len(), 8);
    let mut program = compile_to_program(&parse_policies(&[
        "permit(principal,action,resource);".into(),
    ])?)?;
    program.literals.push(Value::from(BTreeMap::from([(
        scalar.clone(),
        Value::from(values),
    )])));
    program.rule_tree = duration.clone();
    program
        .metadata
        .annotations
        .insert("instant".into(), scalar.clone());
    let text = program.serialize_json().map_err(anyhow::Error::msg)?;
    let bytes = program.serialize_binary().map_err(anyhow::Error::msg)?;
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&bytes).map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("time program must decode completely");
    };
    for decoded in [
        Program::deserialize_json(&text).map_err(anyhow::Error::msg)?,
        binary,
    ] {
        assert_eq!(decoded.literals, program.literals);
        assert_eq!(decoded.rule_tree, program.rule_tree);
        assert_eq!(decoded.metadata.annotations, program.metadata.annotations);
    }
    for payload in [
        serde_json::json!({"Duration":"1s1d"}),
        serde_json::json!({"Duration":"9223372036854775808ms"}),
        serde_json::json!({"Datetime":"1970-01-01"}),
        serde_json::json!({"Datetime":9223372036854775808_u64}),
    ] {
        let mut wire: serde_json::Value = serde_json::from_str(&text)?;
        wire["literals"] = serde_json::json!([{"Extension":payload}]);
        assert!(Program::deserialize_json(&wire.to_string()).is_err());
    }
    let mut engine = regorus::Engine::new();
    engine.add_policy(
        "time.rego".into(),
        r#"
        package time_roundtrip
        result := [input.instant == input.duration, input.duration == 0,
            is_string(input.instant), is_number(input.duration), is_object(input.instant),
            type_name(input.instant), input.instant]
    "#
        .into(),
    )?;
    let input = Value::from(BTreeMap::from([
        (Value::from("instant"), scalar.clone()),
        (Value::from("duration"), duration),
    ]));
    let expected = Value::from(vec![
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::from("extension"),
        scalar,
    ]);
    engine.set_input(input.clone());
    assert_eq!(
        engine.eval_rule("data.time_roundtrip.result".into())?,
        expected
    );
    let compiled = engine.compile_with_entrypoint(&"data.time_roundtrip.result".into())?;
    let compiled = regorus::languages::rego::compiler::Compiler::compile_from_policy(
        &compiled,
        &["data.time_roundtrip.result"],
    )?;
    let mut vm = RegoVM::new();
    vm.load_program(Arc::new(compiled.as_ref().clone()));
    vm.set_input(input);
    assert_eq!(
        vm.execute_entry_point_by_name("data.time_roundtrip.result")?,
        expected
    );
    Ok(())
}

fn cedar_decimal_input() -> anyhow::Result<Value> {
    cedar_input(
        r#"{
        "principal":{"__entity":{"type":"User","id":"alice"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Doc","id":"spec"}},
        "context":{
            "decimal":{"__extn":{"fn":"decimal","arg":"-00.0123"}},
            "nested":[{"decimal":{"__extn":{"fn":"decimal","arg":"0001.20"}}}],
            "ordinary":{"fn":"decimal","arg":"-0.0123"},
            "text":"-0.0123", "number":1
        },
        "entities":[{"uid":{"__entity":{"type":"Doc","id":"spec"}},
            "attrs":{"decimal":{"__extn":{"fn":"decimal","arg":"-0.0123"}},
                "nested":{"values":[{"__extn":{"fn":"decimal","arg":"1.2000"}}]}}}]
    }"#,
    )
}

#[test]
fn cedar_decimal_exact_boundaries_normalization_and_comparisons() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    // Current upstream decimal.rs corrects the old integration gitlink's
    // negative-subunit sign bug; every comparison is exact scaled-i64, not f64.
    let input = cedar_decimal_input()?;
    for (expression, expected) in [
        (r#"decimal("123.0") == decimal("000123.0000")"#, true),
        (r#"decimal("-0.0000") == decimal("00.0")"#, true),
        (r#"decimal("-00.0123") == decimal("0.0123")"#, false),
        (r#"decimal("-0.0123").lessThan(decimal("0.0"))"#, true),
        (r#"decimal("-0.0001").lessThan(decimal("-0.0002"))"#, false),
        (
            r#"decimal("-922337203685477.5808").lessThan(decimal("-922337203685477.5807"))"#,
            true,
        ),
        (
            r#"decimal("922337203685477.5807").greaterThan(decimal("922337203685477.5806"))"#,
            true,
        ),
        (
            r#"decimal("900719925474.0993").greaterThan(decimal("900719925474.0992"))"#,
            true,
        ),
        (
            r#"decimal("-922337203685477.5808").greaterThan(decimal("922337203685477.5807"))"#,
            false,
        ),
        (
            r#"decimal("1.2").lessThanOrEqual(decimal("01.2000"))"#,
            true,
        ),
        (
            r#"decimal("1.2").lessThanOrEqual(decimal("1.1999"))"#,
            false,
        ),
        (
            r#"decimal("1.2").greaterThanOrEqual(decimal("1.2000"))"#,
            true,
        ),
        (
            r#"decimal("-1.2").greaterThanOrEqual(decimal("-1.1999"))"#,
            false,
        ),
        (r#"decimal("1.2").lessThan(decimal("1.2000"))"#, false),
        (r#"decimal("1.2").greaterThan(decimal("1.2000"))"#, false),
        (r#"decimal("1.0") == 1"#, false),
        (r#"decimal("1.0") == "1.0""#, false),
        (r#"decimal("1.0") == Decimal::"1.0""#, false),
        (r#"decimal("1.0") == ip("0.0.0.1")"#, false),
        (r#"decimal("1.0") == {fn:"decimal",arg:"1.0"}"#, false),
        (
            r#"decimal("1.0") == {__extn:{fn:"decimal",arg:"1.0"}}"#,
            false,
        ),
        (r#"context.decimal == resource.decimal"#, true),
        (r#"context.decimal == context.ordinary"#, false),
        (r#"context.decimal == context.text"#, false),
        (r#"decimal("1.0") == context.number"#, false),
        (
            r#"context.nested.contains({decimal:decimal("1.2000")})"#,
            true,
        ),
        (r#"resource.nested.values.contains(decimal("01.2"))"#, true),
        (
            r#"[decimal("1.0"),decimal("01.0000")].containsAll([decimal("1.000")])"#,
            true,
        ),
        (
            r#"[decimal("1.0")].containsAny([1,"1.0",ip("0.0.0.1"),Decimal::"1.0"])"#,
            false,
        ),
        (
            r#"[{v:[decimal("1.0"),decimal("-0.1")]}].contains({v:[decimal("-0.1000"),decimal("01.0000")]})"#,
            true,
        ),
        (
            r#"{v:[decimal("1.0"),decimal("-0.1"),decimal("01.00")]} == {v:[decimal("-0.1000"),decimal("01.0000")]}"#,
            true,
        ),
        (r#"{v:[decimal("1.0")]} != {v:[decimal("1.0001")]}"#, true),
        (r#"[decimal("1.0")] != [decimal("01.0000")]"#, false),
        (
            r#"decimal(if true then "-0.0123" else context.missing) == context.decimal"#,
            true,
        ),
        (
            r#"if false then decimal("bad") else decimal("1.0").lessThan(decimal("2.0"))"#,
            true,
        ),
        (
            r#"true || decimal("922337203685477.5808") == decimal("0.0")"#,
            true,
        ),
    ] {
        let source = Source::from_contents("decimal.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            Some(Value::Bool(expected)),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_decimal_invalid_parse_types_arity_and_forbids_stay_errors() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let input = cedar_decimal_input()?;
    for text in [
        "",
        "1",
        "1.",
        ".1",
        "-.1",
        "+1.0",
        "--1.0",
        "1.0.",
        "1e0",
        "1.0e1",
        "NaN",
        "inf",
        " 1.0",
        "1.0 ",
        "1.0\n",
        "１.0",
        "1.２",
        "1_0.0",
        "0.12345",
        "0.00000",
        "-0.00000",
        "922337203685477.5808",
        "-922337203685477.5809",
        "922337203685478.0",
        "-922337203685478.0",
        "9223372036854775807.0",
        "-9223372036854775808.0",
        "9999999999999999999999999999999999999999.0",
    ] {
        let expression = format!("decimal({})", serde_json::to_string(text)?);
        let source = Source::from_contents("invalid-decimal.cedar".into(), expression)?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )?;
    }
    for expression in [
        "decimal()",
        r#"decimal("1.0","2.0")"#,
        "decimal(1)",
        "decimal(true)",
        "decimal({})",
        "decimal(principal)",
        r#"decimal(ip("::1"))"#,
        r#"decimal(decimal("1.0"))"#,
        r#"decimal("1.0").lessThan()"#,
        r#"decimal("1.0").lessThan(decimal("2.0"),decimal("3.0"))"#,
        r#"decimal("1.0").lessThan("2.0")"#,
        r#"(1).lessThan(decimal("2.0"))"#,
        r#"decimal("1.0").lessThanOrEqual(2)"#,
        r#""1.0".lessThanOrEqual(decimal("2.0"))"#,
        r#"decimal("1.0").greaterThan(ip("::1"))"#,
        r#"ip("::1").greaterThan(decimal("2.0"))"#,
        r#"decimal("1.0").greaterThanOrEqual({fn:"decimal",arg:"1.0"})"#,
        r#"principal.greaterThanOrEqual(decimal("2.0"))"#,
        r#"decimal("1.0").greaterThanOrEqual()"#,
        r#"decimal("1.0").greaterThan(decimal("2.0"),context.missing)"#,
        r#"decimal("1.0").isIpv4()"#,
        r#"ip("::1").isInRange(decimal("1.0"))"#,
        r#"decimal("1.0") < decimal("2.0")"#,
        r#"decimal("1.0") <= 2"#,
        r#"1 > decimal("2.0")"#,
        r#"decimal("1.0") >= "2.0""#,
        r#"decimal("1.0") + 1"#,
        r#"decimal("1.0") - decimal("1.0")"#,
        r#"decimal("1.0") * 2"#,
        r#"-decimal("1.0")"#,
    ] {
        let source = Source::from_contents("decimal-type-error.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    for (condition, expected) in [
        (r#"context.decimal.lessThan(decimal("0.0"))"#, Some(0_u64)),
        (r#"context.decimal.greaterThan(decimal("0.0"))"#, Some(1)),
        (r#"decimal("922337203685477.5808") == decimal("0.0")"#, None),
        (r#"decimal("1.0").lessThan("2.0")"#, None),
        (r#"decimal("1.0").lessThan()"#, None),
        (r#"if false then decimal() else false"#, Some(1)),
        (r#"false && decimal("1.0").lessThan()"#, Some(1)),
        (
            r#"if false then decimal("1.0").lessThan(1,2) else false"#,
            Some(1),
        ),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[
                "permit(principal,action,resource);".into(),
                format!("forbid(principal,action,resource) when {{ {condition} }};"),
            ])?)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )?;
    }
    check_conditional_program(
        compile_to_program(&parse_policies(&[
            "permit(principal,action,resource);".into(),
            r#"forbid(principal == User::"other",action,resource) when { decimal().lessThan() };"#
                .into(),
        ])?)?,
        &input,
        "cedar.authorize",
        Some(Value::from(1_u64)),
    )?;
    for expression in [
        r#"lessThan(decimal("1.0"),decimal("2.0"))"#,
        r#""1.0".decimal()"#,
        r#"decimal("1.0").equals(decimal("1.0"))"#,
    ] {
        let source = Source::from_contents("decimal-api.cedar".into(), expression.into())?;
        assert!(compile_expr_to_program(&Parser::new(&source)?.parse_expression()?).is_err());
    }
    // Native callers can bypass the JSON adapter's depth check.
    let deep = (0..40).fold(
        Value::Extension(Rc::new(regorus::value::ExtensionValue::Decimal(
            "1.0".parse()?,
        ))),
        |value, _| Value::from(vec![value]),
    );
    let mut native = input.clone();
    native.as_object_mut()?.insert(
        Value::from("context"),
        Value::from(std::collections::BTreeMap::from([(
            Value::from("deep"),
            deep,
        )])),
    );
    for expression in ["context.deep == context.deep", "[].contains(context.deep)"] {
        let source = Source::from_contents("decimal-depth.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &native,
            "cedar.evaluate",
            None,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_decimal_explicit_input_rejects_malformed_escapes() -> anyhow::Result<()> {
    let input = cedar_decimal_input()?;
    assert_eq!(
        regorus::languages::cedar::input::from_value(input.clone())?,
        input
    );
    for extension in [
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1"}}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1.00000"}}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":"-922337203685477.5809"}}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":1}}),
        serde_json::json!({"__extn":{"fn":"decimal"}}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1.0","extra":true}}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1.0"},"extra":true}),
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1.0"},"__entity":{"type":"Decimal","id":"1.0"}}),
        serde_json::json!({"__extn":{"fn":"Decimal","arg":"1.0"}}),
        serde_json::json!({"__extn":{"fn":"datetime","arg":"2026-02-29T00:00:00Z"}}),
        serde_json::json!({"__extn":{"fn":"duration","arg":"1s1d"}}),
    ] {
        for field in ["context", "entities"] {
            let mut input = input.clone();
            let value = if field == "entities" {
                serde_json::json!([{
                    "uid":{"__entity":{"type":"Doc","id":"spec"}},
                    "attrs":{"nested":[extension.clone()]}
                }])
            } else {
                serde_json::json!({"nested":[extension.clone()]})
            };
            input
                .as_object_mut()?
                .insert(Value::from(field), Value::from(value));
            assert!(regorus::languages::cedar::input::from_value(input).is_err());
        }
    }
    Ok(())
}

#[test]
fn cedar_decimal_shared_values_program_serialization_and_rego() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};
    use regorus::value::ExtensionValue;
    use std::collections::{BTreeMap, BTreeSet};

    let decimal = |text: &str| -> anyhow::Result<Value> {
        Ok(Value::Extension(Rc::new(ExtensionValue::Decimal(
            text.parse()?,
        ))))
    };
    let scalar = decimal("-0.0123")?;
    let ordinary = Value::from_json_str(r#"{"__extn":{"fn":"decimal","arg":"-0.0123"}}"#)?;
    assert!(matches!(ordinary, Value::Object(_)));
    assert_eq!(Value::from_json_str(&ordinary.to_json_str()?)?, ordinary);
    assert!(scalar.to_json_str().is_err());
    assert!(serde_json::to_string(&scalar).is_err());
    let set = Value::from(BTreeSet::from([
        scalar.clone(),
        decimal("-00.0123")?,
        decimal("0.0123")?,
        decimal("-922337203685477.5808")?,
        decimal("922337203685477.5807")?,
        Value::from("-0.0123"),
        Value::from(1),
        ordinary.clone(),
        Value::Entity("Decimal".into(), "-0.0123".into()),
        Value::Extension(Rc::new(ExtensionValue::Ip("::1".parse()?))),
    ]));
    assert_eq!(set.as_set()?.len(), 9);
    let nested = Value::from(BTreeMap::from([(scalar.clone(), set)]));
    let mut program = compile_to_program(&parse_policies(&[
        "permit(principal,action,resource);".into(),
    ])?)?;
    program.literals.push(nested.clone());
    program.rule_tree = nested;
    program
        .metadata
        .annotations
        .insert("decimal".into(), scalar.clone());
    let text = program.serialize_json().map_err(anyhow::Error::msg)?;
    let json = Program::deserialize_json(&text).map_err(anyhow::Error::msg)?;
    let bytes = program.serialize_binary().map_err(anyhow::Error::msg)?;
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&bytes).map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("unexpected partial decimal program");
    };
    for decoded in [json, binary] {
        assert_eq!(decoded.literals, program.literals);
        assert_eq!(decoded.rule_tree, program.rule_tree);
        assert_eq!(decoded.metadata.annotations, program.metadata.annotations);
    }
    let mut wire: serde_json::Value = serde_json::from_str(&text)?;
    for payload in [
        serde_json::json!({"Decimal":"922337203685477.5808"}),
        serde_json::json!({"Decimal":"-922337203685477.5809"}),
        serde_json::json!({"Decimal":"1.00000"}),
        serde_json::json!({"Decimal":1}),
    ] {
        for field in ["literals", "annotations"] {
            let mut forged = wire.clone();
            if field == "literals" {
                forged["literals"] = serde_json::json!([{"Extension":payload}]);
            } else {
                forged["metadata"]["annotations"] =
                    serde_json::json!({"decimal":{"Extension":payload}});
            }
            assert!(Program::deserialize_json(&forged.to_string()).is_err());
        }
    }
    for encoding in ["typed-v1", "typed-v2", "typed-v3"] {
        wire["value_encoding"] = serde_json::json!(encoding);
        assert!(Program::deserialize_json(&wire.to_string()).is_err());
    }
    for version in [8_u32, 9, 10] {
        let mut old = bytes.clone();
        old[4..8].copy_from_slice(&version.to_le_bytes());
        old[24] = 1;
        let DeserializationResult::Partial(old) =
            Program::deserialize_binary(&old).map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("legacy program must require recompilation");
        };
        assert!(old.rego_v0);
        assert!(old.needs_recompilation);
    }

    let mut engine = regorus::Engine::new();
    engine.add_policy(
        "decimal.rego".into(),
        r#"
        package decimal_roundtrip
        result := [input.decimal == input.same, input.decimal == input.text,
            input.decimal == input.number, input.decimal == input.ip,
            is_string(input.decimal), is_number(input.decimal), is_object(input.decimal),
            type_name(input.decimal), input.ordinary.__extn.fn, input.decimal]
    "#
        .into(),
    )?;
    let input = Value::from(BTreeMap::from([
        (Value::from("decimal"), scalar.clone()),
        (Value::from("same"), decimal("-00.0123")?),
        (Value::from("text"), Value::from("-0.0123")),
        (Value::from("number"), Value::from(1)),
        (
            Value::from("ip"),
            Value::Extension(Rc::new(ExtensionValue::Ip("::1".parse()?))),
        ),
        (Value::from("ordinary"), ordinary),
    ]));
    let expected = Value::from(vec![
        Value::Bool(true),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::from("extension"),
        Value::from("decimal"),
        scalar,
    ]);
    engine.set_input(input.clone());
    assert_eq!(
        engine.eval_rule("data.decimal_roundtrip.result".into())?,
        expected
    );
    let compiled = engine.compile_with_entrypoint(&"data.decimal_roundtrip.result".into())?;
    let compiled = regorus::languages::rego::compiler::Compiler::compile_from_policy(
        &compiled,
        &["data.decimal_roundtrip.result"],
    )?;
    let mut vm = RegoVM::new();
    vm.load_program(Arc::new(compiled.as_ref().clone()));
    vm.set_input(input);
    assert_eq!(
        vm.execute_entry_point_by_name("data.decimal_roundtrip.result")?,
        expected
    );
    Ok(())
}

fn cedar_ip_input() -> anyhow::Result<Value> {
    cedar_input(
        r#"{
        "principal":{"__entity":{"type":"User","id":"alice"}},
        "action":{"__entity":{"type":"Action","id":"read"}},
        "resource":{"__entity":{"type":"Doc","id":"spec"}},
        "context":{
            "ip":{"__extn":{"fn":"ip","arg":"2001:DB8::1"}},
            "nested":[{"ip":{"__extn":{"fn":"ip","arg":"127.1.2.3"}}}],
            "ordinary":{"fn":"ip","arg":"2001:db8::1"}
        },
        "entities":[{"uid":{"__entity":{"type":"Doc","id":"spec"}},
            "attrs":{"ip":{"__extn":{"fn":"ip","arg":"2001:db8:0:0:0:0:0:1/128"}}}}]
    }"#,
    )
}

#[test]
fn cedar_ip_identity_ranges_and_classification() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    // Expected semantics: cedar-policy-core ipaddr.rs at the integration pin,
    // bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d. In particular identity
    // retains host bits while containment compares entire ranges.
    let input = cedar_ip_input()?;
    for (expression, expected) in [
        (r#"ip("127.0.0.1") == ip("127.0.0.1/32")"#, true),
        (
            r#"ip("2001:DB8::1") == ip("2001:db8:0:0:0:0:0:1/128")"#,
            true,
        ),
        (r#"ip("10.0.0.1/24") == ip("10.0.0.0/24")"#, false),
        (r#"ip("10.0.0.1/24") == ip("10.0.0.1/32")"#, false),
        (r#"ip("127.0.0.1") == "127.0.0.1""#, false),
        (r#"ip("127.0.0.1") == {fn:"ip",arg:"127.0.0.1"}"#, false),
        (
            r#"ip("127.0.0.1") == {__extn:{fn:"ip",arg:"127.0.0.1"}}"#,
            false,
        ),
        (r#"ip("127.0.0.1") == Ip::"127.0.0.1""#, false),
        (r#"ip("0.0.0.0/0").isIpv4()"#, true),
        (
            r#"ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128").isIpv6()"#,
            true,
        ),
        (r#"ip("::ffff:7f00:1").isIpv4()"#, false),
        (r#"ip("127.255.255.255/8").isLoopback()"#, true),
        (r#"ip("127.0.0.1/7").isLoopback()"#, false),
        (r#"ip("128.0.0.1").isLoopback()"#, false),
        (r#"ip("::1/128").isLoopback()"#, true),
        (r#"ip("::1/127").isLoopback()"#, false),
        (r#"ip("::ffff:7f00:1").isLoopback()"#, false),
        (r#"ip("224.0.0.1/4").isMulticast()"#, true),
        (r#"ip("239.255.255.255").isMulticast()"#, true),
        (r#"ip("224.0.0.1/3").isMulticast()"#, false),
        (r#"ip("240.0.0.0").isMulticast()"#, false),
        (r#"ip("ff02::1/8").isMulticast()"#, true),
        (r#"ip("ff02::1/7").isMulticast()"#, false),
        (r#"ip("feff::1").isMulticast()"#, false),
        (r#"ip("255.255.255.255").isInRange(ip("0.0.0.0/0"))"#, true),
        (
            r#"ip("0.0.0.0/0").isInRange(ip("255.255.255.255/0"))"#,
            true,
        ),
        (r#"ip("0.0.0.0/0").isInRange(ip("0.0.0.0/1"))"#, false),
        (r#"ip("10.0.0.255").isInRange(ip("10.0.0.1/24"))"#, true),
        (r#"ip("10.0.1.0").isInRange(ip("10.0.0.255/24"))"#, false),
        (r#"ip("10.0.0.1/23").isInRange(ip("10.0.0.1/24"))"#, false),
        (r#"ip("10.0.0.255/24").isInRange(ip("10.0.0.1/24"))"#, true),
        (r#"ip("10.0.0.1").isInRange(ip("10.0.0.1/32"))"#, true),
        (r#"ip("10.0.0.0").isInRange(ip("10.0.0.1/32"))"#, false),
        (
            r#"ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff").isInRange(ip("::/0"))"#,
            true,
        ),
        (r#"ip("::/0").isInRange(ip("::/1"))"#, false),
        (
            r#"ip("2001:db8::ffff/112").isInRange(ip("2001:db8::1/112"))"#,
            true,
        ),
        (
            r#"ip("2001:db8::1:0").isInRange(ip("2001:db8::/112"))"#,
            false,
        ),
        (r#"ip("::1").isInRange(ip("::1/128"))"#, true),
        (r#"ip("::").isInRange(ip("::1/128"))"#, false),
        (r#"ip("127.0.0.1").isInRange(ip("::/0"))"#, false),
        (
            r#"ip("127.0.0.1").isInRange(ip("::/0"),ip("127.0.0.0/8"))"#,
            true,
        ),
        (r#"ip("::1").isInRange(ip("127.0.0.0/8"),ip("::2"))"#, false),
        (
            r#"ip("::1").isInRange(ip("::2"),ip("::3"),ip("::4"),ip("::5"),ip("::6"),ip("::7"),ip("::8"),ip("::9"),ip("::1"))"#,
            true,
        ),
        (r#"ip("::ffff:7f00:1").isInRange(ip("127.0.0.0/8"))"#, false),
        (
            r#"ip("::ffff:7f00:1").isInRange(ip("::ffff:7f00:0/120"))"#,
            true,
        ),
        (r#"context.ip == resource.ip"#, true),
        (r#"context.nested.contains({ip: ip("127.1.2.3/32")})"#, true),
        (r#"context.ip == context.ordinary"#, false),
        (
            r#"[{ips:[ip("::1"),ip("127.0.0.1")]}].contains({ips:[ip("127.0.0.1/32"),ip("0:0:0:0:0:0:0:1")]})"#,
            true,
        ),
        (
            r#"[ip("::1"),ip("::1/128")].containsAll([ip("0:0:0:0:0:0:0:1")])"#,
            true,
        ),
        (
            r#"[ip("::1")].containsAny(["::1",{__extn:{fn:"ip",arg:"::1"}}])"#,
            false,
        ),
        (
            r#"if false then ip("invalid") else ip("::1").isLoopback()"#,
            true,
        ),
    ] {
        let source = Source::from_contents("ip.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            Some(Value::Bool(expected)),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_ip_invalid_values_remain_errors_including_forbids() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    let input = cedar_ip_input()?;
    for text in [
        "",
        "localhost",
        " 127.0.0.1",
        "127.0.0.1 ",
        "127.1",
        "127.00.0.1",
        "256.0.0.1",
        "127.0.0.1:80",
        "[::1]",
        "fe80::1%1",
        "::ffff:192.0.2.1",
        "::127.0.0.1",
        "1:2:3:4:5:6:7:8:9",
        "1:::2",
        "::1/",
        "::1/129",
        "::1/012",
        "::1/+1",
        "::1/-1",
        "::1/1/1",
        "1.2.3.4/33",
        "1.2.3.4/00",
        "1.2.3.4/01",
        "1.2.3.4/000",
        "1.2.3.4/３",
        "abcd:abcd:abcd:abcd:abcd:abcd:abcd:abcd/1280",
    ] {
        let expression = format!("ip({})", serde_json::to_string(text)?);
        let source = Source::from_contents("invalid-ip.cedar".into(), expression)?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )?;
    }
    for expression in [
        "ip()",
        r#"ip("::1","::2")"#,
        r#"ip("::1").isIpv4(1)"#,
        r#"ip("::1").isIpv6(1)"#,
        r#"ip("::1").isLoopback(1)"#,
        r#"ip("::1").isMulticast(1)"#,
        r#"ip("::1").isInRange()"#,
        "ip(1)",
        "ip(true)",
        "ip({})",
        r#"ip(ip("::1"))"#,
        r#""127.0.0.1".isIpv4()"#,
        "{}.isIpv6()",
        "principal.isLoopback()",
        r#"ip("::1").isInRange("::/0")"#,
        r#"ip("::1").isInRange(ip("::/0"),"::/0")"#,
        r#"ip("::1").isInRange(ip("::/0"),context.missing)"#,
        r#"ip("::1").isInRange(ip("::/0"),ip("invalid"))"#,
        r#""::1".isInRange(ip("::/0"))"#,
    ] {
        let source = Source::from_contents("ip-type-error.cedar".into(), expression.into())?;
        check_conditional_program(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?,
            &input,
            "cedar.evaluate",
            None,
        )?;
    }
    for (condition, expected) in [
        ("context.ip.isIpv6()", Some(0_u64)),
        (r#"context.ip.isInRange(ip("0.0.0.0/0"))"#, Some(1)),
        (r#"ip("bad").isIpv4()"#, None),
        (r#""::1".isLoopback()"#, None),
        (r#"ip("::1").isLoopback(1)"#, None),
        (
            r#"if false then ip("::1").isLoopback(1) else false"#,
            Some(1),
        ),
        (r#"false && ip("::1").isInRange()"#, Some(1)),
        (r#"if false then ip() else false"#, Some(1)),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[
                "permit(principal, action, resource);".into(),
                format!("forbid(principal, action, resource) when {{ {condition} }};"),
            ])?)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )?;
    }
    for expression in [r#"isIpv4(ip("::1"))"#, r#"ip("::1").ip()"#, "sum([1])"] {
        let source = Source::from_contents("ip-arity.cedar".into(), expression.into())?;
        assert!(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?).is_err(),
            "{expression}"
        );
    }
    Ok(())
}

#[test]
fn cedar_ip_input_escapes_are_explicit_and_lossless() -> anyhow::Result<()> {
    for extension in [
        serde_json::json!({"__extn":{"fn":"decimal","arg":"1"}}),
        serde_json::json!({"__extn":{"fn":"datetime","arg":"2026-02-29T00:00:00Z"}}),
        serde_json::json!({"__extn":{"fn":"duration","arg":"1s1d"}}),
        serde_json::json!({"__extn":{"fn":"Ip","arg":"::1"}}),
        serde_json::json!({"__extn":{"fn":"ip","arg":"invalid"}}),
        serde_json::json!({"__extn":{"fn":"ip","arg":1}}),
        serde_json::json!({"__extn":{"fn":"ip","arg":"::1","extra":true}}),
        serde_json::json!({"__extn":{"fn":"ip"}}),
        serde_json::json!({"__extn":{}}),
        serde_json::json!({"__extn":null}),
        serde_json::json!({"__extn":{"fn":"ip","arg":"::1"},"extra":true}),
        serde_json::json!({"__extn":{"fn":"ip","arg":"::1"},"__entity":{"type":"Ip","id":"::1"}}),
    ] {
        let mut input = cedar_ip_input()?;
        input
            .as_object_mut()?
            .insert(Value::from("context"), Value::from(extension));
        assert!(regorus::languages::cedar::input::from_value(input).is_err());
    }
    let input = cedar_ip_input()?;
    assert_eq!(
        regorus::languages::cedar::input::from_value(input.clone())?,
        input
    );
    Ok(())
}

#[test]
fn cedar_ip_typed_value_program_and_rego_round_trips() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};
    use regorus::value::ExtensionValue;
    use std::collections::{BTreeMap, BTreeSet};

    let ip = |text: &str| -> anyhow::Result<Value> {
        Ok(Value::Extension(Rc::new(ExtensionValue::Ip(text.parse()?))))
    };
    let scalar = ip("::ffff:7f00:1/120")?;
    assert_eq!(scalar, ip("0:0:0:0:0:ffff:7f00:1/120")?);
    assert_ne!(scalar, ip("::ffff:7f00:0/120")?);
    assert!(scalar.to_json_str().is_err());
    assert!(serde_json::to_string(&scalar).is_err());
    let ordinary = Value::from_json_str(r#"{"__extn":{"fn":"ip","arg":"::ffff:7f00:1/120"}}"#)?;
    assert!(matches!(ordinary, Value::Object(_)));
    assert_eq!(Value::from_json_str(&ordinary.to_json_str()?)?, ordinary);
    let set = Value::from(BTreeSet::from([
        scalar.clone(),
        ip("0:0:0:0:0:ffff:7f00:1/120")?,
        Value::from("::ffff:7f00:1/120"),
        ordinary.clone(),
        Value::Entity("Ip".into(), "::ffff:7f00:1/120".into()),
    ]));
    assert_eq!(set.as_set()?.len(), 4);
    let nested = Value::from(BTreeMap::from([(scalar.clone(), set)]));
    let mut program = compile_to_program(&parse_policies(&[
        "permit(principal,action,resource);".into(),
    ])?)?;
    program.literals.push(nested.clone());
    program.rule_tree = nested;
    program
        .metadata
        .annotations
        .insert("ip".into(), scalar.clone());
    let json_text = program.serialize_json().map_err(anyhow::Error::msg)?;
    let json = Program::deserialize_json(&json_text).map_err(anyhow::Error::msg)?;
    let bytes = program.serialize_binary().map_err(anyhow::Error::msg)?;
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&bytes).map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("unexpected partial IP program");
    };
    for decoded in [json, binary] {
        assert_eq!(program.literals, decoded.literals);
        assert_eq!(program.rule_tree, decoded.rule_tree);
        assert_eq!(program.metadata.annotations, decoded.metadata.annotations);
    }
    for version in [7_u32, 8, 9] {
        let mut old = bytes.clone();
        old[4..8].copy_from_slice(&version.to_le_bytes());
        assert!(matches!(
            Program::deserialize_binary(&old).map_err(anyhow::Error::msg)?,
            DeserializationResult::Partial(_)
        ));
    }
    let mut wire: serde_json::Value = serde_json::from_str(&json_text)?;
    wire["value_encoding"] = serde_json::json!("typed-v1");
    assert!(Program::deserialize_json(&wire.to_string()).is_err());
    wire["value_encoding"] = serde_json::json!("typed-v2");
    assert!(Program::deserialize_json(&wire.to_string()).is_err());
    wire["value_encoding"] = serde_json::json!("typed-v4");
    for malformed in [
        serde_json::json!({"Extension":{"Ip":"::1/129"}}),
        serde_json::json!({"Extension":{"Ip":"::ffff:127.0.0.1"}}),
        serde_json::json!({"Extension":{"Unknown":"::1"}}),
    ] {
        wire["literals"] = serde_json::json!([malformed]);
        assert!(Program::deserialize_json(&wire.to_string()).is_err());
    }

    // Rego's generic JSON ingress stays ordinary; typed host inputs survive both engines.
    let mut engine = regorus::Engine::new();
    engine.add_policy(
        "ip.rego".into(),
        r#"
        package ip_roundtrip
        result := [input.ip == input.same, input.ip == input.text,
            is_string(input.ip), is_object(input.ip), type_name(input.ip),
            input.ordinary.__extn.fn, input.ip]
    "#
        .into(),
    )?;
    let input = Value::from(BTreeMap::from([
        (Value::from("ip"), scalar.clone()),
        (Value::from("same"), ip("0:0:0:0:0:ffff:7f00:1/120")?),
        (Value::from("text"), Value::from("::ffff:7f00:1/120")),
        (Value::from("ordinary"), ordinary),
    ]));
    engine.set_input(input.clone());
    let expected = Value::from(vec![
        Value::Bool(true),
        Value::Bool(false),
        Value::Bool(false),
        Value::Bool(false),
        Value::from("extension"),
        Value::from("ip"),
        scalar,
    ]);
    assert_eq!(
        engine.eval_rule("data.ip_roundtrip.result".into())?,
        expected
    );
    let compiled = engine.compile_with_entrypoint(&"data.ip_roundtrip.result".into())?;
    let rego_program = regorus::languages::rego::compiler::Compiler::compile_from_policy(
        &compiled,
        &["data.ip_roundtrip.result"],
    )?;
    let rego_json =
        Program::deserialize_json(&rego_program.serialize_json().map_err(anyhow::Error::msg)?)
            .map_err(anyhow::Error::msg)?;
    let DeserializationResult::Complete(rego_binary) = Program::deserialize_binary(
        &rego_program
            .serialize_binary()
            .map_err(anyhow::Error::msg)?,
    )
    .map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("unexpected partial Rego program");
    };
    for variant in [(*rego_program).clone(), rego_json, rego_binary] {
        let mut vm = RegoVM::new();
        vm.load_program(Arc::new(variant));
        vm.set_input(input.clone());
        assert_eq!(
            vm.execute_entry_point_by_name("data.ip_roundtrip.result")?,
            expected
        );
    }
    Ok(())
}

fn check_conditional_program(
    program: regorus::rvm::program::Program,
    input: &Value,
    entry: &str,
    expected: Option<Value>,
) -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};
    use regorus::rvm::vm::{ExecutionMode, ExecutionState};

    let json = Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
        .map_err(anyhow::Error::msg)?;
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&program.serialize_binary().map_err(anyhow::Error::msg)?)
            .map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("unexpected partial conditional program");
    };
    for variant in [program.clone(), json, binary] {
        assert_eq!(
            serde_json::to_value(&variant.instruction_spans)?,
            serde_json::to_value(&program.instruction_spans)?
        );
        assert_eq!(
            serde_json::to_value(&variant.sources)?,
            serde_json::to_value(&program.sources)?
        );
        for strict in [false, true] {
            for cache in [false, true] {
                for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                    let mut vm = RegoVM::new();
                    vm.set_execution_mode(mode);
                    vm.set_strict_builtin_errors(strict);
                    if cache {
                        vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
                    }
                    vm.load_program(Arc::new(variant.clone()));
                    vm.set_input(input.clone());
                    let result = vm.execute_entry_point_by_name(entry);
                    let result = if mode == ExecutionMode::Suspendable && result.is_ok() {
                        match vm.execution_state() {
                            ExecutionState::Completed { result } => Ok(result.clone()),
                            state => {
                                anyhow::bail!("unexpected conditional execution state: {state:?}")
                            }
                        }
                    } else {
                        result
                    };
                    if let Some(expected) = &expected {
                        assert_eq!(
                            &result?, expected,
                            "strict={strict}, cache={cache}, {mode:?}"
                        );
                    } else {
                        assert!(
                            result.is_err(),
                            "strict={strict}, cache={cache}, {mode:?}: {result:?}"
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_extended_has_parses_paths_and_preserves_spans() -> anyhow::Result<()> {
    use regorus::languages::cedar::ast::Expr;
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    use regorus::rvm::Instruction;

    for (expression, attrs) in [
        ("context has a.b.c", vec!["a", "b", "c"]),
        (
            "principal has principal.action.resource.context",
            vec!["principal", "action", "resource", "context"],
        ),
        (
            "context has permit.forbid.when.unless.__cedar2",
            vec!["permit", "forbid", "when", "unless", "__cedar2"],
        ),
        (r#"context has "\u{61}.b""#, vec!["a.b"]),
        (
            r#"context["contact info"] has address.zip"#,
            vec!["address", "zip"],
        ),
        (r#"context has "__cedar""#, vec!["__cedar"]),
        (r#"context has "if""#, vec!["if"]),
        (r#"context has """#, vec![""]),
    ] {
        let source = Source::from_contents("has.cedar".into(), format!(" \n {expression}"))?;
        let expr = Parser::new(&source)?.parse_expression()?;
        let Expr::Has {
            span,
            attrs: actual,
            ..
        } = &expr
        else {
            anyhow::bail!("expected compact has path: {expression}");
        };
        assert_eq!((span.line, span.col), (2, 2));
        assert_eq!(span.text(), expression);
        assert_eq!(
            *actual,
            attrs.into_iter().map(Value::from).collect::<Vec<_>>()
        );
        let program = compile_expr_to_program(&expr)?;
        assert!(program
            .instructions
            .iter()
            .zip(&program.instruction_spans)
            .any(
                |(instruction, span)| matches!(instruction, Instruction::BuiltinCall { .. })
                    && span.as_ref().is_some_and(|span| span.line == 2
                        && span.column == 2
                        && span.length == expression.len())
            ));
    }

    for rhs in [
        "",
        ".",
        "a.",
        "a..b",
        ".a",
        "a.1",
        "a b",
        "a,b",
        "a::b",
        r#"A::"x""#,
        r#""a".b"#,
        r#"a."b""#,
        r#"a["b"]"#,
        r#"["a"]["b"]"#,
        "(a)",
        "(a).b",
        "a()",
        "a.b()",
        "a + 1",
        "a - 1",
        "a * 2",
        "!a.b",
        "-a.b",
        "1",
        "true",
        "false.a",
        "if",
        "a.if",
        "a.then",
        "a.else",
        "a.in",
        "a.is",
        "a.has",
        "a.like",
        "a.true",
        "__cedar.a",
        "a.__cedar",
        "a.é",
        r#""\q""#,
        "a == true",
        "a has b",
    ] {
        let expression = format!("context has {rhs}");
        let source = Source::from_contents("bad-has.cedar".into(), expression.clone())?;
        assert!(
            Parser::new(&source)?.parse_expression().is_err(),
            "{expression}"
        );
        assert!(
            parse_policies(&[format!(
                "permit(principal, action, resource) when {{ {expression} }};"
            )])
            .is_err(),
            "{expression}"
        );
    }
    let source = Source::from_contents("bad-has.cedar".into(), "context == {} has a".into())?;
    assert!(Parser::new(&source)?.parse_expression().is_err());
    Ok(())
}

#[test]
fn cedar_extended_has_traverses_lazily_and_round_trips() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice::id"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {
                "record": {"type": "User", "id": "alice::id"},
                "wrapped": {"attrs": {"owner": false}},
                "contact info": {"address": {"zip": ""}},
                "a.b": false, "if": false, "__cedar": false, "": false
            },
            "entities": [
                {"uid": {"__entity": {"type": "Doc", "id": "spec"}}, "attrs": {
                    "account": {"__entity": {"type": "Account", "id": "alice::id"}}
                }},
                {"uid": {"__entity": {"type": "Account", "id": "alice::id"}}, "attrs": {
                    "details": {"owner": {"__entity": {"type": "User", "id": "alice::id"}}},
                    "missing": {"__entity": {"type": "User", "id": "absent"}}
                }},
                {"uid": {"__entity": {"type": "User", "id": "alice::id"}}, "attrs": {
                    "name": "", "flag": false, "zero": 0, "set": [], "record": {}
                }}
            ]
        }"#,
    )?;
    for (expression, expected) in [
        ("resource has account.details.owner.name", Some(true)),
        ("resource has account.details.owner.flag", Some(true)),
        ("resource has account.details.owner.zero", Some(true)),
        ("resource has account.details.owner.set", Some(true)),
        ("resource has account.details.owner.record", Some(true)),
        ("resource has account.details.owner", Some(true)),
        ("resource has absent.details.owner", Some(false)),
        ("resource has account.absent.owner", Some(false)),
        ("resource has account.details.absent.name", Some(false)),
        ("resource has account.missing.name", Some(false)),
        ("resource has account.missing", Some(true)),
        (r#"User::"absent" has details.owner"#, Some(false)),
        (r#"context["contact info"] has address.zip"#, Some(true)),
        (r#"context has "a.b""#, Some(true)),
        (r#"context has "if""#, Some(true)),
        (r#"context has "__cedar""#, Some(true)),
        (r#"context has """#, Some(true)),
        ("context has record.type", Some(true)),
        ("context has record.name", Some(false)),
        ("context has wrapped.attrs.owner", Some(true)),
        ("context has wrapped.owner", Some(false)),
        ("resource has account.details.owner.name.extra", None),
        ("resource has account.details.owner.flag.extra", None),
        ("resource has account.details.owner.zero.extra", None),
        ("resource has account.details.owner.set.extra", None),
        ("false has a.b", None),
        ("context.nonexistent has a.b", None),
        ("{bad: context.nonexistent} has absent.path", None),
        ("resource has account.nonexistent || context has record.id", Some(true)),
        (
            "(if context has missing.path then principal else resource) has account.details.owner.name",
            Some(true),
        ),
        (
            "(if context has record.id then resource else principal) has account.details.owner.name",
            Some(true),
        ),
        (
            "if context has missing.path then resource.missing else (resource has account.details.owner.name)",
            Some(true),
        ),
        ("!(resource has absent.path) && principal has name", Some(true)),
        ("(resource has account.details.owner.name) == true", Some(true)),
    ] {
        let source = Source::from_contents("has.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            expected.map(Value::Bool),
        ).map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }

    for (condition, expected) in [
        ("resource has account.details.owner.name", Some(0_u64)),
        ("resource has account.absent.name", Some(1)),
        ("resource has account.missing.name", Some(1)),
        ("resource has account.details.owner.flag.extra", None),
        ("context.nonexistent has a.b", None),
    ] {
        let policies = parse_policies(&[
            "permit(principal, action, resource);".into(),
            format!("forbid(principal, action, resource) when {{ {condition} }};"),
        ])?;
        check_conditional_program(
            compile_to_program(&policies)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )
        .map_err(|error| anyhow::anyhow!("{condition}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_calls_preserve_argument_boundaries_and_source_spans() -> anyhow::Result<()> {
    use regorus::languages::cedar::ast::{Access, Expr};
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    for (expression, path, arguments) in [
        ("empty()", vec!["empty"], vec![]),
        (r#"decimal("1",)"#, vec!["decimal"], vec!["1"]),
        (
            r#"Ns::pair(ip("127.0.0.1"), duration("0ms"),)"#,
            vec!["Ns", "pair"],
            vec![r#"ip("127.0.0.1")"#, r#"duration("0ms")"#],
        ),
        (
            r#"outer({v: decimal("1"),}, [ip("127.0.0.1"),], if true then duration("0ms") else duration("1ms"),)"#,
            vec!["outer"],
            vec![
                r#"{v: decimal("1"),}"#,
                r#"[ip("127.0.0.1"),]"#,
                r#"if true then duration("0ms") else duration("1ms")"#,
            ],
        ),
    ] {
        let source = Source::from_contents("calls.cedar".into(), format!(" \n {expression}"))?;
        let Expr::Member { expr, access, .. } = Parser::new(&source)?.parse_expression()? else {
            anyhow::bail!("expected call expression");
        };
        assert!(access.is_empty());
        let Expr::ExtFcnCall {
            span,
            path: actual_path,
            args,
        } = *expr
        else {
            anyhow::bail!("expected function call");
        };
        assert_eq!((span.line, span.col), (2, 2));
        assert_eq!(span.text(), expression);
        assert_eq!(
            actual_path,
            path.into_iter().map(Value::from).collect::<Vec<_>>()
        );
        assert_eq!(
            args.iter().map(|arg| arg.span().text()).collect::<Vec<_>>(),
            arguments
        );
    }

    let source = Source::from_contents(
        "calls.cedar".into(),
        r#"{v: [decimal("1"), ip("127.0.0.1"),],}.v.contains(decimal("2"),)"#.into(),
    )?;
    let Expr::Member { expr, access, .. } = Parser::new(&source)?.parse_expression()? else {
        anyhow::bail!("expected record access");
    };
    let Expr::Record { fields, .. } = *expr else {
        anyhow::bail!("expected record");
    };
    let Expr::Member { expr, .. } = &fields[0].1 else {
        anyhow::bail!("expected set expression");
    };
    let Expr::List { exprs, .. } = expr.as_ref() else {
        anyhow::bail!("expected set");
    };
    assert_eq!(exprs.len(), 2);
    assert_eq!(exprs[0].span().text(), r#"decimal("1")"#);
    assert_eq!(exprs[1].span().text(), r#"ip("127.0.0.1")"#);
    let Access::Call { span, args, .. } = &access[1] else {
        anyhow::bail!("expected member call");
    };
    assert_eq!(span.text(), r#".contains(decimal("2"),)"#);
    assert_eq!(args.len(), 1);
    assert_eq!(args[0].span().text(), r#"decimal("2")"#);

    for expression in [
        r#"unknown("1")"#,
        r#"if true then {v: unknown("1"),} else {v: unknown("0")}"#,
        r#"unknown(datetime("2026-01-01T00:00:00Z"))"#,
        "count([])",
        r#"concat("-", ["a", "b"])"#,
        r#"Ns::ip("127.0.0.1")"#,
    ] {
        let source = Source::from_contents("unsupported-call.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        assert!(
            compile_expr_to_program(&expr)
                .unwrap_err()
                .to_string()
                .contains("unsupported Cedar extension constructor"),
            "{expression}"
        );
    }
    Ok(())
}

#[test]
fn cedar_calls_compose_with_expressions_and_round_trip() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    use regorus::rvm::Instruction;

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {}, "entities": []
        }"#,
    )?;
    // Only Cedar constructors may be called, including in nested expressions.
    for (expression, expected) in [
        (
            r#"{v: ip("127.0.0.1",), tail: 7}.v.isIpv4()"#,
            Value::Bool(true),
        ),
        (
            r#"[ip("127.0.0.1"), ip("::1"),].contains(ip("::1"),)"#,
            Value::Bool(true),
        ),
        (
            r#"if [ip("::1")].contains(ip("::1"),) then ip("127.0.0.1") else ip("0.0.0.0")"#,
            Value::Extension(Rc::new(regorus::value::ExtensionValue::Ip(
                "127.0.0.1".parse()?,
            ))),
        ),
        (
            r#"ip(if ip("::1").isIpv6() then "::1" else context.missing).isLoopback()"#,
            Value::Bool(true),
        ),
        (
            r#"if ip("::1").isIpv6() then {v: ip("::1"),}.v.isLoopback() else context.missing"#,
            Value::Bool(true),
        ),
    ] {
        let source = Source::from_contents("calls.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            Some(expected),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }

    let expression = r#"ip(if ip("::1").isIpv6() then "::1" else "::2")"#;
    let source = Source::from_contents("calls.cedar".into(), format!(" \n {expression}"))?;
    let program = compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)?;
    assert!(program
        .instructions
        .iter()
        .zip(&program.instruction_spans)
        .any(
            |(instruction, span)| matches!(instruction, Instruction::BuiltinCall { .. })
                && span.as_ref().is_some_and(|span| {
                    span.line == 2 && span.column == 2 && span.length == expression.len()
                })
        ));
    check_conditional_program(
        program,
        &input,
        "cedar.evaluate",
        Some(Value::Extension(Rc::new(
            regorus::value::ExtensionValue::Ip("::1".parse()?),
        ))),
    )?;

    for expression in ["[].contains()", "[1].contains(1, 2,)"] {
        let source = Source::from_contents("arity.cedar".into(), expression.into())?;
        assert!(
            compile_expr_to_program(&Parser::new(&source)?.parse_expression()?)
                .unwrap_err()
                .to_string()
                .contains("`contains` expects 1 argument"),
            "{expression}"
        );
    }
    Ok(())
}

#[test]
fn cedar_calls_reject_malformed_delimiters() -> anyhow::Result<()> {
    for expression in [
        "f(",
        "f(,)",
        "f(1,,)",
        "f(1 2)",
        "f(1; 2)",
        "f(1]",
        "f(1}",
        "f(1))",
        "(f(1)",
        "f(g(1)",
        "f(g(1),",
        "f(g(1) h(2))",
        "[f(1) f(2)]",
        "[f(1),,]",
        "[,]",
        "[f(1)] )",
        "{v: f(1) tail: 2}",
        "{v: f(1),,}",
        "{v: f(1}",
        "if f(1 then true else false",
        "if true then f(1 else false",
        "if true then f(1) else f(2",
        "[1].contains(,)",
        "[1].contains(f(1),,)",
        "[1].contains(f(1)",
    ] {
        let source = Source::from_contents("invalid-call.cedar".into(), expression.into())?;
        assert!(
            Parser::new(&source)?.parse_expression().is_err(),
            "{expression}"
        );
    }
    for expression in ["f(1))", "f(1", "[f(1) f(2)]", "{v: f(1}"] {
        let policy = format!("permit(principal, action, resource) when {{ {expression} }};");
        assert!(parse_policies(&[policy.clone()]).is_err(), "{policy}");
    }
    let source = Source::from_contents(
        "deep-call.cedar".into(),
        format!("{}true{}", "f(".repeat(34), ")".repeat(34)),
    )?;
    assert!(Parser::new(&source)?
        .parse_expression()
        .unwrap_err()
        .to_string()
        .contains("expression nesting exceeds"));
    Ok(())
}

#[test]
fn cedar_records_compose_with_expressions_and_preserve_values() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;
    use std::collections::BTreeMap;

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {"yes": true, "n": 4},
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                    "attrs": {"name": "Alice"}, "parents": []}
            ]
        }"#,
    )?;
    for (expression, expected) in [
        ("{}", Some(Value::new_object())),
        (
            r#"{z: {}, a: {principal: principal}, "": [resource],}"#,
            Some(Value::from(BTreeMap::from([
                (Value::from("z"), Value::new_object()),
                (
                    Value::from("a"),
                    Value::from(BTreeMap::from([(
                        Value::from("principal"),
                        Value::Entity("User".into(), "alice".into()),
                    )])),
                ),
                (
                    Value::from(""),
                    Value::from(vec![Value::Entity("Doc".into(), "spec".into())]),
                ),
            ]))),
        ),
        (
            r#"{z: context.n * 2 + 1, a: if context.yes then {x: 7} else {x: context.missing}, b: !false && true}"#,
            Some(Value::from_json_str(r#"{"z":9,"a":{"x":7},"b":true}"#)?),
        ),
        (
            r#"{ "\u{41}\0": {"}]:else": 3}, }["A\0"]["}]:else"] + 4 * 2"#,
            Some(Value::from(11)),
        ),
        (
            r#"(if false then {"": context.missing} else {"": principal})[""].name"#,
            Some(Value::from("Alice")),
        ),
        (
            r#"[{tags: [1, 2, 1], who: principal}].contains({who: User::"alice", tags: [2, 1]})"#,
            Some(Value::Bool(true)),
        ),
        (
            r#"{permit: 1, forbid: 2, when: 3, unless: 4, context: 5}.when == 3"#,
            Some(Value::Bool(true)),
        ),
        (
            r#"{"true": 1, "if": 2, "__cedar": 3}["if"]"#,
            Some(Value::from(2)),
        ),
        (
            r#"{type: "User", id: "alice"} == principal"#,
            Some(Value::Bool(false)),
        ),
        (
            r#"{__entity: {type: "User", id: "alice"}}.__entity.id"#,
            Some(Value::from("alice")),
        ),
        (
            r#"(if true then {a: 1} else {a: context.n}).a + {b: context.n}.b"#,
            Some(Value::from(5)),
        ),
        (
            "if false then {bad: context.missing} else {ok: 1}.ok",
            Some(Value::from(1)),
        ),
        ("{ok: true, unused: context.missing}.ok", None),
        ("{ok: true, unused: (1).contains(1)}.ok", None),
        ("{ok: true}.missing", None),
        ("{a: {}}.a || true", None),
    ] {
        let source = Source::from_contents("record.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            expected,
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }

    for (policy, expected) in [
        (
            r#"permit(principal, action, resource) when {
                {allow: if context.yes then {v: true} else {v: false},}.allow.v
            };"#,
            Some(Value::from(1)),
        ),
        (
            r#"permit(principal, action, resource) when { {v: false}.v };"#,
            Some(Value::from(0)),
        ),
        (
            r#"permit(principal, action, resource);
                forbid(principal, action, resource) when { {v: true}.v };"#,
            Some(Value::from(0)),
        ),
        (
            r#"permit(principal, action, resource);
                forbid(principal, action, resource) when {
                    {v: true, unused: context.missing}.v
                };"#,
            None,
        ),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[policy.into()])?)?,
            &input,
            "cedar.authorize",
            expected,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_records_preserve_nested_source_spans() -> anyhow::Result<()> {
    use regorus::languages::cedar::ast::Expr;

    let source = Source::from_contents(
        "record.cedar".into(),
        " \n{ \"\\u{41}\":\n {x: context.n + 1}, // nested value\n z: false, }.A.x".into(),
    )?;
    let Expr::Member { expr, access, .. } = Parser::new(&source)?.parse_expression()? else {
        anyhow::bail!("expected record access");
    };
    assert_eq!(access.len(), 2);
    let Expr::Record { span, fields } = *expr else {
        anyhow::bail!("expected record literal");
    };
    assert_eq!((span.line, span.col, span.start), (2, 1, 2));
    assert_eq!(
        span.text(),
        "{ \"\\u{41}\":\n {x: context.n + 1}, // nested value\n z: false, }"
    );
    assert_eq!(fields[0].0, Value::from("A"));
    let Expr::Member { expr, .. } = &fields[0].1 else {
        anyhow::bail!("expected nested record");
    };
    let Expr::Record { span, fields } = expr.as_ref() else {
        anyhow::bail!("expected nested record literal");
    };
    assert_eq!((span.line, span.col), (3, 2));
    assert_eq!(span.text(), "{x: context.n + 1}");
    assert_eq!(fields[0].1.span().text(), "context.n + 1");
    Ok(())
}

#[test]
fn cedar_records_reject_malformed_fields_and_duplicate_decoded_keys() -> anyhow::Result<()> {
    for expression in [
        "{",
        "{a",
        "{a:}",
        "{a: 1",
        "{a 1}",
        "{a: 1 b: 2}",
        "{,}",
        "{a: 1,,}",
        "{a: 1; b: 2}",
        "{1: true}",
        "{true: 1}",
        "{false: 1}",
        "{if: 1}",
        "{then: 1}",
        "{else: 1}",
        "{in: 1}",
        "{is: 1}",
        "{has: 1}",
        "{like: 1}",
        "{__cedar: 1}",
        r#"{("a"): 1}"#,
        "{context.n: 1}",
        "{A::B: 1}",
        "{[1]: 2}",
        "{`a`: 1}",
        r#"{a: 1, "a": 2}"#,
        r#"{"\x61": 1, "\u{61}": 2}"#,
        r#"{a: {x: 1, x: 2}}"#,
        "{a: true} trailing",
    ] {
        let source = Source::from_contents("invalid-record.cedar".into(), expression.into())?;
        assert!(
            Parser::new(&source)?.parse_expression().is_err(),
            "{expression}"
        );
    }
    for policy in [
        "permit(principal, action, resource) when { {a: true}.a;",
        "permit(principal, action, resource) when { {a: true}.a }};",
        "permit(principal, action, resource) when { {a: true,}.a, };",
    ] {
        assert!(parse_policies(&[policy.into()]).is_err(), "{policy}");
    }
    let source = Source::from_contents(
        "deep-record.cedar".into(),
        format!("{}true{}", "{a: ".repeat(34), "}".repeat(34)),
    )?;
    assert!(Parser::new(&source)?
        .parse_expression()
        .unwrap_err()
        .to_string()
        .contains("expression nesting exceeds"));
    Ok(())
}

#[test]
fn cedar_conditionals_select_values_lazily_and_preserve_input_loads() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "Ns::User", "id": "alice::part"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {"yes": true, "no": false, "record": {"name": "Alice"},
                "nil": null, "tags": [1, 2]},
            "entities": [
                {"uid": {"__entity": {"type": "Ns::User", "id": "alice::part"}},
                    "attrs": {"name": "Alice"},
                    "parents": [{"__entity": {"type": "Group", "id": "all"}}]}
            ]
        }"#,
    )?;
    for (expression, expected) in [
        (
            "if context.yes then true else context.missing",
            Some(Value::Bool(true)),
        ),
        (
            "if context.no then context.missing else false",
            Some(Value::Bool(false)),
        ),
        ("if true then 7 else context.missing", Some(Value::from(7))),
        (
            "if false then context.missing else \"ok\"",
            Some(Value::from("ok")),
        ),
        (
            "if true then [1, 2] else context.missing",
            Some(Value::from(vec![Value::from(1), Value::from(2)])),
        ),
        (
            "if false then context.missing else context.record",
            Some(Value::from_json_str(r#"{"name":"Alice"}"#)?),
        ),
        (
            r#"if true then Ns::User::"alice::part" else "Ns::User::alice::part""#,
            Some(Value::Entity("Ns::User".into(), "alice::part".into())),
        ),
        (
            "if false then context.missing else if true then context.tags else context.missing",
            Some(Value::from(vec![Value::from(1), Value::from(2)])),
        ),
        (
            "if (if false then false else true) then 9 else context.missing",
            Some(Value::from(9)),
        ),
        // The unselected arm must not poison cached context/entity-store loads.
        (
            "(if false then context.no else context.yes) && context.yes",
            Some(Value::Bool(true)),
        ),
        (
            "(if true then true else context.no) && context.yes",
            Some(Value::Bool(true)),
        ),
        (
            "(if true then principal.name else context.missing) == \"Alice\"",
            Some(Value::Bool(true)),
        ),
        (
            "(if false then principal.name else \"Alice\") == principal.name",
            Some(Value::Bool(true)),
        ),
        (
            "(if true then true else action == principal) && action == Action::\"read\"",
            Some(Value::Bool(true)),
        ),
        (
            "(if false then resource == principal else true) && resource == Doc::\"spec\"",
            Some(Value::Bool(true)),
        ),
        (
            "(if false then principal in Group::\"all\" else true) && principal in Group::\"all\"",
            Some(Value::Bool(true)),
        ),
        (
            "[principal].contains(if true then principal else context.missing)",
            Some(Value::Bool(true)),
        ),
        (
            "(if false then \"Ns::User::alice::part\" else principal) == \"Ns::User::alice::part\"",
            Some(Value::Bool(false)),
        ),
        ("if true then context.missing else 1", None),
        ("if false then 1 else context.missing", None),
        ("if context.missing then true else true", None),
        ("if context.nil then true else true", None),
        ("if 1 then true else true", None),
        ("if \"true\" then true else true", None),
        ("if [] then true else true", None),
        ("if context.record then true else true", None),
        ("if principal then true else true", None),
        ("if !1 then true else true", None),
        (
            "if true then true else if 1 then true else false",
            Some(Value::Bool(true)),
        ),
        ("if false then true else if 1 then true else false", None),
        ("if (true && context.nil) then true else true", None),
        ("if true then (1).contains(1) else false", None),
        ("if true then context.missing.contains(1) else false", None),
        (
            "if false then context.missing.contains(1) else true",
            Some(Value::Bool(true)),
        ),
    ] {
        let source = Source::from_contents("conditional.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            expected,
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_conditional_forbids_and_boolean_contexts_preserve_errors() -> anyhow::Result<()> {
    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {"nil": null}, "entities": []
        }"#,
    )?;
    for (condition, expected) in [
        ("if true then true else context.missing", Some(true)),
        ("if false then context.missing else false", Some(false)),
        (
            "if false then false else if true then true else context.missing",
            Some(true),
        ),
        ("if true then context.missing else false", None),
        ("if false then true else context.missing", None),
        ("if context.nil then false else false", None),
        ("if true then 1 else false", None),
        ("if true then context.nil else false", None),
        ("!(if true then 1 else false)", None),
        ("(if true then context.nil else false) || false", None),
        ("(if false then false else context.nil) && true", None),
    ] {
        for forbid in [false, true] {
            for clause in ["when", "unless"] {
                let effect = if forbid { "forbid" } else { "permit" };
                let mut policies = vec![format!(
                    "{effect}(principal, action, resource) {clause} {{ {condition} }};"
                )];
                if forbid {
                    policies.push("permit(principal, action, resource);".into());
                }
                let expected = expected
                    .map(|value| Value::from(u64::from((value != (clause == "unless")) != forbid)));
                check_conditional_program(
                    compile_to_program(&parse_policies(&policies)?)?,
                    &input,
                    "cedar.authorize",
                    expected,
                )
                .map_err(|error| anyhow::anyhow!("{effect} {clause} {condition}: {error:#}"))?;
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_short_circuit_booleans_preserve_errors_and_register_dominance() -> anyhow::Result<()> {
    use regorus::languages::cedar::compiler::compile_expr_to_program;

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {"yes": true, "no": false, "nil": null, "record": {}},
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                    "attrs": {"yes": true},
                    "parents": [{"__entity": {"type": "Group", "id": "all"}}]}
            ]
        }"#,
    )?;
    for (expression, expected) in [
        ("false && context.missing", Some(false)),
        ("true || context.missing", Some(true)),
        ("true && context.missing", None),
        ("false || context.missing", None),
        ("false && (1).contains(1)", Some(false)),
        ("true || (1).contains(1)", Some(true)),
        ("true && (1).contains(1)", None),
        ("false || (1).contains(1)", None),
        ("false && 1", Some(false)),
        ("true || context.nil", Some(true)),
        ("1 && false", None),
        ("context.nil || true", None),
        ("[] && false", None),
        ("context.record || true", None),
        ("principal && false", None),
        ("\"true\" || true", None),
        ("true && 1", None),
        ("false || context.nil", None),
        ("true && []", None),
        ("false || context.record", None),
        ("true && principal", None),
        ("false || \"true\"", None),
        ("context.missing && false", None),
        ("context.missing || true", None),
        ("(false && context.no) || context.yes", Some(true)),
        ("(true || context.no) && context.yes", Some(true)),
        ("(false && principal.yes) || principal.yes", Some(true)),
        (
            "(true || action == principal) && action == Action::\"read\"",
            Some(true),
        ),
        (
            "(false && resource == principal) || resource == Doc::\"spec\"",
            Some(true),
        ),
        (
            "(true || principal in Group::\"all\") && principal in Group::\"all\"",
            Some(true),
        ),
        (
            "(if true then (false && context.no) else context.no) || context.yes",
            Some(true),
        ),
        (
            "(false && (if context.no then context.missing else true)) || context.yes",
            Some(true),
        ),
        (
            "(if false then true else false) && context.missing.contains(\"***\")",
            Some(false),
        ),
        ("principal is Doc in context.missing", Some(false)),
        ("principal is User in context.missing", None),
    ] {
        let source = Source::from_contents("short_circuit.cedar".into(), expression.into())?;
        let expr = Parser::new(&source)?.parse_expression()?;
        check_conditional_program(
            compile_expr_to_program(&expr)?,
            &input,
            "cedar.evaluate",
            expected.map(Value::Bool),
        )
        .map_err(|error| anyhow::anyhow!("{expression}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_short_circuit_policy_scopes_and_conditions() -> anyhow::Result<()> {
    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {"yes": true, "nil": null},
            "entities": [
                {"uid": {"__entity": {"type": "User", "id": "alice"}},
                    "attrs": {"yes": true}, "parents": []}
            ]
        }"#,
    )?;
    for (scope, clauses, matches) in [
        (
            "principal == User::\"other\", action, resource",
            "when { context.missing }",
            Some(false),
        ),
        (
            "principal, action == Action::\"write\", resource",
            "unless { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource == Doc::\"other\"",
            "when { context.missing }",
            Some(false),
        ),
        (
            "principal is Doc in Group::\"all\", action, resource",
            "when { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource is User in Group::\"all\"",
            "unless { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "when { false } when { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "unless { true } unless { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "when { true } unless { true } when { context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "unless { false } when { context.yes }",
            Some(true),
        ),
        (
            "principal, action, resource",
            "when { false && context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "unless { true || context.missing }",
            Some(false),
        ),
        (
            "principal, action, resource",
            "when { context.missing } when { false }",
            None,
        ),
        (
            "principal, action, resource",
            "unless { false } when { context.missing }",
            None,
        ),
        (
            "principal, action, resource",
            "when { true } unless { context.nil }",
            None,
        ),
        (
            "principal, action, resource",
            "when { context.nil } when { false }",
            None,
        ),
    ] {
        for forbid in [false, true] {
            let effect = if forbid { "forbid" } else { "permit" };
            let mut policies = vec![format!("{effect}({scope}) {clauses};")];
            // A later policy must not reuse input/entity registers loaded only in a skipped body.
            if forbid {
                policies.push(
                    "permit(principal, action, resource) when { principal.yes && context.yes };"
                        .into(),
                );
            } else {
                policies.push(
                    "forbid(principal, action, resource) unless { principal.yes && context.yes };"
                        .into(),
                );
            }
            check_conditional_program(
                compile_to_program(&parse_policies(&policies)?)?,
                &input,
                "cedar.authorize",
                matches.map(|value| Value::from(u64::from(value != forbid))),
            )
            .map_err(|error| anyhow::anyhow!("{effect}({scope}) {clauses}: {error:#}"))?;
        }
    }
    // A successful permit or forbid must not hide another policy's evaluated error.
    for policies in [
        vec![
            "permit(principal, action, resource);",
            "permit(principal, action, resource) when { context.missing };",
        ],
        vec![
            "forbid(principal, action, resource);",
            "permit(principal, action, resource) when { context.missing };",
        ],
        vec![
            "permit(principal, action, resource);",
            "forbid(principal, action, resource) when { context.missing };",
        ],
    ] {
        let policies = policies.into_iter().map(String::from).collect::<Vec<_>>();
        check_conditional_program(
            compile_to_program(&parse_policies(&policies)?)?,
            &input,
            "cedar.authorize",
            None,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_short_circuit_scope_qualifier_order() -> anyhow::Result<()> {
    let mut input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "User", "id": "alice"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Doc", "id": "spec"}},
            "context": {}, "entities": []
        }"#,
    )?;
    // A malformed native store makes hierarchy evaluation observably fail if reached.
    input
        .as_object_mut()?
        .insert(Value::from("entities"), Value::from("invalid store"));
    for (scope, expected) in [
        (
            "principal == User::\"other\", action in [Action::\"read\"], resource",
            Some(0),
        ),
        (
            "principal, action == Action::\"write\", resource in Doc::\"spec\"",
            Some(0),
        ),
        (
            "principal is Doc in Group::\"all\", action, resource",
            Some(0),
        ),
        (
            "principal, action, resource is User in Group::\"all\"",
            Some(0),
        ),
        (
            "principal is User in Group::\"all\", action, resource",
            None,
        ),
        (
            "principal, action in [Action::\"read\"], resource == Doc::\"other\"",
            None,
        ),
        (
            "principal in Group::\"all\", action == Action::\"write\", resource",
            None,
        ),
    ] {
        check_conditional_program(
            compile_to_program(&parse_policies(&[format!("permit({scope});")])?)?,
            &input,
            "cedar.authorize",
            expected.map(Value::from),
        )
        .map_err(|error| anyhow::anyhow!("{scope}: {error:#}"))?;
    }
    Ok(())
}

#[test]
fn cedar_entities_never_alias_strings_or_records() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};

    let input = cedar_input(
        r#"{
            "principal": {"__entity": {"type": "Ns::User", "id": "alice::part"}},
            "action": {"__entity": {"type": "Action", "id": "read"}},
            "resource": {"__entity": {"type": "Ns::Doc", "id": "spec"}},
            "context": {
                "text": "Ns::User::alice::part",
                "record": {"type": "Ns::User", "id": "alice::part"},
                "uid": {"__entity": {"type": "Ns::User", "id": "alice::part"}},
                "other": {"__entity": {"type": "Ns::User::alice", "id": "part"}}
            },
            "entities": [
                {"uid": {"__entity": {"type": "Ns::User", "id": "alice::part"}},
                    "attrs": {"name": "Alice", "text": "Ns::User::alice::part",
                        "owner": {"__entity": {"type": "Ns::User", "id": "alice::part"}}},
                    "parents": [{"__entity": {"type": "Ns::Group", "id": "editors::all"}}]},
                {"uid": {"__entity": {"type": "Ns::Group", "id": "editors::all"}},
                    "parents": [{"__entity": {"type": "Ns::Group", "id": "all"}}]},
                {"uid": {"__entity": {"type": "Ns::User::alice", "id": "part"}},
                    "attrs": {"name": "Other"}}
            ]
        }"#,
    )?;

    for (condition, expected) in [
        (r#"[User::"alice"].contains("User::alice")"#, Some(false)),
        (r#"![User::"alice"].contains("User::alice")"#, Some(true)),
        (r#"User::"alice" == "User::alice""#, Some(false)),
        (r#"User::"alice" != "User::alice""#, Some(true)),
        (r#"principal == context.text"#, Some(false)),
        (r#"[principal].contains(context.text)"#, Some(false)),
        (r#"[context.text].contains(principal)"#, Some(false)),
        (r#"principal == context.record"#, Some(false)),
        (r#"[principal].contains(context.record)"#, Some(false)),
        (r#"principal == context.uid"#, Some(true)),
        (r#"[principal].contains(context.uid)"#, Some(true)),
        (r#"principal == context.other"#, Some(false)),
        (r#"context.other.name == "Other""#, Some(true)),
        (r#"principal is Ns::User"#, Some(true)),
        (r#"!(principal is Ns::User::alice)"#, Some(true)),
        (r#"principal in Ns::Group::"all""#, Some(true)),
        (
            r#"principal in Ns::Group::"all" && !(context.other in Ns::Group::"all")"#,
            Some(true),
        ),
        (r#"principal in [Ns::Group::"editors::all"]"#, Some(true)),
        (r#"principal in principal"#, Some(true)),
        (r#"context.other in principal"#, Some(false)),
        (r#"principal.owner.name == "Alice""#, Some(true)),
        (r#"principal.text == context.text"#, Some(true)),
        (r#"principal.text == principal"#, Some(false)),
        (r#"principal has name"#, Some(true)),
        (r#"context.record.type == "Ns::User""#, Some(true)),
        (r#"context.record has type"#, Some(true)),
        (
            r#"[[principal, 1, 1]].contains([1, context.uid])"#,
            Some(true),
        ),
        (
            r#"[[principal, 1]].contains([1, context.text])"#,
            Some(false),
        ),
        (r#"principal in context.text"#, None),
        (r#"context.text in principal"#, None),
        (r#"context.record in principal"#, None),
        (r#"context.record is Ns::User"#, None),
        (r#"context.text is Ns::User"#, None),
        (r#"context.text.name == "Alice""#, None),
        (r#"context.text has name"#, None),
    ] {
        for forbid in [false, true] {
            let effect = if forbid { "forbid" } else { "permit" };
            let mut policies = vec![format!(
                "{effect}(principal, action, resource) when {{ {condition} }};"
            )];
            if forbid {
                policies.push("permit(principal, action, resource);".into());
            }
            let program = compile_to_program(&parse_policies(&policies)?)?;
            let json =
                Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                    .map_err(anyhow::Error::msg)?;
            let DeserializationResult::Complete(binary) = Program::deserialize_binary(
                &program.serialize_binary().map_err(anyhow::Error::msg)?,
            )
            .map_err(anyhow::Error::msg)?
            else {
                anyhow::bail!("unexpected partial Cedar program");
            };
            for program in [program, json, binary] {
                for strict in [false, true] {
                    for cache in [false, true] {
                        let mut vm = RegoVM::new();
                        vm.set_strict_builtin_errors(strict);
                        if cache {
                            vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
                        }
                        vm.load_program(Arc::new(program.clone()));
                        vm.set_input(input.clone());
                        let result = vm.execute_entry_point_by_name("cedar.authorize");
                        if let Some(expected) = expected {
                            assert_eq!(
                                result?,
                                Value::from(u64::from(expected != forbid)),
                                "{effect}: {condition}"
                            );
                        } else {
                            assert!(result.is_err(), "{effect}: {condition}: {result:?}");
                        }
                    }
                }
            }
        }
    }

    for scope in [
        r#"principal == Ns::User::"alice::part", action == Action::"read", resource == Ns::Doc::"spec""#,
        r#"principal is Ns::User in Ns::Group::"all", action, resource is Ns::Doc"#,
    ] {
        let program = compile_to_program(&parse_policies(&[format!("permit({scope});")])?)?;
        let mut vm = RegoVM::new();
        vm.load_program(Arc::new(program));
        vm.set_input(input.clone());
        assert_eq!(
            vm.execute_entry_point_by_name("cedar.authorize")?,
            Value::from(1)
        );
    }
    Ok(())
}

#[test]
fn cedar_typed_serialization_and_invalid_inputs() -> anyhow::Result<()> {
    use regorus::rvm::program::{DeserializationResult, Program};
    use std::collections::{BTreeMap, BTreeSet};

    let entity = Value::Entity("Ns::User".into(), "a::b".into());
    let record = Value::from_json_str(r#"{"type":"Ns::User","id":"a::b"}"#)?;
    let escape = Value::from_json_str(r#"{"__entity":{"type":"Ns::User","id":"a::b"}}"#)?;
    assert_ne!(entity, record);
    assert_ne!(entity, escape);
    assert!(entity.to_json_str().is_err());
    assert!(serde_json::to_string(&entity).is_err());
    // Generic JSON ingress must not change ordinary Rego records.
    assert!(matches!(escape, Value::Object(_)));
    let mut program = compile_to_program(&parse_policies(&[
        r#"permit(principal == Ns::User::"a::b", action, resource);"#.into(),
    ])?)?;
    let nested = Value::from(BTreeMap::from([(
        entity.clone(),
        Value::from(BTreeSet::from([
            entity.clone(),
            record,
            escape,
            Value::from("Ns::User::a::b"),
        ])),
    )]));
    program.literals.push(nested.clone());
    program.rule_tree = nested;
    program.metadata.annotations.insert("entity".into(), entity);
    let json_text = program.serialize_json().map_err(anyhow::Error::msg)?;
    let json = Program::deserialize_json(&json_text).map_err(anyhow::Error::msg)?;
    let bytes = program.serialize_binary().map_err(anyhow::Error::msg)?;
    assert!(Program::can_deserialize(&bytes).map_err(anyhow::Error::msg)?);
    let DeserializationResult::Complete(binary) =
        Program::deserialize_binary(&bytes).map_err(anyhow::Error::msg)?
    else {
        anyhow::bail!("unexpected partial program")
    };
    for decoded in [json, binary] {
        assert_eq!(program.literals, decoded.literals);
        assert_eq!(program.rule_tree, decoded.rule_tree);
        assert_eq!(program.metadata.annotations, decoded.metadata.annotations);
    }
    let mut legacy_json: serde_json::Value = serde_json::from_str(&json_text)?;
    legacy_json
        .as_object_mut()
        .unwrap()
        .remove("value_encoding");
    assert!(Program::deserialize_json(&legacy_json.to_string()).is_err());
    let mut invalid_json: serde_json::Value = serde_json::from_str(&json_text)?;
    invalid_json["literals"] = serde_json::json!([{"Entity": ["Ns::User", 1]}]);
    assert!(Program::deserialize_json(&invalid_json.to_string()).is_err());
    let mut legacy_bytes = bytes;
    legacy_bytes[4..8].copy_from_slice(&7_u32.to_le_bytes());
    assert!(matches!(
        Program::deserialize_binary(&legacy_bytes).map_err(anyhow::Error::msg)?,
        DeserializationResult::Partial(_)
    ));
    let rego = Program::new();
    let mut rego_bytes = rego.serialize_binary().map_err(anyhow::Error::msg)?;
    rego_bytes[4..8].copy_from_slice(&7_u32.to_le_bytes());
    assert!(matches!(
        Program::deserialize_binary(&rego_bytes).map_err(anyhow::Error::msg)?,
        DeserializationResult::Partial(_)
    ));

    let mut depth_program = compile_to_program(&parse_policies(&[
        "permit(principal, action, resource);".into(),
    ])?)?;
    let nested = (0..32).fold(
        Value::Entity("Ns::User".into(), "alice".into()),
        |value, _| Value::from(vec![value]),
    );
    depth_program.literals.push(nested);
    let json = depth_program.serialize_json().map_err(anyhow::Error::msg)?;
    assert_eq!(
        Program::deserialize_json(&json)
            .map_err(anyhow::Error::msg)?
            .literals,
        depth_program.literals
    );

    let base = serde_json::json!({
        "principal": {"__entity":{"type":"User","id":"alice"}},
        "action": {"__entity":{"type":"Action","id":"read"}},
        "resource": {"__entity":{"type":"Doc","id":"spec"}},
        "context": {}, "entities": []
    });
    for entities in [
        serde_json::json!({"User::alice": {"attrs": {}}}),
        serde_json::json!([{"uid":{"__entity":{"type":"User","id":"alice"}},
            "parents": ["User::alice"]}]),
        serde_json::json!([
            {"uid":{"__entity":{"type":"User","id":"alice"}}},
            {"uid":{"__entity":{"type":"User","id":"alice"}}}
        ]),
    ] {
        let mut invalid = base.clone();
        invalid["entities"] = entities;
        assert!(regorus::languages::cedar::input::from_value(Value::from(invalid)).is_err());
    }

    let valid = regorus::languages::cedar::input::from_value(Value::from(base))?;
    let program = compile_to_program(&parse_policies(&[
        "permit(principal, action, resource);".into()
    ])?)?;
    for strict in [false, true] {
        let mut invalid = valid.clone();
        invalid
            .as_object_mut()?
            .insert(Value::from("principal"), Value::from("User::alice"));
        let mut vm = RegoVM::new();
        vm.load_program(Arc::new(program.clone()));
        vm.set_strict_builtin_errors(strict);
        vm.set_input(invalid);
        assert!(vm.execute_entry_point_by_name("cedar.authorize").is_err());
    }

    let program = compile_to_program(&parse_policies(&[
        "permit(principal, action, resource);".into(),
        r#"forbid(principal in Group::"all", action, resource);"#.into(),
    ])?)?;
    let uid = Value::Entity("User".into(), "alice".into());
    for store in [
        Value::from_json_str(r#"{"User::alice":{"parents":["Group::all"]}}"#)?,
        Value::from(BTreeMap::from([(uid.clone(), Value::from(1))])),
        Value::from(BTreeMap::from([(
            uid.clone(),
            Value::from_json_str(r#"{"parents":["Group::all"]}"#)?,
        )])),
        Value::from(BTreeMap::from([(
            uid,
            Value::from_json_str(r#"{"attrs":1}"#)?,
        )])),
    ] {
        for strict in [false, true] {
            let mut invalid = valid.clone();
            invalid
                .as_object_mut()?
                .insert(Value::from("entities"), store.clone());
            let mut vm = RegoVM::new();
            vm.load_program(Arc::new(program.clone()));
            vm.set_strict_builtin_errors(strict);
            vm.set_input(invalid);
            assert!(vm.execute_entry_point_by_name("cedar.authorize").is_err());
        }
    }

    for invalid in [
        r#""User::alice""#,
        r#"{"type":"User","id":"alice","extra":true}"#,
        r#"{"__entity":{"type":"User","id":1}}"#,
        r#"{"__entity":{"type":"User","id":"alice","extra":true}}"#,
        r#"{"__entity":{"type":"User","id":"alice"},"extra":true}"#,
    ] {
        let input = serde_json::json!({
            "principal": serde_json::from_str::<serde_json::Value>(invalid)?,
            "action": {"__entity":{"type":"Action","id":"read"}},
            "resource": {"__entity":{"type":"Doc","id":"spec"}},
            "context": {}, "entities": []
        });
        assert!(
            regorus::languages::cedar::input::from_value(Value::from(input)).is_err(),
            "{invalid}"
        );
    }
    Ok(())
}
