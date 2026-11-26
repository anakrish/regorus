// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::{parse_policies, CedarCache};
use regorus::languages::cedar::authorization::{
    AuthorizationError, Authorizer, Decision, EvaluationError,
};
use regorus::rvm::program::{DeserializationResult, Program};
use regorus::rvm::vm::{ExecutionMode, RegoVM, VmError};
use regorus::rvm::Instruction;
use regorus::{Rc, Value};
use std::collections::BTreeSet;
use std::sync::Arc;

fn input() -> anyhow::Result<Value> {
    regorus::languages::cedar::input::from_value(Value::from(serde_json::json!({
        "principal": {"type":"User","id":"alice"},
        "action": {"type":"Action","id":"read"},
        "resource": {"type":"Doc","id":"file"},
        "context": {},
        "entities": [{
            "uid": {"type":"User","id":"alice"}, "attrs": {},
            "parents": [{"type":"Group","id":"all"}]
        }]
    })))
}

fn variants(authorizer: Authorizer) -> anyhow::Result<[Authorizer; 3]> {
    let mut json = vec![];
    let mut binary = vec![];
    for program in authorizer.programs() {
        json.push(Arc::new(
            Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?,
        ));
        let DeserializationResult::Complete(decoded) =
            Program::deserialize_binary(&program.serialize_binary().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?
        else {
            anyhow::bail!("unexpected partial Cedar policy");
        };
        binary.push(Arc::new(decoded));
    }
    Ok([
        authorizer,
        Authorizer::from_programs(json)?,
        Authorizer::from_programs(binary)?,
    ])
}

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|id| (*id).into()).collect()
}

fn json_policy() -> serde_json::Value {
    serde_json::json!({
        "effect": "permit",
        "principal": {"op": "all"},
        "action": {"op": "All"},
        "resource": {"op": "all"},
        "conditions": []
    })
}

fn parse_json_policy(
    value: &serde_json::Value,
) -> anyhow::Result<regorus::languages::cedar::ast::Policy> {
    let source = regorus::Source::from_contents("policy.json".into(), value.to_string())?;
    Ok(regorus::languages::cedar::json::parse_policy(&source)?)
}

fn compare_json_policy(
    json: &serde_json::Value,
    text: &str,
    matched: bool,
    errored: bool,
) -> anyhow::Result<()> {
    let json = parse_json_policy(json)?;
    let text_policies = parse_policies(&[text.into()])?;
    for authorizer in [
        Authorizer::compile(&[json])?,
        Authorizer::compile(&text_policies)?,
    ] {
        for authorizer in variants(authorizer)? {
            let response = authorizer.authorize(&mut RegoVM::new(), input()?)?;
            assert_eq!(response.decision == Decision::Allow, matched, "{text}");
            assert_eq!(
                response.reasons,
                if matched { set(&["policy0"]) } else { set(&[]) },
                "{text}"
            );
            assert_eq!(
                response
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.policy_id.clone())
                    .collect::<BTreeSet<_>>(),
                if errored { set(&["policy0"]) } else { set(&[]) },
                "{text}"
            );
        }
    }
    Ok(())
}

#[test]
fn cedar_json_scopes_annotations_and_conditions_match_text() -> anyhow::Result<()> {
    use serde_json::json;
    for (field, scope, text, matched) in [
        (
            "principal",
            json!({"op":"==","entity":{"type":"User","id":"alice"}}),
            r#"principal == User::"alice""#,
            true,
        ),
        (
            "principal",
            json!({"op":"==","entity":{"type":"User","id":"other"}}),
            r#"principal == User::"other""#,
            false,
        ),
        (
            "principal",
            json!({"op":"in","entity":{"__entity":{"type":"Group","id":"all"}}}),
            r#"principal in Group::"all""#,
            true,
        ),
        (
            "principal",
            json!({"op":"is","entity_type":"User"}),
            "principal is User",
            true,
        ),
        (
            "principal",
            json!({"op":"is","entity_type":"User","in":{"entity":{"type":"Group","id":"all"}}}),
            r#"principal is User in Group::"all""#,
            true,
        ),
        (
            "principal",
            json!({"op":"is","entity_type":"Ns::User","in":null}),
            "principal is Ns::User",
            false,
        ),
        (
            "action",
            json!({"op":"==","entity":{"type":"Action","id":"read"}}),
            r#"action == Action::"read""#,
            true,
        ),
        (
            "action",
            json!({"op":"in","entity":{"type":"Action","id":"read"}}),
            r#"action in Action::"read""#,
            true,
        ),
        (
            "action",
            json!({"op":"in","entities":[{"type":"Action","id":"other"},{"type":"Action","id":"read"}]}),
            r#"action in [Action::"other", Action::"read"]"#,
            true,
        ),
        (
            "action",
            json!({"op":"in","entities":[]}),
            "action in []",
            false,
        ),
        (
            "resource",
            json!({"op":"==","entity":{"type":"Doc","id":"file"}}),
            r#"resource == Doc::"file""#,
            true,
        ),
        (
            "resource",
            json!({"op":"in","entity":{"type":"Doc","id":"file"}}),
            r#"resource in Doc::"file""#,
            true,
        ),
        (
            "resource",
            json!({"op":"is","entity_type":"Doc","in":{"entity":{"type":"Doc","id":"file"}}}),
            r#"resource is Doc in Doc::"file""#,
            true,
        ),
    ] {
        let mut policy = json_policy();
        policy[field] = scope;
        policy["annotations"] = json!({"doc": "\"\\\n雪", "flag": null});
        policy["conditions"] = json!([
            {"kind":"when","body":{"Value":true}},
            {"kind":"unless","body":{"Value":false}}
        ]);
        let parsed = parse_json_policy(&policy)?;
        assert_eq!(parsed.annotations[0].value, Value::from("\"\\\n雪"));
        assert_eq!(parsed.annotations[1].value, Value::from(""));
        let scopes = ["principal", "action", "resource"]
            .map(|name| if name == field { text } else { name })
            .join(", ");
        compare_json_policy(
            &policy,
            &format!("permit({scopes}) when {{ true }} unless {{ false }};"),
            matched,
            false,
        )?;
        // Scope gating must prevent both formats from evaluating an erroneous body.
        policy["conditions"] =
            json!([{"kind":"when","body":{".":{"left":{"Var":"context"},"attr":"missing"}}}]);
        compare_json_policy(
            &policy,
            &format!("permit({scopes}) when {{ context.missing }};"),
            false,
            matched,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_json_expressions_literals_extensions_and_lazy_errors_match_text() -> anyhow::Result<()> {
    use serde_json::json;
    for (expression, text, matched, errored) in [
        (
            json!({"==":{"left":{"Value":{"type":"User","id":"alice"}},"right":{"Record":{"type":{"Value":"User"},"id":{"Value":"alice"}}}}}),
            r#"{type:"User",id:"alice"} == {type:"User",id:"alice"}"#,
            true,
            false,
        ),
        (
            json!({"==":{"left":{"Value":{"__entity":{"type":"User","id":"alice"}}},"right":{"Var":"principal"}}}),
            r#"User::"alice" == principal"#,
            true,
            false,
        ),
        (
            json!({"!=":{"left":{"Var":"principal"},"right":{"Value":{"type":"User","id":"alice"}}}}),
            r#"principal != {type:"User",id:"alice"}"#,
            true,
            false,
        ),
        (
            json!({"==":{"left":{"Value":{"__entity":{"type":"Ns::User","id":"a\"\\\n雪::b"}}},"right":{"Value":{"__entity":{"type":"Ns::User","id":"a\"\\\n雪::b"}}}}}),
            r#"Ns::User::"a\"\\\n雪::b" == Ns::User::"a\"\\\n雪::b""#,
            true,
            false,
        ),
        (
            json!({".":{"left":{".":{"left":{"Value":{"outer":{"inner":true}}},"attr":"outer"}},"attr":"inner"}}),
            "{outer:{inner:true}}.outer.inner",
            true,
            false,
        ),
        (
            json!({"contains":{"left":{"Set":[{"Value":1},{"+":{"left":{"Value":1},"right":{"Value":1}}}]},"right":{"Value":2}}}),
            "[1, 1+1].contains(2)",
            true,
            false,
        ),
        (
            json!({"containsAll":{"left":{"Value":[1,2,2]},"right":{"Value":[2,1]}}}),
            "[1,2,2].containsAll([2,1])",
            true,
            false,
        ),
        (
            json!({"containsAny":{"left":{"Value":[1]},"right":{"Set":[]}}}),
            "[1].containsAny([])",
            false,
            false,
        ),
        (
            json!({"has":{"left":{"Record":{"x":{"Value":false}}},"attr":"x"}}),
            "{x:false} has x",
            true,
            false,
        ),
        (
            json!({".":{"left":{"Record":{"a\"\\\n雪":{"Value":true}}},"attr":"a\"\\\n雪"}}),
            r#"{ "a\"\\\n雪": true }["a\"\\\n雪"]"#,
            true,
            false,
        ),
        (
            json!({"if-then-else":{"if":{"Value":true},"then":{"Value":true},"else":{".":{"left":{"Var":"context"},"attr":"missing"}}}}),
            "if true then true else context.missing",
            true,
            false,
        ),
        (
            json!({"&&":{"left":{"Value":false},"right":{".":{"left":{"Var":"context"},"attr":"missing"}}}}),
            "false && context.missing",
            false,
            false,
        ),
        (
            json!({"||":{"left":{"Value":true},"right":{".":{"left":{"Var":"context"},"attr":"missing"}}}}),
            "true || context.missing",
            true,
            false,
        ),
        (
            json!({"is":{"left":{"Var":"principal"},"entity_type":"User","in":{"Value":{"__entity":{"type":"Group","id":"all"}}}}}),
            r#"principal is User in Group::"all""#,
            true,
            false,
        ),
        (
            json!({"in":{"left":{"Var":"principal"},"right":{"Value":[{"__entity":{"type":"Group","id":"all"}}]}}}),
            r#"principal in [Group::"all"]"#,
            true,
            false,
        ),
        (json!({"!":{"arg":{"Value":false}}}), "!false", true, false),
        (
            json!({"==":{"left":{"neg":{"arg":{"Value":1}}},"right":{"Value":-1}}}),
            "-1 == -1",
            true,
            false,
        ),
        (
            json!({"<":{"left":{"Value":1},"right":{"Value":2}}}),
            "1 < 2",
            true,
            false,
        ),
        (
            json!({"<=":{"left":{"Value":1},"right":{"Value":1}}}),
            "1 <= 1",
            true,
            false,
        ),
        (
            json!({">":{"left":{"Value":2},"right":{"Value":1}}}),
            "2 > 1",
            true,
            false,
        ),
        (
            json!({">=":{"left":{"Value":1},"right":{"Value":1}}}),
            "1 >= 1",
            true,
            false,
        ),
        (
            json!({"==":{"left":{"-":{"left":{"Value":3},"right":{"*":{"left":{"Value":1},"right":{"Value":2}}}}},"right":{"Value":1}}}),
            "3 - 1 * 2 == 1",
            true,
            false,
        ),
        (
            json!({"==":{"left":{"Value":-9223372036854775808_i64},"right":{"Value":-9223372036854775808_i64}}}),
            "-9223372036854775808 == -9223372036854775808",
            true,
            false,
        ),
        (
            json!({"==":{"left":{"+":{"left":{"Value":9223372036854775807_i64},"right":{"Value":1}}},"right":{"Value":0}}}),
            "9223372036854775807 + 1 == 0",
            false,
            true,
        ),
        (
            json!({"isIpv4":[{"Value":{"__extn":{"fn":"ip","arg":"127.0.0.1"}}}]}),
            r#"ip("127.0.0.1").isIpv4()"#,
            true,
            false,
        ),
        (
            json!({"lessThan":[{"decimal":[{"Value":"1.0"}]},{"Value":{"__extn":{"fn":"decimal","arg":"2.0"}}}]}),
            r#"decimal("1.0").lessThan(decimal("2.0"))"#,
            true,
            false,
        ),
        (
            json!({"==":{"left":{"durationSince":[{"datetime":[{"Value":"2024-01-02T00:00:00Z"}]},{"datetime":[{"Value":"2024-01-01T00:00:00Z"}]}]},"right":{"duration":[{"Value":"1d"}]}}}),
            r#"datetime("2024-01-02T00:00:00Z").durationSince(datetime("2024-01-01T00:00:00Z")) == duration("1d")"#,
            true,
            false,
        ),
        (
            json!({"isIpv4":[{"ip":[{"Value":"invalid"}]}]}),
            r#"ip("invalid").isIpv4()"#,
            false,
            true,
        ),
        (
            json!({"like":{"left":{"Value":"a*?\\雪tail"},"pattern":[{"Literal":"a*?\\雪"},"Wildcard"]}}),
            r#""a*?\\雪tail" like "a\*?\\雪*""#,
            true,
            false,
        ),
        (
            json!({"hasTag":{"left":{"Var":"principal"},"right":{"Value":"missing"}}}),
            r#"principal.hasTag("missing")"#,
            false,
            false,
        ),
        (
            json!({"getTag":{"left":{"Var":"principal"},"right":{"Value":"missing"}}}),
            r#"principal.getTag("missing")"#,
            false,
            true,
        ),
        (
            json!({".":{"left":{"Var":"context"},"attr":"missing"}}),
            "context.missing",
            false,
            true,
        ),
        (json!({"Value":1}), "1", false, true),
    ] {
        let mut policy = json_policy();
        policy["conditions"] = json!([{"kind":"when","body":expression}]);
        compare_json_policy(
            &policy,
            &format!("permit(principal, action, resource) when {{ {text} }};"),
            matched,
            errored,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_json_policy_set_preserves_ids_and_original_json_provenance() -> anyhow::Result<()> {
    use regorus::languages::cedar::json::parse_policy_set;
    use serde_json::json;
    let good_id = "z\"\\\n雪";
    let bad_id = "a::error\"\\";
    let mut bad = json_policy();
    bad["conditions"] =
        json!([{"kind":"when","body":{".":{"left":{"Var":"context"},"attr":"missing"}}}]);
    let document = json!({
        "templates": {}, "templateLinks": [],
        "staticPolicies": {good_id: json_policy(), bad_id: bad}
    });
    let source = regorus::Source::from_contents(
        "original-json\"\\雪.json".into(),
        // Pretty JSON checks real line numbers, tabs and multibyte offsets.
        serde_json::to_string_pretty(&document)?.replace("  ", "\t"),
    )?;
    let policies = parse_policy_set(&source)?;
    let bad = policies.iter().find(|(id, _)| id == bad_id).unwrap();
    let expr = &bad.1.conditions[0].exprs[0];
    let json_expr: serde_json::Value = serde_json::from_str(expr.span().text())?;
    assert!(json_expr.get(".").is_some());
    assert!(expr.span().line > 1);
    for authorizer in variants(Authorizer::compile_with_ids(
        policies.iter().map(|(id, policy)| (id.clone(), policy)),
    )?)? {
        let response = authorizer.authorize(&mut RegoVM::new(), input()?)?;
        assert_eq!(response.decision, Decision::Allow);
        assert_eq!(response.reasons, set(&[good_id]));
        assert_eq!(response.diagnostics.len(), 1);
        let diagnostic = &response.diagnostics[0];
        assert_eq!(diagnostic.policy_id, bad_id);
        assert_eq!(diagnostic.source.as_ref(), Some(source.file()));
        let span = diagnostic.span.as_ref().unwrap();
        assert_eq!(span.line, usize::try_from(expr.span().line)?);
        assert_eq!(span.column, usize::try_from(expr.span().col)?);
        assert_eq!(span.length, expr.span().text().len());
        for program in authorizer.programs() {
            assert_eq!(program.sources[0].content, *source.contents());
        }
    }
    let mut forbid = json_policy();
    forbid["effect"] = json!("forbid");
    let document = json!({
        "templates": {}, "templateLinks": [],
        "staticPolicies": {good_id: json_policy(), bad_id: forbid}
    });
    let source = regorus::Source::from_contents("forbid.json".into(), document.to_string())?;
    let policies = parse_policy_set(&source)?;
    for authorizer in variants(Authorizer::compile_with_ids(
        policies.iter().map(|(id, policy)| (id.clone(), policy)),
    )?)? {
        let response = authorizer.authorize(&mut RegoVM::new(), input()?)?;
        assert_eq!(response.decision, Decision::Deny);
        assert_eq!(response.reasons, set(&[bad_id]));
    }
    Ok(())
}

#[test]
fn cedar_json_rejects_malformed_unknown_templates_duplicates_and_resource_excess(
) -> anyhow::Result<()> {
    use regorus::languages::cedar::json::{parse_policy, parse_policy_set};
    use serde_json::json;
    for (pointer, value) in [
        ("/effect", json!("allow")),
        ("/effect", json!(true)),
        ("/principal", json!({"op":"all","typo":1})),
        ("/principal", json!({"op":"=="})),
        (
            "/principal",
            json!({"op":"==","entity":{"type":"bad name","id":"alice"}}),
        ),
        (
            "/principal",
            json!({"op":"==","entity":{"type":"","id":"alice"}}),
        ),
        (
            "/principal",
            json!({"op":"==","entity":{"type":"User","id":0}}),
        ),
        (
            "/principal",
            json!({"op":"==","entity":{"type":"User","id":"a","extra":0}}),
        ),
        ("/principal", json!({"op":"==","slot":"?principal"})),
        (
            "/principal",
            json!({"op":"is","entity_type":"User","in":{"slot":"?principal"}}),
        ),
        ("/resource", json!({"op":"unknown"})),
        ("/action", json!({"op":"is","entity_type":"Action"})),
        (
            "/action",
            json!({"op":"==","entity":{"type":"User","id":"read"}}),
        ),
        (
            "/action",
            json!({"op":"in","entity":{"type":"Action","id":"read"},"entities":[]}),
        ),
        ("/conditions", json!({})),
        (
            "/conditions",
            json!([{"kind":"unknown","body":{"Value":true}}]),
        ),
        ("/conditions", json!([{"kind":"when"}])),
        (
            "/conditions",
            json!([{"kind":"when","body":{"Value":true},"ignored":false}]),
        ),
    ] {
        let mut policy = json_policy();
        *policy.pointer_mut(pointer).unwrap() = value;
        assert!(parse_json_policy(&policy).is_err(), "{policy}");
    }
    for body in [
        json!({}),
        json!({"Value":true,"Var":"context"}),
        json!({"Var":"other"}),
        json!({"Slot":"?principal"}),
        json!({"unknownOperator":[]}),
        json!({"Value":null}),
        json!({"Value":1.0}),
        json!({"Value":9223372036854775808_u64}),
        json!({"Value":{"__entity":{"type":"User","id":false}}}),
        json!({"Value":{"__entity":{"type":"User","id":"a"},"extra":false}}),
        json!({"Value":{"__extn":{"fn":"unknown","arg":"1"}}}),
        json!({"Value":{"__extn":{"fn":"ip","arg":"1","extra":0}}}),
        json!({"Value":{"__expr":"true"}}),
        json!({"==":{"left":{"Value":1}}}),
        json!({"&&":{"left":{"Value":true},"right":{"Value":true},"extra":true}}),
        json!({".":{"left":{"Var":"context"},"attr":1}}),
        json!({"like":{"left":{"Value":"a"},"pattern":[{"Literal":"a","Wildcard":null}]}}),
        json!({"is":{"left":{"Var":"principal"},"entity_type":"bad::"}}),
        json!({"Set":{}}),
        json!({"Record":[]}),
        json!({"!":{"arg":{"Value":true},"other":false}}),
        json!({"if-then-else":{"if":{"Value":true},"then":{"Value":true}}}),
    ] {
        let mut policy = json_policy();
        policy["conditions"] = json!([{"kind":"when","body":body}]);
        assert!(parse_json_policy(&policy).is_err(), "{policy}");
    }
    for missing in ["effect", "principal", "action", "resource", "conditions"] {
        let mut policy = json_policy();
        policy.as_object_mut().unwrap().remove(missing);
        assert!(parse_json_policy(&policy).is_err());
    }
    for annotations in [json!({"x":1}), json!({"bad key":"x"})] {
        let mut policy = json_policy();
        policy["annotations"] = annotations;
        assert!(parse_json_policy(&policy).is_err());
    }
    for source in [
        r#"{"effect":"permit","effect":"forbid"}"#.into(),
        r#"{"Record":{"a":{"Value":true},"a":{"Value":false}}}"#.into(),
        r#"{"Value":{"type":"x","t\u0079pe":"y"}}"#.into(),
    ] {
        let source = regorus::Source::from_contents("duplicate.json".into(), source)?;
        assert!(parse_policy(&source)
            .unwrap_err()
            .to_string()
            .contains("duplicate JSON key"));
    }
    // Container-level duplicate detection also covers ignored/non-policy subtrees.
    for document in [
        r#"{"templates":{},"staticPolicies":{"x":{},"x":{}},"templateLinks":[]}"#.to_string(),
        json!({"templates":{"template":json_policy()},"staticPolicies":{},"templateLinks":[]}).to_string(),
        json!({"templates":{},"staticPolicies":{},"templateLinks":[{"templateId":"x","newId":"y","values":{}}]}).to_string(),
        json!({"templates":{},"staticPolicies":{},"templateLinks":[],"ignored":true}).to_string(),
        json!({"staticPolicies":{}}).to_string(),
    ] {
        let source = regorus::Source::from_contents("invalid-set.json".into(), document)?;
        assert!(parse_policy_set(&source).is_err());
    }
    let nested = format!("{}0{}", "[".repeat(80), "]".repeat(80));
    let source = regorus::Source::from_contents("deep.json".into(), nested)?;
    assert!(parse_policy(&source)
        .unwrap_err()
        .to_string()
        .contains("nesting"));
    let source =
        regorus::Source::from_contents("wide.json".into(), format!("[{}0]", "0,".repeat(100_000)))?;
    assert!(parse_policy(&source)
        .unwrap_err()
        .to_string()
        .contains("node limit"));
    let source = regorus::Source::from_contents_with_limits(
        "large.json".into(),
        " ".repeat(16_777_217),
        core::num::NonZeroUsize::MAX,
        core::num::NonZeroUsize::MAX,
    )?;
    assert!(parse_policy(&source)
        .unwrap_err()
        .to_string()
        .contains("16 MiB"));
    Ok(())
}

#[test]
fn cedar_authorization_skip_errors_precedence_and_exact_reasons() -> anyhow::Result<()> {
    let permit = "permit(principal, action, resource);";
    let forbid = "forbid(principal, action, resource);";
    let bad_permit = "permit(principal, action, resource) when { context.missing };";
    let bad_forbid = "forbid(principal, action, resource) when { context.missing };";
    for (sources, decision, reasons, errors) in [
        (
            vec![bad_permit, permit],
            Decision::Allow,
            vec!["policy1"],
            vec!["policy0"],
        ),
        (
            vec![bad_forbid, permit],
            Decision::Allow,
            vec!["policy1"],
            vec!["policy0"],
        ),
        (
            vec![bad_permit, forbid, permit],
            Decision::Deny,
            vec!["policy1"],
            vec!["policy0"],
        ),
        (
            vec![permit, forbid, bad_forbid, forbid],
            Decision::Deny,
            vec!["policy1", "policy3"],
            vec!["policy2"],
        ),
        (
            vec![permit, bad_permit, permit],
            Decision::Allow,
            vec!["policy0", "policy2"],
            vec!["policy1"],
        ),
        (
            vec![bad_permit, bad_forbid],
            Decision::Deny,
            vec![],
            vec!["policy0", "policy1"],
        ),
        (vec![], Decision::Deny, vec![], vec![]),
        (
            vec!["permit(principal, action, resource) when { false };"],
            Decision::Deny,
            vec![],
            vec![],
        ),
    ] {
        let policies = parse_policies(
            &sources
                .iter()
                .map(|source| (*source).into())
                .collect::<Vec<_>>(),
        )?;
        for authorizer in variants(Authorizer::compile(&policies)?)? {
            for strict in [false, true] {
                for mode in [ExecutionMode::RunToCompletion, ExecutionMode::Suspendable] {
                    let mut vm = RegoVM::new();
                    vm.set_execution_mode(mode);
                    vm.set_strict_builtin_errors(strict);
                    vm.set_cedar_cache(Some(Rc::new(CedarCache::new())));
                    let response = authorizer.authorize(&mut vm, input()?)?;
                    assert_eq!(response.decision, decision, "{sources:?}");
                    assert_eq!(response.reasons, set(&reasons), "{sources:?}");
                    assert_eq!(
                        response
                            .diagnostics
                            .iter()
                            .map(|d| d.policy_id.clone())
                            .collect::<BTreeSet<_>>(),
                        set(&errors)
                    );
                    assert_eq!(vm.strict_builtin_errors(), strict);
                    for diagnostic in response.diagnostics {
                        assert!(diagnostic.span.is_some());
                        assert!(diagnostic.source.is_some());
                        assert!(matches!(diagnostic.error, EvaluationError::MissingValue));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_authorization_laziness_types_extensions_and_i64_overflow() -> anyhow::Result<()> {
    let conditions = [
        ("false && context.missing", false, false),
        ("true || context.missing", true, false),
        ("if true then true else context.missing", true, false),
        ("if false then context.missing else true", true, false),
        ("context has missing && context.missing == 0", false, false),
        ("context.missing == 1", false, true),
        ("1 && false", false, true),
        ("true && 1", false, true),
        ("if 1 then true else false", false, true),
        (r#""a" < 1"#, false, true),
        (r#"1 in [User::"alice"]"#, false, true),
        (r#"ip("not-an-ip").isIpv4()"#, false, true),
        (r#"decimal("1").lessThan(decimal("1.0"))"#, false, true),
        (
            r#"duration("1s").offset(duration("1s")) == duration("2s")"#,
            false,
            true,
        ),
        ("9223372036854775807 + 1 == 0", false, true),
        ("-9223372036854775808 - 1 == 0", false, true),
        ("9223372036854775807 * 2 == 0", false, true),
        ("-(-9223372036854775808) == 0", false, true),
        (
            "-9223372036854775808 + 1 == -9223372036854775807",
            true,
            false,
        ),
        (
            "9223372036854775807 - 1 == 9223372036854775806",
            true,
            false,
        ),
    ];
    for (condition, matched, errored) in conditions {
        let policies = parse_policies(&[
            format!("permit(principal, action, resource) when {{ {condition} }};"),
            // False scope must not evaluate an erroneous body.
            r#"forbid(principal == User::"other", action, resource) when { context.missing };"#
                .into(),
        ])?;
        for authorizer in variants(Authorizer::compile(&policies)?)? {
            let response = authorizer.authorize(&mut RegoVM::new(), input()?)?;
            assert_eq!(
                response.decision,
                if matched {
                    Decision::Allow
                } else {
                    Decision::Deny
                },
                "{condition}"
            );
            assert_eq!(
                response.reasons,
                if matched { set(&["policy0"]) } else { set(&[]) },
                "{condition}"
            );
            assert_eq!(
                response.diagnostics.len(),
                usize::from(errored),
                "{condition}: {response:?}"
            );
        }
        if errored {
            // Recovery is exclusively an authorization API behavior.
            let program = super::compile_to_program(&policies)?;
            for strict in [false, true] {
                let mut vm = RegoVM::new();
                vm.set_strict_builtin_errors(strict);
                vm.load_program(Arc::new(program.clone()));
                vm.set_input(input()?);
                assert!(
                    vm.execute_entry_point_by_name("cedar.authorize").is_err(),
                    "{condition}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn cedar_authorization_policy_identity_registers_and_cache_are_isolated() -> anyhow::Result<()> {
    let policies = parse_policies(&[
        r#"permit(principal, action, resource) when {
            (if true then principal in Group::"all" else context.missing) && context.missing
        };"#
        .into(),
        r#"permit(principal, action, resource) when {
            principal in Group::"all" && [context, {x: 2}].contains({x: 2})
        };"#
        .into(),
    ])?;
    let authorizer = Authorizer::compile_with_ids([
        ("broken".into(), &policies[0]),
        ("valid".into(), &policies[1]),
    ])?;
    assert!(Authorizer::compile_with_ids([
        ("same".into(), &policies[0]),
        ("same".into(), &policies[1]),
    ])
    .is_err());
    for authorizer in variants(authorizer)? {
        let mut vm = RegoVM::new();
        let cache = Rc::new(CedarCache::new());
        // A stale caller cache must not control this authorization.
        cache.insert_membership(
            Value::Entity("User".into(), "alice".into()),
            Value::Entity("Group".into(), "all".into()),
            false,
        );
        vm.set_cedar_cache(Some(cache));
        let response = authorizer.authorize(&mut vm, input()?)?;
        assert_eq!(response.decision, Decision::Allow);
        assert_eq!(response.reasons, set(&["valid"]));
        assert_eq!(response.diagnostics[0].policy_id, "broken");
        let mut changed = input()?;
        changed
            .as_object_mut()?
            .insert(Value::from("entities"), Value::new_object());
        let response = authorizer.authorize(&mut vm, changed)?;
        assert_eq!(response.decision, Decision::Deny);
        assert!(response.diagnostics.is_empty()); // first && now short-circuits
        assert!(response.reasons.is_empty());
    }
    Ok(())
}

#[test]
fn cedar_authorization_resource_budgets_are_aggregate_and_fatal() -> anyhow::Result<()> {
    use regorus::utils::limits::ExecutionTimerConfig;
    use std::{num::NonZeroU32, time::Duration};
    let policies = parse_policies(&[
        "permit(principal, action, resource);".into(),
        "permit(principal, action, resource);".into(),
    ])?;
    let authorizer = Authorizer::compile(&policies)?;
    let first_cost = authorizer.programs().next().unwrap().instructions.len();
    let mut vm = RegoVM::new();
    vm.set_max_instructions(first_cost);
    assert!(
        matches!(authorizer.authorize(&mut vm, input()?), Err(AuthorizationError::Execution(VmError::InstructionLimitExceeded { executed, .. })) if executed == first_cost)
    );
    vm.set_max_instructions(first_cost * 2);
    assert_eq!(
        authorizer.authorize(&mut vm, input()?)?.reasons,
        set(&["policy0", "policy1"])
    );
    vm.set_execution_timer_config(Some(ExecutionTimerConfig {
        limit: Duration::ZERO,
        check_interval: NonZeroU32::new(1).unwrap(),
    }));
    assert!(matches!(
        authorizer.authorize(&mut vm, input()?),
        Err(AuthorizationError::Execution(
            VmError::TimeLimitExceeded { .. }
        ))
    ));
    #[cfg(all(feature = "allocator-memory-limits", not(miri)))]
    {
        use regorus::utils::limits::MemoryBudgetConfig;
        use std::num::NonZeroU64;
        vm.set_execution_timer_config(None);
        vm.set_memory_budget_config(Some(MemoryBudgetConfig {
            limit: NonZeroU64::new(1).unwrap(),
        }));
        assert!(matches!(
            authorizer.authorize(&mut vm, input()?),
            Err(AuthorizationError::Execution(
                VmError::MemoryBudgetExceeded { .. }
            ))
        ));
        vm.set_memory_budget_config(None);
        assert_eq!(
            authorizer.authorize(&mut vm, input()?)?.decision,
            Decision::Allow
        );
    }
    Ok(())
}

#[test]
fn cedar_authorization_internal_and_builtin_limit_failures_are_not_policy_errors(
) -> anyhow::Result<()> {
    let policies =
        parse_policies(&["permit(principal, action, resource) when { context.x == 1 };".into()])?;
    let authorizer = Authorizer::compile(&policies)?;
    let original = authorizer.programs().next().unwrap();
    for fail_limit in [false, true] {
        let mut program = original.as_ref().clone();
        let index = program
            .builtin_info_table
            .iter()
            .position(|info| info.name == "cedar.attr")
            .unwrap();
        program.resolved_context_builtins[index] = Some((
            if fail_limit {
                |_, _, _, _, _| {
                    Err(regorus::LimitError::MemoryLimitExceeded { usage: 2, limit: 1 }.into())
                }
            } else {
                |_, _, _, _, _| Err(anyhow::anyhow!("internal builtin failure"))
            },
            3,
        ));
        let authorizer = Authorizer::from_programs([Arc::new(program)])?;
        let result = authorizer.authorize(&mut RegoVM::new(), input()?);
        if fail_limit {
            assert!(matches!(
                result,
                Err(AuthorizationError::Execution(
                    VmError::MemoryLimitExceeded { .. }
                ))
            ));
        } else {
            assert!(matches!(
                result,
                Err(AuthorizationError::Execution(
                    VmError::ArithmeticError { .. }
                ))
            ));
        }
    }
    let mut invalid = original.as_ref().clone();
    invalid.instructions[0] = Instruction::Load {
        dest: 0,
        literal_idx: u16::MAX,
    };
    let authorizer = Authorizer::from_programs([Arc::new(invalid)])?;
    assert!(matches!(
        authorizer.authorize(&mut RegoVM::new(), input()?),
        Err(AuthorizationError::Execution(
            VmError::LiteralIndexOutOfBounds { .. }
        ))
    ));
    let mut malformed_input = input()?;
    malformed_input
        .as_object_mut()?
        .insert(Value::from("context"), Value::from(1));
    assert!(matches!(
        authorizer.authorize(&mut RegoVM::new(), malformed_input),
        Err(AuthorizationError::Input { .. })
    ));
    assert!(Authorizer::from_programs([Arc::new(Program::new())]).is_err());
    Ok(())
}
