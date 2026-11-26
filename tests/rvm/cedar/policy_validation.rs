// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use regorus::languages::cedar::input::Schema;
use regorus::languages::cedar::parser::Parser;
use regorus::languages::cedar::validation::{PolicyValidationFailure, PolicyValidationKind};
use regorus::Source;

const SCHEMA: &str = r#"
entity Group;
entity User in Group = {
    age: Long, nickname?: String, manager: User,
    profile?: {enabled?: Bool, rank: Long}, peers: Set<User>
} tags {level: Long};
entity File = {owner: User, public: Bool};
action read appliesTo {
    principal: User, resource: File,
    context: {enabled: Bool, limit: Long, ip: ipaddr, name?: String}
};
"#;

fn valid(schema: &Schema, body: &str, expected: bool) -> anyhow::Result<()> {
    check(
        schema,
        &format!("permit(principal, action, resource) when {{ {body} }};"),
        expected,
    )
}

fn check(schema: &Schema, text: &str, expected: bool) -> anyhow::Result<()> {
    let source = Source::from_contents("static-test.cedar".into(), text.into())?;
    let policies = Parser::new(&source)?.parse()?;
    for policy in &policies {
        let result = schema.validate_policy("test-policy", policy)?;
        assert_eq!(result.is_valid(), expected, "{text}: {:?}", result.errors);
        for error in result.errors {
            assert_eq!(error.policy_id, "test-policy");
            assert!(error.span.end >= error.span.start);
        }
    }
    Ok(())
}

#[test]
fn cedar_policy_validation_uses_schema_not_runtime_values() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(SCHEMA)?;
    for expr in [
        "principal.age > context.limit",
        "principal.manager.age == 42",
        "User::\"not-in-any-store\".age == 3",
        "context.enabled",
        "resource.owner == principal",
    ] {
        valid(&schema, expr, true)?;
    }
    for expr in [
        "principal.age",
        "principal.age == \"42\"",
        "context.missing == 0",
        "context.limit && true",
        "principal == \"User::alice\"",
        "resource.owner.age == true",
        "principal.peers.contains(\"User::alice\")",
    ] {
        valid(&schema, expr, false)?;
    }
    let other = Schema::from_cedar_str(&SCHEMA.replace("limit: Long", "limit: String"))?;
    valid(&other, "principal.age > context.limit", false)?;
    valid(&other, "context.limit like \"*\"", true)?;
    valid(&schema, "context.limit like \"*\"", false)?;
    Ok(())
}

#[test]
fn cedar_policy_validation_optional_attributes_and_flow() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(SCHEMA)?;
    for expr in [
        "principal has nickname && principal.nickname == \"a\"",
        "if principal has nickname then principal.nickname == \"a\" else true",
        "(if context.enabled then principal has nickname else principal has nickname) && principal.nickname == \"a\"",
        "(principal has nickname || false) && principal.nickname == \"a\"",
        "principal has profile.enabled && principal.profile.enabled",
        "principal has profile && principal.profile has enabled && principal.profile.enabled",
        "(principal has nickname && context.enabled) || true",
        "if principal has absent then principal.absent else true",
    ] {
        valid(&schema, expr, true)?;
    }
    for expr in [
        "principal.nickname == \"a\"",
        "principal has nickname || principal.nickname == \"a\"",
        "! (principal has nickname) && principal.nickname == \"a\"",
        "if principal has nickname then true else principal.nickname == \"a\"",
        "(principal has nickname || context.enabled) && principal.nickname == \"a\"",
        "(if context.enabled then principal has nickname else true) && principal.nickname == \"a\"",
        "principal has profile && principal.profile.enabled",
    ] {
        valid(&schema, expr, false)?;
    }
    Ok(())
}

#[test]
fn cedar_policy_validation_nominal_types_scopes_and_context_alternatives() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(&format!(
        "{SCHEMA}
        entity Service = {{active: Bool}};
        action write appliesTo {{principal: Service, resource: File, context: {{limit: String}}}};
    "
    ))?;
    check(
        &schema,
        "permit(principal is User, action, resource) when { principal.age > context.limit };",
        true,
    )?;
    check(&schema, "permit(principal, action == Action::\"read\", resource) when { principal.age > context.limit };", true)?;
    check(
        &schema,
        "permit(principal, action, resource) when { principal.age > context.limit };",
        false,
    )?;
    // Modern Cedar warns on an impossible scope instead of rejecting it.
    check(
        &schema,
        "permit(principal is Service, action == Action::\"read\", resource);",
        true,
    )?;
    valid(
        &schema,
        "if principal is User then principal.age > 1 else principal.active",
        true,
    )?;
    valid(
        &schema,
        "principal is User && principal.age > context.limit",
        true,
    )?;
    valid(&schema, "principal is Group && principal.nonexistent", true)?;
    valid(&schema, "principal is Missing", false)?;
    valid(&schema, "false && Missing::\"x\" == principal", false)?;
    valid(&schema, "true || action == Action::\"missing\"", false)?;
    Ok(())
}

#[test]
fn cedar_policy_validation_strict_joins_sets_records_and_equality() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(SCHEMA)?;
    for expr in [
        "[1, 2].contains(3)",
        "[{a: true}, {a: false}].contains({a: context.enabled})",
        "[[1], [2]].contains([3])",
        "(if context.enabled then {a: true} else {a: false}).a",
        "principal in Group::\"g\"",
        "principal in [Group::\"g\", Group::\"h\"]",
        "principal == resource",
        "1 == true",
        "if 1 == 2 then context.missing else true",
        "if -1 == 0 then context.missing else true",
        "-1 == true",
        "[-9223372036854775808, -1].contains(-1)",
        "false && context.missing",
        "true || context.missing",
        "if principal is File then context.missing else true",
    ] {
        valid(&schema, expr, true)?;
    }
    for expr in [
        "[].isEmpty()",
        "[1, \"a\"].contains(1)",
        "[{a: 1}, {b: 1}].isEmpty()",
        "[User::\"a\", Group::\"g\"].contains(principal)",
        "(if context.enabled then {a: 1} else {a: \"s\"}).a == 1",
        "(if context.enabled then {a: 1} else {a: 1, b: 2}).a == 1",
        "1 in [1]",
        "[1].containsAll([\"a\"])",
        "[{a: 1}].contains({a: 1, b: 2})",
        "principal.age == context.enabled",
        "if context.enabled then principal else resource",
        "if context.enabled then context.missing else true",
        "-(1) == true",
        "--1 == true",
        "9223372036854775808 == 1",
    ] {
        valid(&schema, expr, false)?;
    }
    Ok(())
}

#[test]
fn cedar_policy_validation_extension_signatures_and_tags() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(SCHEMA)?;
    for expr in [
        "ip(\"127.0.0.1\").isInRange(context.ip)",
        "ip(\"127.0.0.1\").isInRange(context.ip, ip(\"127.0.0.0/8\"))",
        "decimal(\"1.0\").lessThan(decimal(\"2.0\"))",
        "datetime(\"2026-01-01\") < datetime(\"2026-01-02\")",
        "duration(\"1s\").toMilliseconds() == 1000",
        "principal.hasTag(\"scope\") && principal.getTag(\"scope\").level > 1",
        "principal.hasTag(context.name) && principal.getTag(context.name).level > 1",
        "resource.hasTag(\"none\") && resource.getTag(\"none\")",
        "principal.hasTag(\"a\") && (if principal.hasTag(\"a\") then principal.getTag(\"a\").level == 2 else context.missing)",
    ] {
        // Optional context fields still require a guard even as tag names.
        if expr.contains("context.name") {
            valid(&schema, &format!("context has name && ({expr})"), true)?;
        } else {
            valid(&schema, expr, true)?;
        }
    }
    for expr in [
        "ip(\"invalid\").isIpv4()",
        "ip(\"127.0.0.1\").isInRange(context.ip, 1)",
        "decimal(context.name).lessThan(decimal(\"2\"))",
        "ip(context.name).isIpv4()",
        "decimal(\"1.00001\") == decimal(\"1\")",
        "decimal(\"1\").lessThan(1)",
        "duration(\"1s\") < 1",
        "datetime(\"2026-01-01\").offset(1) == datetime(\"2026-01-01\")",
        "principal.getTag(\"a\").level == 2",
        "principal.hasTag(\"a\") && principal.getTag(\"b\").level == 2",
        "principal.hasTag(1)",
        "context.hasTag(\"a\")",
    ] {
        valid(&schema, expr, false)?;
    }
    Ok(())
}

#[test]
fn cedar_policy_validation_aliases_enums_hierarchy_and_json_equivalence() -> anyhow::Result<()> {
    let schema = Schema::from_cedar_str(
        r#"
        type Flag = Bool;
        entity Root;
        namespace A {
            type Identity = User;
            entity User in Root = {enabled: Flag};
            entity Kind enum ["yes", "no"];
            action all;
            action read in ["all"] appliesTo {
                principal: User, resource: User, context: {peer: Identity, kind: Kind}
            };
        }
    "#,
    )?;
    for expr in [
        "context.peer.enabled",
        "principal in Root::\"r\"",
        "context.kind == A::Kind::\"yes\"",
        "action in A::Action::\"all\"",
    ] {
        valid(&schema, expr, true)?;
    }
    valid(&schema, "context.kind == A::Kind::\"invalid\"", false)?;
    valid(
        &schema,
        "false && A::Kind::\"invalid\" == context.kind",
        false,
    )?;
    valid(&schema, "context.peer == \"A::User::alice\"", false)?;
    let json_schema = Schema::from_json_str(
        r#"{
        "": {"commonTypes":{"Flag":{"type":"Boolean"}},"entityTypes":{"Root":{}}},
        "A": {
            "commonTypes":{"Identity":{"type":"Entity","name":"User"}},
            "entityTypes":{
                "User":{"memberOfTypes":["Root"],"shape":{"type":"Record","attributes":{"enabled":{"type":"Flag"}}}},
                "Kind":{"enum":["yes","no"]}
            },
            "actions":{
                "all":{},
                "read":{"memberOf":[{"id":"all"}],"appliesTo":{
                    "principalTypes":["User"],"resourceTypes":["User"],
                    "context":{"type":"Record","attributes":{
                        "peer":{"type":"Identity"}, "kind":{"type":"Entity","name":"Kind"}
                    }}
                }}
            }
        }
    }"#,
    )?;
    valid(&json_schema, "context.peer.enabled", true)?;
    valid(&json_schema, "context.kind == A::Kind::\"invalid\"", false)?;
    let text = Source::from_contents(
        "policy.cedar".into(),
        "permit(principal, action, resource) when { context.peer.enabled };".into(),
    )?;
    let json = Source::from_contents("policy.json".into(), r#"{
        "effect":"permit","principal":{"op":"All"},"action":{"op":"All"},"resource":{"op":"All"},
        "conditions":[{"kind":"when","body":{".":{"left":{".":{"left":{"Var":"context"},"attr":"peer"}},"attr":"enabled"}}}]
    }"#.into())?;
    let text_policy = Parser::new(&text)?.parse()?;
    let json_policy = regorus::languages::cedar::json::parse_policy(&json)?;
    for schema in [&schema, &json_schema] {
        assert!(schema.validate_policy("json", &json_policy)?.is_valid());
        assert_eq!(
            schema
                .validate_policy(
                    "text",
                    text_policy
                        .first()
                        .ok_or_else(|| anyhow::anyhow!("policy"))?
                )?
                .is_valid(),
            schema.validate_policy("json", &json_policy)?.is_valid()
        );
    }
    let bad_json = Source::from_contents(
        "invalid-policy.json".into(),
        json.contents().replace("\"enabled\"", "\"missing\""),
    )?;
    let bad_json = regorus::languages::cedar::json::parse_policy(&bad_json)?;
    for schema in [&schema, &json_schema] {
        valid(schema, "context.peer.missing", false)?;
        let result = schema.validate_policy("invalid-json", &bad_json)?;
        assert!(!result.is_valid());
        assert!(result
            .errors
            .iter()
            .any(|e| matches!(e.kind, PolicyValidationKind::MissingAttribute(_))));
    }
    let collision = Schema::from_json_str(
        r#"{"":{
        "commonTypes":{"User":{"type":"Boolean"}},
        "entityTypes":{"User":{"shape":{"type":"Record","attributes":{"age":{"type":"Long"}}}}},
        "actions":{"read":{"appliesTo":{
            "principalTypes":["User"],"resourceTypes":["User"],
            "context":{"type":"Record","attributes":{
                "alias":{"type":"User"},"entity":{"type":"Entity","name":"User"}
            }}
        }}}
    }}"#,
    )?;
    valid(&collision, "context.alias && context.entity.age > 1", true)?;
    valid(&collision, "context.entity && context.alias.age > 1", false)?;
    Ok(())
}

#[test]
fn cedar_policy_validation_resource_failures_and_templates_are_not_invalidity() -> anyhow::Result<()>
{
    let schema = Schema::from_cedar_str(SCHEMA)?;
    let source = Source::from_contents(
        "policy.cedar".into(),
        "permit(principal, action, resource);".into(),
    )?;
    let mut policies = Parser::new(&source)?.parse()?;
    let template = policies
        .first_mut()
        .ok_or_else(|| anyhow::anyhow!("policy"))?;
    template.scope.principal.qualifier = Some(regorus::languages::cedar::ast::Qualifier::Equals {
        span: template.span.clone(),
        category: regorus::languages::cedar::ast::EntityOrTemplate::Template {
            span: template.span.clone(),
        },
    });
    assert!(matches!(
        schema.validate_policy("template", template),
        Err(PolicyValidationFailure::Template)
    ));
    let source = Source::from_contents(
        "policy.cedar".into(),
        "permit(principal, action, resource) when {principal.nickname == \"a\"};".into(),
    )?;
    let policies = Parser::new(&source)?.parse()?;
    let result = schema.validate_policy(
        "optional",
        policies.first().ok_or_else(|| anyhow::anyhow!("policy"))?,
    )?;
    assert!(result
        .errors
        .iter()
        .any(|e| matches!(e.kind, PolicyValidationKind::UnsafeOptionalAttribute(_))));
    let mut policy = policies
        .first()
        .ok_or_else(|| anyhow::anyhow!("policy"))?
        .clone();
    let span = policy.span.clone();
    let mut expr = regorus::languages::cedar::ast::Expr::Bool {
        span: span.clone(),
        value: true.into(),
    };
    for _ in 0..70 {
        expr = regorus::languages::cedar::ast::Expr::Unary {
            span: span.clone(),
            op: regorus::languages::cedar::ast::UnaryOp::Not,
            expr: Box::new(expr),
        };
    }
    let condition = policy
        .conditions
        .first_mut()
        .ok_or_else(|| anyhow::anyhow!("condition"))?;
    condition.exprs = vec![expr];
    assert!(matches!(
        schema.validate_policy("deep", &policy),
        Err(PolicyValidationFailure::Resource(_))
    ));
    Ok(())
}
