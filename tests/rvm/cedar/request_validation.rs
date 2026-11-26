// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use regorus::languages::cedar::input::{
    from_value, from_value_with_schema, RequestValidationKind as Kind, Schema,
};
use regorus::Value;
use serde_json::{json, Value as Json};

fn request(context: Json) -> Json {
    json!({
        "principal": {"type": "Demo::User", "id": "not-in-store"},
        "action": {"type": "Demo::Action", "id": "read"},
        "resource": {"type": "Demo::File", "id": "not-in-store"},
        "context": context, "entities": []
    })
}

fn schemas() -> anyhow::Result<Vec<Schema>> {
    Ok(vec![
        Schema::from_cedar_str(r#"
            type Root = {enabled: Bool};
            namespace Demo {
                type Count = __cedar::Long;
                type Details = {count: Count, optional?: String};
                entity User in User;
                entity Admin in User;
                entity File;
                entity Color enum ["red", "red", "blue"];
                action group appliesTo {principal: Admin, resource: File, context: {parentOnly: Bool}};
                action read in [Action::"group"] appliesTo {
                    principal: User, resource: File,
                    context: {
                        details: Details, users: Set<Set<User>>, root: Root,
                        who: User, ip: ipaddr, score: decimal,
                        at: datetime, elapsed: duration, color?: Color
                    }
                };
                action none appliesTo {principal: [], resource: [], context: {}};
                action child in [Action::"read"];
                action hue appliesTo {principal: Color, resource: Color};
            }
        "#)?,
        Schema::from_json_str(&json!({
            "": {"commonTypes": {"Root": {"type":"Record","attributes":{"enabled":{"type":"Boolean"}}}}},
            "Demo": {
                "commonTypes": {
                    "Count": {"type":"Long"},
                    "Details": {"type":"Record","attributes":{
                        "count":{"type":"Count"}, "optional":{"type":"String","required":false}
                    }}
                },
                "entityTypes": {
                    "User":{"memberOfTypes":["User"]}, "Admin":{"memberOfTypes":["User"]},
                    "File":{}, "Color":{"enum":["red","red","blue"]}
                },
                "actions": {
                    "group":{"appliesTo":{"principalTypes":["Admin"],"resourceTypes":["File"],"context":{
                        "type":"Record","attributes":{"parentOnly":{"type":"Boolean"}}
                    }}},
                    "read":{"memberOf":[{"id":"group"}],"appliesTo":{
                        "principalTypes":["User"],"resourceTypes":["File"],
                        "context":{"type":"Record","attributes":{
                            "details":{"type":"Details"},
                            "users":{"type":"Set","element":{"type":"Set","element":{"type":"Entity","name":"User"}}},
                            "root":{"type":"Root"},
                            "who":{"type":"Entity","name":"User"},
                            "ip":{"type":"Extension","name":"ipaddr"},
                            "score":{"type":"Extension","name":"decimal"},
                            "at":{"type":"Extension","name":"datetime"},
                            "elapsed":{"type":"Extension","name":"duration"},
                            "color":{"type":"Entity","name":"Color","required":false}
                        }}
                    }},
                    "none":{"appliesTo":{"principalTypes":[],"resourceTypes":[]}},
                    "child":{"memberOf":[{"id":"read","type":"Action"}]},
                    "hue":{"appliesTo":{"principalTypes":["Color"],"resourceTypes":["Color"]}}
                }
            }
        }).to_string())?,
    ])
}

fn context() -> Json {
    json!({
        "details":{"count":3}, "users":[[], [{"__entity":{"type":"Demo::User","id":"absent"}}]],
        "root":{"enabled":true}, "who":{"__entity":{"type":"Demo::User","id":"absent"}},
        "ip":{"__extn":{"fn":"ip","arg":"127.0.0.1"}},
        "score":{"__extn":{"fn":"decimal","arg":"1.0"}},
        "at":{"__extn":{"fn":"datetime","arg":"2026-01-01"}},
        "elapsed":{"__extn":{"fn":"duration","arg":"1s"}}
    })
}

fn assert_invalid(schema: &Schema, raw: Json, location: &[&str], kind: Kind) -> anyhow::Result<()> {
    let input = from_value(Value::from(raw))?;
    let actual = schema.validate_request(&input)?;
    assert!(!actual.is_valid());
    assert!(
        actual.errors.iter().any(|e| e.location
            == location.iter().map(|s| s.to_string()).collect::<Vec<_>>()
            && e.kind == kind),
        "{:?}",
        actual.errors
    );
    Ok(())
}

#[test]
fn cedar_request_validation_normalized_human_and_json_contexts() -> anyhow::Result<()> {
    for schema in schemas()? {
        let input = from_value_with_schema(Value::from(request(context())), &schema)?;
        assert!(schema.validate_request(&input)?.is_valid());
        let mut raw = request(context());
        raw["context"]["who"] = json!({"type":"Demo::User","id":"absent"});
        raw["context"]["ip"] = json!("::1");
        raw["context"]["score"] = json!({"fn":"decimal","arg":"2.0"});
        raw["context"]["users"] = json!([[], []]);
        raw["context"]["details"]["optional"] = json!("present");
        let input = from_value_with_schema(Value::from(raw), &schema)?;
        assert!(schema.validate_request(&input)?.is_valid());

        // Request::new checks nominal types, not entity-store enum membership.
        let mut raw = request(context());
        raw["context"]["color"] = json!({"__entity":{"type":"Demo::Color","id":"not-listed"}});
        assert!(schema
            .validate_request(&from_value(Value::from(raw))?)?
            .is_valid());
        let mut raw = request(json!({}));
        raw["principal"] = json!({"type":"Demo::Color","id":"not-listed"});
        raw["resource"] = json!({"type":"Demo::Color","id":"not-listed"});
        raw["action"]["id"] = json!("hue");
        assert!(schema
            .validate_request(&from_value_with_schema(Value::from(raw), &schema)?)?
            .is_valid());
    }
    Ok(())
}

#[test]
fn cedar_request_validation_action_applicability_is_exact_and_not_inherited() -> anyhow::Result<()>
{
    for schema in schemas()? {
        for (field, uid, kind) in [
            (
                "action",
                json!({"type":"Demo::Action","id":"missing"}),
                Kind::UndeclaredAction,
            ),
            (
                "action",
                json!({"type":"Action","id":"read"}),
                Kind::UndeclaredAction,
            ),
            (
                "principal",
                json!({"type":"Unknown","id":"u"}),
                Kind::UndeclaredEntityType,
            ),
            (
                "resource",
                json!({"type":"Demo::Missing","id":"f"}),
                Kind::UndeclaredEntityType,
            ),
            (
                "principal",
                json!({"type":"Demo::Admin","id":"u"}),
                Kind::InapplicableType,
            ),
            (
                "resource",
                json!({"type":"Demo::User","id":"u"}),
                Kind::InapplicableType,
            ),
            (
                "principal",
                json!({"type":"Demo::Action","id":"read"}),
                Kind::UndeclaredEntityType,
            ),
        ] {
            let mut raw = request(context());
            raw[field] = uid;
            assert_invalid(&schema, raw, &[field], kind)?;
        }
        for id in ["none", "child"] {
            let mut raw = request(json!({}));
            raw["action"]["id"] = json!(id);
            assert_invalid(&schema, raw, &["principal"], Kind::InapplicableType)?;
        }
        let mut raw = request(json!({"parentOnly":true}));
        raw["action"]["id"] = json!("group");
        raw["principal"]["type"] = json!("Demo::Admin");
        assert!(schema
            .validate_request(&from_value(Value::from(raw))?)?
            .is_valid());
    }
    Ok(())
}

#[test]
fn cedar_request_validation_nested_required_extra_and_primitive_fields() -> anyhow::Result<()> {
    for schema in schemas()? {
        for (field, value, location, kind) in [
            (
                "details",
                json!({}),
                vec!["context", "details", "count"],
                Kind::MissingField,
            ),
            (
                "details",
                json!({"count":3,"extra":false}),
                vec!["context", "details", "extra"],
                Kind::UnexpectedField,
            ),
            (
                "details",
                json!({"count":true}),
                vec!["context", "details", "count"],
                Kind::TypeMismatch,
            ),
            (
                "details",
                json!({"count":[]}),
                vec!["context", "details", "count"],
                Kind::TypeMismatch,
            ),
            (
                "details",
                json!({"count":3,"optional":false}),
                vec!["context", "details", "optional"],
                Kind::TypeMismatch,
            ),
            (
                "root",
                json!({"enabled":"true"}),
                vec!["context", "root", "enabled"],
                Kind::TypeMismatch,
            ),
            (
                "users",
                json!([[],[{"__entity":{"type":"Demo::Admin","id":"u"}}]]),
                vec!["context", "users", "1", "0"],
                Kind::TypeMismatch,
            ),
            (
                "users",
                json!([[true]]),
                vec!["context", "users", "0", "0"],
                Kind::TypeMismatch,
            ),
            (
                "users",
                json!("not-set"),
                vec!["context", "users"],
                Kind::TypeMismatch,
            ),
        ] {
            let mut raw = request(context());
            raw["context"][field] = value;
            assert_invalid(&schema, raw, &location, kind)?;
        }
        let mut raw = request(context());
        raw["context"].as_object_mut().unwrap().remove("who");
        assert_invalid(&schema, raw, &["context", "who"], Kind::MissingField)?;
        let mut raw = request(context());
        raw["context"]["unexpected"] = json!(true);
        assert_invalid(
            &schema,
            raw,
            &["context", "unexpected"],
            Kind::UnexpectedField,
        )?;
    }
    Ok(())
}

#[test]
fn cedar_request_validation_nominal_values_are_not_strings_or_records() -> anyhow::Result<()> {
    for schema in schemas()? {
        for (field, value) in [
            ("who", json!("Demo::User::\"u\"")),
            ("who", json!({"type":"Demo::User","id":"u"})),
            ("who", json!({"__entity":{"type":"Demo::File","id":"f"}})),
            ("ip", json!("127.0.0.1")),
            ("ip", json!({"fn":"ip","arg":"127.0.0.1"})),
            ("ip", json!({"__extn":{"fn":"decimal","arg":"1.0"}})),
            ("score", json!({"__extn":{"fn":"duration","arg":"1s"}})),
            ("at", json!({"__extn":{"fn":"duration","arg":"1s"}})),
            (
                "elapsed",
                json!({"__extn":{"fn":"datetime","arg":"2026-01-01"}}),
            ),
        ] {
            let mut raw = request(context());
            raw["context"][field] = value;
            assert_invalid(&schema, raw, &["context", field], Kind::TypeMismatch)?;
        }
        // Empty sets conform at every declared element type.
        let mut raw = request(context());
        raw["context"]["users"] = json!([]);
        assert!(schema
            .validate_request(&from_value(Value::from(raw))?)?
            .is_valid());
    }
    Ok(())
}

#[test]
fn cedar_request_validation_missing_uids_and_normalization_failures_are_distinct(
) -> anyhow::Result<()> {
    let schema = schemas()?.remove(0);
    for field in ["principal", "action", "resource"] {
        let mut raw = request(context());
        raw.as_object_mut().unwrap().remove(field);
        assert!(from_value_with_schema(Value::from(raw.clone()), &schema).is_err());
        // A native caller can inspect the concrete-request validation error,
        // but the JSON normalizer never fabricates a UID.
        let mut input = from_value(Value::from(request(context())))?
            .as_object()?
            .clone();
        input.remove(&Value::from(field));
        let result = schema.validate_request(&Value::from(input))?;
        assert!(result
            .errors
            .iter()
            .any(|e| e.location == [field] && e.kind == Kind::MissingUid));
    }
    let mut raw = request(context());
    raw["context"]["ip"] = json!({"__extn":{"fn":"ip","arg":"invalid"}});
    assert!(from_value_with_schema(Value::from(raw), &schema).is_err());
    assert!(schema.validate_request(&Value::Bool(true)).is_err());
    let mut deep = Value::Bool(true);
    for _ in 0..200 {
        deep = Value::from(vec![deep]);
    }
    assert!(schema.validate_request(&deep).is_err());
    Ok(())
}

#[test]
fn cedar_request_validation_links_schema_and_rejects_malformed_declarations() -> anyhow::Result<()>
{
    for schema in [
        "type A = B; type B = A;",
        "type A = {next: A};",
        "entity User; type A = Missing;",
        "entity User in Missing;",
        "entity User; action read appliesTo {principal: Missing, resource: User};",
        "entity User; action read in [Action::\"missing\"];",
        "action a in [Action::\"b\"]; action b in [Action::\"a\"];",
        "entity User; namespace Demo { entity User; }",
        "entity User; action read appliesTo {context: {}};",
        "type OnlyAlias = String; entity User; action read appliesTo {principal: OnlyAlias, resource: User};",
        "entity User; action read appliesTo {principal: User, resource: User, context: {actionRef: Action}};",
        "entity User; namespace Demo { action read appliesTo {principal: Missing::User, resource: User}; }",
        "external entity User;",
    ] {
        assert!(Schema::from_cedar_str(schema).is_err(), "{schema}");
    }
    for schema in [
        json!({"":{"entityTypes":{"User":{"shape":{"type":"Long"}}}}}),
        json!({"":{"actions":{"a":{"appliesTo":{"context":{"type":"String"}}}}}}),
        json!({"":{"commonTypes":{"A":{"type":"Set","element":{"type":"A"}}}}}),
        json!({"":{"actions":{"a":{"appliesTo":{"principalTypes":["Missing"]}}}}}),
        json!({"":{"entityTypes":{"User":{"memberOfTypes":["Missing"]}}}}),
        json!({"":{"entityTypes":{"User":{"unknown":true}}}}),
        json!({"":{"commonTypes":{"A":{"type":"Record","attributes":{},"additionalAttributes":true}}}}),
        json!({"":{"commonTypes":{"A":{"type":"Record","attributes":{"a":{"type":"Long","required":"false"}}}}}}),
        json!({"":{"annotations":{"a":1}}}),
        json!({"":{"commonTypes":{"Bad":{"type":"Long","required":false}}}}),
        json!({"":{"entityTypes":{"User":{}},"actions":{"read":{"appliesTo":{
            "principalTypes":["User"],"resourceTypes":["User"],"context":{"type":"Record","attributes":{
                "actionRef":{"type":"Entity","name":"Action"}
            }}
        }}}}}),
    ] {
        assert!(
            Schema::from_json_str(&schema.to_string()).is_err(),
            "{schema}"
        );
    }
    assert!(Schema::from_json_str(r#"{"":{"entityTypes":{"User":{},"User":{}}}}"#).is_err());
    for schema in [
        r#"{"":{"actions":{"a":{"attributes":{}}}}}"#,
        r#"{"":{"actions":{"a":{"memberOf":[{"type":"Bad","id":"a"}]}}}}"#,
        r#"{"":{"entityTypes":{"Ns::User":{}}}}"#,
    ] {
        assert!(Schema::from_json_str(schema).is_err(), "{schema}");
    }
    // Explicit Entity references are nominal even when a common alias has the
    // same name. EntityOrCommon references resolve to the common alias.
    let schema = Schema::from_json_str(
        &json!({"":{
            "entityTypes":{"User":{}},
            "commonTypes":{"User":{"type":"String"}},
            "actions":{"read":{"appliesTo":{"principalTypes":["User"],"resourceTypes":["User"],
                "context":{"type":"Record","attributes":{
                    "nominal":{"type":"Entity","name":"User"},
                    "alias":{"type":"EntityOrCommon","name":"User"}
                }}
            }}}
        }})
        .to_string(),
    )?;
    let raw = json!({
        "principal":{"type":"User","id":"u"},"resource":{"type":"User","id":"r"},
        "action":{"type":"Action","id":"read"},
        "context":{"nominal":{"type":"User","id":"absent"},"alias":"ordinary"},"entities":[]
    });
    assert!(schema
        .validate_request(&from_value_with_schema(Value::from(raw), &schema)?)?
        .is_valid());
    // Unqualified parent action UIDs resolve against the local namespace and
    // then the empty namespace, without importing parent applicability.
    for schema in [
        Schema::from_cedar_str(
            "entity User; action parent; namespace Demo {
                action read in [Action::\"parent\"] appliesTo {principal: User, resource: User};
            }",
        )?,
        Schema::from_json_str(
            &json!({
                "":{"entityTypes":{"User":{}},"actions":{"parent":{}}},
                "Demo":{"actions":{"read":{"memberOf":[{"id":"parent"}],
                    "appliesTo":{"principalTypes":["User"],"resourceTypes":["User"]}
                }}}
            })
            .to_string(),
        )?,
    ] {
        let raw = json!({
            "principal":{"type":"User","id":"u"},"resource":{"type":"User","id":"r"},
            "action":{"type":"Demo::Action","id":"read"},"context":{},"entities":[]
        });
        assert!(schema
            .validate_request(&from_value_with_schema(Value::from(raw), &schema)?)?
            .is_valid());
    }
    // Namespace-local and explicit cross-namespace aliases link after parsing.
    let schema = Schema::from_cedar_str(
        "entity User; namespace A { type Alias = {enabled: Bool}; } namespace B {
            action read appliesTo {principal: User, resource: User, context: A::Alias};
        }",
    )?;
    let raw = json!({
        "principal":{"type":"User","id":"u"},"resource":{"type":"User","id":"r"},
        "action":{"type":"B::Action","id":"read"},"context":{"enabled":true},"entities":[]
    });
    assert!(schema
        .validate_request(&from_value_with_schema(Value::from(raw), &schema)?)?
        .is_valid());
    Ok(())
}
