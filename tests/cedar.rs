// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::{bail, Context, Result};
use clap::Parser as _;
use regorus::languages::cedar::ast::Policy;
use regorus::languages::cedar::authorization::{Authorizer, Decision as AuthorizationDecision};
use regorus::languages::cedar::input::Schema;
use regorus::languages::cedar::parser::Parser;
use regorus::rvm::program::{DeserializationResult, Program};
use regorus::rvm::RegoVM;
use regorus::{Source, Value};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use walkdir::WalkDir;

const REPOSITORY: &str = "https://github.com/cedar-policy/cedar-integration-tests.git";
const REVISION: &str = "aff4b8b99acb71aa5b288fa236295cccbb40d541";

#[derive(clap::Parser)]
struct Cli {
    /// Use a local corpus root containing tests/ and/or corpus-tests/.
    #[arg(long)]
    test_suite_path: Option<PathBuf>,
    /// Run only the checked-in tests/cedar.passing baseline.
    #[arg(long, conflicts_with = "cases")]
    passing: bool,
    /// Exclude the generated corpus.
    #[arg(long, conflicts_with = "passing")]
    handwritten_only: bool,
    /// Exact manifest names or directory prefixes, relative to the corpus root.
    cases: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Uid {
    #[serde(rename = "type")]
    entity_type: String,
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entity {
    uid: Uid,
    attrs: Map<String, Json>,
    parents: Vec<Uid>,
    #[serde(default)]
    tags: Map<String, Json>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    #[serde(alias = "Allow")]
    Allow,
    #[serde(alias = "Deny")]
    Deny,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    description: String,
    principal: Option<Uid>,
    action: Option<Uid>,
    resource: Option<Uid>,
    context: Map<String, Json>,
    decision: Decision,
    errors: Vec<String>,
    reason: Vec<String>,
    #[serde(default, rename = "validateRequest", deserialize_with = "present_bool")]
    validate_request: Option<bool>,
}

fn present_bool<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Case {
    policies: String,
    entities: String,
    #[serde(default = "cedar_format")]
    policy_format: String,
    schema: String,
    #[serde(default = "cedar_format", rename = "schemaFormat")]
    schema_format: String,
    #[serde(rename = "shouldValidate")]
    should_validate: bool,
    requests: Vec<Request>,
}

fn cedar_format() -> String {
    "cedar".to_string()
}

fn entity_value(uid: &Uid) -> Json {
    json!({"__entity": {"type": uid.entity_type, "id": uid.id}})
}

fn adapt_entities(entities: Vec<Entity>) -> Result<Json> {
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for entity in entities {
        let uid = entity_value(&entity.uid);
        if !seen.insert((entity.uid.entity_type, entity.uid.id)) {
            bail!("duplicate Cedar entity UID");
        }
        let parents = entity.parents.iter().map(entity_value).collect::<Vec<_>>();
        let attrs = Json::Object(entity.attrs);
        let tags = entity.tags;
        result.push(json!({"uid": uid, "attrs": attrs, "parents": parents, "tags": tags}));
    }
    Ok(Json::Array(result))
}

fn request_input(request: &Request, entities: &Json, schema: &Schema) -> Result<Value> {
    let uid = |value: &Option<Uid>, name: &str| {
        Ok::<_, anyhow::Error>(entity_value(
            value
                .as_ref()
                .with_context(|| format!("unspecified {name}"))?,
        ))
    };
    let input = json!({
        "principal": uid(&request.principal, "principal")?,
        "action": uid(&request.action, "action")?,
        "resource": uid(&request.resource, "resource")?,
        "context": request.context,
        "entities": entities,
    });
    regorus::languages::cedar::input::from_value_with_schema(Value::from(input), schema)
}

fn load_policies(path: &Path, format: &str) -> Result<Vec<(String, Policy)>> {
    let source = Source::from_file(path)?;
    match format {
        "cedar" => Ok(Parser::new(&source)?
            .parse()?
            .into_iter()
            .enumerate()
            .map(|(index, policy)| (format!("policy{index}"), policy))
            .collect()),
        "json" => Ok(regorus::languages::cedar::json::parse_policy_set(&source)?),
        _ => bail!("unsupported policy format: {format}"),
    }
}

fn compile_programs(policies: &[(String, Policy)]) -> Result<Vec<(&'static str, Authorizer)>> {
    let authorizer =
        Authorizer::compile_with_ids(policies.iter().map(|(id, policy)| (id.clone(), policy)))?;
    let mut json_programs = vec![];
    let mut binary_programs = vec![];
    for program in authorizer.programs() {
        let from_json =
            Program::deserialize_json(&program.serialize_json().map_err(anyhow::Error::msg)?)
                .map_err(anyhow::Error::msg)?;
        let from_binary = match Program::deserialize_binary(
            &program.serialize_binary().map_err(anyhow::Error::msg)?,
        )
        .map_err(anyhow::Error::msg)?
        {
            DeserializationResult::Complete(program) => program,
            DeserializationResult::Partial(_) => {
                bail!("compiled Cedar program needs recompilation")
            }
        };
        json_programs.push(Arc::new(from_json));
        binary_programs.push(Arc::new(from_binary));
    }
    Ok(vec![
        ("compiled", authorizer),
        ("json", Authorizer::from_programs(json_programs)?),
        ("binary", Authorizer::from_programs(binary_programs)?),
    ])
}

#[derive(Default)]
struct Comparison {
    issues: Vec<String>,
    decision_mismatch: bool,
    reason_mismatch: bool,
    error_mismatch: bool,
    incorrect_allow: bool,
    runtime_failure: bool,
}

fn check_authorization(
    programs: &[(&str, Authorizer)],
    input: &Value,
    decision: Decision,
    reasons: &[String],
    errors: &[String],
) -> Comparison {
    let expected = match decision {
        Decision::Allow => AuthorizationDecision::Allow,
        Decision::Deny => AuthorizationDecision::Deny,
    };
    let reasons = reasons.iter().cloned().collect::<BTreeSet<_>>();
    let errors = errors.iter().cloned().collect::<BTreeSet<_>>();
    let mut comparison = Comparison::default();
    for (kind, authorizer) in programs {
        let mut vm = RegoVM::new();
        let actual = match authorizer.authorize(&mut vm, input.clone()) {
            Ok(actual) => actual,
            Err(error) => {
                comparison.runtime_failure = true;
                comparison
                    .issues
                    .push(format!("{kind} execution failed: {error:#}"));
                continue;
            }
        };
        if actual.decision != expected {
            comparison.decision_mismatch = true;
            comparison.incorrect_allow |= actual.decision == AuthorizationDecision::Allow;
            comparison.issues.push(format!(
                "{kind}: decision mismatch: expected {decision:?}, got {:?}",
                actual.decision
            ));
        }
        if actual.reasons != reasons {
            comparison.reason_mismatch = true;
            comparison.issues.push(format!(
                "{kind}: reason mismatch: expected {reasons:?}, got {:?}",
                actual.reasons
            ));
        }
        let actual_errors = actual
            .diagnostics
            .iter()
            .map(|error| error.policy_id.clone())
            .collect::<BTreeSet<_>>();
        if actual_errors != errors {
            comparison.error_mismatch = true;
            comparison.issues.push(format!("{kind}: error-policy mismatch: expected {errors:?}, got {actual_errors:?}; diagnostics: {:?}", actual.diagnostics));
        }
    }
    comparison
}

fn corpus_path(root: &Path, name: &str) -> Result<PathBuf> {
    let relative: PathBuf = name.split('/').collect();
    if !relative
        .components()
        .all(|component| matches!(component, std::path::Component::Normal(_)))
    {
        bail!("invalid corpus-relative path: {name}");
    }
    Ok(root.join(relative))
}

#[derive(Default, Serialize)]
struct CaseReport {
    name: String,
    passed: usize,
    failed: usize,
    unsupported: usize,
    decision_mismatches: usize,
    reason_mismatches: usize,
    error_policy_mismatches: usize,
    incorrect_allows: usize,
    runtime_failures: usize,
    compile_failures: usize,
    input_normalization_failures: usize,
    request_validation_requested: usize,
    request_validation_checked: usize,
    request_validation_unchecked: usize,
    request_validation_mismatches: usize,
    request_validation_failures: usize,
    request_validation_unsupported: usize,
    policy_validation_unchecked: usize,
    policy_validation_checked: usize,
    policy_validation_mismatches: usize,
    policy_validation_failures: usize,
    policy_validation_expected: bool,
    policy_validation_actual: Option<bool>,
    issues: Vec<String>,
}

impl CaseReport {
    const fn is_passing(&self) -> bool {
        self.passed > 0
            && self.failed == 0
            && self.unsupported == 0
            && self.policy_validation_mismatches == 0
            && self.policy_validation_failures == 0
            && self.policy_validation_unchecked == 0
    }
}

fn run_case(root: &Path, name: String, case: Case) -> Result<CaseReport> {
    let mut report = CaseReport {
        name,
        request_validation_requested: case
            .requests
            .iter()
            .filter(|r| r.validate_request.is_some())
            .count(),
        request_validation_unchecked: case
            .requests
            .iter()
            .filter(|r| r.validate_request.is_none())
            .count(),
        policy_validation_unchecked: 1,
        policy_validation_expected: case.should_validate,
        ..CaseReport::default()
    };
    if case.requests.is_empty() {
        bail!("{} has no requests", report.name);
    }
    if !matches!(case.policy_format.as_str(), "cedar" | "json") {
        report.unsupported = case.requests.len();
        report.request_validation_unsupported = report.request_validation_requested;
        report
            .issues
            .push(format!("unsupported policy format: {}", case.policy_format));
        return Ok(report);
    }
    let schema = fs::read_to_string(corpus_path(root, &case.schema)?)?;
    let schema = match case.schema_format.as_str() {
        "cedar" => Schema::from_cedar_str(&schema),
        "json" => Schema::from_json_str(&schema),
        format => Err(anyhow::anyhow!("unsupported schema format: {format}")),
    };
    let schema = match schema {
        Ok(schema) => schema,
        Err(error) => {
            report.unsupported = case.requests.len();
            report.request_validation_unsupported = report.request_validation_requested;
            report.issues.push(format!("schema adapter: {error:#}"));
            return Ok(report);
        }
    };
    let policies = load_policies(&corpus_path(root, &case.policies)?, &case.policy_format);
    if let Ok(policies) = &policies {
        let mut valid = true;
        let mut errors = Vec::new();
        let mut failed = false;
        for (id, policy) in policies {
            match schema.validate_policy(id, policy) {
                Ok(result) => {
                    valid &= result.is_valid();
                    errors.extend(result.errors);
                }
                Err(error) => {
                    failed = true;
                    report.issues.push(format!(
                        "static policy validation failure (not invalidity): {error:#}"
                    ));
                }
            }
        }
        if failed {
            report.policy_validation_failures = 1;
        } else {
            report.policy_validation_unchecked = 0;
            report.policy_validation_checked = 1;
            report.policy_validation_actual = Some(valid);
            if valid != case.should_validate {
                report.policy_validation_mismatches = 1;
                report.issues.push(format!(
                    "policy validation mismatch: expected {}, got {valid}; errors: {errors:?}",
                    case.should_validate
                ));
            }
        }
    } else {
        report.policy_validation_failures = 1;
    }
    let entities: Vec<Entity> =
        serde_json::from_str(&fs::read_to_string(corpus_path(root, &case.entities)?)?)?;
    let entities = match adapt_entities(entities) {
        Ok(entities) => entities,
        Err(error) => {
            report.unsupported = case.requests.len();
            report.request_validation_unsupported = report.request_validation_requested;
            report.issues.push(format!("entity adapter: {error:#}"));
            return Ok(report);
        }
    };
    let programs = policies.and_then(|policies| compile_programs(&policies));
    if let Err(error) = &programs {
        report
            .issues
            .push(format!("policy compilation/serialization: {error:#}"));
    }
    for request in case.requests {
        let input = match request_input(&request, &entities, &schema) {
            Ok(input) => input,
            Err(error) => {
                report.unsupported += 1;
                report.input_normalization_failures += 1;
                report.request_validation_unsupported +=
                    usize::from(request.validate_request.is_some());
                report
                    .issues
                    .push(format!("{}: input adapter: {error:#}", request.description));
                continue;
            }
        };
        let mut validation_mismatch = false;
        let mut validation_failure = false;
        if let Some(expected) = request.validate_request {
            match schema.validate_request(&input) {
                Ok(actual) => {
                    report.request_validation_checked += 1;
                    validation_mismatch = actual.is_valid() != expected;
                    if validation_mismatch {
                        report.request_validation_mismatches += 1;
                        report.issues.push(format!(
                            "{}: request validation mismatch: expected {expected}, got {}; errors: {:?}",
                            request.description, actual.is_valid(), actual.errors
                        ));
                    }
                }
                Err(error) => {
                    validation_failure = true;
                    report.request_validation_failures += 1;
                    report.issues.push(format!(
                        "{}: request validation failure (not invalidity): {error:#}",
                        request.description
                    ));
                }
            }
        }
        match &programs {
            Err(_) => {
                report.failed += 1;
                report.compile_failures += 1;
            }
            Ok(programs) => {
                let comparison = check_authorization(
                    programs,
                    &input,
                    request.decision,
                    &request.reason,
                    &request.errors,
                );
                report.decision_mismatches += usize::from(comparison.decision_mismatch);
                report.reason_mismatches += usize::from(comparison.reason_mismatch);
                report.error_policy_mismatches += usize::from(comparison.error_mismatch);
                report.incorrect_allows += usize::from(comparison.incorrect_allow);
                report.runtime_failures += usize::from(comparison.runtime_failure);
                if comparison.issues.is_empty() && !validation_mismatch && !validation_failure {
                    report.passed += 1;
                } else {
                    report.failed += 1;
                    for issue in comparison.issues {
                        report
                            .issues
                            .push(format!("{}: {issue}", request.description));
                    }
                }
            }
        }
    }
    Ok(report)
}

fn command_output(command: &mut Command) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("failed to execute {command:?}"))?;
    if !output.status.success() {
        bail!(
            "{command:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn upstream_root() -> Result<(PathBuf, PathBuf)> {
    let checkout = PathBuf::from("target")
        .join("cedar")
        .join("upstream")
        .join(REVISION);
    if !checkout.exists() {
        fs::create_dir_all(checkout.parent().context("missing checkout parent")?)?;
        command_output(
            Command::new("git")
                .args([
                    "clone",
                    "--quiet",
                    "--no-checkout",
                    "--depth",
                    "1",
                    REPOSITORY,
                ])
                .arg(&checkout),
        )?;
        command_output(
            Command::new("git")
                .arg("-C")
                .arg(&checkout)
                .args(["fetch", "--quiet", "--depth", "1", "origin", REVISION]),
        )?;
        command_output(
            Command::new("git")
                .arg("-C")
                .arg(&checkout)
                .args(["checkout", "--quiet", "--detach", REVISION]),
        )?;
    }
    let actual = command_output(
        Command::new("git")
            .arg("-C")
            .arg(&checkout)
            .args(["rev-parse", "HEAD"]),
    )?;
    if actual.trim() != REVISION {
        bail!(
            "{} is at {}, expected {REVISION}",
            checkout.display(),
            actual.trim()
        );
    }
    let dirty = command_output(
        Command::new("git")
            .arg("-C")
            .arg(&checkout)
            .args(["status", "--porcelain"]),
    )?;
    if !dirty.trim().is_empty() {
        bail!("upstream Cedar checkout has local modifications: {dirty}");
    }
    Ok((checkout.clone(), checkout.join("tests")))
}

fn generated_root(checkout: &Path) -> Result<(PathBuf, PathBuf)> {
    let root = PathBuf::from("target")
        .join("cedar")
        .join("generated")
        .join(REVISION);
    let marker = root.join(".complete");
    if !marker.exists() {
        fs::create_dir_all(&root)?;
        command_output(
            Command::new("tar")
                .arg("-xzf")
                .arg(checkout.join("corpus-tests.tar.gz"))
                .arg("-C")
                .arg(&root),
        )?;
        if !root.join("corpus-tests").is_dir() {
            bail!("generated corpus archive has no corpus-tests directory");
        }
        fs::write(&marker, REVISION)?;
    }
    if fs::read_to_string(&marker)? != REVISION || !root.join("corpus-tests").is_dir() {
        bail!("incomplete generated corpus cache at {}", root.display());
    }
    Ok((root.clone(), root.join("corpus-tests")))
}

fn selected(name: &str, selectors: &[String]) -> bool {
    selectors.is_empty()
        || selectors.iter().any(|selector| {
            name == selector || name.starts_with(&format!("{}/", selector.trim_end_matches('/')))
        })
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let roots = match &cli.test_suite_path {
        Some(root) => {
            let mut roots = vec![];
            for dir in ["tests", "corpus-tests"] {
                if (dir != "corpus-tests" || !cli.handwritten_only) && root.join(dir).is_dir() {
                    roots.push((root.clone(), root.join(dir)));
                }
            }
            if roots.is_empty() {
                bail!("local suite root must contain tests/ or corpus-tests/");
            }
            roots
        }
        None => {
            let (checkout, tests) = upstream_root()?;
            let mut roots = vec![(checkout.clone(), tests)];
            if !cli.handwritten_only {
                roots.push(generated_root(&checkout)?);
            }
            roots
        }
    };
    let selectors = if cli.passing {
        let listing = fs::read_to_string(Path::new("tests").join("cedar.passing"))?;
        let entries = listing
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        if entries.is_empty() {
            bail!("Cedar passing baseline is empty");
        }
        entries
    } else {
        cli.cases
    };
    let mut matched = BTreeSet::new();
    let mut reports = vec![];
    for (root, directory) in roots {
        let mut paths = WalkDir::new(directory)
            .into_iter()
            .map(|entry| entry.map(|entry| entry.into_path()))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        paths.sort();
        for path in paths {
            if path.extension().and_then(|ext| ext.to_str()) != Some("json")
                || path.to_string_lossy().ends_with(".entities.json")
            {
                continue;
            }
            let name = path
                .strip_prefix(&root)?
                .to_string_lossy()
                .replace('\\', "/");
            if !selected(&name, &selectors) {
                continue;
            }
            let value: Json = serde_json::from_str(&fs::read_to_string(&path)?)?;
            if value.get("policies").is_none() && value.get("requests").is_none() {
                continue;
            }
            let case: Case = serde_json::from_value(value)
                .with_context(|| format!("invalid Cedar case {}", path.display()))?;
            for selector in &selectors {
                if selected(&name, std::slice::from_ref(selector)) {
                    matched.insert(selector.clone());
                }
            }
            let report = run_case(&root, name, case)
                .with_context(|| format!("failed to load {}", path.display()))?;
            let status = if report.is_passing() {
                "PASS"
            } else if report.failed > 0
                || report.policy_validation_mismatches > 0
                || report.policy_validation_failures > 0
            {
                "FAIL"
            } else {
                "UNSUPPORTED"
            };
            println!(
                "{status:11} {} ({} pass, {} fail, {} unsupported)",
                report.name, report.passed, report.failed, report.unsupported
            );
            reports.push(report);
        }
    }
    let unmatched = selectors
        .iter()
        .filter(|name| !matched.contains(*name))
        .collect::<Vec<_>>();
    if !unmatched.is_empty() {
        bail!("no manifest matched selectors: {unmatched:?}");
    }
    if reports.is_empty() {
        bail!("no matching Cedar tests found");
    }
    let passing = reports
        .iter()
        .filter(|report| report.is_passing())
        .map(|report| report.name.as_str())
        .collect::<Vec<_>>();
    let passed: usize = reports.iter().map(|report| report.passed).sum();
    let failed: usize = reports.iter().map(|report| report.failed).sum();
    let unsupported: usize = reports.iter().map(|report| report.unsupported).sum();
    fs::create_dir_all(Path::new("target").join("cedar"))?;
    if !cli.passing {
        fs::write(
            Path::new("target").join("cedar.passing"),
            passing.join("\n") + "\n",
        )?;
    }
    let report_path = Path::new("target").join("cedar").join(if cli.passing {
        "baseline-report.json"
    } else {
        "report.json"
    });
    fs::write(
        &report_path,
        serde_json::to_string_pretty(&json!({
            "repository": REPOSITORY,
            "revision": if cli.test_suite_path.is_none() { Some(REVISION) } else { None },
            "checks": ["authorization_decision", "policy_reason_id_sets", "policy_error_id_sets_including_empty", "json_round_trip", "binary_round_trip", "explicit_request_validation", "strict_static_policy_validation"],
            "policy_format_scope": "Cedar text and bounded static JSON EST policies; JSON templates, template links and slots are explicitly rejected.",
            "diagnostic_scope": "Policy error IDs compared exactly; diagnostic messages/kinds/spans are not upstream equality checks. Authorization/request counts are requests across three variants; static policy counts are manifests.",
            "request_validation_scope": "Concrete Request::new with schema semantics; exact applicability and context typing, independent of policy validity. Only present validateRequest expectations compared. Normalization/infrastructure failures never count as invalid requests. Enum ID membership and entity-store conformance are not upstream Request::new checks.",
            "policy_validation_scope": "Strict schema-linked static typing; shouldValidate compared once per manifest independently of authorization and request validity. Infrastructure/unsupported failures never satisfy false expectations.",
            "not_checked": ["full schema/entity conformance validation", "missing validateRequest flags", "exact upstream diagnostic messages"],
            "summary": {
                "cases": reports.len(), "passing_cases": passing.len(),
                "passed_requests": passed, "failed_requests": failed, "unsupported_requests": unsupported,
                "decision_mismatches": reports.iter().map(|r| r.decision_mismatches).sum::<usize>(),
                "reason_mismatches": reports.iter().map(|r| r.reason_mismatches).sum::<usize>(),
                "error_policy_mismatches": reports.iter().map(|r| r.error_policy_mismatches).sum::<usize>(),
                "incorrect_allows": reports.iter().map(|r| r.incorrect_allows).sum::<usize>(),
                "runtime_failures": reports.iter().map(|r| r.runtime_failures).sum::<usize>(),
                "compile_failures": reports.iter().map(|r| r.compile_failures).sum::<usize>(),
                "input_normalization_failures": reports.iter().map(|r| r.input_normalization_failures).sum::<usize>(),
                "request_validation_requested": reports.iter().map(|r| r.request_validation_requested).sum::<usize>(),
                "request_validation_checked": reports.iter().map(|r| r.request_validation_checked).sum::<usize>(),
                "request_validation_unchecked": reports.iter().map(|r| r.request_validation_unchecked).sum::<usize>(),
                "request_validation_mismatches": reports.iter().map(|r| r.request_validation_mismatches).sum::<usize>(),
                "request_validation_failures": reports.iter().map(|r| r.request_validation_failures).sum::<usize>(),
                "request_validation_unsupported": reports.iter().map(|r| r.request_validation_unsupported).sum::<usize>(),
                "policy_validation_unchecked": reports.iter().map(|r| r.policy_validation_unchecked).sum::<usize>(),
                "policy_validation_checked": reports.iter().map(|r| r.policy_validation_checked).sum::<usize>(),
                "policy_validation_mismatches": reports.iter().map(|r| r.policy_validation_mismatches).sum::<usize>(),
                "policy_validation_failures": reports.iter().map(|r| r.policy_validation_failures).sum::<usize>(),
                "policy_validation_expected_valid": reports.iter().filter(|r| r.policy_validation_expected).count(),
                "policy_validation_expected_invalid": reports.iter().filter(|r| !r.policy_validation_expected).count(),
                "policy_validation_actual_valid": reports.iter().filter(|r| r.policy_validation_actual == Some(true)).count(),
                "policy_validation_actual_invalid": reports.iter().filter(|r| r.policy_validation_actual == Some(false)).count(),
            },
            "cases": reports,
        }))?,
    )?;
    println!("\nCedar authorization conformance: {passed} passed, {failed} failed, {unsupported} unsupported requests.");
    let policy_checked: usize = reports.iter().map(|r| r.policy_validation_checked).sum();
    let policy_mismatches: usize = reports.iter().map(|r| r.policy_validation_mismatches).sum();
    let policy_failures: usize = reports.iter().map(|r| r.policy_validation_failures).sum();
    let policy_unchecked: usize = reports.iter().map(|r| r.policy_validation_unchecked).sum();
    println!("Static policy validation: {policy_checked} manifests checked, {policy_mismatches} mismatches, {policy_failures} failures, {policy_unchecked} unchecked.");
    println!("Compared decisions, exact reason/error-policy ID sets, compiled/JSON/binary, explicit request flags and shouldValidate. Full entity conformance remains unchecked.");
    println!("Report: {}", report_path.display());
    if !cli.passing {
        println!(
            "Passing manifests: {}",
            Path::new("target").join("cedar.passing").display()
        );
    }
    if failed > 0
        || unsupported > 0
        || policy_mismatches > 0
        || policy_failures > 0
        || policy_unchecked > 0
    {
        bail!("Cedar authorization conformance is incomplete");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    fn schema() -> anyhow::Result<super::Schema> {
        super::Schema::from_cedar_str("entity User; entity File; action read;")
    }

    fn adapt_value(value: super::Json) -> anyhow::Result<super::Json> {
        let input = super::json!({
            "principal": {"type":"User","id":"a"}, "action":{"type":"Action","id":"read"},
            "resource": {"type":"File","id":"f"}, "context":{"value":value}, "entities":[]
        });
        regorus::languages::cedar::input::from_value(super::Value::from(input))?;
        Ok(value)
    }

    #[test]
    fn adapts_only_valid_explicit_extensions() -> anyhow::Result<()> {
        use super::*;

        let valid = json!({"nested":[{"__extn":{"fn":"ip","arg":"2001:DB8::1"}}]});
        assert_eq!(adapt_value(valid.clone())?, valid);
        let decimal = json!({"nested":[{"__extn":{"fn":"decimal","arg":"-00.0123"}}]});
        assert_eq!(adapt_value(decimal.clone())?, decimal);
        for value in [
            json!({"__extn":{"fn":"duration","arg":"1s"}}),
            json!({"nested":[{"__extn":{"fn":"datetime","arg":"2026-01-01T00:00:00Z"}}]}),
        ] {
            assert_eq!(adapt_value(value.clone())?, value);
        }
        let ordinary = json!({"fn":"ip","arg":"not an IP"});
        assert_eq!(adapt_value(ordinary.clone())?, ordinary);
        for value in [
            json!({"__extn":{"fn":"ip","arg":"127.00.0.1"}}),
            json!({"__extn":{"fn":"ip","arg":"::1/012"}}),
            json!({"__extn":{"fn":"ip","arg":1}}),
            json!({"__extn":{"fn":"ip"}}),
            json!({"__extn":{"fn":"ip","arg":"::1","extra":true}}),
            json!({"__extn":{"fn":"ip","arg":"::1"},"extra":true}),
            json!({"__extn":null}),
            json!({"__extn":{"fn":"decimal","arg":"922337203685477.5808"}}),
            json!({"__extn":{"fn":"decimal","arg":"1.00000"}}),
            json!({"__extn":{"fn":"decimal","arg":1}}),
            json!({"__extn":{"fn":"decimal","arg":"1.0","extra":true}}),
            json!({"__extn":{"fn":"duration","arg":"1s1d"}}),
            json!({"nested":[{"__extn":{"fn":"datetime","arg":"2026-02-29"}}]}),
            json!({"__extn":{"fn":"unknown","arg":"1s"}}),
        ] {
            assert!(adapt_value(value).is_err());
        }
        Ok(())
    }

    #[test]
    fn adapts_nested_entity_references_and_parent_links() -> anyhow::Result<()> {
        use super::*;

        let entities = serde_json::from_value(json!([{
            "uid": {"type": "User", "id": "alice"},
            "attrs": {"nested": [{"manager": {"__entity": {"type": "User", "id": "bob"}}}]},
            "tags": {
                "__entity": false,
                "nested": [{"manager": {"__entity": {"type": "User", "id": "bob"}},
                    "expiry": {"__extn": {"fn": "duration", "arg": "1s"}}}]
            },
            "parents": [{"type": "Group", "id": "staff"}]
        }]))?;
        let actual = adapt_entities(entities)?;
        assert_eq!(
            actual[0]["parents"],
            json!([{"__entity": {"type": "Group", "id": "staff"}}])
        );
        assert_eq!(
            actual[0]["attrs"]["nested"][0]["manager"],
            json!({"__entity": {"type": "User", "id": "bob"}})
        );
        assert_eq!(actual[0]["tags"]["__entity"], false);
        assert_eq!(
            actual[0]["tags"]["nested"][0]["expiry"],
            json!({"__extn": {"fn": "duration", "arg": "1s"}})
        );
        let request: Request = serde_json::from_value(json!({
            "description": "tags", "principal": {"type": "User", "id": "alice"},
            "action": {"type": "Action", "id": "read"},
            "resource": {"type": "User", "id": "alice"},
            "context": {}, "decision": "allow", "reason": [], "errors": []
        }))?;
        request_input(&request, &actual, &schema()?)?;
        for invalid in [
            Json::Null,
            json!(1.5),
            json!(1.0),
            json!(9223372036854775808_u64),
            json!([{"nested": null}]),
            json!({"__expr": "principal"}),
            json!({"__entity": {"type": "User", "id": 0}}),
            json!({"__extn": {"fn": "duration", "arg": "invalid"}}),
        ] {
            let entities = serde_json::from_value(json!([{
                "uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": [],
                "tags": {"bad": invalid}
            }]))?;
            assert!(adapt_entities(entities)
                .and_then(|entities| request_input(&request, &entities, &schema()?))
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn rejects_lossy_or_unsupported_inputs() -> anyhow::Result<()> {
        use super::*;

        for value in [
            json!({"__extn": {"fn": "decimal", "arg": "1"}}),
            json!({"__entity": {"type": "User", "id": "alice"}, "extra": true}),
            json!({"nested": {"__entity": {"type": "User", "id": 1}}}),
        ] {
            assert!(adapt_value(value).is_err());
        }
        for value in [json!([
            {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []},
            {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": []}
        ])] {
            assert!(adapt_entities(serde_json::from_value(value)?).is_err());
        }
        Ok(())
    }

    #[test]
    fn expected_errors_do_not_control_input_or_execution() -> anyhow::Result<()> {
        use super::*;

        let value = json!({
            "description": "error policy",
            "principal": {"type": "User", "id": "alice"},
            "action": {"type": "Action", "id": "read"},
            "resource": {"type": "File", "id": "foo"},
            "context": {}, "decision": "deny", "reason": [], "errors": ["policy0"]
        });
        let mut request: Request = serde_json::from_value(value)?;
        let input = request_input(&request, &json!({}), &schema()?)?;
        request.errors.clear();
        assert_eq!(request_input(&request, &json!({}), &schema()?)?, input);
        request.principal = None;
        let error = request_input(&request, &json!({}), &schema()?)
            .expect_err("missing identifiers must not become fabricated entity ids");
        assert!(error.to_string().contains("unspecified principal"));
        Ok(())
    }

    #[test]
    fn decision_reason_and_error_mismatches_are_not_passes() -> anyhow::Result<()> {
        use super::*;

        let source = Source::from_contents(
            "conformance.cedar".into(),
            r#"permit(principal, action, resource == File::"foo");"#.into(),
        )?;
        let policies = Parser::new(&source)?.parse()?;
        let programs = vec![("compiled", Authorizer::compile(&policies)?)];
        let input = regorus::languages::cedar::input::from_value(Value::from_json_str(
            r#"{"principal":{"__entity":{"type":"User","id":"alice"}},
                "action":{"__entity":{"type":"Action","id":"read"}},
                "resource":{"__entity":{"type":"File","id":"foo"}},"context":{},"entities":[]}"#,
        )?)?;
        let reason = vec!["policy0".to_string()];
        assert!(
            check_authorization(&programs, &input, Decision::Allow, &reason, &[])
                .issues
                .is_empty()
        );
        assert!(check_authorization(&programs, &input, Decision::Deny, &[], &[]).decision_mismatch);
        assert!(check_authorization(&programs, &input, Decision::Allow, &[], &[]).reason_mismatch);
        assert!(
            check_authorization(&programs, &input, Decision::Allow, &reason, &reason)
                .error_mismatch
        );
        let source = Source::from_contents(
            "missing.cedar".into(),
            r#"permit(principal, action, resource == File::"foo") when { context.missing == 1 };"#
                .into(),
        )?;
        let policies = Parser::new(&source)?.parse()?;
        let programs = vec![("compiled", Authorizer::compile(&policies)?)];
        assert!(check_authorization(&programs, &input, Decision::Deny, &[], &[]).error_mismatch);
        assert!(
            check_authorization(&programs, &input, Decision::Deny, &[], &reason)
                .issues
                .is_empty()
        );
        Ok(())
    }
}
