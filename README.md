# Regorus

**Regorus** is

  - *Rego*-*Rus(t)*  - A fast, light-weight [Rego](https://www.openpolicyagent.org/docs/latest/policy-language/)
    interpreter written in Rust.
  - *Rigorous* - A rigorous enforcer of well-defined Rego semantics.

Regorus is also
  - *cross-platform* - Written in platform-agnostic Rust.
  - *no_std compatible* - Regorus can be used in `no_std` environments too. Most of the builtins are supported.
  - *current* - We strive to keep Regorus up to date with latest OPA release. Regorus defaults to `v1` of the Rego language.
  - *compliant* - Regorus is mostly compliant with the latest [OPA release v1.2.0](https://github.com/open-policy-agent/opa/releases/tag/v1.2.0). See [OPA Conformance](#opa-conformance) for details. Note that while we behaviorally produce the same results, we don't yet support all the builtins.
  - *extensible* - Extend the Rego language by implementing custom stateful builtins in Rust.
    See [add_extension](https://github.com/microsoft/regorus/blob/fc68bf9c8bea36427dae9401a7d1f6ada771f7ab/src/engine.rs#L352).
    Support for extensibility using other languages coming soon.
  - *polyglot* - In addition to Rust, Regorus can be used from *C*, *C++*, *C#*, *Golang*, *Java*, *Javascript*, *Python*, and *Ruby*.
    This is made possible by the excellent FFI tools available in the Rust ecosystem. See [bindings](#bindings) for information on how to use Regorus from different languages.

    To try out a *Javascript(WASM)* compiled version of Regorus from your browser, visit [Regorus Playground](https://anakrish.github.io/regorus-playground/).



Regorus is available as a library that can be easily integrated into your Rust projects.
Here is an example of evaluating a simple Rego policy:

```rust
fn main() -> anyhow::Result<()> {
    // Create an engine for evaluating Rego policies.
    let mut engine = regorus::Engine::new();

    let policy = String::from(
        r#"
       package example

       allow if {
          ## All actions are allowed for admins.
          input.principal == "admin"
       } else if {
          ## Check if action is allowed for given user.
          input.action in data.allowed_actions[input.principal]
       }
	"#,
    );

    // Add policy to the engine.
    engine.add_policy(String::from("policy.rego"), policy)?;

    // Add data to engine.
    engine.add_data(regorus::Value::from_json_str(
        r#"{
     "allowed_actions": {
        "user1" : ["read", "write"],
        "user2" : ["read"]
     }}"#,
    )?)?;

    // Set input and evaluate whether user1 can write.
    engine.set_input(regorus::Value::from_json_str(
        r#"{
      "principal": "user1",
      "action": "write"
    }"#,
    )?);

    let r = engine.eval_rule(String::from("data.example.allow"))?;
    assert_eq!(r, regorus::Value::from(true));

    // Set input and evaluate whether user2 can write.
    engine.set_input(regorus::Value::from_json_str(
        r#"{
      "principal": "user2",
      "action": "write"
    }"#,
    )?);

    let r = engine.eval_rule(String::from("data.example.allow"))?;
    assert_eq!(r, regorus::Value::Undefined);

    Ok(())
}
```

Regorus is designed with [Confidential Computing](https://confidentialcomputing.io/about/) in mind. In Confidential Computing environments,
it is important to be able to control exactly what is being run. Regorus allows enabling and disabling various components using cargo
features. By default all features are enabled.

The default build of regorus example program is 6.3M:
```bash
$ cargo build -r --example regorus; strip target/release/examples/regorus; ls -lh target/release/examples/regorus
-rwxr-xr-x  1 anand  staff   6.3M May 11 22:03 target/release/examples/regorus*
```


When all default features are disabled, the binary size drops down to 1.9M.
```bash
$ cargo build -r --example regorus --no-default-features; strip target/release/examples/regorus; ls -lh target/release/examples/regorus
-rwxr-xr-x  1 anand  staff   1.9M May 11 22:04 target/release/examples/regorus*
```

Regorus passes the [OPA v1.2.0 test-suite](https://www.openpolicyagent.org/docs/latest/ir/#test-suite) barring a few
builtins. See [OPA Conformance](#opa-conformance) below.

## Bindings

Regorus can be used from a variety of languages:

- *C*: C binding is generated using [cbindgen](https://github.com/mozilla/cbindgen).
  [corrosion-rs](https://github.com/corrosion-rs/corrosion) can be used to seamlessly use Regorous
  in your CMake based projects. See [bindings/c](https://github.com/microsoft/regorus/tree/main/bindings/c).
- *C freestanding*: [bindings/c_no_std](https://github.com/microsoft/regorus/tree/main/bindings/c_no_std) shows how to use Regorus from C environments without a libc.
- *C++*: C++ binding is generated using [cbindgen](https://github.com/mozilla/cbindgen).
  [corrosion-rs](https://github.com/corrosion-rs/corrosion) can be used to seamlessly use Regorous
  in your CMake based projects. See [bindings/cpp](https://github.com/microsoft/regorus/tree/main/bindings/cpp).
- *C#*: C# binding is generated using [csbindgen](https://github.com/Cysharp/csbindgen). See [bindings/csharp](https://github.com/microsoft/regorus/tree/main/bindings/csharp) for an example of how to build and use Regorus in your C# projects.
- *Golang*: The C bindings are exposed to Golang via [CGo](https://pkg.go.dev/cmd/cgo). See [bindings/go](https://github.com/microsoft/regorus/tree/main/bindings/go) for an example of how to build and use Regorus in your Go projects.
- *Python*: Python bindings are generated using [pyo3](https://github.com/PyO3/pyo3). Wheels are created using [maturin](https://github.com/PyO3/maturin). See [bindings/python](https://github.com/microsoft/regorus/tree/main/bindings/python).
- *Java*: Java bindings are developed using [jni-rs](https://github.com/jni-rs/jni-rs).
  See [bindings/java](https://github.com/microsoft/regorus/tree/main/bindings/java).
- *Javascript*: Regorus is compiled to WASM using [wasmpack](https://github.com/rustwasm/wasm-pack).
  See [bindings/wasm](https://github.com/microsoft/regorus/tree/main/bindings/wasm) for an example of using Regorus from nodejs.
  To try out a *Javascript(WASM)* compiled version of Regorus from your browser, visit [Regorus Playground](https://anakrish.github.io/regorus-playground/).
- *Ruby*: Ruby bindings are developed using [magnus](https://github.com/matsadler/magnus).
  See [bindings/ruby](https://github.com/microsoft/regorus/tree/main/bindings/ruby).

To avoid operational overhead, we currently don't publish these bindings to various repositories.
It is straight-forward to build these bindings yourself.


## Getting Started

[examples/regorus](https://github.com/microsoft/regorus/blob/main/examples/regorus/main.rs) is an example program that
shows how to integrate Regorus into your project and evaluate Rego policies.

To build and install it, do

```bash
$ cargo install --example regorus --path .
```

Check that the regorus example program is working

```bash
$ regorus
Usage: regorus <COMMAND>

Commands:
  ast    Parse a Rego policy and dump AST
  eval   Evaluate a Rego Query
  lex    Tokenize a Rego policy
  parse  Parse a Rego policy
  help   Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```


First, let's evaluate a simple Rego expression `1*2+3`

```bash
$ regorus eval "1*2+3"
```

This produces the following output

```json
{
  "result": [
    {
      "expressions": [
        {
           "value": 5,
           "text": "1*2+3",
           "location": {
              "row": 1,
              "col": 1
            }
        }
      ]
    }
  ]
}
```

Next, evaluate a sample [policy](https://github.com/microsoft/regorus/blob/main/examples/server/allowed_server.rego) and [input](https://github.com/microsoft/regorus/blob/main/examples/server/input.json)
(borrowed from [Rego tutorial](https://www.openpolicyagent.org/docs/latest/#2-try-opa-eval)):

```bash
$ regorus eval -d examples/server/allowed_server.rego -i examples/server/input.json data.example
```

Finally, evaluate real-world [policies](tests/aci/) used in Azure Container Instances (ACI)

```bash
$ regorus eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.policy.mount_overlay=x
```

## Policy coverage

Regorus allows determining which lines of a policy have been executed using the `coverage` feature (enabled by default).

We can try it out using the `regorus` example program by passing in the `--coverage` flag.

```shell
$ regorus eval -d examples/server/allowed_server.rego -i examples/server/input.json data.example --coverage
```

It produces the following coverage report which shows that all lines are executed except the line that sets `allow` to true.

![coverage.png](https://github.com/microsoft/regorus/blob/main/docs/coverage.png?raw=true)

See [Engine::get_coverage_report](https://docs.rs/regorus/latest/regorus/struct.Engine.html#method.get_coverage_report) for details.
Policy coverage information is useful for debugging your policy as well as to write tests for your policy so that all
lines of the policy are exercised by the tests.

## ACI Policies

Regorus successfully passes the ACI policy test-suite. It is fast and can run each of the tests in a few milliseconds.

```bash
$ cargo test -r --test aci
    Finished release [optimized + debuginfo] target(s) in 0.05s
    Running tests/aci/main.rs (target/release/deps/aci-2cd8d21a893a2450)
aci/mount_device                                  passed    3.863292ms
aci/mount_overlay                                 passed    3.6905ms
aci/scratch_mount                                 passed    3.643041ms
aci/create_container                              passed    5.046333ms
aci/shutdown_container                            passed    3.632ms
aci/scratch_unmount                               passed    3.631333ms
aci/unmount_overlay                               passed    3.609916ms
aci/unmount_device                                passed    3.626875ms
aci/load_fragment                                 passed    4.045167ms
```

Run the ACI policies in the `tests/aci` directory, using data `tests/aci/data.json` and input `tests/aci/input.json`:

```bash
$ regorus eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.policy.mount_overlay=x
```

Verify that [OPA](https://github.com/open-policy-agent/opa/releases) produces the same output

```bash
$ diff <(regorus eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.framework.mount_overlay=x) \
       <(opa eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.framework.mount_overlay=x)
```


## Azure Policy (Preview)

Regorus can evaluate [Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/overview)
definitions natively. A dedicated compiler translates Azure Policy JSON
directly into RVM (Regorus Virtual Machine) bytecode — the same VM that
powers Rego evaluation — so you don't have to rewrite policies in Rego.
Enable it with the `azure_policy` cargo feature.

Most of the policy language is supported: conditions with `field`, `count`,
and `value`; logical connectives (`allOf`, `anyOf`, `not`); comparison
operators; template expressions like `parameters()`, `concat()`,
`dateTimeAdd()`, and `utcNow()`; and effects including Deny, Audit, Modify,
Append, AuditIfNotExists, and DeployIfNotExists. An alias registry handles
the translation from fully-qualified alias names to the flattened ARM resource
shape expected by the engine.

### Quick start

```bash
cargo install --example regorus --features azure_policy --path .

# Evaluate a policy against a non-compliant storage account (→ Deny)
regorus azure-policy-eval \
    --policy-definition examples/regorus/azure_policy_data/require_https_storage.json \
    --resource examples/regorus/azure_policy_data/non_compliant_storage.json \
    --aliases tests/azure_policy/aliases/test_aliases.json

# Same policy against a compliant resource (→ undefined, no effect)
regorus azure-policy-eval \
    --policy-definition examples/regorus/azure_policy_data/require_https_storage.json \
    --resource examples/regorus/azure_policy_data/compliant_storage.json \
    --aliases tests/azure_policy/aliases/test_aliases.json

# List aliases for a resource type
regorus azure-policy-aliases \
    --aliases tests/azure_policy/aliases/test_aliases.json \
    --resource-type Microsoft.Storage
```

The test suite covers conditions, effects, template functions, alias
resolution, and end-to-end scenarios across YAML-driven test files:

```bash
cargo test --features azure_policy -- azure_policy
```

## Performance

To check how fast Regorus runs on your system, first install a tool like [hyperfine](https://github.com/sharkdp/hyperfine).

```bash
$ cargo install hyperfine
```

Then benchmark evaluation of the ACI policies,

```bash
$ hyperfine "regorus eval -b tests/aci -d tests/aci/data.json -i   tests/aci/input.json data.framework.mount_overlay=x"
Benchmark 1: regorus eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.framework.mount_overlay=x
  Time (mean ± σ):       4.6 ms ±   0.2 ms    [User: 4.1 ms, System: 0.4 ms]
  Range (min … max):     4.4 ms …   6.0 ms    422 runs
```

Compare it with OPA

```bash
$ hyperfine "opa eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.framework.mount_overlay=x"
Benchmark 1: opa eval -b tests/aci -d tests/aci/data.json -i tests/aci/input.json data.framework.mount_overlay=x
  Time (mean ± σ):      45.2 ms ±   0.6 ms    [User: 68.8 ms, System: 5.1 ms]
  Range (min … max):    43.8 ms …  46.7 ms    62 runs

```

### Cedar benchmark comparison

**Regorus RVM achieved 1.35-2.15x faster median authorization than Cedar**
on adapted GDrive, GitHub, and TinyTodo benchmarks from
[Cutler et al., *Cedar: A New Language for Expressive, Fast, Safe, and
Analyzable Authorization* (2024)](https://arxiv.org/abs/2403.04651).
These results use the Regorus Virtual Machine, not the interpreter.

**5-50 entities per type**

![Cedar and Regorus RVM median and p99 authorization latency for 5-50 entities per type](docs/benchmarks/cedar-vs-rvm-5-50.png)

**100-500 entities per type**

![Cedar and Regorus RVM median and p99 authorization latency for 100-500 entities per type](docs/benchmarks/cedar-vs-rvm-100-500.png)

| Entities per type | GDrive speedup | GitHub speedup | TinyTodo speedup |
|---|---:|---:|---:|
| 5-50 | 2.15x | 2.02x | 1.86x |
| 100-500 | 1.97x | 1.65x | 1.35x |

Speedup is the arithmetic average of Cedar's per-size medians divided by the
arithmetic average of RVM's per-size medians, not the largest per-size or p99
gap. Each point measures 200 datastores with 500 requests each; all **3.6 million
paired decisions matched**, with zero evaluation errors across the two runs.
**Setup costs are excluded**: policies and data are prepared before timing,
including RVM compilation, loading, and warm-up.

Compared with the paper's benchmark configuration, we updated engine versions,
corrected GDrive permission-generation and translation defects, and optimized
Rego policies to prepare reusable permissions and graph closures before timed
evaluation. The harness uses symmetric one-request warm-up, rotating engine
order, and exact empirical quantiles. The paper's main Rego comparison instead
computes graph reachability during authorization. These are optimized
steady-state measurements on different hardware, not an exact reproduction of
the paper or a direct RVM-versus-OPA comparison.

Measurements used Regorus revision
[`1423851`](https://github.com/microsoft/regorus/commit/1423851f608e2ca809727fa32c54a8d46c297c08)
and Cedar revision
[`062c8fe`](https://github.com/cedar-policy/cedar/commit/062c8fe71016723883b3ae31298720363a1e14c8)
on a virtualized AMD Ryzen 9 8945HX Linux system. They are pinned-revision
results, not measurements of the latest `main`; workloads and machine
conditions affect timings. See the
[reproduction repository](https://github.com/anakrish/cedar-examples/tree/6c68e3ff06d3bfffeecdae3e092f86a1a8bfc520),
[reproduction instructions](https://github.com/anakrish/cedar-examples/blob/6c68e3ff06d3bfffeecdae3e092f86a1a8bfc520/README.md#reproduce),
and [detailed methodology](https://github.com/anakrish/cedar-examples/blob/6c68e3ff06d3bfffeecdae3e092f86a1a8bfc520/oopsla2024-benchmarks/README.md)
for source changes, raw CSV results, setup summaries, and source provenance.

## Contributor Workflow

Regorus uses a small companion CLI under the `xtask` package to keep CI and local development in sync.
The commands mirror our GitHub Actions jobs, making it easy to dry-run CI steps before sending a pull request.

- Run the full release pipeline with `cargo xtask ci-release` and the debug checks with `cargo xtask ci-debug`.
- `cargo xtask test-ffi` runs ordinary FFI tests in parallel and four shared-state-sensitive tests in separate processes. These cover process-wide memory limits and poison-gate concurrency; all tests still run without changing their limits or assertions. Keep the isolation list in `xtask/src/tasks/bindings/ffi.rs` current when adding or renaming shared-state tests.
- Exercise language bindings through focused helpers such as `cargo xtask test-java --release --frozen` or `cargo xtask test-go`.
- Use `cargo xtask test-musl --release --frozen` for the cross-compilation matrix and `cargo xtask test-no-std` for embedded targets.
- Formatting (`cargo xtask fmt`) and linting (`cargo xtask clippy --sarif`) wrap the usual Cargo tooling while matching CI defaults.

The workflows in `.github/workflows` invoke the same commands, so keeping local runs green is usually enough to satisfy the checks enforced on `main`.

## Cedar Authorization and Conformance

Use `languages::cedar::authorization::Authorizer` for Cedar authorization:

```rust,ignore
let policies = languages::cedar::parser::Parser::new(&source)?.parse()?;
let authorizer = languages::cedar::authorization::Authorizer::compile(&policies)?;
let input = languages::cedar::input::from_value(raw_input)?;
let response = authorizer.authorize(&mut vm, input)?;
// response.decision, response.reasons, response.diagnostics
```

For the [Cedar JSON policy format](https://docs.cedarpolicy.com/policies/json-format.html),
`languages::cedar::json::parse_policy(&source)` reads an individual static policy;
`parse_policy_set(&source)` reads the EST policy-set envelope (`templates`,
`staticPolicies`, `templateLinks`) and returns `(String, Policy)` pairs. Pass those
pairs to `Authorizer::compile_with_ids` to retain the JSON map's explicit policy
IDs (annotations are not IDs). Both readers lower directly to the shared Cedar
AST/compiler, without generating Cedar text. Diagnostic spans and serialized
program sources retain the original JSON.

The reader follows the pinned Cedar
[EST policy](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-core/src/est.rs),
[scope](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-core/src/est/scope_constraints.rs),
and [expression](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-core/src/est/expr.rs)
formats for existing supported Cedar constructs: effects, annotations (including
null/valueless annotations), equality/membership/type scopes, conditions, nested
operators, sets/records, entity escapes, and the IP/decimal/datetime/duration
constructors and methods. Bare `{type,id}` **literal values** remain records;
only UID positions or explicit `__entity` escapes create entities.
Templates, template links and slots are explicitly rejected, as are unknown
operators/extensions, duplicate keys (including escaped-key collisions), unknown
fields, missing fields, null values and non-i64 numbers. This is bounded static
JSON support, not all JSON-format features or schema/policy/request validation.
Limits are 16 MiB, 100000 JSON nodes, 64 JSON nesting levels and the global memory
cap, in addition to the compiler/program limits.

Following the [official authorization algorithm](https://docs.cedarpolicy.com/auth/authorization.html)
and the suite's pinned
[`Authorizer`](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-core/src/authorizer.rs),
every policy is evaluated. Policies with expression errors are excluded from the
decision, but their IDs and typed errors (with source spans when available) are
retained. A matching forbid overrides permits. Reasons contain **only matching
forbids** when any match, otherwise matching permits; default-deny reasons are
empty. All error-policy IDs are retained regardless of the final decision.

Text policies receive source-order IDs `policy0`, `policy1`, etc.; annotations do
not override identity. `Authorizer::compile_with_ids` accepts explicit unique IDs.
The bundle uses independently compiled predicates with clean per-policy registers
and builtin caches. Membership caching is authorization-local, so changing input
cannot reuse stale entity-store results. VM instruction/time/memory budgets are
shared across the whole authorization, not renewed per policy. Execution is
synchronous and strict; the VM's ordinary strictness setting is restored afterward.
Only explicitly typed Cedar expression errors and the compiler's missing-value/
boolean guards are recoverable. Resource limits, unresolved builtins, invalid
bytecode, serialization and other internal failures remain fatal errors.

`Authorizer::programs` exposes the predicate programs; serialize **each** through
the normal typed `Program` JSON/binary APIs, then use `Authorizer::from_programs`
to restore the bundle. Policy identity/effect and an authorization contract version
are preserved in existing program metadata, with no wire-layout/version change.
Legacy programs without that contract are rejected by this API, not guessed.
The existing `compile_to_program`/`RegoVM` execution API remains **fail-fast**:
it does not recover errors or silently return Deny. Cedar arithmetic now checks
signed-i64 types and overflow instead of using Rego's arbitrary-precision arithmetic.

Policy scopes support unconstrained forms such as
`permit(principal, action, resource);` and `forbid(principal, action, resource);`,
as well as mixed constrained and unconstrained scope components.

Scope and expression `is` checks compare the complete entity type, including
namespaces (for example, `Ns::User`), without requiring a stored entity record.
Matching namespaced forbids override permits. With the `cedar` feature, runtime
UIDs are `Value::Entity(type, id)`, distinct from every string and ordinary record.
Type and ID are stored separately, including IDs containing `::`.

Native callers supply entity values and an entity-keyed `entities` object.
For JSON/YAML input, call `languages::cedar::input::from_value` before
`RegoVM::set_input`. Use explicit `{"__entity":{"type":"User","id":"alice"}}`
escapes for references in context and attributes. Request UIDs, entity `uid`
fields and parent lists also accept bare `{"type":"User","id":"alice"}` objects,
even without a schema.
The adapter accepts an `entities` array of `{"uid": escape, "attrs": {}, "parents": []}`
records and builds the typed entity store. Legacy flattened string UIDs and
string-keyed entity stores are rejected, not inferred from syntax or store contents.
Generic Rego JSON readers continue treating escape-shaped objects as ordinary records.

Entities may also have an optional `"tags": {"key": value}` metadata map.
Following [Cedar RFC 82](https://github.com/cedar-policy/rfcs/blob/main/text/0082-entity-tags.md)
and the [upstream evaluator](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/evaluator.rs),
`entity.hasTag(string)` checks existence (including false, zero, and empty values);
`entity.getTag(string)` retrieves the value. Keys may be computed strings, including
empty strings and reserved JSON escape names. Missing entities make `hasTag` false;
`getTag` errors for missing entities or tags. Both methods reject non-entity receivers,
non-string keys, and argument counts other than one. Tags are not inherited through
parents and never appear through attribute access or `has`; an ordinary record's
`tags` field is just a field, not entity metadata.
The adapter recursively accepts booleans, signed-i64 integers, strings, sets,
records, explicit entities, and the supported extensions in tag values; malformed
escapes, nulls, floats, and out-of-range integers are rejected.
Tags live only in input metadata, so program serialization formats are unchanged.

Attribute chains resolve entity references through the entity store at every
hop, including mixed record/entity paths and quoted fields. Records use only
their own fields (an `attrs` field is not an implicit wrapper). Missing entities
or attributes produce policy evaluation errors, not false matches.
Extended `has` paths (`resource has account.owner.name`) check each hop lazily:
missing attributes or entities return false, while present non-record/non-entity
intermediates raise type errors. The receiver is evaluated once, and presence
does not depend on the final value's truthiness. Per [Cedar RFC 62](https://github.com/cedar-policy/rfcs/blob/main/text/0062-extended-has.md),
the RHS is dotted unreserved identifiers or one quoted string; quoted/indexed
components cannot be mixed into a path. Quoted/indexed access remains valid on
the LHS, for example `context["contact info"] has address.zip`.
For [schema-based input parsing](https://docs.cedarpolicy.com/auth/entities-syntax.html#schema-based-parsing),
parse the provided schema with `input::Schema::from_cedar_str` or
`input::Schema::from_json_str`, then call `input::from_value_with_schema`.
Entity attributes, tag values (using the entity's declared tag type), and context
(using the request action's declared context) are normalized recursively through
sets, records, namespaces and common-type aliases. A bare `{type,id}` value becomes
an entity **only** at a schema-declared entity position; the same fields under a
record declaration remain a record. UID types must be normalized names and IDs
are preserved verbatim, not parsed as text or inferred from stored entities.
Extension declarations accept explicit `__extn` escapes, bare `{fn,arg}` calls,
or constructor-implicit strings for IP, decimal, datetime and duration.
Explicit escapes still work without a schema.

This is a bounded schema **projection for normalization**, following upstream
[`ValueParser`](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/entities/json/value.rs),
not a schema validator. Unknown normalization types, cyclic/deep common types,
malformed UID/extension encodings, and unsupported schema syntax return errors;
there is no schema-present fallback to shape-based guessing or schema-free parsing.
Definitions include annotations, enums, parent declarations and action contexts;
schema linking (`external`) is unsupported. Declaration/ancestry consistency,
enum membership, required/extra fields, primitive/nominal type conformance and
principal/resource/action applicability are not validated. Extra input fields
retain explicit-escape parsing, never guessed implicit types. The upstream runner
loads each manifest's provided schema; `shouldValidate`/`validateRequest` assertions
are compared separately by the runner, using the production validators described
below; normalization itself does not establish either kind of validity.

Expression `in` accepts an entity or a set of entities, including literal sets
and sets read from context or entity attributes. Membership is reflexive and
transitive through entity parents, not just element equality; order and repeated
targets do not affect it. Invalid operands still raise runtime errors, including
invalid set elements after a matching target.

Set `.contains(value)`, `.containsAll(set)` (subset), and `.containsAny(set)`
(nonempty intersection) use element equality, never entity hierarchy membership.
Literal/context arrays and native runtime sets compare without regard to order
or duplicates, recursively including sets inside records. `.isEmpty()` accepts
only a set and tests whether it has no elements. Every set contains all of the
empty set and no set contains any of it. Both operands are evaluated and
validated completely, including for empty sets and after a match. Invalid receivers,
arity, missing values, and invalid nested values remain errors, including in
forbids. Other member methods remain unsupported. Equality and these set methods
distinguish an entity from a string with identical `type::id` text, and from an
ordinary `{type,id}` record. General set equality outside these methods is unchanged.

Record literals support empty and nested records, identifier or escaped-string
keys, arbitrary expression values, and an optional trailing comma. They compose
with field/index access, sets, and conditional branches. Duplicate decoded keys,
reserved unquoted keys, and computed keys are rejected. Records remain ordinary
records even when their fields resemble an entity or input-adapter escape.
Every field value is evaluated; an error in an unused field is still an error.

Function and member-call argument lists and literal sets accept an optional
trailing comma, including nested calls inside records and conditional branches.
Call parsing preserves argument boundaries and source spans. The compiler
explicitly whitelists Cedar constructors and methods; Rego builtins are not
available as Cedar functions.

The IP extension supports `ip(string)`, `isIpv4()`, `isIpv6()`, `isLoopback()`,
`isMulticast()`, and `isInRange(ip, ...)` with the
[pinned Cedar semantics](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-core/src/extensions/ipaddr.rs).
IP identity retains the address's host bits and prefix; range inclusion and
classification apply to the entire CIDR range. IPv4 and IPv6 remain distinct.
The variadic range form (one or more parents, any containing range matches)
follows [current Cedar](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/extensions/ipaddr.rs)
and the generated corpus; the suite's pinned Cedar submodule predates this API.
Every parent is evaluated and type-checked, including after a match.
IP call arity is checked at runtime, so skipped branches and out-of-scope
policies do not fail on calls that are never evaluated.
Mixed dotted IPv6 syntax, leading-zero prefixes, invalid addresses and invalid
receiver types are errors. Typed IP values never alias strings, entities, or
ordinary records, including inside sets and records.
The decimal extension supports `decimal(string)` and `lessThan(decimal)`,
`lessThanOrEqual(decimal)`, `greaterThan(decimal)`, and `greaterThanOrEqual(decimal)`.
Following [current Cedar](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/extensions/decimal.rs),
values are exact signed 64-bit integers scaled by 10,000, in the range
`-922337203685477.5808` to `922337203685477.5807`. Input requires digits on
both sides of `.`, an optional leading `-`, and 1–4 fractional digits.
Leading zeros are accepted; a leading `+`, exponent, whitespace, overflow,
and excess precision (even trailing zeros) are errors. Negative subunit values
retain their sign, correcting a bug in the suite's old Cedar submodule.
Canonical decimal text has four fractional digits; equivalent text produces
equal typed values. Neither numbers nor strings are coerced. Decimals are
distinct from IPs, entities, strings, numbers, and records, including recursively
inside records and sets. Cedar set equality ignores order and duplicates.
Ordering operators accept integers and matching datetime/duration types;
decimals use their comparison methods.
Evaluated constructor, receiver, argument, and arity errors propagate in both
strict and non-strict modes, including in forbids.

The datetime/duration pair follows
[Cedar's time extension](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/extensions/datetime.rs).
`datetime(string)` accepts `YYYY-MM-DD` (including year zero) or that date
followed by `THH:MM:SS`, optional exactly-three-digit `.SSS`, and mandatory
`Z` or `±hhmm`. Calendar dates are validated; leap seconds are rejected.
Offsets have hours below 24 and minutes below 60 and normalize to UTC.
`duration(string)` accepts optional `-` and integer `d`, `h`, `m`, `s`, `ms`
components in that order, at most once each. Both values use exact signed-i64
milliseconds, without floating-point rounding. Datetime methods are
`offset(duration)`, `durationSince(datetime)`, `toDate()`, and `toTime()`;
duration methods are `toMilliseconds()`, `toSeconds()`, `toMinutes()`,
`toHours()`, and `toDays()`. Unit conversions truncate toward zero; `toDate()`
floors to UTC midnight, and `toTime()` is nonnegative time since that midnight.
Checked arithmetic errors propagate, including midnight underflow.
Offsets can produce instants outside the constructor's four-digit year range.
Time values support equality and ordering but not arithmetic operators;
time arithmetic uses the official methods. Each extension remains a distinct
scalar type, including in nested records and sets.

The input adapter recognizes explicit `{"__extn":{"fn":"ip","arg":"::1"}}`
and `{"__extn":{"fn":"decimal","arg":"1.0"}}` escapes recursively in context
and entity attributes, as well as `datetime` and `duration` string arguments
in the same envelope. Other extension types remain explicitly unsupported;
malformed escapes and extra fields are rejected.
Ordinary `{fn,arg}` records remain records.

Already-parsed `if ... then ... else ...` expressions evaluate the guard once
and only the selected branch, preserving arbitrary branch values and runtime
errors. Guards and evaluated boolean operands must be booleans, even in non-strict
builtin mode. `&&` and `||` short-circuit left to right. Policy scope checks run
in principal/action/resource order, followed by successive `when` and negated
`unless` conditions; a false check skips the rest of that policy. Out-of-scope
permits and forbids do not evaluate their conditions. Evaluated errors propagate
in ordinary VM execution; only the structured authorization API skips an errored
policy and records its diagnostic.

Cedar compilation reuses dead temporary registers within the existing RVM
register window. Expression results, outer operands, evaluated collection/call
arguments, dominating request/entity-store loads, and boolean-check scratch
remain protected until their consumers finish. Conditional arms share temporary
slots only after restoring branch-safe input caches; policy results accumulate
into separate permit/forbid booleans. Register-window metadata records peak use,
not total allocations. Frames whose simultaneously live values exceed the window
still report register overflow; the compiler does not spill or truncate operands.

Cedar programs preserve typed values (including nested literals and metadata)
through JSON `value_encoding: "typed-v4"` and binary version 11 serialization.
Old Cedar JSON without this encoding must be recompiled; binary versions 1–10
return `Partial` for recompilation.
Generic `Value` JSON output rejects entity and extension values rather than silently converting
them to strings or records; use the typed program serialization APIs for programs.

Cedar strings use Rust-style escapes (`\0`, `\t`, `\r`, `\n`, `\"`, `\'`,
`\\`, ASCII `\xNN`, and Unicode scalar `\u{...}`), not Rego's JSON escapes.
These are decoded in literals, annotations, entity IDs, and quoted attributes;
`like` patterns additionally support a literal `\*`. Rego string handling is unchanged.

Cedar accepts long source lines without Rego's default 1024-column lexer limit.
Lexer spans retain UTF-8 byte offsets and one-based byte columns (with inter-token
tabs counting as four columns); program source maps and JSON/binary serialization
retain their existing layout. Checked cursor arithmetic, source size/line limits,
memory limits, and expression nesting limits still apply.

The Cedar test driver uses the official
[Cedar integration tests](https://github.com/cedar-policy/cedar-integration-tests),
pinned to revision `aff4b8b99acb71aa5b288fa236295cccbb40d541`. It downloads the
Apache-2.0-licensed upstream corpus into `target`, including the generated tests;
no upstream test files are vendored. Git and `tar` must be available.

Run the checked-in passing baseline (also run by `cargo xtask ci-debug` and
`cargo xtask ci-release`):

```text
cargo test --test cedar --features cedar -- --passing
```

Audit all handwritten and generated cases, including known failures:

```text
cargo test --test cedar --features cedar
```

The audit returns a nonzero exit status for any failed or unsupported requests,
static policy validation mismatches, or validator failures/unchecked manifests.
It writes detailed results to `target/cedar/report.json` and the completely
passing manifests to `target/cedar.passing`. Review changes before copying that
list to `tests/cedar.passing`; do not shrink the baseline to hide regressions.
Baseline runs write `target/cedar/baseline-report.json`, preserving the full audit.
Use `--handwritten-only` to exclude generated tests, positional manifest names or
directory prefixes to select cases, or `--test-suite-path` for a local corpus root
containing `tests` and/or extracted `corpus-tests` directories.

This is **authorization coverage, not full Cedar compliance**. Every supported
request compares its decision, exact determining-policy ID set and exact
error-policy ID set (including empty expectations), before and after typed JSON
and binary program serialization. Diagnostic message/kind/span equality is not an
upstream comparison. Present `validateRequest` flags are explicitly compared
against the production `input::Schema::validate_request` API; missing flags are
counted as unchecked, not inferred successes. Request validity is independent of
policy validity. Reports separate checked/unchecked counts, mismatches,
normalization/unsupported cases and validator failures.
`shouldValidate` is compared once per manifest against production strict static
validation, separately from all request counts. Expected-invalid policy sets
still compile and authorize every request; static validation never gates
authorization. Full entity-store conformance remains unchecked.
The pinned upstream driver uses this flag to enable schema checks; all 43,880
present flags in this corpus are `true`. Explicit `false` expectations are covered
by local negative regressions, not by upstream negative request fixtures.
Static JSON-format policies use the production EST reader and the same exact
authorization comparisons. Templates/links/slots and inputs requiring unsupported
encodings or unspecified identifiers remain outside the supported scope.

`languages::cedar::input::Schema` reads human or JSON schemas and links common
aliases, namespaces, entity references and action declarations. After
`input::from_value_with_schema`, call `schema.validate_request(&input)` explicitly:
`Ok(result)` contains structured semantic errors with location segments and
`result.is_valid()`; `Err` is a normalization-contract/resource/schema failure,
never a negative validation result. The normalizer itself is not a validator.
Concrete UIDs must have declared types; the action must be declared and its own
principal/resource applicability is exact, not inherited through entity or action
ancestry. Empty applicability lists permit no concrete types. Context checks
include required/optional and extra fields, primitives, nominal entity/extension
types, nested records and sets (including empty sets). Typed entities/extensions
are not guessed from strings or records by the validator.

These are the pinned Cedar
[`Request::new` schema checks](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-policy-validator/src/coreschema.rs).
UIDs need not exist in the entity store. Enum ID membership, entity attributes,
tags and actual entity ancestry are separate entity-store conformance checks, not
checks made by that upstream request API. Missing UIDs are invalid concrete
requests, not partial-evaluation unknowns. Schema aliases/names are checked;
unknown clauses, cyclic aliases/action hierarchies, `external` declarations,
open records and action attributes are rejected explicitly.
This bounded schema support is not a claim of full schema conformance.

For static policies, call `schema.validate_policy(policy_id, &policy)` on the
shared Cedar AST (from either text or JSON). `Ok(result).is_valid()` derives from
structured errors containing the policy ID, source span and type issue.
`Err` denotes a resource/schema-invariant failure or unsupported template, never
semantic invalidity. The checker uses only linked schema metadata, not request
values, expected flags, execution results, or the entity store. Strict typing
covers nominal entities and enum IDs, action applicability/context alternatives,
primitive/record/set/extension signatures, required/optional attributes, strict
record-width and set-element joins, boolean conditions, hierarchy membership,
equality, tags, and `has`/`is` guards. Successful `has`/`hasTag` capabilities flow
through true edges of `if`/`&&`/`||`; false edges do not invent facts.
Singleton boolean types prune unreachable branches. Syntactically negative
integer literals are canonicalized in the text AST, without folding arbitrary
arithmetic. Recursive entity shapes stay nominal; schema alias/depth limits,
memory checks and a one-million-step per-policy analysis budget bound work.
Diagnostics are bounded and non-exhaustive; warnings and diagnostic text are
not upstream equality comparisons.

The pinned [driver defaults to strict validation](https://github.com/cedar-policy/cedar/blob/bcb8bd93a292b59ae8f1dcf53b9b4176a2d3405d/cedar-testing/src/integration_testing.rs).
As with the existing time/IP runtime support, the generated corpus includes
newer language features than that old Cedar submodule. The checker therefore
uses the official
[current strict type rules](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/validator/typecheck.rs)
and [reference/enum checks](https://github.com/cedar-policy/cedar/blob/315b192a446f628b80700d3761ee6e64cf153ee5/cedar-policy-core/src/validator/rbac.rs):
literal equality singleton types, extended `has`, datetime/duration, variadic
`isInRange`, and impossible scope applicability as a **warning**, not rejection.
There is one fixed strict mode, never a mode selected from fixture expectations.
Permissive/partial validation, templates/links/slots, action attributes and open
schema records are outside this bounded implementation.

## OPA Conformance

Regorus is tested against [OPA v1.2.0](https://github.com/open-policy-agent/opa/releases/tag/v1.2.0)
using a [test driver](https://github.com/microsoft/regorus/blob/main/tests/opa.rs) that loads and runs the OPA testsuite using Regorus, and verifies that expected outputs are produced.

The test driver can be invoked by running:

```bash
$ cargo test -r --test opa --features opa-testutil,serde_json/arbitrary_precision
```

Regorus passes the non-builtin specific tests except for intentional compatibility
rejections of direct negated unification (`not x = value`). Regorus rejects both
direct negated `=` and `:=`; use `not x == value` for negated equality.
See the [grammar restriction](docs/grammar.md). The test driver checks these
expected rejections and reports them separately from conformance passes.
See [passing tests suites](https://github.com/microsoft/regorus/blob/main/tests/opa.passing).

The following test suites don't pass fully due to missing builtins:
- `globsmatch`
- `graphql`
- `invalidkeyerror`
- `jwtbuiltins`
- `jwtdecodeverify`
- `jwtencodesign`
- `jwtencodesignheadererrors`
- `jwtencodesignpayloaderrors`
- `jwtencodesignraw`
- `jwtverifyhs256`
- `jwtverifyhs384`
- `jwtverifyhs512`
- `jwtverifyrsa`
- `netcidrcontainsmatches`
- `netcidrintersects`
- `netcidrmerge`
- `netcidroverlap`
- `netlookupipaddr`
- `providers-aws`
- `regometadatachain`
- `regometadatarule`
- `regoparsemodule`
- `rendertemplate`

They are captured in the following [github issues](https://github.com/microsoft/regorus/issues?q=is%3Aopen+is%3Aissue+label%3Alib).

Cryptographic builtins are not supported by design. Users that need cryptographic builtins are encouraged to use [extensions](https://docs.rs/regorus/latest/regorus/struct.Engine.html#method.add_extension).

### Grammar

The grammar used by Regorus to parse Rego policies is described in [grammar.md](https://github.com/microsoft/regorus/blob/main/docs/grammar.md)
in both [W3C EBNF](https://www.w3.org/Notation.html) and [RailRoad Diagram](https://en.wikipedia.org/wiki/Syntax_diagram) formats.


## Contributing

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit <https://cla.opensource.microsoft.com>.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft
trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/en-us/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
