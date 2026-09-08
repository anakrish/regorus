# CEL Language Support for RVM — Deep-Dive & Implementation Plan

Status: planning. Target: add Common Expression Language (CEL) support to the
Regorus RVM, following the architectural precedents set by the three existing
language frontends:

1. **rego → RVM compiler** (`src/languages/rego/compiler`) — full-featured
   bytecode compiler (rules, guards, comprehensions, loops, function rules).
2. **azure policy → RVM** (`src/languages/azure_policy/compiler`) — single-
   expression language compiled to a flat instruction stream with a `main`
   entry point.
3. **azure rbac** (`src/languages/azure_rbac`) — today a *dynamic interpreter*
   (not RVM); its feature-gated lexer tokens (`AzureRbacTokenKind`) are the
   precedent for adding language-specific lexing.

---

## Part I — CEL Language Deep-Dive

Source of truth: `cel-expr/cel-spec` (`doc/langdef.md`, current master) plus
conformance testdata (`tests/simple/testdata/*.textproto`). Reference
implementations: cel-go, cel-java, cel-rust.

### 1.1 Grammar & precedence

```
Expr           = ConditionalOr ["?" ConditionalOr ":" Expr] ;
ConditionalOr  = [ConditionalOr "||"] ConditionalAnd ;
ConditionalAnd = [ConditionalAnd "&&"] Relation ;
Relation       = [Relation Relop] Addition ;
Relop          = "<" | "<=" | ">=" | ">" | "==" | "!=" | "in" ;
Addition       = [Addition ("+" | "-")] Multiplication ;
Multiplication = [Multiplication ("*" | "/" | "%")] Unary ;
Unary          = Member | "!" {"!"} Member | "-" {"-"} Member ;
Member         = Primary
               | Member "." SELECTOR ["(" [ExprList] ")"]
               | Member "[" Expr "]" ;
Primary        = ["."] IDENT ["(" [ExprList] ")"]
               | "(" Expr ")"
               | "[" [ExprList] [","] "]"
               | "{" [MapInits] [","] "}"
               | ["."] SELECTOR { "." SELECTOR } "{" [FieldInits] [","] "}"
               | LITERAL ;
```

| Precedence | Operator                     | Associativity   |
|------------|------------------------------|-----------------|
| 1          | `()`, `.`, `[]`, `{}`        | left-to-right   |
| 2          | unary `-`, `!`               | right-to-left   |
| 3          | `*` `/` `%`                  | left-to-right   |
| 4          | `+` `-`                      | left-to-right   |
| 5          | `== != < > <= >=` `in`       | left-to-right   |
| 6          | `&&`                         | left-to-right   |
| 7          | `||`                         | left-to-right   |
| 8          | `?:`                         | right-to-left   |

Spec-mandated minimums: 32 `||`/`&&` terms, 32 call args, 32-element
list/map literals, 24 nested ternaries, 24 same-precedence arithmetic terms,
24 chained relations; 12 recursive repetitions (nested calls/selections/
indexings/literals). Practical RVM ceilings: u16 PC (65535 instructions),
u16 literal table, u8 registers (256, per-rule windows), 8 builtin args/call.

**Lexis**:
- `IDENT ::= [_a-zA-Z][_a-zA-Z0-9]*` minus keywords.
- `INT_LIT ::= -? DIGIT+ | -? 0x HEXDIGIT+`; `UINT_LIT ::= INT_LIT [uU]`;
  `FLOAT_LIT ::= -? DIGIT* . DIGIT+ EXP? | -? DIGIT+ EXP`; `_` digit
  separators allowed.
- **Negatives are unary negation**: `-42` may lex as one token (rego lexer
  already does) but is semantically `unary(-)(42)` — so `-1u` is
  `no_such_overload` and `-(42u)` is an overflow error.
- Strings: single/double-quoted; triple-quoted (`"""`/`'''`, multi-line);
  optional `r`/`R` raw prefix; optional `b`/`B` bytes prefix. Escapes:
  `\a \b \f \n \r \t \v \\ \? \" \' \` \xHH \uHHHH \UHHHHHHHH \ooo`
  (octal 000–377). Bytes literals: `\x`/octal = octets; strings: code points.
  Invalid escape / surrogate = parse error.
- Keywords: `false in null true`. Reserved identifiers: `as break const
  continue else for function if import let loop package namespace return var
  void while` (allowed as receiver-method names).
- Comments: `//` line comments.

### 1.2 Values & types

| CEL type         | Meaning                                                      |
|------------------|--------------------------------------------------------------|
| `int`            | 64-bit signed integer                                        |
| `uint`           | 64-bit unsigned (`7` and `7u` are different values)          |
| `double`         | IEEE-754; `NaN == NaN` → `false`                             |
| `bool`           | `true` / `false`                                             |
| `string`         | Unicode code points; lexicographic; no normalization         |
| `bytes`          | Raw octets                                                   |
| `list`           | Ordered; runtime may be heterogeneous                        |
| `map`            | Keys restricted to `int`/`uint`/`bool`/`string`              |
| `null_type`      | `null`; own type; not interchangeable                        |
| `type`           | Type values are values: `type(1) == int`                     |
| `timestamp`/`duration` | Abstract; only via functions (RFC 3339 / `1h34us`)     |

- **No implicit numeric arithmetic conversion**: `1 + 1u` →
  `no_such_overload`; write `int(1u) + 1`. Cross-numeric *equality/ordering*
  is allowed at runtime.
- Dynamic values (JSON `Struct`/`Value`/`Any`) expand dynamically; `dyn` is a
  type-checker-only no-op.

### 1.3 Evaluation model & errors

- Expression → **value or error**. No undefined, no error values, no catch.
- **Errors terminate evaluation** except inside `&&`, `||`, `all`, `exists`
  (error-absorbing contexts).
- Sub-expression order unspecified (pure language).
- Runtime error categories (adopt reference-impl names):
  `no_matching_overload`, `no_such_field`, `no_such_key`, `out_of_range`,
  `type_mismatch`, `int_overflow`, `uint_overflow`, `double_overflow`,
  `divide_by_zero`, `modulus_by_zero`, `invalid_conversion`,
  `invalid_operation`. Conformance messages: `"divide by zero"`,
  `"modulus by zero"`.

### 1.4 Operators — exact semantics

**Equality** — runtime uses *heterogeneous* equality.
- Numeric types compare on one continuous number line:
  `1 == 1.0 == 1u` → `true` (JSON-friendliness: `{1:'hello'}[json.number]`,
  `json.number in [1,2,3]` work). `NaN == NaN` → `false`.
- `list`: same length + element-wise; `map`: same key set + per-key.
- Others: same runtime type + structural. `!=` = negation of `==`.

**Ordering**: `int uint double string bytes bool timestamp duration`;
cross-numeric at runtime (number line). No ordering on null/list/map.

**Arithmetic** (same-type only): `+ - * / %` on int/uint/double; unary `-`
on int and double only (never uint).
- Integer division **truncates toward zero**: `-20/2 = -10`;
  `(-9223372036854775808)/-1` → `int_overflow`.
- Remainder **sign of dividend** (Go-style): `43 % -5 = 3`, `-42 % -5 = -2`,
  `-3 % 5 = -3`.
- `+ - *` overflow (int/uint) → error (`0u - 1u` → error).
- `/0`, `%0` → error. `double` ops: IEEE, no overflow errors.
- Concatenation: `string+string`, `bytes+bytes`, `list+list`.
- Time: `Timestamp ± Duration → Timestamp`, `Timestamp − Timestamp →
  Duration`, `Duration − Duration → Duration`; out-of-range → error.

**Logical**:
- `!bool → bool`; `!error → error`; `!` on non-bool → error.
- `&&`/`||` — **error-absorbing, commutative**: `true&&false→false`,
  `error&&false→false`, `error&&true→error`, `error||true→true`,
  `error||false→error`. If either operand uniquely determines the result
  (`false` for `&&`, `true` for `||`), the other's error is ignored.
  McCarthy short-circuit is spelled `e1 ? e2 : false` / `e1 ? true : e2`.
- **Ternary `c ? a : b`**: `c` must be `bool`; only the taken branch
  evaluates: `false ? error : 42 → 42`.

**`in`**: `A in list(A)` (uses `==` → `1.0 in [1,2]` true);
`A in map(A,B)` (key membership); `string in string` (substring).

**Field selection `e.f`**: map → `e['f']` → error if absent; message →
declared field or error; else error. Presence via `has(e.f)` / `has(e[k])`.

### 1.5 Macros (desugared at parse time)

| Macro                 | Semantics |
|-----------------------|-----------|
| `has(e.f)`, `has(e[k])` | field/key presence → `bool` |
| `e.all(x, p)`        | list elements or map keys; `&&`-combination, error-absorbing; empty → `true` |
| `e.exists(x, p)`     | `||`-combination, error-absorbing; empty → `false` |
| `e.exists_one(x, p)` | exactly one true → `true`; predicate **errors propagate** (no absorption) |
| `e.map(x, t)`        | transform → `list`; errors propagate |
| `e.map(x, p, t)`     | filter-then-transform |
| `e.filter(x, p)`     | list → filtered list; map → key list; errors propagate |

Comprehensions: `[x in c : p | t]` (list, order-preserving), multi-binding
`[x in a, y in b : p | t]`, map comprehensions `{k: v | p}` (optional
conformance target).

### 1.6 Standard environment (builtins to implement)

- **Operators**: `_+_ _-_ _*_ _/_ _%_ _!_ _==_ _!=_ _<_ _<=_ _> _>=_ _in_`
  with the overloads of 1.4.
- **Types/conversions**: `int uint double string bool bytes type
  timestamp duration dyn`. `int(double)`/`uint(double)` round **toward
  zero**, error out-of-range; string→number errors on bad input.
  `string(uint(123))` → `"123"` (match cel-go; the spec's `"123u"` example is
  a doc artifact).
- **Predicates**: `is_ip_address is_ipv4_address is_ipv6_address is_email
  is_list is_map is_string is_bytes is_null is_timestamp is_duration`.
- **Strings**: `size` (**code points**), `contains startsWith endsWith match
  replace replaceAll split trim trimPrefix trimSuffix lower upper lowerAscii
  upperAscii urlEncode urlDecode`.
- **Bytes**: `size` (octets), `contains startsWith endsWith match replace
  replaceAll split trim lower upper`.
- **Lists**: `size append isEmpty get subList +`.
- **Maps**: `size isEmpty get values +` (merge).
- **Math** (cel-go std): `abs ceil floor round log exp max min pow`.
- **Date/Time**: `parseDuration parseTimestamp now()`, timestamp getters
  (`getFullYear getMonth getDate getDayOfMonth getDayOfWeek getDayOfYear
  getHours getMinutes getSeconds getMilliseconds`, optional timezone-string
  overload; TZ = `UTC`, `±HH:MM`, or long names), duration getters
  (`getHours getMinutes getSeconds getMilliseconds getNanos` — totals).
  Duration strings: `ns us ms s m h` suffixes, compound (`1h34us`),
  negative, fractional; no day/week. Timestamps: RFC 3339.

### 1.7 Scope limits (what CEL is NOT)

- No protobuf message literals/field types in v1 (maps + JSON only; message
  support = future phase, needs a descriptor environment).
- No user-defined functions, imports, recursion, assignment, string
  interpolation, bitwise ops.
- No set values (regorus `Set` exists → set comprehensions cheap later;
  optional conformance target).

---

## Part II — RVM Deep-Dive (this repo, v0.12.0)

### 2.1 Program structure (`src/rvm/program/`)

`Program` (`core.rs`):
- `instructions: Vec<Instruction>` — flat bytecode; PC & jump targets u16
  (`MAX_INSTRUCTIONS = 65535`).
- `literals: Vec<Value>` — deduped literal table, u16 indices.
- `instruction_data: InstructionData` (`instructions/params.rs`) — side
  tables: `loop_params`, `builtin_call_params {dest, builtin_index, num_args,
  args:[u8;8]}`, `function_call_params`, `object_create_params`,
  `array_create_params`, `set_create_params`,
  `virtual_data_document_lookup_params`, `chained_index_params`,
  `comprehension_begin_params`. Instructions carry a u16 index.
- `builtin_info_table: Vec<BuiltinInfo{name, num_args}>` +
  `resolved_builtins` (re-resolved from global `BUILTINS` by name on load).
- `entry_points: IndexMap<String, usize>` — **name → PC**;
  `main_entry_point: u32`.
- `rule_infos: Vec<RuleInfo>` — `definitions: Rc<Vec<Vec<u32>>>`
  (definition → body entry-point PCs), `rule_type`, `function_info`,
  `result_reg`, `num_registers` (register window), `destructuring_blocks`,
  `else_bodies`, `early_exit_on_first_success`.
- `sources`, `instruction_spans: Vec<Option<SpanInfo>>`, `metadata`
  (`language`, `annotations`), `has_host_await`, `needs_recompilation`,
  `rego_v0`.
- Serialization: postcard + JSON sidecar, `SERIALIZATION_VERSION`, magic
  `REGO`. New instruction variants / program fields = compatibility event.

### 2.2 Instruction set (`src/rvm/instructions/mod.rs`)

6-byte fixed-size enum (locked by `instruction_size` test; u16-payload
variants keep 6 bytes).

| Group | Instructions |
|---|---|
| Load | `Load{literal_idx}`, `LoadTrue/False/Null/Bool`, `LoadData`, `LoadInput`, `LoadContext`, `LoadMetadata`, `Move` |
| Arithmetic | `Add Sub Mul Div Mod` |
| Comparison | `Eq Ne Lt Le Gt Ge` |
| Logic | `And Or Not` |
| Builtins | `BuiltinCall{params_index}` |
| Rules | `FunctionCall{params_index}`, `CallRule`, `RuleInit`, `RuleReturn`, `DestructuringSuccess`, `Halt`, `Return{value}` |
| Paths | `Index`, `IndexLiteral`, `ChainedIndex` (lenient; miss → Undefined), `VirtualDataDocumentLookup` |
| Collections | `ObjectSet`, `ObjectCreate` (**Undefined if any field reg Undefined**), `ArrayNew/ArrayPush/ArrayPushDefined/ArrayCreate`, `SetNew/SetAdd/SetCreate` (Create: **Undefined if any element Undefined**), `Contains`, `Count` |
| Guards/flow | `Guard{register, mode: Not/Condition/NotUndefined}`, `AssertEq`, `ReturnUndefinedIfNotTrue`, `CoalesceUndefinedToNull` |
| Loops | `LoopStart{params}` + `LoopNext{body_start, loop_end}`; `LoopMode::{Any, Every, ForEach}` (early-exit; non-collection: `Every`→true else false; empty: `Any`→false, `Every`→true) |
| Comprehensions | `ComprehensionBegin{params}` + `ComprehensionYield{value, key?}` + `ComprehensionEnd`; modes `Set/Array/Object`; iterate arrays/objects/sets; body Guard-failure skips yield |
| Azure Policy | `PolicyCondition{op: PolicyOp}` (21 ops), `LogicalBlockStart/AllOfNext/AnyOfNext/LogicalBlockEnd` |
| Async | `HostAwait{dest, arg, id}` (suspendable mode) |

### 2.3 Execution model (`src/rvm/vm/`)

- **Registers**: u8 (≤256), per-rule *windows*: function-rule bodies get a
  fresh window sized by `RuleInfo.num_registers`; reg 0 = Undefined
  placeholder; args occupy first retained slots; `result_reg` = result.
- **Entry points = PCs**: `execute_entry_point_by_name`
  (`vm/execution.rs:85`) resets state, runs `jump_to(pc)` until
  `Return{value}` or end (then register 0).
- **Undefined propagation is the workhorse**: arithmetic/comparison/logic
  set dest = Undefined when any operand is Undefined; builtins are
  auto-skipped when any arg is Undefined (`vm/functions.rs`);
  `ObjectCreate`/`ArrayCreate`/`SetCreate` yield Undefined when any input is
  Undefined; `Index`/`ChainedIndex` are *lenient* (miss → Undefined).
- **Builtin error model** (`vm/functions.rs`): builtin called with
  `strict_builtin_errors`. `strict=false`: non-limit `Err` → result
  `Undefined` (limit errors always propagate). `strict=true`: `Err` →
  `VmError` (abort). **Exact hook the CEL error model needs.**
- **Rule bodies** (`vm/rules.rs:51`): iterates definitions × body entry
  points; non-fatal errors **fail the body** (next entry point → next
  definition); fatal (limit) errors propagate. First successful `Return`
  wins; no success → `Undefined`.
- **Guards** (`vm/dispatch.rs`): `Condition` passes only for `Bool(true)`
  (Undefined fails, *other values pass*); `Not` passes for non-true;
  `NotUndefined` passes for defined. Guard failure outside any
  loop/comprehension/rule frame → `VmError::AssertionFailed` — guards only
  express control flow *inside* rule bodies/loops/comprehensions.
- **Limits/budgets**: instruction count, wall time, memory limit +
  per-execution budgets, regex size — all `VmError`; per-instruction
  `memory_check`.
- **VM error surface**: `VmError` (`vm/errors.rs`), thiserror, pc-annotated;
  `From<anyhow::Error>` preserves `LimitError`.

### 2.4 Value & Number (`src/value/mod.rs`, `src/number.rs`)

- `Value = Null | Bool | Number | String(Rc<str>) | Array(Rc<Array>) |
  Set(Rc<Set>) | Object(Rc<Object>) | Undefined`. Rc-shared, cheap clone;
  derived `PartialEq/Ord` — **not** CEL equality (compiler must not use bare
  `Eq`/`Lt` instructions for CEL operators).
- `Object` keys are **any `Value`** — compatible with CEL map keys
  (int/uint/bool/string); lenient indexing for free
  (`value/mod.rs:~1642` → Undefined on miss / non-collection).
- `Number = UInt(u64) | Int(i64) | Float(f64) | BigInt(Rc<BigInt>)` with
  arbitrary-precision ops, `as_i64/as_u64/as_f64`, bitwise, floor/ceil/
  round, Verus-verified. **No 64-bit overflow checking** — main numeric gap.

### 2.5 Lexer & parser

- `Lexer` (`src/lexer.rs`): char scanner over `Source` (Rc path+contents,
  line/col, `max_col`, memory checks). `Token(TokenKind, Span)`;
  `TokenKind::{Symbol, String, RawString, Number, Ident, Eof,
  AzureRbac(AzureRbacTokenKind)}` (last feature-gated: `@`, `&&`, `||`).
- Already lexes: `{}[]()+-*/%,;.`; `< <= > >= == !=` multi-char; `&&`/`||`
  as **RBAC** tokens (feature `azure-rbac`); strings `"`, `` ` `` raw,
  feature-gated `'`; numbers via `serde_json` (decimal/fraction/exponent —
  **no** hex/binary/underscore/`u`-suffix); standalone `!` only via
  `unknown_char_is_symbol(true)`.
- Config flags: `set_unknown_char_is_symbol`, `set_allow_slash_star_escape`,
  `set_comment_starts_with_double_slash`, `set_double_colon_token`,
  `set_max_col`, RBAC flags. Reuse pattern demonstrated by the azure-policy
  sub-expr parser (`languages/azure_policy/expr.rs`): `Lexer::new` +
  `set_unknown_char_is_symbol(true)` + `set_max_col(65536)` + recursive
  descent.
- Rego AST/parser: `src/ast.rs`, `src/parser.rs`. Precedent ASTs:
  `languages/azure_policy/ast/`, `languages/azure_rbac/ast/`.

### 2.6 Builtins infrastructure

- `BuiltinFcn = (fn(&Span, &[Ref<Expr>], &[Value], bool) -> Result<Value>,
  u8)` — fn pointer + arity in global `lazy_static` `BUILTINS`
  (`Map<&'static str, (fn, u8)>`), per-module `register()` fns,
  feature-gated.
- Reusable surface: `strings.rs` (contains/endswith/startswith/replace/
  split/trim*/lower/upper/substring/…), `regex.rs` (RE2-ish `regex` crate),
  `numbers.rs` (abs/ceil/floor/round/min/max/pow/log/exp),
  `conversions.rs`, `time.rs` (chrono: rfc3339, duration parse, clock,
  diff), `net.rs`/ipnet (IP parsing), `arrays/sets/objects.rs`,
  `encoding.rs`, `types.rs`. **Almost every CEL builtin has a regorus
  twin** — work is wrapping with CEL type/number/error semantics.
- CEL builtins go under a distinct `cel.` name namespace, registered only
  under the new `cel` feature.

### 2.7 The three precedent compilers

**rego → RVM** (`languages/rego/compiler/`, ~4.4k LOC): the full playbook —
`Compiler { program, Scope{bound_vars, unbound_vars}, register allocation,
rule_index_map, rule_definitions, else_bodies, entry_points }`; expressions
emit builtin/arith/collection instructions with `Guard`-asserted conditions;
comprehensions/loops via `ComprehensionBegin`/`LoopStart` param tables;
function rules via `RuleInfo::new_function` + `FunctionCall`; `finish()`
assembles `rule_infos`, spans, entry points, `initialize_resolved_builtins`,
`validate_limits`.

**azure policy → RVM** (`languages/azure_policy/compiler/`): the single-
expression playbook — `Compiler` holds `Program`, `register_counter`/
`register_high_water` (u8 alloc, exhaustion error), `span_info()` (source
dedup + `SpanInfo::from_lexer_span`), `emit()`, `add_literal_u16`/
`load_literal`, `get_or_add_builtin_index` (deduped `name/num_args` →
`BuiltinInfo`), `emit_builtin_call` (8-arg cap), cached `load_input`/
`load_context`, `current_pc`/`patch_end_pc`; `compile()` emits one flat
stream ending in `Return`, sets `entry_points["main"] = 0`,
`dispatch_window_size`, calls `initialize_resolved_builtins()` +
`validate_limits()`, records metadata annotations. Test harness
(`tests/azure_policy/mod.rs`): YAML-driven cases;
`RegoVM::new()` → `load_program(Arc<Program>)` → `set_input`/`set_context` →
`execute_entry_point_by_name("main")` → assert.

**azure rbac** (`languages/azure_rbac/`): `ConditionExpression` (ABAC
conditions, `ForAnyOf/ForAll` array operators, `@Request.x` attribute refs,
datetime/time literals) → `ConditionExpr` AST → **tree-walking interpreter**
(`interpreter/eval.rs`) — *not* RVM. Its lexer feature-gating
(`AzureRbacTokenKind`, single-quoted strings) is the pattern for CEL lexing.
RBAC conditions are structurally close to CEL (booleans + quantifiers) — an
RBAC→CEL lowering is a credible long-term option (Part VI.4).

---

## Part III — Gap Analysis (CEL requirement → RVM status)

| # | CEL requirement | RVM status | Verdict |
|---|-----------------|------------|---------|
| 1 | Error propagation (errors terminate eval) | Undefined propagation in arith/cmp/logic/collection-create; builtin Undefined-arg short-circuit; non-strict builtin Err→Undefined | **Reuse** — value-based error model (§4.1); zero VM changes |
| 2 | `int`/`uint` 64-bit w/ overflow errors | `Number` arbitrary-precision, no overflow | **New** — `cel_` numeric builtins w/ checked i64/u64/f64 on `Number` (§4.5) |
| 3 | Heterogeneous numeric equality/ordering | `Value` `Eq`/`Ord` homogeneous; `Eq`/`Lt` instructions not CEL-conformant | **New** — `cel_eq/ne/lt/le/gt/ge` builtins w/ number-line compare |
| 4 | `&&`/`||` error-absorbing | `And`/`Or` eager booleans | **New** — `cel_and/cel_or` builtins (eager operands, absorption per spec) |
| 5 | Lazy ternary `?:` | No generic jump; top-level Guard = `AssertionFailed`; rule bodies retry definitions | **Reuse w/ pattern** — function rule + Guard body entry points (§4.3) |
| 6 | `in` (list/map/string) | `Contains` instruction; lenient `Index`; `Value` sets | **Reuse + wrapper** — `cel_in` builtin |
| 7 | List/map literals w/ error propagation | `ArrayCreate`/`ObjectCreate`/`SetCreate` auto-propagate Undefined | **Reuse** as-is |
| 8 | Comprehensions `[x in c : p \| t]` | `ComprehensionBegin/Yield/End` (Array/Set/Object; Guard skips yield) | **Reuse** as-is |
| 9 | Macros all/exists/exists_one/map/filter | `LoopMode::{Any,Every}` + comprehension machinery | **Reuse w/ pattern** (§4.6) |
| 10 | `has(e.f)` / `has(e[k])` | Lenient `IndexLiteral`/`ChainedIndex` (miss → Undefined) | **Reuse** — Undefined ⇒ false check |
| 11 | `size()` code points / octets / lists / maps | `Count` instruction; `size`-family builtins | **New wrapper** — `cel_size` (code points) |
| 12 | String escapes, raw/triple quotes, `b` prefix | Lexer: `"`, `` ` `` raw, (feature) `'`; no triple/raw-prefix/bytes | **Extend lexer** (§4.4) |
| 13 | Number literals: hex, `u` suffix, `_` separators | Lexer numbers: decimal/exponent only | **Extend lexer** (§4.4) |
| 14 | `&&`/`||`/`!` tokens | `&&`/`||` only as RBAC feature tokens; `!` via catch-all | **Extend lexer** — CEL token set (§4.4) |
| 15 | Timestamp/duration values | No first-class `Value` representation; chrono available (`time` feature) | **Decision** — v1: abstract values as tagged strings OR defer (§4.2) |
| 16 | `bytes` type | No `Bytes` variant in `Value` | **Decision** — v1: defer (documented deviation) or `Value::Bytes` later (§4.2) |
| 17 | RE2 regex | `regex` crate (RE2-flavored, no backreferences) | **Reuse** w/ documented deltas |
| 18 | Error messages w/ source position | `SpanInfo` per instruction; `VmError` w/ pc; builtin spans are dummies at runtime | **Extend** — map final Undefined/VM-error → CEL error w/ best-effort span (§4.8) |
| 19 | Public API (compile expr + eval vs context) | `RegoVM` + `Program` + entry points; azure_policy precedent | **New** — `cel` feature + API (§4.9) |

---

## Part IV — Design

### 4.1 Error model: **CEL error ≙ `Value::Undefined`** (value-based)

The central design decision. Zero VM changes.

- The CEL program executes with `strict_builtin_errors = false`.
- Every `cel_*` builtin returns `Ok(Value::Undefined)` on semantic failure
  (never `Err`; resource-limit errors excepted — the VM re-raises those).
- The VM's builtin dispatcher already short-circuits: **any Undefined arg →
  Undefined result, builtin not invoked** (`vm/functions.rs`). Error
  propagation through every operator builtin is therefore free.
- `ArrayCreate`/`ObjectCreate`/`SetCreate` already yield Undefined when any
  input reg is Undefined — free error propagation for list/map literals.
- CEL has no undefined; within a CEL program `Undefined` can only mean
  "this sub-expression errored". The API maps a final `Undefined` result to
  `CelError::RuntimeError { kind, message }`.
- `&&`/`||` absorption works because operands are compiled as value-producing
  sub-expressions (errors become values, never aborts); `cel_and`/`cel_or`
  implement the spec table over values.
- Rule-body failures (non-fatal VmError) fail the body → next branch
  definition → all fail → Undefined. Semantically an error either way —
  consistent with the model.

Fidelity notes:
1. Multiple errors → one is reported deterministically (spec allows any).
2. NaN semantics: runtime `NaN != NaN` (current spec); the legacy appendix
   (pre-v0.7.0: `NaN == NaN`) is *not* followed.
3. `!error → error`: `cel_not(Undefined)` → `Undefined`.
4. The compiler must never emit an instruction that `Err`s on a *valid* CEL
   value in a way that would be silently swallowed as a branch failure while
   a sibling branch produces a value (branch definitions are always
   guarded by a checked-bool condition, so this cannot happen).

### 4.2 CEL type → `Value` representation

| CEL | `Value` | Notes |
|-----|---------|-------|
| `int` | `Number::Int(i64)` | exact |
| `uint` | `Number::UInt(u64)` | exact |
| `double` | `Number::Float(f64)` | IEEE-754 |
| `string` | `Value::String(Rc<str>)` | exact |
| `list` | `Value::Array` | exact |
| `map` | `Value::Object` | keys int/uint/bool/string ⊂ any-`Value` keys ✓ |
| `null` | `Value::Null` | exact |
| `bytes` | **deferred in v1** (see below) | |
| `timestamp`/`duration` | **abstract** in v1 | |

- `Number::BigInt` (reachable only via host JSON context values > u64/i64
  range): comparisons treat it exactly (BigInt path); `cel_` *arithmetic*
  rejects it (`no_matching_overload`-equivalent → Undefined), mirroring
  cel-go's treatment of unrepresentable JSON numbers. Documented.
- **v1 decisions (documented deviations from full CEL):**
  - `bytes`: *deferred*. No `Value::Bytes` variant in v1. Rationale:
    adding a `Value` variant is a cross-cutting change (serde, interning,
    listing, FFI, ~15 files). Policy workloads (JSON inputs) don't use bytes.
    Provide `b"..."` literals in the parser only if the value can be
    represented — since it can't cleanly, v1 reports a parse-time
    "unsupported: bytes" error. **Phase 8** adds `Value::Bytes(Rc<Vec<u8>>)`
    + `cel_bytes` builtins when needed.
  - `timestamp`/`duration`: v1 implements the *functions* (`now`,
    `parseTimestamp`, `parseDuration`, getters) but stores the values as
    tagged strings (`"__cel_timestamp__:<rfc3339>"`,
    `"__cel_duration__:<ns>s"`) inside `Value::String`. Soundness: the tag
    makes values distinguishable from plain strings; `cel_*` builtins
    parse the tag. Risk: user-visible string leakage (mitigate: `string()`
    on a timestamp renders RFC 3339 per spec anyway; equality works via
    tag+payload). **Alternative (Phase 8):** first-class
    `Value::Timestamp(i64)`/`Value::Duration(i64)` variants (nanoseconds)
    — cleaner, same cross-cutting cost as `Value::Bytes`; bundle both in a
    single "Value extension" PR.
  - Protobuf messages: out of scope (v1 input = JSON/`Value`).

### 4.3 Program shape: flat `main` stream + function rules for branches

No new RVM instructions in v1 (follows the azure-policy precedent).

- **Entry**: `entry_points["main"] = 0`; `main_entry_point = 0`. PC 0 starts
  a flat instruction stream that evaluates the top-level expression and
  emits `Return { value }` (azure-policy pattern).
- **Control flow (ternary, and any construct needing laziness)** is compiled
  into **0-parameter function rules** with multiple body entry points
  (definitions), each guarded by a checked-bool condition:
  ```
  c ? a : b  →  FunctionCall(rule X)
    rule X (0 params, result_reg r):
      def 0 (body B0): compile prefix…; cc = cel_to_bool(c)
                       Guard{cc, Condition}   // cc must be true
                       compile a; Return a
      def 1 (body B1): compile prefix…; cc = cel_to_bool(c)
                       Guard{cc, Not}         // cc must be false
                       compile b; Return b
  ```
  `cel_to_bool` returns `Undefined` for non-bool `c` (→ both guards fail →
  Undefined = "condition must be a boolean" error). A Guard failure runs
  the next definition (`vm/rules.rs` retry loop); a `Return` ends the rule
  with the branch value. Prefix code is duplicated per branch (CEL is pure —
  duplication is safe; cost bounded because only the *topmost* branch site
  in each rule becomes a rule boundary — nested ternaries inside a branch
  body nest *within* that body as additional definitions of the same rule,
  sharing the definition list; worst case is exponential in nested ternaries
  on one path — mitigated by the Phase-5 "Jump" optimization if benchmarks
  demand it).
- **Function-rule bookkeeping**: `RuleInfo::new_function(name, Complete,
  definitions, params: [], result_reg, num_registers)`; call sites emit
  `FunctionCall` with `FunctionCallParams { dest, func_rule_index,
  num_args: 0, args: [0;8] }`. Register window = high-water of the branch
  bodies (mirrors rego compiler's `rule_num_registers`).
- **Alternative considered (Phase 5 optimization)**: a single
  `Jump { target: u16 }` instruction (keeps 6-byte size) enables in-body
  if/else without rule boundaries and eliminates prefix duplication. Cost:
  VM dispatch change, listing, serialization version bump, FFI surface —
  deferred until needed; all v1 semantics are expressible without it.

### 4.4 Lexer plan

Extend `src/lexer.rs` (feature-gated `cel`), mirroring the `AzureRbac`
precedent:

1. **New token kind**: `Cel(CelTokenKind)` with `And &&`, `Or ||`, `Not !`,
   `DotDot?` n/a — minimal set; everything else reuses `Symbol`/`Ident`/
   `String`. (Standalone `!` and `&&`/`||` are unambiguous in CEL; gating
   under `feature = "cel"` avoids perturbing rego/RBAC lexing. Note the
   existing RBAC `&&`/`||` handling is also feature-gated; make the CEL
   paths independent of the `azure-rbac` feature so `cel` builds without it.)
2. **Number literals**: new `read_number_cel()` selected when `cel` mode on:
   - decimal with `_` separators; `0x` hex; optional trailing `u`/`U` (the
     suffix becomes part of the token text; the parser maps to
     `Literal::UInt`); floats with fraction/exponent (reuse existing logic);
   - negative sign handled by the lexer as today (rego behavior), but the
     parser treats it as unary minus.
   - Validation: digit-separator positions, hex form, overflow at parse
     time is *not* an error (CEL literals are values; `9223372036854775808`
     as int → parse error "out of range" per conformance; `u` suffix allows
     up to u64 max; floats always OK).
3. **String literals**: extend `read_string()` with CEL mode:
   - single-quote support (reuse existing `allow_single_quoted_strings`
     machinery), triple-quoted `"""`/`'''`, `r`/`R` raw prefix, `b`/`B`
     bytes prefix (v1: bytes literals lex but the parser errors
     "unsupported: bytes" per §4.2), full escape set (`\?` `\'` `\``
     `\xHH` `\UHHHHHHHH` octal) with code-point validation (reject
     surrogates, e.g. `\uD83D`).
   - Raw strings skip escape processing entirely; triple-quoted strings may
     span newlines.
4. **Comments**: `//` — reuse `comment_starts_with_double_slash`.
5. **`in`** is an ordinary `Ident` (keyword handled in parser, like `set`'s
   special-case today).
6. Reserved-word list enforced in the **parser** (identifier check), not the
   lexer (matches the spec's split: reserved tokens fail at name-use).

Backward-compatibility guard: all new lexing paths are selected by a
`cel` mode flag (private `set_cel_mode(true)` or a dedicated
`CelLexer` wrapper type); default lexer behavior for rego/azure-policy/RBAC
is byte-identical (covered by existing test suites + a lexer snapshot test
for the new modes).

### 4.5 Parser + AST (`src/languages/cel/`)

```
src/languages/cel/
  mod.rs            // feature gate, re-exports, public error type
  ast/
    mod.rs          // CelExpr, Span-carrying nodes
    literals.rs     // int/uint/float/string/null/bool literals + prefixes
  parser.rs         // recursive descent w/ precedence climbing over Lexer
  compiler/
    mod.rs          // CelCompiler (mirrors azure_policy compiler core.rs)
    core.rs         // Compiler struct, registers, literals, emit, spans
    expressions.rs  // literal/variable/binary/unary/indexing/field/call
    control.rs      // ternary → function rule + guards
    comprehensions.rs // list/set/map comprehensions → Comprehension* instrs
    macros.rs       // has/all/exists/exists_one/map/filter desugar & emit
  context.rs        // variable bindings (name → register), type env (later)
```

- **AST**: `CelExpr` enum — `Literal`, `Ident(String)`, `List(Vec)`,
  `Map(Vec<(k,v)>)`, `Call{target: Expr|Ident, args}`, `Index{obj, key}`,
  `Field{obj, name}`, `Unary{op, operand}`, `Binary{op, l, r}`, `Ternary{
  cond, then, else_}`, `Comprehension{bindings, pred, result, kind}`, with
  spans (`crate::lexer::Span`) on every node. Macro desugaring happens in
  the parser (spec: macros "have the same syntax as function calls but
  follow different type checking and runtime semantics") — `has`, `all`,
  `exists`, `exists_one`, `map`, `filter` recognized at call position.
- **Parser structure** (recursive descent, one pass, no backtracking except
  the spec grammar's left-recursive forms which become iterative loops):
  `parse_expr → parse_ternary → parse_or → parse_and → parse_relation →
  parse_addition → parse_multiplication → parse_unary → parse_postfix →
  parse_primary`.
  - Call vs selection disambiguation: `a.b(...)` = method call on `a.b`
    (member postfix handles `.` then `(`); leading `.` in primary (`.a`)
    = root-qualified name (rare; support for conformance).
  - `in` parsed in the relation loop (identifier check).
  - String keys in map literals; int/uint/bool/string keys validated at
    compile time (runtime map key type enforcement happens in
    `cel_object_new`/`ObjectCreate` wrapper: non-allowed key → error).
  - Literal repetition limits per §1.1 enforced with clear parse errors.
- **Errors**: `CelParseError { message, span }` with `line:col` context via
  `Span::error` (same UX as azure-policy `ExprParseError`).

### 4.6 Compiler plan (`CelCompiler`)

Mirrors `languages/azure_policy/compiler/core.rs` (closest precedent):
`Compiler { program, register_counter, register_high_water,
source_to_index, builtin_index, branch_rules: Vec<BranchRule> }` plus
`span_info`, `emit`, `add_literal_u16`, `load_literal`,
`get_or_add_builtin_index`, `emit_builtin_call`, `load_input`,
`load_context`, `current_pc`, `patch_*` helpers (from the same file —
consider extracting the shared emit helpers into a small `src/rvm/emit.rs`
module to avoid a third copy; low priority).

- **Variables**: top-level identifiers resolve against the *context*
  (compile-time declared `Vec<(name, register|Value)>`): literal-bound
  vars → `load_literal`; the primary context object (e.g. resource) →
  `LoadContext`/`LoadInput` (cached register); comprehension/loop-bound
  vars → the iteration registers (scope stack like rego compiler's
  `Scope`). Unknown identifier → compile error (CEL: unbound variable is
  an error — fail at compile time, not runtime, when the context is
  known; if the context is open-ended, resolve lazily against a context
  object at runtime via `ChainedIndex` + error check — decision per §4.9
  API: v1 requires the variable set to be declared at compile time).
- **Operators → builtins** (never the raw `Add`/`Eq`/… instructions, which
  carry rego semantics): `_+_` → `BuiltinCall cel._+_`, etc. (§4.7).
- **Field selection / indexing**: `e.f` → compile `e`, `ChainedIndex`
  (literal path `["f"]`) or `IndexLiteral`, then `cel_present` check:
  `Undefined → error` (via `Guard{NotUndefined}` inside the enclosing rule
  body, or an `cel_error_if_undefined` builtin that returns Undefined with
  a recorded message — v1: builtin). `e[k]` → same with register key.
  `has(e.f)` → `ChainedIndex` + `cel_has` (Undefined→false, value→true) —
  no error path.
- **`in`**: `cel_in(lhs, rhs)` builtin (list: `==`-based membership incl.
  heterogeneous numerics; map: key; string: substring; set: membership).
- **`size()`**: `cel_size` (string: `chars().count()` code points; list/map/
  bytes: len).
- **Logical operators**: `cel_and(l, r)`, `cel_or(l, r)` builtins with eager
  operand evaluation (both compiled first) — spec-permitted ("may or may
  not be evaluated") and correct for absorption. `!` → `cel_not`.
- **Ternary**: §4.3 branch-rule pattern.
- **Comprehensions** `[x in c : p | t]`:
  1. compile collection `c` → reg; guard it is a collection
     (`cel_is_collection` → `Guard{Condition}` in body);
  2. `ComprehensionBegin { mode: Array, collection_reg, result_reg, key_reg
     (unused→0), value_reg (x), body_start, comprehension_end }`;
  3. body: bind `x` → value_reg in scope; compile `p` → bool via
     `cel_to_bool`; `Guard{Condition}` (skip yield on false/error); compile
     `t`; `ComprehensionYield{value_reg: t}`; `ComprehensionEnd` (end PC
     patched).
  Multi-binding `[x in a, y in b : ...]` = nested comprehension (or nested
  loop); set comprehension = `mode: Set`; map comprehension `{k: v | p}` =
  `mode: Object` with `ComprehensionYield{value, key}` (duplicate key →
  error: detect via `cel_object_new` post-pass or `ObjectCreate` semantics —
  v1: comprehension result is built with yields; duplicate-key error is a
  documented deviation until Phase 6).
- **Macros**:
  - `all(x, p)` → `LoopStart{mode: Every}` + body (bind x, `cel_to_bool(p)`,
    `Guard{Condition}`) — `LoopMode::Every` gives the empty→true and
    first-failure-exit semantics. Error absorption: a predicate *error*
    (Undefined) must not fail the loop — so guard on `p' = cel_to_bool(p)`
    where Undefined p' → Guard fails (iteration treated as false) — this
    matches `all`'s "ignore errors from other predicates" semantics.
  - `exists(x, p)` → `LoopStart{mode: Any}` + body guarding `p'`; empty→false
    matches `Any` semantics. Error absorption likewise (Undefined p' →
    skip).
  - `exists_one(x, p)` → `LoopStart{mode: ForEach}` + body: `p' =
    cel_to_bool(p)`; if `p'` is Undefined → `Guard{Condition, false_reg}`
    (force failure of whole loop via a sentinel: compile a leading
    `LoadFalse fail_reg` and `AssertEq`-style trip — v1 simplest: body
    emits `Guard{p', NotUndefined}` so an error fails the entire loop →
    rule body fails → error ✓; then `if p' true { count += 1 }` via
    `cel_count_bump` builtin; after loop, `result = (count == 1)` —
    `LoopMode::ForEach` result_reg semantics: set false on any iteration
    failure ✓ (matches "any predicate error raises")).
  - `map(x, t)` → Array comprehension without predicate.
    `map(x, p, t)` → comprehension with predicate guard.
    `filter(x, p)` → comprehension with predicate, yield = x.
    Map inputs: iterate map keys (`ComprehensionBegin`/`LoopStart` over
    objects yields key,value — bind x = key).
- **Numbers in literals**: `1` → `Number::Int`; `1u` → `Number::UInt`;
  `1.0`/`1e3` → `Number::Float`; `0x1F` → Int; `-1` lexed as number is
  compiled as `cel_neg(Int 1)` (so `-1u` errors correctly). i64 overflow
  in a decimal int literal → parse error (conformance); u64 with `u`
  suffix up to `18446744073709551615u` OK.
- **Limits tracking**: instruction count vs 65535 and literal count vs
  65535 enforced in `finish()` via `validate_limits()` (already present);
  register high-water ≤ 256 (u8) with a clear compiler error (azure-policy
  pattern).
- **Metadata**: `program.metadata.language = "cel"`; annotations:
  `cel.variables`, `cel.expression_length`, etc. (parallels azure-policy
  annotation practice).

### 4.7 CEL builtins (`src/builtins/cel/`, feature `cel`)

Registration: `builtins/cel/mod.rs::register(m)` called from
`builtins/mod.rs` under `#[cfg(feature = "cel")]`. Names: `cel._+_
 cel._-_ cel._*_ cel._/_ cel._%_ cel._!_ cel._==_ cel._!=_ cel._<_
 cel._<=_ cel._> cel._>=_ cel._in_ cel.to_bool cel.has cel.in cel.size
 cel.append cel.isEmpty cel.get cel.subList cel.values cel.merge
 cel.string cel.int cel.uint cel.double cel.bool cel.bytes cel.type
 cel.timestamp cel.duration cel.parse_duration cel.parse_timestamp
 cel.now cel.get_year … cel.abs … cel.contains … cel.matches …` —
flat, `cel.`-prefixed, zero collision with existing names. Arity fixed
per overload; overloaded CEL names (`size`, `string`, `get`) get one fn
that dispatches on argument `Value` variants (single BuiltinFcn per name —
matches how `BuiltinFcn` has no overload table; dispatch inside the fn,
returning Undefined for `no_matching_overload`).

Key implementations:
- **`cel_number.rs`** — the numeric core:
  - `num_class(&Value) -> Option<NumKind>` (Int/UInt/Float) — rejects
    BigInt and non-numbers.
  - `checked_int_add/sub/mul/div/mod` (i64, `checked_*`, div-by-zero,
    `INT64_MIN / -1` overflow), `checked_uint_*` (u64), float ops (f64,
    IEEE; no overflow checks).
  - `numeric_cmp(&Value, &Value) -> Option<Ordering>`: Int/UInt compared
    exactly (cross-promote via i128/BigInt or the mixed comparisons in
    `number.rs`), Float via f64 with NaN→None-ish (NaN ≠ anything,
    ordering None → comparison error), Int/Float via exact rational
    compare (i64 vs f64: compare via `as_f64` with the large-integer
    exactness rule — or via `Number::to_f64_lossy` + integer fallback;
    implement carefully: int fits f64 exactly iff |v| ≤ 2^53 else compare
    via BigInt→f64 boundary rules). Reused by eq/ne/lt/le/gt/ge and `cel.in`.
- **`cel_eq`/`cel_ne`** — heterogeneous: both numeric → number-line
  compare (`==` via `numeric_cmp == Equal`); else same `Value` structural
  equality; else false (never error at runtime).
- **`cel_and`/`cel_or`** — over two `Value` operands (both non-Undefined or
  one is): implement the §1.4 table exactly.
- **`cel._+_`** — overloads: numeric same-kind; string concat; bytes (n/a
  v1); list concat; timestamp±duration (v1 tagged-string form).
- **`cel._/_`** — int: `checked_div` + zero → Undefined ("divide by zero");
  uint likewise; float: f64 (IEEE; `1.0/0.0` → inf per IEEE — spec: double
  division by zero is not an error in CEL; verify conformance: cel-go
  returns inf ✓).
- **String builtins**: wrap `builtins/strings.rs` internals
  (`contains/endswith/startswith/replace/split/trim*/lower/upper/substring`)
  with (a) string-type validation → Undefined on type mismatch,
  (b) code-point `size` (`chars().count()`), (c) `match`es via the `regex`
  crate (search, not find; RE2≈regex deltas documented: no backreferences —
  `regex` crate also rejects those ✓; `(?P<name>...)` supported by both).
- **List/map builtins**: `cel.append(list, item)` (clone + push),
  `cel.get` (bounds → Undefined "out_of_range"), `cel.isEmpty`,
  `cel.subList(list, start, end?)` (negative indices from end; clamp per
  cel-go), `cel.values(map)`, `cel.merge(m1, m2)` (union, m2 wins),
  `cel.size`.
- **Conversions**: `cel.int` (from int identity / uint (fits? i64) /
  double (toward-zero, finite, in-range) / string (trim? no — exact
  `str::parse` with `_`/hex? cel-go: decimal only) / timestamp (epoch
  secs)), `cel.uint`, `cel.double` (int/uint→f64, string parse),
  `cel.string` (all types → RFC 3339 for timestamp, `Ns` for duration,
  decimal for numbers — use `Number::format_decimal`), `cel.bool` ("true"/
  "false" case-insensitive per spec example `bool("FALSE")`), `cel.type`
  (type-name string value — v1: returns `String("int")` etc.; type values
  as opaque strings is a documented approximation; `type(x) == type(y)`
  works, `type(1) == int` (type-value literal) works if `int` identifier
  resolves to the type-name string — the parser maps the bare type-name
  identifiers `int uint double string bool bytes` to type-name literals ✓).
- **Date/time** (`cel.time.rs`): chrono-based (reuse `builtins/time.rs`
  helpers): `cel.now` (epoch ns → tagged), `cel.parse_timestamp` (RFC 3339
  strict), `cel.parse_duration` (suffix grammar `ns|us|ms|s|m|h`, compound,
  negative, fractional, no day/week → i64 ns; overflow → error), getters
  (UTC + timezone overloads via `chrono_tz` — available via `time` feature
  dep `chrono-tz`), duration totals (`getSeconds` = total secs, etc.).
  Range limits per spec (timestamp 0001-01-01…9999-12-31) → errors.
- **IP/email** (`cel.ip.rs`): ipnet (`net` feature) + a standard email
  regex (cel-go uses `is_email` with an RE2; port its pattern).

**Reuse-vs-wrap rule**: every `cel_*` builtin first validates argument
shapes (CEL types), then delegates to the existing regorus builtin helper
where one exists. Errors = `Ok(Undefined)` with the CEL error kind recorded
(see §4.8 for error detail transport — v1: message-only, kind inferred at
the API layer from `VmError`/Undefined; Phase 6 adds a `cel.error` side
channel: builtins set a VM-accessible last-error slot via a new
`VmError::ArithmeticError { message: "cel: <kind>: <msg>" }`-style
convention string — no VM change: the message carries the kind prefix).

### 4.8 Error reporting

- **Parse errors**: span-accurate (`CelParseError` with line/col/snippet via
  `Span::error`) — best-in-class.
- **Compile errors** (unknown variables, bad map keys, register/literal
  exhaustion, limit violations): span-accurate via the emitting node's span
  (compiler carries `SpanInfo` per instruction already).
- **Runtime errors**: v1 = final result `Undefined` → `CelError::Runtime`;
  best-effort span: the VM aborts with a pc-annotated `VmError` only for
  limits/VM-internal; value-based errors have no pc. Phase 6 improvement:
  per-builtin "last CEL error" — store `(kind, message, pc)` in a small
  `VM`-side slot exposed via a new `RegoVM::take_last_cel_error()`
  (additive, ~20 LOC, no instruction change) so the API can report
  "divide by zero at pc 42 (source line X)" using `instruction_spans`.

### 4.9 Public API (feature `cel`)

```rust
// src/cel.rs (new, gated)
pub struct CelProgram { /* Rc<Program> + metadata */ }

pub fn compile_cel(expression: &str, variables: &[impl AsRef<str>])
    -> Result<CelProgram, CelError>;

impl CelProgram {
    /// Evaluate against a context object: `variables[i]` binds to the
    /// top-level field `variables[i]` of `context` (e.g. variable "resource"
    /// ← context["resource"]). `variables: []` allowed for pure expressions.
    pub fn evaluate(&self, context: &Value) -> Result<Value, CelError>;
    pub fn evaluate_json(&self, context_json: &str) -> Result<Value, CelError>;
    pub fn program(&self) -> &Program;   // for FFI/listing/serialization
}

pub enum CelError {
    Parse { message, line, column },
    Compile { message },
    Runtime { message },   // v1: Undefined result / VmError passthrough
    Limit { /* VmError limit variants */ },
}
```

- Execution: `RegoVM::new()` → `load_program` → `set_context(context)`
  (variables resolved via `ChainedIndex` from the context register at
  compile time, or as literals when the API allows pre-bound values —
  v1: context-object resolution; a `CelProgram::with_bound_value(name,
  Value)` escape hatch for non-object bindings) →
  `execute_entry_point_by_name("main")` → `Undefined ⇒ CelError::Runtime`
  (message from the last-error slot in Phase 6; generic
  "evaluation error" in v1 unless a VmError carries detail).
- **no_std**: everything under `alloc`; `chrono`/`regex`/`ipnet` deps are
  already feature-gated optional deps (align `cel` feature with
  `regex, time, net` sub-features — `cel = ["cel-core"]`, `cel-full =
  ["cel-core", "regex", "time", "net"]` mirroring `full-opa`).
- **Bindings** (python/ruby/js/FFI): follow whatever the RVM FFI PR (#672)
  established — additive `compile_cel`/`cel_evaluate` entry points; out of
  scope for the core phases, tracked in Phase 9.

---

## Part V — Phased Implementation Plan

Conventions (per repo `AGENTS.md` / PR-PLAN.md practice): each phase is an
independently mergeable PR on `main`; `cargo fmt`, `cargo clippy --all-
features`, `cargo test --all-features`, `cargo xtask pre-push` must be green;
`#![deny(clippy::indexing_slicing, clippy::expect_used)]` and `no_std`
(alloc-only) constraints hold; new code follows the azure-policy compiler
layout (small files, `pub(super)` internals).

### Phase 0 — Skeleton & feature flag (PR 1, ~0.5–1 day)

**Goal**: `cel` feature compiles the crate with the new module tree, zero
behavior change to existing features.

- `Cargo.toml`: add `cel = ["cel-core"]`, `cel-core = []`,
  `cel-full = ["cel-core", "regex", "time", "net"]`; no new hard deps.
- `src/lib.rs`: `#[cfg(feature = "cel-core")] pub mod cel;` +
  `languages::cel` module gate (mirrors `azure_policy` wiring, lib.rs:145).
- `src/languages/cel/mod.rs` + empty `ast/`, `compiler/` stubs with
  doc-headers; `src/builtins/cel/mod.rs` stub with `register()` (empty, no-op
  under feature) wired into `builtins/mod.rs` `lazy_static` (mirrors
  `azure_policy::register`).
- `src/cel.rs` stub: `CelProgram`, `CelError`, `compile_cel` returning
  `bail!("not yet implemented")`.
- **Verify**: `cargo build --no-default-features --features rvm,cel-core`;
  `cargo test --all-features` (existing suites green); no_std check
  (`tests/ensure_no_std` with the new feature set).

### Phase 1 — Lexer extensions (PR 2, ~2–4 days)

**Goal**: CEL lexing in feature-gated mode; existing lexing byte-identical.

- `src/lexer.rs`:
  - `CelTokenKind { And, Or, Not }` + `TokenKind::Cel` variant (feature-gated
    like `AzureRbacTokenKind`, lexer.rs:363).
  - `set_cel_mode()` flag (or `enable_cel_tokens`); `!`/`&&`/`||` emission in
    `next_token` under the flag — **independent of the `azure-rbac` feature**
    (restructure the `&`/`|` arm so both features can coexist without
    collision; if both flags are set, RBAC tokens win — document).
  - `read_number_cel()`: `_` separators, `0x` hex, trailing `u`/`U` (kept in
    token text), exponent/fraction reuse; validation errors with spans.
  - `read_string_cel()`: single-quote (reusing `read_single_quoted_string`
    internals under the flag — it is currently `azure-rbac`-gated, so either
    de-feature that helper or duplicate minimally), triple-quoted
    `"""`/`'''` (multi-line), `r`/`R` raw prefix, `b`/`B` bytes prefix (lex
    only; parser rejects in v1 per §4.2); full escape set with surrogate/
    invalid-code-point rejection; raw strings skip escapes.
  - `//` comments via existing `comment_starts_with_double_slash`.
- **Tests**: `tests/` lexer unit tests (new `lexer` mode tests table-driven:
  every literal class + every error class with expected span); snapshot test
  asserting rego/RBAC/azure-policy token streams are unchanged (run a corpus
  of existing test files through the default lexer and hash the tokens).
- **Verify**: `cargo test --all-features`; `cargo test --no-default-features
  --features rvm,cel-core` (no regex/chrono pulls).

### Phase 2 — Parser + AST (PR 3, ~4–7 days)

**Goal**: `parse_cel(expr) -> CelExpr` conformant to §1.1/§1.5 grammar;
macro desugaring; span-accurate errors.

- `src/languages/cel/ast/` — `CelExpr` tree (see §4.5), all nodes spanned.
- `src/languages/cel/parser.rs` — recursive descent + precedence climbing
  (structure per §4.5); reserved-word & keyword checks; repetition limits
  (32/24/12) with clear errors; leading-`.` qualified names; `in` in
  relations; map literal key validation (string/int/uint/bool expressions —
  arbitrary key expressions allowed, type-checked at compile).
- Macro desugaring in parser: `has(e.f)`, `has(e[k])`, `e.all(x,p)`,
  `e.exists(x,p)`, `e.exists_one(x,p)`, `e.map(x,t)`, `e.map(x,p,t)`,
  `e.filter(x,p)` → `CelExpr::Macro` nodes (variable-arity validation:
  exactly 2 args, first a simple identifier).
- **Tests**: table-driven parse tests in `src/languages/cel/tests.rs` +
  `tests/cel/parse_cases.yaml` (YAML harness skeleton copied from
  `tests/azure_policy/mod.rs` pattern — case = {expr, want_ast_json | error
  message+span}); port the **cel-spec parse conformance corpus**
  (`tests/simple/testdata/*.textproto` `expr` fields: ~400+ expressions,
  plus negative parse cases) as a Rust test reading the vendored
  textproto files (vendor under `tests/cel/conformance/`; add a small
  textproto reader for the `SimpleTestFile` schema — or hand-convert the
  relevant `expr:` lines into YAML; prefer hand-converted YAML to avoid a
  protobuf dep).
- **Verify**: parse corpus 100%; `cargo clippy --all-features`.

### Phase 3 — Compiler v1: flat expressions (PR 4, ~5–8 days)

**Goal**: compile the non-control-flow subset to `Rc<Program>`; evaluate via
`RegoVM` run-to-completion. Covers: literals, variables, all operators
(via `cel_*` builtins), list/map literals, indexing, field selection,
`has`, `in`, `size`, function calls (all standard builtins of §4.7 except
time), comprehensions, and the `all/exists/map/filter/exists_one` macros.

- `src/languages/cel/compiler/core.rs` — `Compiler` (azure-policy pattern,
  §4.6): registers, literals, spans, `emit_builtin_call`, cached context
  register, `finish()` (entry point `main`→0, `initialize_resolved_builtins`,
  `validate_limits`, `metadata.language = "cel"`).
- `src/builtins/cel/` — numeric core (`cel_number.rs`: `num_class`,
  `checked_int/uint` ops, `numeric_cmp`), `cel_eq/ne/lt/le/gt/ge`,
  `cel_and/or/not`, `cel._+_ -_ *_ /_ %_`, `cel._in_`, `cel.size`,
  `cel.get/append/isEmpty/subList/values/merge`, `cel.to_bool`, `cel.has`,
  string builtins (wrap `builtins/strings.rs`), math builtins
  (`abs ceil floor round log exp max min pow` — wrap `builtins/numbers.rs`
  with 64-bit rules), `cel.int/uint/double/string/bool/type`, IP/email
  predicates (ipnet + email RE2), list/map `+`. **All** return
  `Ok(Undefined)` on failure; never `Err` (except limit propagation via
  `anyhow` — the VM handles that).
- `expressions.rs` — emit per §4.6; field/index via `ChainedIndex`/
  `IndexLiteral` + `cel_present` (error-on-absent) or `cel_has`.
- `comprehensions.rs` + `macros.rs` — per §4.6 (Comprehension* / LoopStart
  param-table emission; body-PC patching via `update_comprehension_begin_params` /
  `update_loop_params` program helpers that already exist).
- `src/cel.rs` — real `compile_cel` (parse → compile) + `evaluate`
  (`RegoVM` run-to-completion; `strict_builtin_errors=false`; Undefined →
  `CelError::Runtime`), `evaluate_json`.
- **Tests**: `tests/cel/mod.rs` YAML harness (mirror `tests/azure_policy/`):
  cases {expr, variables, context, want, want_error}; start with ~120 cases
  covering every §1.4 operator table row, overflow edges
  (`9223372036854775807 + 1`, `0u - 1u`, `(-9223372036854775808)/-1`),
  NaN equality, cross-numeric equality, `&&`/`||` absorption table,
  comprehensions, macros; plus the **cel-spec eval conformance corpus**
  (the same vendored testdata: `value:` expectations — target the simple
  sections first: `integer_math`, `float_math`, `comparison`, `logical`,
  `string`, `list`, `map`, `comprehension` files).
- **Verify**: `cargo test --all-features -- cel`; conformance sections
  green; `cargo xtask pre-push`.

### Phase 4 — Control flow: ternary + branch rules (PR 5, ~3–5 days)

**Goal**: `c ? a : b` with true laziness via §4.3 function-rule/branch pattern.

- `compiler/control.rs` — branch-rule emission: collect the enclosing
  expression's prefix code (re-emit per branch), `cel_to_bool` guard
  (`Guard{Condition}` / `Guard{Not}`), branch bodies, `Return`; `RuleInfo::
  new_function` bookkeeping (`rule_infos`, `function_call_params` table);
  register-window computation for branch bodies.
- Nesting strategy: branch sites inside branch bodies extend the same
  rule's definition list (body entry points), tracked in a per-rule
  compiler state; PC patching for guard-free fallthrough.
- **Tests**: conformance `logical`/ternary cases; `true ? error : 42` → 42;
  `false ? (1/0) : 2` → 2; non-bool condition → error; deep nesting (12+
  ternaries) regression; performance smoke (1k-ternary expression compiles
  under limits).
- **Verify**: full cel suite green; `cargo xtask pre-push`.

### Phase 5 — Time/duration builtins + remaining stdlib (PR 6, ~4–6 days)

**Goal**: complete the §1.6 standard environment.

- `builtins/cel/time.rs` — `now`, `parse_timestamp` (RFC 3339 strict),
  `parse_duration` (suffix grammar, compound/negative/fractional, range
  limits 0001-01-01…9999-12-31), timestamp getters (UTC + timezone overloads
  via `chrono_tz` — long names + `±HH:MM` + `UTC`), duration getters/totals,
  `string(timestamp/duration)` rendering, timestamp ± duration ops in
  `cel._+_/_-_` (tagged-string form per §4.2).
- `builtins/cel/strings.rs` — regex-backed `match/matches` (RE2≈regex crate;
  document deltas), `replaceAll`, `split` edge cases, `urlEncode/urlDecode`
  (wrap `encoding.rs`), `trimPrefix/trimSuffix`, `lowerAscii/upperAscii`.
- Conformance: remaining sections (`duration`, `timestamp`, `regex`,
  `conversion`, `ip`/`email` if present in testdata).
- **Tests**: time-zone edge cases (DST boundaries), duration overflow, RFC
  3339 reject list; conformance corpus green (all sections except
  protobuf/messages — marked skip-with-reason).
- **Verify**: full conformance pass rate ≥ 99% of non-proto sections; docs
  page `docs/cel/semantics.md` (part of this PR).

### Phase 6 — Error quality: last-error side channel (PR 7, ~2–3 days)

**Goal**: runtime errors carry CEL kind + message + best-effort span.

- `src/rvm/vm/` — additive: `RegoVM` gains `cel_last_error: Option<CelErrInfo>
  { kind, message, pc }` (small struct, `vm/context.rs` or `machine.rs`);
  `take_last_cel_error()` accessor. `cel_*` builtins, which cannot write VM
  state directly (they are free fns), report via the *return value*
  convention: `Ok(Undefined)` plus a **thread-local-free trick** — the
  builtin sets the side channel through a `&mut` smuggled in the
  `strict: bool` slot? **No** — cleaner: change nothing in the VM; instead
  the *compiler* wraps error-prone calls: each `cel_*` builtin call site is
  followed by nothing; the API layer, on `Undefined` result, re-runs the
  program in **diagnostic mode** (new `RegoVM` flag `cel_diagnostics`: on
  the first Undefined-producing builtin, capture builtin name + pc from the
  span table, store in `cel_last_error`, abort) — one extra evaluation only
  on failure paths. ~150 LOC in `vm/functions.rs` (a `if self.cel_diagnostics
  && result == Undefined { ... }` hook) + API glue.
- `CelError::Runtime { message, kind, line, column, snippet }` populated
  from `instruction_spans` + sources.
- **Tests**: error-message conformance (spot-check conformance `eval_error`
  cases: `"divide by zero"`, `"modulus by zero"`, `no_such_overload`,
  `out_of_range`), span accuracy unit tests.
- **Verify**: `cargo xtask pre-push`; no perf regression on success paths
  (diagnostics flag off by default).

### Phase 7 — Value extensions: `Value::Bytes` + first-class time values (PR 8, ~5–8 days)

**Goal**: full spec conformance for bytes, timestamp, duration.

- `src/value/mod.rs` (+ `object`, `array`, `set`, `interning`): add
  `Value::Bytes(Rc<Vec<u8>>)` (and, if approved in design review,
  `Value::Timestamp(i64)` / `Value::Duration(i64)` — ns since epoch / ns).
  Cross-cutting updates: `Serialize/Deserialize`, `Display`, `as_*`
  helpers, `index`/equality paths, `lookup.rs`, `interpreter` (rego)
  matches, FFI serialization, listing display, serde_json `Value` round-trip
  policy (bytes → base64 string in JSON output, documented; timestamps →
  RFC 3339 string; durations → proto-style `"Ns"`).
- Re-register: bytes builtins (`b"..."` literals now compile;
  `cel.bytes/string(bytes)/size/contains/...`), time builtins migrated off
  tagged strings.
- **Tests**: full conformance suite incl. bytes sections; existing rego/
  azure-policy/RBAC suites green (Value enum extension must not perturb
  them); serialization round-trip tests (old programs still deserialize —
  new variants are additive in postcard).
- **Verify**: `cargo xtask pre-push`; `SERIALIZATION_VERSION` bump with
  forward-compat note in `CHANGELOG.md`.

### Phase 8 — Type checker (optional, deferred) (PR 9+)

- Gradual checker per spec §"Gradual Type Checking": static type inference
  over the AST with `dyn`; catch `no_matching_overload`/`no_such_field`
  early; overload pre-resolution to prune builtin dispatch; optional
  `cel.check(expr) -> CheckReport` API. Explicitly **not** on the critical
  path — dynamic evaluation is fully correct without it.

### Phase 9 — Integration & bindings (PR 10+)

- FFI: `compile_cel`/`cel_evaluate` in the C ABI surface (following PR #672
  patterns for RVM FFI + host-await).
- Python/JS/Ruby bindings: `CelProgram` wrappers mirroring existing
  `CompiledPolicy` bindings.
- Optional host integration: `Engine`-level `evaluate_cel` convenience
  (not required — `CelProgram` is self-contained).
- Benchmark suite (`benches/`): compile + eval micro-benchmarks vs
  cel-go where feasible; lock the RVM per-instruction cost story.

### Phase 10 — Docs & polish
- `docs/cel/` — `reference.md` (operator/builtin tables w/ regorus
  deviations), `conformance.md` (corpus results table, skipped cases +
  reasons), `architecture.md` (value-based error model, branch-rule
  pattern, instruction mapping).
- `README.md` language-matrix row; `CHANGELOG.md` entry; example in
  `examples/` (`examples/cel_eval.rs`).

---

## Part VI — Relationship to the Precedent Compilers

### 6.1 Regression containment (hard rule for all phases)

- **Feature isolation**: everything lives behind `cel-core`/`cel` features.
  Default feature set is unchanged; `--no-default-features --features rvm`
  builds must stay green (no_std). Existing features never pull CEL code.
- **Shared-file changes are additive + mode-gated**: `lexer.rs` (new token
  arm + new read fns, selected by flag; default paths untouched),
  `builtins/mod.rs` (one `cfg`-gated `register` line), `lib.rs` (module
  gates). Phase 7's `Value` enum extension is the only cross-cutting change
  — it gets its own PR with the full regression suite as the gate.
- **No RVM instruction changes in Phases 1–6**: the 6-byte `Instruction`
  size test, postcard format, `SERIALIZATION_VERSION`, FFI surface, and
  assembly listing are all untouched → rego/azure-policy compiled programs
  remain bit-compatible. Phase 6's diagnostics hook is a runtime flag, not
  a program-format change.
- **Builtin namespace**: `cel.` prefix — zero collisions with existing
  `BUILTINS` entries; `initialize_resolved_builtins` (by name) keeps working.
- **Precedent tests as gate**: `cargo test --all-features` includes the
  2861-case OPA suite, azure-policy YAML suite (74 cases), and RBAC suite —
  every phase must pass them unchanged.

### 6.2 Code reuse from the precedents

| Precedent | What CEL reuses |
|-----------|-----------------|
| rego → RVM compiler | Guard-based branch pattern; `RuleInfo::new_function` + `FunctionCall` wiring; comprehension/loop param-table emission; scope stack for bindings; `finish()` assembly sequence |
| azure policy → RVM | Flat `main` entry-point stream; `Compiler` struct layout (registers/high-water/spans/literals/builtin index/emit); `get_or_add_builtin_index` dedup; `entry_points["main"] = 0`; YAML test harness; metadata annotations; `strict_builtin_errors=false` execution |
| azure rbac | Feature-gated `TokenKind` extension pattern (`AzureRbacTokenKind` → `CelTokenKind`); single-quote string lexing machinery; `ExprParseError`-style error UX |
| all three | `RegoVM` run-to-completion API; `SpanInfo`/listing; `Program` serialization; `BUILTINS` registry + `BuiltinFcn` signature |

Refactor opportunity (Phase 0 or 4): extract the shared emit/registry
helpers (azure-policy `core.rs` vs rego `mod.rs` already duplicate
`get_or_add_builtin_index`/span/emit logic) into a small
`src/rvm/emit.rs` (or `languages/common_compiler.rs`) and have all three
compilers + CEL use it. Optional; do not block CEL on it.

### 6.3 What the CEL compiler must NOT touch

- `src/compiler/` (rego AST→policy scheduling), `src/interpreter/` (tree-
  walker), `src/scheduler.rs`, `src/engine.rs` rego paths, azure-policy
  normalizer/aliases, RBAC interpreter. CEL is a parallel frontend to RVM,
  not a modification of the rego pipeline.
- RVM `VmError` semantics for non-CEL programs (the diagnostics flag of
  Phase 6 is off unless a CEL program is loaded — key it off
  `program.metadata.language == "cel"`).

### 6.4 Long-term: RBAC conditions → CEL lowering (future, out of scope)

Azure RBAC conditions (`ForAnyOf:{op}`, `@Request.x`, datetime literals,
`exists`, quantifiers) map ~90% onto CEL (`exists`/`all` macros, field
selection, `==`/`in`, duration/timestamp). After Phase 8, a
`languages/azure_rbac/cel_lowering.rs` could emit CEL ASTs compiled through
the CEL→RVM path, retiring the tree-walking interpreter and giving RBAC the
RVM's limits/budgets/serialization for free. Explicitly **not** part of
this plan's phases; revisit after conformance is green.

---

## Part VII — Risks & Open Questions

| # | Risk / question | Mitigation |
|---|-----------------|------------|
| 1 | **Guard `Condition` passes non-bool values** (`dispatch.rs`: `_ => true`) — a branch guard on a non-bool would silently take the true branch | Always guard on `cel_to_bool(c)` output (Bool or Undefined) — compiler invariant, unit-tested |
| 2 | **Branch-rule code duplication** (prefix re-emitted per branch; exponential in worst-case nested ternaries) | Accept for v1 (policy expressions are small); Phase-5 `Jump` optimization is the escape hatch; track compile-size in conformance bench |
| 3 | **Value-based error model hides *which* CEL error occurred** in v1 (bare Undefined) | Phase 6 diagnostics mode; v1 API still distinguishes parse/compile/runtime |
| 4 | **Numeric cross-type compare correctness** (int vs float exactness) | Implement `numeric_cmp` against the conformance `comparison` corpus + property tests (int/uint/float/random cross-type vs rational oracle) |
| 5 | **`Number::BigInt` context values** in arithmetic | Defined behavior: reject (`no_matching_overload` → Undefined); document |
| 6 | **RE2 vs `regex` crate deltas** (e.g. Perl constructs, character-class edges) | Document deltas in `docs/cel/semantics.md`; conformance regex cases gate the PR |
| 7 | **Bytes/time as strings** (Phase ≤7) leak into user-visible JSON | Phase 7 removes tagged strings; until then, document + `string()` renders per spec so leaks are harmless |
| 8 | **Lexer feature interaction** (`cel` + `azure-rbac` both enabling `&&`/`||`) | Explicit precedence rule (RBAC tokens win when both enabled) + coexistence test |
| 9 | **u8 register exhaustion** in branch-rule compilation (256 regs/window) | High-water check at `finish()` with clear error (azure-policy pattern); branch bodies get fresh windows so pressure is per-branch |
| 10 | **Conformance corpus maintenance** (cel-spec master moves) | Vendor a pinned snapshot under `tests/cel/conformance/` with a version note; re-sync is a mechanical PR |
| 11 | **`exists_one` error-propagation** via loop-failure — verify `LoopMode::ForEach` failure semantics match (any iteration failure → false overall) | Dedicated unit test in Phase 3; revisit VM loop docs if semantics differ |
| 12 | **`now()` non-determinism in tests** | Conformance harness injects a fixed `context["now"]` override (documented test seam; cel-go conformance uses a similar fixed-now) |

---

## Verification strategy (per phase, cumulative)

1. `cargo fmt --check`; `cargo clippy --all-features --all-targets` (zero
   warnings); `cargo test --all-features` (full regression: OPA 2861, azure-
   policy 74 YAML, RBAC, RVM unit suites).
2. `cargo xtask pre-push` (CI: build + fmt + clippy + doc tests + no_std +
   full suite).
3. CEL YAML suite (`tests/cel/cases/*.yaml`): operator tables, overflow
   edges, absorption table, comprehensions, macros, time edges — every row
   of §1.4/§1.6 has ≥1 case.
4. CEL conformance corpus (vendored cel-spec `tests/simple`): target ≥ 99%
   pass of non-proto sections by Phase 5, 100% by Phase 7; every skip is
   listed with reason in `docs/cel/conformance.md`.
5. Cross-check spot samples against cel-go (docker `cel-go eval` or
   `gocel`) for semantic disputes (NaN, remainder signs, conversion
   rounding, time getters) — record verdicts in the semantics doc.
6. Property tests (Phase 3+): random numeric expressions vs a rational-
   arithmetic oracle; random list/map expressions vs a tree-walking
   reference evaluator (the RBAC interpreter pattern, ~300 LOC, test-only)
   — catches compiler/VM divergence before conformance does.
7. Fuzz (Phase 6+): `cargo fuzz` harness on the parser (crash-free) and on
   the compiler (no panics; only clean `CelError`s) — the RVM already has
   limits/budgets to keep fuzz inputs bounded.

## Effort summary

| Phase | PR | Effort | Depends on |
|-------|----|--------|------------|
| 0 Skeleton + feature | 1 | 0.5–1d | — |
| 1 Lexer | 2 | 2–4d | 0 |
| 2 Parser + AST | 3 | 4–7d | 1 |
| 3 Compiler v1 + builtins | 4 | 5–8d | 2 |
| 4 Ternary / branch rules | 5 | 3–5d | 3 |
| 5 Time + stdlib completion | 6 | 4–6d | 3 (parallel w/ 4) |
| 6 Error quality | 7 | 2–3d | 4, 5 |
| 7 Value extensions (bytes/time) | 8 | 5–8d | 6 |
| 8 Type checker (optional) | 9+ | 8–12d | 7 |
| 9 Bindings/FFI | 10+ | 3–5d | 7 |
| 10 Docs/polish | 11 | 1–2d | 5 (updated at 7) |

Critical path to a **usable, conformance-grade CEL evaluator on RVM**:
Phases 0–6 ≈ **4–7 focused weeks**. Phases 7–10 ≈ another 3–5 weeks to
full spec + bindings. The first *demonstrably working* end-to-end
expression evaluation lands at the end of Phase 3.


---

## Part VI — Implementation Status (v1, `cel-support` branch)

Phases 0–4 are complete: a working CEL frontend (lexer → parser → RVM
compiler) with the core builtins, compiling to the unmodified RVM and
verified by the smoke suite in `tests/cel/mod.rs` (9 groups, all passing
under `rvm,cel-core,std,arc,yaml` and under default features).

### What exists

- `Cargo.toml`: `cel` / `cel-core` / `cel-full` features (`cel-core`
  requires `rvm`; `cel-full` adds `regex`/`time`/`net`).
- `src/lexer.rs`: CEL token mode (`&&`, `||`, `!`, `?`, standalone `-`,
  leading-dot floats, `0x` hex, `_` separators, `u`/`U` suffix, `b`/`r`
  string prefixes). Gated on `enable_cel_tokens`; RBAC token precedence is
  preserved when both `azure-rbac` and `cel-core` are active (CEL arms are
  checked after RBAC arms).
- `src/languages/cel/{mod,ast,error,parser,compiler}.rs`: recursive-descent
  parser (ternary → `||` → `&&` → `in` → comparison → additive →
  multiplicative → unary → postfix → primary), AST, and the RVM compiler
  (flat `main` stream, `cel.*` builtin calls, function-rule branches).
- `src/builtins/cel/{mod,numbers,strings,collections,convert}.rs`: the core
  `cel.*` builtins implementing CEL's value-based error model.
- `src/cel.rs`: public API — `compile_cel(&str) -> CelProgram`,
  `CelProgram::evaluate(ctx, default)`, `evaluate_json`.
- `src/rvm/program/core.rs`: `add_literal_typed` + `typed_literal_eq`
  (type-strict literal dedup so `1`, `1u`, `1.0` stay distinct).
- `tests/cel/mod.rs`: smoke suite (literals, number semantics, logical &
  control flow, strings, collections, comprehensions & macros, variables &
  access, conversions & type, NaN & equality).

### Design decisions & deviations from Part IV

1. **`has` is a function rule, not a builtin (D19).** The VM short-circuits
   a builtin call to `Undefined` when *any* argument is `Undefined`, so a
   `cel.present` builtin could never observe a missing field. `has(e.f)` /
   `has(e[k])` therefore compiles to a `__cel_has_N` function rule whose
   guarded bodies are: body 0 `Guard(NotUndefined)` → `true`; body 1
   `Guard(Not)` → `false`. A present field (including `null`/`false`) is a
   concrete value → `true`; only `Undefined` (absent/errored) → `false`.
   `BranchRule` was generalized to `BranchKind { Ternary, Has }`.
2. **Type-strict CEL literals (D20).** `Value`/`Number` `PartialEq` is
   heterogeneous (`1 == 1u == 1.0`), which made `add_literal` dedupe distinct
   CEL numeric types into one slot (`1 + 1u == 2`). The CEL compiler uses
   `add_literal_typed`, which keeps same-variant-and-value equality; other
   compilers are unaffected (they keep using `add_literal`).
3. **Signed integer literals are lexically attached (D8).** Per the CEL
   grammar (`sign=MINUS? tok=NUM_INT`), `-9223372036854775808` is a *signed
   literal* (= `i64::MIN`), not unary negation of an overflowing magnitude.
   The parser's `unary()` consumes `-` + a non-`u` number token into one
   literal; `-42u` remains unary `Neg(uint)` (a CEL type error).
4. **String ordering.** `cel.lt/le/gt/ge` fall back to lexicographic UTF-8
   byte order for string operands (CEL orders strings; numbers use the
   number-line compare).
5. **NaN equality.** Per the spec, all NaN values compare equal
   (`double("nan") == double("nan")` → `true`); NaN orders above `+inf`.
6. **`&&` / `||` error absorption.** The RHS register is
   `CoalesceUndefinedToNull`-ed; `cel.and`/`cel.or` treat the `Null`
   sentinel as "absorbed" (the LHS decides). A non-bool operand is still an
   error.
7. **Comprehension/quantifier guards.** A non-collection target yields
   `Undefined` via `cel.select(cel.is_iterable(t), result)` (not
   `cel.and`, whose RHS must be bool). Erroring *predicates* are dropped by
   the guard (all/exists/exists_one/filter); an erroring map *transform*
   yields an `Undefined` element.
8. **Variadic `concat`** is wrapped: arguments are gathered with
   `ArrayCreate` and passed as a single list to `cel.concat`.
   **`range`** has two overloads (`cel.range1`, `cel.range`).
9. **Branch-emission fixpoint.** `finish()` emits branch bodies in a loop
   over `branches.len()` (re-checked each iteration) so branches added while
   emitting a body (nested ternaries / `has` inside a branch) also get
   bodies; a fixed `len()` snapshot left them pointing at PC 0 → infinite
   recursion at runtime.
10. **Global macro form.** `all(x in e, p)` (and `exists`/`exists_one`/
    `filter`/`map`) desugars at parse time to the method-form `Macro` with
    the container as target; only the method form (`e.all(x, p)`) was
    previously handled.

### Verification

- `cargo build --no-default-features --features rvm,cel-core,std,arc` —
  clean, zero warnings.
- `cargo test --no-default-features --features rvm,cel-core,std,arc,yaml
  --test mod` — 106/107 (the 1 failure, `regex_size_limit`, is pre-existing
  and requires the `regex` feature; it also fails on the baseline).
- `cargo test --features cel --test mod` (default = `full-opa,arc,rvm`) —
  108/108, including the pre-existing rego/RVM/value/lexer suites (no
  regressions from the shared-lexer or `add_literal_typed` changes).
- `cargo build --no-default-features --features rvm,cel-full,std,arc` —
  clean (regex/time/net paths compile).
- `cargo clippy --no-default-features --features rvm,cel-core,std,arc` —
  the new CEL code is lint-clean (module-level allows only where a
  hand-written parser/compiler necessarily indexes and does arithmetic);
  remaining warnings are pre-existing in untouched files.

### Known pre-existing baseline gaps (not caused by this work)

- `--no-default-features --features rvm` (pure no_std) fails to build:
  `indexmap` generic-arity issue in `src/rvm/program/core.rs` (39 errors on
  the baseline). CEL therefore requires `std` in v1.
- `azure_policy` without `regex` fails: `src/schema/validate.rs` imports
  `regex` unconditionally.

### Next steps (per Part V)

- Phase 5: time builtins + stdlib completion (`cel-full`), `bytes`/time
  value extensions.
- Phase 6: error-message quality (source spans/labels on `CelError`),
  `cel.matches`/`match` coverage tests.
- Conformance: vendor the cel-spec `tests/simple` corpus and drive to ≥99%.
- Property tests: random expressions vs a tree-walking reference evaluator.
