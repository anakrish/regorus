# CEL Conformance — Gap Analysis & Suite Plan

Status: **runner implemented** (`tests/cel_conformance.rs`); core v1 plus
the corpus-driven fixes below in place; 891/97/338 (pass/fail/skip) with
7 files fully green. Remaining gaps: bytes, protobuf literals, timestamp/
duration (see §4–§6).
Corpus: `google/cel-spec` (cloned at a pinned tag into `target/` by the
runner, mirroring `tests/opa.rs`).

## 1. Corpus layout

`tests/simple/testdata/*.textproto` — protobuf **text format** of
`cel.expr.conformance.test.SimpleTestFile`
(`proto/cel/expr/conformance/test/simple.proto`):

```
SimpleTestFile { name, description, section[] }
SimpleTestSection { name, description, test[] }
SimpleTest {
  name, description
  expr                    # required; the CEL source
  disable_macros          # (0 tests use this)
  check_only              # check-phase only (skip)
  type_env / container / locale   # checker/namespace (ignore)
  bindings { key, value } # eval-phase variable bindings -> our context
  oneof result_matcher {
    value                 # expected cel.expr.Value (default: true)
    typed_result          # check phase (skip)
    eval_error            # expect a CEL error (any error matches)
    any_eval_errors       # (0 tests)
    unknown / any_unknowns# unknown propagation (skip)
  }
}
```

**Two textproto styles coexist** and the parser must handle both:

| Style | Files |
|---|---|
| multi-line `section {` / `test {` | basic, comparisons, conversions, dynamic, enums, fields, fp_math, integer_math, lists, logic, macros, macros2, namespace, network_ext, parse, plumbing, proto2, proto3, string, timestamps, type_deduction, wrappers |
| compact `section: {` / `test: {` | bindings_ext, block_ext, encoders_ext, lists_ext, math_ext, optionals, proto2_ext, string_ext |

`cel.expr.Value` variants used: `null_value`, `bool_value`, `int64_value`,
`uint64_value`, `double_value`, `string_value`, `bytes_value`, `list_value`,
`map_value { entries { key, value } }`, `struct_value` (protobuf only).

Semantics notes for the runner:
- **Unspecified `result_matcher` means the expression must evaluate to
  `true`.**
- `eval_error` matches *any* error (we report one CEL error value; message
  content is not compared).
- Value equality: order-agnostic maps; **any NaN matches any NaN** in the
  *matcher* (our engine produces one canonical NaN, so plain comparison is
  fine).
- `bindings` values may reference protobuf types; those tests fail on value
  construction and are expected-to-fail (see §5).

## 2. Runner (implemented; mirrors `--test opa`)

- `tests/cel_conformance.rs` — `harness = false, test = false` binary
  (`[[test]] name = "cel_conformance"`, `required-features = ["cel-full"]`),
  `cargo test --features cel-full --test cel_conformance [file ...]
  [--test-suite-path DIR]`.
- Clones `https://github.com/google/cel-spec` at the pinned tag into
  `target/cel-spec/branch/<tag>` (or uses `--test-suite-path`).
- Parses every `tests/simple/testdata/*.textproto` with a small hand-rolled
  textproto reader (no `prost` dependency): it only needs the fields above
  and must accept both `field {` and `field: {` styles, multi-line and
  adjacent-concatenated strings, nested messages, `[...]` repeated-field
  shorthand, and the `google.protobuf.Any` entry shorthand
  (`[type_url] { … }`, skipped as out of scope).
- For each test: build the context from `bindings` (dotted keys are
  synthesized as nested objects, longest-prefix-wins), `compile_cel(expr)`,
  `evaluate`; compare against `value` (NaN-aware, order-insensitive maps),
  or expect error for `eval_error` (or `true` when no matcher).
- **Pass-list `tests/cel.passing`** (committed, file-granular, like
  `tests/opa.passing`): a file is "passing" iff all of its runnable tests
  pass. Fresh results written to `target/cel.passing` for diffing.
- Per-file report: `PASS/FAIL counts`, section breakdown, and a "missing
  function" aggregation (like OPA's) to drive the backlog.
- Auto-skip (reported, not counted): `check_only`/`typed_result` tests,
  `unknown`/`any_unknowns` matchers, tests whose `container` references a
  proto package, and `bindings` values of protobuf types.

## 3. Supported (core, v1)

- Literals: int (decimal/hex/underscore/suffix-`u`/signed incl.
  `-9223372036854775808`), uint, double (exponent, leading dot), strings
  (`"`, `'`, raw `r"…"`/`R"…"`, **triple-quoted** `'''…'''`/`"""…"""`,
  escapes `\? \a \b \f \n \r \t \v \xHH \XHH \uHHHH \ooo`, surrogate
  rejection; raw control characters allowed unescaped except NUL/LF/CR),
  `true/false/null`. List/map literals up to 32 elements/entries (chunked
  past the VM's 8-argument builtin cap).
- Operators: `+ - * / %` (`%` is integer-only per spec; strict i64/u64,
  checked), unary `-`, `== != < <= > >=` (number-line numerics,
  **booleans order `false < true`**, UTF-8 byte string order, structural
  list/map; **NaN `==`/`!=` per spec**), `&& || !` with the spec's
  *commutative* error absorption (`false && _`/`_ && false` → false;
  `true || _`/`_ || true` → true; otherwise any error propagates), `in`,
  ternary `?:`, list/map indexing and field selection (chained,
  **backtick-quoted field names** `m.`/api/v1``), `has(field)` incl.
  chains. Map key rules: literal keys and lookups are `int`/`uint`/
  `bool`/`string` (double keys error; an integral double lookup key is
  normalized, `{3u: 3.0}[3.0]` → `3.0`).
- Values: list, map (incl. `{}`/`[]`, dynamic keys), null, error (as
  `Undefined`); heterogeneous runtime equality.
- Macros: `all/exists/exists_one/filter/map` in global and method form;
  `map` 2- and 3-arg (filter+transform); list and map comprehensions
  `[x | v in e, p…]`, `{k: v | v in e, p…}`. **Spec error semantics**:
  predicates/transforms that error propagate — `all` errors unless some
  predicate is false, `exists` unless some is true, `exists_one` on any
  error, `filter`/`map`/comprehensions on any error (folded into a state
  register per iteration; `false`/`true` still absorb per the spec).
- Builtins (registered as `cel.*`): `size` (int-typed), `append`, `subList`,
  `range(n)`/`range(a,b)`, `isEmpty`, `get`, `merge`, `values`, `index`;
  `contains`, `startsWith`, `endsWith`, `trim`, `replace`, `split`,
  `concat`, `upper/lower` (non-spec aliases), `quote`, `padStart/padEnd`,
  `trimPrefix/trimSuffix`; `int/uint/double/string/bool/type`,
  **`dyn`** (identity dynamic cast); `bool(string)` accepts the corpus
  set (`true/True/TRUE/t/1`, `false/False/FALSE/f/0`); `ip/
  ip_address/email` (net feature); `matches/match` (**`regex` feature
  only**).
- Comments: `//`, `/* */`, `#` — including between any two tokens
  (`.// c
cel`).
- `input` binding (VM input value); context variables.

## 4. Gaps

### 4.1 Confirmed semantic deviations (bugs, corpus-visible)

| # | Gap | Status |
|---|---|---|
| S1 | `NaN == NaN` was `true`; spec & corpus require `false` (`0.0/0.0 == 0.0/0.0` → false, `!=` → true, `1 == NaN` → false) | **fixed** (`heterogeneous_eq` NaN short-circuit) |
| S2 | Map-target macros bind the variable to **values**; spec binds to **keys** (`{1: 2}.all(k, k == 1)` → false now, must be true) | **fixed** (`cel.entry` dispatch: key for maps, element otherwise) |
| S3 | NaN in `< <= > >=` orders NaN above `+inf` (total order) instead of IEEE "all false". Not exercised by the corpus; keep as documented deviation or align | open (low priority) |
| S4 | `&&`/`\|\|` error absorption was LHS→RHS only; spec is *commutative* (`1/0 != 0 && true` must be an **error**, `x \|\| true` is `true`, `error \|\| false` is an **error**) | **fixed** (both operands coalesced; `false`/`true` absorbs on either side) |
| S5 | Macro predicate/transform errors were treated as `false` (v1 deviation); spec propagates them (`[1,2,3].all(e, e/0 != 17)` → error) | **fixed** (3-valued folds: `cel.all_fold`/`exists_fold`/`exists_one_fold`/`filter_fold` + `*_finish`) |

### 4.2 Missing standard functions

| Module | Missing | Notes |
|---|---|---|
| strings | `lowerAscii`, `upperAscii` (spec names; we have non-spec `lower`/`upper`), `trimLeft`, `trimRight`, `asciiValue`, `unicodeCodepoint`, `unicodeUtf8`, `replaceAll` (re), `splitAll` (re) | `matches`/`match` exist under `regex` feature |
| lists | `remove`, `zip`; `range` 3-arg (step) | |
| maps | `keys` | `values`/`merge` exist |
| conversions | `list()`, `map()`, `bytes()`, `timestamp()`, `duration()` | `dyn()` now implemented (identity cast) |
| math (std) | `abs`, `ceil`, `floor`, `sqrt`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `exp`, `ln`, `log` | not exercised by core files (only via `math.*` in math_ext) |
| macros | `existsOne` (camelCase method form), `transformList`, `transformMap` (new-spec map/list transforms, incl. filter forms) | `exists_one` global form works |
| timestamps | `now`, `date`, `getDate/getDayOfWeek/…`, `getSeconds/…`, `add`, `duration`/`timestamp` arithmetic | whole type unsupported |

### 4.3 Unsupported syntax

- `bytes` literals `b"…"`/`b'…'` (explicit compile error in v1)
- string interpolation `"a \((1+2)) b"`
- package-qualified calls `math.abs(-5)`, `optional.of(…)` (no namespace
  resolution in the parser)
- protobuf message literals `TestAllTypes{…}` and field access on messages
- `has(f(x).y)` / `has(x[y]z)` — `has` requires an identifier-rooted field
  chain or single index (verify & document exact bound)
- user-defined functions, function declarations/overloads, imports
- `cel.block([...], expr)` + `cel.index(i)`, `cel.bind(v, e, body)`
  (extension constructs)
- `optional` type methods (`optional.of(…).hasValue()`, `.orValue(…)`,
  `.optMap(…)`, …)

### 4.4 Unsupported value types

protobuf messages (incl. `google.protobuf.Value`), enums, `timestamp`,
`duration`, `bytes`, `optional`, well-known wrappers
(`google.protobuf.Int64Value` …). Any test referencing these fails on
parse/value construction.

### 4.5 Out of scope for an interpreter without a checker

- check phase: `check_only`, `typed_result`, `type_env` (type_deduction)
- unknown-value propagation (`unknown`, `any_unknowns`; corpus file is empty)
- `container`/namespace resolution, `locale`

## 5. Per-file feasibility (v1)

Counts from the corpus (pinned rev). "runnable" = tests not requiring
proto/bytes/check-phase features.

| File | tests | proto/msglit | bytes | error-matcher | Verdict |
|---|---:|---:|---:|---:|---|
| basic | 43 | 0 | 2 | 2 | runnable (2 bytes fail) |
| bindings_ext | 8 | 2 | 0 | 0 | skip (`cel.bind`) |
| block_ext | 37 | 1 | 0 | 0 | skip (`cel.block`) |
| comparisons | 406 | 44+72 | 41 | 17 | runnable core; ~157 proto/bytes fail |
| conversions | 109 | 0 | 6 | 11 | mostly runnable; `bytes/timestamp/duration()` fail |
| dynamic | 226 | 153+208 | 11 | 25 | mostly skip (`dyn()` + proto) |
| encoders_ext | 4 | 0 | 2 | 0 | skip (base64 + bytes) |
| enums | 85 | 82+30 | 0 | 10 | skip (proto enums) |
| fields | 60 | 0 | 8 | 16 | mostly runnable (has/fields) |
| fp_math | 30 | 0 | 0 | 1 | runnable (float ops + NaN) |
| integer_math | 64 | 0 | 0 | 19 | runnable |
| lists | 39 | 0 | 0 | 7 | mostly runnable (`dyn(` fails: 22) |
| lists_ext | 52 | 0 | 0 | 10 | skip (`sort/slice/flatten/…`) |
| logic | 30 | 0 | 0 | 9 | runnable (short-circuit semantics) |
| macros | 44 | 0 | 0 | 6 | runnable after S2 (map-target keys) |
| macros2 | 46 | 0 | 0 | 8 | skip (`transformMap/transformList/existsOne`) |
| math_ext | 197 | 0 | 1 | 17 | skip (`math.*` namespace + `dyn`) |
| namespace | 14 | 11 | 0 | 0 | skip (imports) |
| network_ext | 69 | 0 | 0 | 9 | partial: `ip()` exists; `cidr/containsIP/…` missing |
| optionals | 70 | 11+11 | 0 | 3 | skip (optional type) |
| parse | 219 | 20+20 | 29 | 0 | mostly runnable (deep nesting); bytes/msglit fail |
| plumbing | 5 | 0 | 0 | 1 | runnable |
| proto2 | 118 | 97+103 | 2 | 6 | skip |
| proto2_ext | 18 | 0+5 | 0 | 0 | skip |
| proto3 | 85 | 82+83 | 2 | 6 | skip |
| string | 51 | 0 | 6 | 0 | runnable **with `regex` feature** (9 `matches`) |
| string_ext | 216 | 0 | 0 | 53 | skip (`indexOf/substring/charAt/join/format/…`) |
| timestamps | 78 | 0 | 0 | 16 | skip |
| type_deduction | 47 | 7+7 | 0 | 0 | skip (check phase) |
| unknowns | 0 | — | — | — | empty file |
| wrappers | 36 | 36+36 | 2 | 0 | skip (proto wrappers) |

**Current results** (runner implemented; pinned corpus v0.25.3;
`cargo test --features cel-full --test cel_conformance`):

| File | PASS | FAIL | SKIP |
|---|---:|---:|---:|
| basic | 40 | 0 | 3 |
| comparisons | 313 | 48 | 45 |
| conversions | 77 | 6 | 26 |
| dynamic | 18 | 33 | 175 |
| fields | 57 | 2 | 1 |
| fp_math | 30 | 0 | 0 |
| integer_math | 64 | 0 | 0 |
| lists | 39 | 0 | 0 |
| logic | 30 | 0 | 0 |
| macros | 44 | 0 | 0 |
| parse | 129 | 6 | 84 |
| plumbing | 5 | 0 | 0 |
| string | 45 | 2 | 4 |
| **TOTAL** | **891** | **97** | **338** |

Committed pass-list (`tests/cel.passing`, 100%-green files): `basic`,
`fp_math`, `integer_math`, `lists`, `logic`, `macros`, `plumbing`.

The 97 failures decompose into exactly the three remaining gap families:
protobuf message literals/wrappers (~61: `dynamic`, `eq_wrapper`,
`whitespace`/`comments` proto exprs, `google.protobuf.Value{}`),
`bytes` literals/type (~30: `b'…'` comparisons/conversions/sizes), and
`timestamp`/`duration` (5: identity/`int`/`dyn` conversions). The runner
also synthesizes the corpus's dotted binding names (`a.b.c`) as nested
objects with longest-prefix-wins merge, and skips per-test anything that
needs proto containers, `check`-phase matchers, or unknown-value
matchers.

## 6. Backlog ordering (suggested)

Done in order: S1 (NaN eq) → S2 (map-target keys) → S4 (commutative
`&&`/`||`) → S5 (macro error folds) → `dyn()` → triple-quoted strings,
`\XHH` escapes, raw control chars, backtick fields → bool ordering,
map key-type rules, 32-element literals.

1. **bytes** type + literals (`b"…"`, `size`, `==`/`<` byte order,
   `bytes`/`string` conversions) — the largest remaining unlock
   (~30 tests across `comparisons`, `conversions`, `fields`, `string`,
   `parse`; unblocks `encoders_ext`). Needs a `Value::Bytes` variant or
   equivalent representation — cross-cutting core change.
2. **Protobuf message literals** `TestAllTypes{…}` + wrapper types
   (~61 tests: `dynamic`, `comparisons/eq_wrapper`, `parse` proto exprs)
   — needs a proto type model (types, fields, `.field` access, `==`).
3. `timestamp`/`duration` type + conversions (5 tests; unblocks the
   `timestamps` file entirely).
4. `list()`/`map()`/`keys` conversions; `lowerAscii`/`upperAscii` name
   mapping; `trimLeft`/`trimRight`; `substring`, `asciiValue`.
5. Math core (`abs/ceil/floor/sqrt/ln/log/exp` + `math.*` namespaced
   calls if we add namespace resolution).
6. `existsOne`/`transformList`/`transformMap`.
7. `cel.bind`/`cel.block` (bindings_ext, block_ext).
8. timestamps/durations + protobuf: out of v1 scope.
