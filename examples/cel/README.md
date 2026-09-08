# CEL examples

Example CEL expressions for the [`cel-eval`](../regorus) subcommand of the
`regorus` example binary, along with the JSON/YAML data they consume.

Build once:

```sh
cargo build --features cel,yaml --example regorus
```

Then run each example (`regorus` = `target/debug/examples/regorus`):

| Example | Command | Result |
|---|---|---|
| `arithmetic.cel` | `regorus cel-eval -f examples/cel/arithmetic.cel -d examples/cel/data/context.json` | `11` |
| `strings.cel` | `regorus cel-eval -f examples/cel/strings.cel -d examples/cel/data/context.json` | `"CEL ROCKS \| c \| xel"` |
| `collections.cel` | `regorus cel-eval -f examples/cel/collections.cel -d examples/cel/data/context.json` | `58` |
| `control_flow.cel` | `regorus cel-eval -f examples/cel/control_flow.cel -d examples/cel/data/context.json` | `"big"` |
| `comprehensions.cel` | `regorus cel-eval -f examples/cel/comprehensions.cel --input examples/cel/data/order.yaml` | `true` |
| `conversions.cel` | `regorus cel-eval -f examples/cel/conversions.cel` | `true` |

Inline expressions work the same way without `-f`:

```sh
regorus cel-eval '1 + 2 * 3'                                  # 7
regorus cel-eval 'has(p.name) ? p.name : "n/a"' -d p.json     # p.name or "n/a"
```

`-d/--data` may be given multiple times; each top-level key of the file
becomes a CEL variable. `--input` binds the file's value to the conventional
`input` variable.

## Notes on supported CEL (v1)

- Numbers are 64-bit: `int` (i64), `uint` (u64), `double` (f64). They are
  distinct types — `1 + 1u` is a type error. Integer `/` truncates toward
  zero; overflow is an error.
- Lists, maps, `has()`, `in`, ternary, comprehensions (`[x | x in e, p]`,
  `{k: v | x in e, p}`), and the `all`/`exists`/`exists_one`/`filter`/`map`
  macros are supported (method form `e.all(x, p)` as well as `all(x in e, p)`).
- Runtime errors evaluate to an error value rather than panicking; a
  top-level error is reported as `CEL runtime error`.
- Not yet supported: user-defined functions and imports, `bytes`, protobuf
  types, and string interpolation.
