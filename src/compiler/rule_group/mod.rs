// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in Rego→Rego rule grouping (`bench-rule-group`).
//!
//! Mechanical policy translations often emit many definitions of one complete
//! rule that differ only in constants (one rule per source permit). This pass
//! rewrites such groups into one definition that looks the varying constant up
//! in a literal table, plus small helper *functions* for relation joins. It runs
//! on parsed modules before analysis; the rewritten module is produced as Rego
//! text and parsed again, so the scheduler, hoister, RVM compiler and VM see
//! ordinary Rego.
//!
//! Eligibility (all must hold for every member of a group):
//! * G1 complete rule with a plain `name` head (no functions, partial rules,
//!   bracketed or dotted heads); G2 exactly one body, no `else`;
//! * G3 the head value is a scalar literal and equal across the group, so
//!   conflicts between different values are preserved; `default` is untouched;
//! * G4 no `with`; G5 every conjunct is classified by an allowlist (see
//!   [`Class`]); G6 at least four members, which must be consecutive
//!   definitions of the rule: any other definition in between ends the group,
//!   since skipping it (or running it in another order) is observable through
//!   host calls and errors; G7 module without
//!   `__target__` (Rego v0 modules get `import future.keywords.if` and
//!   `import future.keywords.in` on their package line, since the generated
//!   text uses both keywords; a module that uses them as identifiers then
//!   fails to parse and the engine falls back to the original); G8 conjuncts
//!   align positionally and are textually identical modulo scalar literals
//!   ("holes").
//!
//! Patterns:
//! * P1 `x == c` discriminator becomes `x in {c...}` (no other varying
//!   constants), or a table lookup `row := {c: ...}[x]`. The lookup is placed
//!   at the discriminator or at the first conjunct that needs `row`,
//!   whichever comes first.
//! * P2 conjuncts without varying constants are emitted once; textual
//!   duplicates inside a grouped body are dropped. Lowering also drops those
//!   of a single definition: the first copy passed, so the second one is
//!   true, raises nothing and calls no host function.
//! * P3 a constant equal to the row's discriminator is read from the table
//!   (never from `x` itself: `5.0` vs `5`).
//! * P4 relation discriminator: `f(x, c)` where `f` has exactly the two
//!   definitions `f(a, b) if a == b` and `f(a, b) if data.R[a][b]`
//!   (treated directly here instead of inlining `f`; the reflexive arm is
//!   preserved).
//! * P5 rows identical except for a numeric threshold `e OP k` collapse to the
//!   weakest `k`.
//! * P6 the discriminator is the candidate with the most distinct constants
//!   (ties prefer P1, then source order), i.e. with the fewest rows per key;
//!   if that one cannot be used, the next one is tried. Other varying
//!   constants become row columns of the table.
//!
//! Errors: arithmetic (`MayFatal`) can raise a fatal `NumericOverflow`, which
//! a lookup that runs before it could suppress. Such a group is accepted only
//! if one definition is *weakest*: it passes every varying conjunct before the
//! discriminator that any other definition passes (`e + i < c` with the
//! smallest `i`). That definition is kept and runs after the group, if the
//! group fails, so it raises what any of the definitions would have raised.
//! (If the group succeeds, all that arithmetic succeeded.)
//!
//! Call depth: generated helpers never nest calls deeper than the definitions
//! they replace.
//!
//! Instruction cost (lowering only): a lowered body never needs more
//! instructions than the definitions it replaces, on any path. Relation keys
//! are probed in definition order, and conjuncts only move before a join while
//! a static bound shows that the avoided definitions pay for them. A join on a
//! relation that is not the first varying conjunct reaches rows that the
//! original rejects earlier, so that first one must be a relation too (its
//! call costs more than the inlined test), and the operands of the per-row
//! relations are computed once, before the join. It usually
//! needs fewer, so a program may finish under an instruction limit that the
//! original exceeds. Conversely, if the original raises an overflow close to
//! the limit, a group with a fallback may report the limit instead. The text
//! rewrite has no such bound. The VM skips join rows that cannot match but
//! charges their instructions (`rvm/vm/join_rows.rs`).

use crate::ast::{
    ArithOp, AssignOp, BoolOp, Expr, ExprRef, Literal, LiteralStmt, Module, Ref, Rule, RuleBody,
    RuleHead,
};
use crate::lexer::Span;
use crate::value::Value;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

#[cfg(test)]
mod tests;

const MIN_GROUP: usize = 4;
const MAX_ROWS: usize = 4096;
/// Static user-function nesting allowed below a grouped rule; the VM's default
/// native call depth is 16.
const MAX_STATIC_CALL_DEPTH: usize = 12;
/// Relation key sets up to this size are probed one by one: the text rewrite
/// walks the data for larger ones, lowering tests membership in an array
/// instead of a set for smaller ones.
pub const SMALL_KEY_SET: usize = 8;
/// Conjuncts, constants and loop elements planned for one policy (all
/// modules); definitions beyond the budget are left as is.
const PLAN_BUDGET: usize = 65_536;
const HOLE: char = '\u{1}';
/// Prefix reserved for generated identifiers.
pub const PREFIX: &str = "__rg_";

/// Result of [`rewrite`].
#[derive(Debug, Default)]
pub struct RewriteOutput {
    /// `(module index, new Rego source)` for every module that changed.
    pub modules: Vec<(usize, String)>,
    /// Human readable report: one line per grouped or skipped rule.
    pub report: Vec<String>,
}

/// Conjunct classification (allowlist; anything else is `Opaque`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// `==`, `!=`, `in`, `input`/`data` refs, locals, literals.
    #[default]
    Pure,
    /// Comparisons, `count`, calls to eligible user functions.
    OrdinaryErr,
    /// Arithmetic; overflow aborts evaluation.
    MayFatal,
    /// Anything else; the definition is never touched.
    Opaque,
}

#[derive(Default)]
struct Acc {
    class: Class,
    depth: usize,
    uses: BTreeSet<String>,
    why: Option<String>,
}

impl Acc {
    fn bump(&mut self, class: Class) {
        if class > self.class {
            self.class = class;
        }
    }

    fn opaque(&mut self, why: &str) {
        self.bump(Class::Opaque);
        if self.why.is_none() {
            self.why = Some(why.to_string());
        }
    }
}

#[derive(Clone)]
struct Hole<'a> {
    start: u32,
    text: String,
    value: Value,
    /// The literal (or, for an expanded `some v in const`, the `v...` chain).
    node: &'a ExprRef,
}

struct Conj<'a> {
    stmt: &'a LiteralStmt,
    template: String,
    holes: Vec<Hole<'a>>,
    class: Class,
    depth: usize,
    binds: Option<String>,
    uses: BTreeSet<String>,
    /// Follows an expanded `some v in const` and may raise: it must still
    /// run inside a loop frame, after every conjunct that preceded it.
    in_loop: bool,
}

impl Conj<'_> {
    fn render(&self, subst: &BTreeMap<usize, String>) -> String {
        let mut out = String::new();
        for (i, piece) in self.template.split(HOLE).enumerate() {
            if let Some(h) = i.checked_sub(1) {
                if let Some(s) = subst.get(&h) {
                    out.push_str(s);
                } else if let Some(hole) = self.holes.get(h) {
                    out.push_str(&hole.text);
                }
            }
            out.push_str(piece);
        }
        out
    }

    fn text(&self) -> String {
        self.render(&BTreeMap::new())
    }

    fn hole_at(&self, e: &Expr) -> Option<usize> {
        self.holes
            .iter()
            .position(|h| core::ptr::eq::<Expr>(&**h.node, e))
    }

    /// Whether a loop-variable chain hole lies inside `e` (literal holes in a
    /// discriminator operand are ordinary constants).
    fn has_hole_in(&self, e: &Expr) -> bool {
        let span = e.span();
        self.holes
            .iter()
            .any(|h| !is_scalar(h.node) && h.start >= span.start && h.start < span.end)
    }
}

struct Row<'a> {
    idx: usize,
    conjs: Vec<Conj<'a>>,
    /// Built from one element of `some v in const` (holes are `v` chains).
    synthetic: bool,
}

impl Row<'_> {
    fn hole_text(&self, ci: usize, hi: usize) -> Option<&str> {
        self.conjs
            .get(ci)
            .and_then(|c| c.holes.get(hi))
            .map(|h| h.text.as_str())
    }

    fn hole_value(&self, ci: usize, hi: usize) -> Option<&Value> {
        self.conjs
            .get(ci)
            .and_then(|c| c.holes.get(hi))
            .map(|h| &h.value)
    }

    fn all_hole_texts_except(&self, skip: (usize, usize)) -> Vec<&str> {
        let mut out = Vec::new();
        for (ci, c) in self.conjs.iter().enumerate() {
            for (hi, h) in c.holes.iter().enumerate() {
                if (ci, hi) != skip {
                    out.push(h.text.as_str());
                }
            }
        }
        out
    }
}

enum Disc<'a> {
    P1 {
        x: String,
        xe: &'a ExprRef,
    },
    P4 {
        x: String,
        xe: &'a ExprRef,
        path: String,
        base: &'a ExprRef,
    },
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
struct Plan<'a> {
    /// Rule paths inlined by the plan.
    keep: Vec<String>,
    members: Vec<usize>,
    /// Member that also runs unchanged after the group (see "Errors").
    fallback: Option<usize>,
    text: String,
    summary: String,
    lower: Vec<LItem<'a>>,
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
/// Source of a hole's value in a lowered body.
#[derive(Clone, Debug)]
pub enum Slot {
    /// The same constant in every row.
    Const(Value),
    /// Column `j` of the current table row.
    Col(usize),
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
/// A conjunct compiled as is, except that each listed hole expression is
/// replaced by its slot value.
#[derive(Clone, Debug)]
pub struct LStmt<'a> {
    pub stmt: &'a LiteralStmt,
    pub holes: Vec<(&'a ExprRef, Slot)>,
    /// `f(a, b)` with `f` a relation over `base` (`a == b` or `base[a][b]`):
    /// `(a, b, base)`, compiled inline.
    pub relation: Option<(&'a ExprRef, &'a ExprRef, &'a ExprRef)>,
    /// Run inside a loop frame (see `Conj::in_loop`).
    pub in_loop: bool,
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
/// One step of a lowered rule body (executed in order).
#[derive(Clone, Debug)]
pub enum LItem<'a> {
    Stmt(LStmt<'a>),
    /// P1 in place: `x in set`.
    InSet {
        x: &'a ExprRef,
        set: Value,
    },
    /// P1 table: `row := table[x]` (must be defined); columns are `row` itself
    /// (`width == 1`) or `row[j]`, and stay available to later items.
    Table {
        x: &'a ExprRef,
        table: Value,
        width: usize,
    },
    /// P4/P6 relation join: some row, in definition order, with `x == k` or
    /// `base[x][k]` that satisfies `per_row`. `rows` is the array of keys `k`
    /// or, if there are row columns, of `[k, columns...]`.
    Relation {
        x: &'a ExprRef,
        base: &'a ExprRef,
        rows: Value,
        per_row: Vec<LStmt<'a>>,
        /// Compute the operands of the relations in `per_row` once, before
        /// the join (fails if one is undefined).
        operands_first: bool,
    },
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
/// A rule group lowered by the RVM compiler: the definitions in `members`
/// are replaced by one definition (emitted at the first member) whose body
/// runs `items`.
#[derive(Clone, Debug)]
pub struct Lowered<'a> {
    pub members: Vec<&'a Rule>,
    /// Member that is also compiled unchanged, as the next definition.
    pub fallback: Option<&'a Rule>,
    pub items: Vec<LItem<'a>>,
    /// Rules inlined by the lowering (compiled anyway so that conflicts with
    /// base data are still detected).
    pub keep_rules: Vec<String>,
}

const fn is_scalar(e: &Expr) -> bool {
    matches!(
        *e,
        Expr::String { .. }
            | Expr::RawString { .. }
            | Expr::Number { .. }
            | Expr::Bool { .. }
            | Expr::Null { .. }
    )
}

const fn scalar_value(e: &Expr) -> Option<&Value> {
    match *e {
        Expr::String { ref value, .. }
        | Expr::RawString { ref value, .. }
        | Expr::Number { ref value, .. }
        | Expr::Bool { ref value, .. }
        | Expr::Null { ref value, .. } => Some(value),
        _ => None,
    }
}

fn var_name(e: &Expr) -> Option<&str> {
    match *e {
        Expr::Var { ref span, .. } => Some(span.text()),
        _ => None,
    }
}

fn value_str(v: &Value) -> Option<&str> {
    match *v {
        Value::String(ref s) => Some(s),
        _ => None,
    }
}

fn idx(n: u32) -> Option<usize> {
    usize::try_from(n).ok()
}

/// Static components of a reference (`a.b["c"]`), `None` if any part is dynamic.
pub fn ref_path(e: &Expr) -> Option<Vec<String>> {
    match *e {
        Expr::Var { ref span, .. } => Some(alloc::vec![span.text().to_string()]),
        Expr::RefDot {
            ref refr,
            ref field,
            ..
        } => {
            let mut p = ref_path(refr)?;
            p.push(field.0.text().to_string());
            Some(p)
        }
        Expr::RefBrack {
            ref refr,
            ref index,
            ..
        } => match scalar_value(index).and_then(value_str) {
            Some(s) => {
                let mut p = ref_path(refr)?;
                p.push(s.to_string());
                Some(p)
            }
            _ => None,
        },
        _ => None,
    }
}

enum Part<'e> {
    Static(String),
    Dynamic(&'e Expr),
}

/// Split a reference chain into its root expression and components.
fn flatten(e: &Expr) -> (&Expr, Vec<Part<'_>>) {
    let mut parts = Vec::new();
    let mut cur = e;
    loop {
        match *cur {
            Expr::RefDot {
                ref refr,
                ref field,
                ..
            } => {
                parts.push(Part::Static(field.0.text().to_string()));
                cur = refr;
            }
            Expr::RefBrack {
                ref refr,
                ref index,
                ..
            } => {
                match scalar_value(index).and_then(value_str) {
                    Some(s) => parts.push(Part::Static(s.to_string())),
                    _ => parts.push(Part::Dynamic(index)),
                }
                cur = refr;
            }
            _ => break,
        }
    }
    parts.reverse();
    (cur, parts)
}

type RawHole<'e> = (u32, u32, Option<Value>, &'e ExprRef);

/// Static path below the loop variable `var` if `e` is `var` or a static
/// reference chain rooted at it.
fn var_chain(e: &Expr, var: &str) -> Option<Vec<String>> {
    let (root, parts) = flatten(e);
    if var_name(root) != Some(var) {
        return None;
    }
    parts
        .into_iter()
        .map(|p| match p {
            Part::Static(s) => Some(s),
            Part::Dynamic(_) => None,
        })
        .collect()
}

/// Value of a constant literal expression.
fn const_value(e: &Expr) -> Option<Value> {
    match *e {
        Expr::String { ref value, .. }
        | Expr::RawString { ref value, .. }
        | Expr::Number { ref value, .. }
        | Expr::Bool { ref value, .. }
        | Expr::Null { ref value, .. } => Some(value.clone()),
        Expr::Array { ref items, .. } => {
            let items: Option<Vec<Value>> = items.iter().map(|i| const_value(i)).collect();
            Some(Value::from(items?))
        }
        Expr::Set { ref items, .. } => {
            let items: Option<BTreeSet<Value>> = items.iter().map(|i| const_value(i)).collect();
            Some(Value::from(items?))
        }
        Expr::Object { ref fields, .. } => {
            let fields: Option<BTreeMap<Value, Value>> = fields
                .iter()
                .map(|f| Some((const_value(&f.1)?, const_value(&f.2)?)))
                .collect();
            Some(Value::from(fields?))
        }
        _ => None,
    }
}

/// `v.<key>` (a string key) as the VM indexes it: an object field, the key
/// itself for a set containing it, else undefined.
fn field_of(v: &Value, key: &str) -> Value {
    let key = Value::from(key);
    match *v {
        Value::Object(ref o) => o.get(&key).cloned().unwrap_or(Value::Undefined),
        Value::Set(ref s) if s.contains(&key) => key,
        _ => Value::Undefined,
    }
}

/// The single non-`else` body of a definition.
fn single_body(rule: &Rule) -> Result<&RuleBody, String> {
    let Rule::Spec { ref bodies, .. } = *rule else {
        return Err("default rule".into());
    };
    let [ref body] = *bodies.as_slice() else {
        return Err("more than one body or `else`".into());
    };
    if body.is_else || body.assign.is_some() {
        return Err("`else` body".into());
    }
    Ok(body)
}

/// Canonical Rego text of a value (compared like source text of literal
/// holes); sets and arrays stay distinct.
fn value_text(v: &Value) -> String {
    let join = |items: Vec<String>| items.join(", ");
    match *v {
        Value::Array(ref a) => format!("[{}]", join(a.iter().map(value_text).collect())),
        Value::Set(ref s) if s.is_empty() => "set()".into(),
        Value::Set(ref s) => format!("{{{}}}", join(s.iter().map(value_text).collect())),
        Value::Object(ref o) => format!(
            "{{{}}}",
            join(
                o.iter()
                    .map(|(k, item)| format!("{}: {}", value_text(k), value_text(item)))
                    .collect()
            )
        ),
        _ => v.to_json_str_compact().unwrap_or_else(|_| format!("{v:?}")),
    }
}

/// An expression whose evaluation never raises an error: literals,
/// variables, references and collections of those.
fn pure_shape(e: &Expr) -> bool {
    match *e {
        Expr::String { .. }
        | Expr::RawString { .. }
        | Expr::Number { .. }
        | Expr::Bool { .. }
        | Expr::Null { .. }
        | Expr::Var { .. } => true,
        Expr::RefDot { ref refr, .. } => pure_shape(refr),
        Expr::RefBrack {
            ref refr,
            ref index,
            ..
        } => pure_shape(refr) && pure_shape(index),
        Expr::Array { ref items, .. } | Expr::Set { ref items, .. } => {
            items.iter().all(|i| pure_shape(i))
        }
        Expr::Object { ref fields, .. } => {
            fields.iter().all(|f| pure_shape(&f.1) && pure_shape(&f.2))
        }
        _ => false,
    }
}

/// Holes of an expression: scalar literals, or (with `var`) maximal static
/// reference chains rooted at the loop variable `var`.
fn collect_holes<'e>(e: &'e ExprRef, var: Option<&str>, out: &mut Vec<RawHole<'e>>) {
    if let Some(v) = var {
        if var_chain(e, v).is_some() {
            out.push((e.span().start, e.span().end, None, e));
            return;
        }
    }
    match **e {
        Expr::String { ref value, .. }
        | Expr::RawString { ref value, .. }
        | Expr::Number { ref value, .. }
        | Expr::Bool { ref value, .. }
        | Expr::Null { ref value, .. } => {
            if var.is_none() {
                out.push((e.span().start, e.span().end, Some(value.clone()), e));
            }
        }
        Expr::Array { ref items, .. } | Expr::Set { ref items, .. } => {
            for i in items {
                collect_holes(i, var, out);
            }
        }
        Expr::Object { ref fields, .. } => {
            for field in fields {
                collect_holes(&field.1, var, out);
                collect_holes(&field.2, var, out);
            }
        }
        Expr::Call {
            ref fcn,
            ref params,
            ..
        } => {
            collect_holes(fcn, var, out);
            for p in params {
                collect_holes(p, var, out);
            }
        }
        Expr::UnaryExpr { ref expr, .. } => collect_holes(expr, var, out),
        Expr::RefDot { ref refr, .. } => collect_holes(refr, var, out),
        Expr::RefBrack {
            ref refr,
            ref index,
            ..
        } => {
            collect_holes(refr, var, out);
            collect_holes(index, var, out);
        }
        Expr::BinExpr {
            ref lhs, ref rhs, ..
        }
        | Expr::BoolExpr {
            ref lhs, ref rhs, ..
        }
        | Expr::ArithExpr {
            ref lhs, ref rhs, ..
        }
        | Expr::AssignExpr {
            ref lhs, ref rhs, ..
        } => {
            collect_holes(lhs, var, out);
            collect_holes(rhs, var, out);
        }
        Expr::Membership {
            ref key,
            ref value,
            ref collection,
            ..
        } => {
            if let Some(ref k) = *key {
                collect_holes(k, var, out);
            }
            collect_holes(value, var, out);
            collect_holes(collection, var, out);
        }
        // Comprehensions etc. are Opaque; their constants are never holes.
        _ => {}
    }
}

/// A cheap Pure conjunct: `==`/`!=`, or `in` a literal collection, with no
/// binding (Pure conjuncts never raise errors).
fn is_cheap(c: &Conj<'_>) -> bool {
    if c.class != Class::Pure || c.binds.is_some() {
        return false;
    }
    let Some(e) = stmt_expr(c.stmt) else {
        return false;
    };
    match *e {
        Expr::BoolExpr { ref op, .. } => matches!(*op, BoolOp::Eq | BoolOp::Ne),
        Expr::Membership {
            ref key,
            ref collection,
            ..
        } => key.is_none() && const_value(collection).is_some(),
        _ => false,
    }
}

/// Lower bound of the instructions that compute `e`.
fn min_cost(e: &Expr) -> usize {
    match *e {
        Expr::RefDot { .. } | Expr::RefBrack { .. } => 1,
        Expr::BoolExpr {
            ref lhs, ref rhs, ..
        } => min_cost(lhs)
            .saturating_add(min_cost(rhs))
            .saturating_add(1),
        _ => 0,
    }
}

fn stmt_expr(stmt: &LiteralStmt) -> Option<&Expr> {
    if !stmt.with_mods.is_empty() {
        return None;
    }
    match stmt.literal {
        Literal::Expr { ref expr, .. } => Some(expr),
        _ => None,
    }
}

fn span_text(span: &Span) -> String {
    let contents = span.source.contents();
    match (idx(span.start), idx(span.end)) {
        (Some(s), Some(e)) => {
            let (s, e) = extend_quotes(contents, s, e);
            contents
                .get(s..e)
                .unwrap_or_else(|| span.text())
                .to_string()
        }
        _ => span.text().to_string(),
    }
}

/// String token spans exclude their delimiters, so a span that starts or ends
/// with a string literal is widened to include the quote.
fn extend_quotes(contents: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = contents.as_bytes();
    let is_quote =
        |i: Option<usize>| matches!(i.and_then(|i| bytes.get(i).copied()), Some(b'"' | b'`'));
    let s = if is_quote(start.checked_sub(1)) {
        start.saturating_sub(1)
    } else {
        start
    };
    let e = if is_quote(Some(end)) {
        end.saturating_add(1)
    } else {
        end
    };
    (s, e)
}

struct Ctx<'a> {
    packages: Vec<Option<Vec<String>>>,
    funcs: BTreeMap<String, Vec<&'a Rule>>,
    default_fns: BTreeSet<String>,
    foreign: BTreeSet<String>,
    fn_info: BTreeMap<String, (Class, usize)>,
    visiting: BTreeSet<String>,
    consts: BTreeMap<String, Option<&'a ExprRef>>,
    import_names: BTreeSet<String>,
    /// Loop variable of an expanded `some v in const`: its static reference
    /// chains are row constants.
    loop_var: Option<String>,
    /// Registered host-await builtins: calls to them are opaque, since they
    /// take precedence over user functions of the same name.
    host: BTreeSet<String>,
    /// Planning for the RVM compiler rather than for the text rewrite.
    lower: bool,
    /// What is left of [`PLAN_BUDGET`].
    budget: usize,
}

impl<'a> Ctx<'a> {
    fn new(modules: &'a [Ref<Module>], midx: usize, module: &'a Module) -> Self {
        let packages: Vec<Option<Vec<String>>> =
            modules.iter().map(|m| ref_path(&m.package.refr)).collect();
        let own_pkg = packages.get(midx).cloned().flatten();
        let mut funcs: BTreeMap<String, Vec<&'a Rule>> = BTreeMap::new();
        let mut default_fns = BTreeSet::new();
        for rule in &module.policy {
            match **rule {
                Rule::Spec {
                    head: RuleHead::Func { ref refr, .. },
                    ..
                } => {
                    if let Some(n) = var_name(refr) {
                        funcs.entry(n.to_string()).or_default().push(rule);
                    }
                }
                Rule::Default {
                    ref refr, ref args, ..
                } if !args.is_empty() => {
                    if let Some(n) = var_name(refr) {
                        default_fns.insert(n.to_string());
                    }
                }
                _ => {}
            }
        }
        // Rules of the same package defined in other modules.
        let mut foreign = BTreeSet::new();
        for (i, m) in modules.iter().enumerate() {
            if i == midx || own_pkg.is_none() || packages.get(i).cloned().flatten() != own_pkg {
                continue;
            }
            for rule in &m.policy {
                let refr = match **rule {
                    Rule::Spec {
                        head:
                            RuleHead::Func { ref refr, .. }
                            | RuleHead::Compr { ref refr, .. }
                            | RuleHead::Set { ref refr, .. },
                        ..
                    }
                    | Rule::Default { ref refr, .. } => refr,
                };
                if let Some(n) = ref_path(refr).and_then(|p| p.into_iter().next()) {
                    foreign.insert(n);
                }
            }
        }
        // Constant complete rules `name := <literal>` defined exactly once.
        let mut consts: BTreeMap<String, Option<&'a ExprRef>> = BTreeMap::new();
        for rule in &module.policy {
            let (refr, value) = match **rule {
                Rule::Spec {
                    head:
                        RuleHead::Compr {
                            ref refr,
                            ref assign,
                            ..
                        },
                    ref bodies,
                    ..
                } => (
                    refr,
                    assign
                        .as_ref()
                        .filter(|_| bodies.is_empty())
                        .map(|a| &a.value),
                ),
                Rule::Spec {
                    head: RuleHead::Func { ref refr, .. } | RuleHead::Set { ref refr, .. },
                    ..
                }
                | Rule::Default { ref refr, .. } => (refr, None),
            };
            let Some(n) = ref_path(refr).and_then(|p| p.into_iter().next()) else {
                continue;
            };
            let simple = var_name(refr).is_some();
            consts
                .entry(n)
                .and_modify(|v| *v = None)
                .or_insert(value.filter(|_| simple));
        }
        let mut import_names = BTreeSet::new();
        for import in &module.imports {
            match import.r#as {
                Some(ref a) => {
                    import_names.insert(a.text().to_string());
                }
                None => {
                    if let Some(last) = ref_path(&import.refr).and_then(|p| p.last().cloned()) {
                        import_names.insert(last);
                    }
                }
            }
        }
        Self {
            packages,
            funcs,
            default_fns,
            foreign,
            fn_info: BTreeMap::new(),
            visiting: BTreeSet::new(),
            consts,
            import_names,
            loop_var: None,
            host: BTreeSet::new(),
            lower: false,
            budget: PLAN_BUDGET,
        }
    }

    /// Account for `n` planned items; an error leaves the definition as is.
    fn charge(&mut self, n: usize) -> Result<(), String> {
        self.budget = self.budget.saturating_sub(n);
        if self.budget == 0 {
            return Err(format!("planning budget of {PLAN_BUDGET} items exhausted"));
        }
        crate::utils::limits::enforce_memory_limit().map_err(|e| e.to_string())
    }

    /// Upper bound of the instructions that compute `e` (every node emits at
    /// most one, `-e` two); `None` if it calls a user function.
    fn node_cost(&self, e: &Expr) -> Option<usize> {
        let mut children: Vec<&Expr> = Vec::new();
        let mut own = 1_usize;
        match *e {
            Expr::String { .. }
            | Expr::RawString { .. }
            | Expr::Number { .. }
            | Expr::Bool { .. }
            | Expr::Null { .. }
            | Expr::Var { .. } => {}
            Expr::RefDot { ref refr, .. } => children.push(refr),
            Expr::RefBrack {
                ref refr,
                ref index,
                ..
            } => children.extend([&**refr, &**index]),
            Expr::Array { ref items, .. } | Expr::Set { ref items, .. } => {
                children.extend(items.iter().map(|i| &**i));
            }
            Expr::Object { ref fields, .. } => {
                children.extend(fields.iter().flat_map(|f| [&*f.1, &*f.2]));
            }
            Expr::UnaryExpr { ref expr, .. } => {
                own = 2;
                children.push(expr);
            }
            Expr::BoolExpr {
                ref lhs, ref rhs, ..
            }
            | Expr::ArithExpr {
                ref lhs, ref rhs, ..
            }
            | Expr::AssignExpr {
                ref lhs, ref rhs, ..
            } => children.extend([&**lhs, &**rhs]),
            Expr::Membership {
                ref key,
                ref value,
                ref collection,
                ..
            } => {
                children.extend(key.iter().map(|k| &**k));
                children.extend([&**value, &**collection]);
            }
            Expr::Call {
                ref fcn,
                ref params,
                ..
            } if var_name(fcn) == Some("count") && !self.funcs.contains_key("count") => {
                children.extend(params.iter().map(|p| &**p));
            }
            _ => return None,
        }
        for c in children {
            own = own.saturating_add(self.node_cost(c)?);
        }
        Some(own)
    }

    /// Upper bound of the instructions of a lowered conjunct; `None` if
    /// unbounded.
    fn conj_cost(&self, c: &Conj<'a>) -> Option<usize> {
        if let Some((a, b, _)) = self.relation_call(c.stmt) {
            return Some(
                self.node_cost(a)?
                    .saturating_add(self.node_cost(b)?)
                    .saturating_add(12),
            );
        }
        let (Literal::Expr { ref expr, .. } | Literal::NotExpr { ref expr, .. }) = c.stmt.literal
        else {
            return None;
        };
        // Plus a guard, and a negation or a copy of the bound value.
        Some(self.node_cost(expr)?.saturating_add(3))
    }

    /// Instructions that a lowered relation join on `x` can spend on conjuncts
    /// the original definitions would not have reached. Each of the `total`
    /// definitions needs at least `x + 4` instructions if `x` is undefined and
    /// `x + 11` if it is not related; the join needs `x + 1` and at most
    /// `x + 8` plus 6 per row.
    fn join_budget(&self, x: &Expr, total: usize) -> Option<usize> {
        let cost = self.node_cost(x)?;
        let undefined = total
            .saturating_mul(5)
            .saturating_sub(cost.saturating_add(1));
        let miss = total
            .saturating_mul(6)
            .saturating_sub(cost.saturating_add(8));
        Some(undefined.min(miss))
    }

    /// Like [`Self::join_budget`] for a join on a relation that follows the
    /// first varying conjunct `first`, also a relation. Every definition that
    /// fails needs at least its shared prefix and `y + 4` instructions, where
    /// `y` is the operand of `first`, or `y + 11` if `y` is defined. A row of
    /// the join needs 6 if its key does not match and otherwise, as `y` is
    /// computed before the loop, at most 11 to fail at `first`; the per-row
    /// conjuncts after it cost no more than in the definition.
    fn late_join_budget(
        &self,
        lead: &Row<'a>,
        first: usize,
        x: &Expr,
        per_row: &BTreeSet<usize>,
        total: usize,
    ) -> Option<usize> {
        let (a, b, _) = self.relation_call(lead.conjs.get(first)?.stmt)?;
        let mut saved = min_cost(a).saturating_add(min_cost(b));
        if !lead.synthetic {
            // (An expanded loop runs the prefix only once.)
            for c in lead.conjs.iter().take(first) {
                let cost = stmt_expr(c.stmt).map_or(0, min_cost);
                saved = saved.saturating_add(cost).saturating_add(1);
            }
        }
        let mut spent = self.node_cost(x)?.saturating_add(8);
        for &ci in per_row {
            if let Some((c, d, _)) = self.relation_call(lead.conjs.get(ci)?.stmt) {
                spent = spent
                    .saturating_add(self.node_cost(c)?)
                    .saturating_add(self.node_cost(d)?)
                    .saturating_add(2);
            }
        }
        total.saturating_mul(saved).checked_sub(spent)
    }

    /// Value of a constant collection: a literal, or a rule of this package
    /// defined once as `name := <literal>`.
    fn const_collection(&self, e: &Expr, locals: &BTreeSet<String>) -> Option<Value> {
        if let Some(v) = const_value(e) {
            return Some(v);
        }
        let n = var_name(e)?;
        if matches!(n, "input" | "data")
            || locals.contains(n)
            || self.foreign.contains(n)
            || self.import_names.contains(n)
            || self.funcs.contains_key(n)
        {
            return None;
        }
        const_value(self.consts.get(n).copied().flatten()?)
    }

    /// Whether the package or an import defines `name` (shadowing a builtin).
    fn shadows(&self, name: &str) -> bool {
        self.consts.contains_key(name)
            || self.foreign.contains(name)
            || self.import_names.contains(name)
    }

    /// `data.<prefix>` is plain base data only if it neither prefixes nor
    /// extends any package path (rules shadow data).
    fn data_prefix_ok(&self, prefix: &[String]) -> bool {
        if prefix.is_empty() {
            return false;
        }
        self.packages.iter().all(|p| {
            p.as_ref()
                .is_some_and(|p| !p.iter().zip(prefix.iter()).all(|(a, b)| a == b))
        })
    }

    fn walk(&mut self, e: &Expr, locals: &BTreeSet<String>, acc: &mut Acc) {
        match *e {
            Expr::String { .. }
            | Expr::RawString { .. }
            | Expr::Number { .. }
            | Expr::Bool { .. }
            | Expr::Null { .. } => {}
            Expr::Var { ref span, .. } => {
                let n = span.text();
                if n == "input" || self.loop_var.as_deref() == Some(n) {
                } else if locals.contains(n) {
                    acc.uses.insert(n.to_string());
                } else {
                    acc.opaque(&format!("unsupported variable `{n}`"));
                }
            }
            Expr::Array { ref items, .. } | Expr::Set { ref items, .. } => {
                for i in items {
                    self.walk(i, locals, acc);
                }
            }
            Expr::Object { ref fields, .. } => {
                for field in fields {
                    self.walk(&field.1, locals, acc);
                    self.walk(&field.2, locals, acc);
                }
            }
            Expr::Call {
                ref fcn,
                ref params,
                ..
            } => {
                match var_name(fcn) {
                    _ if self.host.contains(fcn.span().text()) => acc.opaque(&format!(
                        "call `{}` is a registered host-await builtin",
                        fcn.span().text()
                    )),
                    Some(name) if self.funcs.contains_key(name) && !self.foreign.contains(name) => {
                        let (class, depth) = self.function_info(name);
                        if class == Class::Opaque {
                            acc.opaque(&format!("function `{name}` is not eligible"));
                        } else {
                            acc.bump(class.max(Class::OrdinaryErr));
                            acc.depth = acc.depth.max(depth.saturating_add(1));
                        }
                    }
                    Some("count") if params.len() == 1 && !self.shadows("count") => {
                        acc.bump(Class::OrdinaryErr);
                    }
                    _ => acc.opaque(&format!("call `{}` is not allowlisted", fcn.span().text())),
                }
                for p in params {
                    self.walk(p, locals, acc);
                }
            }
            Expr::UnaryExpr { ref expr, .. } => {
                acc.bump(Class::MayFatal);
                self.walk(expr, locals, acc);
            }
            Expr::RefDot { .. } | Expr::RefBrack { .. } => self.walk_ref(e, locals, acc),
            Expr::BoolExpr {
                ref op,
                ref lhs,
                ref rhs,
                ..
            } => {
                if !matches!(*op, BoolOp::Eq | BoolOp::Ne) {
                    acc.bump(Class::OrdinaryErr);
                }
                self.walk(lhs, locals, acc);
                self.walk(rhs, locals, acc);
            }
            Expr::ArithExpr {
                ref lhs, ref rhs, ..
            } => {
                acc.bump(Class::MayFatal);
                self.walk(lhs, locals, acc);
                self.walk(rhs, locals, acc);
            }
            Expr::Membership {
                ref key,
                ref value,
                ref collection,
                ..
            } => {
                if let Some(ref k) = *key {
                    self.walk(k, locals, acc);
                }
                self.walk(value, locals, acc);
                self.walk(collection, locals, acc);
            }
            _ => acc.opaque("unsupported expression (comprehension, assignment or set operation)"),
        }
    }

    fn walk_ref(&mut self, e: &Expr, locals: &BTreeSet<String>, acc: &mut Acc) {
        let (root, parts) = flatten(e);
        match var_name(root) {
            Some("data") => {
                let prefix: Vec<String> = parts
                    .iter()
                    .map_while(|p| match *p {
                        Part::Static(ref s) => Some(s.clone()),
                        Part::Dynamic(_) => None,
                    })
                    .collect();
                if !self.data_prefix_ok(&prefix) {
                    acc.opaque(&format!("`{}` may refer to rules", e.span().text()));
                }
            }
            Some(v) if self.loop_var.as_deref() == Some(v) => {
                if parts.iter().any(|p| matches!(*p, Part::Dynamic(_))) {
                    acc.opaque(&format!("dynamic reference into `{v}`"));
                }
            }
            Some(_) => self.walk(root, locals, acc),
            None => self.walk(root, locals, acc),
        }
        for p in &parts {
            if let Part::Dynamic(ix) = *p {
                self.walk(ix, locals, acc);
            }
        }
    }

    /// Classify a statement, extending `locals` with a `:=` binding.
    fn stmt_class(
        &mut self,
        stmt: &LiteralStmt,
        locals: &mut BTreeSet<String>,
        acc: &mut Acc,
    ) -> Option<String> {
        if !stmt.with_mods.is_empty() {
            acc.opaque("`with` modifier");
            return None;
        }
        match stmt.literal {
            Literal::Expr { ref expr, .. } => {
                if let Expr::AssignExpr {
                    ref op,
                    ref lhs,
                    ref rhs,
                    ..
                } = **expr
                {
                    match var_name(lhs) {
                        Some(n)
                            if *op == AssignOp::ColEq
                                && !matches!(n, "_" | "input" | "data")
                                && self.loop_var.as_deref() != Some(n)
                                && !locals.contains(n)
                                && !self.funcs.contains_key(n) =>
                        {
                            self.walk(rhs, locals, acc);
                            locals.insert(n.to_string());
                            return Some(n.to_string());
                        }
                        _ => {
                            acc.opaque("unsupported assignment or unification");
                            return None;
                        }
                    }
                }
                self.walk(expr, locals, acc);
                None
            }
            Literal::NotExpr { ref expr, .. } => {
                self.walk(expr, locals, acc);
                None
            }
            _ => {
                acc.opaque("`some` or `every`");
                None
            }
        }
    }

    /// Worst class of a user function's transitive body (ordinary errors are
    /// swallowed by the call) and its static call depth.
    fn function_info(&mut self, name: &str) -> (Class, usize) {
        let loop_var = self.loop_var.take();
        let info = self.function_info_inner(name);
        self.loop_var = loop_var;
        info
    }

    fn function_info_inner(&mut self, name: &str) -> (Class, usize) {
        if let Some(info) = self.fn_info.get(name) {
            return *info;
        }
        if !self.visiting.insert(name.to_string()) {
            return (Class::Opaque, 0);
        }
        let defs = self.funcs.get(name).cloned().unwrap_or_default();
        let mut acc = Acc::default();
        for rule in defs {
            let Rule::Spec {
                head:
                    RuleHead::Func {
                        ref args,
                        ref assign,
                        ..
                    },
                ref bodies,
                ..
            } = *rule
            else {
                acc.opaque("function");
                continue;
            };
            let mut params = BTreeSet::new();
            for a in args {
                match var_name(a) {
                    Some(n) if n != "_" => {
                        params.insert(n.to_string());
                    }
                    _ => acc.opaque("function argument pattern"),
                }
            }
            for body in bodies {
                let mut locals = params.clone();
                for stmt in &body.query.stmts {
                    self.stmt_class(stmt, &mut locals, &mut acc);
                }
                if let Some(ref a) = body.assign {
                    self.walk(&a.value, &locals, &mut acc);
                }
                if let Some(ref a) = *assign {
                    self.walk(&a.value, &locals, &mut acc);
                }
            }
            if bodies.is_empty() {
                if let Some(ref a) = *assign {
                    self.walk(&a.value, &params, &mut acc);
                }
            }
        }
        self.visiting.remove(name);
        let class = match acc.class {
            Class::Opaque => Class::Opaque,
            Class::MayFatal => Class::MayFatal,
            _ => Class::Pure,
        };
        let info = (class, acc.depth);
        self.fn_info.insert(name.to_string(), info);
        info
    }

    /// `f(a, b) if a == b` + `f(a, b) if data.R[a][b]` → `data.R` (text and
    /// expression), and whether the definitions come in that order.
    fn relation(&self, name: &str) -> Option<(String, &'a ExprRef, bool)> {
        if self.foreign.contains(name)
            || self.default_fns.contains(name)
            || self.host.contains(name)
        {
            return None;
        }
        let defs: &[&'a Rule] = self.funcs.get(name)?;
        if defs.len() != 2 {
            return None;
        }
        let mut reflexive = false;
        let mut equality_first = false;
        let mut path = None;
        for &rule in defs {
            let Rule::Spec {
                head:
                    RuleHead::Func {
                        ref args,
                        assign: None,
                        ..
                    },
                ref bodies,
                ..
            } = *rule
            else {
                return None;
            };
            let (a, b) = match *args.as_slice() {
                [ref a, ref b] => (var_name(a)?, var_name(b)?),
                _ => return None,
            };
            if a == b || a == "_" || b == "_" {
                return None;
            }
            let [ref body] = *bodies.as_slice() else {
                return None;
            };
            if body.is_else || body.assign.is_some() {
                return None;
            }
            let [ref stmt] = *body.query.stmts.as_slice() else {
                return None;
            };
            match *stmt_expr(stmt)? {
                Expr::BoolExpr {
                    op: BoolOp::Eq,
                    ref lhs,
                    ref rhs,
                    ..
                } => {
                    let (l, r) = (var_name(lhs)?, var_name(rhs)?);
                    if !((l == a && r == b) || (l == b && r == a)) || reflexive {
                        return None;
                    }
                    reflexive = true;
                    equality_first = path.is_none();
                }
                Expr::RefBrack {
                    ref refr,
                    ref index,
                    ..
                } => {
                    let Expr::RefBrack {
                        refr: ref base,
                        index: ref first,
                        ..
                    } = **refr
                    else {
                        return None;
                    };
                    if var_name(first)? != a || var_name(index)? != b || path.is_some() {
                        return None;
                    }
                    path = Some((self.static_data_path(base)?, base));
                }
                _ => return None,
            }
        }
        let (text, base) = path.filter(|_| reflexive)?;
        Some((text, base, equality_first))
    }

    /// `f(a, b)` statement with `f` a relation: `(a, b, base)`.
    fn relation_call(
        &self,
        stmt: &'a LiteralStmt,
    ) -> Option<(&'a ExprRef, &'a ExprRef, &'a ExprRef)> {
        let Expr::Call {
            ref fcn,
            ref params,
            ..
        } = *stmt_expr(stmt)?
        else {
            return None;
        };
        let [ref a, ref b] = *params.as_slice() else {
            return None;
        };
        if !pure_shape(a) || !pure_shape(b) {
            return None;
        }
        let (_, base, _) = self.relation(var_name(fcn)?)?;
        Some((a, b, base))
    }

    /// Text of a fully static `data.x.y` path that does not overlap rules.
    fn static_data_path(&self, e: &Expr) -> Option<String> {
        let p = ref_path(e)?;
        let (first, rest) = p.split_first()?;
        if first != "data" || !self.data_prefix_ok(rest) {
            return None;
        }
        Some(e.span().text().to_string())
    }

    fn disc_shape(&self, conj: &Conj<'a>, hi: usize) -> Option<Disc<'a>> {
        if !matches!(conj.stmt.literal, Literal::Expr { .. }) {
            return None;
        }
        match *stmt_expr(conj.stmt)? {
            Expr::BoolExpr {
                op: BoolOp::Eq,
                ref lhs,
                ref rhs,
                ..
            } => {
                if conj.hole_at(rhs) == Some(hi) && !is_scalar(lhs) && !conj.has_hole_in(lhs) {
                    Some(Disc::P1 {
                        x: span_text(lhs.span()),
                        xe: lhs,
                    })
                } else if conj.hole_at(lhs) == Some(hi) && !is_scalar(rhs) && !conj.has_hole_in(rhs)
                {
                    Some(Disc::P1 {
                        x: span_text(rhs.span()),
                        xe: rhs,
                    })
                } else {
                    None
                }
            }
            Expr::Call {
                ref fcn,
                ref params,
                ..
            } => {
                let [ref x, ref c] = *params.as_slice() else {
                    return None;
                };
                if conj.hole_at(c) != Some(hi)
                    || is_scalar(x)
                    || conj.has_hole_in(x)
                    || !pure_shape(x)
                {
                    return None;
                }
                let (path, base, equality_first) = self.relation(var_name(fcn)?)?;
                // A lowered join tests `x == c` first; definitions that probe
                // the data first may need fewer instructions.
                if self.lower && !equality_first {
                    return None;
                }
                Some(Disc::P4 {
                    x: span_text(x.span()),
                    xe: x,
                    path,
                    base,
                })
            }
            _ => None,
        }
    }

    /// Build a row for an eligible definition.
    fn make_row(&mut self, pidx: usize, rule: &'a Rule) -> Result<Row<'a>, String> {
        let body = single_body(rule)?;
        self.build_row(pidx, &body.query.stmts, None)?
            .ok_or_else(|| "empty row".into())
    }

    /// Rows of a definition `... some v in <const> ...` (one per element)
    /// and the constant rule iterated (if not a literal), `Ok(None)` if the
    /// body has no `some ... in`.
    fn expand_rows(&mut self, pidx: usize, rule: &'a Rule) -> Result<Option<Expanded<'a>>, String> {
        let body = single_body(rule)?;
        let stmts = &body.query.stmts;
        let mut found = None;
        for (i, stmt) in stmts.iter().enumerate() {
            if let Literal::SomeIn {
                ref key,
                ref value,
                ref collection,
                ..
            } = stmt.literal
            {
                if found.is_some() {
                    return Err("more than one `some ... in`".into());
                }
                found = Some((i, stmt, key, value, collection));
            }
        }
        let Some((si, stmt, key, value, collection)) = found else {
            return Ok(None);
        };
        if key.is_some() || !stmt.with_mods.is_empty() {
            return Err("`some k, v in` or `with`".into());
        }
        let var = var_name(value)
            .filter(|v| *v != "_")
            .ok_or("`some` pattern is not a variable")?;
        // Locals bound before the loop.
        let mut locals = BTreeSet::new();
        for s in stmts.iter().take(si) {
            let mut acc = Acc::default();
            self.stmt_class(s, &mut locals, &mut acc);
        }
        if locals.contains(var) || self.funcs.contains_key(var) {
            return Err(format!("loop variable `{var}` shadows a name"));
        }
        // Before copying the collection.
        self.charge(0)?;
        let coll = self
            .const_collection(collection, &locals)
            .ok_or("`some ... in` collection is not a constant")?;
        let elems: Vec<Value> = match coll {
            Value::Array(ref a) => a.iter().cloned().collect(),
            Value::Set(ref s) => s.iter().cloned().collect(),
            Value::Object(ref o) => o.iter().map(|(_, v)| v.clone()).collect(),
            _ => return Err("`some ... in` over a non-collection".into()),
        };
        if elems.len() > MAX_ROWS {
            return Err(format!(
                "{} elements exceed the {MAX_ROWS} row cap",
                elems.len()
            ));
        }
        self.charge(elems.len())?;
        let mut rows = Vec::new();
        for elem in &elems {
            if let Some(row) = self.build_row(pidx, stmts, Some((si, var, elem)))? {
                rows.push(row);
            }
        }
        for ci in self.check_loop_errors(&rows, si)? {
            for row in &mut rows {
                if let Some(c) = row.conjs.get_mut(ci) {
                    c.in_loop = true;
                }
            }
        }
        let rule_name = if const_value(collection).is_none() {
            var_name(collection).map(String::from)
        } else {
            None
        };
        Ok(Some((rows, rule_name)))
    }

    /// The original loop stops at the first element whose evaluation raises
    /// an error, while the grouped body only evaluates matching rows. Accept
    /// conjuncts that may raise (not Pure, not a relation call) only at the
    /// end of the body, and, if one depends on the row itself, only as
    /// `x <op> v.f` with the constants of all rows of one type: every row
    /// reaching them then errors alike. They are returned, to be run in order
    /// in a loop frame after all other conjuncts (where an error is raised or
    /// absorbed as in the original loop). Conjunct indexes `>= si` follow the
    /// loop.
    fn check_loop_errors(&self, rows: &[Row<'a>], si: usize) -> Result<Vec<usize>, String> {
        let first = rows.first().ok_or("no element can satisfy the body")?;
        let mut dependent: BTreeSet<&str> = BTreeSet::new();
        let mut may_raise = None;
        let mut raisers = Vec::new();
        for (ci, c) in first.conjs.iter().enumerate().skip(si) {
            let uses_dependent = c.uses.iter().any(|u| dependent.contains(u.as_str()));
            let row_dep = !c.holes.is_empty() || uses_dependent;
            if row_dep {
                if let Some(raiser) = may_raise {
                    return Err(format!(
                        "`{}` depends on the loop element after `{raiser}`, which may raise an error",
                        c.text()
                    ));
                }
                if let Some(ref b) = c.binds {
                    dependent.insert(b.as_str());
                }
            }
            if c.class == Class::Pure || self.relation_call(c.stmt).is_some() {
                if let Some(raiser) = may_raise {
                    return Err(format!(
                        "`{}` follows `{raiser}`, which may raise an error inside the loop",
                        c.text()
                    ));
                }
                continue;
            }
            if row_dep && (uses_dependent || !uniform_comparison(c, rows, ci)) {
                return Err(format!(
                    "`{}` may raise an error for some elements of the loop",
                    c.text()
                ));
            }
            may_raise = Some(c.text());
            raisers.push(ci);
        }
        Ok(raisers)
    }

    /// Build a row from `stmts`. With `expand = (i, v, elem)` the statement at
    /// `i` is `some v in ...` and the `v` chains of later statements are holes
    /// valued from `elem`; `Ok(None)` if one of them is undefined (the row can
    /// never succeed).
    fn build_row(
        &mut self,
        pidx: usize,
        stmts: &'a [LiteralStmt],
        expand: Option<(usize, &str, &Value)>,
    ) -> Result<Option<Row<'a>>, String> {
        let mut locals = BTreeSet::new();
        let mut conjs = Vec::new();
        self.loop_var = None;
        for (si, stmt) in stmts.iter().enumerate() {
            let var = match expand {
                Some((i, _, _)) if si == i => {
                    continue;
                }
                Some((i, v, _)) if si > i => Some(v),
                _ => None,
            };
            self.loop_var = var.map(|v| v.to_string());
            let mut acc = Acc::default();
            let binds = self.stmt_class(stmt, &mut locals, &mut acc);
            self.loop_var = None;
            if acc.class == Class::Opaque {
                return Err(format!(
                    "opaque conjunct `{}`: {}",
                    stmt.span.text(),
                    acc.why.unwrap_or_default()
                ));
            }
            let mut raw = Vec::new();
            match stmt.literal {
                Literal::Expr { ref expr, .. } => {
                    if expand.is_none() || var.is_some() {
                        collect_holes(expr, var, &mut raw);
                    }
                }
                Literal::NotExpr { ref expr, .. } => {
                    if expand.is_none() {
                        collect_holes(expr, None, &mut raw);
                    } else if var.is_some() {
                        collect_holes(expr, var, &mut raw);
                        if !raw.is_empty() {
                            return Err("loop variable used under `not`".into());
                        }
                    }
                }
                _ => {}
            }
            raw.sort_by_key(|h| h.0);
            let contents = stmt.span.source.contents();
            let (Some(s0), Some(e0)) = (idx(stmt.span.start), idx(stmt.span.end)) else {
                return Err("invalid span".into());
            };
            let (s0, e0) = extend_quotes(contents, s0, e0);
            let mut template = String::new();
            let mut holes = Vec::new();
            let mut pos = s0;
            for (hs, he, value, node) in raw {
                let (Some(from), Some(to)) = (idx(hs), idx(he)) else {
                    return Err("invalid span".into());
                };
                let (lo, hi) = extend_quotes(contents, from, to);
                if lo < pos || hi > e0 {
                    return Err("overlapping constants".into());
                }
                let (Some(before), Some(src)) = (contents.get(pos..lo), contents.get(lo..hi))
                else {
                    return Err("invalid span".into());
                };
                let (value, text) = match (value, expand, var) {
                    (Some(v), _, _) => (v, src.to_string()),
                    (None, Some((_, _, elem)), Some(v)) => {
                        let path = var_chain(node, v).ok_or("invalid loop variable chain")?;
                        let mut cur = elem.clone();
                        for p in &path {
                            cur = field_of(&cur, p);
                        }
                        if cur == Value::Undefined {
                            return Ok(None);
                        }
                        let text = value_text(&cur);
                        (cur, text)
                    }
                    _ => return Err("invalid hole".into()),
                };
                self.charge((text.len() >> 6).saturating_add(1))?;
                template.push_str(before);
                template.push(HOLE);
                holes.push(Hole {
                    start: hs,
                    text,
                    value,
                    node,
                });
                pos = hi;
            }
            let Some(rest) = contents.get(pos..e0) else {
                return Err("invalid span".into());
            };
            template.push_str(rest);
            if template.chars().filter(|c| *c == HOLE).count() != holes.len() {
                return Err("control character in source".into());
            }
            self.charge(1)?;
            conjs.push(Conj {
                stmt,
                template,
                holes,
                class: acc.class,
                depth: acc.depth,
                binds,
                uses: acc.uses,
                in_loop: false,
            });
        }
        if conjs.is_empty() {
            return Err("empty body".into());
        }
        Ok(Some(Row {
            idx: pidx,
            conjs,
            synthetic: expand.is_some(),
        }))
    }
}

/// Head information of an eligible complete rule: `(name, value key, head text)`.
fn head_of(rule: &Rule) -> Result<(String, String, String), String> {
    let Rule::Spec {
        head:
            RuleHead::Compr {
                ref refr,
                ref assign,
                ..
            },
        ..
    } = *rule
    else {
        return Err("not a complete rule".into());
    };
    let name = var_name(refr).ok_or("dotted or bracketed rule head")?;
    match *assign {
        None => Ok((name.to_string(), "true".into(), name.to_string())),
        Some(ref a) => {
            if !is_scalar(&a.value) {
                return Err("rule value is not a scalar literal".into());
            }
            let v = span_text(a.value.span());
            let op = if a.op == AssignOp::ColEq { ":=" } else { "=" };
            Ok((name.to_string(), v.to_string(), format!("{name} {op} {v}")))
        }
    }
}

fn columns(rows: &[Row<'_>]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let Some(first) = rows.first() else {
        return out;
    };
    for (ci, c) in first.conjs.iter().enumerate() {
        for (hi, h) in c.holes.iter().enumerate() {
            if rows
                .iter()
                .any(|r| r.hole_text(ci, hi) != Some(h.text.as_str()))
            {
                out.push((ci, hi));
            }
        }
    }
    out
}

/// P5: collapse rows that differ only in a numeric comparison threshold. The
/// weakest one takes the place of the first, so that keys keep the order in
/// which they first appear.
fn collapse_thresholds(rows: &mut Vec<Row<'_>>) -> usize {
    let mut removed = 0_usize;
    loop {
        let cols = columns(rows);
        let mut changed = false;
        for &(ci, hi) in &cols {
            let Some(conj) = rows.first().and_then(|r| r.conjs.get(ci)) else {
                continue;
            };
            let Some(expr) = stmt_expr(conj.stmt) else {
                continue;
            };
            let Expr::BoolExpr {
                ref op, ref rhs, ..
            } = *expr
            else {
                continue;
            };
            let min_wins = match *op {
                BoolOp::Ge | BoolOp::Gt => true,
                BoolOp::Le | BoolOp::Lt => false,
                _ => continue,
            };
            if conj.hole_at(rhs) != Some(hi) {
                continue;
            }
            if !rows
                .iter()
                .all(|r| matches!(r.hole_value(ci, hi), Some(&Value::Number(_))))
            {
                continue;
            }
            // First and weakest row of each key.
            let mut best: BTreeMap<Vec<&str>, (usize, usize)> = BTreeMap::new();
            for (i, r) in rows.iter().enumerate() {
                let entry = best
                    .entry(r.all_hole_texts_except((ci, hi)))
                    .or_insert((i, i));
                let (Some(new), Some(old)) = (
                    r.hole_value(ci, hi),
                    rows.get(entry.1).and_then(|o| o.hole_value(ci, hi)),
                ) else {
                    continue;
                };
                if (min_wins && new < old) || (!min_wins && new > old) {
                    entry.1 = i;
                }
            }
            if best.len() < rows.len() {
                let kept: BTreeMap<usize, usize> = best.into_values().collect();
                removed = removed.saturating_add(rows.len().saturating_sub(kept.len()));
                let mut old: Vec<Option<Row<'_>>> =
                    core::mem::take(rows).into_iter().map(Some).collect();
                rows.extend(
                    kept.values()
                        .filter_map(|i| old.get_mut(*i).and_then(Option::take)),
                );
                changed = true;
                break;
            }
        }
        if !changed {
            return removed;
        }
    }
}

/// Conjuncts are separated by `;`: a newline alone would let a conjunct
/// starting with `(` continue the previous one as a call.
fn push_body(out: &mut String, lines: &[String]) {
    for (i, l) in lines.iter().enumerate() {
        out.push('\t');
        out.push_str(l);
        if i.saturating_add(1) < lines.len() {
            out.push(';');
        }
        out.push('\n');
    }
}

fn rule_text(head: &str, lines: &[String]) -> String {
    let mut out = format!("{head} if {{\n");
    push_body(&mut out, lines);
    out.push('}');
    out
}

fn set_literal(keys: &[String]) -> String {
    let mut out = String::from("{");
    for (i, k) in keys.iter().enumerate() {
        out.push_str(if i == 0 { "\n\t\t" } else { ",\n\t\t" });
        out.push_str(k);
    }
    out.push_str("\n\t}");
    out
}

fn object_literal(entries: &[(String, String)]) -> String {
    let mut out = String::from("{");
    for (i, entry) in entries.iter().enumerate() {
        out.push_str(if i == 0 { "\n\t\t" } else { ",\n\t\t" });
        out.push_str(&entry.0);
        out.push_str(": ");
        out.push_str(&entry.1);
    }
    out.push_str("\n\t}");
    out
}

/// Emit conjuncts, dropping textual duplicates (P2) of non-binding conjuncts.
/// The lowered item of each line is kept or dropped with it.
fn dedup<'a>(lines: Vec<(String, bool, LItem<'a>)>) -> (Vec<String>, Vec<LItem<'a>>, usize) {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut items = Vec::new();
    let mut dropped = 0_usize;
    for (l, binds, item) in lines {
        if !binds && !seen.insert(l.clone()) {
            dropped = dropped.saturating_add(1);
            continue;
        }
        out.push(l);
        items.push(item);
    }
    (out, items, dropped)
}

impl<'a> Ctx<'a> {
    /// Lowered form of a conjunct: holes listed in `cols` (hole index →
    /// column) read the current row; in synthetic rows every other hole is
    /// a loop-variable chain replaced by its (row-invariant) constant.
    fn lstmt(&self, c: &Conj<'a>, synthetic: bool, cols: &BTreeMap<usize, usize>) -> LStmt<'a> {
        let mut holes = Vec::new();
        for (hi, h) in c.holes.iter().enumerate() {
            if let Some(j) = cols.get(&hi) {
                holes.push((h.node, Slot::Col(*j)));
            } else if synthetic {
                holes.push((h.node, Slot::Const(h.value.clone())));
            }
        }
        LStmt {
            stmt: c.stmt,
            holes,
            relation: self.relation_call(c.stmt),
            in_loop: c.in_loop,
        }
    }

    fn item(&self, c: &Conj<'a>, synthetic: bool, cols: &BTreeMap<usize, usize>) -> LItem<'a> {
        LItem::Stmt(self.lstmt(c, synthetic, cols))
    }
}

/// Side of an ordering comparison as a function of its hole: `1` if it grows
/// with the (integer) hole, `-1` if it shrinks, `0` if it has none.
fn hole_slope(c: &Conj<'_>, hi: usize, e: &Expr) -> Option<i8> {
    if c.hole_at(e) == Some(hi) {
        return Some(1);
    }
    match *e {
        Expr::ArithExpr {
            ref op,
            ref lhs,
            ref rhs,
            ..
        } => {
            let sign = match *op {
                ArithOp::Add => 1,
                ArithOp::Sub => -1,
                _ => return None,
            };
            if c.hole_at(lhs) == Some(hi) && pure_shape(rhs) {
                Some(1)
            } else if c.hole_at(rhs) == Some(hi) && pure_shape(lhs) {
                Some(sign)
            } else {
                None
            }
        }
        _ if pure_shape(e) => Some(0),
        _ => None,
    }
}

/// A row that passes each varying conjunct in `range` whenever some other row
/// passes it, if that can be shown: all are `e OP c` with an ordering operator
/// and one integer hole `i` as an operand, or added to or subtracted from one.
/// Adding an integer is monotonic in it (also for rounded floats) and whether
/// it raises an error does not depend on it: a finite float plus or minus a
/// 64-bit integer never overflows.
fn weakest_row<'r, 'a>(
    rows: &'r [Row<'a>],
    cols: &[(usize, usize)],
    range: core::ops::Range<usize>,
) -> Option<&'r Row<'a>> {
    let lead = rows.first()?;
    let mut candidates: Vec<&Row<'a>> = rows.iter().collect();
    for ci in range {
        let mut varying = cols.iter().filter(|c| c.0 == ci);
        let Some(&(_, hi)) = varying.next() else {
            continue;
        };
        if varying.next().is_some() {
            return None;
        }
        let c = lead.conjs.get(ci)?;
        let Expr::BoolExpr {
            ref op,
            ref lhs,
            ref rhs,
            ..
        } = *stmt_expr(c.stmt)?
        else {
            return None;
        };
        // The direction in which `lhs - rhs` should go.
        let wanted = match *op {
            BoolOp::Lt | BoolOp::Le => -1,
            BoolOp::Gt | BoolOp::Ge => 1,
            _ => return None,
        };
        let largest = match (hole_slope(c, hi, lhs)?, hole_slope(c, hi, rhs)?) {
            (slope, 0) if slope != 0 => slope == wanted,
            (0, slope) if slope != 0 => slope != wanted,
            _ => return None,
        };
        let values: Vec<&Value> = rows
            .iter()
            .map(|r| r.hole_value(ci, hi))
            .collect::<Option<_>>()?;
        if !values
            .iter()
            .all(|v| v.as_i64().is_ok() || v.as_u64().is_ok())
        {
            return None;
        }
        let best = if largest {
            values.iter().max()?
        } else {
            values.iter().min()?
        };
        candidates.retain(|r| r.hole_value(ci, hi) == Some(best));
    }
    candidates.first().copied()
}

impl<'a> Ctx<'a> {
    /// A definition on its own without its duplicate conjuncts (P2), if any.
    fn dedup_single(&self, row: &Row<'a>) -> Option<Plan<'a>> {
        let none = BTreeMap::new();
        let (_, lower, dropped) = dedup(
            row.conjs
                .iter()
                .map(|c| {
                    (
                        c.text(),
                        c.binds.is_some(),
                        self.item(c, row.synthetic, &none),
                    )
                })
                .collect(),
        );
        (dropped > 0).then(|| Plan {
            keep: Vec::new(),
            members: alloc::vec![row.idx],
            fallback: None,
            text: String::new(),
            lower,
            summary: format!("1 definition (P2 dropped {dropped} duplicate conjuncts)"),
        })
    }
}

struct GroupInput<'r, 'a> {
    rows: Vec<Row<'a>>,
    head: &'r str,
    helper: String,
}

impl<'a> Ctx<'a> {
    fn plan_group(&self, g: GroupInput<'_, 'a>) -> Result<Plan<'a>, String> {
        let GroupInput {
            mut rows,
            head,
            helper,
        } = g;
        let members: Vec<usize> = rows.iter().map(|r| r.idx).collect();
        let total = rows.len();
        if total < MIN_GROUP {
            return Err(format!(
                "only {total} aligned consecutive definitions (need {MIN_GROUP})"
            ));
        }
        if total > MAX_ROWS {
            return Err(format!("{total} definitions exceed the {MAX_ROWS} row cap"));
        }
        let lead = rows.first().ok_or("empty group")?;
        let class = lead.conjs.iter().map(|c| c.class).max().unwrap_or_default();
        let depth = lead.conjs.iter().map(|c| c.depth).max().unwrap_or(0);
        if depth.saturating_add(1) > MAX_STATIC_CALL_DEPTH {
            return Err(format!("static call depth {depth} too deep"));
        }

        let collapsed = collapse_thresholds(&mut rows);
        let head_row = rows.first().ok_or("empty group")?;
        let cols = columns(&rows);
        if cols.is_empty() {
            // All rows identical: keep one.
            let none = BTreeMap::new();
            let lines: Vec<(String, bool, LItem<'a>)> = head_row
                .conjs
                .iter()
                .map(|c| {
                    (
                        c.text(),
                        c.binds.is_some(),
                        self.item(c, head_row.synthetic, &none),
                    )
                })
                .collect();
            let (lines, lower, dropped) = dedup(lines);
            return Ok(Plan {
                keep: Vec::new(),
                members,
                fallback: None,
                text: rule_text(head, &lines),
                lower,
                summary: format!(
                    "{total} definitions -> 1 (identical rows; P5 collapsed {collapsed}, P2 dropped {dropped} duplicate conjuncts)"
                ),
            });
        }

        // P6: pick the discriminator.
        let mut candidates: Vec<(usize, usize, usize, Disc)> = Vec::new();
        for &(ci, hi) in &cols {
            if cols.iter().filter(|c| c.0 == ci).count() != 1 {
                continue;
            }
            let Some(conj) = head_row.conjs.get(ci) else {
                continue;
            };
            let Some(disc) = self.disc_shape(conj, hi) else {
                continue;
            };
            let values: BTreeSet<&Value> =
                rows.iter().filter_map(|r| r.hole_value(ci, hi)).collect();
            if let Disc::P4 { .. } = disc {
                if !values.iter().all(|v| matches!(**v, Value::String(_))) {
                    continue;
                }
            }
            candidates.push((ci, hi, values.len(), disc));
        }
        candidates.sort_by_key(|c| (core::cmp::Reverse(c.2), matches!(c.3, Disc::P4 { .. })));
        let mut why = None;
        for (dci, dhi, distinct, disc) in candidates {
            let plan = match disc {
                Disc::P1 { x, xe } => self.plan_p1(
                    &rows,
                    members.clone(),
                    head,
                    (dci, dhi),
                    (&x, xe),
                    &cols,
                    class,
                    total,
                    collapsed,
                    distinct,
                ),
                Disc::P4 { x, xe, path, base } => self.plan_p4(
                    &rows,
                    members.clone(),
                    head,
                    &helper,
                    (dci, dhi),
                    (&x, xe, &path, base),
                    &cols,
                    (class, depth),
                    total,
                    collapsed,
                    distinct,
                ),
            };
            match plan {
                Ok(plan) => return Ok(plan),
                // Report why the preferred one was rejected.
                Err(e) => why = why.or(Some(e)),
            }
        }
        Err(why.unwrap_or_else(|| {
            "no discriminator (`x == const` or relation) among varying conjuncts".into()
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_p1(
        &self,
        rows: &[Row<'a>],
        members: Vec<usize>,
        head: &str,
        (dci, dhi): (usize, usize),
        (x, xe): (&str, &'a ExprRef),
        cols: &[(usize, usize)],
        class: Class,
        total: usize,
        collapsed: usize,
        distinct: usize,
    ) -> Result<Plan<'a>, String> {
        let lead = rows.first().ok_or("empty group")?;
        let syn = lead.synthetic;
        let none = BTreeMap::new();
        let others: Vec<(usize, usize)> =
            cols.iter().copied().filter(|c| *c != (dci, dhi)).collect();

        // Distinct keys by value; first text wins.
        let mut keys: BTreeMap<&Value, &str> = BTreeMap::new();
        let mut key_order: Vec<&str> = Vec::new();
        for r in rows {
            let (Some(v), Some(t)) = (r.hole_value(dci, dhi), r.hole_text(dci, dhi)) else {
                return Err("missing discriminator".into());
            };
            if !keys.contains_key(v) {
                keys.insert(v, t);
                key_order.push(t);
            }
        }

        if others.is_empty() {
            // Form A: in place `x in {c...}`.
            let mut lines = Vec::new();
            for (ci, c) in lead.conjs.iter().enumerate() {
                if ci == dci {
                    let set: Vec<String> = key_order.iter().map(|k| k.to_string()).collect();
                    let set_value: BTreeSet<Value> = keys.keys().map(|v| (*v).clone()).collect();
                    lines.push((
                        format!("{x} in {}", set_literal(&set)),
                        false,
                        LItem::InSet {
                            x: xe,
                            set: Value::from(set_value),
                        },
                    ));
                } else {
                    lines.push((c.text(), c.binds.is_some(), self.item(c, syn, &none)));
                }
            }
            let (lines, lower, dropped) = dedup(lines);
            return Ok(Plan {
                keep: Vec::new(),
                members,
                fallback: None,
                text: rule_text(head, &lines),
                lower,
                summary: format!(
                    "{total} definitions -> 1 (P1 `{x}` in {distinct} constants, in place; P5 collapsed {collapsed}, P2 dropped {dropped} duplicate conjuncts)"
                ),
            });
        }

        // Form B: lookup in a table keyed by the discriminator.
        let disc_conj = lead.conjs.get(dci).ok_or("missing discriminator")?;
        if !disc_conj.uses.is_empty() {
            return Err("discriminator depends on local variables".into());
        }
        // The lookup runs at the discriminator or at the first conjunct that
        // needs a column. In the latter case the discriminator moves before
        // other conjuncts, so it must not raise an error or prevent one.
        let at = others.iter().map(|c| c.0).fold(dci, usize::min);
        let passed = lead.conjs.get(at..dci).unwrap_or_default();
        if !passed.is_empty() {
            if disc_conj.class != Class::Pure {
                return Err("discriminator may raise an error and would move".into());
            }
            // Every definition after the first saves at least 3 instructions.
            let saved = total.saturating_sub(1).saturating_mul(3);
            if self.lower
                && !self
                    .node_cost(xe)
                    .is_some_and(|c| c.saturating_add(3) <= saved)
            {
                return Err("discriminator is too costly to move".into());
            }
        }
        if class >= Class::MayFatal && lead.conjs.iter().any(|c| c.binds.is_some()) {
            return Err("arithmetic body with local variables".into());
        }
        let fallback = if passed.iter().any(|c| c.class >= Class::MayFatal) {
            if syn {
                return Err("discriminator would move before arithmetic".into());
            }
            let weakest = weakest_row(rows, cols, at..dci).ok_or(
                "discriminator would move before arithmetic and no definition is the weakest",
            )?;
            // Cost of a failed group body, paid by the definitions other than
            // the weakest: they all run the `at` leading conjuncts, unless one
            // fails (the group then fails there too), and a comparison.
            let cost = lead
                .conjs
                .iter()
                .try_fold(self.node_cost(xe).unwrap_or(usize::MAX), |sum, c| {
                    self.conj_cost(c).map(|cost| sum.saturating_add(cost))
                });
            let paid = total
                .saturating_sub(1)
                .saturating_mul(at.saturating_mul(2).saturating_add(3));
            if cost.is_none_or(|c| c.saturating_add(3) > paid) {
                return Err("discriminator would move before arithmetic; too few definitions to run the weakest twice".into());
            }
            Some(weakest)
        } else {
            None
        };
        // Columns: P3 (always the row's own constant) or regular.
        let mut p3 = Vec::new();
        let mut regular = Vec::new();
        for &(ci, hi) in &others {
            if rows.iter().all(|r| {
                r.hole_text(ci, hi).is_some() && r.hole_text(ci, hi) == r.hole_text(dci, dhi)
            }) {
                p3.push((ci, hi));
            } else {
                regular.push((ci, hi));
            }
        }
        let slots = usize::from(!p3.is_empty()).saturating_add(regular.len());
        let param = format!("{PREFIX}k");
        let slot_ref = |slot: usize| {
            if slots == 1 {
                param.clone()
            } else {
                format!("{param}[{slot}]")
            }
        };
        let reg_base = usize::from(!p3.is_empty());
        let mut table: Vec<(String, String)> = Vec::new();
        let mut table_value: BTreeMap<Value, Value> = BTreeMap::new();
        let mut by_key: BTreeMap<&Value, String> = BTreeMap::new();
        for r in rows {
            let (Some(v), Some(t)) = (r.hole_value(dci, dhi), r.hole_text(dci, dhi)) else {
                return Err("missing discriminator".into());
            };
            let mut vals: Vec<&str> = Vec::new();
            let mut cell_values: Vec<Value> = Vec::new();
            if !p3.is_empty() {
                vals.push(t);
                cell_values.push(v.clone());
            }
            for &(ci, hi) in &regular {
                vals.push(r.hole_text(ci, hi).ok_or("missing column")?);
                cell_values.push(r.hole_value(ci, hi).ok_or("missing column")?.clone());
            }
            let cell = if slots == 1 {
                vals.first().copied().unwrap_or_default().to_string()
            } else {
                format!("[{}]", vals.join(", "))
            };
            match by_key.get(v) {
                Some(prev) if *prev == cell => {}
                Some(_) => {
                    return Err(format!(
                        "discriminator `{x}` is not unique for rows with other varying constants"
                    ))
                }
                None => {
                    by_key.insert(v, cell.clone());
                    table.push((t.to_string(), cell));
                    let cell_value = if slots == 1 {
                        cell_values.into_iter().next().unwrap_or(Value::Undefined)
                    } else {
                        Value::from(cell_values)
                    };
                    table_value.insert(v.clone(), cell_value);
                }
            }
        }
        let mut lookup = Some((
            format!("{param} := {}[{x}]", object_literal(&table)),
            true,
            LItem::Table {
                x: xe,
                table: Value::from(table_value),
                width: slots,
            },
        ));
        let mut lines = Vec::new();
        for (ci, c) in lead.conjs.iter().enumerate() {
            if ci == at {
                lines.extend(lookup.take());
            }
            if ci == dci {
                continue;
            }
            let mut subst = BTreeMap::new();
            let mut slot_of = BTreeMap::new();
            for &(pci, phi) in &p3 {
                if pci == ci {
                    subst.insert(phi, slot_ref(0));
                    slot_of.insert(phi, 0);
                }
            }
            for (j, &(rci, rhi)) in regular.iter().enumerate() {
                if rci == ci {
                    subst.insert(rhi, slot_ref(reg_base.saturating_add(j)));
                    slot_of.insert(rhi, reg_base.saturating_add(j));
                }
            }
            lines.push((
                c.render(&subst),
                c.binds.is_some(),
                self.item(c, syn, &slot_of),
            ));
        }
        let (lines, lower, dropped) = dedup(lines);
        let mut text = rule_text(head, &lines);
        if let Some(row) = fallback {
            let body: Vec<String> = row.conjs.iter().map(Conj::text).collect();
            text.push_str("\n\n");
            text.push_str(&rule_text(head, &body));
        }
        Ok(Plan {
            keep: Vec::new(),
            members,
            fallback: fallback.map(|r| r.idx),
            text,
            lower,
            summary: format!(
                "{total} definitions -> {} (P1 `{x}` table of {distinct} keys, P3 {} holes, {} row columns; P5 collapsed {collapsed}, P2 dropped {dropped} duplicate conjuncts)",
                if fallback.is_some() {
                    "1 + the weakest definition"
                } else {
                    "1"
                },
                p3.len(),
                regular.len()
            ),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn plan_p4(
        &self,
        rows: &[Row<'a>],
        members: Vec<usize>,
        head: &str,
        helper: &str,
        (dci, dhi): (usize, usize),
        (x, xe, path, base): (&str, &'a ExprRef, &str, &'a ExprRef),
        cols: &[(usize, usize)],
        (class, depth): (Class, usize),
        total: usize,
        collapsed: usize,
        distinct: usize,
    ) -> Result<Plan<'a>, String> {
        if class >= Class::MayFatal {
            return Err("relation discriminator with arithmetic conjuncts".into());
        }
        let lead = rows.first().ok_or("empty group")?;
        let others: Vec<(usize, usize)> =
            cols.iter().copied().filter(|c| *c != (dci, dhi)).collect();
        let col_conjs: BTreeSet<usize> = others.iter().map(|c| c.0).collect();
        // Per-row conjuncts run inside loops: an error there would abandon
        // other rows, so only Pure conjuncts and user-function calls qualify.
        for &ci in &col_conjs {
            let c = lead.conjs.get(ci).ok_or("missing conjunct")?;
            let ok_shape = self.relation_call(c.stmt).is_some()
                || (c.class == Class::Pure && matches!(c.stmt.literal, Literal::Expr { .. }));
            if c.binds.is_some() || !ok_shape {
                return Err(format!(
                    "row column conjunct `{}` may raise an error inside a loop",
                    c.text()
                ));
            }
        }
        let row_depth = col_conjs
            .iter()
            .filter_map(|ci| lead.conjs.get(*ci))
            .map(|c| c.depth)
            .max()
            .unwrap_or(0);
        if !self.lower && row_depth.saturating_add(1) > depth {
            return Err("the helper would nest calls deeper than the definitions".into());
        }
        let disc_conj = lead.conjs.get(dci).ok_or("missing discriminator")?;
        let mut params: BTreeSet<String> = BTreeSet::new();
        for &ci in &col_conjs {
            if let Some(c) = lead.conjs.get(ci) {
                params.extend(c.uses.iter().cloned());
            }
        }
        // Insert the call after the last conjunct it replaces or depends on.
        let mut pos = dci;
        for &ci in &col_conjs {
            pos = pos.max(ci);
        }
        for v in params.iter().chain(disc_conj.uses.iter()) {
            if let Some(b) = lead
                .conjs
                .iter()
                .position(|c| c.binds.as_deref() == Some(v.as_str()))
            {
                pos = pos.max(b);
            }
        }

        // Conjuncts that then run before the join instead of after it.
        let first = cols.first().map_or(dci, |c| c.0);
        let late = self.lower && first != dci;
        let mut spare = if late {
            self.late_join_budget(lead, first, xe, &col_conjs, total)
                .ok_or_else(|| {
                    format!("`{x}` follows a varying conjunct that is too cheap to run after it")
                })?
        } else if self.lower {
            self.join_budget(xe, total).unwrap_or(0)
        } else {
            usize::MAX
        };
        for (ci, c) in lead.conjs.iter().enumerate() {
            if !self.lower || ci <= first || ci > pos || col_conjs.contains(&ci) {
                continue;
            }
            match self.conj_cost(c).and_then(|n| spare.checked_sub(n)) {
                Some(rest) => spare = rest,
                None => {
                    return Err(format!(
                        "`{}` is too costly to run before the relation join",
                        c.text()
                    ))
                }
            }
        }

        // Keys and per-key rows.
        let mut keys: Vec<&str> = Vec::new();
        let mut key_rows: BTreeMap<&Value, (usize, Vec<Vec<&str>>)> = BTreeMap::new();
        let mut seen: BTreeSet<Vec<&Value>> = BTreeSet::new();
        let mut row_values: Vec<Value> = Vec::new();
        for r in rows {
            let (Some(v), Some(t)) = (r.hole_value(dci, dhi), r.hole_text(dci, dhi)) else {
                return Err("missing discriminator".into());
            };
            let mut cells = Vec::new();
            let mut values = alloc::vec![v];
            for &(ci, hi) in &others {
                cells.push(r.hole_text(ci, hi).ok_or("missing column")?);
                values.push(r.hole_value(ci, hi).ok_or("missing column")?);
            }
            row_values.push(if others.is_empty() {
                v.clone()
            } else {
                Value::from(values.iter().map(|c| (*c).clone()).collect::<Vec<_>>())
            });
            if !seen.insert(values) {
                row_values.pop();
                continue;
            }
            let entry = key_rows.entry(v).or_insert_with(|| {
                keys.push(t);
                (keys.len().saturating_sub(1), Vec::new())
            });
            entry.1.push(cells);
        }
        let syn = lead.synthetic;
        let mut per_row_items = Vec::new();
        for &ci in &col_conjs {
            let c = lead.conjs.get(ci).ok_or("missing conjunct")?;
            let mut slot_of = BTreeMap::new();
            for (j, &(oci, ohi)) in others.iter().enumerate() {
                if oci == ci {
                    slot_of.insert(ohi, j.saturating_add(1));
                }
            }
            per_row_items.push(self.lstmt(c, syn, &slot_of));
        }
        let relation_item = LItem::Relation {
            x: xe,
            base,
            rows: Value::from(row_values),
            per_row: per_row_items,
            operands_first: late,
        };
        let n = keys.len();
        // The count-bounded walk calls `type_name` and `count`.
        let probe = n <= SMALL_KEY_SET || self.shadows("type_name") || self.shadows("count");
        let px = format!("{PREFIX}x");
        let mut arg_names = alloc::vec![px.clone()];
        arg_names.extend(params.iter().cloned());
        let mut call_args = alloc::vec![x.to_string()];
        call_args.extend(params.iter().cloned());
        let fhead = format!("{helper}({})", arg_names.join(", "));
        let mut helpers = Vec::new();
        let (pa, pg, pv, pc, prow, prows) = (
            format!("{PREFIX}a"),
            format!("{PREFIX}g"),
            format!("{PREFIX}v"),
            format!("{PREFIX}c"),
            format!("{PREFIX}row"),
            format!("{PREFIX}rows"),
        );
        let key_set = set_literal(&keys.iter().map(|k| k.to_string()).collect::<Vec<_>>());
        if others.is_empty() {
            helpers.push(rule_text(&fhead, &[format!("{px} in {key_set}")]));
            if probe {
                helpers.push(rule_text(
                    &fhead,
                    &[
                        format!("some {pc} in {key_set}"),
                        format!("{path}[{px}][{pc}]"),
                    ],
                ));
            } else {
                helpers.push(rule_text(
                    &fhead,
                    &[
                        format!("{pa} := {path}[{px}]"),
                        format!("type_name({pa}) in {{\"object\", \"set\"}}"),
                        format!("count({pa}) <= {n}"),
                        format!("some {pg}, {pv} in {pa}"),
                        pv.clone(),
                        format!("{pg} in {key_set}"),
                    ],
                ));
                helpers.push(rule_text(
                    &fhead,
                    &[
                        format!("{pa} := {path}[{px}]"),
                        format!("type_name({pa}) in {{\"object\", \"set\"}}"),
                        format!("count({pa}) > {n}"),
                        format!("some {pc} in {key_set}"),
                        format!("{pa}[{pc}]"),
                    ],
                ));
            }
        } else {
            let mut entries: Vec<(usize, &str, &Vec<Vec<&str>>)> = key_rows
                .values()
                .map(|&(order, ref rws)| (order, keys.get(order).copied().unwrap_or_default(), rws))
                .collect();
            entries.sort_by_key(|e| e.0);
            let table_entries: Vec<(String, String)> = entries
                .iter()
                .map(|&(_, k, rws)| {
                    let inner: Vec<String> = rws
                        .iter()
                        .map(|cells| format!("[{}]", cells.join(", ")))
                        .collect();
                    (k.to_string(), format!("[{}]", inner.join(", ")))
                })
                .collect();
            let table = object_literal(&table_entries);
            let mut per_row = Vec::new();
            for &ci in &col_conjs {
                let c = lead.conjs.get(ci).ok_or("missing conjunct")?;
                let mut subst = BTreeMap::new();
                for (j, &(oci, ohi)) in others.iter().enumerate() {
                    if oci == ci {
                        subst.insert(ohi, format!("{prow}[{j}]"));
                    }
                }
                per_row.push(c.render(&subst));
            }
            let mut equal = alloc::vec![format!("some {prow} in {table}[{px}]")];
            equal.extend(per_row.iter().cloned());
            helpers.push(rule_text(&fhead, &equal));
            if probe {
                let mut l = alloc::vec![
                    format!("some {pc}, {prows} in {table}"),
                    format!("{path}[{px}][{pc}]"),
                    format!("some {prow} in {prows}"),
                ];
                l.extend(per_row.iter().cloned());
                helpers.push(rule_text(&fhead, &l));
            } else {
                let mut l = alloc::vec![
                    format!("{pa} := {path}[{px}]"),
                    format!("type_name({pa}) in {{\"object\", \"set\"}}"),
                    format!("count({pa}) <= {n}"),
                    format!("some {pg}, {pv} in {pa}"),
                    pv.clone(),
                    format!("some {prow} in {table}[{pg}]"),
                ];
                l.extend(per_row.iter().cloned());
                helpers.push(rule_text(&fhead, &l));
                let mut wide = alloc::vec![
                    format!("{pa} := {path}[{px}]"),
                    format!("type_name({pa}) in {{\"object\", \"set\"}}"),
                    format!("count({pa}) > {n}"),
                    format!("some {pc}, {prows} in {table}"),
                    format!("{pa}[{pc}]"),
                    format!("some {prow} in {prows}"),
                ];
                wide.extend(per_row.iter().cloned());
                helpers.push(rule_text(&fhead, &wide));
            }
        }
        let call = format!("{helper}({})", call_args.join(", "));
        let none = BTreeMap::new();
        // Cost-aware order: the relation join never raises an error (equality
        // and `data` probes only), so a run of cheap Pure conjuncts right
        // after it (which never raise errors either) may run first without
        // changing results, as long as lowering can pay for them.
        let relation_safe = core::iter::once(dci)
            .chain(col_conjs.iter().copied())
            .all(|ci| {
                lead.conjs
                    .get(ci)
                    .is_some_and(|c| c.class == Class::Pure || self.relation_call(c.stmt).is_some())
            });
        let mut lines = Vec::new();
        let mut relation_item = Some(relation_item);
        let mut deferred = None;
        let mut hoisted = 0_usize;
        for (ci, c) in lead.conjs.iter().enumerate() {
            if let Some(item) = deferred.take() {
                let rest = if self.lower {
                    self.conj_cost(c).and_then(|cost| spare.checked_sub(cost))
                } else {
                    Some(spare)
                };
                if let Some(rest) = rest.filter(|_| relation_safe && is_cheap(c)) {
                    spare = rest;
                    deferred = Some(item);
                    hoisted = hoisted.saturating_add(1);
                } else {
                    // Never deduplicated (marked as binding).
                    lines.push((call.clone(), true, item));
                }
            }
            if ci != dci && !col_conjs.contains(&ci) {
                lines.push((c.text(), c.binds.is_some(), self.item(c, syn, &none)));
            }
            if ci == pos {
                deferred = relation_item.take();
            }
        }
        if let Some(item) = deferred {
            lines.push((call.clone(), true, item));
        }
        let (lines, lower, dropped) = dedup(lines);
        let mut text = rule_text(head, &lines);
        for h in helpers {
            text.push_str("\n\n");
            text.push_str(&h);
        }
        Ok(Plan {
            keep: Vec::new(),
            members,
            fallback: None,
            text,
            lower,
            summary: format!(
                "{total} definitions -> 1 + helper {helper} (P4 `{x}` via {path} with reflexive arm over {distinct} keys, {} row columns, {}; {hoisted} cheap conjuncts moved before the join; P5 collapsed {collapsed}, P2 dropped {dropped} duplicate conjuncts)",
                others.len(),
                if self.lower || probe {
                    "probe keys".to_string()
                } else {
                    format!("count-bounded walk at {n}")
                }
            ),
        })
    }
}

struct Candidate<'a> {
    name: String,
    value: String,
    head: String,
    rows: Vec<Row<'a>>,
    /// Ordinal of the last member among the definitions of the rule.
    last: usize,
    /// Rows of one definition with `some v in <constant>` expanded.
    expanded: bool,
    /// Constant rule inlined by the expansion.
    keep: Option<String>,
}

/// Expanded rows and the constant rule they iterate (if any).
type Expanded<'a> = (Vec<Row<'a>>, Option<String>);

/// `x <op> v.f` (an ordering comparison) whose hole has constants of one
/// type in all rows and whose other side never raises.
fn uniform_comparison(c: &Conj<'_>, rows: &[Row<'_>], ci: usize) -> bool {
    if c.holes.len() != 1 || !matches!(c.stmt.literal, Literal::Expr { .. }) {
        return false;
    }
    let Some(e) = stmt_expr(c.stmt) else {
        return false;
    };
    let Expr::BoolExpr {
        ref op,
        ref lhs,
        ref rhs,
        ..
    } = *e
    else {
        return false;
    };
    if !matches!(*op, BoolOp::Lt | BoolOp::Le | BoolOp::Gt | BoolOp::Ge) {
        return false;
    }
    let other = if c.hole_at(lhs) == Some(0) {
        rhs
    } else if c.hole_at(rhs) == Some(0) {
        lhs
    } else {
        return false;
    };
    if !pure_shape(other) || c.has_hole_in(other) {
        return false;
    }
    let mut kinds = rows
        .iter()
        .map(|r| r.hole_value(ci, 0).map(core::mem::discriminant));
    let Some(Some(kind)) = kinds.next() else {
        return false;
    };
    kinds.all(|k| k == Some(kind))
}

/// Rewrite eligible rule groups in `modules`. Modules that do not change are
/// not returned; the report explains every grouped or skipped rule.
pub fn rewrite(modules: &[Ref<Module>]) -> RewriteOutput {
    let mut out = RewriteOutput::default();
    for (midx, plans) in analyze(modules, false, &[], &mut out.report) {
        let Some(module) = modules.get(midx) else {
            continue;
        };
        let source = &module.package.span.source;
        let file = source.file().clone();
        let imports = if module.rego_v1 {
            String::new()
        } else {
            match v0_keyword_imports(module) {
                Ok(i) => i,
                Err(reason) => {
                    out.report
                        .push(format!("rule-group: {file}: module skipped: {reason}"));
                    continue;
                }
            }
        };
        match splice(module, source.contents(), &plans, &imports) {
            Some(text) => out.modules.push((midx, text)),
            None => out.report.push(format!(
                "rule-group: {file}: module skipped: could not splice rule spans"
            )),
        }
    }
    out
}

#[cfg_attr(not(feature = "bench-rule-group-lower"), allow(dead_code))]
/// Plan rule groups for lowering by the RVM compiler (also expands
/// `some v in <constant>` bodies). Returns the lowered groups and the report.
/// Calls to the registered host-await builtins `host` are never inlined.
pub fn plan_lowering<'a>(
    modules: &'a [Ref<Module>],
    host: &[&str],
) -> (Vec<Lowered<'a>>, Vec<String>) {
    let mut report = Vec::new();
    let mut lowered = Vec::new();
    for (midx, plans) in analyze(modules, true, host, &mut report) {
        let Some(module) = modules.get(midx) else {
            continue;
        };
        for plan in plans {
            let mut members: Vec<&Rule> = Vec::new();
            for m in &plan.members {
                if let Some(rule) = module.policy.get(*m) {
                    // Rows of an expanded definition share one member.
                    if !members.last().is_some_and(|r| core::ptr::eq(*r, &**rule)) {
                        members.push(rule);
                    }
                }
            }
            lowered.push(Lowered {
                members,
                fallback: plan
                    .fallback
                    .and_then(|m| module.policy.get(m))
                    .map(|r| &**r),
                items: plan.lower,
                keep_rules: plan.keep,
            });
        }
    }
    (lowered, report)
}

/// Plans per module (modules without plans are omitted).
fn analyze<'a>(
    modules: &'a [Ref<Module>],
    lower: bool,
    host: &[&str],
    report: &mut Vec<String>,
) -> Vec<(usize, Vec<Plan<'a>>)> {
    let mut out = Vec::new();
    let mut budget = PLAN_BUDGET;
    // Helper names must not clash with any module (of the same package).
    let reserved = !lower
        && modules
            .iter()
            .any(|m| m.package.span.source.contents().contains(PREFIX));
    for (midx, module) in modules.iter().enumerate() {
        let source = &module.package.span.source;
        let file = source.file().clone();
        let pkg = module.package.refr.span().text();
        let tag = if lower {
            "rule-group-lower"
        } else {
            "rule-group"
        };
        let say = |o: &mut Vec<String>, msg: String| {
            o.push(format!("{tag}: {file}: {msg}"));
        };
        // Rego v0 modules are analyzed like v1 ones: the parser already
        // resolved the version differences into the AST (a v0 `p[x] { }` or
        // `a.b { }` is a `RuleHead::Set`, which is never grouped; `in`,
        // `some ... in` and `every` only appear when their keywords are
        // enabled). Evaluation does not depend on the version. The text path
        // enables the keywords its output needs (see `rewrite`).
        if module.target.is_some() {
            say(report, "module skipped: uses __target__".into());
            continue;
        }
        if !lower && !module.rego_v1 {
            if let Err(reason) = v0_keyword_imports(module) {
                say(report, format!("module skipped: {reason}"));
                continue;
            }
        }
        if reserved {
            say(
                report,
                format!("module skipped: a module already uses the reserved prefix `{PREFIX}`"),
            );
            continue;
        }
        let mut ctx = Ctx::new(modules, midx, module);
        ctx.host = host.iter().map(|h| (*h).to_string()).collect();
        ctx.lower = lower;
        ctx.budget = budget;
        let mut cands: Vec<Candidate<'_>> = Vec::new();
        let mut by_key: BTreeMap<(String, String, Vec<String>), usize> = BTreeMap::new();
        // Definitions seen so far of each rule.
        let mut defs_by_name: BTreeMap<String, usize> = BTreeMap::new();
        let mut skipped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut memory_error = None;
        for (pidx, rule) in module.policy.iter().enumerate() {
            if let Rule::Spec {
                head:
                    RuleHead::Compr { ref refr, .. }
                    | RuleHead::Set { ref refr, .. }
                    | RuleHead::Func { ref refr, .. },
                ..
            } = **rule
            {
                if let Some(n) = ref_path(refr).and_then(|p| p.into_iter().next()) {
                    let n = defs_by_name.entry(n).or_default();
                    *n = n.saturating_add(1);
                }
            }
            let Ok((name, value, head)) = head_of(rule) else {
                continue;
            };
            let ordinal = defs_by_name.get(&name).copied().unwrap_or(0);
            if let Err(e) = crate::utils::limits::enforce_memory_limit() {
                memory_error = Some(e.to_string());
                break;
            }
            if lower {
                match ctx.expand_rows(pidx, rule) {
                    Ok(Some((rows, keep))) => {
                        cands.push(Candidate {
                            name,
                            value,
                            head,
                            rows,
                            last: ordinal,
                            expanded: true,
                            keep: keep.map(|k| format!("data.{pkg}.{k}")),
                        });
                        continue;
                    }
                    Ok(None) => {}
                    Err(reason) => {
                        skipped
                            .entry(name)
                            .or_default()
                            .push(format!("line {}: {reason}", rule.span().line));
                        continue;
                    }
                }
            }
            match ctx.make_row(pidx, rule) {
                Ok(row) => {
                    let templates: Vec<String> =
                        row.conjs.iter().map(|c| c.template.clone()).collect();
                    let key = (name.clone(), value.clone(), templates);
                    let run = by_key
                        .get(&key)
                        .and_then(|i| cands.get_mut(*i))
                        .filter(|c| c.last.saturating_add(1) == ordinal);
                    if let Some(c) = run {
                        c.rows.push(row);
                        c.last = ordinal;
                    } else {
                        by_key.insert(key, cands.len());
                        cands.push(Candidate {
                            name,
                            value,
                            head,
                            rows: alloc::vec![row],
                            last: ordinal,
                            expanded: false,
                            keep: None,
                        });
                    }
                }
                Err(reason) => skipped
                    .entry(name)
                    .or_default()
                    .push(format!("line {}: {reason}", rule.span().line)),
            }
        }
        budget = ctx.budget;
        if let Some(e) = memory_error {
            say(report, format!("module skipped: {e}"));
            continue;
        }
        for (name, reasons) in &skipped {
            for r in reasons {
                say(
                    report,
                    format!("data.{pkg}.{name}: definition left as is ({r})"),
                );
            }
        }
        let mut plans = Vec::new();
        let mut counter = 0_usize;
        for cand in cands {
            let Candidate {
                name,
                value,
                head,
                rows,
                expanded,
                keep,
                ..
            } = cand;
            let label = format!(
                "data.{pkg}.{name} [value {value}]{}",
                if expanded {
                    " (expanded `some ... in` constant)"
                } else {
                    ""
                }
            );
            if rows.len() < 2 && !expanded {
                if let Some(plan) = rows
                    .first()
                    .filter(|_| lower)
                    .and_then(|r| ctx.dedup_single(r))
                {
                    say(report, format!("{label}: lowered {}", plan.summary));
                    plans.push(plan);
                }
                continue;
            }
            let helper = if lower {
                "(inline)".to_string()
            } else {
                format!("{PREFIX}{name}_m{midx}_{counter}")
            };
            let tail: Vec<&LiteralStmt> = rows
                .first()
                .map(|r| {
                    r.conjs
                        .iter()
                        .filter(|c| c.in_loop)
                        .map(|c| c.stmt)
                        .collect()
                })
                .unwrap_or_default();
            let planned = ctx
                .plan_group(GroupInput {
                    rows,
                    head: &head,
                    helper,
                })
                .and_then(|plan| {
                    if in_loop_tail(&plan.lower, &tail) {
                        Ok(plan)
                    } else {
                        Err("a conjunct that may raise inside the loop would not run last".into())
                    }
                });
            match planned {
                Ok(mut plan) => {
                    plan.keep.extend(keep);
                    let verb = if lower { "lowered" } else { "grouped" };
                    say(report, format!("{label}: {verb} {}", plan.summary));
                    counter = counter.saturating_add(1);
                    plans.push(plan);
                }
                Err(reason) => say(report, format!("{label}: not grouped: {reason}")),
            }
        }
        if !plans.is_empty() {
            out.push((midx, plans));
        }
    }
    out
}

/// Whether the conjuncts that must run inside a loop frame (`tail`, in order)
/// are exactly the last items of `lower`.
fn in_loop_tail(lower: &[LItem<'_>], tail: &[&LiteralStmt]) -> bool {
    let Some(start) = lower.len().checked_sub(tail.len()) else {
        return false;
    };
    lower.iter().enumerate().all(|(i, item)| match *item {
        LItem::Stmt(ref st) => i.checked_sub(start).map_or(!st.in_loop, |j| {
            st.in_loop && tail.get(j).is_some_and(|t| core::ptr::eq(*t, st.stmt))
        }),
        LItem::Relation { ref per_row, .. } => i < start && per_row.iter().all(|st| !st.in_loop),
        LItem::InSet { .. } | LItem::Table { .. } => i < start,
    })
}

/// Imports (` import future.keywords.<kw>` each) that a Rego v0 module needs
/// for the keywords of the generated text (`if`, `in`). Errors if the module
/// uses a missing keyword as an identifier, since enabling it could change
/// how the module parses.
fn v0_keyword_imports(module: &Module) -> Result<String, String> {
    let mut needed: Vec<&str> = alloc::vec!["if", "in"];
    for import in &module.imports {
        let path = ref_path(&import.refr).unwrap_or_default();
        match *path
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            ["future", "keywords"] => needed.clear(),
            // In v0, importing `every` also enables `in`.
            ["future", "keywords", "every"] => needed.retain(|k| *k != "in"),
            ["future", "keywords", kw] => needed.retain(|k| *k != kw),
            _ => {}
        }
    }
    if needed.is_empty() {
        return Ok(String::new());
    }
    let mut lexer = crate::lexer::Lexer::new(&module.package.span.source);
    // The module already parsed under the engine's column limit.
    lexer.set_max_col(core::num::NonZeroU32::MAX);
    loop {
        let tok = lexer
            .next_token()
            .map_err(|e| format!("could not scan Rego v0 module: {e}"))?;
        match tok.0 {
            crate::lexer::TokenKind::Eof => break,
            crate::lexer::TokenKind::Ident if needed.contains(&tok.1.text()) => {
                return Err(format!(
                    "Rego v0 module uses `{}` as an identifier (line {})",
                    tok.1.text(),
                    tok.1.line
                ));
            }
            _ => {}
        }
    }
    Ok(needed
        .iter()
        .map(|k| format!(" import future.keywords.{k}"))
        .collect())
}

/// Replace the first member of each plan by the generated text and blank the
/// other members (keeping line breaks so untouched rules keep their lines).
/// `imports` is inserted right after the package path (on its line).
fn splice(module: &Module, contents: &str, plans: &[Plan], imports: &str) -> Option<String> {
    let mut edits: Vec<(usize, usize, Option<&str>)> = Vec::new();
    if !imports.is_empty() {
        let at = idx(module.package.span.end)?;
        edits.push((at, at, Some(imports)));
    }
    for plan in plans {
        for (i, m) in plan.members.iter().enumerate() {
            let span = module.policy.get(*m)?.span();
            let text = (i == 0).then_some(plan.text.as_str());
            let (start, end) = extend_quotes(contents, idx(span.start)?, idx(span.end)?);
            edits.push((start, end, text));
        }
    }
    edits.sort_by_key(|e| e.0);
    let mut out = String::new();
    let mut pos = 0_usize;
    for (start, end, text) in edits {
        if start < pos || end < start {
            return None;
        }
        out.push_str(contents.get(pos..start)?);
        match text {
            Some(t) => out.push_str(t),
            None => out.extend(contents.get(start..end)?.chars().filter(|c| *c == '\n')),
        }
        pos = end;
    }
    out.push_str(contents.get(pos..)?);
    Some(out)
}
