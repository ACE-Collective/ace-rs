//! Which assertions in test code bound a measured time on the side a slow machine breaks.
//!
//! Each test function is walked in order, with a scope per block, and each binding keeps a `Val`:
//! what kind of time it holds, if any, and where that came from. An assertion's condition is then
//! read comparison by comparison.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use proc_macro2::Span;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprBinary, ExprCall, ExprMethodCall, ExprPath, Lit, Macro,
    MacroDelimiter, Member, Pat, Signature, Stmt, Token, UnOp,
};

use crate::sql;

/// Which way a measured time moves while the test runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Grows: its cap is what a slow machine breaks.
    Elapsed,
    /// Shrinks: its floor is.
    Remaining,
    /// Its distance from a constant (`(x - c).abs()`): its cap bounds both sides.
    Both,
}

impl Dir {
    fn flip(self) -> Dir {
        match self {
            Dir::Elapsed => Dir::Remaining,
            Dir::Remaining => Dir::Elapsed,
            Dir::Both => Dir::Both,
        }
    }
}

/// The side of a measured time an assertion bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    CapsElapsed,
    FloorsRemaining,
}

impl Bound {
    pub fn describe(self) -> &'static str {
        match self {
            Bound::CapsElapsed => "caps an elapsed time",
            Bound::FloorsRemaining => "floors a time remaining",
        }
    }
}

/// An assertion that bounds a measured time, by its first and last lines (1-based).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub first: usize,
    pub last: usize,
    pub bound: Bound,
}

/// A point in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Point {
    /// A clock read, or a row's stamp: an elapsed time is measured from it.
    Plain,
    /// A clock read plus a duration, or a stamp named for a deadline or an expiry: a time remaining
    /// is measured to it.
    Deadline,
}

/// Where a measured time started: the loops around that clock read, and the bindings it went
/// through since.
#[derive(Clone, Debug, Default)]
struct Root {
    loops: Vec<usize>,
    vars: Vec<String>,
}

/// What a value holds, as far as the syntax shows.
#[derive(Clone, Debug, Default)]
struct Val {
    /// The kind of measured time it is.
    dir: Option<Dir>,
    /// It comes from a clock read (the test's or the database's), not from a name: a bound that
    /// includes one allows for a time the test measured.
    clock: bool,
    point: Option<Point>,
    /// Read back from a row, a response, an event or a future: a field, key or binding named like
    /// a time (`*_seconds`, `*_secs`, `*_ms`, `*_millis`) holds one.
    read_back: bool,
    /// A parameter, or a name bound nowhere the function shows: read by its name too.
    unknown: bool,
    /// Made by the test from no clock and nothing read back: a literal, a constant, a struct the
    /// test builds, a call whose arguments are such (`parse_from_rfc3339("...")`). Date arithmetic
    /// between two such values measures nothing.
    fixed: bool,
    /// When the value was read, in the order of the function's reads: a clock read, a call, an
    /// `.await`. A field keeps its base's, so a stamp the code under test set is placed where its
    /// row or response came back.
    at: Option<usize>,
    /// A collection's elements.
    elem: Option<Box<Val>>,
    tuple: Option<Vec<Val>>,
    /// A query's columns by name.
    fields: Option<HashMap<String, Val>>,
    /// A range's start and end.
    range: Option<Box<(Option<Val>, Option<Val>)>>,
    roots: Vec<Root>,
}

impl Val {
    fn derived(&self) -> Val {
        Val {
            read_back: self.read_back,
            unknown: self.unknown,
            fixed: self.fixed,
            at: self.at,
            ..Val::default()
        }
    }

    /// Holds no time and comes from nothing the test read: a literal, a constant.
    fn constant() -> Val {
        Val {
            fixed: true,
            ..Val::default()
        }
    }

    /// Holds a time: a measured one, or a point.
    fn timed(&self) -> bool {
        self.dir.is_some() || self.point.is_some()
    }

    fn merge(mut self, other: Val) -> Val {
        self.dir = self.dir.or(other.dir);
        self.clock |= other.clock;
        self.point = self.point.or(other.point);
        self.read_back |= other.read_back;
        self.unknown |= other.unknown;
        self.fixed &= other.fixed;
        self.at = self.at.or(other.at);
        self.elem = match (self.elem, other.elem) {
            (Some(a), Some(b)) => Some(Box::new(a.merge(*b))),
            (a, b) => a.or(b),
        };
        self.tuple = self.tuple.or(other.tuple);
        self.fields = self.fields.or(other.fields);
        self.range = self.range.or(other.range);
        self.roots.extend(other.roots);
        self
    }

    fn element(&self) -> Val {
        match &self.elem {
            Some(elem) => (**elem).clone(),
            None => self.derived(),
        }
    }
}

const ASSERTS: [&str; 3] = ["assert", "debug_assert", "prop_assert"];
const CLOCK_TYPES: [&str; 7] = [
    "Instant",
    "Utc",
    "Local",
    "SystemTime",
    "OffsetDateTime",
    "Timestamp",
    "Zoned",
];
const QUERIES: [&str; 12] = [
    "query",
    "query_as",
    "query_scalar",
    "query_with",
    "query_as_with",
    "query_scalar_with",
    "query_unchecked",
    "query_as_unchecked",
    "query_scalar_unchecked",
    "query_file",
    "query_file_as",
    "query_file_scalar",
];
/// Calls whose value is their last argument's: a task's result, a timeout's future, the futures
/// joined, a wrapper, a duration made from a number.
const PASS_THROUGH: [&str; 26] = [
    "join_all",
    "try_join_all",
    "spawn",
    "spawn_blocking",
    "spawn_local",
    "timeout",
    "block_on",
    "Some",
    "Ok",
    "black_box",
    "identity",
    "from_secs",
    "from_millis",
    "from_micros",
    "from_nanos",
    "from_secs_f64",
    "from_secs_f32",
    "seconds",
    "milliseconds",
    "microseconds",
    "nanoseconds",
    "minutes",
    "hours",
    "days",
    "weeks",
    "from_std",
];
/// Methods whose value holds no time of what they're called on.
const KILLS: [&str; 18] = [
    "len",
    "is_empty",
    "count",
    "rows_affected",
    "is_some",
    "is_none",
    "is_ok",
    "is_err",
    "contains",
    "contains_key",
    "starts_with",
    "ends_with",
    "eq",
    "ne",
    "cmp",
    "partial_cmp",
    "is_zero",
    "any",
];
/// Methods that take one element of a collection.
const ELEMENT: [&str; 14] = [
    "first",
    "last",
    "max",
    "min",
    "sum",
    "next",
    "nth",
    "pop",
    "max_by_key",
    "min_by_key",
    "max_by",
    "min_by",
    "next_back",
    "remove",
];
const READS: [&str; 7] = [
    "fetch",
    "fetch_one",
    "fetch_all",
    "fetch_optional",
    "json",
    "text",
    "bytes",
];
const SLEEPS: [&str; 3] = ["sleep", "sleep_until", "tick"];

/// The bounds on measured times in a file's test code. `whole` is true for a file that is test
/// code throughout (under tests/, a test module's own file); otherwise only `#[cfg(test)]` items
/// and test functions are read.
pub fn assertions(file: &syn::File, whole: bool) -> Vec<Found> {
    let mut items = Items {
        test: whole,
        found: Vec::new(),
    };
    items.visit_file(file);
    items.found
}

/// Whether attributes make an item test code: `#[cfg(test)]` (or a cfg that requires test), or a
/// test attribute (`#[test]`, `#[tokio::test]`).
fn is_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let path = attr.path();
        if path.segments.last().is_some_and(|s| s.ident == "test") {
            return true;
        }
        if !path.is_ident("cfg") {
            return false;
        }
        let Ok(list) = attr.meta.require_list() else {
            return false;
        };
        let mut idents = Vec::new();
        idents_of(list.tokens.clone(), &mut idents);
        idents.iter().any(|i| i == "test") && !idents.iter().any(|i| i == "not" || i == "any")
    })
}

fn idents_of(tokens: proc_macro2::TokenStream, out: &mut Vec<String>) {
    for tree in tokens {
        match tree {
            proc_macro2::TokenTree::Ident(ident) => out.push(ident.to_string()),
            proc_macro2::TokenTree::Group(group) => idents_of(group.stream(), out),
            _ => {}
        }
    }
}

/// Finds the test functions among items.
struct Items {
    test: bool,
    found: Vec<Found>,
}

impl Items {
    fn function(&mut self, attrs: &[Attribute], sig: &Signature, block: &Block) {
        if !(self.test || is_test(attrs)) {
            return;
        }
        let mut analyzer = Analyzer::default();
        analyzer.scopes.push(HashMap::new());
        for input in &sig.inputs {
            if let syn::FnArg::Typed(typed) = input {
                analyzer.bind(
                    &typed.pat,
                    Val {
                        unknown: true,
                        ..Val::default()
                    },
                );
            }
        }
        analyzer.block(block);
        self.found.extend(analyzer.found);
    }

    fn scoped(&mut self, attrs: &[Attribute], walk: impl FnOnce(&mut Self)) {
        let was = self.test;
        self.test |= is_test(attrs);
        walk(self);
        self.test = was;
    }
}

impl<'ast> Visit<'ast> for Items {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        self.scoped(&item.attrs, |s| visit::visit_item_mod(s, item));
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.scoped(&item.attrs, |s| visit::visit_item_impl(s, item));
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.scoped(&item.attrs, |s| visit::visit_item_trait(s, item));
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.attrs, &item.sig, &item.block);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.attrs, &item.sig, &item.block);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(block) = &item.default {
            self.function(&item.attrs, &item.sig, block);
        }
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        // items written inside a macro, when they parse as items
        if self.test
            && let Ok(file) = syn::parse2::<syn::File>(item.mac.tokens.clone())
        {
            self.visit_file(&file);
        }
    }
}

struct LoopFrame {
    id: usize,
    /// A `loop`, a `while`, or a `while let` that sleeps: a poll, whose deadline may be an
    /// assertion in it.
    poll: bool,
    /// The names assigned anywhere in it.
    assigned: HashSet<String>,
}

#[derive(Default)]
struct Analyzer {
    scopes: Vec<HashMap<String, Val>>,
    loops: Vec<LoopFrame>,
    next_loop: usize,
    /// The reads so far, in the order the function makes them (`Val::at`).
    reads: Cell<usize>,
    found: Vec<Found>,
}

impl Analyzer {
    /// The next read's place in the function's order.
    fn read(&self) -> usize {
        self.reads.set(self.reads.get() + 1);
        self.reads.get()
    }

    fn site(&self) -> Root {
        Root {
            loops: self.loops.iter().map(|l| l.id).collect(),
            vars: Vec::new(),
        }
    }

    fn scoped<T>(&mut self, walk: impl FnOnce(&mut Self) -> T) -> T {
        self.scopes.push(HashMap::new());
        let out = walk(self);
        self.scopes.pop();
        out
    }

    fn block(&mut self, block: &Block) -> Val {
        self.scoped(|s| {
            let mut tail = Val::default();
            for (k, stmt) in block.stmts.iter().enumerate() {
                let value = s.stmt(stmt);
                if k + 1 == block.stmts.len() {
                    tail = value;
                }
            }
            tail
        })
    }

    fn stmt(&mut self, stmt: &Stmt) -> Val {
        match stmt {
            Stmt::Local(local) => {
                let mut value = Val::default();
                if let Some(init) = &local.init {
                    value = self.expr(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.expr(diverge);
                    }
                }
                self.bind(&local.pat, value);
                Val::default()
            }
            Stmt::Expr(expr, semi) => {
                let value = self.expr(expr);
                if semi.is_some() {
                    Val::default()
                } else {
                    value
                }
            }
            Stmt::Macro(stmt) => {
                self.mac(&stmt.mac);
                Val::default()
            }
            Stmt::Item(item) => {
                // a function or module inside a test function is test code, with scopes of its own
                let mut items = Items {
                    test: true,
                    found: Vec::new(),
                };
                items.visit_item(item);
                self.found.extend(items.found);
                Val::default()
            }
        }
    }

    fn lookup(&self, name: &str) -> Option<&Val> {
        self.scopes.iter().rev().find_map(|scope| scope.get(name))
    }

    /// Binds a pattern's names to what the value gives each.
    fn bind(&mut self, pat: &Pat, value: Val) {
        match pat {
            Pat::Ident(ident) => {
                if let Some((_, sub)) = &ident.subpat {
                    self.bind(sub, value.clone());
                }
                let name = ident.ident.to_string();
                let value = tracked(&name, named(&name, value));
                if let Some(scope) = self.scopes.last_mut() {
                    scope.insert(name, value);
                }
            }
            Pat::Tuple(tuple) => {
                for (k, elem) in tuple.elems.iter().enumerate() {
                    let part = value
                        .tuple
                        .as_ref()
                        .and_then(|t| t.get(k).cloned())
                        .unwrap_or_else(|| value.derived());
                    self.bind(elem, part);
                }
            }
            Pat::TupleStruct(tuple) => {
                if tuple.elems.len() == 1 {
                    self.bind(&tuple.elems[0], value);
                } else {
                    for elem in &tuple.elems {
                        self.bind(elem, value.derived());
                    }
                }
            }
            Pat::Struct(fields) => {
                for field in &fields.fields {
                    let part = self.field(&value, &field.member);
                    self.bind(&field.pat, part);
                }
            }
            Pat::Reference(reference) => self.bind(&reference.pat, value),
            Pat::Paren(paren) => self.bind(&paren.pat, value),
            Pat::Type(typed) => self.bind(&typed.pat, value),
            Pat::Slice(slice) => {
                for elem in &slice.elems {
                    self.bind(elem, value.element());
                }
            }
            Pat::Or(or) => {
                for case in &or.cases {
                    self.bind(case, value.clone());
                }
            }
            _ => {}
        }
    }

    /// Assigns to a name already bound, in the scope that holds it.
    fn assign(&mut self, target: &Expr, value: Val) {
        match target {
            Expr::Path(path) => {
                let Some(name) = path.path.get_ident().map(ToString::to_string) else {
                    return;
                };
                let value = tracked(&name, value);
                match self
                    .scopes
                    .iter_mut()
                    .rev()
                    .find(|scope| scope.contains_key(&name))
                {
                    Some(scope) => {
                        scope.insert(name, value);
                    }
                    None => {
                        if let Some(scope) = self.scopes.last_mut() {
                            scope.insert(name, value);
                        }
                    }
                }
            }
            Expr::Tuple(tuple) => {
                for (k, elem) in tuple.elems.iter().enumerate() {
                    let part = value
                        .tuple
                        .as_ref()
                        .and_then(|t| t.get(k).cloned())
                        .unwrap_or_default();
                    self.assign(elem, part);
                }
            }
            _ => {}
        }
    }

    fn in_loop<T>(
        &mut self,
        poll: bool,
        assigned: HashSet<String>,
        walk: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.next_loop += 1;
        self.loops.push(LoopFrame {
            id: self.next_loop,
            poll,
            assigned,
        });
        let out = walk(self);
        self.loops.pop();
        out
    }

    fn expr(&mut self, expr: &Expr) -> Val {
        match expr {
            Expr::Array(array) => {
                let mut elem: Option<Val> = None;
                for item in &array.elems {
                    let value = self.expr(item);
                    elem = Some(match elem {
                        Some(e) => e.merge(value),
                        None => value,
                    });
                }
                Val {
                    elem: elem.map(Box::new),
                    ..Val::default()
                }
            }
            Expr::Assign(assign) => {
                let value = self.expr(&assign.right);
                self.assign(&assign.left, value);
                Val::default()
            }
            Expr::Async(block) => self.block(&block.block),
            Expr::Await(awaited) => {
                let value = self.expr(&awaited.base);
                self.read_back(value)
            }
            Expr::Binary(binary) => self.binary(binary),
            Expr::Block(block) => self.block(&block.block),
            Expr::Break(brk) => {
                if let Some(value) = &brk.expr {
                    self.expr(value);
                }
                Val::default()
            }
            Expr::Call(call) => self.call(call),
            Expr::Cast(cast) => self.expr(&cast.expr),
            Expr::Closure(closure) => self.scoped(|s| {
                for input in &closure.inputs {
                    s.bind(
                        input,
                        Val {
                            unknown: true,
                            ..Val::default()
                        },
                    );
                }
                s.expr(&closure.body)
            }),
            Expr::Const(block) => self.block(&block.block),
            Expr::Field(field) => {
                let base = self.expr(&field.base);
                self.field(&base, &field.member)
            }
            Expr::ForLoop(for_loop) => {
                let iterated = self.expr(&for_loop.expr);
                let assigned = assigned_in(&for_loop.body);
                self.in_loop(false, assigned, |s| {
                    s.scoped(|s| {
                        s.bind(&for_loop.pat, iterated.element());
                        s.block(&for_loop.body);
                    });
                });
                Val::default()
            }
            Expr::Group(group) => self.expr(&group.expr),
            Expr::If(if_expr) => {
                let then = self.scoped(|s| {
                    s.expr(&if_expr.cond);
                    s.block(&if_expr.then_branch)
                });
                match &if_expr.else_branch {
                    Some((_, other)) => {
                        let other = self.expr(other);
                        then.merge(other)
                    }
                    None => then,
                }
            }
            Expr::Index(index) => {
                let base = self.expr(&index.expr);
                self.expr(&index.index);
                indexed(&base, &index.index)
            }
            Expr::Lit(_) => Val::constant(),
            Expr::Let(let_expr) => {
                let value = self.expr(&let_expr.expr);
                self.bind(&let_expr.pat, value);
                Val::default()
            }
            Expr::Loop(loop_expr) => {
                let assigned = assigned_in(&loop_expr.body);
                self.in_loop(true, assigned, |s| s.block(&loop_expr.body));
                Val::default()
            }
            Expr::Macro(mac) => self.mac(&mac.mac),
            Expr::Match(match_expr) => {
                let scrutinee = self.expr(&match_expr.expr);
                let mut out: Option<Val> = None;
                for arm in &match_expr.arms {
                    let value = self.scoped(|s| {
                        s.bind(&arm.pat, scrutinee.clone());
                        if let Some((_, guard)) = &arm.guard {
                            s.expr(guard);
                        }
                        s.expr(&arm.body)
                    });
                    out = Some(match out {
                        Some(o) => o.merge(value),
                        None => value,
                    });
                }
                out.unwrap_or_default()
            }
            Expr::MethodCall(call) => self.method(call),
            Expr::Paren(paren) => self.expr(&paren.expr),
            Expr::Path(path) => self.path(path),
            Expr::Range(range) => {
                let start = range.start.as_ref().map(|e| self.expr(e));
                let end = range.end.as_ref().map(|e| self.expr(e));
                Val {
                    range: Some(Box::new((start, end))),
                    ..Val::default()
                }
            }
            Expr::Reference(reference) => self.expr(&reference.expr),
            Expr::Repeat(repeat) => {
                let value = self.expr(&repeat.expr);
                self.expr(&repeat.len);
                Val {
                    elem: Some(Box::new(value)),
                    ..Val::default()
                }
            }
            Expr::Return(ret) => {
                if let Some(value) = &ret.expr {
                    self.expr(value);
                }
                Val::default()
            }
            Expr::Struct(structure) => {
                let mut fixed = true;
                for field in &structure.fields {
                    let value = self.expr(&field.expr);
                    fixed &= value.fixed;
                }
                if let Some(rest) = &structure.rest {
                    let value = self.expr(rest);
                    fixed &= value.fixed;
                }
                Val {
                    fixed,
                    ..Val::default()
                }
            }
            Expr::Try(tried) => self.expr(&tried.expr),
            Expr::TryBlock(block) => self.block(&block.block),
            Expr::Tuple(tuple) => {
                let parts: Vec<Val> = tuple.elems.iter().map(|e| self.expr(e)).collect();
                Val {
                    clock: parts.iter().any(|p| p.clock),
                    tuple: Some(parts),
                    ..Val::default()
                }
            }
            Expr::Unary(unary) => {
                let mut value = self.expr(&unary.expr);
                match unary.op {
                    UnOp::Neg(_) => {
                        value.dir = value.dir.map(Dir::flip);
                        value
                    }
                    UnOp::Not(_) => Val::default(),
                    _ => value,
                }
            }
            Expr::Unsafe(block) => self.block(&block.block),
            Expr::While(while_expr) => {
                let is_let = has_let(&while_expr.cond);
                let poll = !is_let || sleeps(&while_expr.body);
                let mut assigned = assigned_in(&while_expr.body);
                assigned.extend(assigned_in_expr(&while_expr.cond));
                self.in_loop(poll, assigned, |s| {
                    s.scoped(|s| {
                        s.expr(&while_expr.cond);
                        s.block(&while_expr.body);
                    });
                });
                Val::default()
            }
            _ => Val::default(),
        }
    }

    fn path(&mut self, path: &ExprPath) -> Val {
        let Some(ident) = path.path.get_ident() else {
            // a constant (`UNIX_EPOCH`, `Duration::ZERO`) or a unit variant
            return Val::constant();
        };
        let name = ident.to_string();
        match self.lookup(&name) {
            Some(value) => value.clone(),
            // a constant bound outside the function
            None if name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') =>
            {
                Val::constant()
            }
            None => named(
                &name,
                Val {
                    unknown: true,
                    ..Val::default()
                },
            ),
        }
    }

    fn field(&self, base: &Val, member: &Member) -> Val {
        match member {
            Member::Named(ident) => {
                let name = ident.to_string();
                // a stamp, unless the value is one the test made from fixed data (a struct literal
                // of literals, a parsed fixture), which measures nothing
                if let Some(stem) = name.strip_suffix("_at")
                    && !stem.is_empty()
                    && !base.fixed
                {
                    return Val {
                        point: Some(if deadline_named(stem) {
                            Point::Deadline
                        } else {
                            Point::Plain
                        }),
                        clock: true,
                        read_back: base.read_back,
                        at: base.at,
                        roots: vec![self.site()],
                        ..Val::default()
                    };
                }
                if let Some(column) = base.fields.as_ref().and_then(|f| f.get(&name)) {
                    return column.clone();
                }
                if base.read_back
                    && let Some(dir) = name_dir(&name)
                {
                    return Val {
                        dir: Some(dir),
                        read_back: true,
                        at: base.at,
                        ..Val::default()
                    };
                }
                Val {
                    read_back: base.read_back,
                    fixed: base.fixed,
                    at: base.at,
                    ..Val::default()
                }
            }
            Member::Unnamed(index) => base
                .tuple
                .as_ref()
                .and_then(|t| t.get(index.index as usize).cloned())
                .unwrap_or_else(|| Val {
                    read_back: base.read_back,
                    fixed: base.fixed,
                    at: base.at,
                    ..Val::default()
                }),
        }
    }

    fn binary(&mut self, binary: &ExprBinary) -> Val {
        let left = self.expr(&binary.left);
        let right = self.expr(&binary.right);
        match binary.op {
            BinOp::Sub(_) => self.sub(left, right),
            BinOp::Add(_) => add(left, right),
            BinOp::Mul(_) => scale(left, right, true),
            BinOp::Div(_) => scale(left, right, false),
            BinOp::AddAssign(_) => {
                let value = add(left, right);
                self.assign(&binary.left, value);
                Val::default()
            }
            BinOp::SubAssign(_) => {
                let value = self.sub(left, right);
                self.assign(&binary.left, value);
                Val::default()
            }
            BinOp::MulAssign(_) => {
                let value = scale(left, right, true);
                self.assign(&binary.left, value);
                Val::default()
            }
            BinOp::DivAssign(_) => {
                let value = scale(left, right, false);
                self.assign(&binary.left, value);
                Val::default()
            }
            BinOp::Rem(_) => Val {
                clock: left.clock || right.clock,
                ..Val::default()
            },
            _ => Val::default(),
        }
    }

    /// `a - b`.
    fn sub(&self, a: Val, b: Val) -> Val {
        let clock = a.clock || b.clock;
        let read_back = a.read_back || b.read_back;
        let base = Val {
            clock,
            read_back,
            fixed: a.fixed && b.fixed,
            ..Val::default()
        };
        match (a.point, b.point) {
            // a point less a point: to a deadline is what remains, since a start what elapsed
            (Some(Point::Deadline), Some(Point::Deadline)) => base,
            // a deadline less a point read before the deadline's value was set (the `before` of a
            // bracket around the call that set it) grows with that call's time: elapsed
            (Some(Point::Deadline), Some(Point::Plain)) if matches!((b.at, a.at), (Some(p), Some(d)) if p < d) => {
                Val {
                    dir: Some(Dir::Elapsed),
                    roots: b.roots,
                    ..base
                }
            }
            (Some(Point::Deadline), Some(Point::Plain)) => Val {
                dir: Some(Dir::Remaining),
                roots: a.roots,
                ..base
            },
            (Some(Point::Plain), Some(_)) => Val {
                dir: Some(Dir::Elapsed),
                roots: if b.roots.is_empty() { a.roots } else { b.roots },
                ..base
            },
            // a point less a duration is an earlier point of the same kind
            (Some(point), None) => Val {
                point: Some(point),
                at: a.at,
                roots: a.roots,
                ..base
            },
            (None, Some(_)) => base,
            (None, None) => match (a.dir, b.dir) {
                (None, Some(dir)) => Val {
                    dir: Some(dir.flip()),
                    roots: b.roots,
                    ..base
                },
                (Some(dir), None) => Val {
                    dir: Some(dir),
                    roots: a.roots,
                    ..base
                },
                _ => base,
            },
        }
    }

    /// `a.duration_since(b)`: as `a - b`, except that of two values the syntax says nothing of,
    /// `b` is taken for the earlier, unless both are values the test made from no clock (a parsed
    /// fixture, a constant), whose difference measures nothing.
    fn since(&self, a: Val, b: Val) -> Val {
        if a.point.is_none() && b.point.is_none() && a.dir.is_none() && b.dir.is_none() {
            if a.fixed && b.fixed {
                return Val {
                    fixed: true,
                    ..Val::default()
                };
            }
            let roots = if b.roots.is_empty() {
                vec![self.site()]
            } else {
                b.roots
            };
            return Val {
                dir: Some(Dir::Elapsed),
                clock: true,
                read_back: a.read_back || b.read_back,
                roots,
                ..Val::default()
            };
        }
        self.sub(a, b)
    }

    fn call(&mut self, call: &ExprCall) -> Val {
        let args: Vec<Val> = call.args.iter().map(|a| self.expr(a)).collect();
        let Expr::Path(func) = &*call.func else {
            self.expr(&call.func);
            return Val {
                clock: args.iter().any(|a| a.clock),
                ..Val::default()
            };
        };
        let segments: Vec<String> = func
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        let last = segments.last().map_or("", String::as_str);
        let owner = segments
            .len()
            .checked_sub(2)
            .map_or("", |k| segments[k].as_str());
        if (last == "now" || last == "now_utc") && CLOCK_TYPES.contains(&owner) {
            return Val {
                point: Some(Point::Plain),
                clock: true,
                at: Some(self.read()),
                roots: vec![self.site()],
                ..Val::default()
            };
        }
        if QUERIES.contains(&last) {
            return match call.args.first().and_then(string_literal) {
                Some(text) => self.query(&text, last.starts_with("query_scalar")),
                None => Val {
                    read_back: true,
                    ..Val::default()
                },
            };
        }
        if PASS_THROUGH.contains(&last) {
            let value = args.last().cloned().unwrap_or_default();
            // block_on's value is its future's, as `.await`'s is
            return if last == "block_on" {
                self.read_back(value)
            } else {
                value
            };
        }
        if (last == "max" || last == "min") && args.len() == 2 {
            let mut args = args.into_iter();
            let a = args.next().unwrap_or_default();
            return a.merge(args.next().unwrap_or_default());
        }
        Val {
            clock: args.iter().any(|a| a.clock),
            // a call with no arguments (`clock()`) may read anything
            fixed: !args.is_empty() && args.iter().all(|a| a.fixed),
            at: Some(self.read()),
            ..Val::default()
        }
    }

    /// A value read back from a future or a query, placed where it was read unless it holds a time
    /// read earlier (a spawned task's `Instant::now()`).
    fn read_back(&self, mut value: Val) -> Val {
        value.read_back = true;
        value.fixed = false;
        if !value.timed() || value.at.is_none() {
            value.at = Some(self.read());
        }
        value
    }

    fn method(&mut self, call: &ExprMethodCall) -> Val {
        let receiver = self.expr(&call.receiver);
        let args: Vec<Val> = call.args.iter().map(|a| self.expr(a)).collect();
        let name = call.method.to_string();
        let first = || args.first().cloned().unwrap_or_default();
        match name.as_str() {
            "elapsed" => Val {
                dir: Some(Dir::Elapsed),
                clock: true,
                read_back: receiver.read_back,
                roots: if receiver.roots.is_empty() {
                    vec![self.site()]
                } else {
                    receiver.roots
                },
                ..Val::default()
            },
            "duration_since"
            | "saturating_duration_since"
            | "checked_duration_since"
            | "signed_duration_since" => self.since(receiver, first()),
            "saturating_sub" | "checked_sub" | "wrapping_sub" | "sub" => {
                self.sub(receiver, first())
            }
            "saturating_add" | "checked_add" | "wrapping_add" | "add" => add(receiver, first()),
            "time_left" => Val {
                dir: Some(Dir::Remaining),
                clock: true,
                roots: vec![self.site()],
                ..Val::default()
            },
            "abs" => {
                let mut value = receiver;
                if value.dir.is_some() {
                    value.dir = Some(Dir::Both);
                }
                value
            }
            "push" | "push_back" | "push_front" | "insert" | "extend" | "append" => {
                if let Expr::Path(path) = &*call.receiver
                    && let Some(ident) = path.path.get_ident()
                {
                    let added = args.last().cloned().unwrap_or_default();
                    let name = ident.to_string();
                    if let Some(scope) = self
                        .scopes
                        .iter_mut()
                        .rev()
                        .find(|scope| scope.contains_key(&name))
                        && let Some(held) = scope.get_mut(&name)
                    {
                        held.clock |= added.clock;
                        held.elem = Some(Box::new(match held.elem.take() {
                            Some(elem) => elem.merge(added),
                            None => added,
                        }));
                    }
                }
                Val::default()
            }
            // an adapter whose value is its closure's: `(0..n).map(|_| { ...; s.elapsed() })`,
            // `rx.recv().await.map(|_| started.elapsed())`, `unwrap_or_else(|| started.elapsed())`
            "map" | "and_then" | "then" | "unwrap_or_else" | "map_or_else" | "or_else"
            | "filter_map" | "flat_map"
                if call.args.iter().any(|a| matches!(a, Expr::Closure(_))) =>
            {
                let produced = call
                    .args
                    .iter()
                    .zip(&args)
                    .filter(|(a, _)| matches!(a, Expr::Closure(_)))
                    .map(|(_, value)| value.clone())
                    .reduce(Val::merge)
                    .unwrap_or_default();
                let elem = receiver.element().merge(produced.clone());
                let mut value = Val {
                    unknown: false,
                    ..receiver.merge(produced)
                };
                value.elem = Some(Box::new(elem));
                value
            }
            "get" | "try_get" | "get_unchecked" => match call.args.first() {
                Some(key) => indexed(&receiver, key),
                None => receiver.element(),
            },
            _ if KILLS.contains(&name.as_str()) => Val::default(),
            _ if ELEMENT.contains(&name.as_str()) => {
                if receiver.elem.is_some() {
                    receiver.element()
                } else if args.len() == 1 && (name == "max" || name == "min") {
                    // Ord::max between two values
                    receiver.merge(first())
                } else {
                    receiver
                }
            }
            _ if READS.contains(&name.as_str()) => self.read_back(receiver),
            "block_on" => self.read_back(args.last().cloned().unwrap_or_default()),
            // a conversion (as_secs_f64, num_seconds), an unwrap, a map: still the same time; a
            // method's result is no longer a name of unknown origin, and is read where it's called
            // unless its receiver was read before
            _ => {
                let at = receiver.at.or_else(|| Some(self.read()));
                Val {
                    unknown: false,
                    fixed: receiver.fixed && args.iter().all(|a| a.fixed),
                    at,
                    ..receiver
                }
            }
        }
    }

    fn query(&self, text: &str, scalar: bool) -> Val {
        let at = Some(self.read());
        let columns: Vec<Val> = sql::result_columns(text)
            .into_iter()
            .map(|c| Val {
                dir: c.dir,
                clock: c.clock,
                point: (c.clock && c.dir.is_none()).then_some(Point::Plain),
                read_back: true,
                at,
                roots: if c.clock {
                    vec![self.site()]
                } else {
                    Vec::new()
                },
                ..Val::default()
            })
            .collect();
        let names = sql::result_columns(text).into_iter().map(|c| c.name);
        let fields: HashMap<String, Val> = names
            .zip(columns.iter().cloned())
            .filter_map(|(name, value)| name.map(|n| (n, value)))
            .collect();
        let mut value = if scalar {
            columns.first().cloned().unwrap_or_default()
        } else {
            Val::default()
        };
        value.read_back = true;
        value.fields = Some(fields);
        value.tuple = Some(columns);
        // fetch_all's rows, each a row as fetch_one's
        value.elem = Some(Box::new(value.clone()));
        value
    }

    fn mac(&mut self, mac: &Macro) -> Val {
        let last = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if ASSERTS.contains(&last.as_str()) {
            self.assertion(mac);
            return Val::default();
        }
        if let Ok(args) = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            if QUERIES.contains(&last.as_str()) {
                let text = args.iter().find_map(string_literal);
                return match text {
                    Some(text) => self.query(&text, last.starts_with("query_scalar")),
                    None => Val {
                        read_back: true,
                        ..Val::default()
                    },
                };
            }
            let mut elem: Option<Val> = None;
            for arg in &args {
                let value = self.expr(arg);
                elem = Some(match elem {
                    Some(e) => e.merge(value),
                    None => value,
                });
            }
            if last == "vec" {
                return Val {
                    elem: elem.map(Box::new),
                    ..Val::default()
                };
            }
            // `include_bytes!("cert.der")`, `concat!(...)`: fixed data
            return Val {
                fixed: !args.is_empty() && elem.is_some_and(|e| e.fixed),
                ..Val::default()
            };
        } else if let Ok(stmts) = mac.parse_body_with(Block::parse_within) {
            // a macro over statements (tokio::join!'s blocks, say): the assertions in them count
            self.scoped(|s| {
                for stmt in &stmts {
                    s.stmt(stmt);
                }
            });
        }
        Val::default()
    }

    fn assertion(&mut self, mac: &Macro) {
        let Ok(args) = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) else {
            return;
        };
        let Some(condition) = args.first() else {
            return;
        };
        let Some(bound) = self.condition(condition, false) else {
            return;
        };
        let first = mac
            .path
            .segments
            .first()
            .map_or(1, |s| s.ident.span().start().line);
        let close: Span = match &mac.delimiter {
            MacroDelimiter::Paren(p) => p.span.close(),
            MacroDelimiter::Brace(b) => b.span.close(),
            MacroDelimiter::Bracket(b) => b.span.close(),
        };
        self.found.push(Found {
            first,
            last: close.start().line,
            bound,
        });
    }

    /// The bound a condition puts on a measured time, if any; `negated` under a `!`.
    fn condition(&mut self, condition: &Expr, negated: bool) -> Option<Bound> {
        match condition {
            Expr::Binary(binary) => {
                let (small, big) = match binary.op {
                    BinOp::And(_) | BinOp::Or(_) => {
                        let left = self.condition(&binary.left, negated);
                        let right = self.condition(&binary.right, negated);
                        return left.or(right);
                    }
                    BinOp::Lt(_) | BinOp::Le(_) => (&*binary.left, &*binary.right),
                    BinOp::Gt(_) | BinOp::Ge(_) => (&*binary.right, &*binary.left),
                    _ => return None,
                };
                let (small, big) = if negated { (big, small) } else { (small, big) };
                let small_value = self.expr(small);
                let big_value = self.expr(big);
                self.compared(&small_value, &big_value, big)
            }
            Expr::Unary(unary) if matches!(unary.op, UnOp::Not(_)) => {
                self.condition(&unary.expr, !negated)
            }
            Expr::Paren(paren) => self.condition(&paren.expr, negated),
            Expr::Group(group) => self.condition(&group.expr, negated),
            Expr::MethodCall(call)
                if call.method == "contains" && call.args.len() == 1 && !negated =>
            {
                let range = self.expr(&call.receiver);
                let value = self.expr(&call.args[0]);
                let (start, end) = *range.range?;
                match value.dir? {
                    Dir::Elapsed | Dir::Both if end.as_ref().is_some_and(|e| !e.clock) => {
                        (!self.polled(&value.roots)).then_some(Bound::CapsElapsed)
                    }
                    Dir::Remaining | Dir::Both if start.as_ref().is_some_and(|s| !s.clock) => {
                        (!self.polled(&value.roots)).then_some(Bound::FloorsRemaining)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// `small < big` (or `<=`): a cap on an elapsed time in `small`, or a floor on a time remaining
    /// in `big`, unless the other side allows for a time the test measured.
    fn compared(&self, small: &Val, big: &Val, big_expr: &Expr) -> Option<Bound> {
        if matches!(small.dir, Some(Dir::Elapsed | Dir::Both))
            && !big.clock
            && !(small.dir == Some(Dir::Both) && precision(big_expr))
            && !self.polled(&small.roots)
        {
            return Some(Bound::CapsElapsed);
        }
        if big.dir == Some(Dir::Remaining) && !small.clock && !self.polled(&big.roots) {
            return Some(Bound::FloorsRemaining);
        }
        None
    }

    /// Whether the assertion is a poll's deadline: it sits in a poll, and every clock the measured
    /// time started from was read before that poll and isn't assigned in it.
    fn polled(&self, roots: &[Root]) -> bool {
        !roots.is_empty()
            && self.loops.iter().any(|frame| {
                frame.poll
                    && roots.iter().all(|root| {
                        !root.loops.contains(&frame.id)
                            && root.vars.iter().all(|v| !frame.assigned.contains(v))
                    })
            })
    }
}

/// `a + b`: a point plus a duration is a deadline.
fn add(a: Val, b: Val) -> Val {
    let clock = a.clock || b.clock;
    let read_back = a.read_back || b.read_back;
    match (a.point, b.point) {
        (Some(_), None) => Val {
            point: Some(Point::Deadline),
            clock,
            read_back,
            at: a.at,
            roots: a.roots,
            ..Val::default()
        },
        (None, Some(_)) => Val {
            point: Some(Point::Deadline),
            clock,
            read_back,
            at: b.at,
            roots: b.roots,
            ..Val::default()
        },
        (Some(_), Some(_)) => Val {
            clock,
            read_back,
            ..Val::default()
        },
        (None, None) => {
            let dir = match (a.dir, b.dir) {
                (Some(x), None) | (None, Some(x)) => Some(x),
                (Some(x), Some(y)) if x == y => Some(x),
                _ => None,
            };
            let mut roots = a.roots;
            roots.extend(b.roots);
            Val {
                dir,
                clock,
                read_back,
                fixed: a.fixed && b.fixed,
                roots,
                ..Val::default()
            }
        }
    }
}

/// `a * b` or `a / b`: a time scaled by a number stays the same kind of time.
fn scale(a: Val, b: Val, multiply: bool) -> Val {
    let clock = a.clock || b.clock;
    let read_back = a.read_back || b.read_back;
    let (dir, roots) = match (a.dir, b.dir) {
        (Some(dir), None) => (Some(dir), a.roots),
        (None, Some(dir)) if multiply => (Some(dir), b.roots),
        _ => (None, Vec::new()),
    };
    Val {
        dir,
        clock,
        read_back,
        roots,
        ..Val::default()
    }
}

/// `base[key]`, or `base.get(key)`: a key named like a time is one.
fn indexed(base: &Val, key: &Expr) -> Val {
    if let Some(text) = string_literal(key) {
        if let Some(column) = base.fields.as_ref().and_then(|f| f.get(&text)) {
            return column.clone();
        }
        if let Some(dir) = name_dir(&text) {
            return Val {
                dir: Some(dir),
                read_back: true,
                ..Val::default()
            };
        }
    }
    match &base.elem {
        Some(elem) => (**elem).clone(),
        None => Val {
            read_back: base.read_back,
            ..Val::default()
        },
    }
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(lit) => match &lit.lit {
            Lit::Str(text) => Some(text.value()),
            _ => None,
        },
        Expr::Reference(reference) => string_literal(&reference.expr),
        Expr::Paren(paren) => string_literal(&paren.expr),
        Expr::Group(group) => string_literal(&group.expr),
        _ => None,
    }
}

/// A tolerance at a float's precision: `f64::EPSILON`, or a literal of 1e-6 or less.
fn precision(expr: &Expr) -> bool {
    match expr {
        Expr::Path(path) => path
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "EPSILON"),
        Expr::Lit(lit) => match &lit.lit {
            Lit::Float(float) => float.base10_parse::<f64>().is_ok_and(|v| v <= 1e-6),
            _ => false,
        },
        Expr::Paren(paren) => precision(&paren.expr),
        Expr::Cast(cast) => precision(&cast.expr),
        _ => false,
    }
}

/// A binding's value, with the binding's name kept on its roots, so an assignment in a poll can
/// be told from a clock started before it.
fn tracked(name: &str, mut value: Val) -> Val {
    for root in &mut value.roots {
        root.vars.push(name.to_owned());
    }
    value
}

/// A value read back, or of unknown origin, bound to a name like a time's holds one.
fn named(name: &str, mut value: Val) -> Val {
    if value.dir.is_none()
        && value.point.is_none()
        && (value.read_back || value.unknown)
        && let Some(dir) = name_dir(name)
    {
        value.dir = Some(dir);
    }
    value
}

/// The kind of time a name says it holds: `*_seconds`, `*_secs`, `seconds`, `secs`, `*_ms` or
/// `*_millis`, remaining when it names a deadline or what's left.
fn name_dir(name: &str) -> Option<Dir> {
    let starts_lower = name.chars().next().is_some_and(|c| c.is_ascii_lowercase());
    if !starts_lower || name.chars().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let unit = ["seconds", "secs"].iter().any(|unit| {
        name == *unit
            || name
                .strip_suffix(unit)
                .is_some_and(|stem| stem.ends_with('_') && stem.len() > 1)
    }) || ["_ms", "_millis"]
        .iter()
        .any(|unit| name.strip_suffix(unit).is_some_and(|stem| !stem.is_empty()));
    if !unit {
        return None;
    }
    let remaining = [
        "deadline",
        "left",
        "remaining",
        "until",
        "runs_in",
        "due_in",
    ]
    .iter()
    .any(|word| name.contains(word));
    Some(if remaining {
        Dir::Remaining
    } else {
        Dir::Elapsed
    })
}

/// A stamp named for a deadline or an expiry: `deadline_at`, `expires_at`, `due_at`.
fn deadline_named(stem: &str) -> bool {
    ["deadline", "expire", "expiry", "due", "until"]
        .iter()
        .any(|word| stem.contains(word))
}

fn has_let(expr: &Expr) -> bool {
    match expr {
        Expr::Let(_) => true,
        Expr::Binary(binary) => has_let(&binary.left) || has_let(&binary.right),
        Expr::Paren(paren) => has_let(&paren.expr),
        _ => false,
    }
}

/// The names assigned (`=`, `+=`, ...) anywhere in a loop's body.
fn assigned_in(block: &Block) -> HashSet<String> {
    let mut names = Assigned::default();
    names.visit_block(block);
    names.0
}

fn assigned_in_expr(expr: &Expr) -> HashSet<String> {
    let mut names = Assigned::default();
    names.visit_expr(expr);
    names.0
}

#[derive(Default)]
struct Assigned(HashSet<String>);

impl Assigned {
    fn target(&mut self, expr: &Expr) {
        if let Expr::Path(path) = expr
            && let Some(ident) = path.path.get_ident()
        {
            self.0.insert(ident.to_string());
        }
    }
}

impl<'ast> Visit<'ast> for Assigned {
    fn visit_expr_assign(&mut self, expr: &'ast syn::ExprAssign) {
        self.target(&expr.left);
        visit::visit_expr_assign(self, expr);
    }

    fn visit_expr_binary(&mut self, expr: &'ast ExprBinary) {
        if matches!(
            expr.op,
            BinOp::AddAssign(_) | BinOp::SubAssign(_) | BinOp::MulAssign(_) | BinOp::DivAssign(_)
        ) {
            self.target(&expr.left);
        }
        visit::visit_expr_binary(self, expr);
    }
}

/// Whether a loop's body sleeps: a `while let` that does is a poll.
fn sleeps(block: &Block) -> bool {
    #[derive(Default)]
    struct Sleeps(bool);
    impl<'ast> Visit<'ast> for Sleeps {
        fn visit_expr_call(&mut self, call: &'ast ExprCall) {
            if let Expr::Path(path) = &*call.func
                && path
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| SLEEPS.iter().any(|name| s.ident == name))
            {
                self.0 = true;
            }
            visit::visit_expr_call(self, call);
        }
        fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
            if SLEEPS.iter().any(|name| call.method == name) {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, call);
        }
    }
    let mut found = Sleeps::default();
    found.visit_block(block);
    found.0
}
