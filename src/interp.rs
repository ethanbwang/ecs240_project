//! The taint-tracking interpreter.
//!
//! The structure follows the BF interpreter from HW1: one struct holds all
//! the run-time state, `interpret` executes one statement with a `match` on
//! the AST, and everything the program does is recorded in `events` (like
//! `output` in HW1).
//!
//! Semantics:
//! - Every value is a pair (data, labels).
//! - Literals have no labels, assignment copies labels, and the operators
//!   `+`, `==` and `<` take the union of the labels of both sides.
//! - A source adds its declared labels. A sanitizer transforms the string and
//!   removes its declared labels. A sink records the simulated operation, and
//!   reports a violation if the value still has a label that the sink checks.
//! - Requests run one after another. Locals are fresh for each request, and
//!   `store` variables keep their values between requests.
//! - A type error or a read of an unassigned variable stops the current
//!   request; the next request still runs.
//! - Only explicit data flow is tracked: a tainted `if` or `while` condition
//!   does not taint the values assigned inside it.
//!
//! The declarations only say how labels change. The actual protection comes
//! from the built-in functions below, so every declared source, sink or
//! sanitizer must be one of them. A built-in function that is not declared
//! does not change labels and does not check them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use crate::ast::{AST, Decl, Expr, Item, Literal, Op, Page, Stmt};

/// A set of taint labels, such as `{html, sql}`.
pub type Labels = BTreeSet<String>;

/// The data part of a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Str(String),
    Int(i64),
    Bool(bool),
}

impl fmt::Display for Data {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Data::Str(s) => write!(f, "{s}"),
            Data::Int(n) => write!(f, "{n}"),
            Data::Bool(b) => write!(f, "{b}"),
        }
    }
}

/// A run-time value: data together with its taint labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub data: Data,
    pub labels: Labels,
}

impl Value {
    fn clean(data: Data) -> Self {
        Value {
            data,
            labels: Labels::new(),
        }
    }
}

/// One request: the page to run and the submitted parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub page: String,
    pub params: BTreeMap<String, String>,
}

impl Request {
    pub fn new(page: &str, params: &[(&str, &str)]) -> Self {
        let mut map = BTreeMap::new();
        for (key, value) in params {
            map.insert(key.to_string(), value.to_string());
        }
        Request {
            page: page.to_string(),
            params: map,
        }
    }
}

/// Everything the interpreter records, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The output of `print(e);`.
    Print(String),
    /// A simulated database query.
    Sql(String),
    /// A simulated HTML response.
    Html(String),
    /// A sink got a value that still has labels that the sink checks.
    Violation {
        page: String,
        sink: String,
        kinds: Vec<String>,
    },
    /// The request stopped because of an error.
    Error { page: String, message: String },
}

/// What a declaration says a function is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Source,
    Sink,
    Sanitizer,
}

/// The built-in functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Builtin {
    Input,
    SanitizeSql,
    EscapeHtml,
    ExecuteSql,
    RenderHtml,
}

impl Builtin {
    fn from_name(name: &str) -> Option<Builtin> {
        match name {
            "input" => Some(Builtin::Input),
            "sanitize_sql" => Some(Builtin::SanitizeSql),
            "escape_html" => Some(Builtin::EscapeHtml),
            "execute_sql" => Some(Builtin::ExecuteSql),
            "render_html" => Some(Builtin::RenderHtml),
            _ => None,
        }
    }

    fn role(self) -> Role {
        match self {
            Builtin::Input => Role::Source,
            Builtin::SanitizeSql | Builtin::EscapeHtml => Role::Sanitizer,
            Builtin::ExecuteSql | Builtin::RenderHtml => Role::Sink,
        }
    }
}

/// The interpreter. Like `BFInterpreter` in HW1, it holds all the state.
#[derive(Debug)]
pub struct Interpreter {
    pages: Vec<Page>,
    /// The labels of each declared source, sink and sanitizer.
    rules: HashMap<String, Labels>,
    /// Store variables: they keep their values from one request to the next.
    stores: HashMap<String, Value>,
    /// The page of the current request.
    page: String,
    /// The parameters of the current request.
    params: BTreeMap<String, String>,
    /// The local variables of the current request.
    locals: HashMap<String, Value>,
    /// Everything recorded so far.
    pub events: Vec<Event>,
}

impl Interpreter {
    /// Checks the declarations and sets up the store variables.
    pub fn new(program: AST) -> Result<Self, String> {
        let mut declared_kinds = Labels::new();
        let mut rules = HashMap::new();
        let mut stores = HashMap::new();
        let mut pages = Vec::new();
        for item in program.items {
            match item {
                Item::Page(page) => pages.push(page),
                Item::Decl(Decl::Kind(name)) => {
                    declared_kinds.insert(name);
                }
                Item::Decl(Decl::Store(name, init)) => {
                    stores.insert(name, Value::clean(literal_data(&init)));
                }
                Item::Decl(Decl::Source { name, taints, .. }) => {
                    add_rule(&mut rules, &name, Role::Source, &taints)?;
                }
                Item::Decl(Decl::Sink { name, checks, .. }) => {
                    add_rule(&mut rules, &name, Role::Sink, &checks)?;
                }
                Item::Decl(Decl::Sanitizer { name, removes, .. }) => {
                    add_rule(&mut rules, &name, Role::Sanitizer, &removes)?;
                }
            }
        }
        for (name, kinds) in &rules {
            for kind in kinds {
                if !declared_kinds.contains(kind) {
                    return Err(format!(
                        "`{name}` uses `{kind}`, which is not a declared kind"
                    ));
                }
            }
        }
        Ok(Interpreter {
            pages,
            rules,
            stores,
            page: String::new(),
            params: BTreeMap::new(),
            locals: HashMap::new(),
            events: Vec::new(),
        })
    }

    /// Runs the requests in order. What happens is added to `events`.
    pub fn run(&mut self, requests: &[Request]) {
        for request in requests {
            self.run_request(request);
        }
    }

    fn run_request(&mut self, request: &Request) {
        self.page = request.page.clone();
        self.params = request.params.clone();
        self.locals.clear();
        let page = self.pages.iter().find(|p| p.name == request.page);
        let result = match page.map(|p| p.body.clone()) {
            Some(body) => self.interpret_block(&body),
            None => Err(format!("there is no page `{}`", request.page)),
        };
        if let Err(message) = result {
            self.events.push(Event::Error {
                page: request.page.clone(),
                message,
            });
        }
    }

    fn interpret_block(&mut self, body: &[Stmt]) -> Result<(), String> {
        for stmt in body {
            self.interpret(stmt)?;
        }
        Ok(())
    }

    /// Executes one statement (like `interpret` in HW1).
    fn interpret(&mut self, stmt: &Stmt) -> Result<(), String> {
        match stmt {
            Stmt::Assign(name, expr) => {
                let value = self.eval(expr)?;
                if let Some(slot) = self.stores.get_mut(name) {
                    *slot = value;
                } else {
                    self.locals.insert(name.clone(), value);
                }
            }
            Stmt::Print(expr) => {
                let value = self.eval(expr)?;
                self.events.push(Event::Print(value.data.to_string()));
            }
            Stmt::Expr(expr) => {
                self.eval(expr)?;
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                if self.eval_condition(cond)? {
                    self.interpret_block(then_branch)?;
                } else if let Some(else_branch) = else_branch {
                    self.interpret_block(else_branch)?;
                }
            }
            Stmt::While { cond, body } => {
                // Same shape as the BF loop in HW1.
                while self.eval_condition(cond)? {
                    self.interpret_block(body)?;
                }
            }
        }
        Ok(())
    }

    /// Evaluates an `if` or `while` condition. Its labels are not used,
    /// because we only track explicit data flow.
    fn eval_condition(&mut self, cond: &Expr) -> Result<bool, String> {
        match self.eval(cond)?.data {
            Data::Bool(b) => Ok(b),
            other => Err(format!("the condition is not a Boolean: {other}")),
        }
    }

    fn eval(&mut self, expr: &Expr) -> Result<Value, String> {
        match expr {
            Expr::Lit(lit) => Ok(Value::clean(literal_data(lit))),
            Expr::Var(name) => {
                let found = self.locals.get(name).or_else(|| self.stores.get(name));
                match found {
                    Some(value) => Ok(value.clone()),
                    None => Err(format!("`{name}` is read before it is assigned")),
                }
            }
            Expr::Call(name, arg) => {
                let arg = self.eval(arg)?;
                self.call(name, arg)
            }
            Expr::BinOp(lhs, op, rhs) => {
                let left = self.eval(lhs)?;
                let right = self.eval(rhs)?;
                let data = binop(*op, left.data, right.data)?;
                let labels = left.labels.union(&right.labels).cloned().collect();
                Ok(Value { data, labels })
            }
        }
    }

    /// Calls a built-in function on the value `arg`.
    fn call(&mut self, name: &str, arg: Value) -> Result<Value, String> {
        let Some(builtin) = Builtin::from_name(name) else {
            return Err(format!("there is no function `{name}`"));
        };
        let text = match &arg.data {
            Data::Str(s) => s.clone(),
            other => return Err(format!("`{name}` expects a string, but got {other}")),
        };
        // The declared labels of this function (none if it is not declared).
        let kinds = self.rules.get(name).cloned().unwrap_or_default();
        match builtin {
            Builtin::Input => {
                let data = self.params.get(&text).cloned().unwrap_or_default();
                Ok(Value {
                    data: Data::Str(data),
                    labels: arg.labels.union(&kinds).cloned().collect(),
                })
            }
            Builtin::SanitizeSql => Ok(sanitized(escape_sql(&text), &arg.labels, &kinds)),
            Builtin::EscapeHtml => Ok(sanitized(escape_html(&text), &arg.labels, &kinds)),
            Builtin::ExecuteSql | Builtin::RenderHtml => {
                let event = if builtin == Builtin::ExecuteSql {
                    Event::Sql(text)
                } else {
                    Event::Html(text)
                };
                self.events.push(event);
                let missing: Vec<String> = arg.labels.intersection(&kinds).cloned().collect();
                if !missing.is_empty() {
                    self.events.push(Event::Violation {
                        page: self.page.clone(),
                        sink: name.to_string(),
                        kinds: missing,
                    });
                }
                Ok(Value::clean(Data::Str(String::new())))
            }
        }
    }
}

/// Records the labels of a declared source, sink or sanitizer, after checking
/// that it is a built-in function with that role.
fn add_rule(
    rules: &mut HashMap<String, Labels>,
    name: &str,
    role: Role,
    kinds: &[String],
) -> Result<(), String> {
    match Builtin::from_name(name) {
        Some(builtin) if builtin.role() == role => {}
        Some(builtin) => {
            return Err(format!(
                "`{name}` is a {:?}, not a {role:?}",
                builtin.role()
            ));
        }
        None => return Err(format!("`{name}` has no built-in implementation")),
    }
    if rules.contains_key(name) {
        return Err(format!("`{name}` is declared twice"));
    }
    rules.insert(name.to_string(), kinds.iter().cloned().collect());
    Ok(())
}

fn literal_data(lit: &Literal) -> Data {
    match lit {
        Literal::Str(s) => Data::Str(s.clone()),
        Literal::Int(n) => Data::Int(*n),
        Literal::Bool(b) => Data::Bool(*b),
    }
}

/// The data part of `a op b`. Mixing types is a type error.
fn binop(op: Op, a: Data, b: Data) -> Result<Data, String> {
    match (op, a, b) {
        (Op::Add, Data::Str(x), Data::Str(y)) => Ok(Data::Str(x + &y)),
        (Op::Add, Data::Int(x), Data::Int(y)) => match x.checked_add(y) {
            Some(n) => Ok(Data::Int(n)),
            None => Err("integer overflow".to_string()),
        },
        (Op::Eq, x, y) if same_type(&x, &y) => Ok(Data::Bool(x == y)),
        (Op::Lt, Data::Int(x), Data::Int(y)) => Ok(Data::Bool(x < y)),
        (op, x, y) => Err(format!("type error: {x:?} {op:?} {y:?}")),
    }
}

fn same_type(a: &Data, b: &Data) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// The result of a sanitizer: the new string, without the removed labels.
fn sanitized(data: String, labels: &Labels, removes: &Labels) -> Value {
    Value {
        data: Data::Str(data),
        labels: labels.difference(removes).cloned().collect(),
    }
}

/// SQL protection: doubles every single quote, so the text stays inside a
/// quoted SQL string.
fn escape_sql(text: &str) -> String {
    text.replace('\'', "''")
}

/// HTML protection: replaces the characters that have a meaning in HTML.
fn escape_html(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helpers for writing ASTs by hand (until the parser is ready).

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn assign(var: &str, expr: Expr) -> Stmt {
        Stmt::Assign(var.to_string(), expr)
    }

    fn call_stmt(func: &str, arg: Expr) -> Stmt {
        Stmt::Expr(call(func, arg))
    }

    fn print(expr: Expr) -> Stmt {
        Stmt::Print(expr)
    }

    fn s(text: &str) -> Expr {
        Expr::Lit(Literal::Str(text.to_string()))
    }

    fn int(n: i64) -> Expr {
        Expr::Lit(Literal::Int(n))
    }

    fn v(name: &str) -> Expr {
        Expr::Var(name.to_string())
    }

    fn call(func: &str, arg: Expr) -> Expr {
        Expr::Call(func.to_string(), Box::new(arg))
    }

    fn bin(a: Expr, op: Op, b: Expr) -> Expr {
        Expr::BinOp(Box::new(a), op, Box::new(b))
    }

    fn add(a: Expr, b: Expr) -> Expr {
        bin(a, Op::Add, b)
    }

    fn page(name: &str, body: Vec<Stmt>) -> Page {
        Page {
            name: name.to_string(),
            body,
        }
    }

    fn source(name: &str, taints: &[&str]) -> Decl {
        Decl::Source {
            name: name.to_string(),
            param: "x".to_string(),
            taints: names(taints),
        }
    }

    fn sink(name: &str, checks: &[&str]) -> Decl {
        Decl::Sink {
            name: name.to_string(),
            param: "x".to_string(),
            checks: names(checks),
        }
    }

    fn sanitizer(name: &str, removes: &[&str]) -> Decl {
        Decl::Sanitizer {
            name: name.to_string(),
            param: "x".to_string(),
            removes: names(removes),
        }
    }

    /// The policy from the proposal, plus `escape_html`.
    fn policy() -> Vec<Decl> {
        vec![
            Decl::Kind("sql".to_string()),
            Decl::Kind("html".to_string()),
            source("input", &["sql", "html"]),
            sink("execute_sql", &["sql"]),
            sink("render_html", &["html"]),
            sanitizer("sanitize_sql", &["sql"]),
            sanitizer("escape_html", &["html"]),
        ]
    }

    fn program(decls: Vec<Decl>, pages: Vec<Page>) -> AST {
        let mut items: Vec<Item> = decls.into_iter().map(Item::Decl).collect();
        items.extend(pages.into_iter().map(Item::Page));
        AST { items }
    }

    fn run_with(decls: Vec<Decl>, pages: Vec<Page>, requests: &[Request]) -> Vec<Event> {
        let mut interpreter = Interpreter::new(program(decls, pages)).unwrap();
        interpreter.run(requests);
        interpreter.events
    }

    fn run(pages: Vec<Page>, requests: &[Request]) -> Vec<Event> {
        run_with(policy(), pages, requests)
    }

    fn violation(page: &str, sink: &str, kinds: &[&str]) -> Event {
        Event::Violation {
            page: page.to_string(),
            sink: sink.to_string(),
            kinds: names(kinds),
        }
    }

    fn html(text: &str) -> Event {
        Event::Html(text.to_string())
    }

    /// The page of an `Error` event, or `None` for other events.
    fn error_page(event: &Event) -> Option<&str> {
        match event {
            Event::Error { page, .. } => Some(page.as_str()),
            _ => None,
        }
    }

    /// The `search` page from the proposal. `name_shown` is the expression
    /// that is put between `<p>` and `</p>`.
    fn search_page(name_shown: Expr) -> Page {
        let query = add(v("query"), v("safe_name"));
        let shown = add(add(s("<p>"), name_shown), s("</p>"));
        let body = vec![
            assign("name", call("input", s("name"))),
            assign("safe_name", call("sanitize_sql", v("name"))),
            assign("query", s("SELECT * FROM users WHERE name='")),
            call_stmt("execute_sql", add(query, s("'"))),
            call_stmt("render_html", shown),
        ];
        page("search", body)
    }

    #[test]
    fn search_reports_reflected_xss() {
        // The query uses the SQL-protected copy, so it is fine. The response
        // uses the original name, which still has the html label.
        let request = Request::new("search", &[("name", "O'Brien")]);
        let events = run(vec![search_page(v("name"))], &[request]);
        let expected = vec![
            Event::Sql("SELECT * FROM users WHERE name='O''Brien'".to_string()),
            html("<p>O'Brien</p>"),
            violation("search", "render_html", &["html"]),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    fn search_protected_version_has_no_violation() {
        let request = Request::new("search", &[("name", "O'Brien")]);
        let name_shown = call("escape_html", v("name"));
        let events = run(vec![search_page(name_shown)], &[request]);
        let expected = vec![
            Event::Sql("SELECT * FROM users WHERE name='O''Brien'".to_string()),
            html("<p>O&#39;Brien</p>"),
        ];
        assert_eq!(events, expected);
    }

    /// `post` saves a comment in a store, `show` displays it, and `clear`
    /// overwrites it with a clean value.
    fn comment_program() -> (Vec<Decl>, Vec<Page>) {
        let mut decls = policy();
        let store = Decl::Store("comments".to_string(), Literal::Str(String::new()));
        decls.push(store);
        let saved = add(v("comments"), call("input", s("text")));
        let pages = vec![
            page("post", vec![assign("comments", saved)]),
            page("show", vec![call_stmt("render_html", v("comments"))]),
            page("clear", vec![assign("comments", s(""))]),
        ];
        (decls, pages)
    }

    #[test]
    fn stored_xss_crosses_requests() {
        let (decls, pages) = comment_program();
        let requests = [
            Request::new("post", &[("text", "<b>hi</b>")]),
            Request::new("show", &[]),
        ];
        let events = run_with(decls, pages, &requests);
        let expected = vec![
            html("<b>hi</b>"),
            violation("show", "render_html", &["html"]),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    fn store_read_before_post_is_clean() {
        let (decls, pages) = comment_program();
        let requests = [
            Request::new("show", &[]),
            Request::new("post", &[("text", "<b>hi</b>")]),
        ];
        let events = run_with(decls, pages, &requests);
        assert_eq!(events, vec![html("")]);
    }

    #[test]
    fn clean_overwrite_of_store_is_clean() {
        let (decls, pages) = comment_program();
        let requests = [
            Request::new("post", &[("text", "<b>hi</b>")]),
            Request::new("clear", &[]),
            Request::new("show", &[]),
        ];
        let events = run_with(decls, pages, &requests);
        assert_eq!(events, vec![html("")]);
    }

    #[test]
    fn tainted_condition_does_not_taint_branch() {
        // if (name == "admin") { msg = "welcome"; }: only explicit flows count.
        let welcome = vec![assign("msg", s("welcome"))];
        let cond = bin(v("name"), Op::Eq, s("admin"));
        let body = vec![
            assign("name", call("input", s("name"))),
            assign("msg", s("guest")),
            Stmt::If {
                cond,
                then_branch: welcome,
                else_branch: None,
            },
            call_stmt("render_html", v("msg")),
        ];
        let request = Request::new("p", &[("name", "admin")]);
        let events = run(vec![page("p", body)], &[request]);
        assert_eq!(events, vec![html("welcome")]);
    }

    #[test]
    fn else_branch_runs_when_condition_is_false() {
        // if (name == "admin") { msg = "welcome"; } else { msg = name; }
        let welcome = vec![assign("msg", s("welcome"))];
        let copy_name = vec![assign("msg", v("name"))];
        let cond = bin(v("name"), Op::Eq, s("admin"));
        let body = vec![
            assign("name", call("input", s("name"))),
            Stmt::If {
                cond,
                then_branch: welcome,
                else_branch: Some(copy_name),
            },
            call_stmt("render_html", v("msg")),
        ];
        let request = Request::new("p", &[("name", "bob")]);
        let events = run(vec![page("p", body)], &[request]);
        let expected = vec![html("bob"), violation("p", "render_html", &["html"])];
        assert_eq!(events, expected);
    }

    #[test]
    fn loop_carries_labels() {
        // out = ""; i = 0; while (i < 3) { out = out + input("x"); i = i + 1; }
        let cond = bin(v("i"), Op::Lt, int(3));
        let loop_body = vec![
            assign("out", add(v("out"), call("input", s("x")))),
            assign("i", add(v("i"), int(1))),
        ];
        let body = vec![
            assign("out", s("")),
            assign("i", int(0)),
            Stmt::While {
                cond,
                body: loop_body,
            },
            call_stmt("render_html", v("out")),
        ];
        let request = Request::new("p", &[("x", "a")]);
        let events = run(vec![page("p", body)], &[request]);
        let expected = vec![html("aaa"), violation("p", "render_html", &["html"])];
        assert_eq!(events, expected);
    }

    #[test]
    fn missing_parameter_is_empty_but_tainted() {
        let body = vec![call_stmt("render_html", call("input", s("name")))];
        let events = run(vec![page("p", body)], &[Request::new("p", &[])]);
        let expected = vec![html(""), violation("p", "render_html", &["html"])];
        assert_eq!(events, expected);
    }

    #[test]
    fn type_error_stops_only_the_current_request() {
        let bad = vec![assign("x", add(s("a"), int(1))), print(s("after"))];
        let good = vec![print(s("ok"))];
        let pages = vec![page("bad", bad), page("good", good)];
        let requests = [Request::new("bad", &[]), Request::new("good", &[])];
        let events = run(pages, &requests);
        assert_eq!(events.len(), 2);
        assert_eq!(error_page(&events[0]), Some("bad"));
        assert_eq!(events[1], Event::Print("ok".to_string()));
    }

    #[test]
    fn unassigned_variable_and_unknown_page_are_errors() {
        let body = vec![print(v("y"))];
        let requests = [Request::new("p", &[]), Request::new("nope", &[])];
        let events = run(vec![page("p", body)], &requests);
        assert_eq!(events.len(), 2);
        assert_eq!(error_page(&events[0]), Some("p"));
        assert_eq!(error_page(&events[1]), Some("nope"));
    }

    #[test]
    fn bad_declarations_are_rejected() {
        // A sanitizer with no built-in implementation.
        let mut decls = policy();
        decls.push(sanitizer("make_safe", &["html"]));
        assert!(Interpreter::new(program(decls, Vec::new())).is_err());

        // A built-in declared with the wrong role.
        let decls = vec![
            Decl::Kind("sql".to_string()),
            sink("sanitize_sql", &["sql"]),
        ];
        assert!(Interpreter::new(program(decls, Vec::new())).is_err());

        // A label that is not a declared kind.
        let decls = vec![source("input", &["xss"])];
        assert!(Interpreter::new(program(decls, Vec::new())).is_err());
    }
}
