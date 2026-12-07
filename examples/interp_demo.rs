//! Demo of the interpreter. Run with:
//!
//!     cargo run --example interp_demo
//!
//! It runs three requests on a small program:
//! - `search` is the page from the proposal: the query is protected for SQL,
//!   but the response shows the raw name, so there is a reflected XSS.
//! - `post` saves a comment in the store `comments`, and `show` displays it
//!   in a later request, so there is a stored XSS.
//!
//! The AST is written by hand here, so its nodes have no source positions.

use ecs240_project::ast::{
    Ast, Decl, DeclKind, Expr, ExprKind, Item, Literal, Op, Page, Pos, Stmt, StmtKind,
};
use ecs240_project::interp::{Interpreter, Request};

fn s(text: &str) -> Expr {
    ExprKind::Lit(Literal::Str(text.to_string())).into()
}

fn v(name: &str) -> Expr {
    ExprKind::Var(name.to_string()).into()
}

fn call(func: &str, arg: Expr) -> Expr {
    ExprKind::Call(func.to_string(), Box::new(arg)).into()
}

fn add(a: Expr, b: Expr) -> Expr {
    ExprKind::BinOp(Box::new(a), Op::Add, Box::new(b)).into()
}

fn assign(var: &str, expr: Expr) -> Stmt {
    StmtKind::Assign(var.to_string(), expr).into()
}

fn call_stmt(func: &str, arg: Expr) -> Stmt {
    StmtKind::Expr(call(func, arg)).into()
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// kind sql; kind html;
/// source input(field) taints sql, html;
/// sink execute_sql(query) checks sql;
/// sink render_html(text) checks html;
/// sanitizer sanitize_sql(text) removes sql;
/// store comments = "";
fn declarations() -> Vec<Decl> {
    let decls = vec![
        DeclKind::Kind("sql".to_string()),
        DeclKind::Kind("html".to_string()),
        DeclKind::Source {
            name: "input".to_string(),
            param: "field".to_string(),
            taints: names(&["sql", "html"]),
        },
        DeclKind::Sink {
            name: "execute_sql".to_string(),
            param: "query".to_string(),
            checks: names(&["sql"]),
        },
        DeclKind::Sink {
            name: "render_html".to_string(),
            param: "text".to_string(),
            checks: names(&["html"]),
        },
        DeclKind::Sanitizer {
            name: "sanitize_sql".to_string(),
            param: "text".to_string(),
            removes: names(&["sql"]),
        },
        DeclKind::Store("comments".to_string(), Literal::Str(String::new())),
    ];
    decls.into_iter().map(Decl::from).collect()
}

/// page search {
///     name = input("name");
///     safe_name = sanitize_sql(name);
///     query = "SELECT * FROM users WHERE name='";
///     execute_sql(query + safe_name + "'");
///     render_html("<p>" + name + "</p>");
/// }
fn search_page() -> Page {
    let query = add(add(v("query"), v("safe_name")), s("'"));
    let shown = add(add(s("<p>"), v("name")), s("</p>"));
    let body = vec![
        assign("name", call("input", s("name"))),
        assign("safe_name", call("sanitize_sql", v("name"))),
        assign("query", s("SELECT * FROM users WHERE name='")),
        call_stmt("execute_sql", query),
        call_stmt("render_html", shown),
    ];
    Page {
        name: "search".to_string(),
        body,
        pos: Pos::default(),
    }
}

/// page post { comments = comments + input("text"); }
/// page show { render_html(comments); }
fn comment_pages() -> Vec<Page> {
    let saved = add(v("comments"), call("input", s("text")));
    let post = Page {
        name: "post".to_string(),
        body: vec![assign("comments", saved)],
        pos: Pos::default(),
    };
    let show = Page {
        name: "show".to_string(),
        body: vec![call_stmt("render_html", v("comments"))],
        pos: Pos::default(),
    };
    vec![post, show]
}

fn main() {
    let mut items: Vec<Item> = declarations().into_iter().map(Item::Decl).collect();
    items.push(Item::Page(search_page()));
    items.extend(comment_pages().into_iter().map(Item::Page));
    let program = Ast { items };

    let mut interpreter = Interpreter::new(program).expect("valid declarations");
    let requests = [
        Request::new("search", &[("name", "O'Brien")]),
        Request::new("post", &[("text", "<b>hi</b>")]),
        Request::new("show", &[]),
    ];
    interpreter.run(&requests);
    for event in &interpreter.events {
        println!("{event:?}");
    }
}
