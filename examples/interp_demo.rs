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
//! The AST is written by hand here, because the parser is not ready yet.

use ecs240_project::ast::{AST, Decl, Expr, Item, Literal, Op, Page, Stmt};
use ecs240_project::interp::{Interpreter, Request};

fn s(text: &str) -> Expr {
    Expr::Lit(Literal::Str(text.to_string()))
}

fn v(name: &str) -> Expr {
    Expr::Var(name.to_string())
}

fn call(func: &str, arg: Expr) -> Expr {
    Expr::Call(func.to_string(), Box::new(arg))
}

fn add(a: Expr, b: Expr) -> Expr {
    Expr::BinOp(Box::new(a), Op::Add, Box::new(b))
}

fn assign(var: &str, expr: Expr) -> Stmt {
    Stmt::Assign(var.to_string(), expr)
}

fn call_stmt(func: &str, arg: Expr) -> Stmt {
    Stmt::Expr(call(func, arg))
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
    vec![
        Decl::Kind("sql".to_string()),
        Decl::Kind("html".to_string()),
        Decl::Source {
            name: "input".to_string(),
            param: "field".to_string(),
            taints: names(&["sql", "html"]),
        },
        Decl::Sink {
            name: "execute_sql".to_string(),
            param: "query".to_string(),
            checks: names(&["sql"]),
        },
        Decl::Sink {
            name: "render_html".to_string(),
            param: "text".to_string(),
            checks: names(&["html"]),
        },
        Decl::Sanitizer {
            name: "sanitize_sql".to_string(),
            param: "text".to_string(),
            removes: names(&["sql"]),
        },
        Decl::Store("comments".to_string(), Literal::Str(String::new())),
    ]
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
    }
}

/// page post { comments = comments + input("text"); }
/// page show { render_html(comments); }
fn comment_pages() -> Vec<Page> {
    let saved = add(v("comments"), call("input", s("text")));
    let post = Page {
        name: "post".to_string(),
        body: vec![assign("comments", saved)],
    };
    let show = Page {
        name: "show".to_string(),
        body: vec![call_stmt("render_html", v("comments"))],
    };
    vec![post, show]
}

fn main() {
    let mut items: Vec<Item> = declarations().into_iter().map(Item::Decl).collect();
    items.push(Item::Page(search_page()));
    items.extend(comment_pages().into_iter().map(Item::Page));
    let program = AST { items };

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
