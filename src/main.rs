use std::collections::BTreeMap;

use ecs240_project::{
    interp::{Event, Interpreter, Request},
    lexer, parser, rules,
};

use lexer::Prog;
use parser::Parser;

fn main() {
    // Parses and interprets a source file
    // Usage: ecs240_project [FILE]
    // Without adding to PATH: cargo run -- path/to/file
    let src = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("cannot read {path}: {e}");
            std::process::exit(1);
        }),
        None => {
            eprintln!("Usage: ecs240_project [FILE]");
            std::process::exit(1);
        }
    };

    // text -> Prog
    let prog = match Prog::from_text(&src) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    // Prog -> AST
    let ast = match Parser::new(&prog).parse() {
        Ok(ast) => ast,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    // Collect and validate security rules
    let security_rules = rules::SecurityRules::from_ast(&ast);

    if let Err(e) = security_rules.validate(&ast) {
        eprintln!("Security rule error: {e}");
        std::process::exit(1);
    }

    // Create one empty request for each page.
    let requests: Vec<Request> = ast
        .items
        .iter()
        .filter_map(|item| {
            if let ecs240_project::ast::Item::Page(page) = item {
                Some(Request {
                    page: page.name.clone(),
                    params: BTreeMap::new(),
                })
            } else {
                None
            }
        })
        .collect();

    // Run the interpreter.
    let mut interpreter = match Interpreter::new(ast) {
        Ok(interpreter) => interpreter,
        Err(e) => {
            eprintln!("Interpreter error: {e}");
            std::process::exit(1);
        }
    };

    interpreter.run(&requests);

    // Display the interpreter events.
    for event in &interpreter.events {
        match event {
            Event::Print(value) => println!("Print: {value}"),
            Event::Sql(query) => println!("SQL: {query}"),
            Event::Html(html) => println!("HTML: {html}"),
            Event::Violation { page, sink, kinds } => {
                println!("WARNING: {page} -> {sink}: {kinds:?}");
            }
            Event::Error { page, message } => {
                println!("ERROR: {page}: {message}");
            }
        }
    }
}
