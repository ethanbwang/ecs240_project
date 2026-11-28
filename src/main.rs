use ecs240_project::{
    ast::Item,
    interp::{Event, Interpreter, Request},
    lexer, parser,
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

    // Create one empty request for each page.
    let requests: Vec<Request> = ast
        .items
        .iter()
        .filter_map(|item| {
            if let Item::Page(page) = item {
                Some(Request::new(&page.name, &[]))
            } else {
                None
            }
        })
        .collect();

    // Check declarations and initialize the interpreter.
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
