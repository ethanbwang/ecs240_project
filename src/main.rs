use ecs240_project::{lexer, parser};

use lexer::Prog;
use parser::Parser;

fn main() {
    // Parses and interprets a source file
    // Usage: ecs240_project [FILE]
    // Without adding to PATH: cargo run -- path/to/file
    println!("main.rs");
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
    match Parser::new(&prog).parse() {
        Ok(ast) => println!("{ast:#?}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
