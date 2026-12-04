use ecs240_project::{
    analyzer::analyze_program,
    ast::Item,
    cfg_pdf,
    interp::{Event, Interpreter, Request},
    lexer, parser,
};

use lexer::Prog;
use parser::Parser;

fn debug_pdf_path(path: &str) -> std::path::PathBuf {
    use std::hash::{Hash, Hasher};

    let source = std::fs::canonicalize(path).unwrap_or_else(|_| path.into());
    let stem = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("program");
    let stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    source.hash(&mut hasher);
    std::path::PathBuf::from(format!("debug/{stem}_{:016x}_cfg.pdf", hasher.finish()))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (debug_cfg, path) = match args.as_slice() {
        [path] => (false, path),
        [flag, path] if flag == "--debug-cfg" => (true, path),
        _ => {
            eprintln!("Usage: ecs240_project [--debug-cfg] FILE");
            std::process::exit(1);
        }
    };
    let src = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(1);
    });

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

    if debug_cfg {
        let analysis = match analyze_program(&ast) {
            Ok(analysis) => analysis,
            Err(error) => {
                eprintln!("Static analysis error: {error}");
                std::process::exit(1);
            }
        };
        let output = debug_pdf_path(path);
        if let Err(error) = cfg_pdf::write_analysis_pdf(&analysis, path, &output) {
            eprintln!("cannot generate analysis PDF: {error}");
            std::process::exit(1);
        }
        println!("Analysis PDF: {}", output.display());
    }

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
            Event::Violation {
                page,
                sink,
                kinds,
                line,
            } => {
                let location = line.map_or_else(|| path.clone(), |line| format!("{path}:{line}"));
                println!(
                    "VIOLATION: {location}: {page} -> {sink}: input lacked protection for {}",
                    kinds.join(", ")
                );
            }
            Event::Error { page, message } => {
                println!("ERROR: {page}: {message}");
            }
        }
    }
}
