use ecs240_project::{
    analyzer::analyze_program,
    ast::Item,
    cfg_pdf,
    interp::{Event, Interpreter, Request},
    lexer, parser,
};

use lexer::Prog;
use parser::Parser;

const USAGE: &str = "Usage: ecs240_project [--analyze] [--debug-cfg] FILE [--request PAGE [--param KEY=VALUE]...]...";

#[derive(Default)]
struct Options {
    path: String,
    analyze: bool,
    debug_cfg: bool,
    requests: Vec<Request>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut options = Self::default();
        let mut path = None;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--analyze" => options.analyze = true,
                "--debug-cfg" => options.debug_cfg = true,
                "--request" => {
                    let page = args
                        .next()
                        .filter(|page| !page.is_empty() && !page.starts_with('-'))
                        .ok_or("--request requires a page name")?;
                    options.requests.push(Request::new(&page, &[]));
                }
                "--param" => {
                    let request = options
                        .requests
                        .last_mut()
                        .ok_or("--param must follow a --request")?;
                    let pair = args.next().ok_or("--param requires KEY=VALUE")?;
                    let (key, value) = pair
                        .split_once('=')
                        .filter(|(key, _)| !key.is_empty())
                        .ok_or("--param requires KEY=VALUE")?;
                    request.params.insert(key.to_string(), value.to_string());
                }
                _ if arg.starts_with('-') => return Err(format!("unknown option {arg}")),
                _ if path.is_none() => path = Some(arg),
                _ => return Err(format!("unexpected argument {arg}")),
            }
        }

        options.path = path.ok_or("missing source file")?;
        if options.analyze && !options.requests.is_empty() {
            return Err("--analyze cannot be combined with --request".into());
        }
        Ok(options)
    }
}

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
    let Options {
        path,
        analyze,
        debug_cfg,
        mut requests,
    } = Options::parse(std::env::args().skip(1)).unwrap_or_else(|error| {
        eprintln!("{error}\n{USAGE}");
        std::process::exit(1);
    });
    let path = path.as_str();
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

    if analyze || debug_cfg {
        let analysis = match analyze_program(&ast) {
            Ok(analysis) => analysis,
            Err(error) => {
                eprintln!("Static analysis error: {error}");
                std::process::exit(1);
            }
        };
        if debug_cfg {
            let output = debug_pdf_path(path);
            if let Err(error) = cfg_pdf::write_analysis_pdf(&analysis, path, &output) {
                eprintln!("cannot generate analysis PDF: {error}");
                std::process::exit(1);
            }
            println!("Analysis PDF: {}", output.display());
        }
        if analyze {
            for warning in analysis
                .pages
                .iter()
                .flat_map(|page| &page.analysis.warnings)
            {
                println!("{}", warning.diagnostic(path));
            }
            return;
        }
    }

    // Preserve the default of one empty request per declared page.
    if requests.is_empty() {
        requests.extend(ast.items.iter().filter_map(|item| {
            if let Item::Page(page) = item {
                Some(Request::new(&page.name, &[]))
            } else {
                None
            }
        }));
    }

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
                let location =
                    line.map_or_else(|| path.to_string(), |line| format!("{path}:{line}"));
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
