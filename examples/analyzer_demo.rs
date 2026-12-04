use ecs240_project::analyzer::analyze_program;
use ecs240_project::parser::parse_program;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1);
    let source = match &path {
        Some(path) => std::fs::read_to_string(path)?,
        None => include_str!("../tests/proposal_program.txt").to_string(),
    };
    let source_name = path.as_deref().unwrap_or("tests/proposal_program.txt");
    let program = parse_program(&source)?;
    let result = analyze_program(&program)?;

    for page in result.pages {
        for warning in page.analysis.warnings {
            println!("{}", warning.diagnostic(source_name));
        }
    }
    Ok(())
}
