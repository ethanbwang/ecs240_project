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
            let location = warning.line.map_or_else(
                || source_name.to_string(),
                |line| format!("{source_name}:{line}"),
            );
            println!(
                "WARNING: {location}: page {} node #{}: {}: input may lack protection for {}",
                warning.page,
                warning.node,
                warning.sink,
                warning.kinds.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
    }
    Ok(())
}
