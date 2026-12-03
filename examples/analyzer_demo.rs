use ecs240_project::analyzer::analyze_program;
use ecs240_project::parser::parse_program;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = match std::env::args().nth(1) {
        Some(path) => std::fs::read_to_string(path)?,
        None => include_str!("../tests/proposal_program.txt").to_string(),
    };
    let program = parse_program(&source)?;
    let result = analyze_program(&program)?;

    for page in result.pages {
        for warning in page.analysis.warnings {
            println!(
                "WARNING: page {} node #{}: {}: input may lack protection for {}",
                warning.page,
                warning.node,
                warning.sink,
                warning.kinds.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
    }
    Ok(())
}
