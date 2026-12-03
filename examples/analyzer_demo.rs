use ecs240_project::analyzer::{Labels, PageAnalyzer, StaticAnalyzer, StoreLabels};
use ecs240_project::ast::{Decl, Item};
use ecs240_project::parser::parse_program;
use ecs240_project::rules::SecurityRules;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let program = parse_program(include_str!("../tests/proposal_program.txt"))?;
    let rules = SecurityRules::try_from_ast(&program)?;
    let stores: StoreLabels = program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Decl(Decl::Store(name, _)) => Some((name.clone(), Labels::new())),
            _ => None,
        })
        .collect();

    for item in &program.items {
        if let Item::Page(page) = item {
            let result = StaticAnalyzer.analyze_page(page, &rules, &stores);
            for warning in result.warnings {
                println!(
                    "WARNING: page {} node #{}: {} may receive {:?}",
                    warning.page, warning.node, warning.sink, warning.kinds
                );
            }
        }
    }
    Ok(())
}
