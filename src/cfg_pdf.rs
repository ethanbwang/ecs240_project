//! Graphviz output for inspecting static analysis results.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::analyzer::{AnalyzedPage, GraphNode, LabelState, Labels, ProgramAnalysis};
use crate::ast::{Expr, ExprKind, Literal, Op};

pub fn write_analysis_pdf(
    analysis: &ProgramAnalysis,
    source_file: &str,
    path: &Path,
) -> io::Result<()> {
    let dot = program_dot(analysis, source_file);
    let mut child = Command::new("dot")
        .args(["-Tpdf"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            io::Error::new(error.kind(), format!("cannot run Graphviz `dot`: {error}"))
        })?;
    child.stdin.take().unwrap().write_all(dot.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "Graphviz failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("pdf.tmp");
    if let Err(error) = fs::write(&temporary, output.stdout) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(())
}

fn program_dot(analysis: &ProgramAnalysis, source_file: &str) -> String {
    let mut dot = String::from(
        "digraph cfg {\n  graph [fontname=Helvetica, rankdir=TB, labelloc=t, fontsize=18];\n  node [fontname=Helvetica, fontsize=10, shape=box, style=rounded];\n  edge [fontname=Helvetica];\n",
    );
    let stores = if analysis.store_labels.is_empty() {
        "none".to_string()
    } else {
        format_labels(&analysis.store_labels)
    };
    let legend = format!(
        "Static taint analysis: {source_file}\nRed nodes: possible unsafe sinks | Only nonempty labels shown\nPossible store labels across requests: {stores}"
    );
    let _ = writeln!(dot, "  label=\"{}\";", escape(&legend));
    let mut previous_page = None;
    for (page_index, page) in analysis.pages.iter().enumerate() {
        let graph = &page.flow.graph;
        let _ = writeln!(dot, "  subgraph cluster_{page_index} {{");
        let _ = writeln!(dot, "    label=\"page {}\";", escape(&page.name));
        for (node_index, node) in graph.nodes.iter().enumerate() {
            let shape = match node {
                GraphNode::End => "oval",
                _ => "box",
            };
            let label = node_detail(page, node_index, node);
            let warning = page.analysis.warnings.iter().any(|w| w.node == node_index);
            let appearance = if warning {
                ", style=\"rounded,filled\", fillcolor=\"#fff0ed\", color=\"#b42318\", penwidth=2"
            } else {
                ""
            };
            let _ = writeln!(
                dot,
                "    p{page_index}_n{node_index} [shape={shape}, label=\"{}\"{appearance}];",
                escape(&label)
            );
        }
        for (node_index, node) in graph.nodes.iter().enumerate() {
            for (edge_index, next) in node.successors().iter().enumerate() {
                let label = if matches!(node, GraphNode::Branch(..)) {
                    if edge_index == 0 {
                        " [label=\"true\"]"
                    } else {
                        " [label=\"false\"]"
                    }
                } else {
                    ""
                };
                let _ = writeln!(
                    dot,
                    "    p{page_index}_n{node_index} -> p{page_index}_n{next}{label};"
                );
            }
        }
        let _ = writeln!(dot, "  }}");
        if let Some(previous) = previous_page {
            let _ = writeln!(
                dot,
                "  p{previous}_n0 -> p{page_index}_n{} [style=invis];",
                graph.entry
            );
        }
        previous_page = Some(page_index);
    }
    dot.push_str("}\n");
    dot
}

fn node_detail(page: &AnalyzedPage, index: usize, node: &GraphNode) -> String {
    let location = page.flow.graph.lines[index]
        .map(|line| format!("line {line}  "))
        .unwrap_or_default();
    let mut detail = format!("#{index}  {location}{}", node_label(node));
    if !matches!(node, GraphNode::End)
        && let Some(before) = &page.flow.before[index]
    {
        detail.push_str(&format!("\nin: {}", state_labels(before)));
        if let Some(after) = &page.flow.after[index] {
            if before == after {
                detail.push_str("\nout: unchanged");
            } else {
                detail.push_str(&format!("\nout: {}", state_labels(after)));
            }
        }
    }
    for warning in page.analysis.warnings.iter().filter(|w| w.node == index) {
        detail.push_str(&format!(
            "\nWARNING: {}: input may lack protection for {}",
            warning.sink,
            warning.kinds.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    detail
}

fn state_labels(state: &LabelState) -> String {
    let mut labels = state.locals.clone();
    for (name, kinds) in &state.stores {
        labels.insert(format!("store {name}"), kinds.clone());
    }
    format_labels(&labels)
}

fn format_labels(labels: &std::collections::BTreeMap<String, Labels>) -> String {
    let values: Vec<_> = labels
        .iter()
        .filter(|(_, kinds)| !kinds.is_empty())
        .map(|(name, kinds)| format!("{name}={}", format_set(kinds)))
        .collect();
    if values.is_empty() {
        "none".into()
    } else {
        values.join(", ")
    }
}

fn format_set(labels: &Labels) -> String {
    format!(
        "{{{}}}",
        labels.iter().cloned().collect::<Vec<_>>().join(", ")
    )
}

fn node_label(node: &GraphNode) -> String {
    match node {
        GraphNode::Assign(name, expr, _) => format!("{name} = {}", expr_label(expr)),
        GraphNode::Print(expr, _) => format!("print({})", expr_label(expr)),
        GraphNode::Expr(expr, _) => expr_label(expr),
        GraphNode::Branch(expr, _, _) => format!("branch ({})", expr_label(expr)),
        GraphNode::End => "end".into(),
    }
}

fn expr_label(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Lit(Literal::Int(n)) => n.to_string(),
        ExprKind::Lit(Literal::Bool(b)) => b.to_string(),
        ExprKind::Lit(Literal::Str(s)) => format!("{s:?}"),
        ExprKind::Var(name) => name.clone(),
        ExprKind::Call(name, arg) => format!("{name}({})", expr_label(arg)),
        ExprKind::BinOp(left, op, right) => {
            let op = match op {
                Op::Add => "+",
                Op::Eq => "==",
                Op::Lt => "<",
            };
            format!("({} {op} {})", expr_label(left), expr_label(right))
        }
    }
}

fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::analyze_program;
    use crate::parser::parse_program;

    #[test]
    fn dot_contains_branch_and_loop_edges() {
        let program = parse_program(
            "page test { if (true) { print(1); } else { print(2); } while (true) { print(3); } }",
        )
        .unwrap();
        let analysis = analyze_program(&program).unwrap();
        let dot = program_dot(&analysis, "example.txt");
        assert!(dot.contains("label=\"true\""));
        assert!(dot.contains("label=\"false\""));
        assert!(dot.contains("branch (true)"));
        assert!(dot.matches("->").count() >= 7);
    }

    #[test]
    fn dot_marks_warning_and_cross_request_store_labels() {
        let program = parse_program(include_str!("../examples/cfg_demo.txt")).unwrap();
        let analysis = analyze_program(&program).unwrap();
        let dot = program_dot(&analysis, "examples/cfg_demo.txt");
        assert!(dot.contains("WARNING: render_html: input may lack protection for html"));
        assert!(dot.contains("store saved={html, sql}"));
        assert!(dot.contains("fillcolor=\"#fff0ed\""));
    }
}
