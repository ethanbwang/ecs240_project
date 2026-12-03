//! Graphviz output for inspecting control-flow graphs.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use crate::analyzer::{ControlFlowGraph, GraphNode};
use crate::ast::{Ast, Expr, Item, Literal, Op};

pub fn write_program_cfg_pdf(program: &Ast, path: &Path) -> io::Result<()> {
    let dot = program_dot(program);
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
    fs::write(path, output.stdout)
}

fn program_dot(program: &Ast) -> String {
    let mut dot = String::from(
        "digraph cfg {\n  graph [fontname=Helvetica, rankdir=TB];\n  node [fontname=Helvetica, shape=box, style=rounded];\n  edge [fontname=Helvetica];\n",
    );
    let mut previous_page = None;
    for (page_index, page) in program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Page(page) => Some(page),
            _ => None,
        })
        .enumerate()
    {
        let graph = ControlFlowGraph::from_page(page);
        let _ = writeln!(dot, "  subgraph cluster_{page_index} {{");
        let _ = writeln!(dot, "    label=\"page {}\";", escape(&page.name));
        for (node_index, node) in graph.nodes.iter().enumerate() {
            let shape = match node {
                GraphNode::Branch(..) => "diamond",
                GraphNode::End => "oval",
                _ => "box",
            };
            let label = format!("#{node_index}  {}", node_label(node));
            let _ = writeln!(
                dot,
                "    p{page_index}_n{node_index} [shape={shape}, label=\"{}\"];",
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
    match expr {
        Expr::Lit(Literal::Int(n)) => n.to_string(),
        Expr::Lit(Literal::Bool(b)) => b.to_string(),
        Expr::Lit(Literal::Str(s)) => format!("{s:?}"),
        Expr::Var(name) => name.clone(),
        Expr::Call(name, arg) => format!("{name}({})", expr_label(arg)),
        Expr::BinOp(left, op, right) => {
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
    use crate::parser::parse_program;

    #[test]
    fn dot_contains_branch_and_loop_edges() {
        let program = parse_program(
            "page test { if (true) { print(1); } else { print(2); } while (true) { print(3); } }",
        )
        .unwrap();
        let dot = program_dot(&program);
        assert!(dot.contains("label=\"true\""));
        assert!(dot.contains("label=\"false\""));
        assert!(dot.contains("branch (true)"));
        assert!(dot.matches("->").count() >= 7);
    }
}
