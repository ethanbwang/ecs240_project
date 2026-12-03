//! Single-page static analysis interface.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{Expr, Page, Stmt};
use crate::rules::SecurityRules;

pub type Labels = BTreeSet<String>;

pub type StoreLabels = BTreeMap<String, Labels>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Warning {
    pub page: String,
    /// Identifies the sink statement until the AST carries source positions.
    pub node: usize,
    pub sink: String,
    pub kinds: Labels,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageAnalysis {
    pub warnings: Vec<Warning>,
    /// Missing key means no write; empty labels mean a clean write.
    pub store_writes: StoreLabels,
}

pub trait PageAnalyzer {
    /// Rules must be validated with `SecurityRules::try_from_ast`.
    fn analyze_page(
        &self,
        page: &Page,
        rules: &SecurityRules,
        initial_stores: &StoreLabels,
    ) -> PageAnalysis;
}

#[derive(Debug, Clone, PartialEq)]
pub enum GraphNode {
    Assign(String, Expr, usize),
    Print(Expr, usize),
    Expr(Expr, usize),
    Branch(Expr, usize, usize),
    End,
}

impl GraphNode {
    pub fn successors(&self) -> Vec<usize> {
        match self {
            GraphNode::Assign(_, _, next)
            | GraphNode::Print(_, next)
            | GraphNode::Expr(_, next) => vec![*next],
            GraphNode::Branch(_, then_node, else_node) => vec![*then_node, *else_node],
            GraphNode::End => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ControlFlowGraph {
    pub nodes: Vec<GraphNode>,
    pub entry: usize,
}

impl ControlFlowGraph {
    pub fn from_page(page: &Page) -> Self {
        let mut graph = Self {
            nodes: vec![GraphNode::End],
            entry: 0,
        };
        graph.entry = graph.add_block(&page.body, 0);
        graph
    }

    fn add_block(&mut self, body: &[Stmt], next: usize) -> usize {
        body.iter()
            .rev()
            .fold(next, |next, stmt| self.add_stmt(stmt, next))
    }

    fn add_stmt(&mut self, stmt: &Stmt, next: usize) -> usize {
        let index = self.nodes.len();
        match stmt {
            Stmt::Assign(name, expr) => {
                self.nodes
                    .push(GraphNode::Assign(name.clone(), expr.clone(), next));
            }
            Stmt::Print(expr) => self.nodes.push(GraphNode::Print(expr.clone(), next)),
            Stmt::Expr(expr) => self.nodes.push(GraphNode::Expr(expr.clone(), next)),
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => {
                // Reserve the branch node before adding either path.
                self.nodes.push(GraphNode::End);
                let else_entry = else_branch
                    .as_ref()
                    .map_or(next, |body| self.add_block(body, next));
                let then_entry = self.add_block(then_branch, next);
                self.nodes[index] = GraphNode::Branch(cond.clone(), then_entry, else_entry);
            }
            Stmt::While { cond, body } => {
                self.nodes.push(GraphNode::End);
                let body_entry = self.add_block(body, index);
                self.nodes[index] = GraphNode::Branch(cond.clone(), body_entry, next);
            }
        }
        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Literal;

    fn lit(n: i64) -> Expr {
        Expr::Lit(Literal::Int(n))
    }

    #[test]
    fn straight_line_graph_reaches_end_in_order() {
        let page = Page {
            name: "search".into(),
            body: vec![Stmt::Assign("x".into(), lit(1)), Stmt::Print(lit(2))],
        };
        let graph = ControlFlowGraph::from_page(&page);
        let first = graph.entry;
        let second = graph.nodes[first].successors()[0];
        let end = graph.nodes[second].successors()[0];
        assert!(matches!(graph.nodes[first], GraphNode::Assign(..)));
        assert!(matches!(graph.nodes[second], GraphNode::Print(..)));
        assert_eq!(graph.nodes[end], GraphNode::End);
    }

    #[test]
    fn if_branches_rejoin_at_following_statement() {
        let page = Page {
            name: "search".into(),
            body: vec![
                Stmt::If {
                    cond: Expr::Lit(Literal::Bool(true)),
                    then_branch: vec![Stmt::Assign("x".into(), lit(1))],
                    else_branch: Some(vec![Stmt::Assign("x".into(), lit(2))]),
                },
                Stmt::Print(lit(3)),
            ],
        };
        let graph = ControlFlowGraph::from_page(&page);
        let branches = graph.nodes[graph.entry].successors();
        assert_eq!(branches.len(), 2);
        assert_ne!(branches[0], branches[1]);
        let join = graph.nodes[branches[0]].successors()[0];
        assert_eq!(graph.nodes[branches[1]].successors(), vec![join]);
        assert!(matches!(graph.nodes[join], GraphNode::Print(..)));
    }

    #[test]
    fn while_body_returns_to_condition_and_can_exit() {
        let page = Page {
            name: "search".into(),
            body: vec![
                Stmt::While {
                    cond: Expr::Lit(Literal::Bool(true)),
                    body: vec![Stmt::Assign("x".into(), lit(1))],
                },
                Stmt::Print(lit(2)),
            ],
        };
        let graph = ControlFlowGraph::from_page(&page);
        let edges = graph.nodes[graph.entry].successors();
        assert_eq!(graph.nodes[edges[0]].successors(), vec![graph.entry]);
        assert!(matches!(graph.nodes[edges[1]], GraphNode::Print(..)));
    }

    #[test]
    fn empty_paths_still_reach_the_next_statement() {
        let page = Page {
            name: "search".into(),
            body: vec![
                Stmt::If {
                    cond: Expr::Lit(Literal::Bool(true)),
                    then_branch: Vec::new(),
                    else_branch: None,
                },
                Stmt::While {
                    cond: Expr::Lit(Literal::Bool(true)),
                    body: Vec::new(),
                },
            ],
        };
        let graph = ControlFlowGraph::from_page(&page);
        let loop_node = graph.nodes[graph.entry].successors()[0];
        assert_eq!(graph.nodes[graph.entry].successors(), vec![loop_node; 2]);
        assert_eq!(graph.nodes[loop_node].successors(), vec![loop_node, 0]);
    }
}
