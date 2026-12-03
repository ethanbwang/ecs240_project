//! Single-page static analysis interface.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ast::{Expr, Page, Stmt};
use crate::rules::{Builtin, SecurityRules};

pub type Labels = BTreeSet<String>;

pub type StoreLabels = BTreeMap<String, Labels>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabelState {
    pub locals: BTreeMap<String, Labels>,
    pub stores: StoreLabels,
}

impl LabelState {
    fn join(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (name, labels) in &other.locals {
            changed |= union_into(self.locals.entry(name.clone()).or_default(), labels);
        }
        for (name, labels) in &other.stores {
            changed |= union_into(self.stores.entry(name.clone()).or_default(), labels);
        }
        changed
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LabelFlow {
    pub graph: ControlFlowGraph,
    pub before: Vec<Option<LabelState>>,
    pub after: Vec<Option<LabelState>>,
}

/// `initial_stores` must include every declared store, even when its label set is empty.
pub fn analyze_labels(
    page: &Page,
    rules: &SecurityRules,
    initial_stores: &StoreLabels,
) -> LabelFlow {
    let graph = ControlFlowGraph::from_page(page);
    let mut before = vec![None; graph.nodes.len()];
    let mut after = vec![None; graph.nodes.len()];
    before[graph.entry] = Some(LabelState {
        locals: BTreeMap::new(),
        stores: initial_stores.clone(),
    });
    let mut pending = VecDeque::from([graph.entry]);

    while let Some(index) = pending.pop_front() {
        let mut state = before[index].as_ref().unwrap().clone();
        transfer(&graph.nodes[index], &mut state, rules);
        after[index] = Some(state.clone());
        for next in graph.nodes[index].successors() {
            let changed = match &mut before[next] {
                Some(existing) => existing.join(&state),
                slot @ None => {
                    *slot = Some(state.clone());
                    true
                }
            };
            if changed {
                pending.push_back(next);
            }
        }
    }

    LabelFlow {
        graph,
        before,
        after,
    }
}

fn union_into(target: &mut Labels, source: &Labels) -> bool {
    let size = target.len();
    target.extend(source.iter().cloned());
    target.len() != size
}

fn transfer(node: &GraphNode, state: &mut LabelState, rules: &SecurityRules) {
    match node {
        GraphNode::Assign(name, expr, _) => {
            let labels = expression_labels(expr, state, rules);
            if let Some(store) = state.stores.get_mut(name) {
                *store = labels;
            } else {
                state.locals.insert(name.clone(), labels);
            }
        }
        GraphNode::Print(expr, _) | GraphNode::Expr(expr, _) | GraphNode::Branch(expr, _, _) => {
            expression_labels(expr, state, rules);
        }
        GraphNode::End => {}
    }
}

fn expression_labels(expr: &Expr, state: &LabelState, rules: &SecurityRules) -> Labels {
    match expr {
        Expr::Lit(_) => Labels::new(),
        Expr::Var(name) => state
            .locals
            .get(name)
            .or_else(|| state.stores.get(name))
            .cloned()
            .unwrap_or_default(),
        Expr::BinOp(left, _, right) => {
            let mut labels = expression_labels(left, state, rules);
            labels.extend(expression_labels(right, state, rules));
            labels
        }
        Expr::Call(name, arg) => {
            let mut labels = expression_labels(arg, state, rules);
            if let Some(rule) = rules.sources.get(name) {
                labels.extend(rule.taints.iter().cloned());
            } else if let Some(rule) = rules.sanitizers.get(name) {
                labels.retain(|kind| !rule.removes.contains(kind));
            } else if matches!(
                Builtin::from_name(name),
                Some(Builtin::ExecuteSql | Builtin::RenderHtml)
            ) {
                return Labels::new();
            }
            labels
        }
    }
}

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
    /// Rules must be validated, and `initial_stores` must include every declared store.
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
    use crate::parser::parse_program;

    fn flow(source: &str) -> LabelFlow {
        let program = parse_program(source).unwrap();
        let rules = SecurityRules::try_from_ast(&program).unwrap();
        let page = program
            .items
            .iter()
            .find_map(|item| match item {
                crate::ast::Item::Page(page) => Some(page),
                _ => None,
            })
            .unwrap();
        let stores = program
            .items
            .iter()
            .filter_map(|item| match item {
                crate::ast::Item::Decl(crate::ast::Decl::Store(name, _)) => {
                    Some((name.clone(), Labels::new()))
                }
                _ => None,
            })
            .collect();
        analyze_labels(page, &rules, &stores)
    }

    fn before_call<'a>(flow: &'a LabelFlow, name: &str) -> &'a LabelState {
        let index = flow
            .graph
            .nodes
            .iter()
            .position(
                |node| matches!(node, GraphNode::Expr(Expr::Call(call, _), _) if call == name),
            )
            .unwrap();
        flow.before[index].as_ref().unwrap()
    }

    #[test]
    fn source_sanitizer_and_operator_labels_flow_to_sink() {
        let flow = flow(
            "kind sql; kind html; source input(x) taints sql, html; sanitizer sanitize_sql(x) removes sql; sink execute_sql(x) checks sql; page p { name = input(\"name\"); safe = sanitize_sql(name); execute_sql(\"query\" + safe); }",
        );
        let state = before_call(&flow, "execute_sql");
        assert_eq!(
            state.locals["name"],
            Labels::from(["sql".into(), "html".into()])
        );
        assert_eq!(state.locals["safe"], Labels::from(["html".into()]));
    }

    #[test]
    fn branch_join_keeps_labels_from_either_path() {
        let flow = flow(
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { if (true) { x = input(\"name\"); } else { x = \"clean\"; } render_html(x); x = \"clean\"; render_html(x); }",
        );
        let calls: Vec<_> = flow
            .graph
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| {
                matches!(node, GraphNode::Expr(Expr::Call(name, _), _) if name == "render_html")
                    .then_some(i)
            })
            .collect();
        assert_eq!(
            flow.before[calls[1]].as_ref().unwrap().locals["x"],
            Labels::from(["html".into()])
        );
        assert!(flow.before[calls[0]].as_ref().unwrap().locals["x"].is_empty());
    }

    #[test]
    fn loop_repeats_until_labels_reach_the_exit() {
        let flow = flow(
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { x = \"clean\"; while (true) { x = input(\"name\"); } render_html(x); }",
        );
        let state = before_call(&flow, "render_html");
        assert_eq!(state.locals["x"], Labels::from(["html".into()]));
    }

    #[test]
    fn loop_propagates_labels_across_multiple_iterations() {
        let flow = flow(
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { a = \"\"; b = \"\"; c = \"\"; d = \"\"; while (true) { a = b; b = c; c = d; d = input(\"name\"); } render_html(a); }",
        );
        let state = before_call(&flow, "render_html");
        assert_eq!(state.locals["a"], Labels::from(["html".into()]));
    }

    #[test]
    fn store_assignment_uses_store_state() {
        let flow = flow(
            "kind html; store saved = \"\"; source input(x) taints html; sink render_html(x) checks html; page p { saved = input(\"name\"); render_html(saved); }",
        );
        let state = before_call(&flow, "render_html");
        assert_eq!(state.stores["saved"], Labels::from(["html".into()]));
        assert!(!state.locals.contains_key("saved"));
    }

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
