//! Static taint analysis for request handlers and persistent stores.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ast::{Ast, Decl, DeclKind, Expr, ExprKind, Item, Page, Pos, Stmt, StmtKind};
use crate::interp::{Data, binop, literal_data};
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
        let node = &graph.nodes[index];
        let successors = match node {
            GraphNode::Branch(condition, yes, no) => match constant_data(condition) {
                Some(Data::Bool(true)) => vec![*yes],
                Some(Data::Bool(false)) => vec![*no],
                _ => node.successors(),
            },
            _ => node.successors(),
        };
        for next in successors {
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

/// Evaluate literal-only expressions with the interpreter's operator semantics.
fn constant_data(expr: &Expr) -> Option<Data> {
    match &expr.kind {
        ExprKind::Lit(literal) => Some(literal_data(literal)),
        ExprKind::BinOp(left, op, right) => {
            binop(*op, constant_data(left)?, constant_data(right)?).ok()
        }
        ExprKind::Var(_) | ExprKind::Call(..) => None,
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
    match &expr.kind {
        ExprKind::Lit(_) => Labels::new(),
        ExprKind::Var(name) => state
            .locals
            .get(name)
            .or_else(|| state.stores.get(name))
            .cloned()
            .unwrap_or_default(),
        ExprKind::BinOp(left, _, right) => {
            let mut labels = expression_labels(left, state, rules);
            labels.extend(expression_labels(right, state, rules));
            labels
        }
        ExprKind::Call(name, arg) => {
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
    /// Identifies the sink statement within the page's graph.
    pub node: usize,
    // Where the sink call starts (`None` if the AST has no positions).
    pub line: Option<usize>,
    pub sink: String,
    pub kinds: Labels,
}

impl Warning {
    pub fn diagnostic(&self, source_file: &str) -> String {
        let location = self.line.map_or_else(
            || source_file.to_string(),
            |line| format!("{source_file}:{line}"),
        );
        format!(
            "WARNING: {location}: page {} node #{}: {}: input may lack protection for {}",
            self.page,
            self.node,
            self.sink,
            self.kinds.iter().cloned().collect::<Vec<_>>().join(", ")
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageAnalysis {
    pub warnings: Vec<Warning>,
    /// Missing key means no write; empty labels mean a clean write.
    pub store_writes: StoreLabels,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzedPage {
    pub name: String,
    pub flow: LabelFlow,
    pub analysis: PageAnalysis,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProgramAnalysis {
    pub store_labels: StoreLabels,
    pub pages: Vec<AnalyzedPage>,
}

/// Analyze every possible request order under the program's declared rules.
pub fn analyze_program(program: &Ast) -> Result<ProgramAnalysis, String> {
    let rules = SecurityRules::try_from_ast(program)?;
    // The interpreter dispatches requests to the first declaration of a page.
    let mut seen_pages = BTreeSet::new();
    let pages: Vec<&Page> = program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Page(page) if seen_pages.insert(page.name.as_str()) => Some(page),
            _ => None,
        })
        .collect();
    let mut store_labels: StoreLabels = program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Decl(Decl {
                kind: DeclKind::Store(name, _),
                ..
            }) => Some((name.clone(), Labels::new())),
            _ => None,
        })
        .collect();

    let analyzer = StaticAnalyzer;
    loop {
        let mut changed = false;
        for page in &pages {
            let result = analyzer.analyze_page(page, &rules, &store_labels);
            for (name, labels) in result.store_writes {
                changed |= union_into(store_labels.get_mut(&name).unwrap(), &labels);
            }
        }
        if !changed {
            break;
        }
    }

    let pages = pages
        .into_iter()
        .map(|page| {
            let flow = analyze_labels(page, &rules, &store_labels);
            let analysis = analyze_flow(page, &rules, &store_labels, &flow);
            AnalyzedPage {
                name: page.name.clone(),
                flow,
                analysis,
            }
        })
        .collect();
    Ok(ProgramAnalysis {
        store_labels,
        pages,
    })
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

#[derive(Debug, Default)]
pub struct StaticAnalyzer;

impl PageAnalyzer for StaticAnalyzer {
    fn analyze_page(
        &self,
        page: &Page,
        rules: &SecurityRules,
        initial_stores: &StoreLabels,
    ) -> PageAnalysis {
        let flow = analyze_labels(page, rules, initial_stores);
        analyze_flow(page, rules, initial_stores, &flow)
    }
}

fn analyze_flow(
    page: &Page,
    rules: &SecurityRules,
    initial_stores: &StoreLabels,
    flow: &LabelFlow,
) -> PageAnalysis {
    let mut warnings = WarningMap::new();
    let mut store_writes = StoreLabels::new();

    for (index, node) in flow.graph.nodes.iter().enumerate() {
        let Some(before) = &flow.before[index] else {
            continue;
        };
        match node {
            GraphNode::Assign(name, expr, _) => {
                collect_warnings(expr, before, rules, index, &mut warnings);
                if initial_stores.contains_key(name) {
                    let labels = &flow.after[index].as_ref().unwrap().stores[name];
                    union_into(store_writes.entry(name.clone()).or_default(), labels);
                }
            }
            GraphNode::Print(expr, _)
            | GraphNode::Expr(expr, _)
            | GraphNode::Branch(expr, _, _) => {
                collect_warnings(expr, before, rules, index, &mut warnings);
            }
            GraphNode::End => {}
        }
    }

    PageAnalysis {
        warnings: warnings
            .into_iter()
            .map(|((node, pos, sink), kinds)| Warning {
                page: page.name.clone(),
                node,
                line: pos.known_line(),
                sink,
                kinds,
            })
            .collect(),
        store_writes,
    }
}

/// Missing labels for each sink call, keyed by graph node, call position and sink name.
type WarningMap = BTreeMap<(usize, Pos, String), Labels>;

fn collect_warnings(
    expr: &Expr,
    state: &LabelState,
    rules: &SecurityRules,
    node: usize,
    warnings: &mut WarningMap,
) {
    match &expr.kind {
        ExprKind::Call(name, arg) => {
            collect_warnings(arg, state, rules, node, warnings);
            if let Some(sink) = rules.sinks.get(name) {
                let labels = expression_labels(arg, state, rules);
                let missing: Labels = sink
                    .checks
                    .iter()
                    .filter(|kind| labels.contains(*kind))
                    .cloned()
                    .collect();
                if !missing.is_empty() {
                    let key = (node, expr.pos, name.clone());
                    union_into(warnings.entry(key).or_default(), &missing);
                }
            }
        }
        ExprKind::BinOp(left, _, right) => {
            collect_warnings(left, state, rules, node, warnings);
            collect_warnings(right, state, rules, node, warnings);
        }
        ExprKind::Lit(_) | ExprKind::Var(_) => {}
    }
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
    pub lines: Vec<Option<usize>>,
    pub entry: usize,
}

impl ControlFlowGraph {
    pub fn from_page(page: &Page) -> Self {
        let mut graph = Self {
            nodes: vec![GraphNode::End],
            lines: vec![None],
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
        self.lines.push(stmt.pos.known_line());
        match &stmt.kind {
            StmtKind::Assign(name, expr) => {
                self.nodes
                    .push(GraphNode::Assign(name.clone(), expr.clone(), next));
            }
            StmtKind::Print(expr) => self.nodes.push(GraphNode::Print(expr.clone(), next)),
            StmtKind::Expr(expr) => self.nodes.push(GraphNode::Expr(expr.clone(), next)),
            StmtKind::If {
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
            StmtKind::While { cond, body } => {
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
    use crate::interp::{Event, Interpreter, Request};
    use crate::parser::parse_program;

    #[test]
    fn duplicate_page_name_uses_first_handler() {
        let program = crate::parser::parse_program(
            r#"
                kind html;
                source input(field) taints html;
                sink render_html(text) checks html;
                page home { render_html("clean"); }
                page home { render_html(input("name")); }
            "#,
        )
        .unwrap();

        let analysis = analyze_program(&program).unwrap();
        assert_eq!(analysis.pages.len(), 1);
        assert_eq!(analysis.pages[0].name, "home");
        assert!(analysis.pages[0].analysis.warnings.is_empty());
    }

    #[test]
    fn stored_xss_is_found_across_requests() {
        let source = "kind html; store saved = \"\"; source input(x) taints html; sink render_html(x) checks html; page show { render_html(saved); } page post { saved = input(\"text\"); }";
        let program = parse_program(source).unwrap();
        let result = analyze_program(&program).unwrap();
        assert_eq!(result.store_labels["saved"], Labels::from(["html".into()]));
        assert_eq!(result.pages[0].analysis.warnings.len(), 1);
        assert_eq!(result.pages[0].analysis.warnings[0].sink, "render_html");

        let mut interpreter = Interpreter::new(program).unwrap();
        interpreter.run(&[
            Request::new("post", &[("text", "<b>hi</b>")]),
            Request::new("show", &[]),
        ]);
        assert!(interpreter.events.iter().any(|event| matches!(event,
            Event::Violation { page, sink, kinds, .. }
                if page == "show" && sink == "render_html" && kinds == &["html"]
        )));
    }

    #[test]
    fn store_labels_reach_through_multiple_handlers() {
        let source = "kind html; store first = \"\"; store second = \"\"; source input(x) taints html; sink render_html(x) checks html; page show { render_html(first); } page copy { first = second; } page post { second = input(\"text\"); }";
        let program = parse_program(source).unwrap();
        let result = analyze_program(&program).unwrap();
        assert_eq!(result.store_labels["first"], Labels::from(["html".into()]));
        assert_eq!(result.store_labels["second"], Labels::from(["html".into()]));
        assert_eq!(result.pages[0].analysis.warnings.len(), 1);
    }

    #[test]
    fn protected_store_has_no_cross_request_warning() {
        let source = "kind html; store saved = \"\"; source input(x) taints html; sanitizer escape_html(x) removes html; sink render_html(x) checks html; page post { saved = escape_html(input(\"text\")); } page show { render_html(saved); }";
        let program = parse_program(source).unwrap();
        let result = analyze_program(&program).unwrap();
        assert!(result.store_labels["saved"].is_empty());
        assert!(
            result
                .pages
                .iter()
                .all(|page| page.analysis.warnings.is_empty())
        );
    }

    #[test]
    fn clean_reset_does_not_hide_another_request_order() {
        let source = "kind html; store saved = \"\"; source input(x) taints html; sink render_html(x) checks html; page post { saved = input(\"text\"); } page reset { saved = \"clean\"; } page show { render_html(saved); }";
        let program = parse_program(source).unwrap();
        let result = analyze_program(&program).unwrap();
        assert_eq!(result.pages[2].analysis.warnings.len(), 1);
    }

    #[test]
    fn final_page_results_align_states_and_warnings_with_graph_nodes() {
        let program = parse_program(include_str!("../examples/cfg_demo.txt")).unwrap();
        let result = analyze_program(&program).unwrap();
        assert_eq!(result.pages.len(), 2);
        for page in &result.pages {
            assert_eq!(page.flow.before.len(), page.flow.graph.nodes.len());
            assert_eq!(page.flow.after.len(), page.flow.graph.nodes.len());
            for warning in &page.analysis.warnings {
                assert_eq!(warning.page, page.name);
                assert!(page.flow.before[warning.node].is_some());
                assert!(matches!(
                    &page.flow.graph.nodes[warning.node],
                    GraphNode::Expr(Expr { kind: ExprKind::Call(name, _), .. }, _) if name == &warning.sink
                ));
            }
        }
        let show = &result.pages[1];
        let warning = &show.analysis.warnings[0];
        assert_eq!(warning.kinds, Labels::from(["html".into()]));
        assert_eq!(
            show.flow.before[warning.node].as_ref().unwrap().stores["saved"],
            Labels::from(["html".into(), "sql".into()])
        );
    }

    #[test]
    fn observed_violations_have_static_warnings() {
        let same_sink_twice = concat!(
            "kind html;\n",
            "source input(field) taints html;\n",
            "sink render_html(text) checks html;\n",
            "page home {\n",
            "    render_html(input(\"name\"));\n",
            "    render_html(input(\"name\"));\n",
            "}\n",
        );
        // Two sink calls in one statement, each on its own line.
        let multi_line_sinks = concat!(
            "kind html;\n",
            "source input(field) taints html;\n",
            "sink render_html(text) checks html;\n",
            "page home {\n",
            "    print(\n",
            "        render_html(input(\"name\")) +\n",
            "        render_html(input(\"name\"))\n",
            "    );\n",
            "}\n",
        );
        let cases = [
            (
                include_str!("../tests/proposal_program.txt"),
                vec![Request::new("search", &[("name", "O'Brien")])],
            ),
            (
                include_str!("../examples/cfg_demo.txt"),
                vec![
                    Request::new("search", &[("name", "O'Brien")]),
                    Request::new("show", &[]),
                    Request::new("search", &[("name", "")]),
                    Request::new("show", &[]),
                ],
            ),
            (
                same_sink_twice,
                vec![Request::new("home", &[("name", "example")])],
            ),
            (
                multi_line_sinks,
                vec![Request::new("home", &[("name", "example")])],
            ),
        ];

        for (source, requests) in cases {
            let program = parse_program(source).unwrap();
            let static_result = analyze_program(&program).unwrap();
            let mut interpreter = Interpreter::new(program).unwrap();
            interpreter.run(&requests);

            let mut violation_lines = Vec::new();
            for event in &interpreter.events {
                if let Event::Violation {
                    page,
                    sink,
                    kinds,
                    line,
                } = event
                {
                    let line = line.expect("parsed sink statement must have a source line");
                    violation_lines.push(line);
                    let covered = static_result.pages.iter().any(|result| {
                        result.analysis.warnings.iter().any(|warning| {
                            &warning.page == page
                                && &warning.sink == sink
                                && warning.line == Some(line)
                                && kinds.iter().all(|kind| warning.kinds.contains(kind))
                        })
                    });
                    assert!(covered, "missing static warning for {event:?}");
                }
            }
            assert!(!violation_lines.is_empty());
            if source == same_sink_twice {
                assert_eq!(violation_lines, [5, 6]);
            }
            if source == multi_line_sinks {
                assert_eq!(violation_lines, [6, 7]);
                let mut static_lines: Vec<_> = static_result.pages[0]
                    .analysis
                    .warnings
                    .iter()
                    .map(|warning| warning.line)
                    .collect();
                static_lines.sort();
                assert_eq!(static_lines, [Some(6), Some(7)]);
            }
        }
    }

    fn analyze(source: &str) -> PageAnalysis {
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
                crate::ast::Item::Decl(Decl {
                    kind: DeclKind::Store(name, _),
                    ..
                }) => Some((name.clone(), Labels::new())),
                _ => None,
            })
            .collect();
        StaticAnalyzer.analyze_page(page, &rules, &stores)
    }

    #[test]
    fn proposal_warns_for_html_but_not_protected_sql() {
        let source = include_str!("../tests/proposal_program.txt");
        let result = analyze(source);
        assert_eq!(result.warnings.len(), 1);
        assert_eq!(result.warnings[0].page, "search");
        assert_eq!(result.warnings[0].sink, "render_html");
        assert_eq!(result.warnings[0].kinds, Labels::from(["html".into()]));
        assert_eq!(result.warnings[0].line, Some(11));

        let program = parse_program(source).unwrap();
        let mut interpreter = Interpreter::new(program).unwrap();
        interpreter.run(&[Request::new("search", &[("name", "O'Brien")])]);
        assert!(interpreter.events.iter().any(|event| matches!(event,
            Event::Violation { page, sink, kinds, .. }
                if page == "search" && sink == "render_html" && kinds == &["html"]
        )));
    }

    #[test]
    fn nested_control_flow_preserves_sink_statement_lines() {
        let source = "kind html;\nsource input(x) taints html;\nsink render_html(x) checks html;\npage p {\n    x = input(\"x\");\n    i = 0;\n    while (i < 2) {\n        if (i == 1) {\n            render_html(x);\n        }\n        i = i + 1;\n    }\n    render_html(x);\n}";
        let program = parse_program(source).unwrap();
        let result = analyze_program(&program).unwrap();
        let mut static_lines: Vec<_> = result.pages[0]
            .analysis
            .warnings
            .iter()
            .map(|warning| warning.line)
            .collect();
        static_lines.sort();
        assert_eq!(static_lines, [Some(9), Some(13)]);

        let mut interpreter = Interpreter::new(program).unwrap();
        interpreter.run(&[Request::new("p", &[("x", "<b>")])]);
        let runtime_lines: Vec<_> = interpreter
            .events
            .iter()
            .filter_map(|event| match event {
                Event::Violation { line, .. } => *line,
                _ => None,
            })
            .collect();
        assert_eq!(runtime_lines, [9, 13]);
    }

    #[test]
    fn protected_html_has_no_warning() {
        let source = "kind html; source input(x) taints html; sanitizer escape_html(x) removes html; sink render_html(x) checks html; page p { name = input(\"name\"); render_html(escape_html(name)); }";
        assert!(analyze(source).warnings.is_empty());
    }

    #[test]
    fn constant_conditions_skip_unreachable_sinks() {
        let source = r#"kind sql;
source input(field) taints sql;
sink execute_sql(query) checks sql;
page p {
    name = input("name");
    if (1 == 0) {
        execute_sql(name);
    }
    while ((1 + 1) == 2) {
        print("loop");
    }
    execute_sql(name);
}"#;
        assert!(analyze(source).warnings.is_empty());
    }

    #[test]
    fn warning_after_branch_is_reported_once() {
        let source = "kind html; source input(x) taints html; sink render_html(x) checks html; page p { if (true) { x = input(\"name\"); } else { x = \"clean\"; } render_html(x); }";
        let result = analyze(source);
        assert_eq!(result.warnings.len(), 1);
        assert_eq!(result.warnings[0].sink, "render_html");
        assert_eq!(result.warnings[0].kinds, Labels::from(["html".into()]));
    }

    #[test]
    fn loop_warning_is_reported_once() {
        let source = "kind html; source input(x) taints html; sink render_html(x) checks html; page p { x = input(\"name\"); while (true) { render_html(x); } }";
        let result = analyze(source);
        assert_eq!(result.warnings.len(), 1);
        assert_eq!(result.warnings[0].kinds, Labels::from(["html".into()]));
    }

    #[test]
    fn nested_sink_call_is_checked() {
        let source = "kind html; source input(x) taints html; sink render_html(x) checks html; page p { print(render_html(input(\"name\"))); }";
        assert_eq!(analyze(source).warnings[0].sink, "render_html");
    }

    #[test]
    fn store_writes_include_clean_overwrites() {
        let source = "kind html; store saved = \"\"; source input(x) taints html; page p { saved = input(\"name\"); saved = \"clean\"; }";
        let result = analyze(source);
        assert_eq!(result.store_writes["saved"], Labels::from(["html".into()]));

        let clean = analyze("store saved = \"\"; page p { saved = \"clean\"; }");
        assert!(clean.store_writes.contains_key("saved"));
        assert!(clean.store_writes["saved"].is_empty());
    }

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
                crate::ast::Item::Decl(Decl {
                    kind: DeclKind::Store(name, _),
                    ..
                }) => Some((name.clone(), Labels::new())),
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
                |node| matches!(node, GraphNode::Expr(Expr { kind: ExprKind::Call(call, _), .. }, _) if call == name),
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
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { if (input(\"choice\") == \"yes\") { x = input(\"name\"); } else { x = \"clean\"; } render_html(x); x = \"clean\"; render_html(x); }",
        );
        let calls: Vec<_> = flow
            .graph
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| {
                matches!(node, GraphNode::Expr(Expr { kind: ExprKind::Call(name, _), .. }, _) if name == "render_html")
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
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { x = \"clean\"; while (input(\"again\") == \"yes\") { x = input(\"name\"); } render_html(x); }",
        );
        let state = before_call(&flow, "render_html");
        assert_eq!(state.locals["x"], Labels::from(["html".into()]));
    }

    #[test]
    fn loop_propagates_labels_across_multiple_iterations() {
        let flow = flow(
            "kind html; source input(x) taints html; sink render_html(x) checks html; page p { a = \"\"; b = \"\"; c = \"\"; d = \"\"; while (input(\"again\") == \"yes\") { a = b; b = c; c = d; d = input(\"name\"); } render_html(a); }",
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
        ExprKind::Lit(Literal::Int(n)).into()
    }

    fn truth() -> Expr {
        ExprKind::Lit(Literal::Bool(true)).into()
    }

    fn page(body: Vec<Stmt>) -> Page {
        Page {
            name: "search".into(),
            body,
            pos: Default::default(),
        }
    }

    #[test]
    fn straight_line_graph_reaches_end_in_order() {
        let page = page(vec![
            StmtKind::Assign("x".into(), lit(1)).into(),
            StmtKind::Print(lit(2)).into(),
        ]);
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
        let page = page(vec![
            StmtKind::If {
                cond: truth(),
                then_branch: vec![StmtKind::Assign("x".into(), lit(1)).into()],
                else_branch: Some(vec![StmtKind::Assign("x".into(), lit(2)).into()]),
            }
            .into(),
            StmtKind::Print(lit(3)).into(),
        ]);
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
        let page = page(vec![
            StmtKind::While {
                cond: truth(),
                body: vec![StmtKind::Assign("x".into(), lit(1)).into()],
            }
            .into(),
            StmtKind::Print(lit(2)).into(),
        ]);
        let graph = ControlFlowGraph::from_page(&page);
        let edges = graph.nodes[graph.entry].successors();
        assert_eq!(graph.nodes[edges[0]].successors(), vec![graph.entry]);
        assert!(matches!(graph.nodes[edges[1]], GraphNode::Print(..)));
    }

    #[test]
    fn empty_paths_still_reach_the_next_statement() {
        let page = page(vec![
            StmtKind::If {
                cond: truth(),
                then_branch: Vec::new(),
                else_branch: None,
            }
            .into(),
            StmtKind::While {
                cond: truth(),
                body: Vec::new(),
            }
            .into(),
        ]);
        let graph = ControlFlowGraph::from_page(&page);
        let loop_node = graph.nodes[graph.entry].successors()[0];
        assert_eq!(graph.nodes[graph.entry].successors(), vec![loop_node; 2]);
        assert_eq!(graph.nodes[loop_node].successors(), vec![loop_node, 0]);
    }
}
