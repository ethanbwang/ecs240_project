//! Single-page static analysis interface.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::Page;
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
