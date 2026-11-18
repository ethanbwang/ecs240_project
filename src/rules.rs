use std::collections::HashMap;

use crate::ast::{Ast, Decl, Item};

/// Describes a function that introduces taint labels.
#[derive(Debug, Clone)]
pub struct SourceRule {
    pub param: String,
    pub taints: Vec<String>,
}

/// Describes a function that checks for dangerous taint labels.
#[derive(Debug, Clone)]
pub struct SinkRule {
    pub param: String,
    pub checks: Vec<String>,
}

/// Describes a function that removes taint labels.
#[derive(Debug, Clone)]
pub struct SanitizerRule {
    pub param: String,
    pub removes: Vec<String>,
}

/// Stores all security rules declared in a program.
#[derive(Debug, Default)]
pub struct SecurityRules {
    pub sources: HashMap<String, SourceRule>,
    pub sinks: HashMap<String, SinkRule>,
    pub sanitizers: HashMap<String, SanitizerRule>,
}

impl SecurityRules {
    /// Collects security rules from the program's declarations.
    pub fn from_ast(ast: &Ast) -> Self {
        let mut rules = SecurityRules::default();

        for item in &ast.items {
            if let Item::Decl(decl) = item {
                match decl {
                    Decl::Source {
                        name,
                        param,
                        taints,
                    } => {
                        rules.sources.insert(
                            name.clone(),
                            SourceRule {
                                param: param.clone(),
                                taints: taints.clone(),
                            },
                        );
                    }

                    Decl::Sink {
                        name,
                        param,
                        checks,
                    } => {
                        rules.sinks.insert(
                            name.clone(),
                            SinkRule {
                                param: param.clone(),
                                checks: checks.clone(),
                            },
                        );
                    }

                    Decl::Sanitizer {
                        name,
                        param,
                        removes,
                    } => {
                        rules.sanitizers.insert(
                            name.clone(),
                            SanitizerRule {
                                param: param.clone(),
                                removes: removes.clone(),
                            },
                        );
                    }

                    _ => {}
                }
            }
        }

        rules
    }

    /// Checks that security declarations use valid built-ins,
    /// have the correct role, are not duplicated, and reference declared kinds.
    pub fn validate(&self, ast: &Ast) -> Result<(), String> {
        let mut declared_kinds = std::collections::HashSet::new();
        let mut seen_rules = std::collections::HashSet::new();

        for item in &ast.items {
            if let Item::Decl(Decl::Kind(name)) = item {
                declared_kinds.insert(name.as_str());
            }
        }

        for item in &ast.items {
            let Item::Decl(decl) = item else {
                continue;
            };

            let (name, role) = match decl {
                Decl::Source { name, .. } => (name, "source"),
                Decl::Sink { name, .. } => (name, "sink"),
                Decl::Sanitizer { name, .. } => (name, "sanitizer"),
                _ => continue,
            };

            if !seen_rules.insert(name.as_str()) {
                return Err(format!("`{name}` is declared twice"));
            }

            let expected_role = match name.as_str() {
                "input" => "source",
                "execute_sql" | "render_html" => "sink",
                "sanitize_sql" | "escape_html" => "sanitizer",
                _ => {
                    return Err(format!("`{name}` has no built-in implementation"));
                }
            };

            if role != expected_role {
                return Err(format!("`{name}` is a {expected_role}, not a {role}"));
            }
        }

        for (name, rule) in &self.sources {
            for kind in &rule.taints {
                if !declared_kinds.contains(kind.as_str()) {
                    return Err(format!(
                        "`{name}` uses `{kind}`, which is not a declared kind"
                    ));
                }
            }
        }

        for (name, rule) in &self.sinks {
            for kind in &rule.checks {
                if !declared_kinds.contains(kind.as_str()) {
                    return Err(format!(
                        "`{name}` uses `{kind}`, which is not a declared kind"
                    ));
                }
            }
        }

        for (name, rule) in &self.sanitizers {
            for kind in &rule.removes {
                if !declared_kinds.contains(kind.as_str()) {
                    return Err(format!(
                        "`{name}` uses `{kind}`, which is not a declared kind"
                    ));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Ast, Decl, Item};

    #[test]
    fn collects_security_rules() {
        let ast = Ast {
            items: vec![
                Item::Decl(Decl::Source {
                    name: "input".to_string(),
                    param: "value".to_string(),
                    taints: vec!["HTML".to_string(), "SQL".to_string()],
                }),
                Item::Decl(Decl::Sink {
                    name: "render_html".to_string(),
                    param: "value".to_string(),
                    checks: vec!["HTML".to_string()],
                }),
                Item::Decl(Decl::Sanitizer {
                    name: "escape_html".to_string(),
                    param: "value".to_string(),
                    removes: vec!["HTML".to_string()],
                }),
            ],
        };

        let rules = SecurityRules::from_ast(&ast);

        assert!(rules.sources.contains_key("input"));
        assert!(rules.sinks.contains_key("render_html"));
        assert!(rules.sanitizers.contains_key("escape_html"));

        assert_eq!(rules.sources["input"].taints, vec!["HTML", "SQL"]);

        assert_eq!(rules.sinks["render_html"].checks, vec!["HTML"]);

        assert_eq!(rules.sanitizers["escape_html"].removes, vec!["HTML"]);
    }

    #[test]
    fn rejects_unknown_security_rule() {
        let ast = Ast {
            items: vec![Item::Decl(Decl::Source {
                name: "unknown_input".to_string(),
                param: "value".to_string(),
                taints: vec![],
            })],
        };

        let rules = SecurityRules::from_ast(&ast);

        assert!(rules.validate(&ast).is_err());
    }

    #[test]
    fn rejects_wrong_rule_role() {
        let ast = Ast {
            items: vec![Item::Decl(Decl::Sink {
                name: "input".to_string(),
                param: "value".to_string(),
                checks: vec![],
            })],
        };

        let rules = SecurityRules::from_ast(&ast);

        assert!(rules.validate(&ast).is_err());
    }

    #[test]
    fn rejects_duplicate_security_rules() {
        let ast = Ast {
            items: vec![
                Item::Decl(Decl::Source {
                    name: "input".to_string(),
                    param: "value".to_string(),
                    taints: vec![],
                }),
                Item::Decl(Decl::Source {
                    name: "input".to_string(),
                    param: "other".to_string(),
                    taints: vec![],
                }),
            ],
        };

        let rules = SecurityRules::from_ast(&ast);

        assert!(rules.validate(&ast).is_err());
    }
}
