use std::collections::{HashMap, HashSet};

use crate::ast::{Ast, DeclKind, Item};

/// What a declaration says a function is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Source,
    Sink,
    Sanitizer,
}

/// The built-in functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Builtin {
    Input,
    SanitizeSql,
    EscapeHtml,
    ExecuteSql,
    RenderHtml,
}

impl Builtin {
    pub(crate) fn from_name(name: &str) -> Option<Builtin> {
        match name {
            "input" => Some(Builtin::Input),
            "sanitize_sql" => Some(Builtin::SanitizeSql),
            "escape_html" => Some(Builtin::EscapeHtml),
            "execute_sql" => Some(Builtin::ExecuteSql),
            "render_html" => Some(Builtin::RenderHtml),
            _ => None,
        }
    }

    fn role(self) -> Role {
        match self {
            Builtin::Input => Role::Source,
            Builtin::SanitizeSql | Builtin::EscapeHtml => Role::Sanitizer,
            Builtin::ExecuteSql | Builtin::RenderHtml => Role::Sink,
        }
    }
}

/// Borrows the common fields of a security declaration.
fn rule_fields(item: &Item) -> Option<(Role, &str, &str, &[String])> {
    let Item::Decl(decl) = item else {
        return None;
    };
    match &decl.kind {
        DeclKind::Source {
            name,
            param,
            taints,
        } => Some((Role::Source, name, param, taints)),
        DeclKind::Sink {
            name,
            param,
            checks,
        } => Some((Role::Sink, name, param, checks)),
        DeclKind::Sanitizer {
            name,
            param,
            removes,
        } => Some((Role::Sanitizer, name, param, removes)),
        _ => None,
    }
}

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
    ///
    /// Use [Self::try_from_ast] to check the declarations before collecting.
    pub fn from_ast(ast: &Ast) -> Self {
        let mut rules = SecurityRules::default();

        for (role, name, param, kinds) in ast.items.iter().filter_map(rule_fields) {
            match role {
                Role::Source => {
                    rules.sources.insert(
                        name.to_string(),
                        SourceRule {
                            param: param.to_string(),
                            taints: kinds.to_vec(),
                        },
                    );
                }
                Role::Sink => {
                    rules.sinks.insert(
                        name.to_string(),
                        SinkRule {
                            param: param.to_string(),
                            checks: kinds.to_vec(),
                        },
                    );
                }
                Role::Sanitizer => {
                    rules.sanitizers.insert(
                        name.to_string(),
                        SanitizerRule {
                            param: param.to_string(),
                            removes: kinds.to_vec(),
                        },
                    );
                }
            }
        }

        rules
    }

    /// Checks and collects the program's security declarations.
    pub fn try_from_ast(ast: &Ast) -> Result<Self, String> {
        Self::validate(ast)?;
        Ok(Self::from_ast(ast))
    }

    /// Checks security declarations before collecting rules for analysis.
    pub fn validate(ast: &Ast) -> Result<(), String> {
        let mut declared_kinds = HashSet::new();
        let mut rules = HashMap::new();

        for item in &ast.items {
            if let Item::Decl(decl) = item
                && let DeclKind::Kind(name) = &decl.kind
            {
                declared_kinds.insert(name);
            }
            let Some((role, name, _, kinds)) = rule_fields(item) else {
                continue;
            };
            let builtin = Builtin::from_name(name)
                .ok_or_else(|| format!("`{name}` has no built-in implementation"))?;
            let expected_role = builtin.role();
            if role != expected_role {
                return Err(format!("`{name}` is a {expected_role:?}, not a {role:?}"));
            }
            if rules.insert(name, kinds).is_some() {
                return Err(format!("`{name}` is declared twice"));
            }
        }

        for (name, kinds) in rules {
            if let Some(kind) = kinds
                .iter()
                .filter(|kind| !declared_kinds.contains(kind))
                .min()
            {
                return Err(format!(
                    "`{name}` uses `{kind}`, which is not a declared kind"
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Ast, DeclKind, Item};

    #[test]
    fn collects_security_rules() {
        let ast = Ast {
            items: vec![
                Item::Decl(
                    DeclKind::Source {
                        name: "input".to_string(),
                        param: "value".to_string(),
                        taints: vec!["HTML".to_string(), "SQL".to_string()],
                    }
                    .into(),
                ),
                Item::Decl(
                    DeclKind::Sink {
                        name: "render_html".to_string(),
                        param: "value".to_string(),
                        checks: vec!["HTML".to_string()],
                    }
                    .into(),
                ),
                Item::Decl(
                    DeclKind::Sanitizer {
                        name: "escape_html".to_string(),
                        param: "value".to_string(),
                        removes: vec!["HTML".to_string()],
                    }
                    .into(),
                ),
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
            items: vec![Item::Decl(
                DeclKind::Source {
                    name: "unknown_input".to_string(),
                    param: "value".to_string(),
                    taints: vec![],
                }
                .into(),
            )],
        };

        assert!(SecurityRules::validate(&ast).is_err());
    }

    #[test]
    fn rejects_wrong_rule_role() {
        let ast = Ast {
            items: vec![Item::Decl(
                DeclKind::Sink {
                    name: "input".to_string(),
                    param: "value".to_string(),
                    checks: vec![],
                }
                .into(),
            )],
        };

        assert!(SecurityRules::validate(&ast).is_err());
    }

    #[test]
    fn rejects_duplicate_security_rules() {
        let ast = Ast {
            items: vec![
                Item::Decl(
                    DeclKind::Source {
                        name: "input".to_string(),
                        param: "value".to_string(),
                        taints: vec![],
                    }
                    .into(),
                ),
                Item::Decl(
                    DeclKind::Source {
                        name: "input".to_string(),
                        param: "other".to_string(),
                        taints: vec![],
                    }
                    .into(),
                ),
            ],
        };

        assert!(SecurityRules::validate(&ast).is_err());
    }

    #[test]
    fn checks_rule_roles_before_duplicates_and_kinds() {
        let mut ast = Ast {
            items: vec![
                Item::Decl(
                    DeclKind::Source {
                        name: "input".to_string(),
                        param: "value".to_string(),
                        taints: vec!["sql".to_string(), "html".to_string()],
                    }
                    .into(),
                ),
                Item::Decl(
                    DeclKind::Sink {
                        name: "input".to_string(),
                        param: "value".to_string(),
                        checks: vec![],
                    }
                    .into(),
                ),
            ],
        };

        assert_eq!(
            SecurityRules::try_from_ast(&ast).unwrap_err(),
            "`input` is a Source, not a Sink"
        );
        ast.items.pop();
        assert_eq!(
            SecurityRules::try_from_ast(&ast).unwrap_err(),
            "`input` uses `html`, which is not a declared kind"
        );
        ast.items
            .push(Item::Decl(DeclKind::Kind("html".to_string()).into()));
        ast.items
            .push(Item::Decl(DeclKind::Kind("sql".to_string()).into()));
        let rules = SecurityRules::try_from_ast(&ast).unwrap();
        assert_eq!(rules.sources["input"].taints, ["sql", "html"]);
    }
}
