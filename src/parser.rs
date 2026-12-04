use std::fmt;

use crate::ast::*;
use crate::lexer::{Prog, Spanned, Token};

#[derive(Debug, Clone, PartialEq)]
pub struct ParseError {
    pub msg: String,
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "parse error at {}:{}: {}", self.line, self.col, self.msg)
    }
}

impl std::error::Error for ParseError {}

type ParseResult<T> = Result<T, ParseError>;

pub struct Parser<'a> {
    tokens: &'a [Spanned],
    pos: usize,
}

impl<'a> Parser<'a> {
    pub fn new(prog: &'a Prog) -> Self {
        Parser {
            tokens: &prog.tokens,
            pos: 0,
        }
    }

    // Parse a program
    pub fn parse(&mut self) -> ParseResult<Ast> {
        let mut items = Vec::new();
        while *self.peek() != Token::Eof {
            let item = match self.peek() {
                Token::Page => Item::Page(self.page()?),
                _ => Item::Decl(self.decl()?),
            };
            items.push(item);
        }
        Ok(Ast { items })
    }

    // Helpers

    fn cur(&self) -> &Spanned {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek(&self) -> &Token {
        &self.cur().tok
    }

    fn peek_at(&self, n: usize) -> &Token {
        // Peek forward `n` tokens, up until Eof
        &self.tokens[(self.pos + n).min(self.tokens.len() - 1)].tok
    }

    fn advance(&mut self) -> Token {
        // Return current token and move token pointer forward
        let t = self.cur().tok.clone();
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn error<T>(&self, msg: impl Into<String>) -> ParseResult<T> {
        let s = self.cur();
        Err(ParseError {
            msg: msg.into(),
            line: s.line,
            col: s.col,
        })
    }

    fn expect(&mut self, want: Token) -> ParseResult<()> {
        if *self.peek() == want {
            self.advance();
            Ok(())
        } else {
            self.error(format!("expected {want}, found {}", self.peek()))
        }
    }

    fn ident(&mut self) -> ParseResult<String> {
        match self.peek().clone() {
            Token::Ident(s) => {
                self.advance();
                Ok(s)
            }
            other => self.error(format!("expected identifier, found {other}")),
        }
    }

    fn literal(&mut self) -> ParseResult<Literal> {
        let lit = match self.peek() {
            Token::Int(n) => Literal::Int(*n),
            Token::Str(s) => Literal::Str(s.clone()),
            Token::Bool(b) => Literal::Bool(*b),
            other => return self.error(format!("expected literal, found {other}")),
        };
        self.advance();
        Ok(lit)
    }

    fn ids(&mut self) -> ParseResult<Vec<String>> {
        let mut v = vec![self.ident()?];
        while *self.peek() == Token::Comma {
            self.advance();
            v.push(self.ident()?);
        }
        Ok(v)
    }

    fn decl(&mut self) -> ParseResult<Decl> {
        let d = match self.advance() {
            Token::Kind => Decl::Kind(self.ident()?),
            Token::Store => {
                let name = self.ident()?;
                self.expect(Token::Assign)?;
                Decl::Store(name, self.literal()?)
            }
            kw @ (Token::Source | Token::Sink | Token::Sanitizer) => {
                let name = self.ident()?;
                self.expect(Token::LParen)?;
                let param = self.ident()?;
                self.expect(Token::RParen)?;
                match kw {
                    Token::Source => {
                        self.expect(Token::Taints)?;
                        Decl::Source {
                            name,
                            param,
                            taints: self.ids()?,
                        }
                    }
                    Token::Sink => {
                        self.expect(Token::Checks)?;
                        Decl::Sink {
                            name,
                            param,
                            checks: self.ids()?,
                        }
                    }
                    _ => {
                        self.expect(Token::Removes)?;
                        Decl::Sanitizer {
                            name,
                            param,
                            removes: self.ids()?,
                        }
                    }
                }
            }
            other => {
                self.pos -= 1;
                return self.error(format!("expected declaration or `page`, found {other}"));
            }
        };
        self.expect(Token::Semi)?;
        Ok(d)
    }

    fn page(&mut self) -> ParseResult<Page> {
        self.expect(Token::Page)?;
        let name = self.ident()?;
        let body = self.block()?;
        Ok(Page { name, body })
    }

    fn block(&mut self) -> ParseResult<Vec<Stmt>> {
        self.expect(Token::LBrace)?;
        let mut stmts = Vec::new();
        while !matches!(self.peek(), Token::RBrace | Token::Eof) {
            stmts.push(self.stmt()?);
        }
        self.expect(Token::RBrace)?;
        Ok(stmts)
    }

    fn stmt(&mut self) -> ParseResult<Stmt> {
        let line = self.cur().line;
        let stmt = match self.peek() {
            Token::Print => {
                self.advance();
                self.expect(Token::LParen)?;
                let e = self.expr()?;
                self.expect(Token::RParen)?;
                self.expect(Token::Semi)?;
                Ok(Stmt::Print(e))
            }
            Token::If => {
                self.advance();
                self.expect(Token::LParen)?;
                let cond = self.expr()?;
                self.expect(Token::RParen)?;
                let then_branch = self.block()?;
                let else_branch = if *self.peek() == Token::Else {
                    self.advance();
                    Some(self.block()?)
                } else {
                    None
                };
                Ok(Stmt::If {
                    cond,
                    then_branch,
                    else_branch,
                })
            }
            Token::While => {
                self.advance();
                self.expect(Token::LParen)?;
                let cond = self.expr()?;
                self.expect(Token::RParen)?;
                let body = self.block()?;
                Ok(Stmt::While { cond, body })
            }
            // ID = <Expr>;
            Token::Ident(_) if *self.peek_at(1) == Token::Assign => {
                let name = self.ident()?;
                self.advance(); // `=`
                let e = self.expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::Assign(name, e))
            }
            _ => {
                let e = self.expr()?;
                self.expect(Token::Semi)?;
                Ok(Stmt::Expr(e))
            }
        }?;
        Ok(Stmt::Located {
            line,
            stmt: Box::new(stmt),
        })
    }

    // Left-recursive: all ops are left-associative with equal precedence
    fn expr(&mut self) -> ParseResult<Expr> {
        let mut lhs = self.term()?;
        loop {
            let op = match self.peek() {
                Token::Plus => Op::Add,
                Token::Eq => Op::Eq,
                Token::Lt => Op::Lt,
                _ => return Ok(lhs),
            };
            self.advance();
            let rhs = self.term()?;
            lhs = Expr::BinOp(Box::new(lhs), op, Box::new(rhs));
        }
    }

    fn term(&mut self) -> ParseResult<Expr> {
        match self.peek().clone() {
            Token::Int(_) | Token::Str(_) | Token::Bool(_) => Ok(Expr::Lit(self.literal()?)),
            Token::Ident(name) => {
                self.advance();
                if *self.peek() == Token::LParen {
                    self.advance();
                    let arg = self.expr()?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::Call(name, Box::new(arg)))
                } else {
                    Ok(Expr::Var(name))
                }
            }
            Token::LParen => {
                self.advance();
                let e = self.expr()?;
                self.expect(Token::RParen)?;
                Ok(e)
            }
            other => self.error(format!("expected expression, found {other}")),
        }
    }
}

#[allow(dead_code)]
pub fn parse_program(src: &str) -> Result<Ast, Box<dyn std::error::Error>> {
    // Parse source file into AST
    let prog = Prog::from_text(src)?;
    Ok(Parser::new(&prog).parse()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare(stmt: &Stmt) -> &Stmt {
        match stmt {
            Stmt::Located { stmt, .. } => stmt,
            _ => stmt,
        }
    }

    fn strip(stmt: Stmt) -> Stmt {
        match stmt {
            Stmt::Located { stmt, .. } => strip(*stmt),
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => Stmt::If {
                cond,
                then_branch: then_branch.into_iter().map(strip).collect(),
                else_branch: else_branch.map(|body| body.into_iter().map(strip).collect()),
            },
            Stmt::While { cond, body } => Stmt::While {
                cond,
                body: body.into_iter().map(strip).collect(),
            },
            other => other,
        }
    }

    fn parse(src: &str) -> Ast {
        parse_program(src).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn decls() {
        let ast = parse(
            r#"
            kind XSS;
            kind SQLi;
            store greeting = "hi";
            store limit = 10;
            source getParam(p) taints XSS, SQLi;
            sink render(h) checks XSS;
            sanitizer escape(s) removes XSS;
            "#,
        );
        assert_eq!(
            ast.items,
            vec![
                Item::Decl(Decl::Kind("XSS".into())),
                Item::Decl(Decl::Kind("SQLi".into())),
                Item::Decl(Decl::Store("greeting".into(), Literal::Str("hi".into()))),
                Item::Decl(Decl::Store("limit".into(), Literal::Int(10))),
                Item::Decl(Decl::Source {
                    name: "getParam".into(),
                    param: "p".into(),
                    taints: vec!["XSS".into(), "SQLi".into()],
                }),
                Item::Decl(Decl::Sink {
                    name: "render".into(),
                    param: "h".into(),
                    checks: vec!["XSS".into()],
                }),
                Item::Decl(Decl::Sanitizer {
                    name: "escape".into(),
                    param: "s".into(),
                    removes: vec!["XSS".into()],
                }),
            ]
        );
    }

    #[test]
    fn page_statements() {
        let ast = parse(
            r#"
            page home {
                x = getParam("q");
                print(x);
                render(escape(x));
                if (x == "") { print("empty"); } else { print(x + "!"); }
                while (i < 3) { i = i + 1; }
            }
            "#,
        );
        let Item::Page(p) = &ast.items[0] else {
            panic!()
        };
        assert_eq!(p.name, "home");
        assert_eq!(p.body.len(), 5);
        assert!(matches!(bare(&p.body[0]), Stmt::Assign(n, Expr::Call(..)) if n == "x"));
        assert!(matches!(bare(&p.body[1]), Stmt::Print(Expr::Var(_))));
        assert!(matches!(bare(&p.body[2]), Stmt::Expr(Expr::Call(..))));
        assert!(matches!(
            bare(&p.body[3]),
            Stmt::If {
                else_branch: Some(_),
                ..
            }
        ));
        assert!(matches!(bare(&p.body[4]), Stmt::While { .. }));
    }

    #[test]
    fn left_assoc() {
        let ast = parse("page p { a + b == c; }");
        let Item::Page(p) = &ast.items[0] else {
            panic!()
        };
        let v = |s: &str| Box::new(Expr::Var(s.into()));
        assert_eq!(
            bare(&p.body[0]),
            &Stmt::Expr(Expr::BinOp(
                Box::new(Expr::BinOp(v("a"), Op::Add, v("b"))),
                Op::Eq,
                v("c"),
            ))
        );
    }

    #[test]
    fn parens_and_comments() {
        let ast = parse("// comment\npage p { y = a + (b < c); // trailing\n }");
        let Item::Page(p) = &ast.items[0] else {
            panic!()
        };
        assert!(matches!(
            bare(&p.body[0]),
            Stmt::Assign(_, Expr::BinOp(_, Op::Add, rhs)) if matches!(**rhs, Expr::BinOp(_, Op::Lt, _))
        ));
    }

    #[test]
    fn proposal_program() {
        let ast = parse(include_str!("../tests/proposal_program.txt"));
        let expected_ast = Ast {
            items: vec![
                Item::Decl(Decl::Kind("sql".into())),
                Item::Decl(Decl::Kind("html".into())),
                Item::Decl(Decl::Source {
                    name: "input".into(),
                    param: "field".into(),
                    taints: vec!["sql".into(), "html".into()],
                }),
                Item::Decl(Decl::Sink {
                    name: "execute_sql".into(),
                    param: "query".into(),
                    checks: vec!["sql".into()],
                }),
                Item::Decl(Decl::Sink {
                    name: "render_html".into(),
                    param: "text".into(),
                    checks: vec!["html".into()],
                }),
                Item::Decl(Decl::Sanitizer {
                    name: "sanitize_sql".into(),
                    param: "text".into(),
                    removes: vec!["sql".into()],
                }),
                Item::Page(Page {
                    name: "search".into(),
                    body: vec![
                        Stmt::Assign(
                            "name".into(),
                            Expr::Call(
                                "input".into(),
                                Box::new(Expr::Lit(Literal::Str("name".into()))),
                            ),
                        ),
                        Stmt::Assign(
                            "safe_name".into(),
                            Expr::Call("sanitize_sql".into(), Box::new(Expr::Var("name".into()))),
                        ),
                        Stmt::Assign(
                            "query".into(),
                            Expr::Lit(Literal::Str("SELECT * FROM users WHERE name='".into())),
                        ),
                        Stmt::Expr(Expr::Call(
                            "execute_sql".into(),
                            Box::new(Expr::BinOp(
                                Box::new(Expr::BinOp(
                                    Box::new(Expr::Var("query".into())),
                                    Op::Add,
                                    Box::new(Expr::Var("safe_name".into())),
                                )),
                                Op::Add,
                                Box::new(Expr::Lit(Literal::Str("'".into()))),
                            )),
                        )),
                        Stmt::Expr(Expr::Call(
                            "render_html".into(),
                            Box::new(Expr::BinOp(
                                Box::new(Expr::BinOp(
                                    Box::new(Expr::Lit(Literal::Str("<p>".into()))),
                                    Op::Add,
                                    Box::new(Expr::Var("name".into())),
                                )),
                                Op::Add,
                                Box::new(Expr::Lit(Literal::Str("</p>".into()))),
                            )),
                        )),
                    ],
                }),
            ],
        };
        let Item::Page(page) = &ast.items[6] else {
            panic!()
        };
        let lines: Vec<_> = page
            .body
            .iter()
            .map(|stmt| match stmt {
                Stmt::Located { line, .. } => *line,
                _ => panic!("missing statement line"),
            })
            .collect();
        assert_eq!(lines, [7, 8, 9, 10, 11]);
        let without_locations = Ast {
            items: ast
                .items
                .into_iter()
                .map(|item| match item {
                    Item::Page(mut page) => {
                        page.body = page.body.into_iter().map(strip).collect();
                        Item::Page(page)
                    }
                    other => other,
                })
                .collect(),
        };
        assert_eq!(without_locations, expected_ast);
    }

    #[test]
    fn errors() {
        assert!(parse_program("kind ;").is_err());
        assert!(parse_program("page p { x = ; }").is_err());
        assert!(parse_program("page p { print(x) }").is_err());
        assert!(parse_program("source f(x) checks A;").is_err());
        assert!(parse_program("store s = x;").is_err());
        assert!(parse_program("page p { \"unterminated }").is_err());
        assert!(parse_program("x = 1;").is_err()); // statements only inside pages
    }
}
