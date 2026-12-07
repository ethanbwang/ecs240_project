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

    fn pos(&self) -> Pos {
        // Position of the current token
        let s = self.cur();
        Pos::new(s.line, s.col)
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
        let pos = self.pos();
        let d = match self.advance() {
            Token::Kind => DeclKind::Kind(self.ident()?),
            Token::Store => {
                let name = self.ident()?;
                self.expect(Token::Assign)?;
                DeclKind::Store(name, self.literal()?)
            }
            kw @ (Token::Source | Token::Sink | Token::Sanitizer) => {
                let name = self.ident()?;
                self.expect(Token::LParen)?;
                let param = self.ident()?;
                self.expect(Token::RParen)?;
                match kw {
                    Token::Source => {
                        self.expect(Token::Taints)?;
                        DeclKind::Source {
                            name,
                            param,
                            taints: self.ids()?,
                        }
                    }
                    Token::Sink => {
                        self.expect(Token::Checks)?;
                        DeclKind::Sink {
                            name,
                            param,
                            checks: self.ids()?,
                        }
                    }
                    _ => {
                        self.expect(Token::Removes)?;
                        DeclKind::Sanitizer {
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
        Ok(Decl::new(d, pos))
    }

    fn page(&mut self) -> ParseResult<Page> {
        let pos = self.pos();
        self.expect(Token::Page)?;
        let name = self.ident()?;
        let body = self.block()?;
        Ok(Page { name, body, pos })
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
        let pos = self.pos();
        let kind = match self.peek() {
            Token::Print => {
                self.advance();
                self.expect(Token::LParen)?;
                let e = self.expr()?;
                self.expect(Token::RParen)?;
                self.expect(Token::Semi)?;
                Ok(StmtKind::Print(e))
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
                Ok(StmtKind::If {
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
                Ok(StmtKind::While { cond, body })
            }
            // ID = <Expr>;
            Token::Ident(_) if *self.peek_at(1) == Token::Assign => {
                let name = self.ident()?;
                self.advance(); // `=`
                let e = self.expr()?;
                self.expect(Token::Semi)?;
                Ok(StmtKind::Assign(name, e))
            }
            _ => {
                let e = self.expr()?;
                self.expect(Token::Semi)?;
                Ok(StmtKind::Expr(e))
            }
        }?;
        Ok(Stmt::new(kind, pos))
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
            // A binary expression starts where its left operand starts
            let pos = lhs.pos;
            lhs = Expr::new(ExprKind::BinOp(Box::new(lhs), op, Box::new(rhs)), pos);
        }
    }

    fn term(&mut self) -> ParseResult<Expr> {
        let pos = self.pos();
        match self.peek().clone() {
            Token::Int(_) | Token::Str(_) | Token::Bool(_) => {
                Ok(Expr::new(ExprKind::Lit(self.literal()?), pos))
            }
            Token::Ident(name) => {
                self.advance();
                if *self.peek() == Token::LParen {
                    self.advance();
                    let arg = self.expr()?;
                    self.expect(Token::RParen)?;
                    Ok(Expr::new(ExprKind::Call(name, Box::new(arg)), pos))
                } else {
                    Ok(Expr::new(ExprKind::Var(name), pos))
                }
            }
            Token::LParen => {
                self.advance();
                // `(e)` starts at the `(`
                let mut e = self.expr()?;
                self.expect(Token::RParen)?;
                e.pos = pos;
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

    fn bare(stmt: &Stmt) -> &StmtKind {
        &stmt.kind
    }

    // Shorthands for position-free nodes, for comparing against parsed ASTs
    fn e(kind: ExprKind) -> Expr {
        kind.into()
    }

    fn st(kind: StmtKind) -> Stmt {
        kind.into()
    }

    fn d(kind: DeclKind) -> Item {
        Item::Decl(kind.into())
    }

    // Reset every position to `Pos::default()`
    fn strip_expr(expr: &mut Expr) {
        expr.pos = Pos::default();
        match &mut expr.kind {
            ExprKind::Call(_, arg) => strip_expr(arg),
            ExprKind::BinOp(lhs, _, rhs) => {
                strip_expr(lhs);
                strip_expr(rhs);
            }
            ExprKind::Lit(_) | ExprKind::Var(_) => {}
        }
    }

    fn strip_stmt(stmt: &mut Stmt) {
        stmt.pos = Pos::default();
        match &mut stmt.kind {
            StmtKind::Assign(_, e) | StmtKind::Print(e) | StmtKind::Expr(e) => strip_expr(e),
            StmtKind::If {
                cond,
                then_branch,
                else_branch,
            } => {
                strip_expr(cond);
                then_branch.iter_mut().for_each(strip_stmt);
                else_branch.iter_mut().flatten().for_each(strip_stmt);
            }
            StmtKind::While { cond, body } => {
                strip_expr(cond);
                body.iter_mut().for_each(strip_stmt);
            }
        }
    }

    fn strip(mut ast: Ast) -> Ast {
        for item in &mut ast.items {
            match item {
                Item::Decl(decl) => decl.pos = Pos::default(),
                Item::Page(page) => {
                    page.pos = Pos::default();
                    page.body.iter_mut().for_each(strip_stmt);
                }
            }
        }
        ast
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
            strip(ast).items,
            vec![
                d(DeclKind::Kind("XSS".into())),
                d(DeclKind::Kind("SQLi".into())),
                d(DeclKind::Store(
                    "greeting".into(),
                    Literal::Str("hi".into())
                )),
                d(DeclKind::Store("limit".into(), Literal::Int(10))),
                d(DeclKind::Source {
                    name: "getParam".into(),
                    param: "p".into(),
                    taints: vec!["XSS".into(), "SQLi".into()],
                }),
                d(DeclKind::Sink {
                    name: "render".into(),
                    param: "h".into(),
                    checks: vec!["XSS".into()],
                }),
                d(DeclKind::Sanitizer {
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
        assert!(
            matches!(bare(&p.body[0]), StmtKind::Assign(n, Expr { kind: ExprKind::Call(..), .. }) if n == "x")
        );
        assert!(matches!(
            bare(&p.body[1]),
            StmtKind::Print(Expr {
                kind: ExprKind::Var(_),
                ..
            })
        ));
        assert!(matches!(
            bare(&p.body[2]),
            StmtKind::Expr(Expr {
                kind: ExprKind::Call(..),
                ..
            })
        ));
        assert!(matches!(
            bare(&p.body[3]),
            StmtKind::If {
                else_branch: Some(_),
                ..
            }
        ));
        assert!(matches!(bare(&p.body[4]), StmtKind::While { .. }));
    }

    #[test]
    fn left_assoc() {
        let ast = parse("page p { a + b == c; }");
        let Item::Page(p) = &ast.items[0] else {
            panic!()
        };
        let v = |s: &str| Box::new(e(ExprKind::Var(s.into())));
        let mut stmt = p.body[0].clone();
        strip_stmt(&mut stmt);
        assert_eq!(
            stmt,
            st(StmtKind::Expr(e(ExprKind::BinOp(
                Box::new(e(ExprKind::BinOp(v("a"), Op::Add, v("b")))),
                Op::Eq,
                v("c"),
            ))))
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
            StmtKind::Assign(_, Expr { kind: ExprKind::BinOp(_, Op::Add, rhs), .. })
                if matches!(rhs.kind, ExprKind::BinOp(_, Op::Lt, _))
        ));
    }

    #[test]
    fn proposal_program() {
        let ast = parse(include_str!("../tests/proposal_program.txt"));
        let call = |f: &str, arg: Expr| e(ExprKind::Call(f.into(), Box::new(arg)));
        let var = |n: &str| e(ExprKind::Var(n.into()));
        let s = |t: &str| e(ExprKind::Lit(Literal::Str(t.into())));
        let add = |a: Expr, b: Expr| e(ExprKind::BinOp(Box::new(a), Op::Add, Box::new(b)));
        let expected_ast = Ast {
            items: vec![
                d(DeclKind::Kind("sql".into())),
                d(DeclKind::Kind("html".into())),
                d(DeclKind::Source {
                    name: "input".into(),
                    param: "field".into(),
                    taints: vec!["sql".into(), "html".into()],
                }),
                d(DeclKind::Sink {
                    name: "execute_sql".into(),
                    param: "query".into(),
                    checks: vec!["sql".into()],
                }),
                d(DeclKind::Sink {
                    name: "render_html".into(),
                    param: "text".into(),
                    checks: vec!["html".into()],
                }),
                d(DeclKind::Sanitizer {
                    name: "sanitize_sql".into(),
                    param: "text".into(),
                    removes: vec!["sql".into()],
                }),
                Item::Page(Page {
                    name: "search".into(),
                    pos: Pos::default(),
                    body: vec![
                        st(StmtKind::Assign("name".into(), call("input", s("name")))),
                        st(StmtKind::Assign(
                            "safe_name".into(),
                            call("sanitize_sql", var("name")),
                        )),
                        st(StmtKind::Assign(
                            "query".into(),
                            s("SELECT * FROM users WHERE name='"),
                        )),
                        st(StmtKind::Expr(call(
                            "execute_sql",
                            add(add(var("query"), var("safe_name")), s("'")),
                        ))),
                        st(StmtKind::Expr(call(
                            "render_html",
                            add(add(s("<p>"), var("name")), s("</p>")),
                        ))),
                    ],
                }),
            ],
        };
        let Item::Page(page) = &ast.items[6] else {
            panic!()
        };
        let lines: Vec<_> = page.body.iter().map(|stmt| stmt.pos.line).collect();
        assert_eq!(lines, [7, 8, 9, 10, 11]);
        assert_eq!(strip(ast), expected_ast);
    }

    #[test]
    fn node_positions() {
        // Each node records the position of its first token.
        let src = "kind html;\n  page p {\n    x = f(a + (b));\n    if (x) {\n      print(\"hi\");\n    }\n  }";
        let ast = parse(src);
        assert_eq!(ast.items[0].pos(), Pos::new(1, 1));
        let Item::Page(p) = &ast.items[1] else {
            panic!()
        };
        assert_eq!(p.pos, Pos::new(2, 3));

        // x = f(a + (b));
        let StmtKind::Assign(_, call) = &p.body[0].kind else {
            panic!()
        };
        assert_eq!(p.body[0].pos, Pos::new(3, 5));
        assert_eq!(call.pos, Pos::new(3, 9));
        let ExprKind::Call(_, arg) = &call.kind else {
            panic!()
        };
        assert_eq!(arg.pos, Pos::new(3, 11)); // `a + (b)` starts at `a`
        let ExprKind::BinOp(lhs, _, rhs) = &arg.kind else {
            panic!()
        };
        assert_eq!(lhs.pos, Pos::new(3, 11));
        assert_eq!(rhs.pos, Pos::new(3, 15)); // `(b)` starts at `(`

        // if (x) { print("hi"); }
        let StmtKind::If {
            cond, then_branch, ..
        } = &p.body[1].kind
        else {
            panic!()
        };
        assert_eq!(p.body[1].pos, Pos::new(4, 5));
        assert_eq!(cond.pos, Pos::new(4, 9));
        assert_eq!(then_branch[0].pos, Pos::new(5, 7));
        let StmtKind::Print(lit) = &then_branch[0].kind else {
            panic!()
        };
        assert_eq!(lit.pos, Pos::new(5, 13));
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
