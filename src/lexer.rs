use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    // Keywords
    Kind,
    Store,
    Source,
    Sink,
    Sanitizer,
    Taints,
    Checks,
    Removes,
    Page,
    Print,
    If,
    Else,
    While,
    //
    // Atoms
    Ident(String), // ID
    Int(i64),
    Str(String),
    Bool(bool),
    //
    // Operators
    Assign, // =
    Eq,     // ==
    Plus,   // +
    Lt,     // <
    //
    // Punctuation
    Semi,   // ;
    Comma,  // ,
    LParen, // (
    RParen, // )
    LBrace, // {
    RBrace, // }
    Eof,    // End of file
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Token::Ident(s) => write!(f, "identifier `{s}`"),
            Token::Int(n) => write!(f, "integer `{n}`"),
            Token::Str(s) => write!(f, "string \"{s}\""),
            Token::Bool(b) => write!(f, "`{b}`"),
            Token::Eof => write!(f, "Eof"),
            other => {
                let s = match other {
                    Token::Kind => "kind",
                    Token::Store => "store",
                    Token::Source => "source",
                    Token::Sink => "sink",
                    Token::Sanitizer => "sanitizer",
                    Token::Taints => "taints",
                    Token::Checks => "checks",
                    Token::Removes => "removes",
                    Token::Page => "page",
                    Token::Print => "print",
                    Token::If => "if",
                    Token::Else => "else",
                    Token::While => "while",
                    Token::Assign => "=",
                    Token::Eq => "==",
                    Token::Plus => "+",
                    Token::Lt => "<",
                    Token::Semi => ";",
                    Token::Comma => ",",
                    Token::LParen => "(",
                    Token::RParen => ")",
                    Token::LBrace => "{",
                    Token::RBrace => "}",
                    _ => unreachable!(),
                };
                write!(f, "`{s}`")
            }
        }
    }
}

// Token + source code starting position (1-based line/column)
#[derive(Debug, Clone, PartialEq)]
pub struct Spanned {
    pub tok: Token,
    pub line: usize,
    pub col: usize,
}

// Lexed program
// Token stream terminated by `Token::Eof`
#[derive(Debug, Clone, PartialEq)]
pub struct Prog {
    pub tokens: Vec<Spanned>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LexError {
    pub msg: String,
    pub line: usize,
    pub col: usize,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lex error at {}:{}: {}", self.line, self.col, self.msg)
    }
}

impl std::error::Error for LexError {}

impl Prog {
    // Convert plain program text into a `Prog`
    pub fn from_text(src: &str) -> Result<Prog, LexError> {
        Lexer::new(src).run()
    }
}

struct Lexer<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer {
            chars: src.chars().peekable(),
            line: 1,
            col: 1,
        }
    }

    fn bump(&mut self) -> Option<char> {
        // Consumes and returns next char (if it exists)
        let c = self.chars.next()?;
        if c == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(c)
    }

    fn err(&self, line: usize, col: usize, msg: impl Into<String>) -> LexError {
        LexError {
            msg: msg.into(),
            line,
            col,
        }
    }

    fn run(mut self) -> Result<Prog, LexError> {
        let mut tokens = Vec::new();
        loop {
            // Skip whitespace and `//` line comments
            while let Some(&c) = self.chars.peek() {
                if c.is_whitespace() {
                    self.bump();
                } else if c == '/' {
                    let mut look = self.chars.clone();
                    look.next();
                    if look.peek() == Some(&'/') {
                        // Line is a comment
                        while let Some(c) = self.bump() {
                            if c == '\n' {
                                break;
                            }
                        }
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }

            let line = self.line;
            let col = self.col;
            let Some(c) = self.bump() else {
                // self.bump() returned None, Eof
                tokens.push(Spanned {
                    tok: Token::Eof,
                    line,
                    col,
                });
                return Ok(Prog { tokens });
            };

            let tok = match c {
                ';' => Token::Semi,
                ',' => Token::Comma,
                '(' => Token::LParen,
                ')' => Token::RParen,
                '{' => Token::LBrace,
                '}' => Token::RBrace,
                '+' => Token::Plus,
                '<' => Token::Lt,
                '=' => {
                    if self.chars.peek() == Some(&'=') {
                        // Equality check
                        self.bump();
                        Token::Eq
                    } else {
                        // Assignment
                        Token::Assign
                    }
                }
                '"' => {
                    // Everything until next `"` is in the string
                    let mut s = String::new();
                    loop {
                        match self.bump() {
                            None => return Err(self.err(line, col, "unterminated string literal")),
                            Some('"') => break,
                            Some('\\') => match self.bump() {
                                // Escape sequence
                                Some('n') => s.push('\n'),
                                Some('t') => s.push('\t'),
                                Some('"') => s.push('"'),
                                Some('\\') => s.push('\\'),
                                Some(o) => {
                                    return Err(self.err(
                                        line,
                                        col,
                                        format!("unknown escape `\\{o}`"),
                                    ));
                                }
                                None => {
                                    return Err(self.err(line, col, "unterminated string literal"));
                                }
                            },
                            Some(o) => s.push(o),
                        }
                    }
                    Token::Str(s)
                }
                c if c.is_ascii_digit() => {
                    // Integer
                    let mut s = String::from(c);
                    while let Some(&d) = self.chars.peek() {
                        if d.is_ascii_digit() {
                            s.push(d);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    let n = s
                        .parse::<i64>()
                        .map_err(|_| self.err(line, col, format!("integer `{s}` out of range")))?;
                    Token::Int(n)
                }
                c if c.is_alphabetic() || c == '_' => {
                    // Keyword or ID
                    let mut s = String::from(c);
                    while let Some(&d) = self.chars.peek() {
                        if d.is_alphanumeric() || d == '_' {
                            s.push(d);
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    match s.as_str() {
                        "kind" => Token::Kind,
                        "store" => Token::Store,
                        "source" => Token::Source,
                        "sink" => Token::Sink,
                        "sanitizer" => Token::Sanitizer,
                        "taints" => Token::Taints,
                        "checks" => Token::Checks,
                        "removes" => Token::Removes,
                        "page" => Token::Page,
                        "print" => Token::Print,
                        "if" => Token::If,
                        "else" => Token::Else,
                        "while" => Token::While,
                        "true" => Token::Bool(true),
                        "false" => Token::Bool(false),
                        _ => Token::Ident(s),
                    }
                }
                other => {
                    return Err(self.err(line, col, format!("unexpected character `{other}`")));
                }
            };
            tokens.push(Spanned { tok, line, col });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(src: &str) -> Vec<Token> {
        // Helper function to return lex results for comparison
        Prog::from_text(src)
            .unwrap()
            .tokens
            .into_iter()
            .map(|s| s.tok)
            .collect()
    }

    #[test]
    fn keywords_idents_and_literals() {
        assert_eq!(
            toks("kind foo 42 true false \"hi\""),
            vec![
                Token::Kind,
                Token::Ident("foo".into()),
                Token::Int(42),
                Token::Bool(true),
                Token::Bool(false),
                Token::Str("hi".into()),
                Token::Eof,
            ]
        );
    }

    #[test]
    fn operators_and_punctuation() {
        assert_eq!(
            toks("= == + < ; , ( ) { }"),
            vec![
                Token::Assign,
                Token::Eq,
                Token::Plus,
                Token::Lt,
                Token::Semi,
                Token::Comma,
                Token::LParen,
                Token::RParen,
                Token::LBrace,
                Token::RBrace,
                Token::Eof,
            ]
        );
    }

    #[test]
    fn comments_skipped_and_positions_tracked() {
        let prog = Prog::from_text("// comment\n  page x").unwrap();
        let t = &prog.tokens;
        assert_eq!((t[0].tok.clone(), t[0].line, t[0].col), (Token::Page, 2, 3));
        assert_eq!((t[1].line, t[1].col), (2, 8));
    }

    #[test]
    fn string_escapes() {
        assert_eq!(
            toks(r#""a\n\t\"\\b""#),
            vec![Token::Str("a\n\t\"\\b".into()), Token::Eof]
        );
    }

    #[test]
    fn errors() {
        let e = Prog::from_text("\"abc").unwrap_err();
        assert_eq!((e.line, e.col), (1, 1));
        assert!(e.msg.contains("unterminated"));
        assert!(Prog::from_text("a @").is_err());
        assert!(Prog::from_text("\"\\q\"").is_err());
        assert!(Prog::from_text("99999999999999999999").is_err());
    }

    #[test]
    fn proposal_program() {
        let src = include_str!("../tests/proposal_program.txt");
        let tokens = toks(src);
        let expected = vec![
            Token::Kind,
            Token::Ident("sql".into()),
            Token::Semi,
            Token::Kind,
            Token::Ident("html".into()),
            Token::Semi,
            Token::Source,
            Token::Ident("input".into()),
            Token::LParen,
            Token::Ident("field".into()),
            Token::RParen,
            Token::Taints,
            Token::Ident("sql".into()),
            Token::Comma,
            Token::Ident("html".into()),
            Token::Semi,
            Token::Sink,
            Token::Ident("execute_sql".into()),
            Token::LParen,
            Token::Ident("query".into()),
            Token::RParen,
            Token::Checks,
            Token::Ident("sql".into()),
            Token::Semi,
            Token::Sink,
            Token::Ident("render_html".into()),
            Token::LParen,
            Token::Ident("text".into()),
            Token::RParen,
            Token::Checks,
            Token::Ident("html".into()),
            Token::Semi,
            Token::Sanitizer,
            Token::Ident("sanitize_sql".into()),
            Token::LParen,
            Token::Ident("text".into()),
            Token::RParen,
            Token::Removes,
            Token::Ident("sql".into()),
            Token::Semi,
            Token::Page,
            Token::Ident("search".into()),
            Token::LBrace,
            Token::Ident("name".into()),
            Token::Assign,
            Token::Ident("input".into()),
            Token::LParen,
            Token::Str("name".into()),
            Token::RParen,
            Token::Semi,
            Token::Ident("safe_name".into()),
            Token::Assign,
            Token::Ident("sanitize_sql".into()),
            Token::LParen,
            Token::Ident("name".into()),
            Token::RParen,
            Token::Semi,
            Token::Ident("query".into()),
            Token::Assign,
            Token::Str("SELECT * FROM users WHERE name='".into()),
            Token::Semi,
            Token::Ident("execute_sql".into()),
            Token::LParen,
            Token::Ident("query".into()),
            Token::Plus,
            Token::Ident("safe_name".into()),
            Token::Plus,
            Token::Str("'".into()),
            Token::RParen,
            Token::Semi,
            Token::Ident("render_html".into()),
            Token::LParen,
            Token::Str("<p>".into()),
            Token::Plus,
            Token::Ident("name".into()),
            Token::Plus,
            Token::Str("</p>".into()),
            Token::RParen,
            Token::Semi,
            Token::RBrace,
            Token::Eof,
        ];
        assert_eq!(tokens, expected);
    }
}
