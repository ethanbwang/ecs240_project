use std::fmt;

/// Where a node starts in the source code (1-based line and column).
///
/// The parser sets this to the position of the node's first token.
/// ASTs built by hand can use `Pos::default()` (0:0), which means "unknown".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

impl Pos {
    pub fn new(line: usize, col: usize) -> Self {
        Pos { line, col }
    }

    /// The line number, or `None` for a hand-built node without a position.
    pub fn known_line(self) -> Option<usize> {
        (self.line > 0).then_some(self.line)
    }
}

impl fmt::Display for Pos {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.col)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Int(i64),
    Str(String),
    Bool(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Eq,
    Lt,
}

// <Term> and <Expr>
#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    Lit(Literal),
    Var(String),
    Call(String, Box<Expr>),
    BinOp(Box<Expr>, Op, Box<Expr>),
}

impl Expr {
    pub fn new(kind: ExprKind, pos: Pos) -> Self {
        Expr { kind, pos }
    }
}

/// Builds an expression without a source position.
impl From<ExprKind> for Expr {
    fn from(kind: ExprKind) -> Self {
        Expr::new(kind, Pos::default())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stmt {
    pub kind: StmtKind,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StmtKind {
    // ID = <Expr>;
    Assign(String, Expr),
    Print(Expr),
    Expr(Expr),
    If {
        cond: Expr,
        then_branch: Vec<Stmt>,
        else_branch: Option<Vec<Stmt>>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
}

impl Stmt {
    pub fn new(kind: StmtKind, pos: Pos) -> Self {
        Stmt { kind, pos }
    }
}

/// Builds a statement without a source position.
impl From<StmtKind> for Stmt {
    fn from(kind: StmtKind) -> Self {
        Stmt::new(kind, Pos::default())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decl {
    pub kind: DeclKind,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq)]
pub enum DeclKind {
    Kind(String),
    Store(String, Literal),
    // source ID(ID) taints <Ids>;
    Source {
        name: String,
        param: String,
        taints: Vec<String>,
    },
    // sink ID(ID) checks <Ids>;
    Sink {
        name: String,
        param: String,
        checks: Vec<String>,
    },
    // sanitizer ID(ID) removes <Ids>;
    Sanitizer {
        name: String,
        param: String,
        removes: Vec<String>,
    },
}

impl Decl {
    pub fn new(kind: DeclKind, pos: Pos) -> Self {
        Decl { kind, pos }
    }
}

/// Builds a declaration without a source position.
impl From<DeclKind> for Decl {
    fn from(kind: DeclKind) -> Self {
        Decl::new(kind, Pos::default())
    }
}

// <Page> ::= page ID {<Stmt>*}
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub name: String,
    pub body: Vec<Stmt>,
    pub pos: Pos,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Decl(Decl),
    Page(Page),
}

impl Item {
    pub fn pos(&self) -> Pos {
        match self {
            Item::Decl(decl) => decl.pos,
            Item::Page(page) => page.pos,
        }
    }
}

// <Program> ::= (<Decl> | <Page>)*
#[derive(Debug, Clone, PartialEq)]
pub struct Ast {
    pub items: Vec<Item>,
}
