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
pub enum Expr {
    Lit(Literal),
    Var(String),
    Call(String, Box<Expr>),
    BinOp(Box<Expr>, Op, Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    /// Source line for a parsed statement; hand-built ASTs may omit it.
    Located {
        line: usize,
        stmt: Box<Stmt>,
    },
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

#[derive(Debug, Clone, PartialEq)]
pub enum Decl {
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

// <Page> ::= page ID {<Stmt>*}
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub name: String,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Decl(Decl),
    Page(Page),
}

// <Program> ::= (<Decl> | <Page>)*
#[derive(Debug, Clone, PartialEq)]
pub struct Ast {
    pub items: Vec<Item>,
}
