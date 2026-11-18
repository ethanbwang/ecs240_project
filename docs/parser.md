# Parser

Code: [`src/parser.rs`](../src/parser.rs).

The parser turns a source file into its AST representation. The pipeline is as follows:
```
source code --> lexer --> parser --> AST
```

---

## Usage

```rust
use ecs240_project::parser::parse_program;

fn main() {
    let prog = r#"
        kind XSS;
        source getParam(p) taints XSS;
        sink render(h) checks XSS;
        sanitizer escape(s) removes XSS;
    "#;
    let ast = parse_program(prog)?;
    println!("{ast:#?}");
}
```
