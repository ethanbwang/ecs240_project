<div align="center">

# Tracking Untrusted User Input Across Website Requests

ECS 240 Project, Fall 2026

</div>

A website may use the same submitted text in several ways: in a database
query, in an HTML response, or saved for a later request. Each use needs its
own protection, and losing track of this leads to SQL injection or cross-site
scripting (XSS). We design a small language for website request handlers, in
which the program declares where untrusted input enters (sources), which
operations need protection (sinks) and which operations provide it
(sanitizers). An interpreter runs programs on sample requests and reports
violations. A static analyzer checks possible flows within and across handlers
without running the program.

```
source code --> lexer --> parser --> AST --> interpreter --> queries, responses, violations
                                  \--> analyzer ----> possible warnings and debug PDF
```

---

## Documentation

| | |
|---|---|
| [Interpreter](docs/interpreter.md) | running programs, events, built-in functions, demo |
| [AST and parser](docs/parser.md)| parses source code into their AST representation |
| [Analyzer](src/analyzer.rs) | label propagation, sink warnings, and cross-request stores |
| [Command line](docs/cli.md) | running source files, declaration errors, and interpreter output |

---

## Status

| Part | Code | Status |
|---|---|---|
| AST | `src/ast.rs` | done |
| Lexer | `src/lexer.rs` | done |
| Parser | `src/parser.rs` | done |
| Interpreter | `src/interp.rs` | done |
| Security rules | `src/rules.rs` | shared by the interpreter and analyzer |
| Analyzer | `src/analyzer.rs` | single-handler and cross-request label analysis done; debug PDF integrated |
| Command line | `src/main.rs` | basic implementation done |

---

## Quick start

### 1. Build

```bash
git clone https://github.com/ethanbwang/ecs240_project.git
cd ecs240_project
cargo build
```

### 2. Test

```bash
cargo test
```

The analyzer tests cover protected and unsafe uses, branches, loops, and values
saved across requests. They also compare selected interpreter violations with
static warnings. The soundness argument for all valid programs belongs in the
final report; tests alone cannot establish it.

### 3. Run the proposal program

```bash
cargo run -- tests/proposal_program.txt
```

The interpreter validates the security declarations during setup. The command
line runs one request with no parameters for each declared page.

### 4. Run the interpreter demo

```bash
cargo run --example interp_demo
```

It runs the `search` page from our proposal and a stored-XSS example, and
prints the queries, responses and violations; see
[Interpreter](docs/interpreter.md#demo) for the expected output.

To see static warnings for the proposal program or the multi-page demo:

```bash
cargo run --example analyzer_demo
cargo run --example analyzer_demo -- examples/cfg_demo.txt
```

### Visualize the analysis

Install Graphviz (`dot`), then generate a PDF for a program with branches and
loops:

```bash
cargo run -- --debug-cfg examples/cfg_demo.txt
```

The command prints the PDF path under `debug/`. Rerunning it replaces that
program's PDF. The graph shows control flow, possible taint labels, statement
lines, and highlighted static warnings. See [Command line](docs/cli.md) for details.

### Before pushing

```bash
cargo clippy
cargo fmt --check
```

---

## Team

Ethan Wang, Zhijie Zheng, Wilson Schwegler, Noah Betoshana.
