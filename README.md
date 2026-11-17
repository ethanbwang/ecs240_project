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
violations, and a static analyzer checks all possible flows without running
the program.

```
source code --parser--> AST --+--> interpreter --> queries, responses, violations
                              |
                              +--> analyzer -----> warnings
```

---

## Documentation

| | |
|---|---|
| [Interpreter](docs/interpreter.md) | running programs, events, built-in functions, demo |
| AST and parser | *to be added by Ethan* |
| Analyzer | *to be added by Wilson* |
| Command line | *to be added by Noah* |

---

## Status

| Part | Code | Owner | Status |
|---|---|---|---|
| AST | `src/ast.rs` | Ethan | done |
| Parser | | Ethan | not in the repo yet |
| Interpreter | `src/interp.rs` | Zhijie | done |
| Analyzer | | Wilson | not in the repo yet |
| Command line | `src/main.rs` | Noah | not in the repo yet |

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

### 3. Run the interpreter demo

```bash
cargo run --example interp_demo
```

It runs the `search` page from our proposal and a stored-XSS example, and
prints the queries, responses and violations; see
[Interpreter](docs/interpreter.md#demo) for the expected output.

### Before pushing

```bash
cargo clippy
cargo fmt --check
```

---

## Team

Ethan Wang, Zhijie Zheng, Wilson Schwegler, Noah Betoshana.
