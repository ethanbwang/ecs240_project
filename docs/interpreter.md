# Interpreter

Code: [`src/interp.rs`](../src/interp.rs).

The interpreter runs a program on a sequence of requests. Every value carries
taint labels (e.g. `sql`, `html`), and the interpreter reports a violation
when a value reaches a sink that checks one of its labels.

---

## Status

| Feature | Status |
|---|---|
| Values with labels; `+`, `==`, `<` take the union of labels | done |
| Sources, sanitizers and sinks, following the declarations | done |
| `if` / `else` and `while` (only explicit flows are tracked) | done |
| `store` variables kept across requests (stored XSS) | done |
| Errors (type errors, unassigned variables, unknown pages) stop only the current request | done |
| Checking the declarations (unknown functions, wrong roles, undeclared kinds) | done |
| Reading real source code | waiting for the parser |
| Running from the command line | waiting for the command line |
| Statement line numbers in violations from parsed source | done |

---

## Usage

```rust
use ecs240_project::interp::{Interpreter, Request};

// `program` is an `ast::Ast`, normally produced by the parser.
let mut interpreter = Interpreter::new(program)?; // Err if a declaration is wrong
interpreter.run(&[
    Request::new("search", &[("name", "O'Brien")]),
    Request::new("show", &[]),
]);
for event in &interpreter.events {
    println!("{event:?}");
}
```

`interpreter.events` lists everything that happened, in order:

| Event | Meaning |
|---|---|
| `Print(text)` | output of `print(e);` |
| `Sql(query)` | a simulated database query (`execute_sql`) |
| `Html(text)` | a simulated HTML response (`render_html`) |
| `Violation { page, sink, kinds, line }` | a sink got a value that still has the labels `kinds`; `line` is the statement line when parsed from source |
| `Error { page, message }` | the request stopped because of an error |

Store variables live in the `Interpreter`, so they keep their values across
requests and across calls to `run`.

---

## Demo

```bash
cargo run --example interp_demo
```

[`examples/interp_demo.rs`](../examples/interp_demo.rs) builds the `search`
page from the proposal, plus a `post` page that saves a comment in a store and
a `show` page that displays it. It runs the requests `search name=O'Brien`,
`post text=<b>hi</b>` and `show`. Output:

```
Sql("SELECT * FROM users WHERE name='O''Brien'")
Html("<p>O'Brien</p>")
Violation { page: "search", sink: "render_html", kinds: ["html"], line: None }
Html("<b>hi</b>")
Violation { page: "show", sink: "render_html", kinds: ["html"], line: None }
```

The query is safe, since `sanitize_sql` really escapes the quote and removes
the `sql` label. The response in `search` is a reflected XSS, and the
response in `show` is a stored XSS: the input was saved by an earlier request.

---

## Built-in functions

The declarations say how labels change; these built-in functions do the real
work. A declared source, sink or sanitizer must be one of them, with the same
role.

| Function | Role | What it does |
|---|---|---|
| `input(field)` | source | the request parameter `field` (empty string if missing) |
| `sanitize_sql(s)` | sanitizer | doubles every `'` |
| `escape_html(s)` | sanitizer | escapes `& < > " '` |
| `execute_sql(q)` | sink | records the query |
| `render_html(h)` | sink | records the response |

A built-in function that is not declared does not change or check labels.

---

## Rules

- Literals have no labels. Assignment copies labels. `+` is string
  concatenation or integer addition; mixing types is a type error.
- A source adds its declared labels. A sanitizer transforms the string and
  removes its declared labels. A sink records the operation and reports a
  violation for the labels it checks.
- Locals are fresh for each request; `store` variables are kept.
- A tainted `if` or `while` condition does not taint the values assigned
  inside it.

---

## Tests

`cargo test` runs 12 tests in `src/interp.rs`. They cover the proposal's
`search` page and its protected version, stored XSS (and the cases where the
store is read before the post or overwritten with a clean value), branches,
loops, missing parameters, errors, and bad declarations.
