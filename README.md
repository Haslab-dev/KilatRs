# ⚡ KilatRS

A lightweight, high-performance Rust web framework inspired by **KilatJS**, built on `hyper` 1.x + `tokio`.

- **O(1) per-method static route map** + **per-method segment trie** for dynamic `:param` and `[param]` routes
- **Zero-alloc query parameter lookup**
- **Async middleware pipeline** (`use_middleware(...)`, built-in `cors()` and `logger()`)
- **HTML-first & JSON helpers** (`c.html`, `c.json`, `c.text`, `c.json_body`)

## Quick Start

```rust
use http::StatusCode;
use kilatrs::{Ctx, Kilat};

#[tokio::main]
async fn main() {
    let app = Kilat::new()
        .get("/", |c: Ctx| async move { c.text(StatusCode::OK, "Hi") });
    app.listen("127.0.0.1:3000").await.unwrap();
}
```

## Run Tests

```bash
cargo test
```

## Run Benchmarks (KilatRS vs Axum vs Actix Web)

```bash
cd benchmarks
./run_bench.sh
```
