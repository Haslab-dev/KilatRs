use http::StatusCode;
use kilatrs::{cors, logger, Ctx, Kilat};
use serde_json::json;

#[tokio::main]
async fn main() {
    let app = Kilat::new()
        .use_middleware(logger())
        .use_middleware(cors())
        .get("/", |c: Ctx| async move {
            c.html(
                StatusCode::OK,
                r#"<!doctype html>
<html>
  <head><title>KilatRS</title></head>
  <body>
    <h1>⚡ KilatRS</h1>
    <p>HTML-first &amp; high-speed web framework for Rust, inspired by KilatJS.</p>
  </body>
</html>"#,
            )
        })
        .get("/api/health", |c: Ctx| async move {
            c.json(StatusCode::OK, &json!({"status": "ok"}))
        })
        .get("/users/:id", |c: Ctx| async move {
            let id = c.param("id").unwrap_or("");
            let name = c.query("name").unwrap_or("");
            c.json(StatusCode::OK, &json!({"id": id, "name": name}))
        });

    if let Err(e) = app.listen("127.0.0.1:3000").await {
        eprintln!("Server error: {e}");
    }
}
