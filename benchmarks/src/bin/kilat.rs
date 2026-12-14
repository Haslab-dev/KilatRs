use http::StatusCode;
use kilatrs::{Ctx, Kilat};
use serde::Serialize;
use serde_json::Value;
use std::env;

#[derive(Serialize)]
struct JsonMsg {
    message: &'static str,
}

#[tokio::main]
async fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "4101".to_string());
    let addr = format!("127.0.0.1:{port}");

    let app = Kilat::new()
        .get("/", |c: Ctx| async move { c.text(StatusCode::OK, "Hi") })
        .get("/json", |c: Ctx| async move {
            c.json(
                StatusCode::OK,
                &JsonMsg {
                    message: "Hello, World!",
                },
            )
        })
        .get("/id/:id", |c: Ctx| async move {
            let id = c.param("id").unwrap_or("");
            let name = c.query("name").unwrap_or("");
            c.text(StatusCode::OK, format!("{id} {name}"))
        })
        .post("/json", |mut c: Ctx| async move {
            match c.json_body::<Value>().await {
                Ok(val) => c.json(StatusCode::OK, &val),
                Err(err) => c.text(StatusCode::BAD_REQUEST, err),
            }
        });

    let _ = app.listen_quiet(&addr).await;
}
