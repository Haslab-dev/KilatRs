use axum::{
    extract::{Path, Query},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::env;

#[derive(Serialize)]
struct JsonMsg {
    message: &'static str,
}

#[derive(Deserialize)]
struct NameQuery {
    name: Option<String>,
}

async fn root() -> &'static str {
    "Hi"
}

async fn get_json() -> Json<JsonMsg> {
    Json(JsonMsg {
        message: "Hello, World!",
    })
}

async fn get_id(Path(id): Path<String>, Query(q): Query<NameQuery>) -> String {
    format!("{id} {}", q.name.unwrap_or_default())
}

async fn post_json(Json(payload): Json<Value>) -> Json<Value> {
    Json(payload)
}

#[tokio::main]
async fn main() {
    let port = env::var("PORT").unwrap_or_else(|_| "4102".to_string());
    let addr = format!("127.0.0.1:{port}");

    let app = Router::new()
        .route("/", get(root))
        .route("/json", get(get_json))
        .route("/id/{id}", get(get_id))
        .route("/json", post(post_json));

    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
