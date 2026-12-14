use actix_web::{get, post, web, App, HttpResponse, HttpServer, Responder};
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

#[get("/")]
async fn root() -> impl Responder {
    HttpResponse::Ok().content_type("text/plain").body("Hi")
}

#[get("/json")]
async fn get_json() -> impl Responder {
    web::Json(JsonMsg {
        message: "Hello, World!",
    })
}

#[get("/id/{id}")]
async fn get_id(path: web::Path<String>, q: web::Query<NameQuery>) -> impl Responder {
    let id = path.into_inner();
    let name = q.name.as_deref().unwrap_or("");
    HttpResponse::Ok()
        .content_type("text/plain")
        .body(format!("{id} {name}"))
}

#[post("/json")]
async fn post_json(payload: web::Json<Value>) -> impl Responder {
    web::Json(payload.into_inner())
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4103);

    HttpServer::new(|| {
        App::new()
            .service(root)
            .service(get_json)
            .service(get_id)
            .service(post_json)
    })
    .bind(("127.0.0.1", port))?
    .run()
    .await
}
