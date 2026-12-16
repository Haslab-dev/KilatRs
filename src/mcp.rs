//! Model Context Protocol (MCP) server implementation for KilatRS.

use crate::app::Kilat;
use crate::context::Ctx;
use crate::response::{IntoResponse, Json, Sse, SseEvent};
use crate::routing::get;
use http::StatusCode;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

pub type McpFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub type ToolHandler = Arc<dyn Fn(Value) -> McpFuture<Result<Value, String>> + Send + Sync>;
pub type ResourceHandler = Arc<dyn Fn(String) -> McpFuture<Result<String, String>> + Send + Sync>;
pub type PromptHandler = Arc<dyn Fn(Value) -> McpFuture<Result<Value, String>> + Send + Sync>;

#[derive(Clone)]
struct ToolDef {
    name: String,
    description: String,
    input_schema: Value,
    handler: ToolHandler,
}

#[derive(Clone)]
struct ResourceDef {
    uri: String,
    name: String,
    mime_type: String,
    handler: ResourceHandler,
}

#[derive(Clone)]
struct PromptDef {
    name: String,
    description: String,
    handler: PromptHandler,
}

struct McpInner {
    name: String,
    version: String,
    tools: RwLock<HashMap<String, ToolDef>>,
    tool_order: RwLock<Vec<String>>,
    resources: RwLock<HashMap<String, ResourceDef>>,
    resource_order: RwLock<Vec<String>>,
    prompts: RwLock<HashMap<String, PromptDef>>,
    prompt_order: RwLock<Vec<String>>,
}

/// Model Context Protocol (MCP) server mountable onto any [`Kilat`] router via `.nest("/mcp", mcp.router())`.
#[derive(Clone)]
pub struct McpServer {
    inner: Arc<McpInner>,
}

impl McpServer {
    /// Create a new [`McpServer`] advertising `name` and `version`.
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(McpInner {
                name: name.into(),
                version: version.into(),
                tools: RwLock::new(HashMap::new()),
                tool_order: RwLock::new(Vec::new()),
                resources: RwLock::new(HashMap::new()),
                resource_order: RwLock::new(Vec::new()),
                prompts: RwLock::new(HashMap::new()),
                prompt_order: RwLock::new(Vec::new()),
            }),
        }
    }

    /// Register an MCP tool with JSON Schema `input_schema_json` and async `handler`.
    pub fn tool<F, Fut>(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema_json: Value,
        handler: F,
    ) -> &Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let name = name.into();
        let def = ToolDef {
            name: name.clone(),
            description: description.into(),
            input_schema: input_schema_json,
            handler: Arc::new(move |args| Box::pin(handler(args))),
        };
        let mut tools = self.inner.tools.write().unwrap();
        if !tools.contains_key(&name) {
            self.inner.tool_order.write().unwrap().push(name.clone());
        }
        tools.insert(name, def);
        self
    }

    /// Register an MCP resource readable by `uri`.
    pub fn resource<F, Fut>(
        &self,
        uri: impl Into<String>,
        name: impl Into<String>,
        mime_type: impl Into<String>,
        handler: F,
    ) -> &Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<String, String>> + Send + 'static,
    {
        let uri = uri.into();
        let def = ResourceDef {
            uri: uri.clone(),
            name: name.into(),
            mime_type: mime_type.into(),
            handler: Arc::new(move |u| Box::pin(handler(u))),
        };
        let mut resources = self.inner.resources.write().unwrap();
        if !resources.contains_key(&uri) {
            self.inner.resource_order.write().unwrap().push(uri.clone());
        }
        resources.insert(uri, def);
        self
    }

    /// Register an MCP prompt template.
    pub fn prompt<F, Fut>(
        &self,
        name: impl Into<String>,
        description: impl Into<String>,
        handler: F,
    ) -> &Self
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value, String>> + Send + 'static,
    {
        let name = name.into();
        let def = PromptDef {
            name: name.clone(),
            description: description.into(),
            handler: Arc::new(move |args| Box::pin(handler(args))),
        };
        let mut prompts = self.inner.prompts.write().unwrap();
        if !prompts.contains_key(&name) {
            self.inner.prompt_order.write().unwrap().push(name.clone());
        }
        prompts.insert(name, def);
        self
    }

    /// Build a [`Kilat`] router exposing `POST /` (JSON-RPC 2.0) and `GET /` (SSE).
    pub fn router(&self) -> Kilat {
        let inner_get = Arc::clone(&self.inner);
        let inner_post = Arc::clone(&self.inner);

        Kilat::new().route(
            "/",
            get(move |_ctx: Ctx| {
                let inner = Arc::clone(&inner_get);
                async move {
                    let info = json!({
                        "name": inner.name,
                        "version": inner.version,
                        "protocolVersion": "2024-11-05"
                    });
                    Sse(vec![
                        SseEvent::data("/").event("endpoint"),
                        SseEvent::data(info.to_string()).event("server"),
                    ])
                }
            })
            .post(move |mut ctx: Ctx| {
                let inner = Arc::clone(&inner_post);
                async move {
                    let req: Value = match ctx.json_body().await {
                        Ok(v) => v,
                        Err(e) => {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(jsonrpc_error(Value::Null, -32700, &e.message)),
                            )
                                .into_response();
                        }
                    };

                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(jsonrpc_error(id, -32600, "Invalid Request: missing method")),
                        )
                            .into_response();
                    };
                    let params = req.get("params").cloned().unwrap_or(Value::Null);

                    if method == "notifications/initialized" {
                        if req.get("id").is_none() {
                            return StatusCode::ACCEPTED.into_response();
                        }
                        return Json(jsonrpc_ok(id, json!({}))).into_response();
                    }

                    let payload = dispatch_rpc(&inner, id, method, params).await;
                    Json(payload).into_response()
                }
            }),
        )
    }
}

async fn dispatch_rpc(inner: &McpInner, id: Value, method: &str, params: Value) -> Value {
    match method {
        "initialize" => jsonrpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {},
                    "resources": {},
                    "prompts": {}
                },
                "serverInfo": {
                    "name": inner.name,
                    "version": inner.version
                }
            }),
        ),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => {
            let order = inner.tool_order.read().unwrap().clone();
            let tools = inner.tools.read().unwrap();
            let list: Vec<Value> = order
                .iter()
                .filter_map(|name| tools.get(name))
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema
                    })
                })
                .collect();
            jsonrpc_ok(id, json!({ "tools": list }))
        }
        "tools/call" => {
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "Invalid params: missing tool name");
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let handler = { inner.tools.read().unwrap().get(name).map(|t| t.handler.clone()) };
            let Some(handler) = handler else {
                return jsonrpc_error(id, -32601, &format!("Tool not found: {name}"));
            };
            match handler(args).await {
                Ok(val) => {
                    if val.get("content").and_then(|c| c.as_array()).is_some() {
                        jsonrpc_ok(id, val)
                    } else {
                        let text = match val {
                            Value::String(s) => s,
                            other => other.to_string(),
                        };
                        jsonrpc_ok(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "isError": false
                            }),
                        )
                    }
                }
                Err(err) => jsonrpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }),
                ),
            }
        }
        "resources/list" => {
            let order = inner.resource_order.read().unwrap().clone();
            let resources = inner.resources.read().unwrap();
            let list: Vec<Value> = order
                .iter()
                .filter_map(|uri| resources.get(uri))
                .map(|r| {
                    json!({
                        "uri": r.uri,
                        "name": r.name,
                        "mimeType": r.mime_type
                    })
                })
                .collect();
            jsonrpc_ok(id, json!({ "resources": list }))
        }
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "Invalid params: missing resource uri");
            };
            let res_def = { inner.resources.read().unwrap().get(uri).cloned() };
            let Some(res_def) = res_def else {
                return jsonrpc_error(id, -32002, &format!("Resource not found: {uri}"));
            };
            match (res_def.handler)(uri.to_string()).await {
                Ok(text) => jsonrpc_ok(
                    id,
                    json!({
                        "contents": [{
                            "uri": res_def.uri,
                            "mimeType": res_def.mime_type,
                            "text": text
                        }]
                    }),
                ),
                Err(err) => jsonrpc_error(id, -32603, &err),
            }
        }
        "prompts/list" => {
            let order = inner.prompt_order.read().unwrap().clone();
            let prompts = inner.prompts.read().unwrap();
            let list: Vec<Value> = order
                .iter()
                .filter_map(|name| prompts.get(name))
                .map(|p| {
                    json!({
                        "name": p.name,
                        "description": p.description
                    })
                })
                .collect();
            jsonrpc_ok(id, json!({ "prompts": list }))
        }
        "prompts/get" => {
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return jsonrpc_error(id, -32602, "Invalid params: missing prompt name");
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let prompt_def = { inner.prompts.read().unwrap().get(name).cloned() };
            let Some(prompt_def) = prompt_def else {
                return jsonrpc_error(id, -32601, &format!("Prompt not found: {name}"));
            };
            match (prompt_def.handler)(args).await {
                Ok(val) => {
                    if val.get("messages").is_some() {
                        jsonrpc_ok(id, val)
                    } else if val.is_array() {
                        jsonrpc_ok(
                            id,
                            json!({
                                "description": prompt_def.description,
                                "messages": val
                            }),
                        )
                    } else {
                        let text = match val {
                            Value::String(s) => s,
                            other => other.to_string(),
                        };
                        jsonrpc_ok(
                            id,
                            json!({
                                "description": prompt_def.description,
                                "messages": [{
                                    "role": "user",
                                    "content": { "type": "text", "text": text }
                                }]
                            }),
                        )
                    }
                }
                Err(err) => jsonrpc_error(id, -32603, &err),
            }
        }
        _ => jsonrpc_error(id, -32601, &format!("Method not found: {method}")),
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
