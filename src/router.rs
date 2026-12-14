use std::collections::HashMap;
use std::sync::Arc;

use crate::context::{Ctx, KilatResponse};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type HandlerFn = Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>;

#[derive(Clone)]
pub struct CompiledRoute {
    pub method: String,
    pub path: String,
    pub handler: HandlerFn,
}

#[derive(Default)]
pub struct TrieNode {
    static_children: HashMap<String, TrieNode>,
    param_child: Option<Box<TrieNode>>,
    param_name: Option<String>,
    route: Option<CompiledRoute>,
}

impl TrieNode {
    pub fn insert(&mut self, normalized_path: &str, route: CompiledRoute) {
        let mut cur = self;
        let trimmed = normalized_path.trim_start_matches('/');
        if !trimmed.is_empty() {
            for seg in trimmed.split('/') {
                if let Some(param_name) = seg.strip_prefix(':') {
                    if cur.param_child.is_none() {
                        cur.param_child = Some(Box::new(TrieNode {
                            param_name: Some(param_name.to_string()),
                            ..Default::default()
                        }));
                    }
                    cur = cur.param_child.as_deref_mut().unwrap();
                } else {
                    cur = cur.static_children.entry(seg.to_string()).or_default();
                }
            }
        }
        cur.route = Some(route);
    }

    pub fn match_path<'a>(
        &'a self,
        path: &str,
        params: &mut Vec<(String, String)>,
    ) -> Option<&'a CompiledRoute> {
        let mut cur = self;
        let trimmed = path.trim_start_matches('/');
        if !trimmed.is_empty() {
            for seg in trimmed.split('/') {
                if let Some(next) = cur.static_children.get(seg) {
                    cur = next;
                } else if let Some(param_node) = cur.param_child.as_deref() {
                    if let Some(name) = &param_node.param_name {
                        params.push((name.clone(), seg.to_string()));
                    }
                    cur = param_node;
                } else {
                    params.clear();
                    return None;
                }
            }
        }
        if cur.route.is_some() {
            cur.route.as_ref()
        } else {
            params.clear();
            None
        }
    }
}

/// Normalize `[param]` syntax to `:param` (matching KilatJS).
pub fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 2);
    if !path.starts_with('/') {
        out.push('/');
    }
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '[' {
            out.push(':');
            for inner in chars.by_ref() {
                if inner == ']' {
                    break;
                }
                out.push(inner);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
