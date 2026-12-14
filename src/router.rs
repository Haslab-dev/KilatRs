use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::context::Ctx;
use crate::response::KilatResponse;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type HandlerFn = Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>;

#[derive(Clone)]
pub struct CompiledRoute {
    pub method: String,
    pub path: String,
    pub handler: HandlerFn,
}

#[derive(Default, Clone)]
pub struct TrieNode {
    static_children: HashMap<String, TrieNode>,
    param_child: Option<Box<TrieNode>>,
    param_name: Option<String>,
    wildcard_child: Option<Box<TrieNode>>,
    wildcard_name: Option<String>,
    route: Option<CompiledRoute>,
}

impl TrieNode {
    pub fn insert(&mut self, normalized_path: &str, route: CompiledRoute) {
        let mut cur = self;
        let trimmed = normalized_path.trim_start_matches('/');
        if !trimmed.is_empty() {
            for seg in trimmed.split('/') {
                if let Some(wc_name) = seg.strip_prefix('*') {
                    let name = if wc_name.is_empty() { "*" } else { wc_name };
                    if cur.wildcard_child.is_none() {
                        cur.wildcard_child = Some(Box::new(TrieNode {
                            wildcard_name: Some(name.to_string()),
                            ..Default::default()
                        }));
                    }
                    cur.wildcard_child.as_deref_mut().unwrap().route = Some(route);
                    return;
                } else if let Some(param_name) = seg.strip_prefix(':') {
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
            let mut rest = trimmed;
            loop {
                let (seg, next_rest) = match rest.split_once('/') {
                    Some((s, r)) => (s, Some(r)),
                    None => (rest, None),
                };

                if let Some(next) = cur.static_children.get(seg) {
                    cur = next;
                } else if let Some(param_node) = cur.param_child.as_deref() {
                    if let Some(name) = &param_node.param_name {
                        params.push((name.clone(), seg.to_string()));
                    }
                    cur = param_node;
                } else if let Some(wc_node) = cur.wildcard_child.as_deref() {
                    if let Some(name) = &wc_node.wildcard_name {
                        params.push((name.clone(), rest.to_string()));
                    }
                    return wc_node.route.as_ref();
                } else {
                    params.clear();
                    return None;
                }

                match next_rest {
                    Some(r) => rest = r,
                    None => break,
                }
            }
        }

        if cur.route.is_some() {
            return cur.route.as_ref();
        }
        if let Some(wc_node) = cur.wildcard_child.as_deref() {
            if let Some(name) = &wc_node.wildcard_name {
                params.push((name.clone(), String::new()));
            }
            return wc_node.route.as_ref();
        }
        params.clear();
        None
    }
}

/// Normalize `[param]`, `{param}`, and `{*rest}` syntax to `:param` / `*rest`.
pub fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 2);
    if !path.starts_with('/') {
        out.push('/');
    }
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '[' || ch == '{' {
            let close = if ch == '[' { ']' } else { '}' };
            let mut inner = String::new();
            for c in chars.by_ref() {
                if c == close {
                    break;
                }
                inner.push(c);
            }
            if let Some(rest) = inner.strip_prefix('*') {
                out.push('*');
                out.push_str(rest);
            } else {
                out.push(':');
                out.push_str(&inner);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
