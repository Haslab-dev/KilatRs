use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::context::Ctx;
use crate::laravel_routing::ParamConstraint;
use crate::response::KilatResponse;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type HandlerFn = Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>;

#[derive(Clone)]
pub struct CompiledRoute {
    pub method: String,
    pub path: String,
    pub handler: HandlerFn,
    pub name: Option<String>,
    pub domain: Option<String>,
    pub constraints: Vec<(String, ParamConstraint)>,
}

impl CompiledRoute {
    pub fn matches_constraints(&self, params: &[(String, String)]) -> bool {
        if self.constraints.is_empty() {
            return true;
        }
        for (param_name, constraint) in &self.constraints {
            if let Some((_, val)) = params.iter().find(|(k, _)| k == param_name) {
                if !constraint.matches(val) {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Default, Clone)]
pub struct TrieNode {
    static_children: HashMap<String, TrieNode>,
    param_children: Vec<TrieNode>,
    param_name: Option<String>,
    wildcard_child: Option<Box<TrieNode>>,
    wildcard_name: Option<String>,
    routes: Vec<CompiledRoute>,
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
                    cur.wildcard_child.as_deref_mut().unwrap().routes.push(route);
                    return;
                } else if let Some(param_name) = seg.strip_prefix(':') {
                    let pos = cur
                        .param_children
                        .iter()
                        .position(|c| c.param_name.as_deref() == Some(param_name));
                    let idx = match pos {
                        Some(i) => i,
                        None => {
                            cur.param_children.push(TrieNode {
                                param_name: Some(param_name.to_string()),
                                ..Default::default()
                            });
                            cur.param_children.len() - 1
                        }
                    };
                    cur = &mut cur.param_children[idx];
                } else {
                    cur = cur.static_children.entry(seg.to_string()).or_default();
                }
            }
        }
        cur.routes.push(route);
    }

    pub fn match_path<'a>(
        &'a self,
        path: &str,
        params: &mut Vec<(String, String)>,
    ) -> Option<&'a CompiledRoute> {
        let trimmed = path.trim_start_matches('/');
        let segments: Vec<&str> = if trimmed.is_empty() {
            Vec::new()
        } else {
            trimmed.split('/').collect()
        };
        self.match_segments(&segments, 0, params)
    }

    fn match_segments<'a>(
        &'a self,
        segments: &[&str],
        idx: usize,
        params: &mut Vec<(String, String)>,
    ) -> Option<&'a CompiledRoute> {
        if idx == segments.len() {
            for r in &self.routes {
                if r.matches_constraints(params) {
                    return Some(r);
                }
            }
            if let Some(wc_node) = self.wildcard_child.as_deref() {
                let saved = params.len();
                if let Some(name) = &wc_node.wildcard_name {
                    params.push((name.clone(), String::new()));
                }
                for r in &wc_node.routes {
                    if r.matches_constraints(params) {
                        return Some(r);
                    }
                }
                params.truncate(saved);
            }
            return None;
        }

        let seg = segments[idx];

        if let Some(next) = self.static_children.get(seg) {
            if let Some(hit) = next.match_segments(segments, idx + 1, params) {
                return Some(hit);
            }
        }

        for param_node in &self.param_children {
            let saved = params.len();
            if let Some(name) = &param_node.param_name {
                params.push((name.clone(), seg.to_string()));
            }
            if let Some(hit) = param_node.match_segments(segments, idx + 1, params) {
                return Some(hit);
            }
            params.truncate(saved);
        }

        if let Some(wc_node) = self.wildcard_child.as_deref() {
            let saved = params.len();
            if let Some(name) = &wc_node.wildcard_name {
                params.push((name.clone(), segments[idx..].join("/")));
            }
            for r in &wc_node.routes {
                if r.matches_constraints(params) {
                    return Some(r);
                }
            }
            params.truncate(saved);
        }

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
