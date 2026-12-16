//! `KilatView` — fast, zero-dependency, Blade-inspired SSR templating engine for KilatRS.

use crate::laravel_routing::{sign_url_str, SharedRouteRegistry};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

/// Trait for template engines attached to `Kilat` / `Ctx::render`.
pub trait ViewEngine: Send + Sync + 'static {
    fn render(&self, name: &str, data: &Value) -> Result<String, String>;
}

#[derive(Clone)]
struct CachedTemplate {
    nodes: Vec<Node>,
    mtime: Option<SystemTime>,
}

enum TemplateSource {
    Dir(PathBuf),
    Map(HashMap<String, String>),
}

/// Fast, AST-compiled HTML templating engine with auto-XSS escaping, layouts, loops, and route helpers.
pub struct KilatView {
    source: TemplateSource,
    cache: RwLock<HashMap<String, CachedTemplate>>,
    reload: bool,
    routes: Option<SharedRouteRegistry>,
    secret: Option<String>,
    csrf_token: Option<String>,
}

impl KilatView {
    /// Create a new `KilatView` loading templates from `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            source: TemplateSource::Dir(dir.into()),
            cache: RwLock::new(HashMap::new()),
            reload: false,
            routes: None,
            secret: None,
            csrf_token: None,
        }
    }

    /// Create an in-memory `KilatView` from a `(name, source)` map (ideal for tests).
    pub fn from_map<K, V>(map: HashMap<K, V>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        let converted: HashMap<String, String> = map
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        Self {
            source: TemplateSource::Map(converted),
            cache: RwLock::new(HashMap::new()),
            reload: false,
            routes: None,
            secret: None,
            csrf_token: None,
        }
    }

    /// Enable or disable mtime-based hot-reloading from disk (default `false`).
    pub fn reload(mut self, enabled: bool) -> Self {
        self.reload = enabled;
        self
    }

    /// Attach a shared `RouteRegistry` for `route(...)` and `signed_route(...)` template helpers.
    pub fn with_routes(mut self, routes: SharedRouteRegistry) -> Self {
        self.routes = Some(routes);
        self
    }

    /// Attach a default signing secret for 3-arg `signed_route(name, params, ttl)`.
    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    /// Attach a default CSRF token for `csrf_field()` when `_csrf_token` is not in `data`.
    pub fn with_csrf_token(mut self, token: impl Into<String>) -> Self {
        self.csrf_token = Some(token.into());
        self
    }

    /// Render a template by name with JSON data.
    pub fn render(&self, name: &str, data: &Value) -> Result<String, String> {
        let mut extends_chain = vec![name.to_string()];
        let mut sections: HashMap<String, String> = HashMap::new();
        self.render_internal(name, data, &mut sections, &mut extends_chain, 0)
    }

    fn render_internal(
        &self,
        name: &str,
        data: &Value,
        sections: &mut HashMap<String, String>,
        extends_chain: &mut Vec<String>,
        include_depth: usize,
    ) -> Result<String, String> {
        if include_depth > 64 {
            return Err(format!("maximum @include depth exceeded at '{name}'"));
        }
        let nodes = self.load_and_compile(name)?;

        let mut extends_target: Option<String> = None;
        for node in &nodes {
            if let Node::Extends(target) = node {
                extends_target = Some(target.clone());
                break;
            }
        }

        let mut scope = Scope::new(data);

        if let Some(parent) = extends_target {
            if extends_chain.iter().any(|seen| seen == &parent) {
                return Err(format!(
                    "circular @extends detected: {} -> {}",
                    extends_chain.join(" -> "),
                    parent
                ));
            }
            for node in &nodes {
                if let Node::Section { name: sec_name, body } = node {
                    let mut buf = String::with_capacity(256);
                    self.eval_nodes(body, &mut scope, sections, &mut buf, include_depth)?;
                    // Child section takes precedence over parent section
                    sections.entry(sec_name.clone()).or_insert(buf);
                }
            }
            extends_chain.push(parent.clone());
            return self.render_internal(&parent, data, sections, extends_chain, include_depth);
        }

        let mut out = String::with_capacity(512);
        self.eval_nodes(&nodes, &mut scope, sections, &mut out, include_depth)?;
        Ok(out)
    }

    fn load_and_compile(&self, name: &str) -> Result<Vec<Node>, String> {
        validate_template_name(name)?;

        match &self.source {
            TemplateSource::Map(map) => {
                if let Ok(guard) = self.cache.read() {
                    if let Some(cached) = guard.get(name) {
                        return Ok(cached.nodes.clone());
                    }
                }
                let src = map
                    .get(name)
                    .or_else(|| map.get(&format!("{name}.html")))
                    .or_else(|| map.get(&format!("{name}.kilat.html")))
                    .ok_or_else(|| format!("template '{name}' not found"))?;
                let nodes = compile_template(src)?;
                if let Ok(mut guard) = self.cache.write() {
                    guard.insert(
                        name.to_string(),
                        CachedTemplate {
                            nodes: nodes.clone(),
                            mtime: None,
                        },
                    );
                }
                Ok(nodes)
            }
            TemplateSource::Dir(base_dir) => {
                let path = resolve_template_path(base_dir, name)?;
                let disk_mtime = if self.reload {
                    std::fs::metadata(&path).and_then(|m| m.modified()).ok()
                } else {
                    None
                };

                if let Ok(guard) = self.cache.read() {
                    if let Some(cached) = guard.get(name) {
                        if !self.reload || cached.mtime == disk_mtime {
                            return Ok(cached.nodes.clone());
                        }
                    }
                }

                let src = std::fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read template '{name}': {e}"))?;
                let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                let nodes = compile_template(&src)?;
                if let Ok(mut guard) = self.cache.write() {
                    guard.insert(
                        name.to_string(),
                        CachedTemplate {
                            nodes: nodes.clone(),
                            mtime,
                        },
                    );
                }
                Ok(nodes)
            }
        }
    }

    fn eval_nodes(
        &self,
        nodes: &[Node],
        scope: &mut Scope<'_>,
        sections: &mut HashMap<String, String>,
        out: &mut String,
        include_depth: usize,
    ) -> Result<(), String> {
        for node in nodes {
            match node {
                Node::Text(t) => out.push_str(t),
                Node::Escaped(expr) => {
                    let val = self.eval_expr(expr, scope)?;
                    match val {
                        EvalResult::RawHtml(s) => out.push_str(&s),
                        EvalResult::Value(v) => {
                            let s = value_to_string(&v);
                            escape_html_into(&s, out);
                        }
                    }
                }
                Node::Raw(expr) => {
                    let val = self.eval_expr(expr, scope)?;
                    match val {
                        EvalResult::RawHtml(s) => out.push_str(&s),
                        EvalResult::Value(v) => out.push_str(&value_to_string(&v)),
                    }
                }
                Node::If {
                    branches,
                    else_branch,
                } => {
                    let mut matched = false;
                    for (cond, body) in branches {
                        let res = self.eval_expr(cond, scope)?.into_value();
                        if is_truthy(&res) {
                            self.eval_nodes(body, scope, sections, out, include_depth)?;
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        if let Some(eb) = else_branch {
                            self.eval_nodes(eb, scope, sections, out, include_depth)?;
                        }
                    }
                }
                Node::For {
                    var,
                    iter_expr,
                    body,
                    empty_body,
                } => {
                    let iter_val = self.eval_expr(iter_expr, scope)?.into_value();
                    let items = match iter_val {
                        Value::Array(arr) => arr,
                        _ => Vec::new(),
                    };
                    if items.is_empty() {
                        if let Some(eb) = empty_body {
                            self.eval_nodes(eb, scope, sections, out, include_depth)?;
                        }
                    } else {
                        let len = items.len();
                        for (idx, item) in items.into_iter().enumerate() {
                            let loop_obj = serde_json::json!({
                                "index": idx,
                                "iteration": idx + 1,
                                "first": idx == 0,
                                "last": idx + 1 == len,
                                "count": len,
                            });
                            scope.push();
                            scope.set(var.clone(), item);
                            scope.set("loop".to_string(), loop_obj);
                            let res = self.eval_nodes(body, scope, sections, out, include_depth);
                            scope.pop();
                            res?;
                        }
                    }
                }
                Node::Extends(_) => {}
                Node::Section { name, body } => {
                    if let Some(override_html) = sections.get(name) {
                        out.push_str(override_html);
                    } else {
                        self.eval_nodes(body, scope, sections, out, include_depth)?;
                    }
                }
                Node::Yield(name) => {
                    if let Some(html) = sections.get(name) {
                        out.push_str(html);
                    }
                }
                Node::Include(partial) => {
                    let mut child_chain = vec![partial.clone()];
                    let mut child_sections = HashMap::new();
                    let rendered = self.render_internal(
                        partial,
                        scope.root,
                        &mut child_sections,
                        &mut child_chain,
                        include_depth + 1,
                    )?;
                    out.push_str(&rendered);
                }
            }
        }
        Ok(())
    }

    fn eval_expr(&self, expr: &Expr, scope: &Scope<'_>) -> Result<EvalResult, String> {
        match expr {
            Expr::Literal(v) => Ok(EvalResult::Value(v.clone())),
            Expr::Path(parts) => Ok(EvalResult::Value(scope.resolve_path(parts))),
            Expr::Nullish(lhs, rhs) => {
                let lv = self.eval_expr(lhs, scope)?.into_value();
                if lv.is_null() {
                    self.eval_expr(rhs, scope)
                } else {
                    Ok(EvalResult::Value(lv))
                }
            }
            Expr::Not(inner) => {
                let v = self.eval_expr(inner, scope)?.into_value();
                Ok(EvalResult::Value(Value::Bool(!is_truthy(&v))))
            }
            Expr::And(lhs, rhs) => {
                let lv = self.eval_expr(lhs, scope)?.into_value();
                if !is_truthy(&lv) {
                    return Ok(EvalResult::Value(Value::Bool(false)));
                }
                let rv = self.eval_expr(rhs, scope)?.into_value();
                Ok(EvalResult::Value(Value::Bool(is_truthy(&rv))))
            }
            Expr::Or(lhs, rhs) => {
                let lv = self.eval_expr(lhs, scope)?.into_value();
                if is_truthy(&lv) {
                    return Ok(EvalResult::Value(Value::Bool(true)));
                }
                let rv = self.eval_expr(rhs, scope)?.into_value();
                Ok(EvalResult::Value(Value::Bool(is_truthy(&rv))))
            }
            Expr::BinOp(op, lhs, rhs) => {
                let lv = self.eval_expr(lhs, scope)?.into_value();
                let rv = self.eval_expr(rhs, scope)?.into_value();
                let b = match op {
                    CmpOp::Eq => json_eq(&lv, &rv),
                    CmpOp::Ne => !json_eq(&lv, &rv),
                    CmpOp::Gt => json_cmp(&lv, &rv).map(|o| o.is_gt()).unwrap_or(false),
                    CmpOp::Lt => json_cmp(&lv, &rv).map(|o| o.is_lt()).unwrap_or(false),
                    CmpOp::Ge => json_cmp(&lv, &rv).map(|o| o.is_ge()).unwrap_or(false),
                    CmpOp::Le => json_cmp(&lv, &rv).map(|o| o.is_le()).unwrap_or(false),
                };
                Ok(EvalResult::Value(Value::Bool(b)))
            }
            Expr::Object(entries) => {
                let mut map = serde_json::Map::new();
                for (k, v_expr) in entries {
                    let v = self.eval_expr(v_expr, scope)?.into_value();
                    map.insert(k.clone(), v);
                }
                Ok(EvalResult::Value(Value::Object(map)))
            }
            Expr::Call { name, args } => self.eval_call(name, args, scope),
        }
    }

    fn eval_call(
        &self,
        name: &str,
        args: &[CallArg],
        scope: &Scope<'_>,
    ) -> Result<EvalResult, String> {
        match name {
            "csrf_field" => {
                let token = scope
                    .resolve_path(&["_csrf_token".to_string()])
                    .as_str()
                    .map(|s| s.to_string())
                    .or_else(|| self.csrf_token.clone())
                    .unwrap_or_else(|| "kilat-csrf-token".to_string());
                let mut escaped_tok = String::with_capacity(token.len());
                escape_html_into(&token, &mut escaped_tok);
                Ok(EvalResult::RawHtml(format!(
                    "<input type=\"hidden\" name=\"_token\" value=\"{escaped_tok}\">"
                )))
            }
            "method_field" => {
                let method = match args.first() {
                    Some(CallArg::Positional(e)) => {
                        value_to_string(&self.eval_expr(e, scope)?.into_value())
                    }
                    _ => return Err("method_field() requires 1 string argument".to_string()),
                };
                let mut escaped_m = String::with_capacity(method.len());
                escape_html_into(&method.to_ascii_uppercase(), &mut escaped_m);
                Ok(EvalResult::RawHtml(format!(
                    "<input type=\"hidden\" name=\"_method\" value=\"{escaped_m}\">"
                )))
            }
            "route" => {
                let (route_name, params_owned) = self.extract_route_args(args, scope, 1)?;
                let params_ref: Vec<(&str, &str)> = params_owned
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let reg = self
                    .routes
                    .as_ref()
                    .ok_or_else(|| "route() helper called without RouteRegistry".to_string())?;
                let guard = reg.read().map_err(|_| "route registry lock poisoned".to_string())?;
                let url = guard.url(&route_name, &params_ref)?;
                Ok(EvalResult::Value(Value::String(url)))
            }
            "signed_route" => {
                let (route_name, params_owned) = self.extract_route_args(args, scope, 1)?;
                let mut positional_rest = Vec::new();
                for arg in args.iter().skip(1) {
                    if let CallArg::Positional(e) = arg {
                        let v = self.eval_expr(e, scope)?.into_value();
                        if !v.is_object() {
                            positional_rest.push(v);
                        }
                    }
                }
                let ttl_secs: u64 = positional_rest
                    .first()
                    .and_then(|v| v.as_u64())
                    .unwrap_or(3600);
                let secret = positional_rest
                    .get(1)
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
                    .or_else(|| self.secret.clone())
                    .ok_or_else(|| "signed_route() requires a secret".to_string())?;

                let params_ref: Vec<(&str, &str)> = params_owned
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let reg = self
                    .routes
                    .as_ref()
                    .ok_or_else(|| "signed_route() helper called without RouteRegistry".to_string())?;
                let guard = reg.read().map_err(|_| "route registry lock poisoned".to_string())?;
                let base = guard.url(&route_name, &params_ref)?;
                Ok(EvalResult::Value(Value::String(sign_url_str(
                    &base, ttl_secs, &secret,
                ))))
            }
            other => Err(format!("unknown template helper '{other}()'")),
        }
    }

    fn extract_route_args(
        &self,
        args: &[CallArg],
        scope: &Scope<'_>,
        skip: usize,
    ) -> Result<(String, Vec<(String, String)>), String> {
        let route_name = match args.first() {
            Some(CallArg::Positional(e)) => {
                value_to_string(&self.eval_expr(e, scope)?.into_value())
            }
            _ => return Err("route() requires route name as first argument".to_string()),
        };

        let mut params = Vec::new();
        for arg in args.iter().skip(skip) {
            match arg {
                CallArg::Named(k, e) => {
                    let v = value_to_string(&self.eval_expr(e, scope)?.into_value());
                    params.push((k.clone(), v));
                }
                CallArg::Positional(e) => {
                    let v = self.eval_expr(e, scope)?.into_value();
                    if let Value::Object(map) = v {
                        for (k, val) in map {
                            params.push((k, value_to_string(&val)));
                        }
                    }
                }
            }
        }
        Ok((route_name, params))
    }
}

impl ViewEngine for KilatView {
    fn render(&self, name: &str, data: &Value) -> Result<String, String> {
        KilatView::render(self, name, data)
    }
}

enum EvalResult {
    Value(Value),
    RawHtml(String),
}

impl EvalResult {
    fn into_value(self) -> Value {
        match self {
            EvalResult::Value(v) => v,
            EvalResult::RawHtml(s) => Value::String(s),
        }
    }
}

struct Scope<'a> {
    root: &'a Value,
    frames: Vec<HashMap<String, Value>>,
}

impl<'a> Scope<'a> {
    fn new(root: &'a Value) -> Self {
        Self {
            root,
            frames: Vec::new(),
        }
    }

    fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.frames.pop();
    }

    fn set(&mut self, key: String, val: Value) {
        if let Some(top) = self.frames.last_mut() {
            top.insert(key, val);
        }
    }

    fn resolve_path(&self, parts: &[String]) -> Value {
        if parts.is_empty() {
            return Value::Null;
        }
        let first = &parts[0];
        let mut cur: Option<&Value> = None;
        for frame in self.frames.iter().rev() {
            if let Some(v) = frame.get(first) {
                cur = Some(v);
                break;
            }
        }
        let mut val = match cur {
            Some(v) => v,
            None => match self.root.get(first) {
                Some(v) => v,
                None => return Value::Null,
            },
        };
        for seg in &parts[1..] {
            match val {
                Value::Object(map) => match map.get(seg) {
                    Some(next) => val = next,
                    None => return Value::Null,
                },
                Value::Array(arr) => {
                    if let Ok(idx) = seg.parse::<usize>() {
                        match arr.get(idx) {
                            Some(next) => val = next,
                            None => return Value::Null,
                        }
                    } else {
                        return Value::Null;
                    }
                }
                _ => return Value::Null,
            }
        }
        val.clone()
    }
}

// ---------------------------------------------------------------------------
// Path traversal guard
// ---------------------------------------------------------------------------

fn validate_template_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.contains('\0') || name.starts_with('/') || name.contains('\\') {
        return Err(format!("invalid template name '{name}'"));
    }
    for comp in Path::new(name).components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(format!("path traversal rejected in template name '{name}'")),
        }
    }
    Ok(())
}

fn resolve_template_path(base_dir: &Path, name: &str) -> Result<PathBuf, String> {
    validate_template_name(name)?;
    let candidates = [
        base_dir.join(name),
        base_dir.join(format!("{name}.kilat.html")),
        base_dir.join(format!("{name}.html")),
    ];
    for c in &candidates {
        if c.is_file() {
            if let (Ok(canon_base), Ok(canon_file)) = (base_dir.canonicalize(), c.canonicalize()) {
                if !canon_file.starts_with(&canon_base) {
                    return Err(format!("path traversal rejected for '{name}'"));
                }
            }
            return Ok(c.clone());
        }
    }
    Err(format!("template '{name}' not found in {}", base_dir.display()))
}

// ---------------------------------------------------------------------------
// AST & Lexer + Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Escaped(Expr),
    Raw(Expr),
    If {
        branches: Vec<(Expr, Vec<Node>)>,
        else_branch: Option<Vec<Node>>,
    },
    For {
        var: String,
        iter_expr: Expr,
        body: Vec<Node>,
        empty_body: Option<Vec<Node>>,
    },
    Extends(String),
    Section {
        name: String,
        body: Vec<Node>,
    },
    Yield(String),
    Include(String),
}

#[derive(Debug, Clone)]
enum Expr {
    Literal(Value),
    Path(Vec<String>),
    Nullish(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    BinOp(CmpOp, Box<Expr>, Box<Expr>),
    Object(Vec<(String, Expr)>),
    Call { name: String, args: Vec<CallArg> },
}

#[derive(Debug, Clone)]
enum CallArg {
    Positional(Expr),
    Named(String, Expr),
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
}

#[derive(Debug, Clone)]
enum Token {
    Text(String),
    Escaped(String),
    Raw(String),
    If(String),
    ElseIf(String),
    Else,
    EndIf,
    For(String),
    Empty,
    EndFor,
    Extends(String),
    Section(String),
    EndSection,
    Yield(String),
    Include(String),
}

fn compile_template(src: &str) -> Result<Vec<Node>, String> {
    let tokens = lex(src)?;
    let mut pos = 0;
    let nodes = parse_block(&tokens, &mut pos, &[])?;
    if pos < tokens.len() {
        return Err("unexpected stray closing directive".to_string());
    }
    Ok(nodes)
}

fn lex(src: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut i = 0;
    let bytes = src.as_bytes();
    let mut text_start = 0;

    let flush_text = |tokens: &mut Vec<Token>, start: usize, end: usize| {
        if end > start {
            tokens.push(Token::Text(src[start..end].to_string()));
        }
    };

    while i < bytes.len() {
        if src[i..].starts_with("{{--") {
            flush_text(&mut tokens, text_start, i);
            let rest = &src[i + 4..];
            let Some(end) = rest.find("--}}") else {
                return Err("unclosed comment '{{--'".to_string());
            };
            i = i + 4 + end + 4;
            text_start = i;
            continue;
        }
        if src[i..].starts_with("{!!") {
            flush_text(&mut tokens, text_start, i);
            let rest = &src[i + 3..];
            let Some(end) = rest.find("!!}") else {
                return Err("unclosed raw expression '{!!'".to_string());
            };
            tokens.push(Token::Raw(rest[..end].trim().to_string()));
            i = i + 3 + end + 3;
            text_start = i;
            continue;
        }
        if src[i..].starts_with("{{") {
            flush_text(&mut tokens, text_start, i);
            let rest = &src[i + 2..];
            let Some(end) = rest.find("}}") else {
                return Err("unclosed expression '{{'".to_string());
            };
            tokens.push(Token::Escaped(rest[..end].trim().to_string()));
            i = i + 2 + end + 2;
            text_start = i;
            continue;
        }
        if bytes[i] == b'@' {
            if let Some((tok, next_i)) = try_lex_directive(src, i)? {
                flush_text(&mut tokens, text_start, i);
                tokens.push(tok);
                i = next_i;
                text_start = i;
                continue;
            }
        }
        // Advance by one UTF-8 char
        let ch_len = src[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
    }

    flush_text(&mut tokens, text_start, bytes.len());
    Ok(tokens)
}

fn try_lex_directive(src: &str, pos: usize) -> Result<Option<(Token, usize)>, String> {
    let rest = &src[pos + 1..];
    let ident_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    let kw = &rest[..ident_len];
    let after_kw = pos + 1 + ident_len;

    match kw {
        "else" | "endif" | "empty" | "endfor" | "endsection" => {
            // Ensure not part of a longer identifier
            if src[after_kw..]
                .bytes()
                .next()
                .map(|b| b.is_ascii_alphanumeric() || b == b'_')
                .unwrap_or(false)
            {
                return Ok(None);
            }
            let tok = match kw {
                "else" => Token::Else,
                "endif" => Token::EndIf,
                "empty" => Token::Empty,
                "endfor" => Token::EndFor,
                "endsection" => Token::EndSection,
                _ => unreachable!(),
            };
            Ok(Some((tok, after_kw)))
        }
        "if" | "elseif" | "for" | "extends" | "section" | "yield" | "include" => {
            let mut p = after_kw;
            while p < src.len() && src.as_bytes()[p].is_ascii_whitespace() {
                p += 1;
            }
            if p >= src.len() || src.as_bytes()[p] != b'(' {
                return Err(format!("directive '@{kw}' missing '('"));
            }
            let (inner, end_paren) = extract_paren_group(src, p)?;
            let tok = match kw {
                "if" => Token::If(inner),
                "elseif" => Token::ElseIf(inner),
                "for" => Token::For(inner),
                "extends" => Token::Extends(unquote_arg(&inner)?),
                "section" => Token::Section(unquote_arg(&inner)?),
                "yield" => Token::Yield(unquote_arg(&inner)?),
                "include" => Token::Include(unquote_arg(&inner)?),
                _ => unreachable!(),
            };
            Ok(Some((tok, end_paren)))
        }
        _ => Ok(None),
    }
}

fn extract_paren_group(src: &str, open_pos: usize) -> Result<(String, usize), String> {
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (offset, ch) in src[open_pos..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let inner = src[open_pos + 1..open_pos + offset].trim().to_string();
                    return Ok((inner, open_pos + offset + 1));
                }
            }
            _ => {}
        }
    }
    Err("unclosed '(' in directive".to_string())
}

fn unquote_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        Ok(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        Err(format!("expected quoted string argument, got '{trimmed}'"))
    }
}

fn parse_block(
    tokens: &[Token],
    pos: &mut usize,
    stop_on: &[&str],
) -> Result<Vec<Node>, String> {
    let mut nodes = Vec::new();
    while *pos < tokens.len() {
        match &tokens[*pos] {
            Token::ElseIf(_) if stop_on.contains(&"elseif") => return Ok(nodes),
            Token::Else if stop_on.contains(&"else") => return Ok(nodes),
            Token::EndIf if stop_on.contains(&"endif") => return Ok(nodes),
            Token::Empty if stop_on.contains(&"empty") => return Ok(nodes),
            Token::EndFor if stop_on.contains(&"endfor") => return Ok(nodes),
            Token::EndSection if stop_on.contains(&"endsection") => return Ok(nodes),

            Token::ElseIf(_) => return Err("unexpected @elseif outside @if".to_string()),
            Token::Else => return Err("unexpected @else outside @if".to_string()),
            Token::EndIf => return Err("unexpected @endif without matching @if".to_string()),
            Token::Empty => return Err("unexpected @empty outside @for".to_string()),
            Token::EndFor => return Err("unexpected @endfor without matching @for".to_string()),
            Token::EndSection => {
                return Err("unexpected @endsection without matching @section".to_string())
            }

            Token::Text(t) => {
                nodes.push(Node::Text(t.clone()));
                *pos += 1;
            }
            Token::Escaped(raw) => {
                nodes.push(Node::Escaped(parse_expr(raw)?));
                *pos += 1;
            }
            Token::Raw(raw) => {
                nodes.push(Node::Raw(parse_expr(raw)?));
                *pos += 1;
            }
            Token::Extends(target) => {
                nodes.push(Node::Extends(target.clone()));
                *pos += 1;
            }
            Token::Yield(name) => {
                nodes.push(Node::Yield(name.clone()));
                *pos += 1;
            }
            Token::Include(partial) => {
                nodes.push(Node::Include(partial.clone()));
                *pos += 1;
            }
            Token::Section(sec_name) => {
                let name = sec_name.clone();
                *pos += 1;
                let body = parse_block(tokens, pos, &["endsection"])?;
                if !matches!(tokens.get(*pos), Some(Token::EndSection)) {
                    return Err(format!("unclosed @section(\"{name}\"): missing @endsection"));
                }
                *pos += 1;
                nodes.push(Node::Section { name, body });
            }
            Token::If(cond_raw) => {
                let mut branches = Vec::new();
                let first_cond = parse_expr(cond_raw)?;
                *pos += 1;
                let first_body = parse_block(tokens, pos, &["elseif", "else", "endif"])?;
                branches.push((first_cond, first_body));

                while let Some(Token::ElseIf(ei_raw)) = tokens.get(*pos) {
                    let ei_cond = parse_expr(ei_raw)?;
                    *pos += 1;
                    let ei_body = parse_block(tokens, pos, &["elseif", "else", "endif"])?;
                    branches.push((ei_cond, ei_body));
                }

                let else_branch = if matches!(tokens.get(*pos), Some(Token::Else)) {
                    *pos += 1;
                    Some(parse_block(tokens, pos, &["endif"])?)
                } else {
                    None
                };

                if !matches!(tokens.get(*pos), Some(Token::EndIf)) {
                    return Err("unclosed @if: missing @endif".to_string());
                }
                *pos += 1;
                nodes.push(Node::If {
                    branches,
                    else_branch,
                });
            }
            Token::For(header_raw) => {
                let (var, iter_expr) = parse_for_header(header_raw)?;
                *pos += 1;
                let body = parse_block(tokens, pos, &["empty", "endfor"])?;
                let empty_body = if matches!(tokens.get(*pos), Some(Token::Empty)) {
                    *pos += 1;
                    Some(parse_block(tokens, pos, &["endfor"])?)
                } else {
                    None
                };
                if !matches!(tokens.get(*pos), Some(Token::EndFor)) {
                    return Err("unclosed @for: missing @endfor".to_string());
                }
                *pos += 1;
                nodes.push(Node::For {
                    var,
                    iter_expr,
                    body,
                    empty_body,
                });
            }
        }
    }
    Ok(nodes)
}

fn parse_for_header(raw: &str) -> Result<(String, Expr), String> {
    let Some((left, right)) = raw.split_once(" in ") else {
        return Err(format!("invalid @for syntax '{raw}', expected 'item in items'"));
    };
    let var = left.trim().to_string();
    if var.is_empty() {
        return Err("missing loop variable in @for".to_string());
    }
    let iter_expr = parse_expr(right.trim())?;
    Ok((var, iter_expr))
}

// ---------------------------------------------------------------------------
// Expression parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum ExprTok {
    Ident(String),
    Str(String),
    Num(f64, bool), // (value, is_int)
    Bool(bool),
    Null,
    Dot,
    Comma,
    Colon,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Not,
    Eq,
    EqEq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
    AndAnd,
    OrOr,
    Nullish,
}

fn lex_expr(src: &str) -> Result<Vec<ExprTok>, String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if src[i..].starts_with("??") {
            out.push(ExprTok::Nullish);
            i += 2;
            continue;
        }
        if src[i..].starts_with("&&") {
            out.push(ExprTok::AndAnd);
            i += 2;
            continue;
        }
        if src[i..].starts_with("||") {
            out.push(ExprTok::OrOr);
            i += 2;
            continue;
        }
        if src[i..].starts_with("==") {
            out.push(ExprTok::EqEq);
            i += 2;
            continue;
        }
        if src[i..].starts_with("!=") {
            out.push(ExprTok::Ne);
            i += 2;
            continue;
        }
        if src[i..].starts_with(">=") {
            out.push(ExprTok::Ge);
            i += 2;
            continue;
        }
        if src[i..].starts_with("<=") {
            out.push(ExprTok::Le);
            i += 2;
            continue;
        }
        match b {
            b'.' => { out.push(ExprTok::Dot); i += 1; }
            b',' => { out.push(ExprTok::Comma); i += 1; }
            b':' => { out.push(ExprTok::Colon); i += 1; }
            b'(' => { out.push(ExprTok::LParen); i += 1; }
            b')' => { out.push(ExprTok::RParen); i += 1; }
            b'{' => { out.push(ExprTok::LBrace); i += 1; }
            b'}' => { out.push(ExprTok::RBrace); i += 1; }
            b'!' => { out.push(ExprTok::Not); i += 1; }
            b'=' => { out.push(ExprTok::Eq); i += 1; }
            b'>' => { out.push(ExprTok::Gt); i += 1; }
            b'<' => { out.push(ExprTok::Lt); i += 1; }
            b'"' | b'\'' => {
                let quote = b as char;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                let mut chars = src[i..].char_indices();
                while let Some((off, ch)) = chars.next() {
                    if ch == '\\' {
                        if let Some((_, next_ch)) = chars.next() {
                            s.push(next_ch);
                        }
                    } else if ch == quote {
                        i += off + 1;
                        closed = true;
                        break;
                    } else {
                        s.push(ch);
                    }
                }
                if !closed {
                    return Err("unclosed string literal in expression".to_string());
                }
                out.push(ExprTok::Str(s));
            }
            c if c.is_ascii_digit()
                || (c == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) =>
            {
                let start = i;
                if c == b'-' {
                    i += 1;
                }
                let mut has_dot = false;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit()
                        || (bytes[i] == b'.' && !has_dot && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()))
                {
                    if bytes[i] == b'.' {
                        has_dot = true;
                    }
                    i += 1;
                }
                let num_str = &src[start..i];
                let n: f64 = num_str
                    .parse()
                    .map_err(|_| format!("invalid number '{num_str}'"))?;
                out.push(ExprTok::Num(n, !has_dot));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &src[start..i];
                match ident {
                    "true" => out.push(ExprTok::Bool(true)),
                    "false" => out.push(ExprTok::Bool(false)),
                    "null" => out.push(ExprTok::Null),
                    _ => out.push(ExprTok::Ident(ident.to_string())),
                }
            }
            other => {
                return Err(format!("unexpected character '{}' in expression", other as char));
            }
        }
    }
    Ok(out)
}

fn parse_expr(src: &str) -> Result<Expr, String> {
    let toks = lex_expr(src)?;
    if toks.is_empty() {
        return Err("empty expression".to_string());
    }
    let mut p = 0;
    let expr = parse_nullish(&toks, &mut p)?;
    if p < toks.len() {
        return Err(format!("unexpected token in expression '{src}'"));
    }
    Ok(expr)
}

fn parse_nullish(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_or(toks, p)?;
    while matches!(toks.get(*p), Some(ExprTok::Nullish)) {
        *p += 1;
        let rhs = parse_or(toks, p)?;
        lhs = Expr::Nullish(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_or(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_and(toks, p)?;
    while matches!(toks.get(*p), Some(ExprTok::OrOr)) {
        *p += 1;
        let rhs = parse_and(toks, p)?;
        lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_and(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_cmp(toks, p)?;
    while matches!(toks.get(*p), Some(ExprTok::AndAnd)) {
        *p += 1;
        let rhs = parse_cmp(toks, p)?;
        lhs = Expr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_cmp(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    let mut lhs = parse_unary(toks, p)?;
    loop {
        let op = match toks.get(*p) {
            Some(ExprTok::EqEq) => CmpOp::Eq,
            Some(ExprTok::Ne) => CmpOp::Ne,
            Some(ExprTok::Gt) => CmpOp::Gt,
            Some(ExprTok::Lt) => CmpOp::Lt,
            Some(ExprTok::Ge) => CmpOp::Ge,
            Some(ExprTok::Le) => CmpOp::Le,
            _ => break,
        };
        *p += 1;
        let rhs = parse_unary(toks, p)?;
        lhs = Expr::BinOp(op, Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_unary(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    if matches!(toks.get(*p), Some(ExprTok::Not)) {
        *p += 1;
        let inner = parse_unary(toks, p)?;
        return Ok(Expr::Not(Box::new(inner)));
    }
    parse_primary(toks, p)
}

fn parse_primary(toks: &[ExprTok], p: &mut usize) -> Result<Expr, String> {
    match toks.get(*p).cloned() {
        Some(ExprTok::Str(s)) => {
            *p += 1;
            Ok(Expr::Literal(Value::String(s)))
        }
        Some(ExprTok::Num(n, is_int)) => {
            *p += 1;
            let val = if is_int {
                Value::Number(serde_json::Number::from(n as i64))
            } else {
                serde_json::Number::from_f64(n)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            };
            Ok(Expr::Literal(val))
        }
        Some(ExprTok::Bool(b)) => {
            *p += 1;
            Ok(Expr::Literal(Value::Bool(b)))
        }
        Some(ExprTok::Null) => {
            *p += 1;
            Ok(Expr::Literal(Value::Null))
        }
        Some(ExprTok::LParen) => {
            *p += 1;
            let inner = parse_nullish(toks, p)?;
            if !matches!(toks.get(*p), Some(ExprTok::RParen)) {
                return Err("unclosed '(' in expression".to_string());
            }
            *p += 1;
            Ok(inner)
        }
        Some(ExprTok::LBrace) => {
            *p += 1;
            let mut entries = Vec::new();
            while !matches!(toks.get(*p), Some(ExprTok::RBrace)) {
                let key = match toks.get(*p).cloned() {
                    Some(ExprTok::Str(s)) | Some(ExprTok::Ident(s)) => s,
                    _ => return Err("expected object key in '{...}'".to_string()),
                };
                *p += 1;
                if !matches!(toks.get(*p), Some(ExprTok::Colon)) {
                    return Err("expected ':' after object key".to_string());
                }
                *p += 1;
                let val_expr = parse_nullish(toks, p)?;
                entries.push((key, val_expr));
                if matches!(toks.get(*p), Some(ExprTok::Comma)) {
                    *p += 1;
                } else {
                    break;
                }
            }
            if !matches!(toks.get(*p), Some(ExprTok::RBrace)) {
                return Err("unclosed '{' in object literal".to_string());
            }
            *p += 1;
            Ok(Expr::Object(entries))
        }
        Some(ExprTok::Ident(name)) => {
            *p += 1;
            if matches!(toks.get(*p), Some(ExprTok::LParen)) {
                *p += 1;
                let mut args = Vec::new();
                while !matches!(toks.get(*p), Some(ExprTok::RParen)) {
                    if let (Some(ExprTok::Ident(arg_k)), Some(ExprTok::Eq)) =
                        (toks.get(*p).cloned(), toks.get(*p + 1))
                    {
                        *p += 2;
                        let val_expr = parse_nullish(toks, p)?;
                        args.push(CallArg::Named(arg_k, val_expr));
                    } else {
                        let val_expr = parse_nullish(toks, p)?;
                        args.push(CallArg::Positional(val_expr));
                    }
                    if matches!(toks.get(*p), Some(ExprTok::Comma)) {
                        *p += 1;
                    } else {
                        break;
                    }
                }
                if !matches!(toks.get(*p), Some(ExprTok::RParen)) {
                    return Err(format!("unclosed '(' in call to '{name}'"));
                }
                *p += 1;
                return Ok(Expr::Call { name, args });
            }

            let mut parts = vec![name];
            while matches!(toks.get(*p), Some(ExprTok::Dot)) {
                *p += 1;
                match toks.get(*p).cloned() {
                    Some(ExprTok::Ident(seg)) => {
                        parts.push(seg);
                        *p += 1;
                    }
                    Some(ExprTok::Num(n, true)) => {
                        parts.push((n as i64).to_string());
                        *p += 1;
                    }
                    _ => return Err("expected property name after '.'".to_string()),
                }
            }
            Ok(Expr::Path(parts))
        }
        _ => Err("unexpected token in expression".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Value helpers & XSS escaping
// ---------------------------------------------------------------------------

fn escape_html_into(input: &str, out: &mut String) {
    out.reserve(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            x.as_f64().unwrap_or(f64::NAN) == y.as_f64().unwrap_or(f64::NAN)
        }
        _ => a == b,
    }
}

fn json_cmp(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            let xf = x.as_f64()?;
            let yf = y.as_f64()?;
            xf.partial_cmp(&yf)
        }
        (Value::String(x), Value::String(y)) => Some(x.cmp(y)),
        _ => None,
    }
}
