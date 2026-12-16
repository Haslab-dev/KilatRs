//! Laravel-style web routing: named routes, parameter constraints, optional segments,
//! resource controllers, subdomain routing, signed URLs, method override, and route inspection.

use crate::context::Ctx;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, KilatResponse, ProblemDetail};
use crate::router::{normalize_path, BoxFuture, HandlerFn};
use crate::webhook::hmac_sha256;
use http::{Method, StatusCode};
use serde::Serialize;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Parameter constraint attached to a route parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamConstraint {
    Number,
    Alpha,
    Uuid,
    In(Vec<String>),
    Regex(String),
}

impl ParamConstraint {
    /// Human-readable description for route inspection (`RouteInfo`).
    pub fn describe(&self) -> String {
        match self {
            ParamConstraint::Number => "number".to_string(),
            ParamConstraint::Alpha => "alpha".to_string(),
            ParamConstraint::Uuid => "uuid".to_string(),
            ParamConstraint::In(vals) => format!("in:{}", vals.join(",")),
            ParamConstraint::Regex(pat) => format!("regex:{pat}"),
        }
    }

    /// Validate a captured parameter value against this constraint.
    pub fn matches(&self, value: &str) -> bool {
        match self {
            ParamConstraint::Number => !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
            ParamConstraint::Alpha => !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphabetic()),
            ParamConstraint::Uuid => is_ascii_uuid(value),
            ParamConstraint::In(allowed) => allowed.iter().any(|v| v == value),
            ParamConstraint::Regex(pattern) => regex_match_full(pattern, value),
        }
    }
}

/// Fast-path ASCII UUID v1-v8 format check (`8-4-4-4-12` hex digits).
#[inline]
pub fn is_ascii_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            _ => {
                if !ch.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Metadata for a registered route returned by `Kilat::routes()`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteInfo {
    pub method: String,
    pub path: String,
    pub name: Option<String>,
    pub domain: Option<String>,
    pub constraints: Vec<(String, String)>,
}

/// Stored named route definition for URL generation.
#[derive(Debug, Clone)]
pub struct NamedRouteEntry {
    pub name: String,
    pub path_template: String,
    pub domain: Option<String>,
}

/// Thread-safe registry of named routes, shared between `Kilat` and `KilatView`.
#[derive(Debug, Default, Clone)]
pub struct RouteRegistry {
    entries: HashMap<String, NamedRouteEntry>,
}

impl RouteRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, path_template: impl Into<String>, domain: Option<String>) {
        let name = name.into();
        let entry = NamedRouteEntry {
            name: name.clone(),
            path_template: path_template.into(),
            domain,
        };
        self.entries.insert(name, entry);
    }

    pub fn get(&self, name: &str) -> Option<&NamedRouteEntry> {
        self.entries.get(name)
    }

    /// Generate a URL path (plus sorted query string for extra params) for `name`.
    pub fn url(&self, name: &str, params: &[(&str, &str)]) -> Result<String, String> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| format!("route '{name}' not found"))?;
        build_url_from_template(&entry.path_template, params)
    }

    /// Generate a signed URL with `expires` and HMAC-SHA256 `signature` query params.
    pub fn signed_url(
        &self,
        name: &str,
        params: &[(&str, &str)],
        ttl_secs: u64,
        secret: &str,
    ) -> Result<String, String> {
        let base = self.url(name, params)?;
        Ok(sign_url_str(&base, ttl_secs, secret))
    }
}

/// Build a URL from a normalized path template (supporting `:param` and `:param?`),
/// appending any unused `params` as a sorted query string.
pub fn build_url_from_template(template: &str, params: &[(&str, &str)]) -> Result<String, String> {
    let mut param_map: HashMap<&str, &str> = HashMap::with_capacity(params.len());
    for &(k, v) in params {
        param_map.insert(k, v);
    }

    let mut used: Vec<&str> = Vec::new();
    let mut out = String::with_capacity(template.len() + 16);

    let trimmed = template.trim_start_matches('/');
    if trimmed.is_empty() {
        out.push('/');
    } else {
        for seg in trimmed.split('/') {
            if let Some(opt_name) = seg.strip_prefix(':').and_then(|s| s.strip_suffix('?')) {
                if let Some(&val) = param_map.get(opt_name) {
                    out.push('/');
                    out.push_str(&url_encode(val));
                    used.push(opt_name);
                }
            } else if let Some(req_name) = seg.strip_prefix(':') {
                let val = param_map
                    .get(req_name)
                    .ok_or_else(|| format!("missing required route param '{req_name}'"))?;
                out.push('/');
                out.push_str(&url_encode(val));
                used.push(req_name);
            } else if let Some(wc_name) = seg.strip_prefix('*') {
                let key = if wc_name.is_empty() { "*" } else { wc_name };
                let val = param_map
                    .get(key)
                    .ok_or_else(|| format!("missing required wildcard param '{key}'"))?;
                out.push('/');
                out.push_str(val.trim_start_matches('/'));
                used.push(key);
            } else {
                out.push('/');
                out.push_str(seg);
            }
        }
        if out.is_empty() {
            out.push('/');
        }
    }

    let mut extra: Vec<(&str, &str)> = params
        .iter()
        .copied()
        .filter(|(k, _)| !used.contains(k))
        .collect();
    if !extra.is_empty() {
        extra.sort_by(|a, b| a.0.cmp(b.0));
        out.push('?');
        for (i, (k, v)) in extra.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(&url_encode(k));
            out.push('=');
            out.push_str(&url_encode(v));
        }
    }

    Ok(out)
}

/// Expand optional path parameters (`/users/:id?` or `/users/{id?}`) at boot time
/// into concrete routes (`/users` and `/users/:id`).
pub fn expand_optional_paths(normalized_path: &str) -> Vec<String> {
    let trimmed = normalized_path.trim_start_matches('/');
    if trimmed.is_empty() {
        return vec!["/".to_string()];
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    let mut variants: Vec<Vec<String>> = vec![Vec::new()];

    for seg in segments {
        if let Some(opt_name) = seg.strip_prefix(':').and_then(|s| s.strip_suffix('?')) {
            let mut next = Vec::with_capacity(variants.len() * 2);
            // Variant without the optional segment
            for v in &variants {
                next.push(v.clone());
            }
            // Variant with the optional segment as `:name`
            for mut v in variants {
                v.push(format!(":{opt_name}"));
                next.push(v);
            }
            variants = next;
        } else {
            for v in &mut variants {
                v.push(seg.to_string());
            }
        }
    }

    let mut result: Vec<String> = variants
        .into_iter()
        .map(|segs| {
            if segs.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", segs.join("/"))
            }
        })
        .collect();

    // Deduplicate while preserving order
    let mut deduped = Vec::with_capacity(result.len());
    for p in result.drain(..) {
        if !deduped.contains(&p) {
            deduped.push(p);
        }
    }
    deduped
}

/// Fluent builder for configuring a route's name, constraints, and domain.
pub struct RouteBuilder {
    pub(crate) method: String,
    pub(crate) raw_path: String,
    pub(crate) handler: HandlerFn,
    pub(crate) name: Option<String>,
    pub(crate) domain: Option<String>,
    pub(crate) constraints: Vec<(String, ParamConstraint)>,
}

impl RouteBuilder {
    pub fn new<F, Fut, R>(method: impl Into<String>, path: impl Into<String>, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        let handler_fn: HandlerFn = Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        });
        Self {
            method: method.into().to_uppercase(),
            raw_path: normalize_path(&path.into()),
            handler: handler_fn,
            name: None,
            domain: None,
            constraints: Vec::new(),
        }
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn domain(mut self, host_pattern: impl Into<String>) -> Self {
        self.domain = Some(host_pattern.into());
        self
    }

    pub fn where_number(mut self, param: impl Into<String>) -> Self {
        self.constraints.push((param.into(), ParamConstraint::Number));
        self
    }

    pub fn where_alpha(mut self, param: impl Into<String>) -> Self {
        self.constraints.push((param.into(), ParamConstraint::Alpha));
        self
    }

    pub fn where_uuid(mut self, param: impl Into<String>) -> Self {
        self.constraints.push((param.into(), ParamConstraint::Uuid));
        self
    }

    pub fn where_in(mut self, param: impl Into<String>, values: &[&str]) -> Self {
        self.constraints.push((
            param.into(),
            ParamConstraint::In(values.iter().map(|s| (*s).to_string()).collect()),
        ));
        self
    }

    pub fn where_regex(mut self, param: impl Into<String>, pattern: impl Into<String>) -> Self {
        self.constraints
            .push((param.into(), ParamConstraint::Regex(pattern.into())));
        self
    }
}

/// Laravel-style 7-action resource controller trait.
pub trait ResourceController: Send + Sync + 'static {
    fn index(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn create(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn store(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn show(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn edit(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn update(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
    fn destroy(&self, _c: Ctx) -> BoxFuture<'static, KilatResponse> {
        Box::pin(async { StatusCode::NOT_IMPLEMENTED.into_response() })
    }
}

/// Match a `Host` header value (port stripped) against a domain pattern such as
/// `"{tenant}.example.com"` or `":tenant.example.com"`.
pub fn match_domain(pattern: &str, host: &str) -> Option<Vec<(String, String)>> {
    let host_no_port = host.split(':').next().unwrap_or(host).trim();
    if host_no_port.is_empty() {
        return None;
    }

    let pat_parts: Vec<&str> = pattern.split('.').collect();
    let host_parts: Vec<&str> = host_no_port.split('.').collect();
    if pat_parts.len() != host_parts.len() {
        return None;
    }

    let mut captured = Vec::new();
    for (p, h) in pat_parts.iter().zip(host_parts.iter()) {
        if let Some(name) = p.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            if h.is_empty() {
                return None;
            }
            captured.push((name.to_string(), (*h).to_string()));
        } else if let Some(name) = p.strip_prefix(':') {
            if h.is_empty() {
                return None;
            }
            captured.push((name.to_string(), (*h).to_string()));
        } else if !p.eq_ignore_ascii_case(h) {
            return None;
        }
    }
    Some(captured)
}

/// Sign an already-built URL string with `expires` and HMAC-SHA256 `signature`.
pub fn sign_url_str(url: &str, ttl_secs: u64, secret: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let expires = now.saturating_add(ttl_secs);
    let sep = if url.contains('?') { '&' } else { '?' };
    let unsigned = format!("{url}{sep}expires={expires}");
    let mac = hmac_sha256(secret.as_bytes(), unsigned.as_bytes());
    let sig_hex = hex_encode(&mac);
    format!("{unsigned}&signature={sig_hex}")
}

/// Middleware that verifies HMAC-SHA256 signed URLs (`expires` + `signature` query params),
/// returning RFC 7807 `403 Forbidden` (`application/problem+json`) when invalid or expired.
pub fn signed_middleware(secret: impl Into<String>) -> Middleware {
    let secret = Arc::new(secret.into());
    Arc::new(move |ctx: Ctx, next: Next| {
        let secret = Arc::clone(&secret);
        Box::pin(async move {
            let Some(sig) = ctx.query("signature") else {
                return ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "missing URL signature",
                )
                .into_response();
            };
            let Some(expires_str) = ctx.query("expires") else {
                return ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "missing URL expiration",
                )
                .into_response();
            };
            let Ok(expires) = expires_str.parse::<u64>() else {
                return ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "invalid URL expiration",
                )
                .into_response();
            };

            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now > expires {
                return ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "signed URL has expired",
                )
                .into_response();
            }

            // Reconstruct canonical URL without `signature`
            let remaining_query: Vec<&str> = ctx
                .raw_query
                .split('&')
                .filter(|pair| {
                    let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
                    key != "signature" && !pair.is_empty()
                })
                .collect();
            let canonical = if remaining_query.is_empty() {
                ctx.path.clone()
            } else {
                format!("{}?{}", ctx.path, remaining_query.join("&"))
            };

            let expected = hex_encode(&hmac_sha256(secret.as_bytes(), canonical.as_bytes()));
            if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
                return ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "invalid URL signature",
                )
                .into_response();
            }

            next.run(ctx).await
        })
    })
}

/// Internal extension placed on `Ctx` by `Kilat` so `method_override()` can re-dispatch
/// after rewriting `POST` -> `PUT`/`PATCH`/`DELETE`.
#[derive(Clone)]
pub(crate) struct RouteDispatcher(
    pub Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>,
);

/// Middleware supporting HTML form method spoofing via `X-HTTP-Method-Override` header
/// or `_method` form field on `POST` requests.
pub fn method_override() -> Middleware {
    Arc::new(|mut ctx: Ctx, next: Next| {
        Box::pin(async move {
            if ctx.method == Method::POST && ctx.get("_method_overridden").is_none() {
                let mut override_method: Option<Method> = None;

                if let Some(hdr) = ctx.header("x-http-method-override") {
                    if let Ok(m) = parse_override_method(hdr.trim()) {
                        override_method = Some(m);
                    }
                }

                if override_method.is_none() {
                    let is_form = ctx
                        .header("content-type")
                        .map(|ct| ct.to_ascii_lowercase().contains("application/x-www-form-urlencoded"))
                        .unwrap_or(true);
                    if is_form {
                        if let Ok(bytes) = ctx.body_bytes().await {
                            if !bytes.is_empty() {
                                if let Ok(pairs) =
                                    serde_urlencoded::from_bytes::<Vec<(String, String)>>(&bytes)
                                {
                                    for (k, v) in &pairs {
                                        if k == "_method" {
                                            if let Ok(m) = parse_override_method(v.trim()) {
                                                override_method = Some(m);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            ctx.restore_body(bytes);
                        }
                    }
                }

                if let Some(new_method) = override_method {
                    ctx.method = new_method;
                    ctx.set("_method_overridden", "1");
                    if let Some(dispatcher) = ctx.extensions.get::<RouteDispatcher>().cloned() {
                        return (dispatcher.0)(ctx).await;
                    }
                }
            }
            next.run(ctx).await
        })
    })
}

fn parse_override_method(raw: &str) -> Result<Method, ()> {
    match raw.to_ascii_uppercase().as_str() {
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "OPTIONS" => Ok(Method::OPTIONS),
        "HEAD" => Ok(Method::HEAD),
        _ => Err(()),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[inline]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Percent-encode a query key or value (RFC 3986 unreserved chars preserved).
pub(crate) fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Shared registry wrapper used by `Kilat` and `KilatView`.
pub type SharedRouteRegistry = Arc<RwLock<RouteRegistry>>;

// ---------------------------------------------------------------------------
// Lightweight pure-Rust regex matcher (no external crate)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Atom {
    Any,
    Literal(char),
    Digit,
    Word,
    Space,
    Class { negated: bool, ranges: Vec<(char, char)>, chars: Vec<char> },
    Group(Vec<Vec<SeqItem>>),
}

#[derive(Debug, Clone)]
struct SeqItem {
    atom: Atom,
    min: usize,
    max: Option<usize>,
}

/// Match `text` fully against `pattern` (implicit `^...$`, also honors explicit `^` / `$`).
pub fn regex_match_full(pattern: &str, text: &str) -> bool {
    let mut pat = pattern;
    if let Some(stripped) = pat.strip_prefix('^') {
        pat = stripped;
    }
    if let Some(stripped) = pat.strip_suffix('$') {
        pat = stripped;
    }
    let chars: Vec<char> = pat.chars().collect();
    let Ok((alts, pos)) = parse_alts(&chars, 0, false) else {
        return false;
    };
    if pos != chars.len() {
        return false;
    }
    let input: Vec<char> = text.chars().collect();
    match_alts(&alts, &input, 0).into_iter().any(|end| end == input.len())
}

fn parse_alts(chars: &[char], mut pos: usize, stop_at_paren: bool) -> Result<(Vec<Vec<SeqItem>>, usize), ()> {
    let mut alts = Vec::new();
    let mut current = Vec::new();

    while pos < chars.len() {
        let ch = chars[pos];
        if stop_at_paren && ch == ')' {
            alts.push(current);
            return Ok((alts, pos + 1));
        }
        if ch == '|' {
            alts.push(current);
            current = Vec::new();
            pos += 1;
            continue;
        }
        let (atom, next_pos) = parse_atom(chars, pos)?;
        pos = next_pos;
        let (min, max, q_pos) = parse_quantifier(chars, pos);
        pos = q_pos;
        current.push(SeqItem { atom, min, max });
    }

    if stop_at_paren {
        return Err(());
    }
    alts.push(current);
    Ok((alts, pos))
}

fn parse_atom(chars: &[char], pos: usize) -> Result<(Atom, usize), ()> {
    let ch = chars[pos];
    match ch {
        '.' => Ok((Atom::Any, pos + 1)),
        '\\' => {
            if pos + 1 >= chars.len() {
                return Err(());
            }
            let esc = chars[pos + 1];
            let atom = match esc {
                'd' => Atom::Digit,
                'w' => Atom::Word,
                's' => Atom::Space,
                other => Atom::Literal(other),
            };
            Ok((atom, pos + 2))
        }
        '[' => parse_class(chars, pos + 1),
        '(' => {
            let (alts, next_pos) = parse_alts(chars, pos + 1, true)?;
            Ok((Atom::Group(alts), next_pos))
        }
        other => Ok((Atom::Literal(other), pos + 1)),
    }
}

fn parse_class(chars: &[char], mut pos: usize) -> Result<(Atom, usize), ()> {
    let mut negated = false;
    if pos < chars.len() && chars[pos] == '^' {
        negated = true;
        pos += 1;
    }
    let mut ranges = Vec::new();
    let mut singles = Vec::new();
    while pos < chars.len() && chars[pos] != ']' {
        let c = if chars[pos] == '\\' && pos + 1 < chars.len() {
            pos += 1;
            chars[pos]
        } else {
            chars[pos]
        };
        if pos + 2 < chars.len() && chars[pos + 1] == '-' && chars[pos + 2] != ']' {
            let end = chars[pos + 2];
            ranges.push((c, end));
            pos += 3;
        } else {
            singles.push(c);
            pos += 1;
        }
    }
    if pos >= chars.len() || chars[pos] != ']' {
        return Err(());
    }
    Ok((
        Atom::Class {
            negated,
            ranges,
            chars: singles,
        },
        pos + 1,
    ))
}

fn parse_quantifier(chars: &[char], pos: usize) -> (usize, Option<usize>, usize) {
    if pos >= chars.len() {
        return (1, Some(1), pos);
    }
    match chars[pos] {
        '*' => (0, None, pos + 1),
        '+' => (1, None, pos + 1),
        '?' => (0, Some(1), pos + 1),
        '{' => {
            let mut p = pos + 1;
            let mut n1 = String::new();
            while p < chars.len() && chars[p].is_ascii_digit() {
                n1.push(chars[p]);
                p += 1;
            }
            if n1.is_empty() || p >= chars.len() {
                return (1, Some(1), pos);
            }
            let min: usize = n1.parse().unwrap_or(1);
            if chars[p] == '}' {
                return (min, Some(min), p + 1);
            }
            if chars[p] == ',' {
                p += 1;
                let mut n2 = String::new();
                while p < chars.len() && chars[p].is_ascii_digit() {
                    n2.push(chars[p]);
                    p += 1;
                }
                if p < chars.len() && chars[p] == '}' {
                    let max = if n2.is_empty() {
                        None
                    } else {
                        Some(n2.parse().unwrap_or(min))
                    };
                    return (min, max, p + 1);
                }
            }
            (1, Some(1), pos)
        }
        _ => (1, Some(1), pos),
    }
}

fn match_alts(alts: &[Vec<SeqItem>], input: &[char], idx: usize) -> Vec<usize> {
    let mut results = Vec::new();
    for seq in alts {
        for end in match_seq(seq, input, idx) {
            if !results.contains(&end) {
                results.push(end);
            }
        }
    }
    results
}

fn match_seq(seq: &[SeqItem], input: &[char], idx: usize) -> Vec<usize> {
    if seq.is_empty() {
        return vec![idx];
    }
    let first = &seq[0];
    let rest = &seq[1..];
    let mut positions = vec![idx];
    let mut results = Vec::new();

    if first.min == 0 {
        results.extend(match_seq(rest, input, idx));
    }

    let mut count = 0usize;
    loop {
        if let Some(max) = first.max {
            if count >= max {
                break;
            }
        }
        let mut next_positions = Vec::new();
        for &p in &positions {
            for np in match_atom(&first.atom, input, p) {
                if np > p || first.max.is_some() {
                    if !next_positions.contains(&np) {
                        next_positions.push(np);
                    }
                }
            }
        }
        if next_positions.is_empty() {
            break;
        }
        count += 1;
        positions = next_positions;
        if count >= first.min {
            for &p in &positions {
                for end in match_seq(rest, input, p) {
                    if !results.contains(&end) {
                        results.push(end);
                    }
                }
            }
        }
    }
    results
}

fn match_atom(atom: &Atom, input: &[char], idx: usize) -> Vec<usize> {
    match atom {
        Atom::Group(alts) => match_alts(alts, input, idx),
        _ => {
            if idx >= input.len() {
                return Vec::new();
            }
            let ch = input[idx];
            let ok = match atom {
                Atom::Any => ch != '\n',
                Atom::Literal(c) => ch == *c,
                Atom::Digit => ch.is_ascii_digit(),
                Atom::Word => ch.is_ascii_alphanumeric() || ch == '_',
                Atom::Space => ch.is_whitespace(),
                Atom::Class { negated, ranges, chars } => {
                    let hit = chars.contains(&ch)
                        || ranges.iter().any(|&(a, b)| ch >= a && ch <= b);
                    if *negated { !hit } else { hit }
                }
                Atom::Group(_) => unreachable!(),
            };
            if ok { vec![idx + 1] } else { Vec::new() }
        }
    }
}
