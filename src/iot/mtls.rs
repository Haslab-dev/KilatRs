//! Zero-trust mTLS client identity extractor & middleware for edge/IoT proxies.

use crate::context::Ctx;
use crate::extract::FromRequestParts;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, Json, KilatError};
use http::{HeaderMap, StatusCode};
use std::sync::Arc;

/// Parsed mTLS client certificate identity from reverse-proxy headers
/// (`X-SSL-Client-Verify`, `X-SSL-Client-S-DN`, `X-Client-Cert`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertInfo {
    pub verified: bool,
    pub subject_dn: Option<String>,
    pub common_name: Option<String>,
    pub raw_cert: Option<String>,
}

impl ClientCertInfo {
    /// Parse [`ClientCertInfo`] from incoming HTTP headers.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let verified = headers
            .get("x-ssl-client-verify")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().eq_ignore_ascii_case("SUCCESS"))
            .unwrap_or(false);

        let subject_dn = headers
            .get("x-ssl-client-s-dn")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let common_name = subject_dn.as_deref().and_then(extract_cn_from_dn);

        let raw_cert = headers
            .get("x-client-cert")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            verified,
            subject_dn,
            common_name,
            raw_cert,
        }
    }
}

impl FromRequestParts for ClientCertInfo {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        if let Some(info) = ctx.extensions.get::<ClientCertInfo>() {
            return Ok(info.clone());
        }
        let info = ClientCertInfo::from_headers(&ctx.headers);
        if !info.verified && info.subject_dn.is_none() && info.raw_cert.is_none() {
            return Err(KilatError::new(
                StatusCode::UNAUTHORIZED,
                "missing mTLS client certificate headers",
            ));
        }
        Ok(info)
    }
}

/// Allowlist of permitted client certificate Common Names (`CN`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedCNs(pub Vec<String>);

impl AllowedCNs {
    /// Create an [`AllowedCNs`] allowlist from an iterator of CN strings.
    pub fn new<I, S>(cns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(cns.into_iter().map(Into::into).collect())
    }

    /// Add a single Common Name to the allowlist.
    pub fn allow(mut self, cn: impl Into<String>) -> Self {
        self.0.push(cn.into());
        self
    }

    /// Return `true` if the allowlist contains `cn`.
    pub fn contains(&self, cn: &str) -> bool {
        self.0.iter().any(|allowed| allowed == cn)
    }
}

/// Builder for zero-trust mTLS authentication middleware.
#[derive(Debug, Clone)]
pub struct MtlsAuth {
    allowed_cns: AllowedCNs,
    require_verified: bool,
}

impl Default for MtlsAuth {
    fn default() -> Self {
        Self::new()
    }
}

impl MtlsAuth {
    /// Create a new [`MtlsAuth`] configuration (requires `X-SSL-Client-Verify: SUCCESS` by default).
    pub fn new() -> Self {
        Self {
            allowed_cns: AllowedCNs::default(),
            require_verified: true,
        }
    }

    /// Permit an additional Common Name (`CN`).
    pub fn allow_cn(mut self, cn: impl Into<String>) -> Self {
        self.allowed_cns.0.push(cn.into());
        self
    }

    /// Permit all Common Names in `cns`.
    pub fn allow_cns<I, S>(mut self, cns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_cns.0.extend(cns.into_iter().map(Into::into));
        self
    }

    /// Configure whether `X-SSL-Client-Verify: SUCCESS` is strictly required (default `true`).
    pub fn require_verified(mut self, require: bool) -> Self {
        self.require_verified = require;
        self
    }

    /// Build a KilatRS [`Middleware`] enforcing this mTLS policy and attaching [`ClientCertInfo`]
    /// to request extensions.
    pub fn middleware(&self) -> Middleware {
        let cfg = Arc::new(self.clone());
        Arc::new(move |mut ctx: Ctx, next: Next| {
            let cfg = Arc::clone(&cfg);
            Box::pin(async move {
                let info = ClientCertInfo::from_headers(&ctx.headers);

                if cfg.require_verified && !info.verified {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({
                            "error": "mTLS client certificate not verified"
                        })),
                    )
                        .into_response();
                }

                if !cfg.allowed_cns.0.is_empty() {
                    let allowed = info
                        .common_name
                        .as_deref()
                        .map(|cn| cfg.allowed_cns.contains(cn))
                        .unwrap_or(false);
                    if !allowed {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(serde_json::json!({
                                "error": "client certificate CN not in allowlist"
                            })),
                        )
                            .into_response();
                    }
                }

                ctx.extensions.insert(info);
                next.run(ctx).await
            })
        })
    }
}

/// Convenience function creating an mTLS middleware from an [`AllowedCNs`] allowlist.
pub fn mtls_auth(allowed: AllowedCNs) -> Middleware {
    MtlsAuth::new().allow_cns(allowed.0).middleware()
}

fn extract_cn_from_dn(dn: &str) -> Option<String> {
    // Support both RFC 2253 ("CN=sensor-01,O=Kilat") and OpenSSL ("/O=Kilat/CN=sensor-01")
    let sep = if dn.contains('/') && !dn.contains(',') {
        '/'
    } else {
        ','
    };
    for part in dn.split(sep) {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("CN") {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}
